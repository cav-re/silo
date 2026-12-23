//! Building guest images.
//!
//! A template is built by running the requested steps inside a throwaway
//! sandbox and keeping the root disk it ended up with as the new image. The
//! build sandbox's disk is a clone of its base's image, so the new image
//! shares every block the steps left alone with it. Before the disk is taken
//! the guest trims it, flushes it and freezes it, so the image is a clean
//! filesystem with nothing of it left in the guest's memory; nothing on the
//! host reads or rewrites it.
//!
//! An image imported from an OCI image is written with `mkfs.ext4 -d`, which
//! populates one from a directory without mounting it; see [`from_image`].
//! The build sandbox is destroyed either way.
//!
//! A macOS template is a whole installed machine instead, built in
//! [`crate::macnode`].

#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};

use tokio::sync::mpsc;
use tonic::Status;

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use burrow_vmm::HypervisorExt as _;

use crate::sandbox::SandboxManager;
use api::build_template_request::Source;

/// Slack added to the measured content size when sizing the new image, so the
/// filesystem has room for metadata and for whatever the sandbox writes later.
const IMAGE_SLACK_MIB: u64 = 256;

pub(crate) type LogTx = mpsc::Sender<Result<api::BuildLog, Status>>;

pub(crate) fn event(event: api::build_log::Event) -> Result<api::BuildLog, Status> {
    Ok(api::BuildLog { event: Some(event) })
}

/// Where builds live: one immutable directory per build, named by its
/// digest's hex.
pub fn builds_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("builds")
}

/// A build's manifest, beside its artifacts. Its digest is the build's.
pub const MANIFEST: &str = "manifest.json";

/// Prefix of the id of a sandbox a build runs its steps in. Such a sandbox
/// is the node's own and has no row in the store, so it is never reported.
pub(crate) const BUILD_SANDBOX_PREFIX: &str = "bld_";

/// Prefix of a build being assembled, renamed into place once complete.
const STAGING_PREFIX: &str = ".tmp-";

/// Where nodes kept templates by name before builds.
const LEGACY_DIR: &str = "images";

/// The directory name of the build `digest` names, `sha256:<hex>` or the
/// hex alone.
pub(crate) fn key_of(digest: &str) -> Result<String, Status> {
    burrow_common::build::Digest::parse(digest)
        .map(|digest| digest.hex().to_string())
        .ok_or_else(|| Status::invalid_argument(format!("{digest:?} is not a build digest")))
}

/// The digest of the build in directory `key`.
pub(crate) fn digest_of(key: &str) -> String {
    format!("{}{key}", burrow_common::build::DIGEST_PREFIX)
}

/// The digest a sandbox record names for the build in `key`, empty for
/// none.
pub(crate) fn record_digest(key: &str) -> String {
    match key.is_empty() {
        true => String::new(),
        false => digest_of(key),
    }
}

/// A fresh directory to assemble a build in, beside the builds.
pub(crate) async fn staging_dir(data_dir: &Path, label: &str) -> Result<PathBuf, Status> {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = builds_dir(data_dir).join(format!(
        "{STAGING_PREFIX}{label}-{}-{serial}",
        std::process::id()
    ));
    let _ = tokio::fs::remove_dir_all(&dir).await;
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|err| Status::internal(format!("staging a build: {err}")))?;
    Ok(dir)
}

/// Publishes the build assembled in `staging` under its manifest's digest,
/// with one rename, and returns its key. A build already there is the same
/// build, and the staged copy is discarded.
pub(crate) async fn publish(
    data_dir: &Path,
    staging: &Path,
    manifest: &burrow_common::build::Manifest,
) -> Result<String, Status> {
    publish_bytes(data_dir, staging, &manifest.canonical()).await
}

/// [`publish`], given the manifest as the bytes its digest is taken of.
pub(crate) async fn publish_bytes(
    data_dir: &Path,
    staging: &Path,
    manifest: &[u8],
) -> Result<String, Status> {
    let failed = |err: std::io::Error| Status::internal(format!("publishing a build: {err}"));
    tokio::fs::write(staging.join(MANIFEST), manifest)
        .await
        .map_err(failed)?;
    crate::fsync::file(&staging.join(MANIFEST))
        .await
        .map_err(failed)?;
    let key = burrow_common::build::Digest::of(manifest).hex().to_string();
    let dest = builds_dir(data_dir).join(&key);
    if read_manifest(data_dir, &key).await.is_none() {
        // A build left half deleted is moved aside rather than trusted.
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            discard(data_dir, &key).await.map_err(failed)?;
        }
        if let Err(err) = tokio::fs::rename(staging, &dest).await
            && read_manifest(data_dir, &key).await.is_none()
        {
            let _ = tokio::fs::remove_dir_all(staging).await;
            return Err(failed(err));
        }
    }
    let _ = tokio::fs::remove_dir_all(staging).await;
    Ok(key)
}

/// Moves the build in `key` out of the builds with one rename, then removes
/// it. A node that dies in between leaves a staging directory, which the
/// next start sweeps, never a build missing some of its files.
async fn discard(data_dir: &Path, key: &str) -> std::io::Result<()> {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let builds = builds_dir(data_dir);
    let aside = builds.join(format!(
        "{STAGING_PREFIX}del-{key}-{}-{serial}",
        std::process::id()
    ));
    tokio::fs::rename(builds.join(key), &aside).await?;
    tokio::fs::remove_dir_all(&aside).await
}

/// The manifest of the build in `key`, if this node holds all of it: the
/// manifest and every file it names.
pub(crate) async fn read_manifest(
    data_dir: &Path,
    key: &str,
) -> Option<burrow_common::build::Manifest> {
    let dir = builds_dir(data_dir).join(key);
    let bytes = tokio::fs::read(dir.join(MANIFEST)).await.ok()?;
    let manifest: burrow_common::build::Manifest = serde_json::from_slice(&bytes).ok()?;
    let mut files = vec![manifest.rootfs.file.as_str()];
    if !manifest.kernel.is_empty() {
        files.push(crate::boot::KERNEL);
    }
    files.extend(manifest.files.keys().map(String::as_str));
    for file in files {
        validate_name(file).ok()?;
        if !tokio::fs::try_exists(dir.join(file)).await.unwrap_or(false) {
            return None;
        }
    }
    Some(manifest)
}

/// The digest of the agent the build in `key` under `builds` was made with,
/// empty where its manifest does not say.
pub(crate) async fn baked_agent(builds: &Path, key: &str) -> String {
    let Ok(bytes) = tokio::fs::read(builds.join(key).join(MANIFEST)).await else {
        return String::new();
    };
    serde_json::from_slice::<burrow_common::build::Manifest>(&bytes)
        .map(|manifest| manifest.agent)
        .unwrap_or_default()
}

/// The manifest of the build in `key` as its bytes, which its digest is
/// taken of, if this node holds all of it.
pub(crate) async fn manifest_bytes(data_dir: &Path, key: &str) -> Option<String> {
    read_manifest(data_dir, key).await?;
    tokio::fs::read_to_string(builds_dir(data_dir).join(key).join(MANIFEST))
        .await
        .ok()
}

/// Creates in flight, by the build they use. A delete refuses a build one
/// names, and a create registers before it checks the build is there, so
/// neither can miss the other.
static IN_USE: tokio::sync::Mutex<std::collections::BTreeMap<String, usize>> =
    tokio::sync::Mutex::const_new(std::collections::BTreeMap::new());

/// A create's hold on a build, released when dropped.
pub(crate) struct BuildUse(String);

impl Drop for BuildUse {
    fn drop(&mut self) {
        let key = std::mem::take(&mut self.0);
        tokio::spawn(async move {
            let mut in_use = IN_USE.lock().await;
            if let Some(count) = in_use.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    in_use.remove(&key);
                }
            }
        });
    }
}

/// Holds the build in `key` for a create, before it is looked for.
pub(crate) async fn hold(key: &str) -> BuildUse {
    *IN_USE.lock().await.entry(key.to_string()).or_default() += 1;
    BuildUse(key.to_string())
}

/// Holds the build in `key` for a create, refused when this node does not
/// hold all of it.
#[cfg(test)]
pub(crate) async fn use_build(data_dir: &Path, key: &str) -> Result<BuildUse, Status> {
    let held = hold(key).await;
    if read_manifest(data_dir, key).await.is_none() {
        return Err(Status::not_found(format!(
            "build {} is not on this node",
            digest_of(key)
        )));
    }
    Ok(held)
}

/// The manifest of a Linux or Windows build staged in `dir`: its rootfs,
/// hashed once here, its kernel if it has one, and `config`.
pub(crate) async fn manifest_for(
    dir: &Path,
    config: &crate::oci::ImageEnvironment,
    agent: String,
) -> Result<burrow_common::build::Manifest, Status> {
    let agent = burrow_common::build::key_form(&agent).to_string();
    let rootfs = dir.join(crate::rootdisk::IMAGE);
    let bytes = tokio::fs::metadata(&rootfs)
        .await
        .map_err(|err| Status::internal(format!("measuring the rootfs: {err}")))?
        .len();
    let digest = crate::blobs::hash_file(&rootfs)
        .await
        .map_err(|err| Status::internal(format!("hashing the rootfs: {err}")))?;
    let kernel = match tokio::fs::try_exists(dir.join(crate::boot::KERNEL))
        .await
        .unwrap_or(false)
    {
        false => String::new(),
        true if !config.kernel_digest.is_empty() => config.kernel_digest.clone(),
        true => crate::kernels::digest(&dir.join(crate::boot::KERNEL))
            .await
            .map_err(|err| Status::internal(format!("hashing the kernel: {err}")))?,
    };
    Ok(burrow_common::build::Manifest {
        version: burrow_common::build::MANIFEST_VERSION,
        rootfs: burrow_common::build::Artifact {
            file: crate::rootdisk::IMAGE.to_string(),
            digest: digest.to_string(),
            bytes,
        },
        kernel,
        config: serde_json::to_value(config)
            .map_err(|err| Status::internal(format!("image config: {err}")))?,
        hypervisor: config.hypervisor.clone(),
        guest_os: config.guest_os.clone(),
        agent,
        ..Default::default()
    })
}

/// Refuses a data directory holding templates as nodes kept them before
/// builds, which this build cannot use. Dot entries are leftovers and do not
/// count.
pub async fn refuse_legacy(data_dir: &Path) -> Result<(), String> {
    let legacy = data_dir.join(LEGACY_DIR);
    let Ok(mut entries) = tokio::fs::read_dir(&legacy).await else {
        return Ok(());
    };
    let mut names = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    names.sort();
    Err(format!(
        "{} holds templates in the layout before builds ({}), which this build does not \
         support: build them again, then remove the directory; move a Windows \
         template's {} into {} first and build from it with `burrow templates build --from disk:FILE`",
        legacy.display(),
        names.join(", "),
        crate::rootdisk::IMAGE,
        data_dir.join(from_disk::IMPORTS_DIR).display()
    ))
}

/// Removes builds a node died assembling.
pub async fn sweep_pending(data_dir: &Path) {
    let Ok(mut entries) = tokio::fs::read_dir(builds_dir(data_dir)).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            let _ = tokio::fs::remove_dir_all(entry.path()).await;
        }
    }
}

/// A kernel a template is being built with: the node's name for it, and the
/// file it is.
#[derive(Debug, Clone)]
pub(crate) struct KernelSource {
    pub name: String,
    pub path: PathBuf,
}

/// The kernel a template under `hypervisor` is built with: the one the build
/// names, else the hypervisor's default here.
fn chosen_kernel(
    manager: &SandboxManager,
    hypervisor: &str,
    requested: &str,
    has_display: bool,
) -> Result<KernelSource, Status> {
    let (hypervisor, _) = crate::oci::ImageEnvironment {
        hypervisor: hypervisor.to_string(),
        ..Default::default()
    }
    .machine()?;
    let kernel = manager
        .kernels()
        .choose(hypervisor, requested, has_display)?;
    Ok(KernelSource {
        name: kernel.name.clone(),
        path: kernel.path.clone(),
    })
}

/// The display a Linux build's sandboxes get, refused under a hypervisor
/// that cannot give a guest one.
fn checked_display(
    display: Option<&common::Display>,
    hypervisor: &str,
) -> Result<Option<crate::oci::Display>, Status> {
    let Some(display) = display else {
        return Ok(None);
    };
    let display = crate::oci::Display::from_proto(display)?;
    let (hypervisor, _) = crate::oci::ImageEnvironment {
        hypervisor: hypervisor.to_string(),
        ..Default::default()
    }
    .machine()?;
    if !hypervisor.capabilities().is_display_supported {
        return Err(Status::failed_precondition(format!(
            "{hypervisor} cannot give a guest a display"
        )));
    }
    Ok(Some(display))
}

/// Gives a freshly built template its kernel, replacing any it had, and
/// returns the digest it records.
///
/// An OCI image carries a userland and no kernel, so the node supplies one.
/// Hard-linked rather than copied: it is the same bytes for every template of
/// that kernel, and a sandbox hard-links both artifacts out of one directory.
async fn link_kernel(target: &Path, kernel: &KernelSource) -> Result<String, Status> {
    let dest = target.join("vmlinux");
    let pending = target.join("vmlinux.building");
    let _ = tokio::fs::remove_file(&pending).await;
    // Copied or reflinked, never hard-linked: the node's kernel file is the
    // operator's to replace, and a build must not change with it.
    crate::rootdisk::clone(&kernel.path, &pending)
        .await
        .map_err(|err| {
            Status::failed_precondition(format!(
                "kernel {} at {}: {err}",
                kernel.name,
                kernel.path.display()
            ))
        })?;
    tokio::fs::rename(&pending, &dest)
        .await
        .map_err(|err| Status::internal(format!("installing the kernel: {err}")))?;
    crate::kernels::digest(&dest)
        .await
        .map_err(|err| Status::internal(format!("hashing the kernel: {err}")))
}

/// Every build on disk, for an operator to see.
pub async fn list(data_dir: &Path) -> Vec<api::TemplateInfo> {
    scan(data_dir)
        .await
        .into_iter()
        .map(|(info, _)| info)
        .collect()
}

/// The builds this node can start sandboxes from, for the node to advertise
/// to placement.
pub async fn bootable(data_dir: &Path) -> Vec<api::TemplateInfo> {
    scan(data_dir)
        .await
        .into_iter()
        .filter_map(|(info, is_bootable)| is_bootable.then_some(info))
        .collect()
}

async fn scan(data_dir: &Path) -> Vec<(api::TemplateInfo, bool)> {
    let mut out = Vec::new();
    let builds = builds_dir(data_dir);
    let Ok(mut entries) = tokio::fs::read_dir(&builds).await else {
        return out;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let key = entry.file_name().to_string_lossy().into_owned();
        if key.starts_with('.') {
            continue;
        }
        let Some(manifest) = read_manifest(data_dir, &key).await else {
            continue;
        };
        let size_bytes = tokio::fs::metadata(entry.path().join(&manifest.rootfs.file))
            .await
            .map_or(0, |meta| meta.len());
        let warm = crate::warm::is_warm(&builds, &key).await;
        let environment = crate::oci::image_environment(data_dir, &key).await;
        // Listed even when this build cannot read what it runs on, so an
        // operator can see it and delete it; the names it recorded are shown
        // as they are.
        let (hypervisor, guest_os, kind, boot, is_bootable) = match environment.machine() {
            Ok((hypervisor, guest_os)) => (
                hypervisor.to_string(),
                guest_os.as_str().to_string(),
                guest_os.kind().as_str().to_string(),
                guest_os.boot().as_str().to_string(),
                true,
            ),
            Err(err) => {
                tracing::warn!(
                    build = key,
                    err = err.message(),
                    "build runs on something this node does not know"
                );
                (
                    format!("unknown ({})", environment.hypervisor),
                    environment.guest_os.clone(),
                    environment.kind.clone(),
                    environment.boot.clone(),
                    false,
                )
            }
        };
        let kernel = crate::kernels::in_dir(&entry.path(), &environment.kernel)
            .await
            .unwrap_or_else(|err| {
                tracing::warn!(build = key, err = err.message(), "reading its kernel");
                None
            });
        let info = api::TemplateInfo {
            digest: digest_of(&key),
            size_bytes,
            is_warm: warm,
            is_kit: environment.kit.is_some(),
            is_systemd: environment.systemd,
            is_host_cpu: environment.host_cpu,
            guest_os,
            kind,
            boot,
            hypervisor,
            kernel,
            status: burrow_store::READY.to_string(),
            data_disks: environment
                .data_disks
                .iter()
                .map(crate::datadisk::DataDisk::to_proto)
                .collect(),
            ..Default::default()
        };
        out.push((info, is_bootable));
    }
    out.sort_by(|a, b| a.0.digest.cmp(&b.0.digest));
    out
}

/// Removes a build and its warm snapshots, refused while a create in flight
/// holds it or `user` names something on this node that uses it: a sandbox
/// record, a snapshot or a build sandbox.
pub async fn delete<F, Fut>(data_dir: &Path, digest: &str, user: F) -> Result<(), Status>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let key = key_of(digest)?;
    let builds = builds_dir(data_dir);
    // Held across the removal: a warm build of this build that is already
    // running publishes its snapshot under the lock, and would otherwise
    // recreate the directory this call just deleted. One queued behind the
    // delete finds no rootfs and stops.
    let _no_builds = crate::warm::hold_builds().await;
    let in_use = IN_USE.lock().await;
    if in_use.contains_key(&key) {
        return Err(Status::failed_precondition(format!(
            "build {digest} is in use by a create in flight"
        )));
    }
    if let Some(user) = user(key.clone()).await {
        return Err(Status::failed_precondition(format!(
            "build {digest} is in use by {user} on this node"
        )));
    }
    if !tokio::fs::try_exists(builds.join(&key))
        .await
        .unwrap_or(false)
    {
        return Err(Status::not_found(format!("no build {digest}")));
    }
    discard(data_dir, &key)
        .await
        .map_err(|err| Status::internal(format!("removing build: {err}")))?;
    drop(in_use);
    let _ = tokio::fs::remove_dir_all(crate::warm::warm_dir(&builds, &key)).await;
    Ok(())
}

/// The hypervisor a template being built records: the one asked for, else the
/// one its base records. Kept as given rather than resolved, so an empty one
/// goes on meaning "the guest's default" wherever the template is pulled to.
///
/// Refused when this node cannot run it: a template is built by booting it,
/// and one this node could not boot is one nothing here could use.
pub(crate) fn chosen_hypervisor(
    manager: &SandboxManager,
    requested: &str,
    inherited: &str,
) -> Result<String, Status> {
    let name = if requested.is_empty() {
        inherited
    } else {
        requested
    };
    let environment = crate::oci::ImageEnvironment {
        hypervisor: name.to_string(),
        ..Default::default()
    };
    let (hypervisor, _) = environment.machine()?;
    manager.require_hypervisor(hypervisor)?;
    Ok(name.to_string())
}

/// Template names become directory names, so they must not be able to escape
/// the images directory or collide with path syntax.
pub(crate) fn validate_name(name: &str) -> Result<(), Status> {
    if name.is_empty() {
        return Err(Status::invalid_argument("template name is required"));
    }
    let ok = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with('.');
    if !ok {
        return Err(Status::invalid_argument(
            "template name may contain only letters, digits, '-', '_', '.' and may not start with '.'",
        ));
    }
    Ok(())
}

/// A finished build.
pub(crate) struct Built {
    /// The template it was built for.
    pub name: String,
    pub key: String,
    pub manifest: burrow_common::build::Manifest,
    /// The build it was made from, empty for none.
    pub parent: String,
}

impl Built {
    fn done(&self) -> api::BuildDone {
        api::BuildDone {
            template: self.name.clone(),
            size_bytes: self.manifest.rootfs.bytes,
            digest: digest_of(&self.key),
            manifest: String::from_utf8(self.manifest.canonical()).unwrap_or_default(),
            parent_digest: record_digest(&self.parent),
        }
    }
}

/// An installed operating system's disk as a `disk` build.
///
/// A Windows disk is a GPT disk booted by firmware, such as one installed as
/// [`crate::winbuild`] installs it or a migrated VM's, whose agent runs as a
/// service, installed by the build as a Windows build installs it unless the
/// disk already runs it. A Linux disk is a GPT or MBR image, such as a
/// distribution's cloud image, whose agent runs as a systemd service. It
/// boots the node's kernel on its ext4, XFS or Btrfs root partition, whose
/// PARTUUID and filesystem the build records, with the agent delivered by
/// the node's initramfs at each boot unless the disk runs one already; or
/// by firmware its own bootloader and kernel, with the agent installed into
/// an ext4 root by the build unless the disk runs one. The node takes the
/// disk from its `imports` directory, never from an arbitrary path, or
/// downloads it over HTTPS, keeping a download by its checksum. A qcow2 disk
/// is converted to a raw image; a raw one is cloned (a reflink where the
/// filesystem has them). The source is left where it was.
pub mod from_disk {
    use std::path::{Path, PathBuf};

    use tonic::Status;

    use super::{Built, LogTx, Source, event};
    use burrow_proto::api::v1 as api;
    use burrow_vmm::HypervisorExt as _;

    /// Where a node takes disks to import from, under its data directory.
    pub const IMPORTS_DIR: &str = "imports";
    /// Where a node keeps disks it downloaded, by checksum.
    const DOWNLOADS_DIR: &str = "downloads";
    /// Where a node keeps disks streamed to it until a build reads one.
    const UPLOADS_DIR: &str = "uploads";

    /// The request's disk source.
    fn source(request: &api::BuildTemplateRequest) -> Result<&api::DiskSource, Status> {
        match &request.source {
            Some(Source::Disk(disk)) => Ok(disk),
            _ => Err(Status::invalid_argument("not a disk source")),
        }
    }

    /// How the agent reaches a `guest_os` guest of `disk`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Agent {
        /// The disk runs it already.
        Present,
        /// The node's initramfs delivers it at each boot: a Linux disk booted
        /// on the node's kernel.
        Delivered,
        /// The build installs it into the disk: a Windows disk, or a Linux
        /// disk booted by its own firmware, whose root has to be ext4.
        Installed,
    }

    fn agent(guest_os: burrow_vmm::Guest, disk: &api::DiskSource) -> Agent {
        match (guest_os.os(), guest_os.boot()) {
            (burrow_vmm::GuestOs::MacOs, _) => Agent::Present,
            _ if disk.is_agent_installed => Agent::Present,
            (burrow_vmm::GuestOs::Linux, burrow_vmm::BootMethod::Kernel) => Agent::Delivered,
            (burrow_vmm::GuestOs::Linux | burrow_vmm::GuestOs::Windows, _) => Agent::Installed,
        }
    }

    /// Checks a disk build's request and builds the image config it
    /// records, before anything is read.
    pub(crate) fn plan(
        request: &api::BuildTemplateRequest,
        hypervisor: &str,
    ) -> Result<crate::oci::ImageEnvironment, Status> {
        let disk = source(request)?;
        if !request.steps.is_empty() {
            return Err(Status::invalid_argument(
                "a disk source takes no steps; the disk is the whole image",
            ));
        }
        check_source("disk", &disk_of(disk), false)?;
        let data_disks = data_disks(disk)?;
        let (os, cmd) = match disk.guest_os.as_str() {
            "linux" => (burrow_vmm::GuestOs::Linux, "/bin/sh"),
            "windows" => (burrow_vmm::GuestOs::Windows, "cmd.exe"),
            os => {
                return Err(Status::invalid_argument(format!(
                    "a disk source names the OS on the disk as guest_os \"linux\" or \
                     \"windows\", not {os:?}"
                )));
            }
        };
        let guest_os = burrow_vmm::Guest::from_record(
            os.as_str(),
            burrow_vmm::TemplateKind::Disk.as_str(),
            &disk.boot,
        )
        .ok_or_else(|| {
            Status::invalid_argument(format!(
                "a {os} disk does not boot by {:?}; a Linux disk boots by \"kernel\" or \
                 \"firmware\", and a Windows disk by \"firmware\"",
                disk.boot
            ))
        })?;
        let takes_kernel = match guest_os.boot() {
            burrow_vmm::BootMethod::Kernel => true,
            burrow_vmm::BootMethod::Firmware | burrow_vmm::BootMethod::Vz => false,
        };
        if !request.kernel.is_empty() && !takes_kernel {
            return Err(Status::invalid_argument(
                "a disk booted by firmware boots its own kernel; kernel is taken only with \
                 the kernel boot method",
            ));
        }
        Ok(crate::oci::ImageEnvironment {
            is_agent_delivered: agent(guest_os, disk) == Agent::Delivered,
            data_disks,
            ..environment(guest_os, cmd, request, hypervisor)?
        })
    }

    /// A disk to read, the boot disk or a data disk, by where it is.
    fn disk_of(disk: &api::DiskSource) -> api::DataDiskSource {
        api::DataDiskSource {
            file: disk.file.clone(),
            url: disk.url.clone(),
            sha256: disk.sha256.clone(),
            image: disk.image.clone(),
            upload: disk.upload.clone(),
            ..Default::default()
        }
    }

    /// The source of a data disk as the boot disk's is read.
    fn as_disk_source(data: &api::DataDiskSource) -> api::DiskSource {
        api::DiskSource {
            file: data.file.clone(),
            url: data.url.clone(),
            sha256: data.sha256.clone(),
            image: data.image.clone(),
            upload: data.upload.clone(),
            ..Default::default()
        }
    }

    /// Refuses a source of `what` that names no disk, or more than one, or
    /// one it may not: an empty disk of a size only where `may_be_empty`.
    fn check_source(
        what: &str,
        disk: &api::DataDiskSource,
        may_be_empty: bool,
    ) -> Result<(), Status> {
        let named = [&disk.file, &disk.url, &disk.image, &disk.upload]
            .iter()
            .filter(|field| !field.is_empty())
            .count()
            + usize::from(disk.size_mib != 0);
        let choices = match may_be_empty {
            true => "a file, a url, an image, an upload or a size",
            false => "a file, a url, an image or an upload",
        };
        if named != 1 || (disk.size_mib != 0 && !may_be_empty) {
            return Err(Status::invalid_argument(format!(
                "a {what} source names one of {choices}"
            )));
        }
        if !disk.file.is_empty() && super::validate_name(&disk.file).is_err() {
            return Err(Status::invalid_argument(format!(
                "{what}.file {:?} names a file in the node's {IMPORTS_DIR} directory, not a path",
                disk.file
            )));
        }
        if !disk.url.is_empty()
            && (!disk.url.starts_with("https://") || disk.url.chars().any(char::is_whitespace))
        {
            return Err(Status::invalid_argument(format!(
                "{what}.url {:?} is not an https URL",
                disk.url
            )));
        }
        if !disk.upload.is_empty() && uuid::Uuid::parse_str(&disk.upload).is_err() {
            return Err(Status::invalid_argument(format!(
                "{what}.upload {:?} is not a disk imported to this node",
                disk.upload
            )));
        }
        if !disk.image.is_empty() {
            crate::oci::Reference::parse(&disk.image)?;
        }
        if !disk.sha256.is_empty() && !burrow_common::windows::is_sha256(&disk.sha256) {
            return Err(Status::invalid_argument(format!(
                "{what}.sha256 {:?} is not a SHA-256 in hex",
                disk.sha256
            )));
        }
        Ok(())
    }

    /// The data disks `disk` names, checked, under their serials, at no
    /// size until they are read.
    fn data_disks(disk: &api::DiskSource) -> Result<Vec<crate::datadisk::DataDisk>, Status> {
        if disk.data_disks.len() > crate::datadisk::MAX {
            return Err(Status::invalid_argument(format!(
                "a disk template has at most {} data disks, not {}",
                crate::datadisk::MAX,
                disk.data_disks.len()
            )));
        }
        let mut disks: Vec<crate::datadisk::DataDisk> = Vec::new();
        for (index, data) in disk.data_disks.iter().enumerate() {
            check_source(&format!("data disk {}", index + 1), data, true)?;
            let serial = match data.serial.is_empty() {
                true => crate::datadisk::default_serial(index),
                false => data.serial.clone(),
            };
            crate::datadisk::validate_serial(&serial)?;
            if disks.iter().any(|disk| disk.serial == serial) {
                return Err(Status::invalid_argument(format!(
                    "two data disks have the serial {serial:?}"
                )));
            }
            disks.push(crate::datadisk::DataDisk { serial, bytes: 0 });
        }
        Ok(disks)
    }

    /// The image config a disk of `guest_os` records, booting `cmd`, with the
    /// TPM, display and CPU `request` asks for, refused where `hypervisor`
    /// cannot run it.
    pub(crate) fn environment(
        guest_os: burrow_vmm::Guest,
        cmd: &str,
        request: &api::BuildTemplateRequest,
        hypervisor: &str,
    ) -> Result<crate::oci::ImageEnvironment, Status> {
        let environment = crate::oci::ImageEnvironment {
            cmd: vec![cmd.into()],
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            kind: guest_os.kind().as_str().to_string(),
            boot: guest_os.boot().as_str().to_string(),
            tpm: request.is_tpm,
            display: request
                .display
                .as_ref()
                .map(crate::oci::Display::from_proto)
                .transpose()?,
            host_cpu: request.is_host_cpu,
            ..Default::default()
        };
        let (hypervisor, guest_os) = environment.machine()?;
        if !hypervisor.capabilities().runs(guest_os) {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} on this node cannot run {guest_os} {} templates booted by {}",
                guest_os.kind(),
                guest_os.boot()
            )));
        }
        if environment.display.is_some() && !hypervisor.capabilities().is_display_supported {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} cannot give a guest a display"
            )));
        }
        Ok(environment)
    }

    /// What pulling a disk held in an OCI image takes.
    pub(crate) struct Puller<'a> {
        pub manager: &'a crate::sandbox::SandboxManager,
        pub credentials: &'a crate::oci::auth::Store,
        pub insecure: &'a [String],
    }

    /// Builds the disk `request` names and publishes it, with the agent
    /// installed in it unless the disk runs one already: the Linux agent at
    /// `agent`, or the node's Windows agent.
    pub(crate) async fn import(
        puller: &Puller<'_>,
        data_dir: &Path,
        request: &api::BuildTemplateRequest,
        agent: &Path,
        tx: &LogTx,
    ) -> Result<Built, Status> {
        let manager = puller.manager;
        let environment = plan(request, "")?;
        let (default, guest_os) = environment.machine()?;
        let hypervisor = super::chosen_hypervisor(manager, &request.hypervisor, default.as_str())?;
        let environment = plan(request, &hypervisor)?;
        let kernel = match guest_os.boot() {
            burrow_vmm::BootMethod::Kernel => Some(super::chosen_kernel(
                manager,
                &hypervisor,
                &request.kernel,
                environment.display.is_some(),
            )?),
            burrow_vmm::BootMethod::Firmware | burrow_vmm::BootMethod::Vz => None,
        };
        let agent = match self::agent(guest_os, source(request)?) {
            Agent::Present | Agent::Delivered => None,
            Agent::Installed => Some(match guest_os.os() {
                burrow_vmm::GuestOs::Windows => manager
                    .windows_agent()
                    .map(|(path, _)| path)
                    .ok_or_else(|| {
                        Status::failed_precondition(
                            "this node ships no Windows agent to install; start burrowd with \
                             --guest-binary-windows, or import a disk that runs the agent with \
                             --agent-installed",
                        )
                    })?,
                burrow_vmm::GuestOs::Linux | burrow_vmm::GuestOs::MacOs => agent,
            }),
        };
        stage(
            data_dir,
            request,
            &environment,
            kernel.as_ref(),
            agent,
            Some(puller),
            tx,
        )
        .await
    }

    /// The disk file a build reads.
    struct Fetched {
        path: PathBuf,
        /// Removed once read: an upload, a disk taken out of an image, or a
        /// download kept under no checksum the caller gave, which no later
        /// build could name.
        is_discarded: bool,
        /// Where a qcow2 disk's backing files are, by file name, if it may
        /// have any.
        backing_dir: Option<PathBuf>,
    }

    async fn fetch(
        data_dir: &Path,
        disk: &api::DiskSource,
        puller: Option<&Puller<'_>>,
        tx: &LogTx,
    ) -> Result<Fetched, Status> {
        let say = |line: String| {
            let _ = tx.try_send(event(api::build_log::Event::Stdout(
                format!("{line}\n").into_bytes(),
            )));
        };
        let sha256 = (!disk.sha256.is_empty()).then(|| disk.sha256.to_ascii_lowercase());
        if !disk.upload.is_empty() {
            let path = data_dir
                .join(UPLOADS_DIR)
                .join(format!("{}.raw", disk.upload));
            if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
                return Err(Status::not_found(format!(
                    "no disk {} was imported to this node, or a build has read it already",
                    disk.upload
                )));
            }
            return Ok(Fetched {
                path,
                is_discarded: true,
                backing_dir: None,
            });
        }
        if !disk.image.is_empty() {
            let puller = puller
                .ok_or_else(|| Status::internal("no registry to pull the disk image from"))?;
            return from_image(data_dir, &disk.image, puller, tx).await;
        }
        if disk.url.is_empty() {
            let dir = data_dir.join(IMPORTS_DIR);
            let path = dir.join(&disk.file);
            let meta = tokio::fs::symlink_metadata(&path).await.map_err(|_| {
                Status::not_found(format!(
                    "no disk {} in {} on this node",
                    disk.file,
                    dir.display()
                ))
            })?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(Status::invalid_argument(format!(
                    "{} is not a disk image file",
                    path.display()
                )));
            }
            if let Some(expected) = sha256 {
                say(format!("verifying {}", disk.file));
                let actual = crate::winbuild::fetch::sha256_file(&path).await?;
                if actual != expected {
                    return Err(Status::data_loss(format!(
                        "{} has SHA-256 {actual}, not {expected}",
                        disk.file
                    )));
                }
            }
            return Ok(Fetched {
                path,
                is_discarded: false,
                backing_dir: Some(dir),
            });
        }
        let _ = tx
            .send(event(api::build_log::Event::Step(format!(
                "downloading {}",
                disk.url
            ))))
            .await;
        let path = crate::winbuild::fetch::fetch_into(
            &data_dir.join(DOWNLOADS_DIR),
            "disk",
            "the disk",
            &disk.url,
            sha256.as_deref(),
            &say,
        )
        .await?;
        Ok(Fetched {
            path,
            is_discarded: sha256.is_none(),
            backing_dir: None,
        })
    }

    /// Pulls `image` and takes out the disk it holds under `/disk`, as a
    /// KubeVirt containerDisk does.
    async fn from_image(
        data_dir: &Path,
        image: &str,
        puller: &Puller<'_>,
        tx: &LogTx,
    ) -> Result<Fetched, Status> {
        let reference = crate::oci::Reference::parse(image)?;
        let mut progress = |line: String| {
            let _ = tx.try_send(event(api::build_log::Event::Step(line)));
        };
        let pulled = crate::oci::pull(
            &reference,
            data_dir,
            puller.credentials,
            puller.insecure,
            Some(puller.manager),
            &mut progress,
        )
        .await?;
        let dir = data_dir.join(DOWNLOADS_DIR);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|err| Status::internal(format!("{}: {err}", dir.display())))?;
        let path = dir.join(format!("image-disk-{}", uuid::Uuid::new_v4()));
        let _ = tx.try_send(event(api::build_log::Event::Step(format!(
            "taking the disk out of {image}"
        ))));
        let (layers, dest) = (pulled.layers, path.clone());
        let taken = tokio::task::spawn_blocking(move || disk_in_layers(&layers, &dest))
            .await
            .map_err(|err| Status::internal(format!("taking the disk out did not run: {err}")))?;
        match taken {
            Ok(Some(name)) => {
                let _ = tx.try_send(event(api::build_log::Event::Stdout(
                    format!("the disk is /disk/{name}\n").into_bytes(),
                )));
                Ok(Fetched {
                    path,
                    is_discarded: true,
                    backing_dir: None,
                })
            }
            Ok(None) => Err(Status::invalid_argument(format!(
                "{image} holds no file under /disk; a disk image holds its disk there"
            ))),
            Err(err) => {
                let _ = tokio::fs::remove_file(&path).await;
                Err(match err.kind() {
                    std::io::ErrorKind::InvalidData => {
                        Status::invalid_argument(format!("{image}: {err}"))
                    }
                    _ => Status::internal(format!("taking the disk out of {image}: {err}")),
                })
            }
        }
    }

    /// Writes the one file under `disk/` that `layers`, applied in order,
    /// leave to `dest`, and returns its name; `None` if they leave none.
    fn disk_in_layers(layers: &[PathBuf], dest: &Path) -> std::io::Result<Option<String>> {
        use std::path::Component;
        let mut deleted = std::collections::HashSet::new();
        for layer in layers.iter().rev() {
            let mut found: Option<String> = None;
            let mut is_opaque = false;
            let mut archive = crate::oci::layer_archive(layer)?;
            for entry in archive.entries()? {
                let mut entry = entry?;
                let path = entry.path()?.into_owned();
                let mut parts = path
                    .components()
                    .filter(|part| !matches!(part, Component::CurDir | Component::RootDir));
                let (Some(dir), Some(name), None) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if dir.as_os_str() != "disk" {
                    continue;
                }
                let name = name.as_os_str().to_string_lossy().into_owned();
                if name == ".wh..wh..opq" {
                    is_opaque = true;
                    continue;
                }
                if let Some(gone) = name.strip_prefix(".wh.") {
                    deleted.insert(gone.to_string());
                    continue;
                }
                if !entry.header().entry_type().is_file() || deleted.contains(&name) {
                    continue;
                }
                if let Some(first) = &found {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("/disk holds {first} and {name}; a disk image holds one disk"),
                    ));
                }
                let mut out = std::fs::File::create(dest)?;
                std::io::copy(&mut entry, &mut out)?;
                out.sync_all()?;
                found = Some(name);
            }
            if found.is_some() {
                return Ok(found);
            }
            if is_opaque {
                break;
            }
        }
        Ok(None)
    }

    /// Takes a disk streamed to this node: chunks at their offsets, then
    /// its size, into a file a build names by the name returned. Room for
    /// the size the start gives is made first, and an import that ends
    /// without its end leaves nothing.
    pub(crate) async fn receive(
        manager: &crate::sandbox::SandboxManager,
        data_dir: &Path,
        start: &api::ImportDiskStart,
        mut inbound: impl tokio_stream::Stream<Item = Result<api::ImportDiskInput, Status>> + Unpin,
    ) -> Result<String, Status> {
        let dir = data_dir.join(UPLOADS_DIR);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|err| Status::internal(format!("{}: {err}", dir.display())))?;
        sweep_uploads(&dir).await;
        if start.size_bytes > 0 {
            manager
                .make_disk_room("importing a disk", start.size_bytes, &[])
                .await?;
        }
        write_upload(&dir, &mut inbound).await
    }

    async fn write_upload(
        dir: &Path,
        inbound: &mut (impl tokio_stream::Stream<Item = Result<api::ImportDiskInput, Status>> + Unpin),
    ) -> Result<String, Status> {
        use api::import_disk_input::Input;
        use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};
        use tokio_stream::StreamExt as _;
        let name = uuid::Uuid::new_v4().to_string();
        let partial = dir.join(format!("{name}.partial"));
        let io = |err: std::io::Error| Status::internal(format!("writing the disk: {err}"));
        let received = async {
            let mut file = tokio::fs::File::create(&partial).await.map_err(io)?;
            let (mut end, mut written) = (None, 0u64);
            while let Some(input) = inbound.next().await {
                match (input?.input, end) {
                    (Some(Input::Chunk(chunk)), None) => {
                        file.seek(std::io::SeekFrom::Start(chunk.offset))
                            .await
                            .map_err(io)?;
                        file.write_all(&chunk.data).await.map_err(io)?;
                        written = written.max(chunk.offset + chunk.data.len() as u64);
                    }
                    (Some(Input::End(last)), None) => end = Some(last.size_bytes),
                    _ => {
                        return Err(Status::invalid_argument(
                            "an import is its start, chunks and its end, in that order",
                        ));
                    }
                }
            }
            let size = end.ok_or_else(|| Status::aborted("the import ended before its end"))?;
            if written > size || size == 0 || !size.is_multiple_of(512) {
                return Err(Status::invalid_argument(format!(
                    "a {size} byte disk is not whole 512-byte sectors holding the {written} \
                     bytes sent"
                )));
            }
            file.set_len(size).await.map_err(io)?;
            file.sync_all().await.map_err(io)?;
            tokio::fs::rename(&partial, dir.join(format!("{name}.raw")))
                .await
                .map_err(io)?;
            Ok(name)
        }
        .await;
        if received.is_err() {
            let _ = tokio::fs::remove_file(&partial).await;
        }
        received
    }

    /// Removes imports no build read within a day.
    async fn sweep_uploads(dir: &Path) {
        let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
            return;
        };
        let day = std::time::Duration::from_secs(24 * 3600);
        while let Ok(Some(entry)) = entries.next_entry().await {
            let stale = entry
                .metadata()
                .await
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age > day));
            if stale {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }

    /// The backing file `backing` names, by its file name in `dir`.
    fn backing_in(dir: Option<&Path>, backing: &burrow_qcow2::Backing) -> std::io::Result<PathBuf> {
        let invalid =
            |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
        let dir = dir.ok_or_else(|| {
            invalid(format!(
                "the image has a backing file {:?}; give a standalone image",
                backing.name
            ))
        })?;
        let name = Path::new(&backing.name)
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| super::validate_name(name).is_ok())
            .ok_or_else(|| {
                invalid(format!(
                    "the backing file {:?} has no file name",
                    backing.name
                ))
            })?;
        match dir.join(name) {
            path if path.is_file() => Ok(path),
            _ => Err(invalid(format!(
                "the backing file {name} is not in {}",
                dir.display()
            ))),
        }
    }

    /// Writes the disk at `from` to `image` as a raw disk: converted from
    /// qcow2, through its backing files in `backing_dir` where it may have
    /// any, or cloned as it is.
    async fn write_raw(
        from: &Path,
        backing_dir: Option<&Path>,
        image: &Path,
        tx: &LogTx,
    ) -> Result<(), Status> {
        let qcow2 = burrow_qcow2::is_qcow2(from)
            .map_err(|err| Status::internal(format!("reading {}: {err}", from.display())))?;
        if qcow2 {
            let _ = tx
                .send(event(api::build_log::Event::Step(
                    "converting the qcow2 disk to a raw disk".into(),
                )))
                .await;
            let (from, image, tx) = (from.to_path_buf(), image.to_path_buf(), tx.clone());
            let backing_dir = backing_dir.map(Path::to_path_buf);
            return tokio::task::spawn_blocking(move || {
                let mut disk = burrow_qcow2::Image::open_chain(&from, None, &mut |_, backing| {
                    backing_in(backing_dir.as_deref(), backing)
                })?;
                burrow_qcow2::convert(&mut disk, &image, &mut |done| {
                    if done % 10 == 0 {
                        let _ = tx.try_send(event(api::build_log::Event::Stdout(
                            format!("converted {done}%\n").into_bytes(),
                        )));
                    }
                })
            })
            .await
            .map_err(|err| Status::internal(format!("the conversion did not run: {err}")))?
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::InvalidData => {
                    Status::invalid_argument(format!("the qcow2 disk: {err}"))
                }
                _ => Status::internal(format!("converting the disk: {err}")),
            });
        }
        let bytes = tokio::fs::metadata(from)
            .await
            .map_err(|err| Status::internal(format!("{}: {err}", from.display())))?
            .len();
        if !bytes.is_multiple_of(512) {
            return Err(Status::invalid_argument(
                "the disk is neither qcow2 nor a raw disk image of whole 512-byte sectors",
            ));
        }
        crate::rootdisk::clone(from, image)
            .await
            .map(drop)
            .map_err(|err| Status::internal(format!("copying the disk: {err}")))
    }

    /// Reads data disk `index` into `staging` as the build's image of it, or
    /// makes it empty at the size it asks for, returning its size.
    async fn stage_data_disk(
        data_dir: &Path,
        staging: &Path,
        index: usize,
        data: &api::DataDiskSource,
        puller: Option<&Puller<'_>>,
        tx: &LogTx,
    ) -> Result<u64, Status> {
        let image = staging.join(crate::datadisk::image(index));
        let io = |err: std::io::Error| Status::internal(format!("data disk {}: {err}", index + 1));
        if data.size_mib != 0 {
            let _ = tx.try_send(event(api::build_log::Event::Step(format!(
                "making an empty {} MiB data disk {}",
                data.size_mib,
                index + 1
            ))));
            let bytes = u64::from(data.size_mib) * burrow_common::disk::MIB;
            let file = tokio::fs::File::create(&image).await.map_err(io)?;
            file.set_len(bytes).await.map_err(io)?;
            return Ok(bytes);
        }
        let Fetched {
            path: from,
            is_discarded,
            backing_dir,
        } = fetch(data_dir, &as_disk_source(data), puller, tx).await?;
        let written = write_raw(&from, backing_dir.as_deref(), &image, tx).await;
        if is_discarded {
            let _ = tokio::fs::remove_file(&from).await;
        }
        written?;
        let bytes = tokio::fs::metadata(&image).await.map_err(io)?.len();
        let _ = tx.try_send(event(api::build_log::Event::Step(format!(
            "importing a {} MiB data disk {}",
            bytes / burrow_common::disk::MIB,
            index + 1
        ))));
        Ok(bytes)
    }

    /// Reads the disk `request` names into a new build, installs `agent` in
    /// it if given, and publishes it with `environment`, booting `kernel` on
    /// its root partition where given.
    async fn stage(
        data_dir: &Path,
        request: &api::BuildTemplateRequest,
        environment: &crate::oci::ImageEnvironment,
        kernel: Option<&super::KernelSource>,
        agent: Option<&Path>,
        puller: Option<&Puller<'_>>,
        tx: &LogTx,
    ) -> Result<Built, Status> {
        let disk = source(request)?;
        let Fetched {
            path: from,
            is_discarded,
            backing_dir,
        } = fetch(data_dir, disk, puller, tx).await?;
        let staging = match super::staging_dir(data_dir, "disk").await {
            Ok(staging) => staging,
            Err(err) => {
                if is_discarded {
                    let _ = tokio::fs::remove_file(&from).await;
                }
                return Err(err);
            }
        };
        let imported = async {
            let image = staging.join(crate::rootdisk::IMAGE);
            write_raw(&from, backing_dir.as_deref(), &image, tx).await?;
            let bytes = tokio::fs::metadata(&image)
                .await
                .map_err(|err| Status::internal(format!("the disk: {err}")))?
                .len();
            let _ = tx.try_send(event(api::build_log::Event::Step(format!(
                "importing a {} MiB disk",
                bytes / burrow_common::disk::MIB
            ))));
            if let Some(agent) = agent {
                let _ = tx.try_send(event(api::build_log::Event::Step(
                    "installing the agent".into(),
                )));
                match environment.machine()?.1.os() {
                    burrow_vmm::GuestOs::Windows => {
                        let installed = crate::diskagent::install_windows(&image, agent).await?;
                        let mut lines = vec![format!(
                            "the agent runs as the burrow-guest service of {}",
                            installed.control_set
                        )];
                        if installed.was_installed {
                            lines.push("the disk ran the agent; its binary was replaced".into());
                        }
                        if !installed.has_network_driver {
                            lines.push(
                                "warning: Windows has no virtio network driver (netkvm); \
                                 sandboxes have no network until it is installed"
                                    .into(),
                            );
                        }
                        for line in lines {
                            let _ = tx.try_send(event(api::build_log::Event::Stdout(
                                format!("{line}\n").into_bytes(),
                            )));
                        }
                    }
                    burrow_vmm::GuestOs::Linux | burrow_vmm::GuestOs::MacOs => {
                        let scratch = staging.join("agent");
                        crate::diskagent::install(&image, agent, &scratch).await?;
                        let _ = tokio::fs::remove_dir_all(&scratch).await;
                    }
                }
            }
            let environment = match kernel {
                Some(kernel) => {
                    let root = crate::diskagent::root_partition(&image).await?;
                    let _ = tx.try_send(event(api::build_log::Event::Step(format!(
                        "booting kernel {} on {} partition {}",
                        kernel.name,
                        root.filesystem.as_str(),
                        root.partition.partuuid
                    ))));
                    crate::oci::ImageEnvironment {
                        kernel: kernel.name.clone(),
                        kernel_digest: super::link_kernel(&staging, kernel).await?,
                        root_partuuid: root.partition.partuuid,
                        root_fstype: root.filesystem.as_str().to_string(),
                        ..environment.clone()
                    }
                }

                None => environment.clone(),
            };
            let mut environment = environment;
            for (index, data) in source(request)?.data_disks.iter().enumerate() {
                let bytes = stage_data_disk(data_dir, &staging, index, data, puller, tx).await?;
                environment.data_disks[index].bytes = bytes;
            }
            let mut manifest = super::manifest_for(&staging, &environment, String::new()).await?;
            for index in 0..environment.data_disks.len() {
                let name = crate::datadisk::image(index);
                let digest = crate::blobs::hash_file(&staging.join(&name))
                    .await
                    .map_err(|err| Status::internal(format!("hashing {name}: {err}")))?;
                manifest.files.insert(name, digest.to_string());
            }
            let key = super::publish(data_dir, &staging, &manifest).await?;
            Ok::<_, Status>((key, manifest))
        }
        .await;
        if is_discarded {
            let _ = tokio::fs::remove_file(&from).await;
        }
        let (key, manifest) = match imported {
            Ok(imported) => imported,
            Err(err) => {
                let _ = tokio::fs::remove_dir_all(&staging).await;
                return Err(err);
            }
        };
        Ok(Built {
            name: request.name.clone(),
            key,
            manifest,
            parent: String::new(),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn disk(file: &str, os: &str) -> api::DiskSource {
            api::DiskSource {
                file: file.into(),
                guest_os: os.into(),
                ..Default::default()
            }
        }

        fn with(disk: api::DiskSource) -> api::BuildTemplateRequest {
            api::BuildTemplateRequest {
                name: "noble".into(),
                source: Some(Source::Disk(disk)),
                ..Default::default()
            }
        }

        fn request(file: &str) -> api::BuildTemplateRequest {
            api::BuildTemplateRequest {
                name: "win11".into(),
                is_tpm: true,
                ..with(disk(file, "windows"))
            }
        }

        /// A Linux disk records a disk template under Cloud Hypervisor, which
        /// Firecracker cannot boot, and a build names the OS it holds.
        #[test]
        fn a_linux_disk_records_a_disk_template() {
            let linux = with(disk("noble.raw", "linux"));
            let environment = plan(&linux, "cloud-hypervisor").unwrap();
            assert_eq!(
                (
                    environment.guest_os.as_str(),
                    environment.kind.as_str(),
                    environment.boot.as_str()
                ),
                ("linux", "disk", "kernel")
            );
            assert_eq!(
                environment.machine().unwrap(),
                (
                    burrow_vmm::Hypervisor::CloudHypervisor,
                    burrow_vmm::Guest::LINUX_DISK
                )
            );
            assert_eq!(
                plan(&linux, "").unwrap().machine().unwrap(),
                (
                    burrow_vmm::Hypervisor::Firecracker,
                    burrow_vmm::Guest::LINUX_DISK
                )
            );
            let firmware = with(api::DiskSource {
                boot: "firmware".into(),
                ..disk("noble.raw", "linux")
            });
            assert_eq!(
                plan(&firmware, "").unwrap().machine().unwrap(),
                (
                    burrow_vmm::Hypervisor::CloudHypervisor,
                    burrow_vmm::Guest::LINUX_DISK_FIRMWARE
                )
            );
            assert_eq!(
                plan(&firmware, "firecracker").unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
            let firmware_kernel = api::BuildTemplateRequest {
                kernel: "burrow-linux".into(),
                ..firmware.clone()
            };
            assert_eq!(
                plan(&firmware_kernel, "cloud-hypervisor")
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
            for (boot, os) in [("bios", "linux"), ("macos", "linux"), ("kernel", "windows")] {
                let unknown = with(api::DiskSource {
                    boot: boot.into(),
                    ..disk("noble.raw", os)
                });
                assert_eq!(
                    plan(&unknown, "cloud-hypervisor").unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "{os} by {boot}"
                );
            }
            for os in ["", "macos"] {
                assert_eq!(
                    plan(&with(disk("noble.raw", os)), "cloud-hypervisor")
                        .unwrap_err()
                        .code(),
                    tonic::Code::InvalidArgument
                );
            }
        }

        /// A Linux disk booted on the node's kernel has the agent delivered
        /// at each boot and recorded so, one booted by firmware has it
        /// installed, as a Windows disk has, and one that runs it already
        /// gets neither.
        #[test]
        fn the_agent_reaches_a_disk_unless_it_runs_one() {
            let linux = disk("noble.raw", "linux");
            assert_eq!(
                agent(burrow_vmm::Guest::LINUX_DISK, &linux),
                Agent::Delivered
            );
            assert_eq!(
                agent(burrow_vmm::Guest::LINUX_DISK_FIRMWARE, &linux),
                Agent::Installed
            );
            let windows = disk("win.raw", "windows");
            assert_eq!(
                agent(burrow_vmm::Guest::WINDOWS, &windows),
                Agent::Installed
            );
            let has_agent = |disk: &api::DiskSource| api::DiskSource {
                is_agent_installed: true,
                ..disk.clone()
            };
            for (guest, disk) in [
                (burrow_vmm::Guest::LINUX_DISK, &linux),
                (burrow_vmm::Guest::LINUX_DISK_FIRMWARE, &linux),
                (burrow_vmm::Guest::WINDOWS, &windows),
            ] {
                assert_eq!(agent(guest, &has_agent(disk)), Agent::Present);
            }
            assert!(plan(&with(linux.clone()), "").unwrap().is_agent_delivered);
            assert!(
                !plan(&with(has_agent(&linux)), "")
                    .unwrap()
                    .is_agent_delivered
            );
            let firmware = with(api::DiskSource {
                boot: "firmware".into(),
                ..disk("noble.raw", "linux")
            });
            assert!(
                !plan(&firmware, "cloud-hypervisor")
                    .unwrap()
                    .is_agent_delivered
            );
        }

        /// A file is named, never a path; a URL is https; a checksum is hex.
        #[test]
        fn a_disk_source_is_a_file_name_or_an_https_url() {
            for file in ["../win.raw", "/root/win.raw", "a/b", ".hidden"] {
                assert_eq!(
                    plan(&request(file), "cloud-hypervisor").unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "{file:?}"
                );
            }
            let url = |url: &str, sha256: &str| {
                with(api::DiskSource {
                    url: url.into(),
                    sha256: sha256.into(),
                    ..disk("", "linux")
                })
            };
            let sha = "a".repeat(64);
            assert!(plan(&url("https://cloud.debian.org/d.qcow2", &sha), "").is_ok());
            for (link, sha256) in [
                ("http://cloud.debian.org/d.qcow2", sha.as_str()),
                ("https://cloud.debian.org/a b.qcow2", ""),
                ("https://cloud.debian.org/d.qcow2", "nothex"),
                ("", ""),
            ] {
                assert_eq!(
                    plan(&url(link, sha256), "").unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "{link:?} {sha256:?}"
                );
            }
            let both = with(api::DiskSource {
                url: "https://cloud.debian.org/d.qcow2".into(),
                ..disk("d.raw", "linux")
            });
            assert_eq!(
                plan(&both, "").unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
            let mut with_steps = request("win.raw");
            with_steps.steps = vec![api::BuildStep { run: "ver".into() }];
            assert!(plan(&with_steps, "cloud-hypervisor").is_err());
            assert!(plan(&request("win.raw"), "firecracker").is_err());
        }

        /// A Windows disk records a Cloud Hypervisor image config with the
        /// TPM asked for.
        #[test]
        fn a_windows_disk_records_windows() {
            let windows = burrow_vmm::Hypervisor::CloudHypervisor
                .capabilities()
                .runs(burrow_vmm::Guest::WINDOWS);
            match plan(&request("win.raw"), "cloud-hypervisor") {
                Ok(environment) => {
                    assert!(windows);
                    assert_eq!(environment.guest_os, "windows");
                    assert_eq!(environment.hypervisor, "cloud-hypervisor");
                    assert!(environment.tpm);
                    assert_eq!(environment.cmd, ["cmd.exe"]);
                }
                Err(err) => {
                    assert!(!windows);
                    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
                }
            }
        }

        /// A display is recorded with the build at a resolution it may
        /// have, and a template without one is headless.
        #[test]
        fn a_disk_build_records_its_display() {
            if !burrow_vmm::Hypervisor::CloudHypervisor
                .capabilities()
                .runs(burrow_vmm::Guest::WINDOWS)
            {
                return;
            }
            assert_eq!(
                plan(&request("win.raw"), "cloud-hypervisor")
                    .unwrap()
                    .display,
                None
            );
            let mut with_display = request("win.raw");
            with_display.display = Some(burrow_proto::common::v1::Display {
                width: 1280,
                height: 800,
            });
            assert_eq!(
                plan(&with_display, "cloud-hypervisor").unwrap().display,
                Some(crate::oci::Display {
                    width: 1280,
                    height: 800
                })
            );
            with_display.display = Some(burrow_proto::common::v1::Display {
                width: 8000,
                height: 800,
            });
            assert_eq!(
                plan(&with_display, "cloud-hypervisor").unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }

        /// A disk is one of a file, a url, an image and an upload, and an
        /// upload is named as ImportDisk names it.
        #[test]
        fn a_disk_source_names_one_disk() {
            let linux = |disk: api::DiskSource| {
                plan(
                    &with(api::DiskSource {
                        guest_os: "linux".into(),
                        ..disk
                    }),
                    "",
                )
                .map(drop)
                .map_err(|err| err.code())
            };
            let upload = uuid::Uuid::new_v4().to_string();
            for disk in [
                api::DiskSource {
                    image: "quay.io/containerdisks/fedora:40".into(),
                    ..Default::default()
                },
                api::DiskSource {
                    upload: upload.clone(),
                    ..Default::default()
                },
            ] {
                assert_eq!(linux(disk), Ok(()));
            }
            for disk in [
                api::DiskSource {
                    upload: "../../etc/passwd".into(),
                    ..Default::default()
                },
                api::DiskSource {
                    image: "quay.io/containerdisks/fedora:40".into(),
                    upload,
                    ..Default::default()
                },
                api::DiskSource {
                    image: "quay.io/containerdisks/fedora:40".into(),
                    file: "noble.raw".into(),
                    ..Default::default()
                },
            ] {
                assert_eq!(
                    linux(disk.clone()),
                    Err(tonic::Code::InvalidArgument),
                    "{disk:?}"
                );
            }
        }

        fn layer(path: &Path, entries: &[(&str, Option<&[u8]>)]) {
            let file = std::fs::File::create(path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            for (name, data) in entries {
                let mut header = tar::Header::new_gnu();
                match data {
                    Some(data) => {
                        header.set_entry_type(tar::EntryType::Regular);
                        header.set_size(data.len() as u64);
                        header.set_mode(0o644);
                        header.set_cksum();
                        tar.append_data(&mut header, name, *data).unwrap();
                    }
                    None => {
                        header.set_entry_type(tar::EntryType::Directory);
                        header.set_size(0);
                        header.set_mode(0o755);
                        header.set_cksum();
                        tar.append_data(&mut header, name, std::io::empty())
                            .unwrap();
                    }
                }
            }
            tar.into_inner().unwrap().finish().unwrap();
        }

        /// The disk is the one file under /disk the layers leave, as a
        /// KubeVirt containerDisk holds it; a later layer's copy or
        /// deletion wins, and two disks are refused.
        #[test]
        fn a_container_disk_is_the_one_file_under_disk() {
            let dir = tempfile::tempdir().unwrap();
            let (base, top, dest) = (
                dir.path().join("base.tar.gz"),
                dir.path().join("top.tar.gz"),
                dir.path().join("disk"),
            );
            layer(
                &base,
                &[
                    ("disk/", None),
                    ("disk/old.qcow2", Some(b"old")),
                    ("etc/hostname", Some(b"x")),
                ],
            );
            layer(&top, &[("./disk/fedora.qcow2", Some(b"new"))]);
            assert_eq!(
                disk_in_layers(std::slice::from_ref(&base), &dest)
                    .unwrap()
                    .as_deref(),
                Some("old.qcow2")
            );
            assert_eq!(std::fs::read(&dest).unwrap(), b"old");
            assert_eq!(
                disk_in_layers(&[base.clone(), top.clone()], &dest)
                    .unwrap()
                    .as_deref(),
                Some("fedora.qcow2")
            );
            assert_eq!(std::fs::read(&dest).unwrap(), b"new");
            layer(&top, &[("disk/.wh.old.qcow2", Some(b""))]);
            assert_eq!(
                disk_in_layers(&[base.clone(), top.clone()], &dest).unwrap(),
                None
            );
            layer(
                &top,
                &[("disk/a.img", Some(b"a")), ("disk/b.img", Some(b"b"))],
            );
            let err = disk_in_layers(&[base, top], &dest).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        }

        fn chunk(offset: u64, data: &[u8]) -> Result<api::ImportDiskInput, Status> {
            Ok(api::ImportDiskInput {
                input: Some(api::import_disk_input::Input::Chunk(api::ImportDiskChunk {
                    offset,
                    data: data.to_vec(),
                })),
            })
        }

        fn end(size_bytes: u64) -> Result<api::ImportDiskInput, Status> {
            Ok(api::ImportDiskInput {
                input: Some(api::import_disk_input::Input::End(api::ImportDiskEnd {
                    size_bytes,
                })),
            })
        }

        /// An import writes its chunks where they go and its size last, and
        /// a build reads it once and removes it. One cut short leaves
        /// nothing.
        #[tokio::test]
        async fn an_upload_is_written_sparse_and_read_once() {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join(UPLOADS_DIR);
            std::fs::create_dir_all(&dir).unwrap();
            let mut inbound = tokio_stream::iter(vec![
                chunk(4096, &[7; 512]),
                chunk(0, &[1; 512]),
                end(1 << 20),
            ]);
            let name = write_upload(&dir, &mut inbound).await.unwrap();
            let written = std::fs::read(dir.join(format!("{name}.raw"))).unwrap();
            let mut want = vec![0u8; 1 << 20];
            want[..512].fill(1);
            want[4096..4608].fill(7);
            assert_eq!(written, want);

            for inputs in [
                vec![chunk(0, &[1; 512])],
                vec![chunk(0, &[1; 1024]), end(512)],
                vec![end(512), chunk(0, &[1; 512])],
                vec![chunk(0, &[1; 512]), Err(Status::cancelled("gone"))],
            ] {
                let mut inbound = tokio_stream::iter(inputs);
                assert!(write_upload(&dir, &mut inbound).await.is_err());
            }
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

            let (tx, _rx) = tokio::sync::mpsc::channel(64);
            let source = api::DiskSource {
                upload: name.clone(),
                ..disk("", "windows")
            };
            let fetched = fetch(root.path(), &source, None, &tx).await.unwrap();
            assert!(fetched.is_discarded);
            let built = stage(
                root.path(),
                &with(api::DiskSource {
                    upload: name.clone(),
                    ..disk("", "windows")
                }),
                &windows_environment(),
                None,
                None,
                None,
                &tx,
            )
            .await
            .unwrap();
            assert_eq!(
                std::fs::read(
                    super::super::builds_dir(root.path())
                        .join(&built.key)
                        .join(crate::rootdisk::IMAGE)
                )
                .unwrap(),
                want
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            let err = fetch(root.path(), &source, None, &tx).await.err().unwrap();
            assert_eq!(err.code(), tonic::Code::NotFound);
        }

        /// A qcow2 file in the imports directory takes its backing files
        /// from there by file name, and a download takes none.
        #[test]
        fn backing_files_are_taken_from_the_imports_directory_by_name() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("base.qcow2"), b"").unwrap();
            let backing = |name: &str| burrow_qcow2::Backing {
                name: name.into(),
                format: None,
            };
            assert_eq!(
                backing_in(
                    Some(dir.path()),
                    &backing("/var/lib/libvirt/images/base.qcow2")
                )
                .unwrap(),
                dir.path().join("base.qcow2")
            );
            for name in ["missing.qcow2", "/", ".."] {
                assert!(
                    backing_in(Some(dir.path()), &backing(name)).is_err(),
                    "{name}"
                );
            }
            assert!(backing_in(None, &backing("base.qcow2")).is_err());
        }

        fn windows_environment() -> crate::oci::ImageEnvironment {
            crate::oci::ImageEnvironment {
                cmd: vec!["cmd.exe".into()],
                hypervisor: "cloud-hypervisor".into(),
                guest_os: "windows".into(),
                tpm: true,
                ..Default::default()
            }
        }

        /// A disk built from a file is uploaded like any build, and another
        /// node fetches it whole with the config it was built with.
        #[tokio::test]
        async fn a_disk_build_is_uploaded_and_fetched() {
            let root = tempfile::tempdir().unwrap();
            let (a, b) = (root.path().join("a"), root.path().join("b"));
            std::fs::create_dir_all(a.join(IMPORTS_DIR)).unwrap();
            let disk: Vec<u8> = (0..3 * 1024 * 1024u32).map(|n| (n % 251) as u8).collect();
            std::fs::write(a.join(IMPORTS_DIR).join("win.raw"), &disk).unwrap();
            let (tx, _rx) = tokio::sync::mpsc::channel(64);
            let built = stage(
                &a,
                &request("win.raw"),
                &windows_environment(),
                None,
                None,
                None,
                &tx,
            )
            .await
            .unwrap();
            let (store, _, objects) = crate::objstore::fake::controlled().await;
            crate::buildstore::upload(&store, &a, &built.key, "")
                .await
                .unwrap();
            assert_eq!(
                objects.lock().unwrap().keys("images/"),
                [crate::rootdisk::remote_index_key(
                    &built.manifest.rootfs.digest
                )]
            );
            assert!(
                crate::buildstore::fetch(&store, &b, &built.key, |_| Ok(()))
                    .await
                    .unwrap()
            );
            let fetched = super::super::builds_dir(&b).join(&built.key);
            assert_eq!(
                std::fs::read(fetched.join(crate::rootdisk::IMAGE)).unwrap(),
                disk
            );
            let config = crate::oci::image_environment(&b, &built.key).await;
            assert_eq!(config.guest_os, "windows");
            assert!(config.tpm);
            // The source is left where it was.
            assert!(a.join(IMPORTS_DIR).join("win.raw").exists());
        }

        /// Data disks are recorded in order under their serials, `data<N>`
        /// where none is given, and each names one disk, or a size, with a
        /// serial of its own.
        #[test]
        fn data_disks_are_planned_in_order_under_their_serials() {
            let data = |serial: &str, file: &str, size_mib: u32| api::DataDiskSource {
                serial: serial.into(),
                file: file.into(),
                size_mib,
                ..Default::default()
            };
            let with_data = |disks: Vec<api::DataDiskSource>| {
                plan(
                    &with(api::DiskSource {
                        data_disks: disks,
                        ..disk("noble.raw", "linux")
                    }),
                    "",
                )
            };
            let planned = with_data(vec![data("db", "", 1024), data("", "logs.raw", 0)]).unwrap();
            assert_eq!(
                planned
                    .data_disks
                    .iter()
                    .map(|disk| disk.serial.as_str())
                    .collect::<Vec<_>>(),
                ["db", "data2"]
            );
            for disks in [
                vec![data("db", "a.raw", 1024)],
                vec![data("", "", 0)],
                vec![data("rootfs", "a.raw", 0)],
                vec![data("Db", "a.raw", 0)],
                vec![data("db", "a.raw", 0), data("db", "b.raw", 0)],
                vec![data("data2", "a.raw", 0), data("", "b.raw", 0)],
                vec![data("", "../a.raw", 0)],
                (0..9).map(|_| data("", "", 1)).collect(),
            ] {
                assert_eq!(
                    with_data(disks.clone()).unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "{disks:?}"
                );
            }
        }

        /// Each data disk is a file of the build beside its root image,
        /// named in its manifest as its other files are, and recorded with
        /// its size; an empty one is a sparse file of the size asked for.
        #[tokio::test]
        async fn data_disks_are_kept_with_the_build() {
            let root = tempfile::tempdir().unwrap();
            let imports = root.path().join(IMPORTS_DIR);
            std::fs::create_dir_all(&imports).unwrap();
            std::fs::write(imports.join("win.raw"), [1u8; 4096]).unwrap();
            let data: Vec<u8> = (0..2 << 20).map(|n: u32| (n % 7) as u8).collect();
            std::fs::write(imports.join("data.raw"), &data).unwrap();
            let request = api::BuildTemplateRequest {
                source: Some(Source::Disk(api::DiskSource {
                    data_disks: vec![
                        api::DataDiskSource {
                            serial: "db".into(),
                            file: "data.raw".into(),
                            ..Default::default()
                        },
                        api::DataDiskSource {
                            size_mib: 4,
                            ..Default::default()
                        },
                    ],
                    ..disk("win.raw", "windows")
                })),
                ..request("win.raw")
            };
            let environment = crate::oci::ImageEnvironment {
                data_disks: data_disks(source(&request).unwrap()).unwrap(),
                ..windows_environment()
            };
            let (tx, _rx) = tokio::sync::mpsc::channel(64);
            let built = stage(root.path(), &request, &environment, None, None, None, &tx)
                .await
                .unwrap();
            let dir = super::super::builds_dir(root.path()).join(&built.key);
            assert_eq!(std::fs::read(dir.join("data1.raw")).unwrap(), data);
            assert_eq!(
                std::fs::metadata(dir.join("data2.raw")).unwrap().len(),
                4 << 20
            );
            assert_eq!(crate::datadisk::images_in(&dir), 2);
            assert_eq!(
                built.manifest.files.keys().collect::<Vec<_>>(),
                ["data1.raw", "data2.raw"]
            );
            let recorded = crate::oci::image_environment(root.path(), &built.key).await;
            assert_eq!(
                recorded.data_disks,
                [
                    crate::datadisk::DataDisk {
                        serial: "db".into(),
                        bytes: 2 << 20
                    },
                    crate::datadisk::DataDisk {
                        serial: "data2".into(),
                        bytes: 4 << 20
                    },
                ]
            );
            assert!(imports.join("data.raw").exists());
        }

        /// A file whose checksum is not the one named is refused before
        /// anything is staged, and one that is neither qcow2 nor whole
        /// sectors is refused.
        #[tokio::test]
        async fn a_disk_is_checked_against_its_checksum_and_its_format() {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join(IMPORTS_DIR)).unwrap();
            std::fs::write(root.path().join(IMPORTS_DIR).join("win.raw"), [0u8; 1024]).unwrap();
            std::fs::write(root.path().join(IMPORTS_DIR).join("odd.raw"), [1u8; 1000]).unwrap();
            let (tx, _rx) = tokio::sync::mpsc::channel(64);
            let wrong = api::BuildTemplateRequest {
                source: Some(Source::Disk(api::DiskSource {
                    sha256: "0".repeat(64),
                    ..disk("win.raw", "windows")
                })),
                ..request("win.raw")
            };
            let err = stage(
                root.path(),
                &wrong,
                &windows_environment(),
                None,
                None,
                None,
                &tx,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.code(), tonic::Code::DataLoss, "{err}");
            let err = stage(
                root.path(),
                &request("odd.raw"),
                &windows_environment(),
                None,
                None,
                None,
                &tx,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
            let err = stage(
                root.path(),
                &request("gone.raw"),
                &windows_environment(),
                None,
                None,
                None,
                &tx,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.code(), tonic::Code::NotFound, "{err}");
        }
    }
}
/// Runs a build and streams its logs.
///
/// Spawned as a task by the caller; every exit path removes the build sandbox,
/// including failures, so a broken build leaves nothing running.
#[allow(clippy::too_many_arguments)]
pub async fn build(
    manager: SandboxManager,
    data_dir: PathBuf,
    node_id: String,
    request: api::BuildTemplateRequest,
    guest_binary: PathBuf,
    credentials: crate::oci::auth::Store,
    insecure: Vec<String>,
    tx: LogTx,
) {
    let built = match request.source.as_ref() {
        None => Err(Status::invalid_argument(
            "a build names its source: image, disk, template, ipsw or windows",
        )),
        Some(Source::Windows(_)) => {
            crate::winbuild::build(&manager, &data_dir, &request, &tx).await
        }
        Some(Source::Disk(_)) => {
            let puller = from_disk::Puller {
                manager: &manager,
                credentials: &credentials,
                insecure: &insecure,
            };
            from_disk::import(&puller, &data_dir, &request, &guest_binary, &tx).await
        }
        // A macOS template is a whole installed machine, not a rootfs, and is
        // neither captured nor warmed like one.
        Some(Source::Ipsw(_) | Source::Template(_) | Source::Image(_)) => {
            let planned = async {
                if let Some(Source::Template(template)) = &request.source {
                    manager.ensure_build(&key_of(&template.name)?).await?;
                }
                crate::macnode::plan(&data_dir, &request).await
            };
            match planned.await {
                Ok(Some(plan)) => {
                    crate::macnode::build(&manager, &data_dir, &node_id, plan, &guest_binary, &tx)
                        .await
                }
                Ok(None) => {
                    run_build(
                        &manager,
                        &data_dir,
                        &node_id,
                        &request,
                        &guest_binary,
                        &credentials,
                        &insecure,
                        &tx,
                    )
                    .await
                }
                Err(status) => Err(status),
            }
        }
    };
    let built = match built {
        Ok(built) => built,
        Err(status) => {
            let _ = tx.send(Err(status)).await;
            return;
        }
    };
    let reported = async {
        let store = manager.object_store()?;
        report(store, &data_dir, &built, api::build_log::Event::Done, &tx).await
    };
    if let Err(status) = reported.await {
        let _ = tx.send(Err(status)).await;
        return;
    }
    // Whoever just built a template is about to create from it, and a build
    // with no snapshot cold-boots.
    if !burrow_vmm::GuestOs::from_record(&built.manifest.guest_os)
        .is_some_and(burrow_vmm::GuestOs::is_machine)
    {
        manager.warm_template(&built.key);
    }
}

/// Uploads a build, then reports it as `event`: the orchestrator records
/// and tags what a node reports, so nothing is reported that the object
/// store does not hold.
async fn report(
    store: &crate::objstore::ObjectStore,
    data_dir: &Path,
    built: &Built,
    event: fn(api::BuildDone) -> api::build_log::Event,
    tx: &LogTx,
) -> Result<(), Status> {
    crate::buildstore::upload(store, data_dir, &built.key, &built.parent).await?;
    let _ = tx.send(self::event(event(built.done()))).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_build(
    manager: &SandboxManager,
    data_dir: &Path,
    node_id: &str,
    request: &api::BuildTemplateRequest,
    guest_binary: &Path,
    credentials: &crate::oci::auth::Store,
    insecure: &[String],
    tx: &LogTx,
) -> Result<Built, Status> {
    let (image, base_ref) = match &request.source {
        Some(Source::Image(image)) => (image.refs.as_slice(), ""),
        Some(Source::Template(template)) => (&[][..], template.name.as_str()),
        Some(Source::Disk(_) | Source::Ipsw(_) | Source::Windows(_)) | None => {
            return Err(Status::invalid_argument(
                "steps run on an image or template source",
            ));
        }
    };
    if image.len() > 1 {
        if !request.steps.is_empty() {
            return Err(Status::invalid_argument(
                "a Kit set takes no steps; the Kits are the whole image",
            ));
        }
        if request.display.is_some() {
            return Err(Status::invalid_argument("a Kit template has no display"));
        }
        let hypervisor = chosen_hypervisor(manager, &request.hypervisor, "")?;
        let kernel = chosen_kernel(manager, &hypervisor, &request.kernel, false)?;
        let (name, key, manifest) = from_image::import_kit(
            manager,
            data_dir,
            &request.name,
            image,
            request.is_systemd,
            request.is_host_cpu,
            &hypervisor,
            &kernel,
            guest_binary,
            credentials,
            insecure,
            tx,
        )
        .await?;
        return Ok(Built {
            name,
            key,
            manifest,
            parent: String::new(),
        });
    }
    let name = request.name.clone();
    burrow_common::build::validate_name(&name).map_err(Status::invalid_argument)?;

    // An OCI base has to be converted into a build before anything can be
    // run in it. With no steps that is the whole build; with steps, the
    // converted image is the base they run on, kept as an untagged build.
    let (base_key, base_manifest, hypervisor, kernel, display) = if let [image] = image {
        let hypervisor = chosen_hypervisor(manager, &request.hypervisor, "")?;
        let display = checked_display(request.display.as_ref(), &hypervisor)?;
        let kernel = chosen_kernel(manager, &hypervisor, &request.kernel, display.is_some())?;
        let (key, manifest) = from_image::import(
            manager,
            data_dir,
            image,
            request.is_systemd,
            request.is_host_cpu,
            &hypervisor,
            display,
            &kernel,
            guest_binary,
            credentials,
            insecure,
            tx,
        )
        .await?;
        let base = Built {
            name: name.clone(),
            key,
            manifest,
            parent: String::new(),
        };
        if request.steps.is_empty() {
            return Ok(base);
        }
        report(
            manager.object_store()?,
            data_dir,
            &base,
            api::build_log::Event::Layer,
            tx,
        )
        .await?;
        (base.key, base.manifest, hypervisor, kernel, display)
    } else {
        if base_ref.is_empty() {
            return Err(Status::invalid_argument(
                "a template source names the build it starts from",
            ));
        }
        let key = key_of(base_ref)?;
        let manifest = read_manifest(data_dir, &key)
            .await
            .ok_or_else(|| Status::not_found(format!("no base build {base_ref}")))?;
        let base = crate::oci::image_environment(data_dir, &key).await;
        match base.machine()?.1.kind() {
            burrow_vmm::TemplateKind::Image => {}
            burrow_vmm::TemplateKind::Disk => {
                return Err(Status::failed_precondition(format!(
                    "{base_ref} is a disk template, which a build cannot run steps on; change the \
                     disk and build from it again"
                )));
            }
        }
        let hypervisor = chosen_hypervisor(manager, &request.hypervisor, &base.hypervisor)?;
        let display = match &request.display {
            Some(display) => Some(*display),
            None => base.display.map(crate::oci::Display::to_proto),
        };
        let display = checked_display(display.as_ref(), &hypervisor)?;
        let is_same_machine = crate::oci::ImageEnvironment {
            hypervisor: hypervisor.clone(),
            ..Default::default()
        }
        .machine()
        .ok()
            == base.machine().ok();
        // A build on a base keeps the base's kernel, the file itself, unless
        // it names another, moves to a hypervisor the base's may not boot or
        // adds a display the base's may not drive.
        let is_kernel_kept = request.kernel.is_empty()
            && is_same_machine
            && !base.kernel.is_empty()
            && (display.is_none() || base.display.is_some());
        let kernel = match is_kernel_kept {
            true => KernelSource {
                name: base.kernel.clone(),
                path: builds_dir(data_dir).join(&key).join(crate::boot::KERNEL),
            },
            false => chosen_kernel(manager, &hypervisor, &request.kernel, display.is_some())?,
        };
        (key, manifest, hypervisor, kernel, display)
    };

    let _base = manager.use_build(&base_key).await?;
    // Steps run on a systemd base, under its systemd, and the image they make
    // keeps it, with the base's boot options.
    let base = crate::oci::image_environment(data_dir, &base_key).await;
    let systemd = (request.is_systemd || base.systemd).then_some(base.systemd_boot);
    let config = crate::oci::ImageEnvironment {
        systemd: systemd.is_some(),
        systemd_boot: systemd.unwrap_or_default(),
        host_cpu: request.is_host_cpu || base.host_cpu,
        hypervisor: hypervisor.to_string(),
        kernel: kernel.name.clone(),
        kernel_digest: crate::kernels::digest(&kernel.path)
            .await
            .map_err(|err| Status::failed_precondition(format!("kernel {}: {err}", kernel.name)))?,
        display,
        ..Default::default()
    };
    let config_key = serde_json::to_string(&config)
        .map_err(|err| Status::internal(format!("image config: {err}")))?;
    let commands: Vec<String> = request
        .steps
        .iter()
        .map(|step| step.run.trim().to_string())
        .filter(|run| !run.is_empty())
        .collect();

    if commands.is_empty() {
        let (key, manifest) = rebase(data_dir, &base_key, &base_manifest, &config, &kernel).await?;
        return Ok(Built {
            name,
            key,
            manifest,
            parent: base_key,
        });
    }

    // Each step's result is a build keyed by the build it ran on and the
    // step, so a rebuild resumes from the longest chain this node has.
    let (mut current, mut parent, mut cached) = (base_key.clone(), String::new(), 0);
    for run in &commands {
        match layers::lookup(data_dir, &layers::key(&current, run, &config_key)).await {
            Some(next) => {
                parent = std::mem::replace(&mut current, next);
                cached += 1;
            }
            None => break,
        }
    }
    if cached > 0 {
        let _ = tx
            .send(event(api::build_log::Event::Step(format!(
                "reusing {cached} cached step(s)"
            ))))
            .await;
        tracing::info!(
            template = name,
            cached_steps = cached,
            total = commands.len(),
            "resuming a build from cached steps"
        );
    }
    if cached == commands.len() {
        let manifest = read_manifest(data_dir, &current)
            .await
            .ok_or_else(|| Status::internal(format!("cached build {current} is gone")))?;
        return Ok(Built {
            name,
            key: current,
            manifest,
            parent,
        });
    }

    let base_disk = builds_dir(data_dir)
        .join(&current)
        .join(crate::rootdisk::IMAGE);
    let base_bytes = tokio::task::spawn_blocking({
        let (base_disk, builds) = (base_disk, builds_dir(data_dir));
        move || {
            use std::os::unix::fs::MetadataExt as _;
            match crate::rootdisk::is_clone_shared(&base_disk, &builds) {
                true => 0,
                false => std::fs::metadata(&base_disk).map_or(0, |meta| meta.blocks() * 512),
            }
        }
    })
    .await
    .unwrap_or(0);
    manager
        .make_disk_room(
            &format!("building {name}"),
            base_bytes + manager.warm_need(),
            &[],
        )
        .await?;

    let network = build_network(&request.allow_domains);
    let build_id = format!(
        "{BUILD_SANDBOX_PREFIX}{}",
        burrow_common::SandboxId::generate()
    );
    let policy = common::Policy {
        resources: Some(common::ResourcePolicy {
            vcpus: request.build_vcpus.max(1),
            mem_mib: if request.build_mem_mib == 0 {
                1024
            } else {
                request.build_mem_mib
            },
            // The build's disk is the image it makes: its base's plus room
            // for the steps, unless the build names a size.
            disk_mib: request.disk_mib,
            ..Default::default()
        }),
        network: Some(network),
        ..Default::default()
    };

    manager
        .create_seeded(
            build_id.clone(),
            current.clone(),
            policy,
            Default::default(),
            node_id.to_string(),
            None,
            // A build sandbox is internal and short-lived; naming it would
            // spend a name from a namespace the caller owns.
            String::new(),
            String::new(),
            String::new(),
            "",
        )
        .await?;

    // From here on the sandbox exists and must be cleaned up on every path.
    let step = Step {
        manager,
        data_dir,
        build_id: &build_id,
        tx,
        name: &name,
        config: &config,
        config_key: &config_key,
        kernel: &kernel,
        agent: &base_manifest.agent,
    };
    let outcome = step.run_all(&commands[cached..], current, parent).await;
    if let Err(err) = manager.delete(&build_id).await {
        tracing::warn!(build = build_id, %err, "could not remove build sandbox");
    }
    outcome
}

/// The build `base` with `config`, for a build with no steps: the same disk,
/// linked rather than copied or hashed again.
async fn rebase(
    data_dir: &Path,
    base_key: &str,
    base: &burrow_common::build::Manifest,
    config: &crate::oci::ImageEnvironment,
    kernel: &KernelSource,
) -> Result<(String, burrow_common::build::Manifest), Status> {
    let staging = staging_dir(data_dir, "build").await?;
    let made = async {
        let source = builds_dir(data_dir).join(base_key).join(&base.rootfs.file);
        let dest = staging.join(&base.rootfs.file);
        if tokio::fs::hard_link(&source, &dest).await.is_err() {
            crate::rootdisk::clone(&source, &dest)
                .await
                .map_err(|err| Status::internal(format!("linking the base's disk: {err}")))?;
        }
        link_kernel(&staging, kernel).await?;
        let manifest = burrow_common::build::Manifest {
            kernel: config.kernel_digest.clone(),
            config: serde_json::to_value(config)
                .map_err(|err| Status::internal(format!("image config: {err}")))?,
            hypervisor: config.hypervisor.clone(),
            guest_os: config.guest_os.clone(),
            ..base.clone()
        };
        let key = publish(data_dir, &staging, &manifest).await?;
        Ok((key, manifest))
    }
    .await;
    if made.is_err() {
        let _ = tokio::fs::remove_dir_all(&staging).await;
    }
    made
}

/// What every step of one build shares.
struct Step<'a> {
    manager: &'a SandboxManager,
    data_dir: &'a Path,
    build_id: &'a str,
    tx: &'a LogTx,
    name: &'a str,
    config: &'a crate::oci::ImageEnvironment,
    config_key: &'a str,
    kernel: &'a KernelSource,
    agent: &'a str,
}

impl Step<'_> {
    /// Runs `commands` in the build sandbox, keeping each one's result as a
    /// build, and returns the last.
    async fn run_all(
        &self,
        commands: &[String],
        mut current: String,
        mut parent: String,
    ) -> Result<Built, Status> {
        let mut manifest = None;
        for (index, run) in commands.iter().enumerate() {
            let _ = self
                .tx
                .send(event(api::build_log::Event::Step(run.clone())))
                .await;
            let exit = exec_streaming(self.manager, self.build_id, run, self.tx).await?;
            if exit != 0 {
                return Err(Status::failed_precondition(format!(
                    "build step failed with exit {exit}: {run}"
                )));
            }
            let is_last = index + 1 == commands.len();
            if is_last {
                let _ = self
                    .tx
                    .send(event(api::build_log::Event::Step(
                        "capturing the root disk".into(),
                    )))
                    .await;
            }
            let (key, captured) = self.capture().await?;
            if let Err(err) = layers::record(
                self.data_dir,
                &layers::key(&current, run, self.config_key),
                &key,
            )
            .await
            {
                // A build that succeeded must not fail because caching did;
                // the cost is a slower rebuild, not a wrong image.
                tracing::warn!(build = self.build_id, %err, "could not cache a build step");
            }
            if !is_last {
                let layer = Built {
                    name: self.name.to_string(),
                    key: key.clone(),
                    manifest: captured.clone(),
                    parent: current.clone(),
                };
                report(
                    self.manager.object_store()?,
                    self.data_dir,
                    &layer,
                    api::build_log::Event::Layer,
                    self.tx,
                )
                .await?;
            }
            parent = std::mem::replace(&mut current, key);
            manifest = Some(captured);
        }
        Ok(Built {
            name: self.name.to_string(),
            key: current,
            manifest: manifest.ok_or_else(|| Status::internal("a build with no steps to run"))?,
            parent,
        })
    }

    /// Publishes the build sandbox's root disk as a build.
    async fn capture(&self) -> Result<(String, burrow_common::build::Manifest), Status> {
        let staging = staging_dir(self.data_dir, "build").await?;
        let made = async {
            // Trimmed first, so what the steps deleted is holes in the image
            // rather than blocks every disk cloned from it carries.
            if let Err(err) = root_disk(self.manager, self.build_id, RootDiskOp::Trim).await {
                tracing::debug!(build = self.build_id, %err, "could not trim the build disk");
            }
            capture_disk(
                self.manager,
                self.build_id,
                &staging.join(crate::rootdisk::IMAGE),
            )
            .await?;
            link_kernel(&staging, self.kernel).await?;
            let manifest = manifest_for(&staging, self.config, self.agent.to_string()).await?;
            let key = publish(self.data_dir, &staging, &manifest).await?;
            Ok((key, manifest))
        }
        .await;
        if made.is_err() {
            let _ = tokio::fs::remove_dir_all(&staging).await;
        }
        made
    }
}

/// A build sandbox's egress. Builds fetch packages, so they need it. An
/// explicit domain list narrows it; an empty one means the caller accepts
/// unrestricted access for the duration of the build.
pub(crate) fn build_network(allow_domains: &[String]) -> common::NetworkPolicy {
    if allow_domains.is_empty() {
        common::NetworkPolicy {
            mode: common::NetworkMode::Open as i32,
            ..Default::default()
        }
    } else {
        common::NetworkPolicy {
            mode: common::NetworkMode::Allowlist as i32,
            allow_domains: allow_domains.to_vec(),
            ..Default::default()
        }
    }
}

use burrow_proto::guest::v1::root_disk_request::Op as RootDiskOp;

/// Asks the build sandbox's agent to act on its root filesystem.
async fn root_disk(manager: &SandboxManager, build_id: &str, op: RootDiskOp) -> Result<(), Status> {
    let sandbox = manager.get(build_id).await?;
    let mut agent = sandbox.agent().await?;
    agent
        .root_disk(burrow_proto::guest::v1::RootDiskRequest {
            op: op as i32,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Clones the build sandbox's root disk to `dest` with the guest's
/// filesystem frozen: flushed, clean and still, as a disk used without the
/// guest's memory has to be. The guest is thawed whatever happens.
async fn capture_disk(manager: &SandboxManager, build_id: &str, dest: &Path) -> Result<(), Status> {
    let disk = manager.get(build_id).await?.disk_path();
    root_disk(manager, build_id, RootDiskOp::Freeze).await?;
    let cloned = crate::rootdisk::clone(&disk, dest).await;
    let thawed = root_disk(manager, build_id, RootDiskOp::Thaw).await;
    cloned.map_err(|err| Status::internal(format!("capturing the build disk: {err}")))?;
    thawed?;
    crate::fsync::file(dest)
        .await
        .map_err(|err| Status::internal(format!("syncing the captured disk: {err}")))
}

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

pub async fn run(program: &str, args: &[&str]) -> Result<(), Status> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|err| Status::internal(format!("{program}: {err}")))?;
    if !output.status.success() {
        return Err(Status::internal(format!(
            "{program} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Runs one command in the build sandbox, forwarding its output to the caller.
pub(crate) async fn exec_streaming(
    manager: &SandboxManager,
    sandbox_id: &str,
    command: &str,
    tx: &LogTx,
) -> Result<i32, Status> {
    use burrow_proto::guest::v1 as guestpb;
    use tokio_stream::StreamExt;

    let sandbox = manager.get(sandbox_id).await?;
    let mut agent = sandbox.agent().await?;

    let start = guestpb::ExecInput {
        input: Some(guestpb::exec_input::Input::Start(guestpb::ExecStart {
            cmd: vec!["/bin/sh".into(), "-c".into(), command.to_string()],
            env: Default::default(),
            cwd: String::new(),
            is_pty: false,
            rows: 0,
            cols: 0,
            // The node's own housekeeping, which is root's.
            user: String::new(),
            is_env_cleared: false,
            log_max_bytes: 0,
            log_max_files: 0,
        })),
    };

    let mut stream = agent
        .exec(tokio_stream::iter(vec![start]))
        .await?
        .into_inner();

    let mut exit = 0;
    while let Some(msg) = stream.next().await {
        match msg?.output {
            Some(guestpb::exec_output::Output::Stdout(b)) => {
                let _ = tx.send(event(api::build_log::Event::Stdout(b))).await;
            }
            Some(guestpb::exec_output::Output::Stderr(b)) => {
                let _ = tx.send(event(api::build_log::Event::Stderr(b))).await;
            }
            Some(guestpb::exec_output::Output::ExitCode(code)) => exit = code,
            // A build step is watched to completion here; there is nothing to
            // come back to it for.
            Some(guestpb::exec_output::Output::CommandId(_))
            | Some(guestpb::exec_output::Output::ExitSignal(_))
            | Some(guestpb::exec_output::Output::LostBytes(_))
            | None => {}
        }
    }
    Ok(exit)
}

/// Caching build steps, so a rebuild only re-runs what changed.
///
/// Each step's result is a build of its own, keyed by the build the step ran
/// on, the step and the config the build is made with. Changing step three
/// leaves the builds of steps one and two in place and runs everything after,
/// as a Dockerfile would. The index maps a key to the build's digest, and an
/// entry is only used while this node still holds that build.
pub mod layers {
    use std::path::{Path, PathBuf};

    use sha2::{Digest as _, Sha256};

    /// Bumped when the meaning of a key changes.
    const KEY_VERSION: &str = "burrow-layer-v3";

    fn index_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("layers")
    }

    /// The key for running `step` on the build `parent` with `config`.
    pub fn key(parent: &str, step: &str, config: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(KEY_VERSION.as_bytes());
        for part in [parent, step, config] {
            // Length-prefixed so no two splits of the same bytes collide.
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part.as_bytes());
        }
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The build cached for `key`, if this node still holds it.
    pub async fn lookup(data_dir: &Path, key: &str) -> Option<String> {
        let recorded = tokio::fs::read_to_string(index_dir(data_dir).join(key))
            .await
            .ok()?;
        let build = super::key_of(recorded.trim()).ok()?;
        super::read_manifest(data_dir, &build).await.map(|_| build)
    }

    /// Records the build `build` as the result of `key`.
    pub async fn record(data_dir: &Path, key: &str, build: &str) -> std::io::Result<()> {
        let index = index_dir(data_dir);
        tokio::fs::create_dir_all(&index).await?;
        // Written via a temporary and renamed: a half-written index entry
        // would name a build that does not exist.
        let temp = index.join(format!(".{key}.tmp"));
        tokio::fs::write(&temp, super::digest_of(build)).await?;
        tokio::fs::rename(&temp, index.join(key)).await
    }

    /// Drops index entries older than `max_age`, and those whose build this
    /// node no longer holds. Returns how many went.
    pub async fn prune(data_dir: &Path, max_age: std::time::Duration) -> usize {
        let index = index_dir(data_dir);
        let Ok(mut entries) = tokio::fs::read_dir(&index).await else {
            return 0;
        };
        let mut removed = 0;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            let expired = tokio::fs::metadata(&path)
                .await
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|at| at.elapsed().ok())
                // An unreadable timestamp reads as "recent", so an entry is
                // never dropped on the strength of a failed stat.
                .is_some_and(|elapsed| elapsed > max_age);
            let name = entry.file_name().to_string_lossy().into_owned();
            let gone = !name.starts_with('.') && lookup(data_dir, &name).await.is_none();
            if (expired || gone) && tokio::fs::remove_file(&path).await.is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rebuild with another kernel replaces the one the template had,
    /// where the old code kept whatever `vmlinux` was already there.
    #[tokio::test]
    async fn a_rebuild_takes_the_kernel_it_names() {
        let dir = std::env::temp_dir().join(format!("burrow-link-kernel-{}", std::process::id()));
        let target = dir.join("template");
        tokio::fs::create_dir_all(&target).await.unwrap();
        for name in ["old", "new"] {
            tokio::fs::write(dir.join(name), name).await.unwrap();
        }
        let kernel = |name: &str| KernelSource {
            name: name.into(),
            path: dir.join(name),
        };
        let old = link_kernel(&target, &kernel("old")).await.unwrap();
        let new = link_kernel(&target, &kernel("new")).await.unwrap();
        assert_ne!(old, new);
        assert_eq!(
            tokio::fs::read(target.join("vmlinux")).await.unwrap(),
            b"new"
        );
        assert_eq!(
            new,
            crate::blobs::hash_file(&dir.join("new"))
                .await
                .unwrap()
                .to_string()
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    async fn staged(
        data_dir: &Path,
        rootfs: &[u8],
        config: &crate::oci::ImageEnvironment,
    ) -> String {
        let staging = staging_dir(data_dir, "test").await.unwrap();
        tokio::fs::write(staging.join(crate::rootdisk::IMAGE), rootfs)
            .await
            .unwrap();
        let manifest = manifest_for(&staging, config, String::new()).await.unwrap();
        publish(data_dir, &staging, &manifest).await.unwrap()
    }

    /// A build is reported only once it is in the object store, and not at
    /// all when the upload fails, so the orchestrator never tags a build the
    /// store does not hold.
    #[tokio::test]
    async fn a_build_is_reported_only_once_uploaded() {
        let data_dir = std::env::temp_dir().join(format!("burrow-report-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let key = staged(&data_dir, b"rootfs", &Default::default()).await;
        let built = Built {
            name: "t".into(),
            manifest: read_manifest(&data_dir, &key).await.unwrap(),
            key: key.clone(),
            parent: String::new(),
        };
        let (store, faults, objects) = crate::objstore::fake::controlled().await;
        let (tx, mut rx) = mpsc::channel(4);

        faults
            .slow_downs
            .store(usize::MAX / 2, std::sync::atomic::Ordering::Relaxed);
        report(&store, &data_dir, &built, api::build_log::Event::Done, &tx)
            .await
            .unwrap_err();
        assert!(rx.try_recv().is_err());
        assert!(objects.lock().unwrap().keys("builds/").is_empty());

        faults
            .slow_downs
            .store(0, std::sync::atomic::Ordering::Relaxed);
        report(&store, &data_dir, &built, api::build_log::Event::Done, &tx)
            .await
            .unwrap();
        let reported = rx.try_recv().unwrap().unwrap();
        assert!(matches!(
            reported.event,
            Some(api::build_log::Event::Done(done)) if done.digest == digest_of(&key)
        ));
        assert_eq!(
            objects.lock().unwrap().keys("builds/"),
            [crate::buildstore::manifest_key(&key)]
        );
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A node with templates in the old layout refuses to start; leftover
    /// dot entries and an empty or absent directory do not stop it.
    #[tokio::test]
    async fn templates_in_the_old_layout_are_refused() {
        let data_dir = std::env::temp_dir().join(format!("burrow-legacy-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        assert!(refuse_legacy(&data_dir).await.is_ok());
        tokio::fs::create_dir_all(data_dir.join("images/.python.building"))
            .await
            .unwrap();
        assert!(refuse_legacy(&data_dir).await.is_ok());
        tokio::fs::create_dir_all(data_dir.join("images/python"))
            .await
            .unwrap();
        let err = refuse_legacy(&data_dir).await.unwrap_err();
        assert!(
            err.contains("(python)") && err.contains("build them again"),
            "{err}"
        );
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A build recording a hypervisor this node does not know is listed, so
    /// an operator can see and delete it, but not advertised.
    #[tokio::test]
    async fn a_build_on_an_unknown_hypervisor_is_listed() {
        let data_dir =
            std::env::temp_dir().join(format!("burrow-list-unknown-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let config = crate::oci::ImageEnvironment {
            hypervisor: "future-vmm".into(),
            ..Default::default()
        };
        let key = staged(&data_dir, b"", &config).await;
        let listed = list(&data_dir).await;
        let advertised = bootable(&data_dir).await;
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        assert!(advertised.is_empty());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].digest, digest_of(&key));
        assert!(
            listed[0].hypervisor.contains("future-vmm"),
            "{}",
            listed[0].hypervisor
        );
    }

    /// A build is published whole by one rename and never changes: the
    /// same contents publish to the same directory, different ones to
    /// another, and a half-assembled build is swept away.
    #[tokio::test]
    async fn builds_are_published_by_digest_and_never_replaced() {
        let data_dir = std::env::temp_dir().join(format!("burrow-publish-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let first = staged(&data_dir, b"one", &Default::default()).await;
        let again = staged(&data_dir, b"one", &Default::default()).await;
        let other = staged(&data_dir, b"two", &Default::default()).await;
        assert_eq!(first, again);
        assert_ne!(first, other);
        assert_eq!(
            tokio::fs::read(
                builds_dir(&data_dir)
                    .join(&first)
                    .join(crate::rootdisk::IMAGE)
            )
            .await
            .unwrap(),
            b"one"
        );
        // A build missing a file is not held, and publishing it again
        // repairs it.
        let rootfs = builds_dir(&data_dir)
            .join(&first)
            .join(crate::rootdisk::IMAGE);
        std::fs::remove_file(&rootfs).unwrap();
        assert!(read_manifest(&data_dir, &first).await.is_none());
        assert_eq!(staged(&data_dir, b"one", &Default::default()).await, first);
        assert_eq!(std::fs::read(&rootfs).unwrap(), b"one");
        let leftover = staging_dir(&data_dir, "crashed").await.unwrap();
        sweep_pending(&data_dir).await;
        assert!(!leftover.exists());
        assert_eq!(list(&data_dir).await.len(), 2);
        let refused = delete(&data_dir, &digest_of(&first), |_| async {
            Some("snapshot snap_1".to_string())
        })
        .await
        .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        let held = use_build(&data_dir, &first).await.unwrap();
        let refused = delete(&data_dir, &digest_of(&first), |_| async { None })
            .await
            .unwrap_err();
        assert!(
            refused.message().contains("create in flight"),
            "{refused:?}"
        );
        drop(held);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        delete(&data_dir, &digest_of(&first), |_| async { None })
            .await
            .unwrap();
        assert_eq!(list(&data_dir).await.len(), 1);
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }
}

#[cfg(test)]
mod layer_tests {
    use super::layers;

    #[test]
    fn a_step_keys_by_its_parent_its_command_and_its_config() {
        let key = layers::key("a", "apk add curl", "{}");
        assert_eq!(key, layers::key("a", "apk add curl", "{}"));
        assert_ne!(key, layers::key("b", "apk add curl", "{}"));
        assert_ne!(key, layers::key("a", "apk add git", "{}"));
        assert_ne!(key, layers::key("a", "apk add curl", r#"{"systemd":true}"#));
        // Length-prefixing keeps the boundaries part of the key.
        assert_ne!(layers::key("a", "bc", ""), layers::key("ab", "c", ""));
    }

    /// An entry is only offered while its build is on the node, and pruning
    /// drops one whose build is gone.
    #[tokio::test]
    async fn a_cached_step_is_offered_while_its_build_is_held() {
        let dir = std::env::temp_dir().join(format!("burrow-layers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let staging = super::staging_dir(&dir, "test").await.unwrap();
        tokio::fs::write(staging.join(crate::rootdisk::IMAGE), b"layer")
            .await
            .unwrap();
        let manifest = super::manifest_for(&staging, &Default::default(), String::new())
            .await
            .unwrap();
        let build = super::publish(&dir, &staging, &manifest).await.unwrap();

        let key = layers::key("base", "one", "{}");
        assert!(layers::lookup(&dir, &key).await.is_none());
        layers::record(&dir, &key, &build).await.unwrap();
        assert_eq!(layers::lookup(&dir, &key).await, Some(build.clone()));
        assert_eq!(
            layers::prune(&dir, std::time::Duration::from_secs(3600)).await,
            0
        );

        super::delete(&dir, &super::digest_of(&build), |_| async { None })
            .await
            .unwrap();
        assert!(layers::lookup(&dir, &key).await.is_none());
        assert_eq!(
            layers::prune(&dir, std::time::Duration::from_secs(3600)).await,
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Converting an OCI image into a burrow template, which is how every template
/// a node holds comes to exist.
pub mod from_image {
    use std::path::Path;

    use tonic::Status;

    use super::{IMAGE_SLACK_MIB, KernelSource, LogTx, event, path, run};
    use crate::sandbox::SandboxManager;
    use burrow_common::build::Manifest;
    use burrow_proto::api::v1 as api;

    /// Directories the guest needs that an image will not contain.
    ///
    /// The root is mounted read-only and the agent cannot create them itself,
    /// so they have to exist in the image.
    const REQUIRED_DIRS: [&str; 5] = ["proc", "sys", "dev", "tmp", "run"];

    /// Pulls an image, converts it, and publishes it as a build.
    #[allow(clippy::too_many_arguments)]
    pub async fn import(
        manager: &SandboxManager,
        data_dir: &Path,
        image: &str,
        is_systemd: bool,
        is_host_cpu: bool,
        hypervisor: &str,
        display: Option<crate::oci::Display>,
        kernel: &KernelSource,
        guest_binary: &Path,
        credentials: &crate::oci::auth::Store,
        insecure: &[String],
        tx: &LogTx,
    ) -> Result<(String, Manifest), Status> {
        let reference = crate::oci::Reference::parse(image)?;

        require_agent(guest_binary).await?;

        let mut progress = |line: String| {
            let _ = tx.try_send(event(api::build_log::Event::Step(line)));
        };
        let what = format!("importing {image}");
        let pulled = crate::oci::pull(
            &reference,
            data_dir,
            credentials,
            insecure,
            Some(manager),
            &mut progress,
        )
        .await?;
        // A Kit pulled on its own is a one-Kit set: its descriptor is recorded
        // so a create runs its lifecycle, exactly as an import of several
        // would. A mixin alone cannot compose, and stays an ordinary template.
        if crate::kit::is_kit(&pulled) {
            if display.is_some() {
                return Err(Status::invalid_argument(format!(
                    "{image} is a kit, and a kit template has no display"
                )));
            }
            let loaded = crate::kit::load(image, &pulled)?;
            let blobs = [(pulled.digest.clone(), pulled.layers.clone())].into();
            match crate::kit::assemble(vec![loaded], blobs, &mut progress) {
                Ok((template, layers)) => {
                    let mut environment = template.environment();
                    environment.systemd = is_systemd;
                    environment.host_cpu = is_host_cpu;
                    environment.hypervisor = hypervisor.to_string();
                    return stage(
                        manager,
                        &what,
                        data_dir,
                        &layers,
                        &environment,
                        kernel,
                        guest_binary,
                        tx,
                    )
                    .await;
                }
                Err(err) => progress(format!(
                    "{image} is a kit but not a runnable set ({err}); importing it as a plain template"
                )),
            }
        }
        let mut environment = pulled.environment;
        if environment.systemd && !is_systemd {
            progress(format!("{image} runs systemd; booting it under the agent"));
        }
        environment.systemd |= is_systemd;
        environment.host_cpu = is_host_cpu;
        environment.hypervisor = hypervisor.to_string();
        environment.display = display;
        stage(
            manager,
            &what,
            data_dir,
            &pulled.layers,
            &environment,
            kernel,
            guest_binary,
            tx,
        )
        .await
    }

    /// Pulls a Sandbox Kit composition and publishes it as one template: the
    /// Kits' layers overlaid in dependency order, the workload's config merged
    /// with its mixins', and every descriptor recorded beside the rootfs so a
    /// create can compose what the Kits asked for.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_kit(
        manager: &SandboxManager,
        data_dir: &Path,
        name: &str,
        refs: &[String],
        is_systemd: bool,
        is_host_cpu: bool,
        hypervisor: &str,
        kernel: &KernelSource,
        guest_binary: &Path,
        credentials: &crate::oci::auth::Store,
        insecure: &[String],
        tx: &LogTx,
    ) -> Result<(String, String, Manifest), Status> {
        require_agent(guest_binary).await?;
        let mut progress = |line: String| {
            let _ = tx.try_send(event(api::build_log::Event::Step(line)));
        };
        let (template, layers) = crate::kit::load_set(
            refs,
            data_dir,
            credentials,
            insecure,
            Some(manager),
            &mut progress,
        )
        .await?;
        let name = if name.is_empty() {
            template.template_name()
        } else {
            name.to_string()
        };
        burrow_common::build::validate_name(&name).map_err(Status::invalid_argument)?;
        let mut environment = template.environment();
        environment.systemd = is_systemd;
        environment.host_cpu = is_host_cpu;
        environment.hypervisor = hypervisor.to_string();
        let what = format!("importing {name}");
        let (key, manifest) = stage(
            manager,
            &what,
            data_dir,
            &layers,
            &environment,
            kernel,
            guest_binary,
            tx,
        )
        .await?;
        Ok((name, key, manifest))
    }

    async fn require_agent(guest_binary: &Path) -> Result<(), Status> {
        if !tokio::fs::try_exists(guest_binary).await.unwrap_or(false) {
            return Err(Status::failed_precondition(format!(
                "the guest agent is not at {}; set --guest-binary",
                guest_binary.display()
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage(
        manager: &SandboxManager,
        what: &str,
        data_dir: &Path,
        layers: &[std::path::PathBuf],
        environment: &crate::oci::ImageEnvironment,
        kernel: &KernelSource,
        guest_binary: &Path,
        tx: &LogTx,
    ) -> Result<(String, Manifest), Status> {
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let staging = data_dir
            .join("build")
            .join(format!("import-{}-{serial}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&staging).await;
        tokio::fs::create_dir_all(&staging)
            .await
            .map_err(|err| Status::internal(format!("staging: {err}")))?;
        let rootdir = staging.join("root");

        let outcome = populate(
            manager,
            what,
            data_dir,
            &rootdir,
            layers,
            environment,
            kernel,
            guest_binary,
            tx,
        )
        .await;
        // Removed on every path: a failed unpack of a large image is the
        // likeliest way to leave gigabytes behind.
        let _ = tokio::fs::remove_dir_all(&staging).await;
        if let Ok((key, _)) = &outcome {
            let (cache, layers, key) = (
                crate::staged::Cache::new(data_dir),
                layers.to_vec(),
                key.clone(),
            );
            let _ = tokio::task::spawn_blocking(move || cache.mark(&layers, &key)).await;
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn populate(
        manager: &SandboxManager,
        what: &str,
        data_dir: &Path,
        rootdir: &Path,
        layers: &[std::path::PathBuf],
        environment: &crate::oci::ImageEnvironment,
        kernel: &KernelSource,
        guest_binary: &Path,
        tx: &LogTx,
    ) -> Result<(String, Manifest), Status> {
        // Measured now that every layer is here, before any is unpacked.
        let sized: Vec<(std::path::PathBuf, u64)> = layers
            .iter()
            .map(|layer| {
                let size = std::fs::metadata(layer).map_or(0, |meta| meta.len());
                (layer.clone(), size)
            })
            .collect();
        let owned = data_dir.to_path_buf();
        let (unstaged, unpacked) = tokio::task::spawn_blocking(move || {
            crate::sandbox::reclaim::unpacked_sizes(&owned, &sized)
        })
        .await
        .map_err(|err| Status::internal(format!("sizing the layers did not run: {err}")))?;
        manager
            .make_disk_room(
                what,
                crate::sandbox::reclaim::import_need(0, unstaged, unpacked, manager.warm_need()),
                layers,
            )
            .await?;
        let _ = tx
            .send(event(api::build_log::Event::Step(format!(
                "unpacking {} layer(s)",
                layers.len()
            ))))
            .await;
        // Blocking file work, and a large image is a lot of it.
        let unpack = || {
            let (unpacked, unpack_into) = (layers.to_vec(), rootdir.to_path_buf());
            let cache = crate::staged::Cache::new(data_dir);
            tokio::task::spawn_blocking(move || {
                let cached = cache.populate(&unpacked, &unpack_into)?;
                cache.prune();
                Ok::<_, std::io::Error>(cached)
            })
        };
        let is_full = |err: &std::io::Error| err.kind() == std::io::ErrorKind::StorageFull;
        // The room made before the download assumed how far the layers
        // unpack: a disk that filled anyway has everything reclaimable
        // removed and the layers unpacked again.
        let cached = match unpack().await {
            Ok(Err(err)) if is_full(&err) => {
                let _ = tokio::fs::remove_dir_all(rootdir).await;
                manager.reclaim_everything(layers).await;
                unpack().await
            }
            unpacked => unpacked,
        }
        .map_err(|err| Status::internal(format!("unpack did not run: {err}")))?
        .map_err(|err| match is_full(&err) {
            true => Status::resource_exhausted(format!(
                "{what} ran out of disk unpacking the image: {err}"
            )),
            false => Status::internal(format!("unpacking image: {err}")),
        })?;
        if cached > 0 {
            let _ = tx
                .send(event(api::build_log::Event::Step(format!(
                    "{cached} layer(s) already staged"
                ))))
                .await;
        }

        for dir in REQUIRED_DIRS {
            let path = rootdir.join(dir);
            if std::fs::symlink_metadata(&path).is_err() {
                let _ = tokio::fs::create_dir_all(&path).await;
            }
        }
        // Without this the VM boots an image with no init and panics.
        let (rootdir_owned, guest_binary_owned) =
            (rootdir.to_path_buf(), guest_binary.to_path_buf());
        tokio::task::spawn_blocking(move || install_agent(&rootdir_owned, &guest_binary_owned))
            .await
            .map_err(|err| Status::internal(format!("installing the agent did not run: {err}")))?
            .map_err(|err| Status::failed_precondition(format!("installing the agent: {err}")))?;
        if environment.systemd {
            stamp_updated(rootdir)
                .map_err(|err| Status::internal(format!("stamping /etc and /var: {err}")))?;
        }

        // A container runtime takes HOME and USER from the image user's passwd
        // entry rather than from ENV, and a Kit's descriptors reference them
        // as `${{ kit.env.HOME }}`. Read them out of the rootfs the same way.
        let mut environment = environment.clone();
        if environment.kit.is_some() {
            let passwd = match real_path_in(rootdir, "etc/passwd") {
                Ok(path) => tokio::fs::read_to_string(path).await.unwrap_or_default(),
                Err(_) => String::new(),
            };
            add_login_env(&mut environment, &passwd);
        }

        assemble(
            manager,
            what,
            layers,
            data_dir,
            rootdir,
            &environment,
            kernel,
            tx,
        )
        .await
    }

    /// `rel` under `root`, refused when any part of it is a link: the tree is
    /// an image's, and the node writes and reads it as root, so a link there
    /// could point it at any path on the host.
    fn real_path_in(root: &Path, rel: &str) -> std::io::Result<std::path::PathBuf> {
        let mut path = root.to_path_buf();
        for part in rel.split('/') {
            path.push(part);
            if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
                return Err(std::io::Error::other(format!(
                    "/{rel} passes through a link in the image"
                )));
            }
        }
        Ok(path)
    }

    /// `parent`'s directory `name`, made when it is missing and refused when
    /// it is a link or not a directory. `parent` must already be checked:
    /// only the last component of a path is looked at without following it.
    fn real_dir(parent: &Path, name: &str) -> std::io::Result<std::path::PathBuf> {
        let path = parent.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::other(format!(
                "{} is a link in the image",
                path.display()
            ))),
            Ok(meta) if meta.is_dir() => Ok(path),
            Ok(_) => Err(std::io::Error::other(format!(
                "{} is not a directory",
                path.display()
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&path)?;
                Ok(path)
            }
            Err(err) => Err(err),
        }
    }

    /// Writes the agent to the image's /usr/bin, which must be a directory
    /// of the image's own, never through a link out of it.
    fn install_agent(rootdir: &Path, guest_binary: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let bin = real_dir(&real_dir(rootdir, "usr")?, "bin")?;
        let dest = bin.join("burrow-guest");
        match std::fs::symlink_metadata(&dest) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&dest)?,
            Ok(_) => std::fs::remove_file(&dest)?,
            Err(_) => {}
        }
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dest)?;
        std::io::copy(&mut std::fs::File::open(guest_binary)?, &mut to)?;
        to.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755))
    }

    /// Marks /etc and /var up to date with /usr, as systemd-update-done does
    /// on an image's first boot.
    ///
    /// Every sandbox boots a fresh copy of the image, so to systemd each would
    /// be that first boot, rebuilding the linker cache, the journal catalog and
    /// the image's declared users on every cold create. A stamp the image
    /// ships is kept, and a directory that is a link is left alone: the image
    /// chose where it points.
    fn stamp_updated(rootdir: &Path) -> std::io::Result<()> {
        let usr = match std::fs::symlink_metadata(rootdir.join("usr")) {
            Ok(usr) if usr.is_dir() => usr.modified()?,
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        let Ok(since) = usr.duration_since(std::time::UNIX_EPOCH) else {
            return Ok(());
        };
        let nanos = since.as_nanos();
        for dir in ["etc", "var"] {
            if !std::fs::symlink_metadata(rootdir.join(dir)).is_ok_and(|meta| meta.is_dir()) {
                continue;
            }
            let stamp = rootdir.join(dir).join(".updated");
            if std::fs::symlink_metadata(&stamp).is_ok() {
                continue;
            }
            std::fs::write(&stamp, format!("TIMESTAMP_NSEC={nanos}\n"))?;
            std::fs::File::options()
                .write(true)
                .open(&stamp)?
                .set_times(std::fs::FileTimes::new().set_modified(usr))?;
        }
        Ok(())
    }

    /// Adds HOME and USER for the image's user, where the image did not
    /// declare them, to the merged env and to the workload's own config: a
    /// create composes from the recorded Kits, not from the merge.
    fn add_login_env(environment: &mut crate::oci::ImageEnvironment, passwd: &str) {
        let user = environment.user.split(':').next().unwrap_or_default();
        let user = if user.is_empty() { "root" } else { user };
        let (login, home) = passwd_entry(passwd, user).unwrap_or(("root", "/root"));
        let declared = environment.as_map();
        let mut additions = Vec::new();
        if !declared.contains_key("HOME") {
            additions.push(format!("HOME={home}"));
        }
        if !declared.contains_key("USER") {
            additions.push(format!("USER={login}"));
        }
        environment.env.extend(additions.iter().cloned());
        if let Some(kit) = environment.kit.as_mut() {
            kit.kits[kit.workload].config.env.extend(additions);
        }
    }

    /// The login name and home of a user named by login or uid.
    fn passwd_entry<'a>(passwd: &'a str, user: &str) -> Option<(&'a str, &'a str)> {
        passwd.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                return None;
            }
            (fields[0] == user || fields[2] == user).then_some((fields[0], fields[5]))
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn assemble(
        manager: &SandboxManager,
        what: &str,
        layers: &[std::path::PathBuf],
        data_dir: &Path,
        rootdir: &Path,
        environment: &crate::oci::ImageEnvironment,
        kernel: &KernelSource,
        tx: &LogTx,
    ) -> Result<(String, Manifest), Status> {
        let (content_bytes, stored_bytes) = directory_size(rootdir).await;
        // Images are sized by their contents, plus room for what the sandbox
        // writes later and for filesystem metadata.
        let size_mib = (content_bytes / (1024 * 1024)) + IMAGE_SLACK_MIB;
        // The filesystem is written sparse, holding each linked file once.
        manager
            .make_disk_room(
                what,
                stored_bytes + IMAGE_SLACK_MIB * burrow_common::disk::MIB + manager.warm_need(),
                layers,
            )
            .await?;

        let _ = tx
            .send(event(api::build_log::Event::Step(format!(
                "building a {size_mib}MiB rootfs"
            ))))
            .await;
        let staging = super::staging_dir(data_dir, "import").await?;
        let made = async {
            let rootfs = staging.join(crate::rootdisk::IMAGE);
            let (from, to, size) = (path(rootdir), path(&rootfs), format!("{size_mib}M"));
            let args = [
                "-q",
                "-F",
                "-L",
                "burrow-root",
                "-b",
                "4096",
                "-d",
                &from,
                &to,
                &size,
            ];
            // The room made was an estimate: a disk that filled anyway has
            // everything reclaimable removed and the filesystem made again.
            match run("mkfs.ext4", &args).await {
                Err(err) if crate::sandbox::reclaim::is_disk_full(&err) => {
                    let _ = tokio::fs::remove_file(&rootfs).await;
                    manager.reclaim_everything(layers).await;
                    run("mkfs.ext4", &args).await.map_err(|err| {
                        match crate::sandbox::reclaim::is_disk_full(&err) {
                            true => Status::resource_exhausted(format!(
                                "{what} ran out of disk making its root filesystem: {}",
                                err.message()
                            )),
                            false => err,
                        }
                    })?
                }
                made => made?,
            }
            let environment = crate::oci::ImageEnvironment {
                kernel: kernel.name.clone(),
                kernel_digest: super::link_kernel(&staging, kernel).await?,
                ..environment.clone()
            };
            let agent = crate::warm::shipped_agent(burrow_vmm::GuestOs::Linux);
            let manifest = super::manifest_for(&staging, &environment, agent).await?;
            let key = super::publish(data_dir, &staging, &manifest).await?;
            Ok((key, manifest))
        }
        .await;
        if made.is_err() {
            let _ = tokio::fs::remove_dir_all(&staging).await;
        }
        made
    }

    /// Apparent size of a directory tree, for sizing the filesystem, and
    /// the bytes its files hold, each hard-linked file once, for the disk
    /// the filesystem takes.
    async fn directory_size(root: &Path) -> (u64, u64) {
        let root = root.to_path_buf();
        tokio::task::spawn_blocking(move || {
            fn walk(
                dir: &Path,
                seen: &mut std::collections::HashSet<(u64, u64)>,
                sizes: &mut (u64, u64),
            ) {
                use std::os::unix::fs::MetadataExt as _;
                let Ok(entries) = std::fs::read_dir(dir) else {
                    return;
                };
                for entry in entries.flatten() {
                    // symlink_metadata: a layer symlink like `a -> .` or
                    // `a -> /` must be counted as a link, never followed.
                    match std::fs::symlink_metadata(entry.path()) {
                        Ok(meta) if meta.is_dir() => walk(&entry.path(), seen, sizes),
                        Ok(meta) => {
                            sizes.0 += meta.len();
                            if seen.insert((meta.dev(), meta.ino())) {
                                sizes.1 += meta.len();
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            let mut sizes = (0, 0);
            walk(&root, &mut Default::default(), &mut sizes);
            sizes
        })
        .await
        .unwrap_or((0, 0))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn scratch(name: &str) -> std::path::PathBuf {
            let dir =
                std::env::temp_dir().join(format!("burrow-stamp-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for sub in ["usr", "etc", "var"] {
                std::fs::create_dir_all(dir.join(sub)).unwrap();
            }
            dir
        }

        /// systemd's ConditionNeedsUpdate holds while /usr is newer than the
        /// stamp, so the stamp has to carry /usr's own time.
        #[test]
        fn stamps_carry_the_time_of_usr() {
            let dir = scratch("time");
            stamp_updated(&dir).unwrap();
            let usr = std::fs::metadata(dir.join("usr"))
                .unwrap()
                .modified()
                .unwrap();
            for sub in ["etc", "var"] {
                let stamp = dir.join(sub).join(".updated");
                assert_eq!(std::fs::metadata(&stamp).unwrap().modified().unwrap(), usr);
                let nanos = usr
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                assert_eq!(
                    std::fs::read_to_string(&stamp).unwrap(),
                    format!("TIMESTAMP_NSEC={nanos}\n")
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn an_image_keeps_its_own_stamp_and_its_links() {
            let dir = scratch("own");
            std::fs::write(dir.join("etc/.updated"), "mine").unwrap();
            std::fs::remove_dir(dir.join("var")).unwrap();
            let elsewhere = dir.join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, dir.join("var")).unwrap();
            stamp_updated(&dir).unwrap();
            assert_eq!(
                std::fs::read_to_string(dir.join("etc/.updated")).unwrap(),
                "mine"
            );
            assert!(!elsewhere.join(".updated").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// An image whose /usr or /usr/bin is a link would otherwise have the
        /// node write the agent wherever the link points on the host.
        #[test]
        fn the_agent_is_never_written_through_a_link_in_the_image() {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let agent = scratch("agent-src").join("burrow-guest");
            std::fs::write(&agent, b"agent").unwrap();

            let dir = scratch("agent-ok");
            install_agent(&dir, &agent).unwrap();
            let installed = dir.join("usr/bin/burrow-guest");
            assert_eq!(std::fs::read(&installed).unwrap(), b"agent");
            assert_eq!(
                std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
                0o755
            );

            let host = scratch("agent-host");
            let dir = scratch("agent-usr");
            std::fs::remove_dir(dir.join("usr")).unwrap();
            symlink(&host, dir.join("usr")).unwrap();
            assert!(install_agent(&dir, &agent).is_err());
            assert!(!host.join("bin").exists());

            let dir = scratch("agent-bin");
            std::fs::create_dir(dir.join("usr/bin")).unwrap();
            let target = host.join("victim");
            std::fs::write(&target, b"host file").unwrap();
            symlink(&target, dir.join("usr/bin/burrow-guest")).unwrap();
            install_agent(&dir, &agent).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"host file");
            assert!(
                !std::fs::symlink_metadata(dir.join("usr/bin/burrow-guest"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );

            assert!(real_path_in(&dir, "usr/bin/burrow-guest").is_ok());
            let dir = scratch("passwd");
            std::fs::create_dir(dir.join("etc/x")).unwrap();
            symlink(&target, dir.join("etc/passwd")).unwrap();
            assert!(real_path_in(&dir, "etc/passwd").is_err());
        }
    }
}
