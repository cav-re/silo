//! A Windows template from Microsoft's installer, in one build on the node.
//!
//! The node downloads the edition's evaluation ISO, or the caller's, and
//! the virtio-win drivers, keeping both by checksum for the next build. It
//! builds an unattended install disk from them with the Windows agent
//! ([`media`]), installs Windows from it in a build VM under Cloud
//! Hypervisor, which ends when Setup has installed the agent and the agent
//! has answered, and publishes the installed disk as a `disk` build with
//! the image config a disk import records. The node mounts nothing.

mod fat;
mod fetch;
mod media;

use std::path::{Path, PathBuf};

use burrow_common::windows::{
    self, DEFAULT_DISK_MIB, DEFAULT_MEM_MIB, DEFAULT_VCPUS, Edition, MIN_DISK_MIB,
};
use burrow_proto::api::v1 as api;
use tonic::Status;

use crate::template::{Built, LogTx, event};

/// The prefix of a build's working directory, under [`work_dir`].
const WORK_PREFIX: &str = "work-";
/// What an install writes to its disk, at most, for the disk check.
const INSTALL_BYTES: u64 = 20 << 30;

/// Where the installer comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// The edition's evaluation media.
    Edition,
    Url {
        url: String,
        sha256: Option<String>,
    },
    /// A file in the node's imports directory.
    File {
        name: String,
        sha256: Option<String>,
    },
}

/// A checked Windows build.
#[derive(Debug)]
pub(crate) struct Plan {
    edition: &'static Edition,
    source: Source,
    image: String,
    options: media::Options,
    vcpus: u32,
    mem_mib: u32,
    disk_mib: u32,
    environment: crate::oci::ImageEnvironment,
}

/// Checks a Windows build for a node of `node_arch` running it under
/// `hypervisor`, before anything is downloaded.
pub(crate) fn plan(
    request: &api::BuildTemplateRequest,
    hypervisor: &str,
    node_arch: &str,
) -> Result<Plan, Status> {
    let invalid = |message: String| Err(Status::invalid_argument(message));
    let Some(windows) = &request.windows else {
        return invalid("not a Windows build".into());
    };
    if !request.steps.is_empty()
        || !request.from.is_empty()
        || !request.from_image.is_empty()
        || !request.kits.is_empty()
        || !request.from_ipsw.is_empty()
        || !request.from_disk.is_empty()
    {
        return invalid(
            "a Windows build installs from the installer alone; it takes no steps and no base"
                .into(),
        );
    }
    if !request.guest_os.is_empty() || request.is_agent_installed {
        return invalid(
            "guest_os and is_agent_installed are taken only with from_disk; a Windows build \
             installs the Windows agent"
                .into(),
        );
    }
    let Some(edition) = windows::edition(&windows.edition) else {
        return invalid(format!(
            "{:?} is not a Windows edition this node installs; it installs {}",
            windows.edition,
            windows::names()
        ));
    };
    if edition.arch.node_arch() != node_arch {
        return Err(Status::failed_precondition(format!(
            "{} installs on {} nodes, and this node is {node_arch}",
            edition.name,
            edition.arch.node_arch()
        )));
    }
    let sha256 = match windows.iso_sha256.as_str() {
        "" => None,
        sha if windows::is_sha256(sha) => Some(sha.to_ascii_lowercase()),
        sha => return invalid(format!("iso_sha256 {sha:?} is not a SHA-256 in hex")),
    };
    let source = match (windows.iso_url.as_str(), windows.iso_file.as_str()) {
        ("", "") if sha256.is_some() => {
            return invalid(
                "iso_sha256 checks iso_url or iso_file; the edition's media is pinned already"
                    .into(),
            );
        }
        ("", "") => Source::Edition,
        (url, "") if url.starts_with("https://") && !url.chars().any(char::is_whitespace) => {
            Source::Url {
                url: url.to_string(),
                sha256,
            }
        }
        (url, "") => return invalid(format!("iso_url {url:?} is not an https URL")),
        ("", name) if crate::template::validate_name(name).is_ok() => Source::File {
            name: name.to_string(),
            sha256,
        },
        ("", name) => {
            return invalid(format!(
                "iso_file {name:?} names a file in the node's {} directory, not a path",
                crate::template::from_disk::IMPORTS_DIR
            ));
        }
        _ => return invalid("iso_url and iso_file are two sources; give one".into()),
    };
    let image = match windows.image.as_str() {
        "" => edition.image.to_string(),
        image if image.len() <= 256 && !image.chars().any(char::is_control) => image.to_string(),
        image => return invalid(format!("image {image:?} is not an image name")),
    };
    let product_key = match windows.product_key.as_str() {
        "" => None,
        key if windows::is_product_key(key) => Some(key.to_ascii_uppercase()),
        _ => {
            return invalid(
                "product_key is not a product key: five groups of five letters and digits".into(),
            );
        }
    };
    if let Some(problem) = windows::password_problem(&windows.admin_password) {
        return invalid(format!("admin_password {problem}"));
    }
    let vcpus = match request.vcpus {
        0 => DEFAULT_VCPUS,
        vcpus => vcpus,
    };
    let mem_mib = match request.mem_mib {
        0 => DEFAULT_MEM_MIB,
        mem => mem,
    };
    let disk_mib = match request.disk_mib {
        0 => DEFAULT_DISK_MIB,
        disk => disk,
    };
    let (min_vcpus, min_mem_mib) = burrow_vmm::GuestOs::Windows.min_machine();
    if vcpus < min_vcpus || mem_mib < min_mem_mib {
        return invalid(format!(
            "Windows installs on at least {min_vcpus} vCPUs and {min_mem_mib} MiB"
        ));
    }
    if disk_mib < MIN_DISK_MIB {
        return invalid(format!(
            "Windows installs on a disk of at least {MIN_DISK_MIB} MiB"
        ));
    }
    let environment = crate::template::from_disk::environment(
        burrow_vmm::Guest::WINDOWS,
        "cmd.exe",
        request,
        hypervisor,
    )?;
    Ok(Plan {
        edition,
        source,
        image,
        options: media::Options {
            arch: edition.arch,
            apply: edition.apply,
            product_key,
            admin_password: windows.admin_password.clone(),
            is_rdp_enabled: windows.is_rdp_enabled,
            is_autologon: windows.is_autologon,
        },
        vcpus,
        mem_mib,
        disk_mib,
        environment,
    })
}

/// Builds and publishes a Windows template.
pub(crate) async fn build(
    manager: &crate::sandbox::SandboxManager,
    data_dir: &Path,
    request: &api::BuildTemplateRequest,
    tx: &LogTx,
) -> Result<Built, Status> {
    let hypervisor = crate::template::chosen_hypervisor(
        manager,
        &request.hypervisor,
        burrow_vmm::Hypervisor::CloudHypervisor.as_str(),
    )?;
    let mut plan = plan(request, &hypervisor, std::env::consts::ARCH)?;
    let (agent, agent_digest) = manager
        .windows_agent()
        .map(|(path, digest)| (path.to_path_buf(), digest.to_string()))
        .ok_or_else(|| {
            Status::failed_precondition(
                "this node ships no Windows agent; start burrowd with --guest-binary-windows",
            )
        })?;
    let say = |line: String| {
        let _ = tx.try_send(event(api::build_log::Event::Stdout(
            format!("{line}\n").into_bytes(),
        )));
    };
    if plan.options.admin_password.is_empty() {
        plan.options.admin_password = crate::guestconn::generate_password()
            .map_err(|err| Status::internal(format!("generating a password: {err}")))?;
        say(format!(
            "Administrator password (shown once, kept nowhere): {}",
            plan.options.admin_password
        ));
    }
    let work = work_dir(data_dir).join(format!("{WORK_PREFIX}{}", uuid::Uuid::new_v4().simple()));
    let built = run(
        manager,
        data_dir,
        request,
        &plan,
        &agent,
        agent_digest,
        &work,
        tx,
        &say,
    )
    .await;
    let _ = tokio::fs::remove_dir_all(&work).await;
    built
}

#[allow(clippy::too_many_arguments)]
async fn run(
    manager: &crate::sandbox::SandboxManager,
    data_dir: &Path,
    request: &api::BuildTemplateRequest,
    plan: &Plan,
    agent: &Path,
    agent_digest: String,
    work: &Path,
    tx: &LogTx,
    say: &(dyn Fn(String) + Sync),
) -> Result<Built, Status> {
    let step = |line: String| async move {
        let _ = tx.send(event(api::build_log::Event::Step(line))).await;
    };
    let edition = plan.edition;
    let iso_bytes = match &plan.source {
        Source::File { name, .. } => tokio::fs::metadata(imports(data_dir).join(name))
            .await
            .map_err(|_| {
                Status::not_found(format!(
                    "no installer {name} in {} on this node",
                    imports(data_dir).display()
                ))
            })?
            .len(),
        Source::Edition | Source::Url { .. } => edition.media.bytes,
    };
    let to_download = match &plan.source {
        Source::Edition => !is_kept(data_dir, edition.media.sha256).await,
        Source::Url { sha256, .. } => match sha256 {
            Some(sha256) => !is_kept(data_dir, sha256).await,
            None => true,
        },
        Source::File { .. } => false,
    };
    let needed = u64::from(to_download) * iso_bytes
        + u64::from(!is_kept(data_dir, windows::VIRTIO.sha256).await) * windows::VIRTIO.bytes
        + 2 * iso_bytes
        + INSTALL_BYTES;
    manager
        .make_disk_room("building a Windows template", needed, &[])
        .await?;

    step(format!("fetching the {} installer", edition.title)).await;
    let iso = match &plan.source {
        Source::Edition => {
            fetch::fetch(
                data_dir,
                "the installer",
                edition.media.url,
                Some(edition.media.sha256),
                say,
            )
            .await?
        }
        Source::Url { url, sha256 } => {
            fetch::fetch(data_dir, "the installer", url, sha256.as_deref(), say).await?
        }
        Source::File { name, sha256 } => {
            let path = imports(data_dir).join(name);
            if let Some(expected) = sha256 {
                say(format!("verifying {name}"));
                let actual = fetch::sha256_file(&path).await?;
                if actual != *expected {
                    return Err(Status::data_loss(format!(
                        "{name} has SHA-256 {actual}, not {expected}"
                    )));
                }
            }
            path
        }
    };
    step("fetching the virtio-win drivers".into()).await;
    let virtio = fetch::fetch(
        data_dir,
        "the virtio-win drivers",
        windows::VIRTIO.url,
        Some(windows::VIRTIO.sha256),
        say,
    )
    .await?;

    step("building the install disk".into()).await;
    let disk = work.join("media.img");
    media::build(
        &work.join("media"),
        &iso,
        &virtio,
        agent,
        edition,
        &plan.image,
        &plan.options,
        &disk,
        say,
    )
    .await?;

    step(format!(
        "installing Windows at {} vCPUs and {} MiB on a {} MiB disk",
        plan.vcpus, plan.mem_mib, plan.disk_mib
    ))
    .await;
    let staging = crate::template::staging_dir(data_dir, "windows").await?;
    let published = async {
        manager
            .install_windows(
                &crate::sandbox::WindowsInstall {
                    media: &disk,
                    vcpus: plan.vcpus,
                    mem_mib: plan.mem_mib,
                    disk_mib: plan.disk_mib,
                    is_tpm: plan.environment.tpm,
                    display: plan.environment.display,
                },
                &staging.join(crate::rootdisk::IMAGE),
                say,
            )
            .await?;
        let _ = tokio::fs::remove_dir_all(work).await;
        step("hashing the installed disk".into()).await;
        let manifest =
            crate::template::manifest_for(&staging, &plan.environment, agent_digest).await?;
        let key = crate::template::publish(data_dir, &staging, &manifest).await?;
        Ok::<_, Status>((key, manifest))
    }
    .await;
    let (key, manifest) = match published {
        Ok(published) => published,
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

/// Where builds assemble their install disks, beside the kept ISOs.
fn work_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("windows")
}

/// Removes the install disks of builds a node died running.
pub(crate) async fn sweep(data_dir: &Path) {
    let Ok(mut entries) = tokio::fs::read_dir(work_dir(data_dir)).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry.file_name().to_string_lossy().starts_with(WORK_PREFIX) {
            let _ = tokio::fs::remove_dir_all(entry.path()).await;
        }
    }
}

fn imports(data_dir: &Path) -> PathBuf {
    data_dir.join(crate::template::from_disk::IMPORTS_DIR)
}

async fn is_kept(data_dir: &Path, sha256: &str) -> bool {
    tokio::fs::try_exists(fetch::kept(data_dir, sha256))
        .await
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(windows: api::WindowsBuild) -> api::BuildTemplateRequest {
        api::BuildTemplateRequest {
            name: "win2022".into(),
            windows: Some(windows),
            ..Default::default()
        }
    }

    fn edition(name: &str) -> api::WindowsBuild {
        api::WindowsBuild {
            edition: name.into(),
            ..Default::default()
        }
    }

    fn refusal(request: &api::BuildTemplateRequest) -> tonic::Code {
        plan(request, "cloud-hypervisor", "x86_64")
            .unwrap_err()
            .code()
    }

    fn runs_windows() -> bool {
        use burrow_vmm::HypervisorExt as _;
        burrow_vmm::Hypervisor::CloudHypervisor
            .capabilities()
            .runs(burrow_vmm::Guest::WINDOWS)
    }

    #[test]
    fn an_edition_installs_its_evaluation_media_with_the_defaults() {
        if !runs_windows() {
            assert_eq!(
                refusal(&request(edition("server-2022"))),
                tonic::Code::FailedPrecondition
            );
            return;
        }
        let plan = plan(
            &request(edition("server-2022")),
            "cloud-hypervisor",
            "x86_64",
        )
        .unwrap();
        assert_eq!(plan.edition.name, "server-2022");
        assert_eq!(plan.source, Source::Edition);
        assert_eq!(plan.image, "Desktop Experience");
        assert_eq!(
            (plan.vcpus, plan.mem_mib, plan.disk_mib),
            (DEFAULT_VCPUS, DEFAULT_MEM_MIB, DEFAULT_DISK_MIB)
        );
        assert_eq!(plan.options.apply, windows::Apply::Setup);
        assert_eq!(plan.options.product_key, None);
        assert_eq!(plan.environment.guest_os, "windows");
        assert_eq!(plan.environment.kind, "disk");
        assert_eq!(plan.environment.cmd, ["cmd.exe"]);
        assert!(!plan.environment.tpm);

        let plan = super::plan(
            &api::BuildTemplateRequest {
                is_tpm: true,
                display: Some(burrow_proto::common::v1::Display {
                    width: 1920,
                    height: 1080,
                }),
                vcpus: 2,
                mem_mib: 4096,
                disk_mib: 65536,
                ..request(api::WindowsBuild {
                    edition: "win11-iot-ltsc".into(),
                    iso_url: "https://example.com/win11.iso".into(),
                    iso_sha256: "AB".repeat(32),
                    product_key: "vk7jg-nphtm-c97jm-9mpgt-3v66t".into(),
                    admin_password: "s3cret<>".into(),
                    is_rdp_enabled: true,
                    is_autologon: true,
                    image: "Windows 11 IoT Enterprise LTSC".into(),
                    ..Default::default()
                })
            },
            "cloud-hypervisor",
            "x86_64",
        )
        .unwrap();
        assert_eq!(
            plan.source,
            Source::Url {
                url: "https://example.com/win11.iso".into(),
                sha256: Some("ab".repeat(32)),
            }
        );
        assert_eq!(plan.options.apply, windows::Apply::Dism);
        assert_eq!(
            plan.options.product_key.as_deref(),
            Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T")
        );
        assert!(plan.options.is_rdp_enabled && plan.options.is_autologon);
        assert!(plan.environment.tpm);
        assert_eq!(
            plan.environment.display,
            Some(crate::oci::Display {
                width: 1920,
                height: 1080
            })
        );
        assert_eq!((plan.vcpus, plan.mem_mib, plan.disk_mib), (2, 4096, 65536));
    }

    #[test]
    fn a_windows_build_refuses_what_it_cannot_install() {
        let cases: Vec<(api::BuildTemplateRequest, tonic::Code)> = vec![
            (
                request(edition("server-2019")),
                tonic::Code::InvalidArgument,
            ),
            (request(edition("")), tonic::Code::InvalidArgument),
            (
                request(edition("win11-iot-ltsc-arm64")),
                tonic::Code::FailedPrecondition,
            ),
            (
                api::BuildTemplateRequest {
                    from: "base".into(),
                    ..request(edition("server-2022"))
                },
                tonic::Code::InvalidArgument,
            ),
            (
                api::BuildTemplateRequest {
                    steps: vec![api::BuildStep { run: "ver".into() }],
                    ..request(edition("server-2022"))
                },
                tonic::Code::InvalidArgument,
            ),
            (
                api::BuildTemplateRequest {
                    guest_os: "windows".into(),
                    ..request(edition("server-2022"))
                },
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    iso_sha256: "a".repeat(64),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    iso_url: "http://example.com/w.iso".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    iso_url: "https://example.com/w.iso".into(),
                    iso_file: "w.iso".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    iso_file: "../w.iso".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    iso_url: "https://example.com/w.iso".into(),
                    iso_sha256: "xyz".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    product_key: "NOT-A-KEY".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                request(api::WindowsBuild {
                    admin_password: "two\nlines".into(),
                    ..edition("server-2022")
                }),
                tonic::Code::InvalidArgument,
            ),
            (
                api::BuildTemplateRequest {
                    mem_mib: 2048,
                    ..request(edition("server-2022"))
                },
                tonic::Code::InvalidArgument,
            ),
            (
                api::BuildTemplateRequest {
                    disk_mib: 16384,
                    ..request(edition("server-2022"))
                },
                tonic::Code::InvalidArgument,
            ),
        ];
        for (request, code) in cases {
            assert_eq!(refusal(&request), code, "{:?}", request.windows);
        }
        assert_eq!(
            plan(&request(edition("server-2022")), "firecracker", "x86_64")
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            plan(
                &request(edition("server-2022")),
                "cloud-hypervisor",
                "aarch64"
            )
            .unwrap_err()
            .code(),
            tonic::Code::FailedPrecondition
        );
    }

    #[test]
    fn an_installer_in_the_imports_directory_is_named_by_file() {
        if !runs_windows() {
            return;
        }
        let plan = plan(
            &request(api::WindowsBuild {
                iso_file: "server.iso".into(),
                ..edition("server-2025")
            }),
            "cloud-hypervisor",
            "x86_64",
        )
        .unwrap();
        assert_eq!(
            plan.source,
            Source::File {
                name: "server.iso".into(),
                sha256: None
            }
        );
    }
}
