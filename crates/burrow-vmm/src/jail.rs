//! Where jailed VMs live and which uids they run as, shared by Firecracker's
//! jailer and Cloud Hypervisor's helper.

use std::path::{Path, PathBuf};

/// The chroot layout every jailed VM on a node shares.
#[derive(Debug, Clone)]
pub struct JailLayout {
    /// Every jailed VM's files are under `<base>/<hypervisor>/<id>/root`.
    pub chroot_base: PathBuf,
}

/// The uids jailed VMMs run as, one per sandbox address, so no two VMs on a
/// node share one. Each VMM's gid is its uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidRange {
    pub base: u32,
    pub count: u32,
}

impl UidRange {
    /// The uid and gid of the VM holding the lease at `index`. Every index
    /// of a pool the node accepts is below `count`.
    pub fn owner(&self, index: u32) -> (u32, u32) {
        let uid = self.base + index.min(self.count.saturating_sub(1));
        (uid, uid)
    }

    pub fn contains(&self, id: u32) -> bool {
        id >= self.base && id - self.base < self.count
    }

    /// Past the range's last uid.
    pub fn end(&self) -> u64 {
        u64::from(self.base) + u64::from(self.count)
    }
}

impl JailLayout {
    /// The chroot a VM under `hypervisor` runs in, which is also the working
    /// directory its files must be staged into.
    pub fn chroot_for(&self, hypervisor: crate::Hypervisor, vm_id: &str) -> PathBuf {
        self.dir_for(hypervisor, vm_id).join("root")
    }

    /// The directory one level above a VM's chroot.
    ///
    /// Firecracker's is the one its jailer builds, `<base>/<exec file
    /// name>/<id>`, and the binary is `firecracker`. Cloud Hypervisor's is
    /// laid out the same way under its own name.
    ///
    /// Named by the jailer's own sanitised id rather than the sandbox id: `_`
    /// is not alphanumeric, so `sbx_1234` lives in `sbx-1234`. Anything
    /// matching directories on this base against sandbox ids has to come
    /// through here, or it concludes that every jailed sandbox is an orphan.
    pub fn dir_for(&self, hypervisor: crate::Hypervisor, vm_id: &str) -> PathBuf {
        self.hypervisor_dir(hypervisor).join(sanitize_vm_id(vm_id))
    }

    /// Where every jailed VM under `hypervisor` has its directory.
    pub fn hypervisor_dir(&self, hypervisor: crate::Hypervisor) -> PathBuf {
        self.chroot_base.join(hypervisor.as_str())
    }

    /// What to remove to tear down the VM whose working directory is
    /// `workdir`: its whole directory when `workdir` is a chroot on this
    /// base, `workdir` alone otherwise. Decided on the path alone, so it
    /// never reaches outside the base or through a link.
    pub fn tree_of<'a>(&self, workdir: &'a Path) -> &'a Path {
        let is_chroot = workdir.strip_prefix(&self.chroot_base).is_ok_and(|rest| {
            let parts: Vec<_> = rest.components().collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
                && parts[2].as_os_str() == "root"
        });
        match workdir.parent() {
            Some(dir) if is_chroot => dir,
            _ => workdir,
        }
    }
}

/// A copy of `binary` under `chroot_base`, refreshed when it differs, for the
/// jailer's `--exec-file`.
///
/// The jailer copies its exec file into every jail, and refuses a hard link.
/// From a file on the jails' own filesystem that copy is a reflink where the
/// filesystem has them (XFS, btrfs), which writes no data, where from
/// `/usr/local/bin` it writes the whole binary on every start. The copy
/// keeps the binary's name, which names the jails' directory.
pub fn stage_exec(binary: &Path, chroot_base: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let name = binary
        .file_name()
        .ok_or_else(|| std::io::Error::other(format!("{} names no file", binary.display())))?;
    let dir = chroot_base.join(".exec");
    let staged = dir.join(name);
    let source = std::fs::metadata(binary)?;
    let is_current = std::fs::metadata(&staged).is_ok_and(|staged| {
        staged.len() == source.len()
            && staged.mtime() == source.mtime()
            && staged.mtime_nsec() == source.mtime_nsec()
    });
    if !is_current {
        std::fs::create_dir_all(&dir)?;
        let temp = dir.join(format!(
            ".{}.{}",
            name.to_string_lossy(),
            std::process::id()
        ));
        std::fs::copy(binary, &temp)?;
        let file = std::fs::File::options().write(true).open(&temp)?;
        file.set_modified(source.modified()?)?;
        std::fs::rename(&temp, &staged)?;
    }
    Ok(staged)
}

/// Firecracker accepts only alphanumerics and hyphens in `--id`, and panics
/// on anything else. Burrow's own ids use underscores (`sbx_1a2b…`), so they
/// are mapped here rather than constraining the id format everywhere else.
/// The value is only used in firecracker's own logs and metrics.
pub(crate) fn sanitize_vm_id(id: &str) -> String {
    let mapped: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(64)
        .collect();
    if mapped.is_empty() {
        "burrow-vm".to_string()
    } else {
        mapped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_characters_firecracker_rejects() {
        assert_eq!(sanitize_vm_id("sbx_1a2b"), "sbx-1a2b");
        assert_eq!(sanitize_vm_id("a.b/c"), "a-b-c");
        assert_eq!(sanitize_vm_id("plain123"), "plain123");
    }

    #[test]
    fn an_exec_file_is_staged_once_and_refreshed_when_replaced() {
        let root = std::env::temp_dir().join(format!("burrow-stage-{}", std::process::id()));
        let bin = root.join("bin/firecracker");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "v1").unwrap();
        let base = root.join("jail");
        let staged = stage_exec(&bin, &base).unwrap();
        assert_eq!(staged, base.join(".exec/firecracker"));
        assert_eq!(std::fs::read(&staged).unwrap(), b"v1");
        let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&staged).unwrap());
        stage_exec(&bin, &base).unwrap();
        let again = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&staged).unwrap());
        assert_eq!(inode, again);
        std::fs::write(&bin, "v2!").unwrap();
        stage_exec(&bin, &base).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"v2!");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn always_produces_a_usable_id() {
        assert_eq!(sanitize_vm_id(""), "burrow-vm");
        assert_eq!(sanitize_vm_id(&"x".repeat(100)).len(), 64);
    }

    fn jail() -> JailLayout {
        JailLayout {
            chroot_base: std::path::PathBuf::from("/var/lib/burrow/jail"),
        }
    }

    #[test]
    fn each_lease_has_a_uid_of_its_own() {
        let range = UidRange {
            base: 1_400_000,
            count: 1 << 20,
        };
        assert_eq!(range.owner(0), (1_400_000, 1_400_000));
        assert_eq!(range.owner(7), (1_400_007, 1_400_007));
        assert!(range.contains(1_400_000 + (1 << 20) - 1));
        assert!(!range.contains(1_400_000 + (1 << 20)));
        assert!(!range.contains(65534));
    }

    /// A jailed sandbox's directory is not named after its id, so anything
    /// looking one up by id finds nothing. That once made every live jailed
    /// sandbox read as an orphan, and its state was deleted on every restart.
    #[test]
    fn a_jail_directory_is_not_named_after_the_sandbox() {
        let jail = jail();
        let id = "sbx_1a2b";

        let dir = jail.dir_for(crate::Hypervisor::Firecracker, id);
        assert_eq!(
            dir,
            std::path::Path::new("/var/lib/burrow/jail/firecracker/sbx-1a2b")
        );
        assert_ne!(dir.file_name().unwrap(), id, "the id is not the directory");
        assert_eq!(
            jail.chroot_for(crate::Hypervisor::Firecracker, id),
            dir.join("root")
        );
        assert_eq!(
            jail.dir_for(crate::Hypervisor::CloudHypervisor, id),
            std::path::Path::new("/var/lib/burrow/jail/cloud-hypervisor/sbx-1a2b")
        );
    }

    /// Removing only the chroot left `<base>/<hypervisor>/<id>` behind empty
    /// for every VM the node ever ran.
    #[test]
    fn a_teardown_takes_the_vm_directory_and_nothing_above_it() {
        let jail = jail();
        let path = std::path::Path::new;
        for hypervisor in [
            crate::Hypervisor::Firecracker,
            crate::Hypervisor::CloudHypervisor,
        ] {
            let chroot = jail.chroot_for(hypervisor, "sbx_1");
            assert_eq!(jail.tree_of(&chroot), jail.dir_for(hypervisor, "sbx_1"));
        }
        for workdir in [
            "/var/lib/burrow/sandboxes/sbx_1",
            "/var/lib/burrow/jail/firecracker/root",
            "/var/lib/burrow/jail/firecracker/sbx-1/root/root",
            "/var/lib/burrow/jail/firecracker/sbx-1/other",
            "/var/lib/burrow/jail/../sandboxes/sbx-1/root",
            "/var/lib/burrow/jail/firecracker/../root",
        ] {
            assert_eq!(jail.tree_of(path(workdir)), path(workdir), "{workdir}");
        }
    }
}
