//! The file limits a jailed VMM runs under.
//!
//! `RLIMIT_FSIZE` bounds how far a VMM taken over by its guest can grow any
//! file it may write. The largest it has reason to write is its memory
//! snapshot or a drive, so the limit is the guest's memory with its hotplug
//! region plus every drive, which no legitimate write passes. It is set as
//! the VMM starts and raised once a restore's drives are in place and
//! whenever a drive is attached or grown.

use std::path::Path;

use crate::MachineSpec;

/// The descriptors a VMM may hold open: its drives, tap queues, vsock
/// connections and sockets, with room to spare.
pub(crate) const OPEN_FILES: u64 = 4096;

/// Room for the small files a VMM writes beside its memory and drives: the
/// snapshot's device state, its sockets and logs.
const SLACK_BYTES: u64 = 64 << 20;

/// The largest file `spec`'s VMM may write, from its drives as they are now.
pub(crate) fn file_size_limit(spec: &MachineSpec) -> u64 {
    file_size_limit_with(spec, &[])
}

/// [`file_size_limit`], counting `extra` drives not in `spec` yet.
pub(crate) fn file_size_limit_with(spec: &MachineSpec, extra: &[&str]) -> u64 {
    let memory = u64::from(spec.memory.mib + spec.memory.hotplug_mib) << 20;
    let drives: u64 = spec
        .devices
        .drives
        .iter()
        .map(|drive| drive.path.as_str())
        .chain(extra.iter().copied())
        .map(|path| drive_size(&spec.workdir, path))
        .sum();
    memory + drives + SLACK_BYTES
}

fn drive_size(workdir: &Path, path: &str) -> u64 {
    std::fs::metadata(workdir.join(path)).map_or(0, |meta| meta.len())
}

/// Raises `pid`'s file size limit, soft and hard, to `bytes` where it is
/// lower. Never lowers it: a drive attached since the spec was written still
/// counts.
#[cfg(target_os = "linux")]
pub(crate) fn raise_file_size(pid: u32, bytes: u64) -> std::io::Result<()> {
    if file_size(pid)? >= bytes {
        return Ok(());
    }
    let limit = libc::rlimit64 {
        rlim_cur: bytes,
        rlim_max: bytes,
    };
    // SAFETY: prlimit64 reads `limit` and writes nothing back here.
    let set = unsafe {
        libc::prlimit64(
            pid as libc::pid_t,
            libc::RLIMIT_FSIZE,
            &limit,
            std::ptr::null_mut(),
        )
    };
    if set < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Raises `pid`'s file size limit by `bytes`, for a drive it is given.
#[cfg(target_os = "linux")]
pub(crate) fn grow_file_size(pid: u32, bytes: u64) -> std::io::Result<()> {
    raise_file_size(pid, file_size(pid)?.saturating_add(bytes))
}

#[cfg(target_os = "linux")]
fn file_size(pid: u32) -> std::io::Result<u64> {
    let mut current = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit64 with no new limit only writes `current`.
    let got = unsafe {
        libc::prlimit64(
            pid as libc::pid_t,
            libc::RLIMIT_FSIZE,
            std::ptr::null(),
            &mut current,
        )
    };
    if got < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(current.rlim_max)
}

/// The one child of `pid`, which for a jail helper is the VMM.
#[cfg(target_os = "linux")]
pub(crate) fn only_child(pid: u32) -> std::io::Result<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?
        .split_whitespace()
        .next()
        .and_then(|child| child.parse().ok())
        .ok_or_else(|| std::io::Error::other(format!("process {pid} has no child")))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn raise_file_size(_pid: u32, _bytes: u64) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn grow_file_size(_pid: u32, _bytes: u64) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn only_child(pid: u32) -> std::io::Result<u32> {
    Ok(pid)
}

/// Sets the calling process's file size and open file limits, for a helper
/// about to exec a VMM.
#[cfg(target_os = "linux")]
pub(crate) fn confine_self(file_size: u64) -> std::io::Result<()> {
    for (resource, value) in [
        (libc::RLIMIT_FSIZE, file_size),
        (libc::RLIMIT_NOFILE, OPEN_FILES),
    ] {
        let limit = libc::rlimit64 {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: setrlimit64 only reads `limit`.
        if unsafe { libc::setrlimit64(resource, &limit) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_covers_memory_and_every_drive() {
        let dir = std::env::temp_dir().join(format!("burrow-rlimit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::File::create(dir.join("rootfs.ext4"))
            .unwrap()
            .set_len(3 << 30)
            .unwrap();
        std::fs::File::create(dir.join("volume0.img"))
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let backend = crate::Backend::CloudHypervisor(crate::CloudHypervisorConfig {
            bin: "cloud-hypervisor".into(),
            firmware: "fw".into(),
            jail: crate::ChJail {
                helper: "/proc/self/exe".into(),
                uid: 1,
                gid: 1,
            },
            is_memory_on_demand: false,
            is_snapshot_resident_only: false,
        });
        let mut spec = MachineSpec::new("sbx", &dir, backend);
        spec.memory.mib = 512;
        spec.memory.hotplug_mib = 1536;
        spec.devices.drives = vec![crate::DriveSpec::root_ro("rootfs.ext4")];
        assert_eq!(file_size_limit(&spec), (2 << 30) + (3 << 30) + SLACK_BYTES);
        assert_eq!(
            file_size_limit_with(&spec, &["volume0.img"]),
            (2 << 30) + (4 << 30) + SLACK_BYTES
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
