//! The file a guest boots from, kept beside its disk in its working
//! directory and carried wherever its state goes: snapshots, forks, moves and
//! stored state. A guest booted on a kernel boots its template's. A guest
//! booted by UEFI firmware boots the node's firmware, copied in when the
//! sandbox is made, so that a copy of the sandbox restores and reboots with
//! the firmware it booted, whatever the node it lands on ships.

use std::collections::HashSet;
use std::path::Path;

use burrow_vmm::{BootMethod, Guest};

pub const KERNEL: &str = "vmlinux";
pub const FIRMWARE: &str = "firmware.fd";
/// The node's initramfs, which mounts the root of a disk booted on a
/// kernel and delivers the node's agent into it. Linked in from the node for each boot rather than carried with
/// the guest: every boot gets the agent of the node it boots on.
pub const INITRAMFS: &str = "initramfs.cpio";

/// The boot file of a `guest_os` guest. A macOS guest boots from files of
/// its own beside its disk and reads neither.
pub fn file(guest_os: Guest) -> &'static str {
    match guest_os.boot() {
        BootMethod::Firmware => FIRMWARE,
        BootMethod::Kernel | BootMethod::Vz => KERNEL,
    }
}

/// What a working directory shares with its template or source by hard link,
/// which a jail must not take ownership of: its boot files and its images.
pub fn shared() -> HashSet<String> {
    [KERNEL, FIRMWARE, INITRAMFS, crate::rootdisk::IMAGE]
        .map(String::from)
        .into_iter()
        .chain((0..crate::datadisk::MAX).map(crate::datadisk::image))
        .collect()
}

/// Links the node's initramfs, `node`, into the working directory of the VM
/// `spec` boots, where its boot names one.
pub async fn take_initramfs(spec: &burrow_vmm::MachineSpec, node: &Path) -> std::io::Result<()> {
    let burrow_vmm::Boot::Kernel {
        initramfs: Some(name),
        ..
    } = &spec.boot
    else {
        return Ok(());
    };
    let dest = spec.workdir.join(name);
    let _ = tokio::fs::remove_file(&dest).await;
    crate::rootdisk::link_or_clone(node, &dest).await.map(drop)
}

/// The `Boot` of a firmware guest whose firmware is in its working directory.
pub fn firmware_boot() -> burrow_vmm::Boot {
    burrow_vmm::Boot::Firmware {
        firmware: Some(FIRMWARE.into()),
    }
}

/// Puts `firmware` into `workdir` as the guest's boot file, unless the one
/// there already is it. Copied rather than linked: the node's firmware sits on
/// another filesystem, and it is a few MiB.
pub async fn take_firmware(firmware: &Path, workdir: &Path) -> std::io::Result<()> {
    let dest = workdir.join(FIRMWARE);
    if crate::kernels::digest_unfollowed(&dest).await?
        == Some(crate::kernels::digest(firmware).await?)
    {
        return Ok(());
    }
    // Made afresh, never written through: the working directory may be a
    // jail's, where whatever sits at the name could be a link out of it.
    let next = workdir.join(format!("{FIRMWARE}.next"));
    let _ = tokio::fs::remove_file(&next).await;
    let mut to = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&next)
        .await?;
    tokio::io::copy(&mut tokio::fs::File::open(firmware).await?, &mut to).await?;
    to.sync_all().await?;
    tokio::fs::rename(&next, &dest).await
}
