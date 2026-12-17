//! A sandbox's own identity, on Windows.
//!
//! Every sandbox of a template, and every clone of a snapshot, wakes holding
//! the same `MachineGuid`, which software reads as the install's own id. A
//! guest that answers as another sandbox than the one it last answered as
//! takes a fresh one. The machine SID stays: only Sysprep changes it.

/// `MachineGuid` as Windows writes it: a version 4 GUID, lower case.
pub fn machine_guid(mut id: [u8; 16]) -> String {
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The sandbox the identity on this disk was made for, so a resume or a
/// boot of the same sandbox keeps it.
#[cfg(windows)]
fn mark() -> std::path::PathBuf {
    crate::windows::win::state_dir().join("sandbox-id")
}

/// Makes this machine `sandbox_id`'s, unless it already is.
#[cfg(windows)]
pub fn assume(sandbox_id: &str) -> std::io::Result<()> {
    if sandbox_id.is_empty() || std::fs::read_to_string(mark()).is_ok_and(|id| id == sandbox_id) {
        return Ok(());
    }
    let guid = machine_guid(crate::windows::win::random());
    set_string(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid", &guid)?;
    std::fs::create_dir_all(crate::windows::win::state_dir())?;
    std::fs::write(mark(), sandbox_id)?;
    tracing::debug!(sandbox_id, "took a new machine guid");
    Ok(())
}

#[cfg(windows)]
pub(crate) fn set_string(key: &str, value: &str, data: &str) -> std::io::Result<()> {
    use crate::windows::win;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_SZ, RegSetKeyValueW};
    let (key_w, value_w, data_w) = (win::wide(key), win::wide(value), win::wide(data));
    // SAFETY: all three are NUL-terminated, and the length counts the NUL.
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            value_w.as_ptr(),
            REG_SZ,
            data_w.as_ptr().cast(),
            (data_w.len() * 2) as u32,
        )
    };
    match rc {
        0 => Ok(()),
        rc => Err(std::io::Error::from_raw_os_error(rc as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_guid_is_a_lower_case_version_4_guid() {
        let guid = machine_guid([0xff; 16]);
        assert_eq!(guid, "ffffffff-ffff-4fff-bfff-ffffffffffff");
        let guid = machine_guid([0; 16]);
        assert_eq!(guid, "00000000-0000-4000-8000-000000000000");
    }
}
