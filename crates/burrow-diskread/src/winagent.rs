//! Installing the agent on a Windows disk before its first boot.
//!
//! An imported Windows disk gets the agent as a Windows template build
//! installs it: the binary at `C:\burrow\burrow-guest.exe`, and the
//! `burrow-guest` service in the control set Windows boots with, holding the
//! values `burrow-guest.exe install` has the Service Control Manager write.
//! Windows reads the service at boot and starts it. The binary is put with
//! [`crate::ntfsput`] and the service with [`crate::hive`]; a disk that
//! has the service already has its binary replaced and its service set
//! again. Only a volume Windows left shut down cleanly is changed.
//!
//! The agent reaches the host over virtio-vsock. Windows binds the device
//! at boot to a driver its driver store holds, and a driver added offline
//! would also need its catalog in the catalog database, which is not
//! written outside Windows, so a disk whose store has no `viosock` driver
//! is refused before anything is written.

use serde::{Deserialize, Serialize};

use ntfs::Ntfs;

use crate::hive::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ, sz};
use crate::ntfsput::Writer;
use crate::winname::{
    Error, HiveFile, Volume, check_shut_down, current_set, ntfs_error, on_windows, open, read_all,
};

/// The service, its directory under the system drive and its binary.
pub const SERVICE: &str = "burrow-guest";
const DIR: &str = "burrow";
const EXE: &str = "burrow-guest.exe";
const FILE_REPOSITORY: [&str; 4] = ["Windows", "System32", "DriverStore", "FileRepository"];
const CURRENT_VERSION: [&str; 3] = ["Microsoft", "Windows NT", "CurrentVersion"];
/// The most driver packages a driver store is read for.
const MAX_DRIVERS: usize = 1 << 16;

/// What installing the agent did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    /// The control set written, `ControlSet001` or another.
    pub control_set: String,
    /// The disk had the service, whose binary was replaced.
    pub was_installed: bool,
    /// Windows holds the virtio network driver, without which a sandbox
    /// has no network.
    pub has_network_driver: bool,
}

/// The values of the service running the agent at `path`, as the guest's
/// `install` creates it: its own process, started at boot as LocalSystem,
/// restarted after any exit that is not a clean stop, at once and then
/// after a second.
fn service(path: &str) -> Vec<(&'static str, u32, Vec<u8>)> {
    let dword = |value: u32| value.to_le_bytes().to_vec();
    let mut failure = Vec::new();
    // Reset period, no reboot message or command, three actions, and where
    // the actions start; then each action's type, restart, and delay.
    for field in [86_400u32, 0, 0, 3, 20, 1, 0, 1, 1000, 1, 1000] {
        failure.extend_from_slice(&field.to_le_bytes());
    }
    vec![
        ("Type", REG_DWORD, dword(0x10)),
        ("Start", REG_DWORD, dword(2)),
        ("ErrorControl", REG_DWORD, dword(1)),
        (
            "ImagePath",
            REG_EXPAND_SZ,
            sz(&format!("\"{path}\" service")),
        ),
        ("DisplayName", REG_SZ, sz("Burrow guest agent")),
        ("ObjectName", REG_SZ, sz("LocalSystem")),
        (
            "Description",
            REG_SZ,
            sz("Serves the burrow node daemon over vsock."),
        ),
        ("FailureActions", REG_BINARY, failure),
        ("FailureActionsOnNonCrashFailures", REG_DWORD, dword(1)),
    ]
}

/// Installs `agent` on the Windows installation on the GPT disk `image` of
/// `len` bytes.
pub fn install(image: &std::fs::File, len: u64, agent: &[u8]) -> Result<Installed, Error> {
    on_windows(image, len, |ntfs, volume| {
        install_volume(ntfs, volume, agent)
    })
}

/// The driver packages in the driver store, by INF name in lower case.
fn staged_drivers(ntfs: &Ntfs, volume: &mut Volume) -> Result<Vec<String>, Error> {
    let failed = ntfs_error("reading the driver store");
    let Some(store) = open(ntfs, volume, &FILE_REPOSITORY)? else {
        return Ok(Vec::new());
    };
    let index = store.directory_index(volume).map_err(&failed)?;
    let mut entries = index.entries();
    let mut names = Vec::new();
    while let Some(entry) = entries.next(volume) {
        if names.len() == MAX_DRIVERS {
            return Err("the driver store holds more packages than Windows installs".into());
        }
        if let Some(key) = entry.map_err(&failed)?.key() {
            let name = key.map_err(&failed)?.name().to_string_lossy();
            if let Some((inf, _)) = name.to_ascii_lowercase().split_once(".inf_") {
                names.push(inf.to_string());
            }
        }
    }
    Ok(names)
}

/// The drive Windows is installed on, `C:` unless SystemRoot names another.
fn system_drive(ntfs: &Ntfs, volume: &mut Volume) -> Result<String, Error> {
    let software = HiveFile::open(ntfs, volume, "SOFTWARE")?;
    let hive = &software.hive;
    let root = hive
        .path(hive.root()?, &CURRENT_VERSION)?
        .map(|key| hive.string(key, "SystemRoot"))
        .transpose()?
        .flatten();
    Ok(match root.as_deref().map(str::as_bytes) {
        Some([letter, b':', ..]) if letter.is_ascii_alphabetic() => {
            format!("{}:", letter.to_ascii_uppercase() as char)
        }
        _ => "C:".into(),
    })
}

fn install_volume(ntfs: &Ntfs, volume: &mut Volume, agent: &[u8]) -> Result<Installed, Error> {
    check_shut_down(ntfs, volume)?;
    let drivers = staged_drivers(ntfs, volume)?;
    if !drivers.iter().any(|inf| inf == "viosock") {
        return Err(
            "Windows has no virtio-vsock driver (viosock), which the agent reaches the host \
             through; install it from the virtio-win drivers (the virtio-win guest tools, or \
             pnputil /add-driver viosock.inf /install), shut Windows down, and import the disk \
             again"
                .into(),
        );
    }
    let path = format!("{}\\{DIR}\\{EXE}", system_drive(ntfs, volume)?);
    let mut system = HiveFile::open(ntfs, volume, "SYSTEM")?;
    let (control_set, set) = current_set(&system.hive)?;
    let hive = &mut system.hive;
    let services = hive
        .subkey(set, "Services")?
        .ok_or("the SYSTEM hive has no Services key")?;
    let was_installed = hive.subkey(services, SERVICE)?.is_some();
    let key = hive.add_key(services, SERVICE)?;
    for (name, kind, data) in service(&path) {
        hive.set_value(key, name, kind, &data)?;
    }

    let mut writer = Writer::new(ntfs, volume)?;
    writer.put(DIR, EXE, agent)?;
    let used = system.hive.len() as u64;
    if used > system.extents.initialized {
        writer.initialize(system.record, used)?;
        system.extents.initialized = used;
    }
    writer.commit()?;
    system.save(volume)?;

    let file = open(ntfs, volume, &[DIR, EXE])?
        .ok_or("the agent is not on the Windows volume after it was written")?;
    if read_all(volume, &file)? != agent {
        return Err("the agent does not read back from the Windows volume as written".into());
    }
    let written = HiveFile::open(ntfs, volume, "SYSTEM")?.hive;
    let (_, set) = current_set(&written)?;
    let key = written
        .path(set, &["Services", SERVICE])?
        .ok_or("the agent's service is not in the SYSTEM hive after it was written")?;
    if written.value_of(key, "ImagePath")?
        != Some((REG_EXPAND_SZ, sz(&format!("\"{path}\" service"))))
    {
        return Err("the agent's service does not read back as written".into());
    }
    Ok(Installed {
        control_set,
        was_installed,
        has_network_driver: drivers.iter().any(|inf| inf == "netkvm"),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use super::*;
    use crate::winname::CONFIG;
    use crate::winname::testing::{fixture, on_volume, patch, whole};

    const PATH: &str = r"C:\burrow\burrow-guest.exe";

    /// A value of the service: its name, type and data.
    type Value = (String, u32, Vec<u8>);

    /// An agent of `len` bytes that no two lengths share a prefix of.
    fn agent(len: usize) -> Vec<u8> {
        let mut state = len as u32 | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    /// The agent's data and service values as the disk holds them.
    fn installed(image: &std::fs::File, len: u64) -> (Vec<u8>, Vec<Value>) {
        on_volume(image, len, |ntfs, volume| {
            let file = open(ntfs, volume, &[DIR, EXE]).unwrap().unwrap();
            let data = read_all(volume, &file).unwrap();
            let system = HiveFile::open(ntfs, volume, "SYSTEM").unwrap().hive;
            let (_, set) = current_set(&system).unwrap();
            let key = system.path(set, &["Services", SERVICE]).unwrap().unwrap();
            let values = service(PATH)
                .into_iter()
                .map(|(name, _, _)| {
                    let (kind, data) = system.value_of(key, name).unwrap().unwrap();
                    (name.to_string(), kind, data)
                })
                .collect();
            (data, values)
        })
    }

    fn free_clusters(image: &std::fs::File, len: u64) -> u64 {
        on_volume(image, len, |ntfs, volume| {
            Writer::new(ntfs, volume).unwrap().free_clusters()
        })
    }

    #[test]
    fn the_agent_is_installed_as_a_windows_build_installs_it() {
        let (image, len) = fixture();
        let free = free_clusters(&image, len);
        let first = agent(300_000);
        assert_eq!(
            install(&image, len, &first).unwrap(),
            Installed {
                control_set: "ControlSet001".into(),
                was_installed: false,
                has_network_driver: true,
            }
        );
        let (data, values) = installed(&image, len);
        assert!(data == first);
        let expected: Vec<_> = service(PATH)
            .into_iter()
            .map(|(name, kind, data)| (name.to_string(), kind, data))
            .collect();
        assert_eq!(values, expected);
        assert_eq!(
            values[3].2,
            sz(r#""C:\burrow\burrow-guest.exe" service"#),
            "the path SetupComplete installs from"
        );
        let used = free - free_clusters(&image, len);
        assert_eq!(used, 300_000u64.div_ceil(4096), "the agent's clusters");
        on_volume(&image, len, |ntfs, volume| {
            for path in [
                &["Windows"][..],
                &["hiberfil.sys"],
                &CONFIG,
                &FILE_REPOSITORY,
            ] {
                assert!(open(ntfs, volume, path).unwrap().is_some(), "{path:?}");
            }
        });

        // Installed again, as over a disk that has the agent: the binary is
        // replaced and its old clusters freed.
        let second = agent(9000);
        let again = install(&image, len, &second).unwrap();
        assert!(again.was_installed);
        let (data, values) = installed(&image, len);
        assert!(data == second);
        assert_eq!(values, expected);
        assert_eq!(free - free_clusters(&image, len), 3);
    }

    #[test]
    fn a_disk_without_the_vsock_driver_is_refused_and_left_alone() {
        let (image, len) = fixture();
        let mut bytes = whole(&image, len);
        let viosock: Vec<u8> = "viosock.inf_"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut found = 0;
        for at in 0..bytes.len() - viosock.len() {
            if bytes[at..at + viosock.len()] == viosock[..] {
                bytes[at + 12] = b'x';
                found += 1;
            }
        }
        assert!(found > 0);
        image.write_all_at(&bytes, 0).unwrap();
        let err = install(&image, len, &agent(5000)).unwrap_err();
        assert!(err.contains("viosock"), "{err}");
        assert!(whole(&image, len) == bytes);
    }

    #[test]
    fn a_hibernated_volume_or_a_dirty_hive_is_refused_and_left_alone() {
        let (image, len) = fixture();
        patch(&image, len, &["hiberfil.sys"], 0, b"HIBR");
        let before = whole(&image, len);
        let err = install(&image, len, &agent(5000)).unwrap_err();
        assert!(err.contains("hibernated"), "{err}");
        assert!(whole(&image, len) == before);

        let (image, len) = fixture();
        let system = [&CONFIG[..], &["SYSTEM"]].concat();
        patch(&image, len, &system, 8, &1u32.to_le_bytes());
        let before = whole(&image, len);
        let err = install(&image, len, &agent(5000)).unwrap_err();
        assert!(err.contains("checksum") || err.contains("cleanly"), "{err}");
        assert!(whole(&image, len) == before);
    }

    /// Fills the root directory's index past what one block holds, through
    /// the splits that takes.
    #[test]
    fn a_full_index_block_is_split() {
        let (image, len) = fixture();
        let names: Vec<String> = (0..120)
            .map(|n| format!("d{:03}", (n * 37) % 120))
            .collect();
        for name in &names {
            on_volume(&image, len, |ntfs, volume| {
                let mut writer = Writer::new(ntfs, volume).unwrap();
                writer.put(name, "f", name.as_bytes()).unwrap();
                writer.commit().unwrap();
            });
        }
        install(&image, len, &agent(5000)).unwrap();
        on_volume(&image, len, |ntfs, volume| {
            for name in &names {
                let file = open(ntfs, volume, &[name, "f"]).unwrap().unwrap();
                assert_eq!(read_all(volume, &file).unwrap(), name.as_bytes());
            }
            let root = ntfs.root_directory(volume).unwrap();
            let index = root.directory_index(volume).unwrap();
            let mut entries = index.entries();
            let mut listed = Vec::new();
            while let Some(entry) = entries.next(volume) {
                let key = entry.unwrap().key().unwrap().unwrap();
                listed.push(key.name().to_string_lossy().to_uppercase());
            }
            let mut sorted = listed.clone();
            sorted.sort();
            assert_eq!(listed, sorted);
            assert!(listed.len() > names.len());
        });
    }

    /// Writes the fixture with the agent installed, and with the root
    /// directory filled as [`a_full_index_block_is_split`] fills it, to
    /// `$BURROW_NTFS_OUT`, for checking with ntfs-3g.
    #[test]
    #[ignore]
    fn write_installed_images() {
        let out = std::path::PathBuf::from(std::env::var("BURROW_NTFS_OUT").unwrap());
        let (image, len) = fixture();
        install(&image, len, &agent(300_000)).unwrap();
        std::fs::write(out.join("installed.img"), whole(&image, len)).unwrap();
        std::fs::write(out.join("agent"), agent(300_000)).unwrap();
        for n in 0..120 {
            on_volume(&image, len, |ntfs, volume| {
                let mut writer = Writer::new(ntfs, volume).unwrap();
                writer.put(&format!("d{n:03}"), "f", b"x").unwrap();
                writer.commit().unwrap();
            });
        }
        install(&image, len, &agent(9000)).unwrap();
        std::fs::write(out.join("filled.img"), whole(&image, len)).unwrap();
    }
}
