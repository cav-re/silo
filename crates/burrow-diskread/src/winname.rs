//! Naming a Windows disk before its first boot.
//!
//! Windows takes a new computer name only at boot, so a guest renamed once
//! running must restart. Written into the disk's registry first, the name is
//! the one Windows boots with. The NTFS volume is read with `ntfs` and only
//! the clusters of the hive files are written, in place: no file grows,
//! moves or changes size, so nothing of NTFS's own needs changing. A volume
//! or hive Windows would have to recover first is refused, and the guest
//! then renames itself.

use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt as _;

use ntfs::attribute_value::NtfsAttributeValue;
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::NtfsVolumeFlags;
use ntfs::{Ntfs, NtfsAttributeFlags, NtfsFile, NtfsReadSeek as _};
use serde::{Deserialize, Serialize};

use crate::gpt::{self, Partition};
use crate::hive::{self, Hive};

pub type Error = String;

/// The largest hive file read.
pub(crate) const MAX_HIVE: u64 = 512 << 20;
/// The longest NetBIOS name, which Windows cuts the host name to.
const NETBIOS_LEN: usize = 15;

pub(crate) const CONFIG: [&str; 3] = ["Windows", "System32", "config"];
const COMPUTER_NAME: [&str; 3] = ["Control", "ComputerName", "ComputerName"];
const TCPIP: [&str; 3] = ["Services", "Tcpip", "Parameters"];
const WINLOGON: [&str; 4] = ["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"];

/// The names a computer goes by, as `SetComputerNameExW` derives them from
/// its DNS host name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    pub host: String,
    pub netbios: String,
}

impl Names {
    /// The names for host name `host`: one DNS label of letters, digits
    /// and hyphens, not all digits, whose first 15 characters, in capitals,
    /// are the NetBIOS name.
    pub fn new(host: &str) -> Result<Self, Error> {
        let is_label = (1..=63).contains(&host.len())
            && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !host.starts_with('-')
            && !host.ends_with('-')
            && !host.bytes().all(|b| b.is_ascii_digit());
        if !is_label {
            return Err(format!("{host:?} is not a computer name Windows takes"));
        }
        Ok(Self {
            host: host.to_string(),
            netbios: host[..host.len().min(NETBIOS_LEN)].to_ascii_uppercase(),
        })
    }
}

/// What naming a disk did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// The computer name the disk had.
    pub was: String,
    /// The control set written, `ControlSet001` or another.
    pub control_set: String,
    /// Whether automatic logon was pointed at the new name too.
    pub is_logon_renamed: bool,
}

/// A partition of the image, read as a file of its own.
pub(crate) struct Volume<'a> {
    image: &'a std::fs::File,
    part: Partition,
    at: u64,
}

impl Volume<'_> {
    fn check(&self, position: u64, len: usize) -> Result<u64, Error> {
        match position.checked_add(len as u64) {
            Some(end) if end <= self.part.len => Ok(self.part.start + position),
            _ => Err("a read or write lies outside the Windows volume".into()),
        }
    }

    /// Reads `buf.len()` bytes at `position` on the volume.
    pub(crate) fn read_at(&self, position: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.image
            .read_exact_at(buf, self.check(position, buf.len())?)
            .map_err(|err| format!("reading the disk: {err}"))
    }

    /// Writes `data` at `position` on the volume.
    pub(crate) fn write_at(&self, position: u64, data: &[u8]) -> Result<(), Error> {
        self.image
            .write_all_at(data, self.check(position, data.len())?)
            .map_err(|err| format!("writing the disk: {err}"))
    }
}

impl Read for Volume<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.part.len.saturating_sub(self.at);
        let len = (buf.len() as u64).min(left) as usize;
        let read = self
            .image
            .read_at(&mut buf[..len], self.part.start + self.at)?;
        self.at += read as u64;
        Ok(read)
    }
}

impl Seek for Volume<'_> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => self.part.len.checked_add_signed(by),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
        };
        self.at = at.ok_or_else(|| std::io::Error::other("seek outside the partition"))?;
        Ok(self.at)
    }
}

pub(crate) fn ntfs_error(what: &str) -> impl Fn(ntfs::NtfsError) -> Error + '_ {
    move |err| format!("{what}: {err}")
}

/// The file at `path` from the root of the volume, when there is one.
pub(crate) fn open<'n>(
    ntfs: &'n Ntfs,
    volume: &mut Volume,
    path: &[&str],
) -> Result<Option<NtfsFile<'n>>, Error> {
    let failed = ntfs_error("reading the Windows volume");
    let mut file = ntfs.root_directory(volume).map_err(&failed)?;
    for name in path {
        let next = {
            let index = file.directory_index(volume).map_err(&failed)?;
            let mut finder = index.finder();
            match NtfsFileNameIndex::find(&mut finder, ntfs, volume, name) {
                None => return Ok(None),
                Some(entry) => entry
                    .map_err(&failed)?
                    .to_file(ntfs, volume)
                    .map_err(&failed)?,
            }
        };
        file = next;
    }
    Ok(Some(file))
}

/// A file's data where it lies on the volume: runs of (offset in the file,
/// length, position on the volume), the file's length, and how much of it
/// has been written.
pub(crate) struct Extents {
    runs: Vec<(u64, u64, u64)>,
    len: u64,
    pub(crate) initialized: u64,
}

impl Extents {
    /// The runs of `file`'s data, which must be plain clusters: not
    /// resident, compressed, encrypted or sparse.
    fn of(volume: &mut Volume, file: &NtfsFile) -> Result<Self, Error> {
        let failed = ntfs_error("reading a hive's place on the volume");
        let item = file
            .data(volume, "")
            .ok_or("a hive file has no data")?
            .map_err(&failed)?;
        let attribute = item.to_attribute().map_err(&failed)?;
        let flags = attribute.flags();
        if flags.intersects(
            NtfsAttributeFlags::COMPRESSED
                | NtfsAttributeFlags::ENCRYPTED
                | NtfsAttributeFlags::SPARSE,
        ) {
            return Err("a hive file is compressed, encrypted or sparse".into());
        }
        let len = attribute.value_length();
        let NtfsAttributeValue::NonResident(value) = attribute.value(volume).map_err(&failed)?
        else {
            return Err("a hive file's data is not stored in plain clusters".into());
        };
        let mut runs = Vec::new();
        let mut at = 0;
        for run in value.data_runs() {
            let run = run.map_err(&failed)?;
            let position = run
                .data_position()
                .value()
                .ok_or("a hive file has a sparse run")?;
            runs.push((at, run.allocated_size(), position.get()));
            at += run.allocated_size();
        }
        if at < len {
            return Err("a hive file's runs are shorter than the file".into());
        }
        // The non-resident header's initialized size: Windows grows a hive
        // file ahead of its bins, and the data past this size reads as zeros
        // whatever the clusters hold. The header is read from the volume, so
        // it must not cross the last two bytes of a sector, which a file
        // record keeps its update sequence in.
        let header = attribute
            .position()
            .value()
            .ok_or("a hive file's attribute has no place")?
            .get();
        if (header..header + 0x40).any(|at| at % 512 >= 510) {
            return Err("a hive file's attribute crosses a sector of its record".into());
        }
        let mut raw = [0; 0x40];
        volume
            .seek(SeekFrom::Start(header))
            .and_then(|_| volume.read_exact(&mut raw))
            .map_err(|err| format!("reading a hive's attribute: {err}"))?;
        let initialized = u64::from_le_bytes(raw[0x38..0x40].try_into().unwrap());
        if raw[8] != 1 || initialized > len {
            return Err("a hive file's attribute is damaged".into());
        }
        Ok(Self {
            runs,
            len,
            initialized,
        })
    }

    fn read(&self, volume: &Volume) -> Result<Vec<u8>, Error> {
        if self.len > MAX_HIVE {
            return Err("a hive file is larger than any Windows writes".into());
        }
        let mut bytes = vec![0; self.len as usize];
        for &(at, len, position) in &self.runs {
            let Some(chunk) = bytes.get_mut(at as usize..(at + len).min(self.initialized) as usize)
            else {
                break;
            };
            volume.read_at(position, chunk)?;
        }
        Ok(bytes)
    }

    /// Writes `data` at `offset` in the file, run by run, within what has
    /// been written of it.
    fn write(&self, volume: &Volume, offset: u64, mut data: &[u8]) -> Result<(), Error> {
        if offset + data.len() as u64 > self.initialized {
            return Err("a write lies past what a hive file holds".into());
        }
        let mut offset = offset;
        while !data.is_empty() {
            let &(at, len, position) = self
                .runs
                .iter()
                .find(|(at, len, _)| (*at..at + len).contains(&offset))
                .ok_or("a write lies past a hive file's runs")?;
            let take = ((at + len - offset) as usize).min(data.len());
            volume.write_at(position + (offset - at), &data[..take])?;
            offset += take as u64;
            data = &data[take..];
        }
        Ok(())
    }
}

/// A hive of the installation, with its file's record and where its data
/// lies.
pub(crate) struct HiveFile {
    pub(crate) hive: Hive,
    pub(crate) record: u64,
    pub(crate) extents: Extents,
}

impl HiveFile {
    /// Opens the hive `name` in `\Windows\System32\config`, refusing one
    /// that is dirty or whose logs hold changes it does not.
    pub(crate) fn open(ntfs: &Ntfs, volume: &mut Volume, name: &str) -> Result<Self, Error> {
        fn path(name: &str) -> Vec<&str> {
            [&CONFIG[..], &[name]].concat()
        }
        let file = open(ntfs, volume, &path(name))?
            .ok_or_else(|| format!("the installation has no {name} hive"))?;
        let record = file.file_record_number();
        let extents = Extents::of(volume, &file)?;
        let hive = Hive::open(extents.read(volume)?).map_err(|err| format!("{name}: {err}"))?;
        for log in [format!("{name}.LOG1"), format!("{name}.LOG2")] {
            let Some(file) = open(ntfs, volume, &path(&log))? else {
                continue;
            };
            if hive::log_has_newer(hive.sequence(), &read_all(volume, &file)?) {
                return Err(format!(
                    "{log} holds changes {name} does not; Windows replays them on the next boot"
                ));
            }
        }
        Ok(Self {
            hive,
            record,
            extents,
        })
    }

    /// Writes back every page that changed, the base block last.
    pub(crate) fn save(&mut self, volume: &Volume) -> Result<(), Error> {
        if self.hive.len() as u64 > self.extents.initialized {
            return Err("the hive grew past the part of its file Windows wrote".into());
        }
        self.hive.seal();
        let mut pages: Vec<(usize, &[u8])> = self.hive.changed().collect();
        pages.rotate_left(1);
        for (at, page) in pages {
            self.extents.write(volume, at as u64, page)?;
        }
        Ok(())
    }
}

/// A file's data, whatever its storage, up to [`MAX_HIVE`].
pub(crate) fn read_all(volume: &mut Volume, file: &NtfsFile) -> Result<Vec<u8>, Error> {
    let failed = ntfs_error("reading a hive's log");
    let Some(item) = file.data(volume, "") else {
        return Ok(Vec::new());
    };
    let item = item.map_err(&failed)?;
    let attribute = item.to_attribute().map_err(&failed)?;
    if attribute.value_length() > MAX_HIVE {
        return Err("a hive's log is larger than any Windows writes".into());
    }
    let mut value = attribute.value(volume).map_err(&failed)?;
    let mut bytes = vec![0; attribute.value_length() as usize];
    let mut at = 0;
    while at < bytes.len() {
        match value.read(volume, &mut bytes[at..]).map_err(&failed)? {
            0 => break,
            read => at += read,
        }
    }
    bytes.truncate(at);
    Ok(bytes)
}

/// Whether the volume was left hibernated, by a hibernation or by Fast
/// Startup: Windows resumes it as it was, and anything written meanwhile is
/// lost or worse.
fn is_hibernated(ntfs: &Ntfs, volume: &mut Volume) -> Result<bool, Error> {
    let Some(file) = open(ntfs, volume, &["hiberfil.sys"])? else {
        return Ok(false);
    };
    let failed = ntfs_error("reading hiberfil.sys");
    let Some(item) = file.data(volume, "") else {
        return Ok(false);
    };
    let item = item.map_err(&failed)?;
    let attribute = item.to_attribute().map_err(&failed)?;
    let mut value = attribute.value(volume).map_err(&failed)?;
    let mut magic = [0; 4];
    let read = value.read(volume, &mut magic).map_err(&failed)?;
    Ok(read == 4 && magic.eq_ignore_ascii_case(b"hibr"))
}

/// Gives the Windows installation on the GPT disk `image` the computer name
/// `host` from its next boot: the NetBIOS name Windows boots with, the host
/// name TCP/IP registers, and automatic logon's domain when it logs on.
/// `len` is the image's length, which the confined namer cannot ask for.
pub fn name(image: &std::fs::File, len: u64, host: &str) -> Result<Named, Error> {
    let names = Names::new(host)?;
    on_windows(image, len, |ntfs, volume| name_volume(ntfs, volume, &names))
}

/// Runs `then` on the Windows volume of the GPT disk `image` of `len`
/// bytes, the basic data partition holding a SYSTEM hive, and flushes the
/// disk after it.
pub(crate) fn on_windows<T>(
    image: &std::fs::File,
    len: u64,
    then: impl FnOnce(&Ntfs, &mut Volume) -> Result<T, Error>,
) -> Result<T, Error> {
    for part in gpt::basic_data(image, len)? {
        let mut volume = Volume { image, part, at: 0 };
        let mut boot = [0; 11];
        volume.read_at(0, &mut boot)?;
        if &boot[3..] == b"-FVE-FS-" {
            return Err(
                "the Windows volume is encrypted with BitLocker; decrypt it (manage-bde -off C:) \
                 and shut Windows down"
                    .into(),
            );
        }
        let Ok(mut ntfs) = Ntfs::new(&mut volume) else {
            continue;
        };
        ntfs.read_upcase_table(&mut volume)
            .map_err(ntfs_error("reading the Windows volume"))?;
        let system = [&CONFIG[..], &["SYSTEM"]].concat();
        if open(&ntfs, &mut volume, &system)?.is_none() {
            continue;
        }
        let done = then(&ntfs, &mut volume)?;
        image
            .sync_data()
            .map_err(|err| format!("flushing the disk: {err}"))?;
        return Ok(done);
    }
    Err("the disk has no Windows installation".into())
}

/// Refuses a volume Windows would not boot as it was left: not shut down
/// cleanly, or hibernated.
pub(crate) fn check_shut_down(ntfs: &Ntfs, volume: &mut Volume) -> Result<(), Error> {
    let info = ntfs
        .volume_info(volume)
        .map_err(ntfs_error("reading the Windows volume"))?;
    if info.flags().contains(NtfsVolumeFlags::IS_DIRTY) {
        return Err("the Windows volume was not shut down cleanly".into());
    }
    if is_hibernated(ntfs, volume)? {
        return Err("Windows was hibernated or shut down with Fast Startup".into());
    }
    Ok(())
}

/// The control set Windows boots with, by name and key.
pub(crate) fn current_set(hive: &Hive) -> Result<(String, hive::Key), Error> {
    let root = hive.root()?;
    let current = hive
        .path(root, &["Select"])?
        .map(|select| hive.dword(select, "Current"))
        .transpose()?
        .flatten()
        .ok_or("the SYSTEM hive names no current control set")?;
    let control_set = format!("ControlSet{current:03}");
    let set = hive
        .subkey(root, &control_set)?
        .ok_or_else(|| format!("the SYSTEM hive has no {control_set}"))?;
    Ok((control_set, set))
}

fn name_volume(ntfs: &Ntfs, volume: &mut Volume, names: &Names) -> Result<Named, Error> {
    check_shut_down(ntfs, volume)?;
    let mut system = HiveFile::open(ntfs, volume, "SYSTEM")?;
    let hive = &system.hive;
    let (control_set, set) = current_set(hive)?;
    let missing = |path: &[&str]| format!("the SYSTEM hive has no {}", path.join("\\"));
    let computer = hive
        .path(set, &COMPUTER_NAME)?
        .ok_or_else(|| missing(&COMPUTER_NAME))?;
    let tcpip = hive.path(set, &TCPIP)?.ok_or_else(|| missing(&TCPIP))?;
    let was = hive.string(computer, "ComputerName")?.unwrap_or_default();

    // Automatic logon names the machine as its account's domain; the SOFTWARE
    // hive is opened, and refused if dirty, before anything is written.
    let mut software = HiveFile::open(ntfs, volume, "SOFTWARE")?;
    let winlogon = software.hive.path(software.hive.root()?, &WINLOGON)?;
    let logon = match winlogon {
        Some(key)
            if software
                .hive
                .string(key, "AutoAdminLogon")?
                .as_deref()
                .map(str::trim)
                == Some("1")
                && software.hive.string(key, "DefaultDomainName")?.is_some() =>
        {
            Some(key)
        }
        _ => None,
    };

    let hive = &mut system.hive;
    hive.set_string(computer, "ComputerName", &names.netbios)?;
    hive.set_string(tcpip, "NV Hostname", &names.host)?;
    hive.set_string(tcpip, "Hostname", &names.host)?;
    if let Some(key) = logon {
        software
            .hive
            .set_string(key, "DefaultDomainName", &names.netbios)?;
        software.save(volume)?;
    }
    system.save(volume)?;
    Ok(Named {
        was,
        control_set,
        is_logon_renamed: logon.is_some(),
    })
}

#[cfg(test)]
pub(crate) mod testing {
    //! The Windows fixture disk, for the tests of what writes to one.

    use super::*;

    /// The fixture disk (`tests/fixtures/make-windows.sh`), unpacked into a
    /// file of this test's own.
    pub(crate) fn fixture() -> (std::fs::File, u64) {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let packed =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/windows.img.gz");
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(packed).unwrap())
            .read_to_end(&mut bytes)
            .unwrap();
        let path = std::env::temp_dir().join(format!(
            "burrow-winname-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        (file, bytes.len() as u64)
    }

    /// Runs `then` on the fixture's Windows volume.
    pub(crate) fn on_volume<T>(
        image: &std::fs::File,
        len: u64,
        then: impl FnOnce(&Ntfs, &mut Volume) -> T,
    ) -> T {
        let part = gpt::basic_data(image, len).unwrap()[0];
        let mut volume = Volume { image, part, at: 0 };
        let mut ntfs = Ntfs::new(&mut volume).unwrap();
        ntfs.read_upcase_table(&mut volume).unwrap();
        then(&ntfs, &mut volume)
    }

    /// Overwrites the start of the file at `path` on the fixture's volume.
    pub(crate) fn patch(image: &std::fs::File, len: u64, path: &[&str], at: u64, bytes: &[u8]) {
        on_volume(image, len, |ntfs, volume| {
            let file = open(ntfs, volume, path).unwrap().unwrap();
            Extents::of(volume, &file)
                .unwrap()
                .write(volume, at, bytes)
                .unwrap();
        });
    }

    pub(crate) fn whole(image: &std::fs::File, len: u64) -> Vec<u8> {
        let mut bytes = vec![0; len as usize];
        image.read_exact_at(&mut bytes, 0).unwrap();
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const HOST: &str = "sbx-0123456789abcdef0123456789abcdef";

    #[test]
    fn the_disk_boots_under_the_new_name() {
        let (image, len) = fixture();
        let named = name(&image, len, HOST).unwrap();
        assert_eq!(
            named,
            Named {
                was: "WIN-TEMPLATE".into(),
                control_set: "ControlSet001".into(),
                is_logon_renamed: true,
            }
        );
        on_volume(&image, len, |ntfs, volume| {
            let system = HiveFile::open(ntfs, volume, "SYSTEM").unwrap().hive;
            let set = system
                .path(system.root().unwrap(), &["ControlSet001"])
                .unwrap()
                .unwrap();
            let names = system.path(set, &COMPUTER_NAME).unwrap().unwrap();
            assert_eq!(
                system.string(names, "ComputerName").unwrap().as_deref(),
                Some("SBX-0123456789A")
            );
            let tcpip = system.path(set, &TCPIP).unwrap().unwrap();
            for value in ["Hostname", "NV Hostname"] {
                assert_eq!(system.string(tcpip, value).unwrap().as_deref(), Some(HOST));
            }
            assert_eq!(
                system.string(tcpip, "NV Domain").unwrap().as_deref(),
                Some("")
            );
            let active = system
                .path(set, &["Control", "ComputerName", "ActiveComputerName"])
                .unwrap()
                .unwrap();
            assert_eq!(
                system.string(active, "ComputerName").unwrap().as_deref(),
                Some("WIN-TEMPLATE"),
                "the running name is Windows' own to set at boot"
            );
            let software = HiveFile::open(ntfs, volume, "SOFTWARE").unwrap().hive;
            let winlogon = software
                .path(software.root().unwrap(), &WINLOGON)
                .unwrap()
                .unwrap();
            assert_eq!(
                software
                    .string(winlogon, "DefaultDomainName")
                    .unwrap()
                    .as_deref(),
                Some("SBX-0123456789A")
            );
        });
        // Named again, as a create that retried would.
        assert_eq!(name(&image, len, "box2").unwrap().was, "SBX-0123456789A");
    }

    #[test]
    fn a_dirty_hive_is_refused_and_the_disk_left_alone() {
        let (image, len) = fixture();
        let system = [&CONFIG[..], &["SYSTEM"]].concat();
        patch(&image, len, &system, 8, &1u32.to_le_bytes());
        let before = whole(&image, len);
        let err = name(&image, len, HOST).unwrap_err();
        assert!(err.contains("checksum") || err.contains("cleanly"), "{err}");
        assert!(whole(&image, len) == before);
    }

    #[test]
    fn a_hibernated_volume_is_refused() {
        let (image, len) = fixture();
        patch(&image, len, &["hiberfil.sys"], 0, b"HIBR");
        let err = name(&image, len, HOST).unwrap_err();
        assert!(err.contains("hibernated"), "{err}");
    }

    #[test]
    fn a_disk_without_windows_is_refused() {
        let (image, len) = fixture();
        on_volume(&image, len, |_, volume| {
            image.write_all_at(&[0; 4096], volume.part.start).unwrap();
        });
        let err = name(&image, len, HOST).unwrap_err();
        assert!(err.contains("no Windows installation"), "{err}");
    }

    #[test]
    fn names_follow_the_rules_windows_renames_by() {
        let names = Names::new("sbx-0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(names.host, "sbx-0123456789abcdef0123456789abcdef");
        assert_eq!(names.netbios, "SBX-0123456789A");
        assert_eq!(Names::new("box1").unwrap().netbios, "BOX1");
        for bad in [
            "",
            "-lead",
            "trail-",
            "under_score",
            "dot.ted",
            "12345",
            &"a".repeat(64),
        ] {
            assert!(Names::new(bad).is_err(), "{bad:?}");
        }
    }
}
