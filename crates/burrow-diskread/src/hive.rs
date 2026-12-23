//! A Windows registry hive, read and changed in place.
//!
//! Keys and values are added and values replaced; nothing is removed. New
//! cells come from free ones, or from bins added after the last, within the
//! hive file's length. The layout is the one Windows writes (`regf` base
//! block, `hbin` bins of cells); see Maxim Suhanov's "Windows registry file
//! format specification". Every offset the hive holds is checked against the
//! bin it points into before it is followed, since the guest wrote them. A
//! change that fails part way leaves the hive in memory unfit to save.

use std::collections::BTreeSet;
use std::ops::Range;

/// What went wrong, as the caller is told it.
pub type Error = String;

const BASE_BLOCK: usize = 4096;
const BIN_HEADER: usize = 32;
const PAGE: usize = 4096;
/// The largest value data a single cell holds; past it the hive uses a
/// big-data record, which is not written here.
const MAX_CELL_DATA: usize = 16344;
/// The deepest a path is followed, and the most keys a list is read for.
const MAX_LIST: usize = 1 << 16;

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
const KEY_COMP_NAME: u16 = 0x0020;
const VALUE_COMP_NAME: u16 = 0x0001;
const DATA_IN_OFFSET: u32 = 0x8000_0000;
/// Where a key node keeps the longest subkey name, value name and value
/// data under it.
const NK_MAX_SUBKEY_NAME: usize = 52;
const NK_MAX_VALUE_NAME: usize = 60;
const NK_MAX_VALUE_DATA: usize = 64;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn utf16(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
}

/// `text` as a `REG_SZ` or `REG_EXPAND_SZ` holds it: UTF-16, ended by a NUL.
pub fn sz(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A name as a key or value added here stores it: in ASCII, which Windows
/// keeps a byte to a character.
fn stored_name(name: &str) -> Result<&[u8], Error> {
    match !name.is_empty() && name.len() <= 255 && name.is_ascii() {
        true => Ok(name.as_bytes()),
        false => Err(format!("{name:?} is not a name this stores")),
    }
}

/// The hash an `lh` subkey list keeps of each name.
fn name_hash(name: &str) -> u32 {
    name.to_ascii_uppercase()
        .bytes()
        .fold(0, |hash: u32, byte| {
            hash.wrapping_mul(37).wrapping_add(byte.into())
        })
}

fn truncated(what: &str) -> Error {
    format!("the hive's {what} is cut short")
}

/// The checksum of a base block: the XOR of its first 127 dwords, kept clear
/// of 0 and -1.
pub fn checksum(block: &[u8]) -> u32 {
    let sum = block[..508]
        .as_chunks::<4>()
        .0
        .iter()
        .fold(0u32, |sum, dword| sum ^ u32::from_le_bytes(*dword));
    match sum {
        u32::MAX => u32::MAX - 1,
        0 => 1,
        sum => sum,
    }
}

/// The sequence number a base block was last completely written with, when
/// the block is whole and was not left part way through a write.
fn clean_sequence(block: &[u8]) -> Result<u32, Error> {
    if block.len() < 512 || &block[..4] != b"regf" {
        return Err("not a registry hive".into());
    }
    if u32_at(block, 508) != Some(checksum(block)) {
        return Err("the hive's base block checksum is wrong; Windows would recover it".into());
    }
    let (primary, secondary) = (u32_at(block, 4).unwrap(), u32_at(block, 8).unwrap());
    if primary != secondary {
        return Err(format!(
            "the hive was not written out cleanly (sequence {primary} against {secondary}); \
             Windows replays its log on the next boot"
        ));
    }
    Ok(primary)
}

/// Whether the transaction log `log` (`SYSTEM.LOG1` or `.LOG2`) holds
/// changes the hive file does not, for a hive whose base block carries
/// `sequence`. A log that is empty, or whose entries are all older than the
/// hive, holds nothing the hive needs.
pub fn log_has_newer(sequence: u32, log: &[u8]) -> bool {
    if log.len() < 512 || &log[..4] != b"regf" || u32_at(log, 508) != Some(checksum(log)) {
        return false;
    }
    let file_type = u32_at(log, 28).unwrap();
    // The format of Windows 8.1 and later: a base block, then entries.
    if file_type == 6 {
        let mut at = 512;
        while let (Some(b"HvLE"), Some(size), Some(entry_sequence)) = (
            log.get(at..at + 4),
            u32_at(log, at + 4),
            u32_at(log, at + 12),
        ) {
            if entry_sequence >= sequence {
                return true;
            }
            let size = size as usize;
            if size < 512 || !size.is_multiple_of(512) {
                break;
            }
            at += size;
        }
        return false;
    }
    // The older format logs one set of dirty pages under its base block.
    u32_at(log, 4).is_some_and(|logged| logged >= sequence)
}

/// A key node, by its cell offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key(u32);

/// A value, by its cell offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value(u32);

pub struct Hive {
    bytes: Vec<u8>,
    /// Where each bin starts and ends in `bytes`.
    bins: Vec<Range<usize>>,
    /// The pages of `bytes` changed since it was read.
    dirty: BTreeSet<usize>,
}

impl Hive {
    /// Takes the hive file's bytes, refusing one Windows would have to
    /// recover before using.
    pub fn open(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() < BASE_BLOCK {
            return Err("not a registry hive".into());
        }
        clean_sequence(&bytes[..BASE_BLOCK])?;
        let (major, minor) = (u32_at(&bytes, 20).unwrap(), u32_at(&bytes, 24).unwrap());
        let (file_type, format) = (u32_at(&bytes, 28).unwrap(), u32_at(&bytes, 32).unwrap());
        if major != 1 || !(3..=6).contains(&minor) || file_type != 0 || format != 1 {
            return Err(format!(
                "a hive of version {major}.{minor}, type {file_type}, format {format} \
                 is not one this reads"
            ));
        }
        let size = u32_at(&bytes, 40).unwrap() as usize;
        if size == 0 || !size.is_multiple_of(PAGE) || BASE_BLOCK + size > bytes.len() {
            return Err("the hive's bins do not fit its file".into());
        }
        let mut bins = Vec::new();
        let mut at = BASE_BLOCK;
        while at < BASE_BLOCK + size {
            let header = &bytes[at..at + BIN_HEADER];
            let offset = u32_at(header, 4).unwrap() as usize;
            let len = u32_at(header, 8).unwrap() as usize;
            if &header[..4] != b"hbin"
                || offset != at - BASE_BLOCK
                || len == 0
                || !len.is_multiple_of(PAGE)
                || at + len > BASE_BLOCK + size
            {
                return Err(format!(
                    "the hive's bin at {:#x} is damaged",
                    at - BASE_BLOCK
                ));
            }
            bins.push(at..at + len);
            at += len;
        }
        Ok(Self {
            bytes,
            bins,
            dirty: BTreeSet::new(),
        })
    }

    /// The sequence number the base block carries.
    pub fn sequence(&self) -> u32 {
        u32_at(&self.bytes, 4).unwrap()
    }

    /// The bin `at` lies in.
    fn bin(&self, at: usize) -> Option<&Range<usize>> {
        let index = self.bins.partition_point(|bin| bin.end <= at);
        self.bins.get(index).filter(|bin| bin.contains(&at))
    }

    /// Where the cell at hive offset `offset` starts in `bytes`, and its
    /// size, signed as stored: negative when allocated.
    fn cell_at(&self, offset: u32) -> Result<(usize, i32), Error> {
        let at = BASE_BLOCK + offset as usize;
        let bin = self
            .bin(at)
            .filter(|bin| offset.is_multiple_of(8) && at >= bin.start + BIN_HEADER)
            .ok_or_else(|| format!("the hive points at {offset:#x}, outside its cells"))?;
        let size = u32_at(&self.bytes, at).unwrap() as i32;
        let len = size.unsigned_abs() as usize;
        if len < 8 || !len.is_multiple_of(8) || at + len > bin.end {
            return Err(format!("the hive's cell at {offset:#x} is damaged"));
        }
        Ok((at, size))
    }

    /// The data of the allocated cell at `offset`.
    fn cell(&self, offset: u32) -> Result<&[u8], Error> {
        let (at, size) = self.cell_at(offset)?;
        if size >= 0 {
            return Err(format!("the hive points at {offset:#x}, a free cell"));
        }
        Ok(&self.bytes[at + 4..at + size.unsigned_abs() as usize])
    }

    fn write(&mut self, at: usize, data: &[u8]) {
        self.bytes[at..at + data.len()].copy_from_slice(data);
        self.dirty.extend(at / PAGE..=(at + data.len() - 1) / PAGE);
    }

    pub fn root(&self) -> Result<Key, Error> {
        let root = Key(u32_at(&self.bytes, 36).unwrap());
        self.node(root)?;
        Ok(root)
    }

    fn node(&self, key: Key) -> Result<&[u8], Error> {
        let cell = self.cell(key.0)?;
        if cell.len() < 76 || &cell[..2] != b"nk" {
            return Err(format!("the hive's key at {:#x} is damaged", key.0));
        }
        Ok(cell)
    }

    /// Whether the name stored at `name` (ASCII when `is_ascii`, UTF-16
    /// otherwise) is `wanted`, as Windows compares names: without case.
    fn is_named(name: &[u8], is_ascii: bool, wanted: &str) -> bool {
        match is_ascii {
            true => name.eq_ignore_ascii_case(wanted.as_bytes()),
            false => {
                let units: Vec<u16> = utf16(name).collect();
                String::from_utf16(&units).is_ok_and(|name| name.eq_ignore_ascii_case(wanted))
            }
        }
    }

    fn key_is_named(&self, key: Key, wanted: &str) -> Result<bool, Error> {
        let node = self.node(key)?;
        let len = u16_at(node, 72).unwrap() as usize;
        let name = node
            .get(76..76 + len)
            .ok_or_else(|| truncated("key name"))?;
        let flags = u16_at(node, 2).unwrap();
        Ok(Self::is_named(name, flags & KEY_COMP_NAME != 0, wanted))
    }

    /// The subkey of `key` named `name`.
    pub fn subkey(&self, key: Key, name: &str) -> Result<Option<Key>, Error> {
        let node = self.node(key)?;
        if u32_at(node, 20).unwrap() == 0 {
            return Ok(None);
        }
        let list = u32_at(node, 28).unwrap();
        self.find_in_list(list, name, true)
    }

    fn find_in_list(&self, list: u32, name: &str, may_index: bool) -> Result<Option<Key>, Error> {
        let cell = self.cell(list)?;
        let count = u16_at(cell, 2).ok_or_else(|| truncated("subkey list"))? as usize;
        let (stride, is_index) = match cell.get(..2) {
            Some(b"lf" | b"lh") => (8, false),
            Some(b"li") => (4, false),
            Some(b"ri") if may_index => (4, true),
            _ => return Err(format!("the hive's subkey list at {list:#x} is damaged")),
        };
        if count > MAX_LIST || 4 + count * stride > cell.len() {
            return Err(truncated("subkey list"));
        }
        for at in (0..count).map(|index| 4 + index * stride) {
            let offset = u32_at(cell, at).unwrap();
            let found = match is_index {
                true => self.find_in_list(offset, name, false)?,
                false => self.key_is_named(Key(offset), name)?.then_some(Key(offset)),
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The key at `path` from `key`.
    pub fn path(&self, mut key: Key, path: &[&str]) -> Result<Option<Key>, Error> {
        for name in path {
            match self.subkey(key, name)? {
                Some(next) => key = next,
                None => return Ok(None),
            }
        }
        Ok(Some(key))
    }

    fn value(&self, key: Key, name: &str) -> Result<Option<Value>, Error> {
        let node = self.node(key)?;
        let count = u32_at(node, 36).unwrap() as usize;
        if count == 0 {
            return Ok(None);
        }
        let list = self.cell(u32_at(node, 40).unwrap())?;
        if count > MAX_LIST || count * 4 > list.len() {
            return Err(truncated("value list"));
        }
        for index in 0..count {
            let offset = u32_at(list, index * 4).unwrap();
            let vk = self.cell(offset)?;
            if vk.len() < 20 || &vk[..2] != b"vk" {
                return Err(format!("the hive's value at {offset:#x} is damaged"));
            }
            let len = u16_at(vk, 2).unwrap() as usize;
            let stored = vk
                .get(20..20 + len)
                .ok_or_else(|| truncated("value name"))?;
            let flags = u16_at(vk, 16).unwrap();
            if Self::is_named(stored, flags & VALUE_COMP_NAME != 0, name) {
                return Ok(Some(Value(offset)));
            }
        }
        Ok(None)
    }

    /// A value's type and data.
    fn data(&self, value: Value) -> Result<(u32, Vec<u8>), Error> {
        let vk = self.cell(value.0)?;
        let size = u32_at(vk, 4).unwrap();
        let kind = u32_at(vk, 12).unwrap();
        if size & DATA_IN_OFFSET != 0 {
            let len = (size & !DATA_IN_OFFSET) as usize;
            return Ok((kind, vk[8..8 + len.min(4)].to_vec()));
        }
        let len = size as usize;
        if len > MAX_CELL_DATA {
            return Err("a value held in a big-data record is not read".into());
        }
        let cell = self.cell(u32_at(vk, 8).unwrap())?;
        let data = cell.get(..len).ok_or_else(|| truncated("value data"))?;
        Ok((kind, data.to_vec()))
    }

    /// The string value `name` of `key`, when it is one.
    pub fn string(&self, key: Key, name: &str) -> Result<Option<String>, Error> {
        let Some(value) = self.value(key, name)? else {
            return Ok(None);
        };
        let (kind, data) = self.data(value)?;
        if kind != REG_SZ {
            return Ok(None);
        }
        let units: Vec<u16> = utf16(&data).take_while(|&unit| unit != 0).collect();
        Ok(String::from_utf16(&units).ok())
    }

    /// The DWORD value `name` of `key`, when it is one.
    pub fn dword(&self, key: Key, name: &str) -> Result<Option<u32>, Error> {
        let Some(value) = self.value(key, name)? else {
            return Ok(None);
        };
        match self.data(value)? {
            (REG_DWORD, data) => Ok(u32_at(&data, 0)),
            _ => Ok(None),
        }
    }

    /// The type and data of the value `name` of `key`.
    pub fn value_of(&self, key: Key, name: &str) -> Result<Option<(u32, Vec<u8>)>, Error> {
        self.value(key, name)?
            .map(|value| self.data(value))
            .transpose()
    }

    /// The name of `key`.
    fn key_name(&self, key: Key) -> Result<String, Error> {
        let node = self.node(key)?;
        let len = u16_at(node, 72).unwrap() as usize;
        let name = node
            .get(76..76 + len)
            .ok_or_else(|| truncated("key name"))?;
        Ok(match u16_at(node, 2).unwrap() & KEY_COMP_NAME {
            0 => String::from_utf16_lossy(&utf16(name).collect::<Vec<_>>()),
            _ => name.iter().map(|&b| char::from(b)).collect(),
        })
    }

    /// Replaces the string value `name` of `key`, which must exist as one.
    pub fn set_string(&mut self, key: Key, name: &str, text: &str) -> Result<(), Error> {
        let value = self
            .value(key, name)?
            .ok_or_else(|| format!("the hive has no value {name:?} to replace"))?;
        if self.data(value)?.0 != REG_SZ {
            return Err(format!("the hive's value {name:?} is not a string"));
        }
        self.set_value(key, name, REG_SZ, &sz(text))
    }

    /// Sets the value `name` of `key` to `data` of type `kind`, adding the
    /// value when it is missing. Data that still fits its cell is written
    /// there, and otherwise in a free cell, the old one freed; up to four
    /// bytes are held in the value itself, as Windows holds them.
    pub fn set_value(&mut self, key: Key, name: &str, kind: u32, data: &[u8]) -> Result<(), Error> {
        if data.len() > MAX_CELL_DATA {
            return Err(format!("{name:?} is too long to store"));
        }
        let value = match self.value(key, name)? {
            Some(value) => value,
            None => self.add_value(key, name)?,
        };
        let (vk_at, _) = self.cell_at(value.0)?;
        let size = u32_at(&self.bytes, vk_at + 8).unwrap();
        let old = match size & DATA_IN_OFFSET {
            0 if size as usize > MAX_CELL_DATA => {
                return Err(format!(
                    "{name:?} is held in a big-data record, not written here"
                ));
            }
            0 => Some(u32_at(&self.bytes, vk_at + 12).unwrap()),
            _ => None,
        };
        let (size, field, kept) = match data.len() <= 4 {
            true => {
                let mut inline = [0; 4];
                inline[..data.len()].copy_from_slice(data);
                (
                    data.len() as u32 | DATA_IN_OFFSET,
                    u32::from_le_bytes(inline),
                    None,
                )
            }
            false => {
                let fits = match old {
                    Some(old) => self.cell(old)?.len() >= data.len(),
                    None => false,
                };
                let target = match (old, fits) {
                    (Some(old), true) => old,
                    _ => self.allocate(data.len())?,
                };
                let (at, _) = self.cell_at(target)?;
                self.write(at + 4, data);
                (data.len() as u32, target, Some(target))
            }
        };
        self.write(vk_at + 8, &size.to_le_bytes());
        self.write(vk_at + 12, &field.to_le_bytes());
        self.write(vk_at + 16, &kind.to_le_bytes());
        if let Some(old) = old.filter(|&old| Some(old) != kept) {
            self.free(old)?;
        }
        self.raise(key, NK_MAX_VALUE_NAME, 2 * name.len() as u32)?;
        self.raise(key, NK_MAX_VALUE_DATA, data.len() as u32)
    }

    /// Adds a value `name` to `key`, holding no data.
    fn add_value(&mut self, key: Key, name: &str) -> Result<Value, Error> {
        let name = stored_name(name)?;
        let node = self.node(key)?;
        let count = u32_at(node, 36).unwrap() as usize;
        let old_list = (count > 0).then(|| u32_at(node, 40).unwrap());
        let mut offsets = match old_list {
            Some(list) => self
                .cell(list)?
                .get(..count * 4)
                .ok_or_else(|| truncated("value list"))?
                .to_vec(),
            None => Vec::new(),
        };
        let mut vk = vec![0; 20];
        vk[..2].copy_from_slice(b"vk");
        vk[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        vk[4..8].copy_from_slice(&DATA_IN_OFFSET.to_le_bytes());
        vk[16..18].copy_from_slice(&VALUE_COMP_NAME.to_le_bytes());
        vk.extend_from_slice(name);
        let value = self.put(&vk)?;
        offsets.extend_from_slice(&value.to_le_bytes());
        let list = self.put(&offsets)?;
        let (at, _) = self.cell_at(key.0)?;
        self.write(at + 4 + 36, &(count as u32 + 1).to_le_bytes());
        self.write(at + 4 + 40, &list.to_le_bytes());
        if let Some(old) = old_list {
            self.free(old)?;
        }
        Ok(Value(value))
    }

    /// The subkey `name` of `key`, added when it is missing, with the
    /// security of `key`.
    pub fn add_key(&mut self, key: Key, name: &str) -> Result<Key, Error> {
        if let Some(found) = self.subkey(key, name)? {
            return Ok(found);
        }
        let stored = stored_name(name)?;
        if stored.contains(&b'\\') {
            return Err(format!("{name:?} is not a key name"));
        }
        let node = self.node(key)?;
        let security = u32_at(node, 44).unwrap();
        let mut nk = vec![0; 76];
        nk[..2].copy_from_slice(b"nk");
        nk[2..4].copy_from_slice(&KEY_COMP_NAME.to_le_bytes());
        nk[4..12].copy_from_slice(&node[4..12]);
        nk[16..20].copy_from_slice(&key.0.to_le_bytes());
        for at in [28, 32, 40, 48] {
            nk[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        nk[44..48].copy_from_slice(&security.to_le_bytes());
        nk[72..74].copy_from_slice(&(stored.len() as u16).to_le_bytes());
        nk.extend_from_slice(stored);
        let sk = self.cell(security)?;
        if sk.len() < 20 || &sk[..2] != b"sk" {
            return Err(format!("the hive's security at {security:#x} is damaged"));
        }
        let references = u32_at(sk, 12).unwrap();
        let child = self.put(&nk)?;
        self.link(key, child, name)?;
        let (at, _) = self.cell_at(security)?;
        self.write(at + 4 + 12, &(references + 1).to_le_bytes());
        Ok(Key(child))
    }

    /// Adds the key at `child`, named `name`, to `parent`'s subkeys, in the
    /// order Windows keeps them: by name, without case.
    fn link(&mut self, parent: Key, child: u32, name: &str) -> Result<(), Error> {
        let node = self.node(parent)?;
        let count = u32_at(node, 20).unwrap();
        let list = u32_at(node, 28).unwrap();
        let list = match count {
            0 => {
                let mut lh = b"lh".to_vec();
                lh.extend_from_slice(&1u16.to_le_bytes());
                lh.extend_from_slice(&child.to_le_bytes());
                lh.extend_from_slice(&name_hash(name).to_le_bytes());
                self.put(&lh)?
            }
            _ if self.cell(list)?.get(..2) == Some(b"ri") => {
                let index = self.cell(list)?.to_vec();
                let leaves = u16_at(&index, 2).unwrap_or(0) as usize;
                if leaves == 0 || 4 + leaves * 4 > index.len() {
                    return Err(truncated("subkey index"));
                }
                let wanted = name.to_uppercase();
                let mut chosen = leaves - 1;
                for leaf in 0..leaves {
                    let last = self.last_name(u32_at(&index, 4 + leaf * 4).unwrap())?;
                    if last.is_some_and(|last| wanted < last.to_uppercase()) {
                        chosen = leaf;
                        break;
                    }
                }
                let leaf = self.insert(u32_at(&index, 4 + chosen * 4).unwrap(), child, name)?;
                let (at, _) = self.cell_at(list)?;
                self.write(at + 4 + 4 + chosen * 4, &leaf.to_le_bytes());
                list
            }
            _ => self.insert(list, child, name)?,
        };
        let (at, _) = self.cell_at(parent.0)?;
        self.write(at + 4 + 20, &(count + 1).to_le_bytes());
        self.write(at + 4 + 28, &list.to_le_bytes());
        self.raise(parent, NK_MAX_SUBKEY_NAME, 2 * name.len() as u32)
    }

    /// The entries of the subkey list at `list`, and the bytes each takes.
    fn list_entries(&self, list: u32) -> Result<(&[u8], usize), Error> {
        let cell = self.cell(list)?;
        let count = u16_at(cell, 2).ok_or_else(|| truncated("subkey list"))? as usize;
        let stride = match cell.get(..2) {
            Some(b"lf" | b"lh") => 8,
            Some(b"li") => 4,
            _ => return Err(format!("the hive's subkey list at {list:#x} is damaged")),
        };
        let entries = cell
            .get(4..4 + count * stride)
            .ok_or_else(|| truncated("subkey list"))?;
        Ok((entries, stride))
    }

    /// The name of the last key in the subkey list at `list`.
    fn last_name(&self, list: u32) -> Result<Option<String>, Error> {
        let (entries, stride) = self.list_entries(list)?;
        match entries.len().checked_sub(stride) {
            Some(at) => self.key_name(Key(u32_at(entries, at).unwrap())).map(Some),
            None => Ok(None),
        }
    }

    /// A copy of the subkey list at `list` with the key at `child`, named
    /// `name`, in its place, the old list freed.
    fn insert(&mut self, list: u32, child: u32, name: &str) -> Result<u32, Error> {
        let (entries, stride) = self.list_entries(list)?;
        let entries = entries.to_vec();
        let kind = self.cell(list)?[..2].to_vec();
        let count = entries.len() / stride;
        let wanted = name.to_uppercase();
        let mut position = count;
        for index in 0..count {
            let key = Key(u32_at(&entries, index * stride).unwrap());
            if wanted < self.key_name(key)?.to_uppercase() {
                position = index;
                break;
            }
        }
        let mut entry = child.to_le_bytes().to_vec();
        match &kind[..] {
            b"lf" => {
                let mut hint = [0; 4];
                for (slot, byte) in hint.iter_mut().zip(name.bytes()) {
                    *slot = byte;
                }
                entry.extend_from_slice(&hint);
            }
            b"lh" => entry.extend_from_slice(&name_hash(name).to_le_bytes()),
            _ => {}
        }
        let count = u16::try_from(count + 1).map_err(|_| truncated("subkey list"))?;
        let mut new = kind;
        new.extend_from_slice(&count.to_le_bytes());
        new.extend_from_slice(&entries[..position * stride]);
        new.extend_from_slice(&entry);
        new.extend_from_slice(&entries[position * stride..]);
        let offset = self.put(&new)?;
        self.free(list)?;
        Ok(offset)
    }

    /// Raises the figure at `field` of `key`'s node, the longest name or
    /// data under it, to `at_least`. The longest subkey name shares its
    /// field with flags, in the upper half.
    fn raise(&mut self, key: Key, field: usize, at_least: u32) -> Result<(), Error> {
        self.node(key)?;
        let (at, _) = self.cell_at(key.0)?;
        let at = at + 4 + field;
        let now = u32_at(&self.bytes, at).unwrap();
        let raised = match field {
            NK_MAX_SUBKEY_NAME => (now & !0xffff) | (now & 0xffff).max(at_least),
            _ => now.max(at_least),
        };
        if raised != now {
            self.write(at, &raised.to_le_bytes());
        }
        Ok(())
    }

    /// `data` in a new cell.
    fn put(&mut self, data: &[u8]) -> Result<u32, Error> {
        let offset = self.allocate(data.len())?;
        let (at, _) = self.cell_at(offset)?;
        self.write(at + 4, data);
        Ok(offset)
    }

    fn free(&mut self, offset: u32) -> Result<(), Error> {
        let (at, size) = self.cell_at(offset)?;
        if size < 0 {
            self.write(at, &size.unsigned_abs().to_le_bytes());
        }
        Ok(())
    }

    /// Takes a free cell for `len` bytes of data, split from the first free
    /// cell large enough, or from a bin added for it.
    fn allocate(&mut self, len: usize) -> Result<u32, Error> {
        let need = (len + 4).next_multiple_of(8);
        let (at, cell) = match self.free_cell(need)? {
            Some(found) => found,
            None => {
                self.grow(need)?;
                self.free_cell(need)?
                    .ok_or("the hive's new bin holds no free cell")?
            }
        };
        let taken = match cell - need >= 8 {
            true => need,
            false => cell,
        };
        if taken < cell {
            self.write(at + taken, &((cell - taken) as u32).to_le_bytes());
        }
        self.write(at, &(-(taken as i32)).to_le_bytes());
        self.write(at + 4, &vec![0; taken - 4]);
        Ok((at - BASE_BLOCK) as u32)
    }

    /// The first free cell of at least `need` bytes, and its size.
    fn free_cell(&self, need: usize) -> Result<Option<(usize, usize)>, Error> {
        for bin in &self.bins {
            let mut at = bin.start + BIN_HEADER;
            while at < bin.end {
                let size = u32_at(&self.bytes, at).unwrap() as i32;
                let cell = size.unsigned_abs() as usize;
                if cell < 8 || !cell.is_multiple_of(8) || at + cell > bin.end {
                    return Err(format!(
                        "the hive's cell at {:#x} is damaged",
                        at - BASE_BLOCK
                    ));
                }
                if size > 0 && cell >= need {
                    return Ok(Some((at, cell)));
                }
                at += cell;
            }
        }
        Ok(None)
    }

    /// Adds a bin after the last holding one free cell of at least `need`
    /// bytes, in the room the hive file has past its bins.
    fn grow(&mut self, need: usize) -> Result<(), Error> {
        let size = u32_at(&self.bytes, 40).unwrap() as usize;
        let len = (need + BIN_HEADER).next_multiple_of(PAGE);
        let at = BASE_BLOCK + size;
        if at + len > self.bytes.len() {
            return Err(
                "the hive has no free cell large enough, and no room in its file for another bin"
                    .into(),
            );
        }
        let mut bin = vec![0; len];
        bin[..4].copy_from_slice(b"hbin");
        bin[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        bin[8..12].copy_from_slice(&(len as u32).to_le_bytes());
        bin[BIN_HEADER..BIN_HEADER + 4].copy_from_slice(&((len - BIN_HEADER) as u32).to_le_bytes());
        self.write(at, &bin);
        self.write(40, &((size + len) as u32).to_le_bytes());
        self.bins.push(at..at + len);
        Ok(())
    }

    /// The bytes of its file the hive takes: the base block and its bins.
    pub fn len(&self) -> usize {
        BASE_BLOCK + u32_at(&self.bytes, 40).unwrap() as usize
    }

    /// Marks the hive written: both sequence numbers moved on past any log
    /// entry, and the checksum made again.
    pub fn seal(&mut self) {
        let sequence = self.sequence().wrapping_add(1);
        let mut block = self.bytes[..512].to_vec();
        block[4..8].copy_from_slice(&sequence.to_le_bytes());
        block[8..12].copy_from_slice(&sequence.to_le_bytes());
        let sum = checksum(&block);
        block[508..512].copy_from_slice(&sum.to_le_bytes());
        self.write(0, &block);
    }

    /// The byte ranges of the file that changed, whole pages, in order.
    pub fn changed(&self) -> impl Iterator<Item = (usize, &[u8])> {
        self.dirty.iter().map(|&page| {
            let start = page * PAGE;
            (
                start,
                &self.bytes[start..(start + PAGE).min(self.bytes.len())],
            )
        })
    }

    #[cfg(test)]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! Hives made the way Windows lays them out, for tests.

    use super::*;

    /// A key to make: its name, its string and DWORD values, its subkeys.
    #[derive(Clone)]
    pub struct Node {
        pub name: &'static str,
        pub strings: Vec<(&'static str, &'static str)>,
        pub dwords: Vec<(&'static str, u32)>,
        pub keys: Vec<Node>,
    }

    pub fn node(name: &'static str, keys: Vec<Node>) -> Node {
        Node {
            name,
            strings: Vec::new(),
            dwords: Vec::new(),
            keys,
        }
    }

    struct Cells(Vec<u8>);

    impl Cells {
        fn push(&mut self, data: &[u8]) -> u32 {
            let offset = (self.0.len() - BASE_BLOCK) as u32;
            let size = (data.len() + 4).next_multiple_of(8);
            self.0.extend_from_slice(&(-(size as i32)).to_le_bytes());
            self.0.extend_from_slice(data);
            self.0.resize(self.0.len() + size - 4 - data.len(), 0);
            offset
        }
    }

    /// The keys a subkey list holds before the list becomes an `ri` index
    /// of `lh` lists.
    const LEAF: usize = 4;

    fn count(node: &Node) -> u32 {
        1 + node.keys.iter().map(count).sum::<u32>()
    }

    /// Puts `node` and its subkeys, each held by the security at `sk`.
    /// Subkeys are listed by name: up to [`LEAF`] in an `lf` list, and more
    /// in `lh` lists of [`LEAF`] under an `ri` index, as a large key has.
    fn put(cells: &mut Cells, node: &Node, sk: u32) -> u32 {
        let mut children: Vec<&Node> = node.keys.iter().collect();
        children.sort_by_key(|child| child.name.to_uppercase());
        let keys: Vec<(u32, &str)> = children
            .iter()
            .map(|child| (put(cells, child, sk), child.name))
            .collect();
        let list = match keys.len() {
            0 => u32::MAX,
            1..=LEAF => {
                let mut lf = b"lf".to_vec();
                lf.extend_from_slice(&(keys.len() as u16).to_le_bytes());
                for (key, name) in &keys {
                    lf.extend_from_slice(&key.to_le_bytes());
                    lf.extend_from_slice(&name.as_bytes()[..4.min(name.len())]);
                    lf.resize(lf.len() + 4 - 4.min(name.len()), 0);
                }
                cells.push(&lf)
            }
            _ => {
                let leaves: Vec<u32> = keys
                    .chunks(LEAF)
                    .map(|chunk| {
                        let mut lh = b"lh".to_vec();
                        lh.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
                        for (key, name) in chunk {
                            lh.extend_from_slice(&key.to_le_bytes());
                            lh.extend_from_slice(&name_hash(name).to_le_bytes());
                        }
                        cells.push(&lh)
                    })
                    .collect();
                let mut ri = b"ri".to_vec();
                ri.extend_from_slice(&(leaves.len() as u16).to_le_bytes());
                for leaf in leaves {
                    ri.extend_from_slice(&leaf.to_le_bytes());
                }
                cells.push(&ri)
            }
        };
        let mut values = Vec::new();
        for (name, text) in &node.strings {
            let data: Vec<u8> = text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            let at = cells.push(&data);
            values.push(vk(cells, name, REG_SZ, data.len() as u32, at));
        }
        for (name, number) in &node.dwords {
            values.push(vk(cells, name, REG_DWORD, 4 | DATA_IN_OFFSET, *number));
        }
        let value_list = match values.is_empty() {
            true => u32::MAX,
            false => cells.push(
                &values
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect::<Vec<_>>(),
            ),
        };
        let mut nk = vec![0; 76];
        nk[..2].copy_from_slice(b"nk");
        nk[2..4].copy_from_slice(&KEY_COMP_NAME.to_le_bytes());
        nk[20..24].copy_from_slice(&(keys.len() as u32).to_le_bytes());
        nk[28..32].copy_from_slice(&list.to_le_bytes());
        nk[36..40].copy_from_slice(&(values.len() as u32).to_le_bytes());
        nk[40..44].copy_from_slice(&value_list.to_le_bytes());
        nk[44..48].copy_from_slice(&sk.to_le_bytes());
        nk[72..74].copy_from_slice(&(node.name.len() as u16).to_le_bytes());
        nk.extend_from_slice(node.name.as_bytes());
        cells.push(&nk)
    }

    fn vk(cells: &mut Cells, name: &str, kind: u32, size: u32, data: u32) -> u32 {
        let mut vk = vec![0; 20];
        vk[..2].copy_from_slice(b"vk");
        vk[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        vk[4..8].copy_from_slice(&size.to_le_bytes());
        vk[8..12].copy_from_slice(&data.to_le_bytes());
        vk[12..16].copy_from_slice(&kind.to_le_bytes());
        vk[16..18].copy_from_slice(&VALUE_COMP_NAME.to_le_bytes());
        vk.extend_from_slice(name.as_bytes());
        cells.push(&vk)
    }

    /// The SYSTEM and SOFTWARE hives of the Windows fixture
    /// (`tests/fixtures/make-windows.sh`), named before boot as Setup names
    /// a machine, logging on automatically.
    pub fn windows() -> [(&'static str, Vec<u8>); 2] {
        let mut names = node("ComputerName", vec![]);
        names.strings.push(("ComputerName", "WIN-TEMPLATE"));
        let mut active = node("ActiveComputerName", vec![]);
        active.strings.push(("ComputerName", "WIN-TEMPLATE"));
        let mut tcpip = node("Parameters", vec![]);
        tcpip.strings = vec![
            ("Domain", ""),
            ("Hostname", "WIN-TEMPLATE"),
            ("NV Domain", ""),
            ("NV Hostname", "WIN-TEMPLATE"),
        ];
        let mut services: Vec<Node> = ["ACPI", "BFE", "Dhcp", "EventLog", "viostor", "W32Time"]
            .into_iter()
            .map(|name| node(name, vec![]))
            .collect();
        services.push(node("Tcpip", vec![tcpip]));
        let set = node(
            "ControlSet001",
            vec![
                node("Control", vec![node("ComputerName", vec![active, names])]),
                node("Services", services),
            ],
        );
        let mut select = node("Select", vec![]);
        select.dwords = vec![("Current", 1), ("Default", 1)];
        let system = node("ROOT", vec![set, select]);
        let mut winlogon = node("Winlogon", vec![]);
        winlogon.strings = vec![
            ("AutoAdminLogon", "1"),
            ("DefaultDomainName", "WIN-TEMPLATE"),
            ("DefaultUserName", "Administrator"),
        ];
        let software = node(
            "ROOT",
            vec![node(
                "Microsoft",
                vec![node(
                    "Windows NT",
                    vec![node("CurrentVersion", vec![winlogon])],
                )],
            )],
        );
        // SYSTEM with little free space and room in its file to grow, as
        // Windows leaves a hive file longer than its bins.
        let mut system = hive(&system, 512);
        system.resize(system.len() + 65536, 0);
        [("SYSTEM", system), ("SOFTWARE", hive(&software, 8192))]
    }

    /// A clean hive holding `root`, with `free` bytes of free cell after it.
    pub fn hive(root: &Node, free: usize) -> Vec<u8> {
        let mut cells = Cells(vec![0; BASE_BLOCK + BIN_HEADER]);
        // One security for every key, linked to itself, with a descriptor
        // that is only its header.
        let at = BIN_HEADER as u32;
        let mut sk = b"sk\0\0".to_vec();
        for field in [at, at, count(root), 20] {
            sk.extend_from_slice(&field.to_le_bytes());
        }
        sk.extend_from_slice(&[1, 0, 0, 0x80]);
        sk.resize(sk.len() + 16, 0);
        let sk = cells.push(&sk);
        let root = put(&mut cells, root, sk);
        let used = cells.0.len() - BASE_BLOCK;
        let bin = (used + free + 8).next_multiple_of(PAGE);
        let rest = BASE_BLOCK + bin - cells.0.len();
        cells.0.extend_from_slice(&(rest as u32).to_le_bytes());
        cells.0.resize(BASE_BLOCK + bin, 0);
        let mut bytes = cells.0;
        bytes[BASE_BLOCK..BASE_BLOCK + 4].copy_from_slice(b"hbin");
        bytes[BASE_BLOCK + 8..BASE_BLOCK + 12].copy_from_slice(&(bin as u32).to_le_bytes());
        bytes[..4].copy_from_slice(b"regf");
        bytes[4..8].copy_from_slice(&7u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&7u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&5u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&1u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&root.to_le_bytes());
        bytes[40..44].copy_from_slice(&(bin as u32).to_le_bytes());
        let sum = checksum(&bytes);
        bytes[508..512].copy_from_slice(&sum.to_le_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    /// Writes the Windows fixture's hives into `$BURROW_HIVES_OUT`, for
    /// `tests/fixtures/make-windows.sh`.
    #[test]
    #[ignore]
    fn write_fixture_hives() {
        let out = std::path::PathBuf::from(std::env::var("BURROW_HIVES_OUT").unwrap());
        for (name, bytes) in windows() {
            std::fs::write(out.join(name), bytes).unwrap();
        }
    }

    fn sample() -> Vec<u8> {
        let mut names = node("ComputerName", vec![]);
        names.strings.push(("ComputerName", "WIN-TEMPLATE"));
        let mut root = node(
            "ROOT",
            vec![node("Control", vec![node("ComputerName", vec![names])])],
        );
        root.dwords.push(("Current", 1));
        hive(&root, 512)
    }

    #[test]
    fn values_are_found_by_path_without_case() {
        let hive = Hive::open(sample()).unwrap();
        let root = hive.root().unwrap();
        assert_eq!(hive.dword(root, "current").unwrap(), Some(1));
        let key = hive
            .path(root, &["CONTROL", "computername", "ComputerName"])
            .unwrap()
            .unwrap();
        assert_eq!(
            hive.string(key, "COMPUTERNAME").unwrap().as_deref(),
            Some("WIN-TEMPLATE")
        );
        assert_eq!(hive.path(root, &["Control", "Nope"]).unwrap(), None);
        assert_eq!(hive.string(key, "Nope").unwrap(), None);
    }

    #[test]
    fn a_shorter_string_is_written_in_place_and_a_longer_one_moves() {
        let mut hive = Hive::open(sample()).unwrap();
        let root = hive.root().unwrap();
        let key = hive
            .path(root, &["Control", "ComputerName", "ComputerName"])
            .unwrap()
            .unwrap();
        let before = hive.value(key, "ComputerName").unwrap().unwrap();
        let old = u32_at(hive.cell(before.0).unwrap(), 8).unwrap();
        hive.set_string(key, "ComputerName", "SHORT").unwrap();
        assert_eq!(u32_at(hive.cell(before.0).unwrap(), 8).unwrap(), old);
        assert_eq!(
            hive.string(key, "ComputerName").unwrap().as_deref(),
            Some("SHORT")
        );

        let long = "sbx-0123456789abcdef0123456789abcdef";
        hive.set_string(key, "ComputerName", long).unwrap();
        assert_ne!(u32_at(hive.cell(before.0).unwrap(), 8).unwrap(), old);
        assert_eq!(
            hive.string(key, "ComputerName").unwrap().as_deref(),
            Some(long)
        );
        let (_, size) = hive.cell_at(old).unwrap();
        assert!(size > 0, "the old data cell is freed");

        hive.seal();
        let written = Hive::open(hive.bytes().to_vec()).unwrap();
        assert_eq!(written.sequence(), 8);
        let key = written
            .path(
                written.root().unwrap(),
                &["Control", "ComputerName", "ComputerName"],
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            written.string(key, "ComputerName").unwrap().as_deref(),
            Some(long)
        );
        assert!(
            hive.changed()
                .all(|(at, page)| at.is_multiple_of(PAGE) && page.len() == PAGE)
        );
    }

    #[test]
    fn a_hive_without_room_is_refused_and_left_alone() {
        let mut names = node("ComputerName", vec![]);
        names.strings.push(("ComputerName", "A"));
        let mut hive = Hive::open(hive(&names, 0)).unwrap();
        // Whatever free space the bin's rounding left, a name that fills a
        // page does not fit it.
        let key = hive.root().unwrap();
        let err = hive
            .set_string(key, "ComputerName", &"x".repeat(2100))
            .unwrap_err();
        assert!(err.contains("no room in its file"), "{err}");
        assert_eq!(hive.changed().count(), 0);
    }

    /// A hive whose `Services` key lists six keys in an `ri` index, with no
    /// free space to speak of and `slack` bytes of file past its bins.
    fn services(slack: usize) -> (Hive, Key) {
        let names = ["ACPI", "BFE", "Dhcp", "EventLog", "Tcpip", "W32Time"];
        let services = node("Services", names.map(|name| node(name, vec![])).to_vec());
        let mut bytes = hive(&node("ROOT", vec![services]), 0);
        bytes.resize(bytes.len() + slack, 0);
        let hive = Hive::open(bytes).unwrap();
        let services = hive
            .path(hive.root().unwrap(), &["Services"])
            .unwrap()
            .unwrap();
        (hive, services)
    }

    /// The names of `key`'s subkeys, in the order its lists hold them.
    fn listed(hive: &Hive, key: Key) -> Vec<String> {
        let list = u32_at(hive.node(key).unwrap(), 28).unwrap();
        let cell = hive.cell(list).unwrap();
        let lists: Vec<u32> = match &cell[..2] {
            b"ri" => (0..u16_at(cell, 2).unwrap() as usize)
                .map(|leaf| u32_at(cell, 4 + leaf * 4).unwrap())
                .collect(),
            _ => vec![list],
        };
        let mut names = Vec::new();
        for list in lists {
            let (entries, stride) = hive.list_entries(list).unwrap();
            for entry in entries.chunks(stride) {
                let key = Key(u32_at(entry, 0).unwrap());
                if stride == 8 && &hive.cell(list).unwrap()[..2] == b"lh" {
                    let name = hive.key_name(key).unwrap();
                    assert_eq!(u32_at(entry, 4).unwrap(), name_hash(&name), "{name}");
                }
                names.push(hive.key_name(key).unwrap());
            }
        }
        names
    }

    #[test]
    fn a_key_and_its_values_are_added_in_a_bin_the_hive_grows() {
        let (mut hive, services) = services(16384);
        let before = hive.len();
        let image = sz(r#""C:\burrow\burrow-guest.exe" service"#);
        let key = hive.add_key(services, "burrow-guest").unwrap();
        hive.set_value(key, "Type", REG_DWORD, &0x10u32.to_le_bytes())
            .unwrap();
        hive.set_value(key, "ImagePath", REG_EXPAND_SZ, &image)
            .unwrap();
        hive.set_value(key, "FailureActions", REG_BINARY, &[7; 44])
            .unwrap();
        let description = sz(&"d".repeat(3000));
        hive.set_value(key, "Description", REG_SZ, &description)
            .unwrap();
        hive.set_value(key, "Type", REG_DWORD, &0x20u32.to_le_bytes())
            .unwrap();
        assert!(hive.len() > before, "a bin was added");
        assert_eq!(hive.add_key(services, "BURROW-GUEST").unwrap(), key);
        hive.seal();

        let written = Hive::open(hive.bytes().to_vec()).unwrap();
        assert_eq!(written.len(), hive.len());
        assert_eq!(written.sequence(), 8);
        let services = written
            .path(written.root().unwrap(), &["Services"])
            .unwrap()
            .unwrap();
        assert_eq!(
            listed(&written, services),
            [
                "ACPI",
                "BFE",
                "burrow-guest",
                "Dhcp",
                "EventLog",
                "Tcpip",
                "W32Time"
            ]
        );
        assert_eq!(u32_at(written.node(services).unwrap(), 20), Some(7));
        let key = written.subkey(services, "Burrow-Guest").unwrap().unwrap();
        assert_eq!(written.dword(key, "Type").unwrap(), Some(0x20));
        assert_eq!(
            written.value_of(key, "ImagePath").unwrap(),
            Some((REG_EXPAND_SZ, image))
        );
        assert_eq!(
            written.value_of(key, "FailureActions").unwrap(),
            Some((REG_BINARY, vec![7; 44]))
        );
        let node = written.node(key).unwrap();
        assert_eq!(u32_at(node, 16), Some(services.0), "its parent");
        assert_eq!(u32_at(node, 60), Some(2 * "FailureActions".len() as u32));
        assert_eq!(u32_at(node, 64), Some(description.len() as u32));
        let sk = written.cell(u32_at(node, 44).unwrap()).unwrap();
        assert_eq!(u32_at(sk, 12), Some(9), "eight keys and the new one");
    }

    #[test]
    fn a_key_goes_into_an_lf_list_in_order() {
        let root = node("ROOT", vec![node("Alpha", vec![]), node("Zulu", vec![])]);
        let mut hive = Hive::open(hive(&root, 2048)).unwrap();
        let root = hive.root().unwrap();
        hive.add_key(root, "Mike").unwrap();
        hive.add_key(root, "aardvark").unwrap();
        let written = Hive::open({
            hive.seal();
            hive.bytes().to_vec()
        })
        .unwrap();
        let root = written.root().unwrap();
        assert_eq!(
            listed(&written, root),
            ["aardvark", "Alpha", "Mike", "Zulu"]
        );
        let list = written.cell(u32_at(written.node(root).unwrap(), 28).unwrap());
        assert_eq!(&list.unwrap()[..2], b"lf");
        assert!(written.subkey(root, "MIKE").unwrap().is_some());
    }

    #[test]
    fn a_hive_whose_file_is_full_is_refused() {
        let (mut hive, services) = services(0);
        let key = hive.add_key(services, "burrow-guest");
        let err = key
            .and_then(|key| hive.set_value(key, "Description", REG_SZ, &sz(&"x".repeat(4000))))
            .unwrap_err();
        assert!(err.contains("no room in its file"), "{err}");
    }

    #[test]
    fn a_dirty_or_damaged_hive_is_refused() {
        let mut dirty = sample();
        dirty[8..12].copy_from_slice(&6u32.to_le_bytes());
        let sum = checksum(&dirty);
        dirty[508..512].copy_from_slice(&sum.to_le_bytes());
        let err = Hive::open(dirty).err().unwrap();
        assert!(err.contains("not written out cleanly"), "{err}");

        let mut torn = sample();
        torn[100] ^= 1;
        assert!(Hive::open(torn).err().unwrap().contains("checksum"));

        let mut bad_bin = sample();
        bad_bin[BASE_BLOCK] = b'x';
        assert!(Hive::open(bad_bin).err().unwrap().contains("bin"));
    }

    #[test]
    fn a_pointer_outside_the_cells_is_refused() {
        let mut bytes = sample();
        bytes[36..40].copy_from_slice(&0x10_0000u32.to_le_bytes());
        let sum = checksum(&bytes);
        bytes[508..512].copy_from_slice(&sum.to_le_bytes());
        assert!(Hive::open(bytes).unwrap().root().is_err());
    }

    fn log(sequences: &[u32]) -> Vec<u8> {
        let mut log = vec![0; 512];
        log[..4].copy_from_slice(b"regf");
        log[28..32].copy_from_slice(&6u32.to_le_bytes());
        let sum = checksum(&log);
        log[508..512].copy_from_slice(&sum.to_le_bytes());
        for sequence in sequences {
            let mut entry = vec![0; 512];
            entry[..4].copy_from_slice(b"HvLE");
            entry[4..8].copy_from_slice(&512u32.to_le_bytes());
            entry[12..16].copy_from_slice(&sequence.to_le_bytes());
            log.extend_from_slice(&entry);
        }
        log
    }

    #[test]
    fn a_log_with_entries_the_hive_lacks_is_noticed() {
        assert!(!log_has_newer(7, &[]));
        assert!(!log_has_newer(7, &vec![0; 4096]));
        assert!(!log_has_newer(7, &log(&[4, 5, 6])));
        assert!(log_has_newer(7, &log(&[5, 6, 7])));
    }
}
