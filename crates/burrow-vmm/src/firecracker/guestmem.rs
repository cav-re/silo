//! A paused guest's memory, read out of its VMM's address space.
//!
//! A snapshot that writes only the VM's state leaves the memory to be saved
//! from where it is: the pages present in the paused VMM are read with
//! `process_vm_readv` and sealed straight into the memory file, with no plain
//! copy of the guest in between.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use crate::memfile::{PAGE, PageMap};

/// One region of guest memory: where it lies in the VMM's address space, and
/// where its contents lie in the memory file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestRegion {
    pub host: u64,
    pub size: u64,
    pub offset: u64,
}

/// The guest memory of a paused VMM.
pub struct GuestMemory {
    pid: libc::pid_t,
    regions: Vec<GuestRegion>,
}

/// `/proc/<pid>/pagemap`: the page is in RAM, or in swap.
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
/// Pagemap entries read at a time: 2 MiB of them, 1 GiB of memory.
const ENTRIES: usize = 256 * 1024;

impl GuestMemory {
    pub fn new(pid: u32, regions: Vec<GuestRegion>) -> Self {
        Self {
            pid: pid as libc::pid_t,
            regions,
        }
    }

    /// The memory file's length in pages.
    pub fn pages(&self) -> u64 {
        self.regions
            .iter()
            .map(|region| region.offset + region.size)
            .max()
            .unwrap_or(0)
            / PAGE
    }

    /// Every page the VMM holds, by memory file offset: what a diff of a guest
    /// whose untouched pages read as the layers below it holds.
    pub fn present(&self) -> io::Result<PageMap> {
        let pagemap = File::open(format!("/proc/{}/pagemap", self.pid))?;
        let mut map = PageMap::new(self.pages());
        let mut entries = vec![0u8; ENTRIES * 8];
        for region in &self.regions {
            let mut page = 0;
            while page < region.size / PAGE {
                let count = (region.size / PAGE - page).min(ENTRIES as u64) as usize;
                let buf = &mut entries[..count * 8];
                pagemap.read_exact_at(buf, (region.host / PAGE + page) * 8)?;
                for (n, entry) in buf.as_chunks::<8>().0.iter().enumerate() {
                    if u64::from_le_bytes(*entry) & (PRESENT | SWAPPED) != 0 {
                        map.insert(region.offset / PAGE + page + n as u64);
                    }
                }
                page += count as u64;
            }
        }
        Ok(map)
    }

    /// Reads `buf` from memory file offset `offset`. A range no region covers
    /// reads as zeroes.
    pub fn read(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let rest = &mut buf[done..];
            let Some(region) = self
                .regions
                .iter()
                .find(|region| at >= region.offset && at < region.offset + region.size)
            else {
                let next = self
                    .regions
                    .iter()
                    .map(|region| region.offset)
                    .filter(|&start| start > at)
                    .min()
                    .map_or(rest.len(), |start| ((start - at) as usize).min(rest.len()));
                rest[..next].fill(0);
                done += next;
                continue;
            };
            let len = ((region.offset + region.size - at) as usize).min(rest.len());
            self.read_at(&mut rest[..len], region.host + (at - region.offset))?;
            done += len;
        }
        Ok(())
    }

    fn read_at(&self, buf: &mut [u8], mut address: u64) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let local = libc::iovec {
                iov_base: buf[done..].as_mut_ptr().cast(),
                iov_len: buf.len() - done,
            };
            let remote = libc::iovec {
                iov_base: address as *mut libc::c_void,
                iov_len: buf.len() - done,
            };
            // SAFETY: `local` is the unread tail of `buf`, which is borrowed
            // mutably for the call; the remote side is only read.
            let read = unsafe { libc::process_vm_readv(self.pid, &local, 1, &remote, 1, 0) };
            if read < 0 {
                return Err(io::Error::last_os_error());
            }
            if read == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            done += read as usize;
            address += read as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anonymous memory of `n` pages, none of them present yet.
    fn mapped(n: usize) -> &'static mut [u8] {
        let len = n * PAGE as usize;
        // SAFETY: a fresh private anonymous mapping, never unmapped, so the
        // slice stays valid for the test.
        unsafe {
            let at = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(at, libc::MAP_FAILED);
            std::slice::from_raw_parts_mut(at.cast(), len)
        }
    }

    /// This process stands in for the VMM: two regions of its own memory,
    /// the second placed past a gap in the memory file.
    #[test]
    fn reads_regions_by_file_offset_and_finds_their_present_pages() {
        let pages = |n: usize| vec![0u8; n * PAGE as usize];
        let (first, second) = (mapped(4), mapped(2));
        first[..PAGE as usize].fill(1);
        first[2 * PAGE as usize..3 * PAGE as usize].fill(3);
        second.fill(7);
        let memory = GuestMemory::new(
            std::process::id(),
            vec![
                GuestRegion {
                    host: first.as_ptr() as u64,
                    size: 4 * PAGE,
                    offset: 0,
                },
                GuestRegion {
                    host: second.as_ptr() as u64,
                    size: 2 * PAGE,
                    offset: 6 * PAGE,
                },
            ],
        );
        assert_eq!(memory.pages(), 8);
        // Before anything reads the untouched pages, which maps them.
        let present = memory.present().unwrap();
        let held: Vec<u64> = (0..8).filter(|&page| present.contains(page)).collect();
        assert_eq!(held, [0, 2, 6, 7]);

        let mut out = pages(8);
        memory.read(&mut out, 0).unwrap();
        assert_eq!(&out[..4 * PAGE as usize], &first[..]);
        assert!(
            out[4 * PAGE as usize..6 * PAGE as usize]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(&out[6 * PAGE as usize..], &second[..]);

        let mut tail = pages(3);
        memory.read(&mut tail, 5 * PAGE).unwrap();
        assert!(tail[..PAGE as usize].iter().all(|&b| b == 0));
        assert_eq!(&tail[PAGE as usize..], &second[..]);
    }
}
