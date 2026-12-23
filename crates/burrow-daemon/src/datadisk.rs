//! A disk template's data disks: disks beside its boot disk that every
//! sandbox gets a copy of its own.
//!
//! A build keeps data disk N as `data<N>.raw` beside its root image, and
//! names it in its manifest's files, so it is distributed and fetched as any
//! other file of a build. A sandbox's working directory links each image in
//! beside the root image and holds its own copy-on-write clone of it as
//! `data<N>.disk`, attached after the root disk, under the serial the
//! template records, and before any volume. Everything that carries a
//! sandbox's root disk carries its data disks beside it, under the same
//! names: suspends, snapshots, forks, stored state and warm snapshots.
//!
//! The files are counted from 1 up to the first one missing, so a directory
//! says how many data disks it holds and a copy of it carries that along.
//!
//! They are deliberately not volumes. A volume is a disk that outlives the
//! sandboxes mounting it and passes from one to the next; a data disk is a
//! sandbox's own, made with it and gone with it, and a fork or a snapshot
//! copies it as it copies the root disk.

#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tonic::Status;

/// Data disks a template has at most.
pub const MAX: usize = 8;

/// The longest serial: what a virtio block device reports.
const MAX_SERIAL: usize = 20;

/// A data disk as a template records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDisk {
    /// The serial its guests find it by.
    pub serial: String,
    /// The size every sandbox's copy starts at.
    pub bytes: u64,
}

impl DataDisk {
    pub fn to_proto(&self) -> burrow_proto::api::v1::DataDisk {
        burrow_proto::api::v1::DataDisk {
            serial: self.serial.clone(),
            size_bytes: self.bytes,
        }
    }
}

/// The template's image of data disk `index`, counted from 0.
pub fn image(index: usize) -> String {
    format!("data{}.raw", index + 1)
}

/// A sandbox's own copy of data disk `index`.
pub fn disk(index: usize) -> String {
    format!("data{}.disk", index + 1)
}

/// The serial data disk `index` has when its source names none.
pub fn default_serial(index: usize) -> String {
    format!("data{}", index + 1)
}

/// Refuses a serial the guest could not be given or that would clash with
/// the node's own disks.
pub fn validate_serial(serial: &str) -> Result<(), Status> {
    let is_charset = serial
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if serial.is_empty()
        || serial.len() > MAX_SERIAL
        || !is_charset
        || crate::volume::is_volume_drive(serial)
        || matches!(serial, "rootfs" | "scratch" | "media")
    {
        return Err(Status::invalid_argument(format!(
            "data disk serial {serial:?} is not lowercase letters, digits and '_', at most \
             {MAX_SERIAL} characters, or is one the node's own disks use"
        )));
    }
    Ok(())
}

/// How many files named by `name` `dir` holds, counting from the first.
fn count(dir: &Path, name: fn(usize) -> String) -> usize {
    (0..MAX)
        .take_while(|index| dir.join(name(*index)).exists())
        .count()
}

/// How many data disk images `dir` holds: a build's, or a sandbox's links
/// to them.
pub fn images_in(dir: &Path) -> usize {
    count(dir, image)
}

/// How many data disks of its own the sandbox in `dir` holds.
pub fn disks_in(dir: &Path) -> usize {
    count(dir, disk)
}

/// The names of every data disk image in `dir`.
pub fn image_names(dir: &Path) -> Vec<String> {
    (0..images_in(dir)).map(image).collect()
}

/// The names of every data disk of the sandbox in `dir`.
pub fn disk_names(dir: &Path) -> Vec<String> {
    (0..disks_in(dir)).map(disk).collect()
}

/// The size of the data disks of the sandbox, or snapshot, in `dir`.
pub fn bytes_in(dir: &Path) -> u64 {
    disk_names(dir)
        .iter()
        .filter_map(|name| std::fs::metadata(dir.join(name)).ok())
        .map(|meta| meta.len())
        .sum()
}

/// The drives a guest has for `disks`, in order, after its root disk.
pub fn drives(disks: &[DataDisk]) -> Vec<burrow_vmm::DriveSpec> {
    disks
        .iter()
        .enumerate()
        .map(|(index, data)| burrow_vmm::DriveSpec {
            id: data.serial.clone(),
            path: disk(index),
            is_root: false,
            is_read_only: false,
            partuuid: None,
        })
        .collect()
}

/// Links each data disk image of `from` into `to`, as the root image is.
pub async fn link_images(from: &Path, to: &Path) -> std::io::Result<()> {
    for name in image_names(from) {
        crate::rootdisk::link_or_clone(&from.join(&name), &to.join(&name)).await?;
    }
    Ok(())
}

/// Gives the sandbox in `workdir` its own clone of each data disk image
/// linked into it.
pub async fn clone_images(workdir: &Path) -> std::io::Result<()> {
    for index in 0..images_in(workdir) {
        let disk = workdir.join(disk(index));
        crate::rootdisk::clone_fresh(&workdir.join(image(index)), &disk).await?;
        crate::rootdisk::sync_behind(&disk);
    }
    Ok(())
}

/// Clones the data disks of the sandbox in `from` into `to`.
pub async fn clone_disks(from: &Path, to: &Path) -> std::io::Result<()> {
    for name in disk_names(from) {
        crate::rootdisk::clone(&from.join(&name), &to.join(&name)).await?;
    }
    Ok(())
}

/// Where a capture of a root disk at `capture` keeps data disk `index`.
pub fn captured(capture: &Path, index: usize) -> PathBuf {
    let mut name = capture.as_os_str().to_owned();
    name.push(format!(".{}", disk(index)));
    PathBuf::from(name)
}

/// Clones the data disks of the sandbox in `workdir` beside a capture of
/// its root disk at `capture`, as the root disk is cloned to it.
pub async fn capture(workdir: &Path, capture: &Path) -> std::io::Result<()> {
    for index in 0..disks_in(workdir) {
        crate::rootdisk::clone(&workdir.join(disk(index)), &captured(capture, index)).await?;
    }
    Ok(())
}

/// Puts the data disks captured beside `capture` into `dest`, taking
/// `count` of them.
pub async fn place_capture(capture: &Path, dest: &Path, count: usize) -> std::io::Result<()> {
    for index in 0..count {
        let (from, to) = (captured(capture, index), dest.join(disk(index)));
        if tokio::fs::rename(&from, &to).await.is_err() {
            crate::rootdisk::clone(&from, &to).await?;
            let _ = tokio::fs::remove_file(&from).await;
        }
    }
    Ok(())
}

/// Removes the data disks captured beside `capture`.
pub async fn discard_capture(capture: &Path) {
    for index in 0..MAX {
        let _ = tokio::fs::remove_file(captured(capture, index)).await;
    }
}

/// One data disk as stored in the object store: its image by digest, under
/// `images/`, and the chunks the disk changed from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    pub image: String,
    pub stamp: crate::durable::Stamp,
    pub index: crate::chunks::ImageIndex,
}

/// Puts each data disk of the sandbox in `dir` into the store as the chunks
/// it changed from its image, uploading the image once for every disk made
/// from it. Disk `index` is read from `disk_at(index)`, the sandbox's own or
/// a capture of it; one whose stamp is `previous`'s is not read again.
pub async fn upload(
    store: &crate::objstore::ObjectStore,
    blobs: &crate::blobs::BlobStore,
    dir: &Path,
    disk_at: impl Fn(usize) -> PathBuf,
    known: &std::collections::HashSet<String>,
    previous: &[Stored],
) -> Result<Vec<Stored>, Status> {
    let mut stored = Vec::new();
    for index in 0..disks_in(dir) {
        let path = disk_at(index);
        let stamp = crate::durable::Stamp::of(&path)
            .map_err(|err| Status::internal(format!("{}: {err}", disk(index))))?;
        let image = crate::rootdisk::image_of(blobs, &dir.join(image(index))).await?;
        crate::rootdisk::upload_image(store, &image).await?;
        let index = match previous
            .get(index)
            .filter(|was| was.stamp == stamp && was.image == image.digest)
        {
            Some(was) => was.index.clone(),
            None => crate::chunks::put_disk(store, &path, Some(&image), known).await?,
        };
        stored.push(Stored {
            image: image.digest,
            stamp,
            index,
        });
    }
    Ok(stored)
}

/// Whether the data disks of the sandbox in `dir` are still the ones
/// `stored` describes.
pub fn is_current(dir: &Path, stored: &[Stored]) -> bool {
    disks_in(dir) == stored.len()
        && stored.iter().enumerate().all(|(index, stored)| {
            crate::durable::Stamp::of(&dir.join(disk(index))).is_ok_and(|now| now == stored.stamp)
        })
}

/// The images `stored` disks were made from, by digest, as a manifest
/// names them.
pub fn image_digests(stored: &[Stored]) -> Vec<String> {
    stored.iter().map(|stored| stored.image.clone()).collect()
}

/// Writes each stored disk's index under the key `key` gives its file name.
pub async fn put_indexes(
    store: &crate::objstore::ObjectStore,
    stored: &[Stored],
    key: impl Fn(&str) -> String,
) -> Result<(), Status> {
    for (index, stored) in stored.iter().enumerate() {
        crate::chunks::put_index(store, &key(&disk(index)), &stored.index).await?;
    }
    Ok(())
}

/// Brings data disks stored as `images` into `dest`: each image linked in
/// beside the root image, from this node's copy or once from the store, and
/// each disk made from it and the chunks under the key `key` gives its file
/// name. Returns the stamps and indexes for the next upload to reuse.
pub async fn stage(
    store: &crate::objstore::ObjectStore,
    blobs: &crate::blobs::BlobStore,
    builds_dir: &Path,
    images: &[String],
    key: impl Fn(&str) -> String,
    dest: &Path,
) -> Result<Vec<Stored>, Status> {
    let mut staged = Vec::new();
    for (index, digest) in images.iter().enumerate() {
        let name = disk(index);
        let image = crate::rootdisk::fetch_image(store, blobs, builds_dir, digest).await?;
        crate::rootdisk::link_or_clone(&image.path, &dest.join(self::image(index)))
            .await
            .map_err(|err| Status::internal(format!("linking a data disk image: {err}")))?;
        let disk_index = crate::chunks::read_index(store, &key(&name))
            .await?
            .ok_or_else(|| Status::not_found(format!("the stored state is missing {name}")))?;
        crate::rootdisk::materialise(store, &disk_index, Some(&image), &dest.join(&name)).await?;
        staged.push(Stored {
            image: image.digest,
            stamp: crate::durable::Stamp::of(&dest.join(&name))
                .map_err(|err| Status::internal(format!("{name}: {err}")))?,
            index: disk_index,
        });
    }
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_are_short_plain_and_not_the_nodes_own() {
        for serial in ["data1", "logs", "db_01", "a"] {
            assert!(validate_serial(serial).is_ok(), "{serial}");
        }
        for serial in [
            "",
            "Data",
            "with-dash",
            "with space",
            "rootfs",
            "scratch",
            "media",
            "volume0",
            "volume12",
            "volumes",
            "a_serial_longer_than_20",
        ] {
            assert!(validate_serial(serial).is_err(), "{serial}");
        }
    }

    /// Data disks follow the root disk in order, read-write, under their
    /// serials, each a file of the sandbox's own.
    #[test]
    fn data_disks_are_attached_in_order_under_their_serials() {
        let disks = [
            DataDisk {
                serial: "db".into(),
                bytes: 1 << 30,
            },
            DataDisk {
                serial: "logs".into(),
                bytes: 1 << 20,
            },
        ];
        let drives = drives(&disks);
        assert_eq!(
            drives
                .iter()
                .map(|d| (d.id.as_str(), d.path.as_str(), d.is_read_only, d.is_root))
                .collect::<Vec<_>>(),
            [
                ("db", "data1.disk", false, false),
                ("logs", "data2.disk", false, false)
            ]
        );
    }

    /// A sandbox's directory says how many data disks it has, each cloned
    /// from its image, and a copy of it carries them all; a capture's are
    /// placed under the sandbox's names and nothing is left beside it.
    #[tokio::test]
    async fn data_disks_are_cloned_counted_and_captured() {
        let root = tempfile::tempdir().unwrap();
        let (build, work, fork) = (
            root.path().join("build"),
            root.path().join("work"),
            root.path().join("fork"),
        );
        for dir in [&build, &work, &fork] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(build.join(image(0)), [1u8; 4096]).unwrap();
        std::fs::write(build.join(image(1)), [2u8; 8192]).unwrap();
        std::fs::write(build.join(image(3)), [9u8; 512]).unwrap();
        assert_eq!(images_in(&build), 2);
        link_images(&build, &work).await.unwrap();
        clone_images(&work).await.unwrap();
        assert_eq!(disk_names(&work), ["data1.disk", "data2.disk"]);
        assert_eq!(std::fs::read(work.join(disk(1))).unwrap(), [2u8; 8192]);
        std::fs::write(work.join(disk(0)), [7u8; 4096]).unwrap();
        assert_eq!(std::fs::read(build.join(image(0))).unwrap(), [1u8; 4096]);

        let at = work.join(".capture-x");
        capture(&work, &at).await.unwrap();
        std::fs::write(work.join(disk(0)), [8u8; 4096]).unwrap();
        place_capture(&at, &fork, disks_in(&work)).await.unwrap();
        assert_eq!(std::fs::read(fork.join(disk(0))).unwrap(), [7u8; 4096]);
        assert_eq!(disks_in(&fork), 2);
        discard_capture(&at).await;
        assert!(!captured(&at, 0).exists());
        assert_eq!(
            std::fs::read_dir(&work).unwrap().count(),
            4,
            "two links and two disks"
        );
    }
}
