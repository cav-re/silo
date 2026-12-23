//! The head of a memory plan, packed on its own.
//!
//! The pages a guest reaches for first after a restore are scattered over
//! its memory, so reading them from their segments costs a request for
//! every few of them, and every segment they fall in whole. At each upload
//! they are also written into one object of their own, in the plan's order,
//! as frames of [`FRAME_PAGES`] pages: a restore reads it in a few large
//! range requests in parallel and has the guest's first reach in place
//! before the guest runs, as REAP does for serverless functions. The rest
//! of the memory follows from the packs behind the running guest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::StreamExt as _;
use sha2::{Digest as _, Sha256};
use tonic::Status;

use super::LEVEL;
use crate::objstore::ObjectStore;

/// Pages in one frame of the head.
pub const FRAME_PAGES: usize = 256;

/// The most of a head one range request reads.
const READ_TARGET: u64 = 4 << 20;

/// Range requests in flight while a head is read.
const READS: usize = 16;

/// The most pages a head holds: what a restore waits for has to stay small
/// next to the time a guest is given to come back.
pub const MAX_PAGES: usize = 256 << 10;

const PAGE: u64 = burrow_common::pack::PAGE;

/// One frame of a head object: how long it is as stored, and the SHA-256
/// of the pages it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub len: u64,
    pub digest: [u8; 32],
}

fn frame_aad(key: &str, n: usize) -> Vec<u8> {
    format!("head {key} {n}").into_bytes()
}

/// Reads `pages` of the chain in `dir`, in order, and puts them at `key`
/// as frames. Returns the frames, for the plan to list.
pub async fn put(
    store: &ObjectStore,
    dir: &Path,
    layers: &[String],
    pages: &[u64],
    key: &str,
) -> Result<Vec<Frame>, Status> {
    let paths: Vec<PathBuf> = layers.iter().map(|name| dir.join(name)).collect();
    let keys = crate::keys::installed().for_files(&paths).await?;
    let (store_for_seal, key_owned, pages) = (store.clone(), key.to_string(), pages.to_vec());
    let (body, frames) = tokio::task::spawn_blocking(move || {
        let opened = crate::chunks::open_layers(&paths, &burrow_vmm::memfile::Seek, &keys)?;
        let mut body = Vec::new();
        let mut frames = Vec::new();
        for (n, group) in pages.chunks(FRAME_PAGES).enumerate() {
            let mut plain = Vec::with_capacity(group.len() * PAGE as usize);
            for &offset in group {
                plain.extend(crate::chunks::read_merged(&opened, offset, offset + PAGE)?);
            }
            let digest: [u8; 32] = Sha256::digest(&plain).into();
            let packed = zstd::bulk::compress(&plain, LEVEL)?;
            let packed = match store_for_seal.seal_key() {
                Some(seal) => seal
                    .seal(&frame_aad(&key_owned, n), packed)
                    .map_err(std::io::Error::other)?,
                None => packed,
            };
            frames.push(Frame {
                len: packed.len() as u64,
                digest,
            });
            body.extend(packed);
        }
        Ok::<_, std::io::Error>((body, frames))
    })
    .await
    .map_err(|err| Status::internal(format!("packing the plan's head: {err}")))?
    .map_err(|err| Status::internal(format!("reading the plan's head: {err}")))?;
    store.put_pack(key, body).await?;
    Ok(frames)
}

/// Groups frames into reads of about [`READ_TARGET`] each: the frames each
/// read covers, and its byte range.
fn reads(frames: &[Frame]) -> Vec<(std::ops::Range<usize>, std::ops::Range<u64>)> {
    let mut out = Vec::new();
    let (mut first, mut start, mut at) = (0, 0, 0);
    for (n, frame) in frames.iter().enumerate() {
        at += frame.len;
        if at - start >= READ_TARGET || n + 1 == frames.len() {
            out.push((first..n + 1, start..at));
            (first, start) = (n + 1, at);
        }
    }
    out
}

/// Reads the head at `key` that `frames` describes, of `pages` in plan
/// order, and hands each frame's pages to `install` as they arrive, with
/// the offsets they belong at. Returns the bytes read and the requests.
pub async fn fetch(
    store: &ObjectStore,
    key: &str,
    frames: &[Frame],
    pages: &[u64],
    install: impl Fn(&[u64], &[u8]) -> std::io::Result<()> + Send + Sync + 'static,
) -> Result<(u64, u64), Status> {
    let install = Arc::new(install);
    let frames = Arc::new(frames.to_vec());
    let pages = Arc::new(pages.to_vec());
    let (mut sent, mut requests) = (0, 0);
    let mut reads = futures::stream::iter(reads(&frames))
        .map(|(covered, range)| {
            let (store, frames, pages, install) = (
                store.clone(),
                Arc::clone(&frames),
                Arc::clone(&pages),
                Arc::clone(&install),
            );
            let key = key.to_string();
            async move {
                let body = store
                    .get_range(&key, range)
                    .await?
                    .ok_or_else(|| Status::data_loss(format!("{key} is missing")))?;
                let len = body.len() as u64;
                tokio::task::spawn_blocking(move || {
                    let mut at = 0usize;
                    for n in covered {
                        let frame = &body[at..at + frames[n].len as usize];
                        at += frames[n].len as usize;
                        let lost =
                            |what: &str| Status::data_loss(format!("{key} frame {n}: {what}"));
                        let opened;
                        let packed = match store.seal_key() {
                            Some(seal) => {
                                opened = seal
                                    .open(&frame_aad(&key, n), frame)
                                    .map_err(|err| lost(&err.to_string()))?;
                                &opened[..]
                            }
                            None => frame,
                        };
                        let group = &pages[(n * FRAME_PAGES).min(pages.len())
                            ..((n + 1) * FRAME_PAGES).min(pages.len())];
                        let plain = zstd::bulk::decompress(packed, group.len() * PAGE as usize)
                            .map_err(|err| lost(&err.to_string()))?;
                        if plain.len() != group.len() * PAGE as usize
                            || <[u8; 32]>::from(Sha256::digest(&plain)) != frames[n].digest
                        {
                            return Err(lost("does not match its digest"));
                        }
                        install(group, &plain)
                            .map_err(|err| Status::internal(format!("installing {key}: {err}")))?;
                    }
                    Ok::<_, Status>(len)
                })
                .await
                .map_err(|err| Status::internal(format!("opening a head frame: {err}")))?
            }
        })
        .buffer_unordered(READS);
    while let Some(read) = reads.next().await {
        sent += read?;
        requests += 1;
    }
    Ok((sent, requests))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_read_in_groups_of_about_a_read_target() {
        let frame = |len| Frame {
            len,
            digest: [0; 32],
        };
        let frames = [
            frame(READ_TARGET / 2),
            frame(READ_TARGET / 2),
            frame(10),
            frame(READ_TARGET),
            frame(5),
        ];
        assert_eq!(
            reads(&frames),
            vec![
                (0..2, 0..READ_TARGET),
                (2..4, READ_TARGET..2 * READ_TARGET + 10),
                (4..5, 2 * READ_TARGET + 10..2 * READ_TARGET + 15),
            ]
        );
        assert!(reads(&[]).is_empty());
    }
}
