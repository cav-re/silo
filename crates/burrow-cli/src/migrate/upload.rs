//! Streaming a disk to the node that builds from it, with ImportDisk.

use std::io::{IsTerminal as _, Read};

use burrow_proto::api::v1 as api;
use tokio::sync::mpsc;

use crate::client::Client;

use api::import_disk_input::Input;

/// The span read at once.
const CHUNK: usize = 1 << 20;
/// The granularity at which zeros are left unsent.
const BLOCK: usize = 64 << 10;

/// Where a disk's contents come from.
pub enum Feed {
    /// A raw or qcow2 image and its backing chain, read as the guest sees it.
    Image(burrow_qcow2::Image),
    /// A raw disk read in order, as an export serves it, and its size where
    /// it is known.
    Stream(Box<dyn Read + Send>, Option<u64>),
}

impl Feed {
    fn size_hint(&self) -> u64 {
        match self {
            Self::Image(image) => image.size(),
            Self::Stream(_, size) => size.unwrap_or(0),
        }
    }

    /// Fills `buf` from `offset`, returning how much the disk held; less
    /// than asked only at its end.
    fn read(&mut self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        match self {
            Self::Image(image) => {
                let length = image.size().saturating_sub(offset).min(buf.len() as u64) as usize;
                image.read_at(&mut buf[..length], offset)?;
                Ok(length)
            }
            Self::Stream(reader, _) => {
                let mut filled = 0;
                while filled < buf.len() {
                    match reader.read(&mut buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(err) => return Err(err),
                    }
                }
                Ok(filled)
            }
        }
    }
}

/// The runs of `chunk` holding anything but zeros, as offsets into it.
fn data_runs(chunk: &[u8]) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut run: Option<usize> = None;
    for (index, block) in chunk.chunks(BLOCK).enumerate() {
        let start = index * BLOCK;
        match (block.iter().any(|&byte| byte != 0), run) {
            (true, None) => run = Some(start),
            (false, Some(from)) => {
                runs.push((from, start));
                run = None;
            }
            _ => {}
        }
    }
    if let Some(from) = run {
        runs.push((from, chunk.len()));
    }
    runs
}

/// Whether the first sectors of a disk hold a GPT or an MBR.
fn has_partition_table(head: &[u8]) -> bool {
    head.get(512..520) == Some(b"EFI PART") || head.get(510..512) == Some(&[0x55, 0xaa])
}

/// Reads `feed` and sends what it holds to `tx` as chunks, then its end.
/// Returns the disk's size, or `None` if the import ended first, which its
/// response explains. A boot disk has to start with a partition table; a
/// data disk is the guest's to lay out.
fn produce(
    mut feed: Feed,
    is_boot: bool,
    tx: &mpsc::Sender<api::ImportDiskInput>,
    progress: &mut dyn FnMut(u64, u64),
) -> anyhow::Result<Option<u64>> {
    let total = feed.size_hint();
    let mut chunk = vec![0u8; CHUNK];
    let mut offset = 0u64;
    loop {
        let length = feed.read(&mut chunk, offset)?;
        if is_boot && offset == 0 && !has_partition_table(&chunk[..length]) {
            anyhow::bail!(
                "the boot disk has no GPT or MBR partition table, so it is not a whole disk"
            );
        }
        for (from, to) in data_runs(&chunk[..length]) {
            let input = api::ImportDiskInput {
                input: Some(Input::Chunk(api::ImportDiskChunk {
                    offset: offset + from as u64,
                    data: chunk[from..to].to_vec(),
                })),
            };
            if tx.blocking_send(input).is_err() {
                return Ok(None);
            }
        }
        offset += length as u64;
        progress(offset, total);
        if length < CHUNK {
            break;
        }
    }
    if !offset.is_multiple_of(512) {
        anyhow::bail!("the disk is {offset} bytes, which is not whole 512-byte sectors");
    }
    let end = api::ImportDiskInput {
        input: Some(Input::End(api::ImportDiskEnd { size_bytes: offset })),
    };
    Ok(tx.blocking_send(end).ok().map(|()| offset))
}

/// Prints how much of the disk is sent, every 5% or 1 GiB.
fn progress_printer() -> impl FnMut(u64, u64) {
    let is_terminal = std::io::stderr().is_terminal();
    let mut reported = 0u64;
    move |done, total| {
        let step = match total {
            0 => 1 << 30,
            total => (total / 20).max(1),
        };
        if done / step == reported / step && done != total {
            return;
        }
        reported = done;
        let line = match total {
            0 => format!("read {} MiB", done >> 20),
            total => format!(
                "read {} of {} MiB ({}%)",
                done >> 20,
                total >> 20,
                done * 100 / total
            ),
        };
        match is_terminal {
            true => eprint!("\r{line}  "),
            false => eprintln!("{line}"),
        }
        if is_terminal && done >= total && total > 0 {
            eprintln!();
        }
    }
}

/// Streams `feed` to the node `build` is placed on, as the boot disk of
/// that build, whose disk source names none, or with `is_boot` false as one
/// of its data disks.
pub async fn import(
    client: &mut Client,
    build: &api::BuildTemplateRequest,
    feed: Feed,
    is_boot: bool,
) -> anyhow::Result<api::ImportDiskResponse> {
    let (tx, rx) = mpsc::channel(8);
    let start = api::ImportDiskInput {
        input: Some(Input::Start(api::ImportDiskStart {
            build: Some(build.clone()),
            size_bytes: feed.size_hint(),
        })),
    };
    tx.send(start).await?;
    let producer = tokio::task::spawn_blocking(move || {
        let mut progress = progress_printer();
        produce(feed, is_boot, &tx, &mut progress)
    });
    let response = client
        .import_disk(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await;
    let produced = producer
        .await
        .map_err(|err| anyhow::anyhow!("reading the disk did not run: {err}"))?;
    // A disk that could not be read is the cause of the import's failure;
    // an import that failed on its own ends the reading.
    let size = produced?;
    let response = response?.into_inner();
    let Some(size) = size else {
        anyhow::bail!("the import ended before the disk was sent");
    };
    eprintln!(
        "sent a {} MiB {} to node {}",
        size >> 20,
        match is_boot {
            true => "boot disk",
            false => "data disk",
        },
        response.node_id
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The disk the inputs sent describe, and how many chunks they were.
    fn received(rx: &mut mpsc::Receiver<api::ImportDiskInput>) -> (Vec<u8>, usize) {
        let mut disk = Vec::new();
        let (mut end, mut chunks) = (0, 0);
        while let Ok(input) = rx.try_recv() {
            match input.input {
                Some(Input::Chunk(chunk)) => {
                    chunks += 1;
                    let to = chunk.offset as usize + chunk.data.len();
                    if disk.len() < to {
                        disk.resize(to, 0);
                    }
                    disk[chunk.offset as usize..to].copy_from_slice(&chunk.data);
                }
                Some(Input::End(last)) => end = last.size_bytes,
                _ => panic!("unexpected input"),
            }
        }
        disk.resize(end as usize, 0);
        (disk, chunks)
    }

    fn disk(size: usize) -> Vec<u8> {
        let mut disk = vec![0u8; size];
        disk[510] = 0x55;
        disk[511] = 0xaa;
        disk[CHUNK + 3 * BLOCK + 9] = 7;
        disk[size - 1] = 9;
        disk
    }

    /// Only what holds data is sent, and what is received is the disk.
    #[test]
    fn a_disk_is_sent_without_its_zeros() {
        let bytes = disk(3 * CHUNK + 4096);
        let (tx, mut rx) = mpsc::channel(64);
        let size = produce(
            Feed::Stream(Box::new(std::io::Cursor::new(bytes.clone())), None),
            true,
            &tx,
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(size, Some(bytes.len() as u64));
        assert_eq!(received(&mut rx), (bytes.clone(), 3));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.raw");
        std::fs::write(&path, &bytes).unwrap();
        let image = burrow_qcow2::Image::open(&path).unwrap();
        let (tx, mut rx) = mpsc::channel(64);
        produce(Feed::Image(image), true, &tx, &mut |_, _| {}).unwrap();
        assert_eq!(
            received(&mut rx),
            (bytes, 3),
            "one run per chunk holding data"
        );
    }

    #[test]
    fn a_disk_without_a_partition_table_or_whole_sectors_is_refused() {
        let (tx, _rx) = mpsc::channel(64);
        let blank = vec![0u8; 4096];
        assert!(
            produce(
                Feed::Stream(Box::new(std::io::Cursor::new(blank.clone())), None),
                true,
                &tx,
                &mut |_, _| {}
            )
            .is_err()
        );
        // A data disk may be a bare filesystem, or nothing yet.
        assert_eq!(
            produce(
                Feed::Stream(Box::new(std::io::Cursor::new(blank)), None),
                false,
                &tx,
                &mut |_, _| {}
            )
            .unwrap(),
            Some(4096)
        );
        let mut odd = vec![0u8; CHUNK + 1000];
        odd[510..512].copy_from_slice(&[0x55, 0xaa]);
        assert!(
            produce(
                Feed::Stream(Box::new(std::io::Cursor::new(odd)), None),
                true,
                &tx,
                &mut |_, _| {}
            )
            .is_err()
        );
    }

    #[test]
    fn runs_cover_the_blocks_holding_data() {
        let mut chunk = vec![0u8; 4 * BLOCK];
        chunk[1] = 1;
        chunk[2 * BLOCK] = 1;
        chunk[3 * BLOCK + 5] = 1;
        assert_eq!(data_runs(&chunk), [(0, BLOCK), (2 * BLOCK, 4 * BLOCK)]);
        assert!(data_runs(&[0; 100]).is_empty());
    }
}
