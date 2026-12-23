//! The upgrade bridge from 0.4's memory images, deleted in 0.6.0.
//!
//! 0.4 stored a memory image as a casync index of 1 MiB chunks, one object
//! each. Read here, it becomes a packed index whose segments are each a
//! chunk of their own ([`Place::Chunk`]), served as a packed one is but a
//! request a segment. The next upload packs every one of them anew.

use tonic::Status;

use super::{PackIndex, Place, SEGMENT, Segment};
use crate::objstore::ObjectStore;

/// The memory image 0.4 stored at `key`, a `.caibx`, as a packed index.
pub async fn read_index(store: &ObjectStore, key: &str) -> Result<Option<PackIndex>, Status> {
    let Some(index) = crate::chunks::read_index(store, key).await? else {
        return Ok(None);
    };
    Ok(Some(packed(index)?))
}

/// The pages a sandbox 0.4 stored faulted on while it ran, all of them to
/// have before its guest runs, as 0.4 had them: a memory plan whose head is
/// the whole of it. Empty when it has none.
pub async fn read_working_set(
    store: &ObjectStore,
    id: &str,
    generation: u64,
) -> Result<(usize, Vec<u64>), Status> {
    let key = format!("sandboxes/{id}/{generation}/workingset.bin");
    let Some(bytes) = store.get_chunk(&key).await? else {
        return Ok((0, Vec::new()));
    };
    let offsets: Vec<u64> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    Ok((offsets.len(), offsets))
}

fn packed(index: crate::chunks::ImageIndex) -> Result<PackIndex, Status> {
    if index.chunk_size != SEGMENT {
        return Err(Status::data_loss(format!(
            "a memory image cut in {} byte chunks",
            index.chunk_size
        )));
    }
    Ok(PackIndex {
        size: index.size,
        segments: index
            .chunks
            .into_iter()
            .map(|(n, id)| {
                (
                    n,
                    Segment {
                        id,
                        place: Place::Chunk,
                    },
                )
            })
            .collect(),
        packs: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_casync_memory_index_reads_as_chunks_of_their_own() {
        let store = crate::objstore::fake::store(true).await;
        let ids = ["ab".repeat(32), "cd".repeat(32)];
        let index = crate::chunks::ImageIndex {
            size: 3 * SEGMENT,
            chunk_size: SEGMENT,
            chunks: [(0, ids[0].clone()), (2, ids[1].clone())].into(),
        };
        crate::chunks::put_index(&store, "sandboxes/s/1/memory.caibx", &index)
            .await
            .unwrap();
        let read = read_index(&store, "sandboxes/s/1/memory.caibx")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.size, 3 * SEGMENT);
        assert_eq!(read.segments[&0].id, ids[0]);
        assert_eq!(read.segments[&2].place, Place::Chunk);
        assert!(!read.segments.contains_key(&1));
        assert_eq!(read.objects().collect::<Vec<_>>(), ids.to_vec());
        assert!(
            read_index(&store, "sandboxes/s/1/missing.caibx")
                .await
                .unwrap()
                .is_none()
        );
    }
}
