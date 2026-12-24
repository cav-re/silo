//! Control and cursor queue requests, in any order, against guest memory
//! the input also fills, with subscriptions, resizes and snapshots between.

#![no_main]

use burrow_display::gpu::{Gpu, HeapSurface};
use burrow_display::{GuestMemory, MemoryError};
use libfuzzer_sys::fuzz_target;

/// 64 KiB of guest memory at 0x10000.
struct Flat(Vec<u8>);

const BASE: u64 = 0x10000;

impl GuestMemory for Flat {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        let start = usize::try_from(addr.checked_sub(BASE).ok_or(MemoryError)?)
            .map_err(|_| MemoryError)?;
        let end = start.checked_add(buf.len()).ok_or(MemoryError)?;
        buf.copy_from_slice(self.0.get(start..end).ok_or(MemoryError)?);
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let mem = Flat(data.iter().copied().cycle().take(64 << 10).collect());
    let mut gpu: Gpu<HeapSurface> = Gpu::new(1024, 768);
    let mut rest = data;
    while let [op, a, b, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*a, *b])).min(tail.len());
        let (request, next) = tail.split_at(len);
        rest = next;
        match op % 8 {
            0..=3 => {
                let mut response = Vec::new();
                gpu.process(&mem, request, &mut response);
                assert!(response.len() >= 24);
            }
            4 => gpu.process_cursor(&mem, request),
            5 => {
                gpu.request_subscribe();
                gpu.service(&mem);
            }
            6 => {
                let state = gpu.state();
                let restored: Gpu<HeapSurface> =
                    Gpu::restore(state.clone()).expect("a live state restores");
                assert_eq!(restored.state(), state);
            }
            _ => {
                gpu.unsubscribe();
                gpu.resize(640 + u32::from(*a) * 8, 480 + u32::from(*b) * 4);
            }
        }
        if let Some((surface, mode)) = gpu.surface() {
            assert!(surface.0.len() as u64 <= burrow_display::gpu::MAX_SHADOW_BYTES);
            let end = u64::from(mode.offset)
                + u64::from(mode.stride) * u64::from(mode.height - 1)
                + u64::from(mode.width) * 4;
            assert!(end <= surface.0.len() as u64);
        }
        gpu.take_notices();
    }
});
