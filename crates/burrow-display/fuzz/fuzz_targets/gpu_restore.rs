//! A display state as a snapshot carries it, then the device restored from
//! it serving a subscription and a frame.

#![no_main]

use burrow_display::gpu::{Gpu, GpuState, HeapSurface};
use burrow_display::{GuestMemory, MemoryError};
use libfuzzer_sys::fuzz_target;

struct Zeroes;

impl GuestMemory for Zeroes {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if addr.checked_add(buf.len() as u64).is_none_or(|end| end > 1 << 30) {
            return Err(MemoryError);
        }
        buf.fill(0);
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(state) = serde_json::from_slice::<GpuState>(data) else {
        return;
    };
    let Ok(mut gpu) = Gpu::<HeapSurface>::restore(state) else {
        return;
    };
    gpu.request_subscribe();
    gpu.service(&Zeroes);
    if let Some((surface, _)) = gpu.surface() {
        assert!(surface.0.len() as u64 <= burrow_display::gpu::MAX_SHADOW_BYTES);
    }
    let mut response = Vec::new();
    // A flush of the whole of resource 1, and a cursor update to it.
    let mut flush = 0x0104u32.to_le_bytes().to_vec();
    flush.extend([0; 20]);
    for word in [0u32, 0, 8192, 8192, 1] {
        flush.extend(word.to_le_bytes());
    }
    gpu.process(&Zeroes, &flush, &mut response);
    let mut cursor = 0x0300u32.to_le_bytes().to_vec();
    cursor.extend([0; 20]);
    for word in [0u32, 1, 1, 0, 1, 0, 0] {
        cursor.extend(word.to_le_bytes());
    }
    gpu.process_cursor(&Zeroes, &cursor);
    gpu.take_notices();
});
