//! A keyboard or tablet's configuration space as a guest driver reads and
//! writes it, the events the host queues, and snapshots between.

#![no_main]

use burrow_display::input::{Input, InputEvent, InputState, Kind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let mut input = Input::new(if first & 1 == 0 {
        Kind::Keyboard
    } else {
        Kind::Tablet
    });
    while let [op, offset, len, tail @ ..] = rest {
        let len = usize::from(*len).min(tail.len());
        let (bytes, next) = tail.split_at(len);
        rest = next;
        let offset = u64::from(*offset);
        match op % 6 {
            0 => input.write_config(offset, bytes),
            1 => {
                let mut out = vec![0; len];
                input.read_config(offset, &mut out);
            }
            2 => {
                let events: Vec<InputEvent> = bytes
                    .chunks_exact(8)
                    .map(|e| {
                        InputEvent::new(
                            u16::from_le_bytes([e[0], e[1]]),
                            u16::from_le_bytes([e[2], e[3]]),
                            i32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                        )
                    })
                    .collect();
                input.push(&events);
            }
            3 => {
                while input.peek().is_some() {
                    input.pop();
                }
            }
            4 => {
                let json = serde_json::to_vec(&input.state()).unwrap();
                let state: InputState = serde_json::from_slice(&json).unwrap();
                input = Input::restore(state).expect("a live state restores");
            }
            _ => {
                if let Ok(state) = serde_json::from_slice::<InputState>(bytes)
                    && let Ok(restored) = Input::restore(state)
                {
                    input = restored;
                }
            }
        }
    }
});
