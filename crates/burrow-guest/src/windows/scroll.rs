//! Scrolling the console's desktop by the pixel.
//!
//! virtio-win's input driver passes the display's wheel on in whole notches,
//! so the agent scrolls for the host instead: Windows takes wheel input in
//! fractions of a notch, as a precision touchpad sends it, and applications
//! that read the wheel's delta scroll by that fraction. Only a process on the
//! interactive window station's input desktop may post input, and the agent
//! is a service in session 0. So for each scroll stream it starts itself in
//! the console session as LocalSystem, on `winsta0`, as it does to set the
//! display's resolution, and hands that helper the wheel's turns through its
//! stdin; the helper posts them on whichever desktop has input, the lock
//! screen's or a signed-in user's.

use burrow_proto::guest::v1 as guestpb;

/// Listed in the health response by an agent that scrolls the desktop
/// itself.
#[cfg(windows)]
pub const FEATURE_SCROLL: &str = "scroll";

/// The subcommand the agent starts in the console session.
#[cfg(windows)]
pub const HELPER: &str = "scroll";

/// Wheel units in a notch, `WHEEL_DELTA`.
const PER_NOTCH: f64 = 120.0;

/// Pixels a notch scrolls, as the host's display counts them for a wheel.
const PIXELS_PER_NOTCH: f64 = 50.0;

/// A scroll gesture as wheel turns, with the fractions of a unit it has yet
/// to turn.
#[derive(Debug, Default)]
struct Wheel {
    dx: f64,
    dy: f64,
}

impl Wheel {
    /// The vertical and horizontal turns for `event`, in wheel units,
    /// positive up and right as Windows counts them, when there are any.
    fn step(&mut self, event: &guestpb::ScrollEvent) -> Option<(i32, i32)> {
        if event.phase() == guestpb::ScrollPhase::Ended {
            *self = Self::default();
            return None;
        }
        self.dx += event.dx * PER_NOTCH / PIXELS_PER_NOTCH;
        self.dy += event.dy * PER_NOTCH / PIXELS_PER_NOTCH;
        let (dx, dy) = (self.dx.trunc(), self.dy.trunc());
        self.dx -= dx;
        self.dy -= dy;
        (dx != 0.0 || dy != 0.0).then_some((-dy as i32, dx as i32))
    }
}

/// A turn as the helper reads it: vertical, then horizontal.
fn encode((vertical, horizontal): (i32, i32)) -> [u8; 8] {
    let mut record = [0; 8];
    record[..4].copy_from_slice(&vertical.to_le_bytes());
    record[4..].copy_from_slice(&horizontal.to_le_bytes());
    record
}

fn decode(record: [u8; 8]) -> (i32, i32) {
    let (vertical, horizontal) = record.split_at(4);
    (
        i32::from_le_bytes(vertical.try_into().expect("four bytes")),
        i32::from_le_bytes(horizontal.try_into().expect("four bytes")),
    )
}

#[cfg(windows)]
pub use self::os::{helper, may_scroll, scroll};

#[cfg(windows)]
mod os {
    use std::io::{Read as _, Write as _};

    use tonic::Status;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_MOUSE, MOUSE_EVENT_FLAGS, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_WHEEL,
        MOUSEINPUT, SendInput,
    };

    use super::{HELPER, Wheel, decode, encode, guestpb};
    use crate::windows::display;

    /// Whether the guest has a display to scroll.
    pub fn may_scroll() -> bool {
        display::has_device()
    }

    /// Turns the console desktop's wheel by each event of the stream, through
    /// a helper in the console session.
    pub async fn scroll(mut events: tonic::Streaming<guestpb::ScrollEvent>) -> Result<(), Status> {
        let helper = tokio::task::spawn_blocking(|| display::Helper::start(HELPER, true))
            .await
            .map_err(|err| Status::internal(err.to_string()))?
            .map_err(|err| Status::unavailable(format!("the scroll helper: {err}")))?;
        let display::Helper {
            process,
            mut output,
            input,
        } = helper;
        let mut input = input.expect("asked for");
        let (turns, mut turned) = tokio::sync::mpsc::channel::<[u8; 8]>(64);
        // A pipe write blocks, so the writes have a thread of their own.
        let writer = tokio::task::spawn_blocking(move || {
            while let Some(record) = turned.blocking_recv() {
                input.write_all(&record)?;
            }
            Ok::<_, std::io::Error>(())
        });
        let mut wheel = Wheel::default();
        let ended = loop {
            match events.message().await {
                Ok(Some(event)) => {
                    if let Some(turn) = wheel.step(&event)
                        && turns.send(encode(turn)).await.is_err()
                    {
                        break Ok(());
                    }
                }
                Ok(None) => break Ok(()),
                Err(status) => break Err(status),
            }
        };
        drop(turns);
        let written = writer.await;
        let (code, said) = tokio::task::spawn_blocking(move || {
            let mut said = String::new();
            let _ = output.read_to_string(&mut said);
            (crate::windows::process::wait(&process), said)
        })
        .await
        .map_err(|err| Status::internal(err.to_string()))?;
        if code != 0 || !matches!(written, Ok(Ok(()))) {
            return Err(Status::unavailable(format!(
                "the scroll helper stopped: {}",
                said.trim()
            )));
        }
        ended
    }

    /// The helper: posts each turn read from stdin as wheel input on the
    /// input desktop, until stdin ends.
    pub fn helper() -> i32 {
        if let Err(err) = display::attach_to_input_desktop() {
            println!("{err}");
            return 1;
        }
        let mut stdin = std::io::stdin().lock();
        let mut record = [0u8; 8];
        loop {
            match stdin.read_exact(&mut record) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return 0,
                Err(err) => {
                    println!("reading turns: {err}");
                    return 1;
                }
            }
            if let Err(err) = post(decode(record)) {
                println!("{err}");
                return 1;
            }
        }
    }

    fn post((vertical, horizontal): (i32, i32)) -> Result<(), String> {
        let inputs: Vec<INPUT> = [
            (MOUSEEVENTF_WHEEL, vertical),
            (MOUSEEVENTF_HWHEEL, horizontal),
        ]
        .into_iter()
        .filter(|(_, units)| *units != 0)
        .map(|(flags, units)| wheel_input(flags, units))
        .collect();
        if send(&inputs) {
            return Ok(());
        }
        // Input went to another desktop since, as the screen locked or
        // unlocked.
        display::attach_to_input_desktop()?;
        match send(&inputs) {
            true => Ok(()),
            false => Err(format!(
                "SendInput: {}",
                crate::windows::win::last_io_error()
            )),
        }
    }

    fn wheel_input(flags: MOUSE_EVENT_FLAGS, units: i32) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    // The field is a DWORD that Windows reads as signed.
                    mouseData: units as u32,
                    dwFlags: flags,
                    ..Default::default()
                },
            },
        }
    }

    fn send(inputs: &[INPUT]) -> bool {
        // SAFETY: the slice holds the count given, each an INPUT.
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        sent as usize == inputs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(dx: f64, dy: f64, phase: guestpb::ScrollPhase) -> guestpb::ScrollEvent {
        guestpb::ScrollEvent {
            dx,
            dy,
            phase: phase.into(),
        }
    }

    #[test]
    fn a_wheel_turns_by_the_pixel_and_carries_fractions() {
        use guestpb::ScrollPhase::{Began, Changed, Ended};

        let mut wheel = Wheel::default();
        assert_eq!(wheel.step(&event(0.0, 25.0, Began)), Some((-60, 0)));
        assert_eq!(wheel.step(&event(0.0, 0.2, Changed)), None);
        assert_eq!(wheel.step(&event(0.0, 0.3, Changed)), Some((-1, 0)));
        assert_eq!(wheel.step(&event(-50.0, -50.0, Changed)), Some((119, -120)));
        assert_eq!(wheel.step(&event(0.0, 0.0, Ended)), None);
        assert_eq!(wheel.step(&event(0.0, 0.3, Began)), None);
    }

    #[test]
    fn a_turn_reads_back_as_written() {
        assert_eq!(decode(encode((-7, 120))), (-7, 120));
    }
}
