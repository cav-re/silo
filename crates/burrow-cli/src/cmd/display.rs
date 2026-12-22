use burrow_proto::api::v1 as api;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::{Client, Direct, INSECURE, RELAYED, direct};
use crate::display;

#[derive(ClapArgs)]
pub struct DisplayArgs {
    id: String,
    /// Watch only: the session's keyboard, pointer and resize requests
    /// are dropped.
    #[arg(long)]
    view_only: bool,
    /// The local address to listen on. The first free port from 5900 on
    /// the loopback address when left out.
    #[arg(long)]
    listen: Option<std::net::SocketAddr>,
}

#[derive(ClapArgs)]
pub struct ScreenshotArgs {
    id: String,
    /// Where the image goes.
    #[arg(short, long, default_value = "screenshot.png")]
    out: std::path::PathBuf,
    /// Only this part of the screen, as X,Y,WIDTH,HEIGHT in pixels.
    #[arg(long, value_parser = parse_region)]
    region: Option<api::DisplayRegion>,
}

#[derive(ClapArgs)]
pub struct SettleArgs {
    id: String,
    /// How long the screen has to go without a change.
    #[arg(long, default_value_t = 500)]
    quiet_ms: u32,
    /// How long to wait in all, at most 600000.
    #[arg(long, default_value_t = 30000)]
    timeout_ms: u32,
    /// Write the settled screen here: a JPEG when the file is named .jpg
    /// or .jpeg, and a PNG otherwise.
    #[arg(short, long)]
    out: Option<std::path::PathBuf>,
    /// With --out, only this part of the screen, as X,Y,WIDTH,HEIGHT.
    #[arg(long, value_parser = parse_region, requires = "out")]
    region: Option<api::DisplayRegion>,
}

#[derive(ClapArgs)]
pub struct InputArgs {
    id: String,
    #[command(subcommand)]
    action: InputCommand,
}

pub async fn display(
    client: Client,
    DisplayArgs {
        id,
        view_only,
        listen,
    }: DisplayArgs,
) -> anyhow::Result<()> {
    if *RELAYED.get().unwrap_or(&false) {
        anyhow::bail!(
            "a display is reached through the node's Access endpoint, not the orchestrator"
        );
    }
    display::serve(
        client.clone(),
        id,
        view_only,
        listen,
        *INSECURE.get().unwrap_or(&false),
    )
    .await?;
    Ok(())
}

pub async fn screenshot(
    client: Client,
    ScreenshotArgs { id, out, region }: ScreenshotArgs,
) -> anyhow::Result<()> {
    let Direct {
        mut access,
        sandbox_id,
        ..
    } = direct(&client, &id, &["display:view"]).await?;
    let mut pieces = access
        .screenshot(api::ScreenshotRequest {
            sandbox_id,
            region,
            format: image_format(&out).into(),
        })
        .await?
        .into_inner();
    let mut shot = api::ScreenshotResponse::default();
    while let Some(piece) = pieces.message().await? {
        add_piece(&mut shot, piece);
    }
    std::fs::write(&out, &shot.data)?;
    println!("{}x{} {}", shot.width, shot.height, out.display());
    Ok(())
}

pub async fn settle(
    client: Client,
    SettleArgs {
        id,
        quiet_ms,
        timeout_ms,
        out,
        region,
    }: SettleArgs,
) -> anyhow::Result<()> {
    let Direct {
        mut access,
        sandbox_id,
        ..
    } = direct(&client, &id, &["display:view"]).await?;
    let mut messages = access
        .wait_for_settle(api::WaitForSettleRequest {
            sandbox_id,
            quiet_ms,
            timeout_ms,
            screenshot: out.is_some(),
            region,
            format: out.as_deref().map(image_format).unwrap_or_default().into(),
        })
        .await?
        .into_inner();
    let (mut waited_ms, mut screenshot) = (0, None);
    while let Some(message) = messages.message().await? {
        waited_ms = waited_ms.max(message.waited_ms);
        if let Some(piece) = message.screenshot {
            add_piece(screenshot.get_or_insert_default(), piece);
        }
    }
    match (out, screenshot) {
        (Some(out), Some(shot)) => {
            std::fs::write(&out, &shot.data)?;
            println!(
                "settled after {} ms; {}x{} {}",
                waited_ms,
                shot.width,
                shot.height,
                out.display()
            );
        }
        _ => println!("settled after {waited_ms} ms"),
    }
    Ok(())
}

pub async fn input(client: Client, InputArgs { id, action }: InputArgs) -> anyhow::Result<()> {
    let Direct {
        mut access,
        sandbox_id,
        ..
    } = direct(&client, &id, &["display:control"]).await?;
    access
        .input(api::InputRequest {
            sandbox_id,
            action: Some(action.action()),
        })
        .await?;
    Ok(())
}

pub async fn record(client: Client, command: RecordCommand) -> anyhow::Result<()> {
    match command {
        RecordCommand::Start {
            id,
            path,
            max_fps,
            bitrate_kbps,
        } => {
            let Direct {
                mut access,
                sandbox_id,
                ..
            } = direct(&client, &id, &["display:view", "files:write"]).await?;
            let started = access
                .start_recording(api::StartRecordingRequest {
                    sandbox_id,
                    path: path.unwrap_or_default(),
                    max_fps,
                    bitrate_kbps: bitrate_kbps.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!("{} {}", started.recording_id, started.path);
        }
        RecordCommand::Stop { id, recording_id } => {
            let Direct {
                mut access,
                sandbox_id,
                ..
            } = direct(&client, &id, &["display:view"]).await?;
            let stopped = access
                .stop_recording(api::StopRecordingRequest {
                    sandbox_id,
                    recording_id,
                })
                .await?
                .into_inner();
            println!(
                "{} {} bytes, {} frames over {:.1}s",
                stopped.path,
                stopped.bytes,
                stopped.frames,
                stopped.duration_ms as f64 / 1000.0
            );
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum RecordCommand {
    /// Start recording and print the recording's id and the file's path in
    /// the sandbox.
    Start {
        id: String,
        /// Where the MP4 goes in the sandbox; replaced if it exists.
        /// /tmp/burrow-recording-<recording id>.mp4 when left out.
        #[arg(long)]
        path: Option<String>,
        /// Frames a second at most, up to 60. Frames are encoded only when
        /// the screen changes.
        #[arg(long, default_value_t = 30)]
        max_fps: u32,
        /// Target bitrate; one by the screen's size when left out.
        #[arg(long)]
        bitrate_kbps: Option<u32>,
    },
    /// Stop a recording, wait for its file to be complete, and print it.
    /// `burrow copy` fetches the file.
    Stop { id: String, recording_id: String },
}

#[derive(Subcommand)]
enum InputCommand {
    /// Move the pointer.
    Move { x: u32, y: u32 },
    /// Click, after moving to X Y when given.
    Click {
        x: Option<u32>,
        #[arg(requires = "x")]
        y: Option<u32>,
        #[arg(long, value_enum, default_value_t = Button::Left)]
        button: Button,
        /// Clicks in a row: 2 for a double click, at most 3.
        #[arg(long, default_value_t = 1)]
        count: u32,
    },
    /// Press a button and leave it held, after moving to X Y when given.
    Down {
        x: Option<u32>,
        #[arg(requires = "x")]
        y: Option<u32>,
        #[arg(long, value_enum, default_value_t = Button::Left)]
        button: Button,
    },
    /// Release a button, after moving to X Y when given.
    Up {
        x: Option<u32>,
        #[arg(requires = "x")]
        y: Option<u32>,
        #[arg(long, value_enum, default_value_t = Button::Left)]
        button: Button,
    },
    /// Press a button at X1 Y1, move to X2 Y2 and release it there.
    Drag {
        x1: u32,
        y1: u32,
        x2: u32,
        y2: u32,
        #[arg(long, value_enum, default_value_t = Button::Left)]
        button: Button,
    },
    /// Turn the wheel, after moving to X Y when given. A positive --dy
    /// scrolls down and a positive --dx right, in wheel steps.
    Scroll {
        x: Option<u32>,
        #[arg(requires = "x")]
        y: Option<u32>,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dx: i32,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dy: i32,
    },
    /// Type text as on a US keyboard: printable ASCII, newlines and tabs.
    Type {
        text: String,
        /// Pause after each character.
        #[arg(long, default_value_t = 0)]
        delay_ms: u32,
    },
    /// Press keys together and release them, such as ctrl+c,
    /// ctrl+alt+delete, shift+tab, enter or f5.
    Keys {
        keys: String,
        /// How long the keys are held.
        #[arg(long, default_value_t = 0)]
        hold_ms: u32,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Button {
    Left,
    Middle,
    Right,
}

impl From<Button> for api::PointerButton {
    fn from(button: Button) -> Self {
        match button {
            Button::Left => api::PointerButton::Left,
            Button::Middle => api::PointerButton::Middle,
            Button::Right => api::PointerButton::Right,
        }
    }
}

impl InputCommand {
    fn action(self) -> api::input_request::Action {
        use api::input_request::Action;
        let at = |x: Option<u32>, y: Option<u32>| {
            x.map(|x| api::DisplayPoint {
                x,
                y: y.unwrap_or_default(),
            })
        };
        match self {
            InputCommand::Move { x, y } => Action::Move(api::DisplayPoint { x, y }),
            InputCommand::Click {
                x,
                y,
                button,
                count,
            } => Action::Click(api::InputClick {
                at: at(x, y),
                button: api::PointerButton::from(button).into(),
                count,
            }),
            InputCommand::Down { x, y, button } | InputCommand::Up { x, y, button } => {
                let is_pressed = matches!(self, InputCommand::Down { .. });
                Action::Button(api::InputButton {
                    at: at(x, y),
                    button: api::PointerButton::from(button).into(),
                    is_pressed,
                })
            }
            InputCommand::Drag {
                x1,
                y1,
                x2,
                y2,
                button,
            } => Action::Drag(api::InputDrag {
                start: Some(api::DisplayPoint { x: x1, y: y1 }),
                end: Some(api::DisplayPoint { x: x2, y: y2 }),
                button: api::PointerButton::from(button).into(),
            }),
            InputCommand::Scroll { x, y, dx, dy } => Action::Scroll(api::InputScroll {
                at: at(x, y),
                dx,
                dy,
            }),
            InputCommand::Type { text, delay_ms } => {
                Action::Text(api::InputText { text, delay_ms })
            }
            InputCommand::Keys { keys, hold_ms } => Action::Keys(api::InputKeys { keys, hold_ms }),
        }
    }
}

/// A display region as `x,y,width,height`.
fn parse_region(text: &str) -> Result<api::DisplayRegion, String> {
    let parts: Vec<u32> = text
        .split(',')
        .map(|part| part.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| format!("{text:?} is not a region like 0,0,640,480"))?;
    match parts[..] {
        [x, y, width, height] if width > 0 && height > 0 => Ok(api::DisplayRegion {
            x,
            y,
            width,
            height,
        }),
        _ => Err(format!("{text:?} is not a region like 0,0,640,480")),
    }
}

/// JPEG for a file named .jpg or .jpeg, and PNG for any other.
fn image_format(path: &std::path::Path) -> api::ImageFormat {
    let extension = path.extension().map(|e| e.to_ascii_lowercase());
    match extension.as_ref().and_then(|e| e.to_str()) {
        Some("jpg" | "jpeg") => api::ImageFormat::Jpeg,
        _ => api::ImageFormat::Png,
    }
}

/// Adds a piece of a screenshot to the pieces before it.
fn add_piece(shot: &mut api::ScreenshotResponse, piece: api::ScreenshotResponse) {
    if shot.data.is_empty() {
        (shot.width, shot.height, shot.format) = (piece.width, piece.height, piece.format);
    }
    shot.data.extend_from_slice(&piece.data);
}
