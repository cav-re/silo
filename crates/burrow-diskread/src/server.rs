//! The reader process: confined, then answering requests about the image on
//! descriptor 3 from descriptor 0, on descriptor 1.

use std::io::{BufWriter, Read as _, Write};
use std::os::fd::FromRawFd as _;

use crate::image::Image;
use crate::protocol::{DataFrames, Request, Tag, read_frame, write_frame};

/// Where the reader finds the image.
pub(crate) const IMAGE_FD: i32 = 3;

/// Runs a reader with `args`, the arguments after the subcommand, and exits.
pub fn serve(args: &[String]) -> ! {
    let code = match run(args) {
        Ok(()) => 0,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "disk reader: {err}");
            1
        }
    };
    std::process::exit(code)
}

fn run(args: &[String]) -> std::io::Result<()> {
    let limits = crate::Limits::from_args(args)?;
    confine(&limits, None)?;
    // SAFETY: the parent hands these descriptors over open, and nothing
    // else in this process owns them.
    let (image, input, output) = unsafe {
        (
            std::fs::File::from_raw_fd(IMAGE_FD),
            std::fs::File::from_raw_fd(0),
            std::fs::File::from_raw_fd(1),
        )
    };
    let image = Image::open(image);
    answer(image, input, output)
}

/// Names the Windows disk on descriptor 3, of the length and with the host
/// name its arguments give after the limits, answers with what it did on
/// descriptor 1 as JSON, and exits.
pub fn name(args: &[String]) -> ! {
    finish((|| {
        let limits = crate::Limits::from_args(args).map_err(|err| err.to_string())?;
        let (Some(len), Some(host)) = (args.get(2).and_then(|len| len.parse().ok()), args.get(3))
        else {
            return Err("usage: disk-namer <memory-mib> <cpu-secs> <image-bytes> <host>".into());
        };
        confine(&limits, Some(len)).map_err(|err| format!("confining the namer: {err}"))?;
        crate::winname::name(&image(), len, host)
    })())
}

/// Installs the agent read from descriptor 0, of the length its arguments
/// give after the image's, on the Windows disk on descriptor 3, answers
/// with what it did on descriptor 1 as JSON, and exits.
pub fn install(args: &[String]) -> ! {
    finish((|| {
        let limits = crate::Limits::from_args(args).map_err(|err| err.to_string())?;
        let number = |at: usize| args.get(at).and_then(|arg| arg.parse::<u64>().ok());
        let (Some(len), Some(agent_len)) = (number(2), number(3)) else {
            return Err(
                "usage: disk-agent <memory-mib> <cpu-secs> <image-bytes> <agent-bytes>".into(),
            );
        };
        confine(&limits, Some(len)).map_err(|err| format!("confining the installer: {err}"))?;
        let mut agent = vec![0; usize::try_from(agent_len).map_err(|err| err.to_string())?];
        // SAFETY: the parent hands the agent over on this pipe, and nothing
        // else in this process owns it.
        unsafe { std::fs::File::from_raw_fd(0) }
            .read_exact(&mut agent)
            .map_err(|err| format!("reading the agent: {err}"))?;
        crate::winagent::install(&image(), len, &agent)
    })())
}

/// The image the parent handed over.
fn image() -> std::fs::File {
    // SAFETY: the parent hands the image over open, and nothing else in
    // this process owns it.
    unsafe { std::fs::File::from_raw_fd(IMAGE_FD) }
}

/// Answers with `done` as JSON on descriptor 1, or why it failed on
/// descriptor 2, and exits.
fn finish(done: Result<impl serde::Serialize, String>) -> ! {
    let code = match done {
        Ok(done) => {
            let json = serde_json::to_vec(&done).expect("a result serializes");
            match std::io::stdout().write_all(&json) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "{err}");
            1
        }
    };
    std::process::exit(code)
}

#[cfg(target_os = "linux")]
fn confine(limits: &crate::Limits, writes: Option<u64>) -> std::io::Result<()> {
    crate::confine::confine(limits, writes)
}

#[cfg(not(target_os = "linux"))]
fn confine(_: &crate::Limits, _: Option<u64>) -> std::io::Result<()> {
    Err(std::io::Error::other(
        "a disk reader confines itself with Linux facilities, and runs only on Linux",
    ))
}

/// Answers every request on `input` until it closes. An image that does not
/// load is not fatal: every request is answered with why.
pub(crate) fn answer(
    image: Result<Image, String>,
    mut input: impl std::io::Read,
    output: impl Write,
) -> std::io::Result<()> {
    let mut output = BufWriter::with_capacity(64 << 10, output);
    while let Some((tag, payload)) = read_frame(&mut input)? {
        if tag != Tag::Request {
            return Err(std::io::Error::other("expected a request"));
        }
        let request: Request = serde_json::from_slice(&payload)?;
        let image = match &image {
            Ok(image) => image,
            Err(err) => {
                write_frame(&mut output, Tag::Error, err.as_bytes())?;
                output.flush()?;
                continue;
            }
        };
        let answered = match request {
            Request::ListDir { path } => image.list(&path).and_then(|entries| {
                reply(&mut output, Tag::Reply, &entries).map_err(|err| err.to_string())
            }),
            Request::Stat { path } => image.stat(&path).and_then(|stat| {
                reply(&mut output, Tag::Reply, &stat).map_err(|err| err.to_string())
            }),
            Request::Read { path, offset, len } => read(image, &path, offset, len, &mut output),
            Request::Tar {
                path,
                max_bytes,
                max_entries,
            } => tar(image, &path, max_bytes, max_entries, &mut output),
        };
        if let Err(err) = answered {
            write_frame(&mut output, Tag::Error, err.as_bytes())?;
        }
        output.flush()?;
    }
    Ok(())
}

fn read(
    image: &Image,
    path: &str,
    offset: u64,
    len: u64,
    output: &mut impl Write,
) -> Result<(), String> {
    let mut frames = DataFrames::new(&mut *output);
    image.read(path, offset, len, |bytes| frames.write_all(bytes))?;
    frames.into_inner().map_err(|err| err.to_string())?;
    write_frame(output, Tag::End, &[]).map_err(|err| err.to_string())
}

fn tar(
    image: &Image,
    path: &str,
    max_bytes: u64,
    max_entries: u64,
    output: &mut impl Write,
) -> Result<(), String> {
    let mut frames = DataFrames::new(&mut *output);
    let summary = image.tar(path, max_bytes, max_entries, &mut frames)?;
    frames.into_inner().map_err(|err| err.to_string())?;
    reply(output, Tag::End, &summary).map_err(|err| err.to_string())
}

fn reply(out: &mut impl Write, tag: Tag, value: &impl serde::Serialize) -> std::io::Result<()> {
    write_frame(out, tag, &serde_json::to_vec(value)?)
}
