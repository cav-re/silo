use std::io::Write;

use api::fs_request::Op as FsOp;
use api::fs_response::Result as FsResult;
use burrow_proto::api::v1 as api;
use clap::Args as ClapArgs;

use crate::client::{Client, Passage, route};
use crate::format::sanitize;

#[derive(ClapArgs)]
pub struct CopyArgs {
    src: String,
    dst: String,
    /// The most a copy out of a sandbox writes here, as a size like 512m or
    /// 4g; 0 is no limit. A guest decides how much a file of its holds, so
    /// one that sends more is stopped and the partial copy removed.
    #[arg(long = "max-bytes", default_value = "16g", value_parser = parse_limit)]
    max_bytes: u64,
}

fn parse_limit(text: &str) -> Result<u64, String> {
    match text.trim() {
        "0" => Ok(0),
        text => crate::parse::parse_size(text),
    }
}

#[derive(ClapArgs)]
pub struct DirArgs {
    id: String,
    path: String,
}

pub async fn cp(
    client: Client,
    CopyArgs {
        src,
        dst,
        max_bytes,
    }: CopyArgs,
) -> anyhow::Result<()> {
    copy(&client, &src, &dst, max_bytes).await?;
    Ok(())
}

pub async fn dir(client: Client, DirArgs { id, path }: DirArgs) -> anyhow::Result<()> {
    let mut node = route(&client, &id).await?;
    let id = node.sandbox_id;
    let FsResult::Entries(listed) = fs_call(
        &mut node.client,
        &id,
        FsOp::ReadDir(api::FsReadDir { path: path.clone() }),
    )
    .await?
    else {
        anyhow::bail!("the node answered a listing with something else");
    };
    for entry in listed.entries {
        let FsResult::Stat(stat) = fs_call(
            &mut node.client,
            &id,
            FsOp::Stat(api::FsStat {
                path: format!("{}/{}", path.trim_end_matches('/'), entry.name),
                is_nofollow: true,
            }),
        )
        .await?
        else {
            anyhow::bail!("the node answered a stat with something else");
        };
        println!(
            "{:>10}  {:o}  {}{}",
            stat.size,
            stat.mode & 0o7777,
            sanitize(&entry.name),
            if entry.r#type == api::FileType::Dir as i32 {
                "/"
            } else {
                ""
            }
        );
    }
    Ok(())
}

/// One side of a `copy`: a path in a sandbox, or a path on this machine.
#[derive(Debug, PartialEq)]
pub enum Endpoint {
    Local(String),
    Sandbox { id: String, path: String },
}

/// Reads `<id>:<path>` as a sandbox path and anything else as a local one.
///
/// A colon only marks a sandbox when what precedes it could be an id: no
/// slash, and not empty. That keeps `./a:b` and `/tmp/a:b` local, which is
/// what a caller writing a filename containing a colon meant.
fn parse_endpoint(spec: &str) -> Endpoint {
    match spec.split_once(':') {
        Some((id, path)) if !id.is_empty() && !id.contains('/') && !path.is_empty() => {
            Endpoint::Sandbox {
                id: id.to_string(),
                path: path.to_string(),
            }
        }
        _ => Endpoint::Local(spec.to_string()),
    }
}

/// `copy`: exactly one side names a sandbox.
///
/// Two sandbox paths would be a sandbox-to-sandbox transfer the API does not
/// offer, and two local paths are a job for `cp`; both are refused rather than
/// half-performed.
async fn copy(client: &Client, src: &str, dst: &str, max_bytes: u64) -> anyhow::Result<()> {
    match (parse_endpoint(src), parse_endpoint(dst)) {
        (Endpoint::Local(local), Endpoint::Sandbox { id, path }) => {
            let mut node = route(client, &id).await?;
            let bytes = push(
                &mut node.client,
                &node.sandbox_id,
                std::path::Path::new(&local),
                &path,
            )
            .await?;
            println!("uploaded {bytes} bytes to {id}:{path}");
            Ok(())
        }
        (Endpoint::Sandbox { id, path }, Endpoint::Local(local)) => {
            // `-` is the usual spelling of "stdout" and cannot be a filename
            // anyone meant.
            let local = (local != "-").then(|| std::path::PathBuf::from(local));
            let mut node = route(client, &id).await?;
            pull(&mut node.client, &node.sandbox_id, &path, local, max_bytes).await
        }
        (Endpoint::Sandbox { .. }, Endpoint::Sandbox { .. }) => {
            anyhow::bail!("copy moves a file between this machine and a sandbox, not between two")
        }
        (Endpoint::Local(_), Endpoint::Local(_)) => {
            anyhow::bail!("one side has to be a sandbox path, written as <id>:<path>")
        }
    }
}

/// Pieces a transfer moves per call: the most one call carries, as the SDKs
/// move them, since every call is a round trip to the guest.
const FS_CHUNK: usize = burrow_proto::MAX_FILE_CHUNK;

/// One Fs call as root, with the guest's error turned into this command's.
async fn fs_call(client: &mut Passage, sandbox_id: &str, op: FsOp) -> anyhow::Result<FsResult> {
    let resp = client
        .fs(api::FsRequest {
            sandbox_id: sandbox_id.to_string(),
            user: String::new(),
            op: Some(op),
        })
        .await?
        .into_inner();
    match resp.result {
        Some(FsResult::Error(err)) => anyhow::bail!(
            "{} {}: {}",
            sanitize(&err.syscall),
            sanitize(&err.path),
            sanitize(&err.code)
        ),
        Some(result) => Ok(result),
        None => anyhow::bail!("the node answered an fs call with nothing"),
    }
}

async fn fs_open(
    client: &mut Passage,
    sandbox_id: &str,
    path: &str,
    flags: u32,
    mode: u32,
) -> anyhow::Result<u64> {
    match fs_call(
        client,
        sandbox_id,
        FsOp::Open(api::FsOpen {
            path: path.to_string(),
            flags,
            mode,
        }),
    )
    .await?
    {
        FsResult::Handle(handle) => Ok(handle),
        _ => anyhow::bail!("the node answered an open with something else"),
    }
}

pub async fn push(
    client: &mut Passage,
    sandbox_id: &str,
    local: &std::path::Path,
    remote: &str,
) -> anyhow::Result<u64> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;

    const O_WRONLY: u32 = 1;
    const O_CREAT: u32 = 0o100;
    const O_TRUNC: u32 = 0o1000;

    let mut file = tokio::fs::File::open(local).await?;
    let mode = file
        .metadata()
        .await
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(0o644);
    let handle = fs_open(
        client,
        sandbox_id,
        remote,
        O_WRONLY | O_CREAT | O_TRUNC,
        mode,
    )
    .await?;
    let mut buf = vec![0u8; FS_CHUNK];
    let mut total = 0u64;
    let written = async {
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            match fs_call(
                client,
                sandbox_id,
                FsOp::Write(api::FsWrite {
                    handle,
                    position: -1,
                    data: buf[..n].to_vec(),
                }),
            )
            .await?
            {
                FsResult::Written(n) => total += n,
                _ => anyhow::bail!("the node answered a write with something else"),
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    fs_call(client, sandbox_id, FsOp::Close(api::FsHandle { handle })).await?;
    written?;
    Ok(total)
}

/// File types in an `st_mode`, as Linux numbers them for the guest and
/// every Unix for this machine.
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;

/// What a file's mode says it is, for a refusal.
fn kind(mode: u32) -> &'static str {
    match mode & S_IFMT {
        S_IFDIR => "a directory",
        S_IFCHR => "a character device",
        S_IFBLK => "a block device",
        S_IFIFO => "a fifo",
        S_IFSOCK => "a socket",
        S_IFLNK => "a symlink",
        _ => "not a regular file",
    }
}

/// Opens the local file a copy writes: created 0600, since a file copied out
/// of a sandbox can hold anything that sandbox held and the guest's own mode
/// is no grant to every other user of this machine; an existing file keeps
/// its mode. A symlink in its place is not followed, and anything but a
/// regular file is refused.
fn create_local(path: &std::path::Path) -> anyhow::Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let refuse = |meta: std::fs::Metadata| {
        anyhow::anyhow!(
            "{} is {}, which a copy does not write to",
            path.display(),
            kind(meta.mode())
        )
    };
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.is_file()
        && !meta.is_symlink()
    {
        return Err(refuse(meta));
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| match err.raw_os_error() {
            Some(nix::libc::ELOOP) => anyhow::anyhow!(
                "{} is a symlink, which a copy does not write through",
                path.display()
            ),
            _ => anyhow::anyhow!("{}: {err}", path.display()),
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refuse(meta));
    }
    file.set_len(0)?;
    Ok(file)
}

async fn pull(
    client: &mut Passage,
    sandbox_id: &str,
    remote: &str,
    local: Option<std::path::PathBuf>,
    max_bytes: u64,
) -> anyhow::Result<()> {
    let FsResult::Stat(stat) = fs_call(
        client,
        sandbox_id,
        FsOp::Stat(api::FsStat {
            path: remote.to_string(),
            is_nofollow: false,
        }),
    )
    .await?
    else {
        anyhow::bail!("the node answered a stat with something else");
    };
    if stat.mode & S_IFMT != S_IFREG {
        anyhow::bail!(
            "{} is {} in the sandbox; copy moves regular files only",
            sanitize(remote),
            kind(stat.mode)
        );
    }
    let existed = local.as_ref().is_some_and(|path| path.exists());
    let mut out: Box<dyn Write> = match &local {
        Some(path) => Box::new(create_local(path)?),
        None => {
            let stdout = std::io::stdout();
            let is_filtered = crate::safe::is_filtered(&stdout);
            Box::new(SinkWriter(crate::safe::Sink::new(stdout, is_filtered)))
        }
    };
    let handle = fs_open(client, sandbox_id, remote, 0, 0).await?;
    let mut total = 0u64;
    let read = async {
        loop {
            match fs_call(
                client,
                sandbox_id,
                FsOp::Read(api::FsRead {
                    handle,
                    position: -1,
                    length: FS_CHUNK as u32,
                }),
            )
            .await?
            {
                FsResult::Data(data) if data.is_empty() => break,
                FsResult::Data(data) => {
                    total += data.len() as u64;
                    if max_bytes != 0 && total > max_bytes {
                        anyhow::bail!(
                            "the sandbox sent more than {max_bytes} bytes; raise --max-bytes \
                             to copy a larger file"
                        );
                    }
                    out.write_all(&data)?;
                }
                _ => anyhow::bail!("the node answered a read with something else"),
            }
        }
        out.flush()?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    fs_call(client, sandbox_id, FsOp::Close(api::FsHandle { handle })).await?;
    drop(out);
    if let Err(err) = read {
        if let Some(path) = local.as_ref().filter(|_| !existed) {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
    }
    if let Some(path) = local {
        println!("wrote {total} bytes to {}", path.display());
    }
    Ok(())
}

/// A [`crate::safe::Sink`] as a [`Write`].
struct SinkWriter<W: Write>(crate::safe::Sink<W>);

impl<W: Write> Write for SinkWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_writes_only_a_regular_file_and_never_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep").unwrap();

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = create_local(&link).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");

        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let err = create_local(&fifo).unwrap_err().to_string();
        assert!(err.contains("a fifo"), "{err}");

        let err = create_local(std::path::Path::new("/dev/null"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("character device"), "{err}");

        let new = dir.path().join("new");
        create_local(&new).unwrap();
        assert_eq!(
            std::fs::metadata(&new).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        create_local(&target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"");
    }

    #[test]
    fn the_copy_limit_takes_a_size_or_zero_for_none() {
        assert_eq!(parse_limit("0"), Ok(0));
        assert_eq!(parse_limit("16g"), Ok(16 << 30));
        assert!(parse_limit("lots").is_err());
    }

    #[test]
    fn a_refused_file_is_named_by_its_kind() {
        assert_eq!(kind(S_IFIFO | 0o644), "a fifo");
        assert_eq!(kind(S_IFBLK), "a block device");
        assert_eq!(kind(S_IFSOCK), "a socket");
    }

    #[test]
    fn a_copy_endpoint_needs_an_id_before_the_colon() {
        assert_eq!(
            parse_endpoint("sbx-1:/work/out.txt"),
            Endpoint::Sandbox {
                id: "sbx-1".into(),
                path: "/work/out.txt".into()
            }
        );
        // A path with a colon in it is still a local path.
        for local in ["./a:b", "/tmp/a:b", "out.txt", "-", ":/work", "sbx-1:"] {
            assert_eq!(
                parse_endpoint(local),
                Endpoint::Local(local.into()),
                "{local:?} should be local"
            );
        }
    }
}
