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
}

#[derive(ClapArgs)]
pub struct DirArgs {
    id: String,
    path: String,
}

pub async fn cp(client: Client, CopyArgs { src, dst }: CopyArgs) -> anyhow::Result<()> {
    copy(&client, &src, &dst).await?;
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
async fn copy(client: &Client, src: &str, dst: &str) -> anyhow::Result<()> {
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
            pull(&mut node.client, &node.sandbox_id, &path, local).await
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
        Some(FsResult::Error(err)) => anyhow::bail!("{} {}: {}", err.syscall, err.path, err.code),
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

async fn pull(
    client: &mut Passage,
    sandbox_id: &str,
    remote: &str,
    local: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    let handle = fs_open(client, sandbox_id, remote, 0, 0).await?;

    // 0600: a file copied out of a sandbox can hold anything that sandbox
    // held, and the guest's own mode is not a permission grant to every other
    // user of this machine. Only on create; an existing file keeps its mode.
    let mut out: Box<dyn Write> = match &local {
        Some(path) => {
            use std::os::unix::fs::OpenOptionsExt as _;
            Box::new(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(path)?,
            )
        }
        None => Box::new(std::io::stdout()),
    };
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
                    out.write_all(&data)?;
                    total += data.len() as u64;
                }
                _ => anyhow::bail!("the node answered a read with something else"),
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    fs_call(client, sandbox_id, FsOp::Close(api::FsHandle { handle })).await?;
    read?;
    out.flush()?;
    if let Some(path) = local {
        println!("wrote {total} bytes to {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
