//! Installers and drivers, downloaded once and kept in the data directory
//! under their SHA-256, so a second build of the same media skips the
//! download.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tonic::Status;

/// Where downloaded ISOs are kept.
pub fn cache_dir(data_dir: &Path) -> PathBuf {
    super::work_dir(data_dir).join("iso")
}

/// One download at a time: two builds of one edition would otherwise write
/// the same partial file.
static FETCHING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The kept file of an ISO whose SHA-256 is `sha256`.
pub fn kept(data_dir: &Path, sha256: &str) -> PathBuf {
    kept_in(&cache_dir(data_dir), sha256, "iso")
}

/// The kept file in `dir` of a download whose SHA-256 is `sha256`.
pub fn kept_in(dir: &Path, sha256: &str, extension: &str) -> PathBuf {
    dir.join(format!("{sha256}.{extension}"))
}

/// `url` as an ISO under `data_dir`, as [`fetch_into`] keeps it.
pub async fn fetch(
    data_dir: &Path,
    what: &str,
    url: &str,
    sha256: Option<&str>,
    progress: &(dyn Fn(String) + Sync),
) -> Result<PathBuf, Status> {
    fetch_into(&cache_dir(data_dir), "iso", what, url, sha256, progress).await
}

/// `url` as a file in `dir` named for its SHA-256 with `extension`. With
/// `sha256` the file is that one: taken as it is when kept already, otherwise
/// downloaded, resuming what an earlier attempt left, and checked before it
/// takes its name. Without, it is downloaded afresh and kept under the
/// checksum it turns out to have.
pub async fn fetch_into(
    dir: &Path,
    extension: &str,
    what: &str,
    url: &str,
    sha256: Option<&str>,
    progress: &(dyn Fn(String) + Sync),
) -> Result<PathBuf, Status> {
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|err| Status::internal(format!("{}: {err}", dir.display())))?;
    let _one = FETCHING.lock().await;
    if let Some(sha256) = sha256
        && tokio::fs::try_exists(kept_in(dir, sha256, extension))
            .await
            .unwrap_or(false)
    {
        progress(format!("using {what}, downloaded before"));
        return Ok(kept_in(dir, sha256, extension));
    }
    let client = crate::oci::http_client()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(120))
        .build()
        .map_err(|err| Status::internal(format!("http client: {err}")))?;
    let partial = dir.join(match sha256 {
        Some(sha256) => format!("{sha256}.part"),
        None => format!("url-{}.part", hex::encode(sha256_of(url.as_bytes()))),
    });
    if sha256.is_none() {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    progress(format!("downloading {what}"));
    crate::ipsw::download(&client, url, &partial, &progress).await?;
    progress(format!("verifying {what}"));
    let actual = sha256_file(&partial).await?;
    let sha256 = match sha256 {
        Some(expected) if expected != actual => {
            let _ = tokio::fs::remove_file(&partial).await;
            return Err(Status::data_loss(format!(
                "{what} has SHA-256 {actual}, not {expected}; removed it"
            )));
        }
        Some(expected) => expected.to_string(),
        None => {
            progress(format!(
                "{what} has SHA-256 {actual}; give it with the request to reuse this download"
            ));
            actual
        }
    };
    let path = kept_in(dir, &sha256, extension);
    tokio::fs::rename(&partial, &path)
        .await
        .map_err(|err| Status::internal(format!("keeping {what}: {err}")))?;
    Ok(path)
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// The SHA-256 of the file at `path`, as lowercase hex.
pub async fn sha256_file(path: &Path) -> Result<String, Status> {
    use sha2::Digest as _;
    use std::io::Read as _;

    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(&path)?;
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0u8; 4 << 20];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        std::io::Result::Ok(hex::encode(hasher.finalize()))
    })
    .await
    .map_err(|err| Status::internal(format!("hashing did not run: {err}")))?
    .map_err(|err| Status::internal(format!("hashing the download: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves `body` once per connection, honouring a byte range.
    async fn serve(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut request = vec![0u8; 4096];
                    let read = socket.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).to_lowercase();
                    let from = request
                        .lines()
                        .find_map(|line| line.strip_prefix("range: bytes="))
                        .and_then(|range| range.trim().trim_end_matches('-').parse::<usize>().ok())
                        .unwrap_or(0);
                    let head = match from {
                        0 => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        ),
                        from => format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
                             Content-Range: bytes {from}-{}/{}\r\nConnection: close\r\n\r\n",
                            body.len() - from,
                            body.len() - 1,
                            body.len()
                        ),
                    };
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&body[from..]).await;
                });
            }
        });
        format!("http://{address}/media.iso")
    }

    #[tokio::test]
    async fn a_download_is_verified_kept_by_checksum_and_reused() {
        let root = tempfile::tempdir().unwrap();
        let body: Vec<u8> = (0..300_000u32).map(|n| (n % 253) as u8).collect();
        let sha = hex::encode(sha256_of(&body));
        let url = serve(body.clone()).await;
        let said = std::sync::Mutex::new(Vec::new());
        let say = |line: String| said.lock().unwrap().push(line);

        // A partial file from an earlier attempt is resumed.
        std::fs::create_dir_all(cache_dir(root.path())).unwrap();
        std::fs::write(
            cache_dir(root.path()).join(format!("{sha}.part")),
            &body[..1000],
        )
        .unwrap();
        let path = fetch(root.path(), "the installer", &url, Some(&sha), &say)
            .await
            .unwrap();
        assert_eq!(path, kept(root.path(), &sha));
        assert_eq!(std::fs::read(&path).unwrap(), body);

        let again = fetch(
            root.path(),
            "the installer",
            "http://127.0.0.1:9/gone",
            Some(&sha),
            &say,
        )
        .await
        .unwrap();
        assert_eq!(again, path);
        assert!(
            said.lock()
                .unwrap()
                .iter()
                .any(|line| line.contains("downloaded before"))
        );
    }

    #[tokio::test]
    async fn a_download_with_another_checksum_is_refused_and_removed() {
        let root = tempfile::tempdir().unwrap();
        let url = serve(b"not the installer".to_vec()).await;
        let wrong = "0".repeat(64);
        let err = fetch(root.path(), "the installer", &url, Some(&wrong), &|_| {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::DataLoss);
        assert!(
            std::fs::read_dir(cache_dir(root.path()))
                .unwrap()
                .next()
                .is_none()
        );

        let path = fetch(root.path(), "the installer", &url, None, &|_| {})
            .await
            .unwrap();
        assert_eq!(
            path,
            kept(root.path(), &hex::encode(sha256_of(b"not the installer")))
        );
    }
}
