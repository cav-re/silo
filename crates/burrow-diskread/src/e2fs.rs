//! e2fsprogs on a guest's disk, each run in a jail of its own namespaces,
//! started from burrowd's binary and handed the disk.
//!
//! The tools stay e2fsprogs': replaying a journal, checking a filesystem
//! before it shrinks and moving its blocks are what e2fsck and resize2fs are
//! trusted for, and nothing in Rust does them. The jail is what keeps a
//! hostile filesystem that finds a bug in them from reaching the host.

use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;

use crate::Limits;

const MIB: u64 = 1 << 20;
/// Where a tool finds the disk it is handed.
pub(crate) const DISK: &str = "/disk";
/// What the tools say on stderr that is kept, for an error.
#[cfg(target_os = "linux")]
const MAX_STDERR: usize = 16 << 10;
/// What the tools may print, but for a file read back.
const MAX_STDOUT: usize = 64 << 10;

/// Where a tool finds the `n`th input file it is handed.
pub fn input(n: usize) -> String {
    format!("/in/{n}")
}

/// How a tool exited, and what it printed.
#[derive(Debug)]
pub struct Ran {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Ran {
    fn said(&self) -> String {
        match self.stderr.trim() {
            "" => String::from_utf8_lossy(&self.stdout[..self.stdout.len().min(4096)])
                .trim()
                .to_string(),
            said => said.to_string(),
        }
    }
}

// Read only by the Linux runner; elsewhere a job is refused whole.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Job<'a> {
    tool: &'a str,
    args: Vec<String>,
    inputs: &'a [&'a Path],
    stdin: Option<Vec<u8>>,
    is_writable: bool,
    limits: Limits,
    max_stdout: usize,
}

/// The tool's path, the libraries it loads and the loader's cache, found
/// once per process.
#[cfg(target_os = "linux")]
async fn closure(tool: &str) -> Result<(PathBuf, Vec<PathBuf>), String> {
    static FOUND: std::sync::Mutex<Vec<(String, PathBuf, Vec<PathBuf>)>> =
        std::sync::Mutex::new(Vec::new());
    if let Some((_, path, files)) = FOUND.lock().unwrap().iter().find(|(name, ..)| name == tool) {
        return Ok((path.clone(), files.clone()));
    }
    let path = match tool.starts_with('/') {
        true => PathBuf::from(tool),
        false => ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(tool))
            .find(|path| path.is_file())
            .ok_or_else(|| format!("this node has no {tool}; install e2fsprogs"))?,
    };
    let output = tokio::process::Command::new("ldd")
        .arg(&path)
        .env_clear()
        .output()
        .await
        .map_err(|err| format!("ldd {}: {err}", path.display()))?;
    let mut files = vec![path.clone()];
    files.extend(parse_ldd(&String::from_utf8_lossy(&output.stdout)));
    let cache = Path::new("/etc/ld.so.cache");
    if cache.is_file() {
        files.push(cache.to_path_buf());
    }
    FOUND
        .lock()
        .unwrap()
        .push((tool.to_string(), path.clone(), files.clone()));
    Ok((path, files))
}

/// The shared libraries and interpreter in what `ldd` printed.
#[cfg(any(target_os = "linux", test))]
fn parse_ldd(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .filter_map(|line| {
            let path = match line.split_once("=>") {
                Some((_, resolved)) => resolved.split_whitespace().next()?,
                None => line.split_whitespace().next()?,
            };
            path.starts_with('/').then(|| PathBuf::from(path))
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
async fn run(_: &Path, _: &Path, job: Job<'_>) -> Result<Ran, String> {
    Err(format!(
        "{} runs on a guest's disk only in a jail of Linux namespaces, on a Linux node",
        job.tool
    ))
}

/// Runs `job` on the disk at `image` in a jail started from `exe`.
#[cfg(target_os = "linux")]
async fn run(exe: &Path, image: &Path, job: Job<'_>) -> Result<Ran, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt as _;
    let (tool, files) = closure(job.tool).await?;
    let image = std::path::absolute(image).map_err(|err| format!("{}: {err}", image.display()))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(job.is_writable)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&image)
        .map_err(|err| format!("opening the disk: {err}"))?;
    let spec = crate::jail::Spec {
        tool,
        files,
        image,
        inputs: job.inputs.iter().map(|path| path.to_path_buf()).collect(),
        args: job.args,
        is_writable: job.is_writable,
        memory_mib: job.limits.memory_mib,
        cpu_secs: job.limits.cpu_secs,
    };
    let mut command = tokio::process::Command::new(exe);
    command
        .arg(crate::TOOL)
        .arg(serde_json::to_string(&spec).map_err(|err| err.to_string())?)
        .env_clear()
        .stdin(match job.stdin {
            Some(_) => Stdio::piped(),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    crate::client::hand_over(&mut command, &file);
    let mut child = command
        .spawn()
        .map_err(|err| format!("starting {}: {err}", job.tool))?;
    drop(file);
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let max_stdout = job.max_stdout;
    let ran = async {
        let feed = async {
            if let (Some(stdin), Some(bytes)) = (stdin.as_mut(), job.stdin.as_deref()) {
                let _ = stdin.write_all(bytes).await;
            }
            drop(stdin.take());
        };
        let (_, out, err, status) = tokio::join!(
            feed,
            capped(&mut stdout, max_stdout + 1),
            capped(&mut stderr, MAX_STDERR),
            child.wait(),
        );
        status.map(|status| (status, out, err))
    };
    let wall = std::time::Duration::from_secs(job.limits.cpu_secs * 2 + 30);
    let (status, stdout, stderr) = match tokio::time::timeout(wall, ran).await {
        Ok(ran) => ran.map_err(|err| format!("running {}: {err}", job.tool))?,
        Err(_) => {
            let _ = child.kill().await;
            return Err(format!("{} took longer than {}s", job.tool, wall.as_secs()));
        }
    };
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    let code = status.code().unwrap_or(crate::jail::JAIL_FAILED);
    if code == crate::jail::JAIL_FAILED {
        return Err(format!(
            "{} could not be jailed: {}",
            job.tool,
            stderr.trim()
        ));
    }
    if code > 128 {
        let why = match code - 128 {
            libc::SIGSYS => "was killed for a system call it may not make".to_string(),
            libc::SIGXCPU | libc::SIGKILL => "ran out of time or memory".to_string(),
            libc::SIGXFSZ => "tried to write past the disk's end".to_string(),
            signal => format!("was killed by signal {signal}"),
        };
        return Err(format!("{} {why}: {}", job.tool, stderr.trim()));
    }
    if stdout.len() > max_stdout {
        return Err(format!("{} printed more than {max_stdout} bytes", job.tool));
    }
    Ok(Ran {
        code,
        stdout,
        stderr,
    })
}

/// Runs the program at `tool` in the jail the e2fsprogs tools run in, with
/// `args` and the disk at `image` as `/disk`, for tests of the jail itself.
#[doc(hidden)]
pub async fn jailed(
    exe: &Path,
    image: &Path,
    tool: &str,
    args: &[&str],
    is_writable: bool,
) -> Result<Ran, String> {
    run(
        exe,
        image,
        Job {
            tool,
            args: args.iter().map(|arg| arg.to_string()).collect(),
            inputs: &[],
            stdin: None,
            is_writable,
            limits: Limits {
                memory_mib: 256,
                cpu_secs: 10,
            },
            max_stdout: MAX_STDOUT,
        },
    )
    .await
}

#[cfg(target_os = "linux")]
/// Everything `from` gives until it ends, keeping only the first `max`
/// bytes, so a tool that prints more is never held up on a full pipe.
async fn capped(from: &mut (impl tokio::io::AsyncRead + Unpin), max: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;
    let mut kept = Vec::new();
    let mut buf = vec![0; 64 << 10];
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        let room = max.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
    }
    kept
}

fn device(offset: u64) -> String {
    match offset {
        0 => DISK.to_string(),
        offset => format!("{}?offset={offset}", DISK),
    }
}

/// Replays the journal of the ext4 filesystem on `image` and checks nothing
/// else, so a reader can attach to a disk its last writer left dirty.
pub async fn replay_journal(exe: &Path, image: &Path) -> Result<(), String> {
    let ran = run(
        exe,
        image,
        Job {
            tool: "e2fsck",
            args: vec!["-p".into(), "-E".into(), "journal_only".into(), device(0)],
            inputs: &[],
            stdin: None,
            is_writable: true,
            limits: Limits {
                memory_mib: 1024,
                cpu_secs: 600,
            },
            max_stdout: MAX_STDOUT,
        },
    )
    .await?;
    match ran.code {
        0 | 1 => Ok(()),
        code => Err(format!("e2fsck exited {code}: {}", ran.said())),
    }
}

/// Grows the ext4 filesystem on `image` to fill it.
pub async fn fill(exe: &Path, image: &Path) -> Result<(), String> {
    let ran = run(
        exe,
        image,
        Job {
            tool: "resize2fs",
            args: vec![device(0)],
            inputs: &[],
            stdin: None,
            is_writable: true,
            limits: Limits {
                memory_mib: 1024,
                cpu_secs: 600,
            },
            max_stdout: MAX_STDOUT,
        },
    )
    .await?;
    match ran.code {
        0 => Ok(()),
        code => Err(format!("resize2fs exited {code}: {}", ran.said())),
    }
}

/// What a shrink left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shrunk {
    /// The filesystem's size after it.
    pub size_bytes: u64,
    /// The least it may shrink to: its own estimate of what it needs, a
    /// tenth more and at least 128 MiB more, on a MiB.
    pub minimum_bytes: u64,
}

/// Why a shrink did not happen.
#[derive(Debug)]
pub enum ShrinkError {
    /// The filesystem needs a repair the check would not make unasked.
    Unrepaired(String),
    Failed(String),
}

impl std::fmt::Display for ShrinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrepaired(why) | Self::Failed(why) => f.write_str(why),
        }
    }
}

/// The least a filesystem needing `estimate` bytes may shrink to.
pub fn minimum(estimate: u64) -> u64 {
    (estimate + (estimate / 10).max(128 * MIB)).div_ceil(MIB) * MIB
}

/// The block size and size in bytes of the ext4 filesystem on `image`, from
/// its superblock.
fn filesystem_size(image: &Path) -> Result<(u64, u64), String> {
    use std::os::unix::fs::FileExt as _;
    let mut superblock = [0u8; 1024];
    std::fs::File::open(image)
        .and_then(|file| file.read_exact_at(&mut superblock, 1024))
        .map_err(|err| format!("reading the superblock: {err}"))?;
    superblock_size(&superblock)
}

fn superblock_size(superblock: &[u8; 1024]) -> Result<(u64, u64), String> {
    let u32_at = |at: usize| u32::from_le_bytes(superblock[at..at + 4].try_into().unwrap());
    if superblock[0x38..0x3a] != [0x53, 0xef] {
        return Err("the disk holds no ext4 filesystem".into());
    }
    let log = u32_at(0x18);
    if log > 6 {
        return Err("the superblock names no valid block size".into());
    }
    let block = 1024u64 << log;
    let mut blocks = u64::from(u32_at(0x04));
    // INCOMPAT_64BIT.
    if u32_at(0x60) & 0x80 != 0 {
        blocks |= u64::from(u32_at(0x150)) << 32;
    }
    blocks
        .checked_mul(block)
        .map(|bytes| (block, bytes))
        .ok_or_else(|| "the superblock names an impossible size".into())
}

/// Shrinks the ext4 filesystem on `image`, which nothing has mounted, to
/// `target` bytes: a forced check, its own estimate of its minimum, the
/// shrink, and a read-only check after. A target below the minimum, or not
/// below its size, changes nothing.
pub async fn shrink(exe: &Path, image: &Path, target: u64) -> Result<Shrunk, ShrinkError> {
    let limits = Limits {
        memory_mib: 2048,
        cpu_secs: 1800,
    };
    let job = |tool, args: &[&str]| Job {
        tool,
        args: args.iter().map(|arg| arg.to_string()).collect(),
        inputs: &[],
        stdin: None,
        is_writable: true,
        limits,
        max_stdout: MAX_STDOUT,
    };
    let disk = device(0);
    let failed = ShrinkError::Failed;
    let checked = run(exe, image, job("e2fsck", &["-f", "-p", &disk]))
        .await
        .map_err(failed)?;
    if !matches!(checked.code, 0 | 1) {
        return Err(ShrinkError::Unrepaired(format!(
            "e2fsck exited {}; the filesystem needs repair before it can shrink: {}",
            checked.code,
            checked.said()
        )));
    }
    let estimated = run(exe, image, job("resize2fs", &["-P", &disk]))
        .await
        .map_err(failed)?;
    let estimate = String::from_utf8_lossy(&estimated.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Estimated minimum size of the filesystem: "))
        .and_then(|blocks| blocks.trim().parse::<u64>().ok())
        .filter(|_| estimated.code == 0)
        .ok_or_else(|| {
            failed(format!(
                "resize2fs -P exited {}: {}",
                estimated.code,
                estimated.said()
            ))
        })?;
    let (block, size) = filesystem_size(image).map_err(failed)?;
    let minimum = minimum(estimate.saturating_mul(block));
    if target < minimum || target >= size {
        return Ok(Shrunk {
            size_bytes: size,
            minimum_bytes: minimum,
        });
    }
    let blocks = (target / block).to_string();
    let resized = run(exe, image, job("resize2fs", &[&disk, &blocks]))
        .await
        .map_err(failed)?;
    if resized.code != 0 {
        return Err(failed(format!(
            "resize2fs exited {}: {}",
            resized.code,
            resized.said()
        )));
    }
    let after = run(exe, image, job("e2fsck", &["-f", "-n", &disk]))
        .await
        .map_err(failed)?;
    if after.code != 0 {
        return Err(failed(format!(
            "e2fsck found the shrunk filesystem damaged, exit {}: {}",
            after.code,
            after.said()
        )));
    }
    let (_, size) = filesystem_size(image).map_err(failed)?;
    Ok(Shrunk {
        size_bytes: size,
        minimum_bytes: minimum,
    })
}

/// Runs the debugfs `script` on the ext4 filesystem at `offset` in `image`,
/// writing to it, with `inputs` at [`input`]`(n)` for its `write` commands.
/// debugfs goes on past a command that fails; what it wrote is to be read
/// back with [`cat`].
pub async fn debugfs(
    exe: &Path,
    image: &Path,
    offset: u64,
    script: String,
    inputs: &[&Path],
) -> Result<(), String> {
    let ran = run(
        exe,
        image,
        Job {
            tool: "debugfs",
            args: vec!["-w".into(), "-f".into(), "-".into(), device(offset)],
            inputs,
            stdin: Some(script.into_bytes()),
            is_writable: true,
            limits: Limits {
                memory_mib: 512,
                cpu_secs: 300,
            },
            max_stdout: MAX_STDOUT * 16,
        },
    )
    .await?;
    match ran.code {
        0 => Ok(()),
        code => Err(format!("debugfs exited {code}: {}", ran.said())),
    }
}

/// The file at `path` in the ext4 filesystem at `offset` in `image`, read
/// by debugfs without writing; more than `max` bytes is an error.
pub async fn cat(
    exe: &Path,
    image: &Path,
    offset: u64,
    path: &str,
    max: usize,
) -> Result<Vec<u8>, String> {
    if path.contains(char::is_whitespace) || path.contains('"') {
        return Err(format!("debugfs cannot name {path}"));
    }
    let ran = run(
        exe,
        image,
        Job {
            tool: "debugfs",
            args: vec!["-R".into(), format!("cat {path}"), device(offset)],
            inputs: &[],
            stdin: None,
            is_writable: false,
            limits: Limits {
                memory_mib: 512,
                cpu_secs: 120,
            },
            max_stdout: max,
        },
    )
    .await?;
    match ran.code {
        0 => Ok(ran.stdout),
        code => Err(format!("debugfs exited {code}: {}", ran.said())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldd_output_names_every_library_and_the_interpreter() {
        let output = "\tlinux-vdso.so.1 (0x0000ffff9c5e1000)
\tlibext2fs.so.2 => /lib/aarch64-linux-gnu/libext2fs.so.2 (0x0000ffff9c4f0000)
\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ffff9c330000)
\t/lib/ld-linux-aarch64.so.1 (0x0000ffff9c5a4000)
\tlibmissing.so.1 => not found
";
        assert_eq!(
            parse_ldd(output),
            [
                "/lib/aarch64-linux-gnu/libext2fs.so.2",
                "/lib/aarch64-linux-gnu/libc.so.6",
                "/lib/ld-linux-aarch64.so.1",
            ]
            .map(PathBuf::from)
        );
    }

    #[test]
    fn a_superblock_gives_the_filesystem_size() {
        let mut superblock = [0u8; 1024];
        superblock[0x38..0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
        superblock[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        superblock[0x04..0x08].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(superblock_size(&superblock).unwrap(), (4096, 4096 * 1000));
        superblock[0x60..0x64].copy_from_slice(&0x80u32.to_le_bytes());
        superblock[0x150..0x154].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            superblock_size(&superblock).unwrap().1,
            4096 * ((1u64 << 32) + 1000)
        );
        superblock[0x18..0x1c].copy_from_slice(&40u32.to_le_bytes());
        assert!(superblock_size(&superblock).is_err());
        superblock[0x38] = 0;
        assert!(superblock_size(&superblock).is_err());
    }

    #[test]
    fn the_minimum_leaves_room_and_lands_on_a_mib() {
        assert_eq!(minimum(100 * MIB), 228 * MIB);
        assert_eq!(minimum(10_000 * MIB), 11_000 * MIB);
        assert_eq!(minimum(10_000 * MIB + 1) % MIB, 0);
    }
}
