//! e2fsprogs run in their jail, as burrowd runs them: this test binary is
//! the jail's parent, as burrowd is, and also a probe run in the jail in the
//! tools' place, which reports what it can reach.

fn main() {
    burrow_diskread::run_if_reader();
    #[cfg(target_os = "linux")]
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::FileExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use burrow_diskread::e2fs;

    const MIB: u64 = 1 << 20;

    pub fn main() {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("probe") {
            probe(&args[2]);
        }
        if !has("mkfs.ext4") || !has("debugfs") {
            eprintln!("no e2fsprogs here; the jailed tools are not run");
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            the_jail_holds_nothing_but_the_tool_and_the_disk().await;
            a_disk_grows_to_fill_its_file().await;
            a_disk_shrinks_to_no_less_than_it_needs().await;
            a_dirty_journal_is_replayed().await;
            debugfs_writes_files_and_reads_them_back().await;
            a_hostile_filesystem_fails_cleanly().await;
        });
        println!("jailed: all passed");
    }

    fn has(tool: &str) -> bool {
        ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
            .iter()
            .any(|dir| Path::new(dir).join(tool).is_file())
    }

    fn exe() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("burrow-jailed-{}-{name}", std::process::id()))
    }

    /// A fresh ext4 image of `mib`, with `files` written into it.
    fn image(name: &str, mib: u64, files: &[(&str, &[u8])]) -> PathBuf {
        let path = scratch(name);
        let tree = scratch(&format!("{name}.d"));
        let _ = std::fs::remove_dir_all(&tree);
        std::fs::create_dir_all(&tree).unwrap();
        for (at, bytes) in files {
            let at = tree.join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, bytes).unwrap();
        }
        let made = Command::new("mkfs.ext4")
            .args(["-q", "-F", "-b", "4096", "-d"])
            .arg(&tree)
            .arg(&path)
            .arg(format!("{mib}M"))
            .output()
            .unwrap();
        assert!(made.status.success());
        std::fs::remove_dir_all(&tree).unwrap();
        path
    }

    fn fs_size(image: &Path) -> u64 {
        let mut superblock = [0u8; 1024];
        std::fs::File::open(image)
            .unwrap()
            .read_exact_at(&mut superblock, 1024)
            .unwrap();
        let u32_at = |at: usize| u32::from_le_bytes(superblock[at..at + 4].try_into().unwrap());
        u64::from(u32_at(4)) * (1024u64 << u32_at(0x18))
    }

    fn host_check(image: &Path) -> i32 {
        Command::new("e2fsck")
            .args(["-f", "-n"])
            .arg(image)
            .output()
            .unwrap()
            .status
            .code()
            .unwrap()
    }

    /// Runs in the jail in a tool's place and prints what it found, or makes
    /// the one call `what` names, which the jail should refuse.
    fn probe(what: &str) -> ! {
        // SAFETY: plain syscalls on values that outlive them.
        unsafe {
            match what {
                "ids" => {
                    #[repr(C)]
                    struct Header {
                        version: u32,
                        pid: i32,
                    }
                    let header = Header {
                        version: 0x2008_0522,
                        pid: 0,
                    };
                    let mut data = [0u32; 6];
                    libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr());
                    let caps: u64 = data.iter().map(|&word| u64::from(word)).sum();
                    let opened = |path: &std::ffi::CStr, flags| {
                        let fd = libc::open(path.as_ptr(), flags);
                        match fd {
                            -1 => std::io::Error::last_os_error().raw_os_error().unwrap(),
                            _ => 0,
                        }
                    };
                    println!(
                        "pid={} uid={} caps={caps} nnp={} seccomp={} passwd={} proc={} disk_rw={} disk_ro={}",
                        libc::getpid(),
                        libc::getuid(),
                        libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0),
                        libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0),
                        opened(c"/etc/passwd", libc::O_RDONLY),
                        opened(c"/proc/self/status", libc::O_RDONLY),
                        opened(c"/disk", libc::O_RDWR),
                        opened(c"/disk", libc::O_RDONLY),
                    );
                }
                "write-root" => {
                    let fd = libc::open(c"/new".as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600);
                    println!(
                        "{}",
                        match fd {
                            -1 => std::io::Error::last_os_error().raw_os_error().unwrap(),
                            _ => 0,
                        }
                    );
                }
                "socket" => {
                    libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                }
                "mount" => {
                    libc::mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        c"tmpfs".as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                }
                "fork" => {
                    libc::fork();
                }
                "ptrace" => {
                    libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
                }
                "grow" => {
                    let fd = libc::open(c"/disk".as_ptr(), libc::O_RDWR);
                    let mut stat: libc::stat = std::mem::zeroed();
                    libc::fstat(fd, &mut stat);
                    // The tool is its PID namespace's first process, which
                    // SIGXFSZ does not kill: the write fails instead.
                    let n = libc::pwrite(fd, c"x".as_ptr().cast(), 1, stat.st_size);
                    println!(
                        "{n} {}",
                        std::io::Error::last_os_error().raw_os_error().unwrap()
                    );
                }
                _ => {}
            }
        }
        std::process::exit(0)
    }

    async fn the_jail_holds_nothing_but_the_tool_and_the_disk() {
        let disk = scratch("probe.img");
        std::fs::write(&disk, vec![0u8; 4096]).unwrap();
        let exe = exe();
        let me = exe.to_str().unwrap();
        let ran = e2fs::jailed(&exe, &disk, me, &["probe", "ids"], false)
            .await
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stdout);
        assert_eq!(
            said.trim(),
            format!(
                "pid=1 uid=0 caps=0 nnp=1 seccomp=2 passwd={} proc={} disk_rw={} disk_ro=0",
                libc::ENOENT,
                libc::ENOENT,
                libc::EROFS
            ),
            "{}",
            ran.stderr
        );
        let ran = e2fs::jailed(&exe, &disk, me, &["probe", "ids"], true)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&ran.stdout).contains("disk_rw=0"),
            "{ran:?}"
        );
        let ran = e2fs::jailed(&exe, &disk, me, &["probe", "write-root"], true)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout).trim(),
            libc::EROFS.to_string()
        );
        for call in ["socket", "mount", "fork", "ptrace"] {
            let err = e2fs::jailed(&exe, &disk, me, &["probe", call], true)
                .await
                .unwrap_err();
            assert!(err.contains("system call it may not make"), "{call}: {err}");
        }
        let ran = e2fs::jailed(&exe, &disk, me, &["probe", "grow"], true)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout).trim(),
            format!("-1 {}", libc::EFBIG)
        );
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), 4096);

        if unsafe { libc::geteuid() } == 0 {
            use std::os::unix::fs::PermissionsExt as _;
            let owned = scratch("owned");
            std::fs::create_dir_all(&owned).unwrap();
            let disk = owned.join("disk");
            std::fs::write(&disk, vec![0u8; 4096]).unwrap();
            std::os::unix::fs::chown(&disk, Some(4242), Some(4242)).unwrap();
            std::os::unix::fs::chown(&owned, Some(4242), Some(4242)).unwrap();
            std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&owned, std::fs::Permissions::from_mode(0o700)).unwrap();
            let ran = e2fs::jailed(&exe, &disk, me, &["probe", "ids"], true)
                .await
                .unwrap();
            assert!(
                String::from_utf8_lossy(&ran.stdout).contains("disk_rw=0"),
                "{ran:?}"
            );
            std::fs::remove_dir_all(&owned).unwrap();
        }

        let link = scratch("probe.link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&disk, &link).unwrap();
        assert!(
            e2fs::jailed(&exe, &link, me, &["probe", "ids"], false)
                .await
                .is_err()
        );
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_file(&disk).unwrap();
        println!("the jail holds nothing but the tool and the disk: ok");
    }

    async fn a_disk_grows_to_fill_its_file() {
        let disk = image("grow.img", 32, &[("etc/hostname", b"box\n")]);
        std::fs::File::options()
            .write(true)
            .open(&disk)
            .unwrap()
            .set_len(96 * MIB)
            .unwrap();
        e2fs::fill(&exe(), &disk).await.unwrap();
        assert_eq!(fs_size(&disk), 96 * MIB);
        assert_eq!(host_check(&disk), 0);
        std::fs::remove_file(&disk).unwrap();
        println!("a disk grows to fill its file: ok");
    }

    async fn a_disk_shrinks_to_no_less_than_it_needs() {
        let data = vec![7u8; 40 * MIB as usize];
        let disk = image("shrink.img", 512, &[("data", &data)]);
        let exe = exe();
        let refused = e2fs::shrink(&exe, &disk, 64 * MIB).await.unwrap();
        assert_eq!(refused.size_bytes, 512 * MIB);
        assert!(refused.minimum_bytes > 64 * MIB);
        let target = refused.minimum_bytes + 16 * MIB;
        let shrunk = e2fs::shrink(&exe, &disk, target).await.unwrap();
        assert_eq!(shrunk.size_bytes, target);
        assert_eq!(fs_size(&disk), target);
        assert_eq!(host_check(&disk), 0);
        let back = e2fs::cat(&exe, &disk, 0, "/data", data.len())
            .await
            .unwrap();
        assert!(back == data);
        std::fs::remove_file(&disk).unwrap();
        println!("a disk shrinks to no less than it needs: ok");
    }

    fn needs_recovery(image: &Path) -> bool {
        let mut superblock = [0u8; 1024];
        std::fs::File::open(image)
            .unwrap()
            .read_exact_at(&mut superblock, 1024)
            .unwrap();
        u32::from_le_bytes(superblock[0x60..0x64].try_into().unwrap()) & 0x4 != 0
    }

    async fn a_dirty_journal_is_replayed() {
        let disk = image("journal.img", 64, &[("a", b"a")]);
        let set = Command::new("debugfs")
            .args(["-w", "-R", "feature needs_recovery"])
            .arg(&disk)
            .output()
            .unwrap();
        assert!(set.status.success());
        assert!(needs_recovery(&disk));
        e2fs::replay_journal(&exe(), &disk).await.unwrap();
        assert!(!needs_recovery(&disk));
        std::fs::remove_file(&disk).unwrap();
        println!("a dirty journal is replayed: ok");
    }

    async fn debugfs_writes_files_and_reads_them_back() {
        let disk = image("debugfs.img", 64, &[("usr/bin/burrow-guest", b"old")]);
        let agent = scratch("agent");
        std::fs::write(&agent, b"the node's agent").unwrap();
        let exe = exe();
        e2fs::debugfs(
            &exe,
            &disk,
            0,
            format!(
                "cd /usr/bin\nrm burrow-guest\nwrite {} burrow-guest\nsif burrow-guest mode 0100755\n",
                e2fs::input(0)
            ),
            &[&agent],
        )
        .await
        .unwrap();
        let back = e2fs::cat(&exe, &disk, 0, "/usr/bin/burrow-guest", 1024)
            .await
            .unwrap();
        assert_eq!(back, b"the node's agent");
        let err = e2fs::cat(&exe, &disk, 0, "/usr/bin/burrow-guest", 4)
            .await
            .unwrap_err();
        assert!(err.contains("more than 4 bytes"), "{err}");
        assert_eq!(host_check(&disk), 0);

        let partitioned = scratch("partitioned.img");
        let mut bytes = vec![0u8; MIB as usize];
        bytes.extend(std::fs::read(&disk).unwrap());
        std::fs::write(&partitioned, bytes).unwrap();
        e2fs::debugfs(
            &exe,
            &partitioned,
            MIB,
            format!("cd /\nwrite {} placed\n", e2fs::input(0)),
            &[&agent],
        )
        .await
        .unwrap();
        let back = e2fs::cat(&exe, &partitioned, MIB, "/placed", 1024)
            .await
            .unwrap();
        assert_eq!(back, b"the node's agent");
        let mut head = [1u8; 4096];
        std::fs::File::open(&partitioned)
            .unwrap()
            .read_exact_at(&mut head, 0)
            .unwrap();
        assert_eq!(head, [0; 4096]);
        std::fs::remove_file(&partitioned).unwrap();
        std::fs::remove_file(&disk).unwrap();
        std::fs::remove_file(&agent).unwrap();
        println!("debugfs writes files and reads them back: ok");
    }

    /// Filesystems with their metadata scribbled on: each tool fails or
    /// does what it can, inside the jail, and the host is untouched.
    async fn a_hostile_filesystem_fails_cleanly() {
        let canary = scratch("canary");
        std::fs::write(&canary, b"untouched").unwrap();
        let exe = exe();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..12 {
            let disk = image(
                &format!("hostile{round}.img"),
                64,
                &[
                    ("etc/passwd", b"root:x:0:0::/root:/bin/sh\n"),
                    ("big", &[1; 300_000]),
                ],
            );
            let file = std::fs::File::options().write(true).open(&disk).unwrap();
            for _ in 0..(64 << round.min(6)) {
                let at = 1024 + next() % (2 * MIB);
                file.write_all_at(&[next() as u8], at).unwrap();
            }
            if round == 11 {
                file.write_all_at(&[0xff; 4096], 1024).unwrap();
                file.write_all_at(&[0x53, 0xef], 1024 + 0x38).unwrap();
            }
            drop(file);
            let _ = e2fs::replay_journal(&exe, &disk).await;
            let _ = e2fs::fill(&exe, &disk).await;
            let _ = e2fs::shrink(&exe, &disk, 32 * MIB).await;
            let _ = e2fs::cat(&exe, &disk, 0, "/etc/passwd", 4096).await;
            let _ = e2fs::debugfs(&exe, &disk, 0, "rm /big\n".into(), &[]).await;
            assert_eq!(std::fs::metadata(&disk).unwrap().len(), 64 * MIB);
            std::fs::remove_file(&disk).unwrap();
        }
        let garbage = scratch("garbage.img");
        std::fs::write(&garbage, vec![0x5a; 8 * MIB as usize]).unwrap();
        assert!(e2fs::replay_journal(&exe, &garbage).await.is_err());
        assert!(e2fs::fill(&exe, &garbage).await.is_err());
        assert!(e2fs::shrink(&exe, &garbage, 4 * MIB).await.is_err());
        std::fs::remove_file(&garbage).unwrap();
        assert_eq!(std::fs::read(&canary).unwrap(), b"untouched");
        std::fs::remove_file(&canary).unwrap();
        println!("a hostile filesystem fails cleanly: ok");
    }
}
