//! The unattended install disk: Microsoft's installer with its boot image
//! changed to run `pe.cmd`, the edition's image alone in install.wim, the
//! virtio drivers, the agent, and the files Setup leaves on the installed
//! system. `7z` reads the ISOs and `wimlib-imagex` changes the images, both
//! as files, and [`super::fat`] writes the disk; nothing is mounted.

use std::path::{Path, PathBuf};

use burrow_common::windows::{Apply, Arch, Edition};
use tonic::Status;

const UNATTEND: &str = include_str!("../../windows/autounattend.xml");
const PE: &str = include_str!("../../windows/pe.cmd");
const WINPESHL: &str = include_str!("../../windows/winpeshl.ini");
const SETUP_COMPLETE: &str = include_str!("../../windows/SetupComplete.cmd");
const AUTOLOGON: &str = include_str!("../../windows/autologon.ps1");

/// The drivers WinPE loads before it can see the disk and the network.
const PE_DRIVERS: &[&str] = &[
    "viostor",
    "vioscsi",
    "NetKVM",
    "vioserial",
    "viosock",
    "viorng",
    "Balloon",
    "pvpanic",
];

/// install.wim is split into parts of this many MiB when it would not fit
/// one FAT32 file.
const SPLIT_MIB: u32 = 3800;

/// What the unattended install sets.
#[derive(Debug, Clone)]
pub struct Options {
    pub arch: Arch,
    pub apply: Apply,
    pub product_key: Option<String>,
    pub admin_password: String,
    pub is_rdp_enabled: bool,
    pub is_autologon: bool,
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Line ends as Windows' command interpreter and Setup read them.
fn crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// The unattend file for `options`.
pub fn unattend(options: &Options) -> String {
    let text = UNATTEND
        .replace("@ARCH@", options.arch.unattend())
        .replace("@ADMIN_PASSWORD@", &xml_escape(&options.admin_password))
        .replace("@RDP_DENY@", &(!options.is_rdp_enabled).to_string())
        .replace("@RDP@", &options.is_rdp_enabled.to_string());
    let text = match &options.product_key {
        Some(key) => text.replace("@KEY@", &xml_escape(key)),
        None => text
            .lines()
            .filter(|line| !line.contains("<ProductKey>"))
            .map(|line| format!("{line}\n"))
            .collect(),
    };
    crlf(&text)
}

/// The logon script that keeps `password` as Winlogon's secret, in a
/// PowerShell single-quoted string.
pub fn autologon(password: &str) -> String {
    crlf(&AUTOLOGON.replace("@ADMIN_PASSWORD@", &password.replace('\'', "''")))
}

/// Puts the files the install adds into `tree`, the installer's files, and
/// into `pe`, which becomes `X:\burrow` in WinPE. `drivers` holds one
/// directory per virtio driver.
pub fn stage(
    tree: &Path,
    pe: &Path,
    drivers: &Path,
    agent: &Path,
    options: &Options,
) -> std::io::Result<()> {
    std::fs::write(tree.join("burrow-media.txt"), "burrow\r\n")?;
    match options.apply {
        Apply::Dism => std::fs::write(tree.join("burrow-apply.txt"), "apply\r\n")?,
        Apply::Setup => {}
    }
    std::fs::create_dir_all(pe.join("drivers"))?;
    std::fs::write(pe.join("pe.cmd"), crlf(PE))?;
    std::fs::write(pe.join("autounattend.xml"), unattend(options))?;
    for name in PE_DRIVERS {
        let from = drivers.join(name);
        if from.is_dir() {
            copy_tree(&from, &pe.join("drivers").join(name))?;
        }
    }
    let oem = tree.join("sources").join("$OEM$");
    let system = oem.join("$1").join("burrow");
    let scripts = oem.join("$$").join("Setup").join("Scripts");
    std::fs::create_dir_all(&system)?;
    std::fs::create_dir_all(&scripts)?;
    copy_tree(drivers, &system.join("drivers"))?;
    std::fs::copy(agent, system.join("burrow-guest.exe"))?;
    std::fs::write(scripts.join("SetupComplete.cmd"), crlf(SETUP_COMPLETE))?;
    if options.is_autologon {
        std::fs::write(
            system.join("autologon.ps1"),
            autologon(&options.admin_password),
        )?;
    }
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let dest = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &dest)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

/// The index of the image `wanted` names in `wimlib-imagex info` output:
/// the image of exactly that name, else the first whose name contains it.
pub fn image_index(info: &str, wanted: &str) -> Result<u32, String> {
    let mut images = Vec::new();
    let mut index = None;
    for line in info.lines() {
        let field = |prefix: &str| {
            line.strip_prefix(prefix)
                .map(|value| value.trim().to_string())
        };
        if let Some(value) = line.strip_prefix("Index:") {
            index = value.trim().parse::<u32>().ok();
        } else if let (Some(name), Some(at)) = (field("Name:"), index) {
            images.push((at, name));
        } else if let (Some(name), Some(at)) = (field("Display Name:"), index) {
            images.push((at, name));
        }
    }
    images
        .iter()
        .find(|(_, name)| name == wanted)
        .or_else(|| images.iter().find(|(_, name)| name.contains(wanted)))
        .map(|(at, _)| *at)
        .ok_or_else(|| {
            let names: Vec<&str> = images.iter().map(|(_, name)| name.as_str()).collect();
            format!(
                "the installer has no image named {wanted:?}; it has {}",
                match names.is_empty() {
                    true => "none".to_string(),
                    false => names.join(", "),
                }
            )
        })
}

async fn run(
    program: &str,
    args: &[&std::ffi::OsStr],
    input: Option<String>,
) -> Result<String, Status> {
    use tokio::io::AsyncWriteExt as _;
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(match input {
            Some(_) => std::process::Stdio::piped(),
            None => std::process::Stdio::null(),
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|err| {
        Status::failed_precondition(format!(
            "running {program}: {err}; a node building Windows templates needs 7z, \
             wimlib-imagex, mkfs.fat and mcopy"
        ))
    })?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin
            .write_all(input.as_bytes())
            .await
            .map_err(|err| Status::internal(format!("feeding {program}: {err}")))?;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|err| Status::internal(format!("running {program}: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let said = match stderr.trim().is_empty() {
            true => stdout.trim().to_string(),
            false => stderr.trim().to_string(),
        };
        return Err(Status::internal(format!(
            "{program} {}: {}",
            output.status,
            said.lines()
                .rev()
                .take(5)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn os(path: &Path) -> &std::ffi::OsStr {
    path.as_os_str()
}

/// Unpacks `edition`'s drivers from the virtio-win ISO into `out`, one
/// directory per driver.
async fn virtio_drivers(
    iso: &Path,
    edition: &Edition,
    work: &Path,
    out: &Path,
) -> Result<(), Status> {
    let raw = work.join("virtio");
    let pattern = format!("*/{}/{}/*", edition.virtio, edition.arch.virtio());
    let target = format!("-o{}", raw.display());
    run(
        "7z",
        &[
            "x".as_ref(),
            "-y".as_ref(),
            "-bd".as_ref(),
            target.as_ref(),
            os(iso),
            pattern.as_ref(),
        ],
        None,
    )
    .await?;
    let failed = |err: std::io::Error| Status::internal(format!("sorting the drivers: {err}"));
    std::fs::create_dir_all(out).map_err(failed)?;
    let mut found = 0;
    for entry in std::fs::read_dir(&raw).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let drivers = entry
            .path()
            .join(edition.virtio)
            .join(edition.arch.virtio());
        if drivers.is_dir() {
            std::fs::rename(&drivers, out.join(entry.file_name())).map_err(failed)?;
            found += 1;
        }
    }
    if found == 0 {
        return Err(Status::failed_precondition(format!(
            "the virtio-win ISO has no drivers for {} {}",
            edition.virtio,
            edition.arch.virtio()
        )));
    }
    remove_pdbs(out).map_err(failed)?;
    let _ = std::fs::remove_dir_all(&raw);
    Ok(())
}

fn remove_pdbs(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            remove_pdbs(&path)?;
        } else if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pdb"))
        {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// The file named `name` in `dir`, whatever its case: ISOs list `sources`
/// and `SOURCES` alike.
fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(name)
        })
        .map(|entry| entry.path())
}

/// Builds the install disk at `out` from the installer `iso`, the virtio
/// ISO and the Windows agent, working in `work`, which it leaves empty.
#[allow(clippy::too_many_arguments)]
pub async fn build(
    work: &Path,
    iso: &Path,
    virtio: &Path,
    agent: &Path,
    edition: &Edition,
    image: &str,
    options: &Options,
    out: &Path,
    say: &(dyn Fn(String) + Sync),
) -> Result<(), Status> {
    let failed = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    let tree = work.join("tree");
    let pe = work.join("pe");
    let drivers = work.join("drivers");
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(&tree).map_err(|err| failed("making the work directory", err))?;

    say("unpacking the installer".into());
    let target = format!("-o{}", tree.display());
    run(
        "7z",
        &[
            "x".as_ref(),
            "-y".as_ref(),
            "-bd".as_ref(),
            target.as_ref(),
            os(iso),
        ],
        None,
    )
    .await?;
    let sources = find(&tree, "sources").ok_or_else(|| {
        Status::failed_precondition(
            "the ISO has no sources directory; it is not a Windows installer",
        )
    })?;
    let source_wim = find(&sources, "install.wim")
        .or_else(|| find(&sources, "install.esd"))
        .ok_or_else(|| {
            Status::failed_precondition("the installer has no install.wim or install.esd")
        })?;
    let boot_wim = find(&sources, "boot.wim")
        .ok_or_else(|| Status::failed_precondition("the installer has no boot.wim"))?;

    let info = run("wimlib-imagex", &["info".as_ref(), os(&source_wim)], None).await?;
    let index = image_index(&info, image).map_err(Status::failed_precondition)?;
    say(format!(
        "taking image {index} of the installer's install image"
    ));
    let wim = work.join("install.wim");
    let index_arg = index.to_string();
    let mut export: Vec<&std::ffi::OsStr> = vec![
        "export".as_ref(),
        os(&source_wim),
        index_arg.as_ref(),
        os(&wim),
    ];
    let is_esd = source_wim
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("esd"));
    if is_esd {
        export.push("--compress=LZX".as_ref());
    }
    run("wimlib-imagex", &export, None).await?;
    std::fs::remove_file(&source_wim).map_err(|err| failed("removing the source image", err))?;

    // Index 2 of an installer's boot.wim is WinPE with Setup.
    let pe_wim = work.join("boot.wim");
    run(
        "wimlib-imagex",
        &[
            "export".as_ref(),
            os(&boot_wim),
            "2".as_ref(),
            os(&pe_wim),
            "--boot".as_ref(),
        ],
        None,
    )
    .await?;
    std::fs::remove_file(&boot_wim).map_err(|err| failed("removing the boot image", err))?;

    say("unpacking the virtio drivers".into());
    virtio_drivers(virtio, edition, work, &drivers).await?;
    stage(&tree, &pe, &drivers, agent, options)
        .map_err(|err| failed("laying out the install disk", err))?;
    let winpeshl = work.join("winpeshl.ini");
    std::fs::write(&winpeshl, crlf(WINPESHL)).map_err(|err| failed("winpeshl.ini", err))?;
    run(
        "wimlib-imagex",
        &["update".as_ref(), os(&pe_wim), "1".as_ref()],
        Some(format!(
            "add '{}' /burrow\nadd '{}' /Windows/System32/winpeshl.ini\n",
            pe.display(),
            winpeshl.display()
        )),
    )
    .await?;
    std::fs::rename(&pe_wim, sources.join("boot.wim"))
        .map_err(|err| failed("placing the boot image", err))?;

    let wim_bytes = std::fs::metadata(&wim)
        .map_err(|err| failed("measuring the install image", err))?
        .len();
    if wim_bytes > super::fat::MAX_FILE {
        say("splitting the install image for FAT32".into());
        let parts = sources.join("install.swm");
        let size = SPLIT_MIB.to_string();
        run(
            "wimlib-imagex",
            &["split".as_ref(), os(&wim), os(&parts), size.as_ref()],
            None,
        )
        .await?;
        std::fs::remove_file(&wim).map_err(|err| failed("removing the install image", err))?;
    } else {
        std::fs::rename(&wim, sources.join("install.wim"))
            .map_err(|err| failed("placing the install image", err))?;
    }

    say("writing the install disk".into());
    let (tree_dir, out_path) = (tree.clone(), out.to_path_buf());
    tokio::task::spawn_blocking(move || super::fat::write(&tree_dir, &out_path, "WINSETUP"))
        .await
        .map_err(|err| Status::internal(format!("writing the install disk did not run: {err}")))?
        .map_err(|err| failed("writing the install disk", err))?;
    let _ = std::fs::remove_dir_all(work);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            arch: Arch::X64,
            apply: Apply::Setup,
            product_key: None,
            admin_password: "pa<ss>&'\"w0rd".into(),
            is_rdp_enabled: false,
            is_autologon: false,
        }
    }

    #[test]
    fn the_unattend_carries_the_options_escaped() {
        let text = unattend(&options());
        assert!(!text.contains('@'), "a marker is left: {text}");
        assert!(text.contains(r#"processorArchitecture="amd64""#));
        assert!(!text.contains("arm64"));
        assert!(text.contains("<Value>pa&lt;ss&gt;&amp;&apos;&quot;w0rd</Value>"));
        assert!(!text.contains("<ProductKey>"));
        assert!(text.contains("<fDenyTSConnections>true</fDenyTSConnections>"));
        assert!(text.contains("<Active>false</Active>"));
        assert!(text.ends_with("\r\n") && !text.replace("\r\n", "").contains('\n'));

        let text = unattend(&Options {
            arch: Arch::Arm64,
            product_key: Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T".into()),
            is_rdp_enabled: true,
            ..options()
        });
        assert!(text.contains(r#"processorArchitecture="arm64""#));
        assert_eq!(
            text.matches("VK7JG-NPHTM-C97JM-9MPGT-3V66T").count(),
            2,
            "Setup and the specialize pass each take the key"
        );
        assert!(text.contains("<fDenyTSConnections>false</fDenyTSConnections>"));
        assert!(text.contains("<Active>true</Active>"));
    }

    #[test]
    fn the_logon_script_quotes_the_password_for_powershell() {
        let script = autologon("it's");
        assert!(script.contains("[LsaSecret]::Store('DefaultPassword', 'it''s')"));
        assert!(!script.contains("@ADMIN_PASSWORD@"));
    }

    #[test]
    fn the_image_is_found_by_exact_name_then_by_part() {
        let info = "WIM Information:\n----------------\nImage Count:   4\n\n\
                    Index:                  1\nName:                   Windows Server 2022 Standard Evaluation\n\
                    Description:            x\n\n\
                    Index:                  2\nName:                   Windows Server 2022 Standard Evaluation (Desktop Experience)\n\n\
                    Index:                  3\nName:                   Windows Server 2022 Datacenter Evaluation\n\n\
                    Index:                  4\nName:                   Windows Server 2022 Datacenter Evaluation (Desktop Experience)\n";
        assert_eq!(image_index(info, "Desktop Experience"), Ok(2));
        // Microsoft's evaluation media name each image by its edition ID and
        // describe it in its display name.
        let media = "Index:                  1\nName:                   Windows Server 2022 SERVERSTANDARDCORE\n\
                    Display Name:           Windows Server 2022 Standard Evaluation\n\n\
                    Index:                  2\nName:                   Windows Server 2022 SERVERSTANDARD\n\
                    Display Name:           Windows Server 2022 Standard Evaluation (Desktop Experience)\n";
        assert_eq!(image_index(media, "Desktop Experience"), Ok(2));
        assert_eq!(
            image_index(media, "Windows Server 2022 SERVERSTANDARD"),
            Ok(2)
        );
        assert_eq!(
            image_index(media, "Windows Server 2022 Standard Evaluation"),
            Ok(1)
        );
        assert_eq!(
            image_index(info, "Windows Server 2022 Datacenter Evaluation"),
            Ok(3)
        );
        assert_eq!(image_index(info, "Datacenter Evaluation (Desktop"), Ok(4));
        let err = image_index(info, "Pro").unwrap_err();
        assert!(
            err.contains("Windows Server 2022 Datacenter Evaluation"),
            "{err}"
        );
    }

    /// The whole build with `7z` and `wimlib-imagex`, from the installer
    /// at `BURROW_WIN_ISO` for the edition `BURROW_WIN_EDITION` and the
    /// virtio-win ISO at `BURROW_VIRTIO_ISO`, in `BURROW_WIN_WORK`. Needs the
    /// tools and the ISOs, so it runs only when asked for.
    #[tokio::test]
    #[ignore]
    async fn an_install_disk_is_built_from_the_isos() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
        let edition = burrow_common::windows::edition(&var("BURROW_WIN_EDITION")).unwrap();
        let work = PathBuf::from(var("BURROW_WIN_WORK"));
        let agent = work.join("burrow-guest.exe");
        std::fs::write(&agent, b"MZ agent").unwrap();
        let out = work.join("media.img");
        let options = Options {
            arch: edition.arch,
            apply: edition.apply,
            product_key: None,
            admin_password: "it's <secret>".into(),
            is_rdp_enabled: true,
            is_autologon: true,
        };
        let started = std::time::Instant::now();
        build(
            &work.join("media"),
            Path::new(&var("BURROW_WIN_ISO")),
            Path::new(&var("BURROW_VIRTIO_ISO")),
            &agent,
            edition,
            edition.image,
            &options,
            &out,
            &|line| eprintln!("{line}"),
        )
        .await
        .unwrap();
        eprintln!("built in {:?}", started.elapsed());
        assert!(!work.join("media").exists());
        let files = super::super::fat::read_back(&out).unwrap();
        for path in [
            "burrow-media.txt",
            "sources/boot.wim",
            "sources/$OEM$/$1/burrow/burrow-guest.exe",
            "sources/$OEM$/$1/burrow/autologon.ps1",
            "sources/$OEM$/$$/Setup/Scripts/SetupComplete.cmd",
        ] {
            assert!(files.contains_key(path), "{path} missing");
        }
        let lower: Vec<String> = files.keys().map(|path| path.to_lowercase()).collect();
        assert!(
            lower.iter().any(|path| path.starts_with("efi/boot/boot")),
            "no EFI loader"
        );
        assert!(
            files
                .keys()
                .any(|path| path.starts_with("sources/$OEM$/$1/burrow/drivers/viostor/")),
            "no viostor"
        );
        assert!(files.keys().all(|path| !path.ends_with(".pdb")));
        let boot = work.join("boot.wim");
        std::fs::write(&boot, &files["sources/boot.wim"]).unwrap();
        let listing = run(
            "wimlib-imagex",
            &["dir".as_ref(), boot.as_os_str(), "1".as_ref()],
            None,
        )
        .await
        .unwrap();
        for path in [
            "/burrow/pe.cmd",
            "/burrow/autounattend.xml",
            "/burrow/drivers/viostor",
            "/Windows/System32/winpeshl.ini",
        ] {
            assert!(
                listing.lines().any(|line| line == path),
                "{path} not in boot.wim"
            );
        }
        let installs: Vec<&String> = files
            .keys()
            .filter(|path| path.starts_with("sources/install."))
            .collect();
        assert!(!installs.is_empty());
        if let Some(wim) = files.get("sources/install.wim") {
            let install = work.join("install.wim");
            std::fs::write(&install, wim).unwrap();
            let info = run(
                "wimlib-imagex",
                &["info".as_ref(), install.as_os_str()],
                None,
            )
            .await
            .unwrap();
            assert_eq!(image_index(&info, edition.image), Ok(1), "{info}");
            assert!(
                info.lines()
                    .any(|line| line.starts_with("Image Count:") && line.trim_end().ends_with(" 1")),
                "{info}"
            );
        }
        eprintln!("{} files; {:?}", files.len(), installs);
    }

    /// The install disk holds the installer's files, its markers, the
    /// agent, the drivers and the scripts, with the logon script only when
    /// asked for.
    #[test]
    fn the_layout_holds_everything_the_install_reads() {
        let root = tempfile::tempdir().unwrap();
        let (tree, pe, drivers) = (
            root.path().join("tree"),
            root.path().join("pe"),
            root.path().join("drivers"),
        );
        std::fs::create_dir_all(tree.join("efi/boot")).unwrap();
        std::fs::write(tree.join("efi/boot/bootx64.efi"), b"efi").unwrap();
        for driver in ["viostor", "NetKVM", "qemufwcfg"] {
            std::fs::create_dir_all(drivers.join(driver)).unwrap();
            std::fs::write(drivers.join(driver).join(format!("{driver}.inf")), b"inf").unwrap();
        }
        let agent = root.path().join("burrow-guest.exe");
        std::fs::write(&agent, b"MZ").unwrap();
        let options = Options {
            apply: Apply::Dism,
            is_autologon: true,
            ..options()
        };
        stage(&tree, &pe, &drivers, &agent, &options).unwrap();
        for path in [
            "burrow-media.txt",
            "burrow-apply.txt",
            "efi/boot/bootx64.efi",
            "sources/$OEM$/$1/burrow/burrow-guest.exe",
            "sources/$OEM$/$1/burrow/autologon.ps1",
            "sources/$OEM$/$1/burrow/drivers/viostor/viostor.inf",
            "sources/$OEM$/$1/burrow/drivers/qemufwcfg/qemufwcfg.inf",
            "sources/$OEM$/$$/Setup/Scripts/SetupComplete.cmd",
        ] {
            assert!(tree.join(path).is_file(), "{path} missing");
        }
        let logon =
            std::fs::read_to_string(tree.join("sources/$OEM$/$1/burrow/autologon.ps1")).unwrap();
        assert!(logon.contains("'pa<ss>&''\"w0rd'"));
        if super::super::fat::has_tools() {
            let image = root.path().join("media.img");
            super::super::fat::write(&tree, &image, "WINSETUP").unwrap();
            let files = super::super::fat::read_back(&image).unwrap();
            assert_eq!(files.len(), 9, "{:?}", files.keys());
            assert_eq!(
                files["sources/$OEM$/$1/burrow/autologon.ps1"],
                logon.as_bytes()
            );
        }
        assert!(pe.join("drivers/viostor/viostor.inf").is_file());
        assert!(pe.join("drivers/NetKVM/NetKVM.inf").is_file());
        assert!(!pe.join("drivers/qemufwcfg").exists());
        assert!(pe.join("pe.cmd").is_file());
        let unattend = std::fs::read_to_string(pe.join("autounattend.xml")).unwrap();
        assert!(unattend.contains("&lt;ss&gt;"));

        let plain = root.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        stage(
            &plain,
            &root.path().join("pe2"),
            &drivers,
            &agent,
            &super::tests::options(),
        )
        .unwrap();
        assert!(!plain.join("burrow-apply.txt").exists());
        assert!(!plain.join("sources/$OEM$/$1/burrow/autologon.ps1").exists());
    }
}
