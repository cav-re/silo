//! The Windows editions a node installs a template from: Microsoft's
//! evaluation media, by the link Microsoft's Evaluation Center gives for it
//! and the SHA-256 of the file it serves, and the virtio-win drivers every
//! install takes. The node downloads them itself; nothing here is
//! redistributed.

/// The install VM's shape when a build names none: enough for Setup to
/// finish in minutes rather than hours.
pub const DEFAULT_VCPUS: u32 = 4;
pub const DEFAULT_MEM_MIB: u32 = 6144;
/// The disk Windows is installed on, which is the template's: Windows
/// Server's minimum, and room for Windows 11. Sandboxes may grow it.
pub const DEFAULT_DISK_MIB: u32 = 32768;
pub const MIN_DISK_MIB: u32 = 32768;

/// The CPU an edition's installer is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X64,
    Arm64,
}

impl Arch {
    /// The architecture a node reports (`NodeInfo.arch`).
    pub fn node_arch(self) -> &'static str {
        match self {
            Self::X64 => "x86_64",
            Self::Arm64 => "aarch64",
        }
    }

    /// The `processorArchitecture` of an unattend file.
    pub fn unattend(self) -> &'static str {
        match self {
            Self::X64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// virtio-win's directory for drivers of this architecture.
    pub fn virtio(self) -> &'static str {
        match self {
            Self::X64 => "amd64",
            Self::Arm64 => "ARM64",
        }
    }
}

/// How WinPE puts the image on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// Setup, with the unattend file.
    Setup,
    /// `dism /Apply-Image`, with the drivers added offline. Windows 11
    /// Setup refuses a disk whose controller's hardware IDs no driver
    /// package names, which Cloud Hypervisor's virtio-blk is.
    Dism,
}

/// A file the node downloads and checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Download {
    pub url: &'static str,
    /// Lowercase hex.
    pub sha256: &'static str,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edition {
    pub name: &'static str,
    pub title: &'static str,
    pub arch: Arch,
    pub media: Download,
    /// The image installed from install.wim: its exact name, or the first
    /// whose name contains this.
    pub image: &'static str,
    pub apply: Apply,
    /// virtio-win's directory for drivers of this Windows version.
    pub virtio: &'static str,
}

pub const EDITIONS: &[Edition] = &[
    Edition {
        name: "server-2022",
        title: "Windows Server 2022 Standard Evaluation (Desktop Experience)",
        arch: Arch::X64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2195280&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325",
            bytes: 5_044_094_976,
        },
        image: "Desktop Experience",
        apply: Apply::Setup,
        virtio: "2k22",
    },
    Edition {
        name: "server-2025",
        title: "Windows Server 2025 Standard Evaluation (Desktop Experience)",
        arch: Arch::X64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2345730&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51",
            bytes: 8_152_356_864,
        },
        image: "Desktop Experience",
        apply: Apply::Setup,
        virtio: "2k25",
    },
    Edition {
        name: "win11-enterprise",
        title: "Windows 11 Enterprise Evaluation",
        arch: Arch::X64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2382600&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38",
            bytes: 8_225_329_152,
        },
        image: "Enterprise",
        apply: Apply::Dism,
        virtio: "w11",
    },
    Edition {
        name: "win11-ltsc",
        title: "Windows 11 Enterprise LTSC 2024 Evaluation",
        arch: Arch::X64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2289029&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "67cec5865eaa037a72ddc633a717a10a2bed50778862267223ddb9c60ef5da68",
            bytes: 5_112_850_432,
        },
        image: "LTSC",
        apply: Apply::Dism,
        virtio: "w11",
    },
    Edition {
        name: "win11-iot-ltsc",
        title: "Windows 11 IoT Enterprise LTSC 2024 Evaluation",
        arch: Arch::X64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2270353&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "2cee70bd183df42b92a2e0da08cc2bb7a2a9ce3a3841955a012c0f77aeb3cb29",
            bytes: 5_060_020_224,
        },
        image: "IoT Enterprise LTSC",
        apply: Apply::Dism,
        virtio: "w11",
    },
    Edition {
        name: "win11-iot-ltsc-arm64",
        title: "Windows 11 IoT Enterprise LTSC 2024 Evaluation, arm64",
        arch: Arch::Arm64,
        media: Download {
            url: concat!(
                "https://go.microsoft.com/fwlink/?linkid=",
                "2269595&clcid=0x409&culture=en-us&country=us"
            ),
            sha256: "3dcdba9c9c0aa0430d4332b60c9afcb3cd613d648a49cbba2d4ef7b5978f32e8",
            bytes: 5_042_194_432,
        },
        image: "IoT Enterprise LTSC",
        apply: Apply::Dism,
        virtio: "w11",
    },
];

/// Fedora's signed virtio-win drivers.
pub const VIRTIO: Download = Download {
    url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win.iso",
    sha256: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
    bytes: 877_373_440,
};

pub fn edition(name: &str) -> Option<&'static Edition> {
    EDITIONS.iter().find(|edition| edition.name == name)
}

/// The edition names, for a message refusing another.
pub fn names() -> String {
    EDITIONS
        .iter()
        .map(|edition| edition.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `text` is a SHA-256 as hex.
pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `key` is a product key: five groups of five letters and digits.
pub fn is_product_key(key: &str) -> bool {
    let groups: Vec<&str> = key.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .all(|group| group.len() == 5 && group.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Why `password` cannot be the Administrator's, if it cannot: Windows
/// takes at most 127 characters, and the unattend file and the logon
/// script carry it on one line.
pub fn password_problem(password: &str) -> Option<&'static str> {
    if password.chars().count() > 127 {
        return Some("is longer than the 127 characters Windows takes");
    }
    if password.chars().any(char::is_control) {
        return Some("holds a control character");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_edition_is_pinned_once() {
        let mut names = std::collections::HashSet::new();
        for edition in EDITIONS {
            assert!(names.insert(edition.name), "{}", edition.name);
            assert!(is_sha256(edition.media.sha256), "{}", edition.name);
            assert_eq!(
                edition.media.sha256,
                edition.media.sha256.to_ascii_lowercase()
            );
            assert!(
                edition
                    .media
                    .url
                    .starts_with("https://go.microsoft.com/fwlink/?linkid="),
                "{}",
                edition.name
            );
            assert!(edition.media.bytes > 4 << 30, "{}", edition.name);
            assert!(!edition.image.is_empty());
        }
        assert!(is_sha256(VIRTIO.sha256));
        assert!(VIRTIO.url.starts_with("https://"));
        assert_eq!(edition("server-2022").unwrap().arch, Arch::X64);
        assert_eq!(
            edition("win11-iot-ltsc-arm64").unwrap().arch.node_arch(),
            "aarch64"
        );
        assert!(edition("server-2019").is_none());
    }

    /// Windows 11 is applied by DISM and Server by Setup, as each installs
    /// under Cloud Hypervisor.
    #[test]
    fn windows_11_is_applied_and_server_is_set_up() {
        for edition in EDITIONS {
            let expected = match edition.virtio {
                "w11" => Apply::Dism,
                _ => Apply::Setup,
            };
            assert_eq!(edition.apply, expected, "{}", edition.name);
        }
    }

    #[test]
    fn keys_and_passwords_are_checked() {
        assert!(is_product_key("VK7JG-NPHTM-C97JM-9MPGT-3V66T"));
        assert!(!is_product_key("VK7JG-NPHTM-C97JM-9MPGT"));
        assert!(!is_product_key("VK7JG-NPHTM-C97JM-9MPGT-3V66<"));
        assert!(!is_product_key("VK7JG-NPHTM-C97JM-9MPGT-3V66TT"));
        assert_eq!(password_problem("p<a&s's\"w0rd"), None);
        assert!(password_problem("line\nbreak").is_some());
        assert!(password_problem(&"x".repeat(128)).is_some());
        assert!(!is_sha256("abc"));
        assert!(is_sha256(&"a".repeat(64)));
    }
}
