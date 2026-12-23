//! What a template build is made from, checked against everything else the
//! request asks for before any node is chosen.
//!
//! Each source decides the guest it makes, or inherits one from its base, and
//! which of the request's other fields apply. A field that does not apply is
//! refused rather than ignored, so a caller never believes it set something
//! the build dropped.

use burrow_common::hypervisor::{BootMethod, Guest, GuestOs, Hypervisor, TemplateKind};
use burrow_proto::api::v1 as api;
use tonic::Status;

use api::build_template_request::Source;

/// The source names, for messages.
const SOURCES: &str = "image, disk, template, ipsw or windows";

/// A request's source.
pub(crate) fn of(req: &api::BuildTemplateRequest) -> Result<&Source, Status> {
    req.source
        .as_ref()
        .ok_or_else(|| Status::invalid_argument(format!("a build names its source: {SOURCES}")))
}

/// The source's name, as the API spells its field.
pub(crate) fn name(source: &Source) -> &'static str {
    match source {
        Source::Image(_) => "image",
        Source::Disk(_) => "disk",
        Source::Template(_) => "template",
        Source::Ipsw(_) => "ipsw",
        Source::Windows(_) => "windows",
    }
}

/// The guest a disk source makes, if its OS and boot method name one.
pub(crate) fn disk_guest(disk: &api::DiskSource) -> Option<Guest> {
    match disk.guest_os.as_str() {
        "linux" | "windows" => {
            Guest::from_record(&disk.guest_os, TemplateKind::Disk.as_str(), &disk.boot)
        }
        _ => None,
    }
}

/// The guest `source` makes; `None` for a template source, whose guest is
/// its base's.
pub(crate) fn guest(source: &Source) -> Result<Option<Guest>, Status> {
    match source {
        Source::Image(_) => Ok(Some(Guest::LINUX)),
        Source::Disk(disk) => disk_guest(disk).map(Some).ok_or_else(|| {
            Status::invalid_argument(match GuestOs::from_record(&disk.guest_os) {
                Some(GuestOs::Linux | GuestOs::Windows) if !disk.guest_os.is_empty() => format!(
                    "a {} disk does not boot by {:?}; a Linux disk boots by \"kernel\" or \
                     \"firmware\", and a Windows disk by \"firmware\"",
                    disk.guest_os, disk.boot
                ),
                _ => format!(
                    "a disk source names the OS on the disk as guest_os \"linux\" or \
                     \"windows\", not {:?}",
                    disk.guest_os
                ),
            })
        }),
        Source::Template(_) => Ok(None),
        Source::Ipsw(_) => Ok(Some(Guest::MACOS)),
        Source::Windows(_) => Ok(Some(Guest::WINDOWS)),
    }
}

/// The hypervisor a build of `source` runs under when the request names
/// none: the first offering its guest's boot method, or empty for an image,
/// which the node chooses, and a template, which keeps its base's.
pub(crate) fn default_hypervisor(source: &Source) -> &'static str {
    match source {
        Source::Image(_) | Source::Template(_) => "",
        Source::Disk(disk) => {
            disk_guest(disk).map_or("", |guest| guest.default_hypervisor().as_str())
        }
        Source::Ipsw(_) => Hypervisor::Vz.as_str(),
        Source::Windows(_) => Hypervisor::CloudHypervisor.as_str(),
    }
}

/// Refuses data disks a node would: too many, or one naming no disk, more
/// than one, or one that is not a file name, an https URL or an import.
fn check_data_disks(disks: &[api::DataDiskSource]) -> Result<(), Status> {
    let invalid = |message: String| Err(Status::invalid_argument(message));
    if disks.len() > MAX_DATA_DISKS {
        return invalid(format!(
            "a disk template has at most {MAX_DATA_DISKS} data disks, not {}",
            disks.len()
        ));
    }
    for (index, data) in disks.iter().enumerate() {
        let what = format!("data disk {}", index + 1);
        let named = [&data.file, &data.url, &data.image, &data.upload]
            .iter()
            .filter(|field| !field.is_empty())
            .count()
            + usize::from(data.size_mib != 0);
        if named != 1 {
            return invalid(format!(
                "{what} names one of a file, a url, an image, an upload or a size"
            ));
        }
        if !data.file.is_empty() && burrow_common::build::validate_name(&data.file).is_err() {
            return invalid(format!(
                "{what}'s file {:?} names a file in the node's imports directory, not a path",
                data.file
            ));
        }
        if !data.url.is_empty() && !is_https_url(&data.url) {
            return invalid(format!("{what}'s url {:?} is not an https URL", data.url));
        }
        if !data.upload.is_empty() && uuid::Uuid::parse_str(&data.upload).is_err() {
            return invalid(format!(
                "{what}'s upload {:?} is not a name ImportDisk returned",
                data.upload
            ));
        }
        if !data.sha256.is_empty() && !is_sha256(&data.sha256) {
            return invalid(format!(
                "{what}'s sha256 {:?} is not a SHA-256 in hex",
                data.sha256
            ));
        }
    }
    Ok(())
}

/// Data disks a disk template has at most, as a node takes them.
const MAX_DATA_DISKS: usize = 8;

/// The file a source takes from one node, its imports directory or an
/// upload to it, with the field naming it.
pub(crate) fn held_file(source: &Source) -> Option<(&'static str, &str)> {
    match source {
        Source::Disk(disk) if !disk.file.is_empty() => Some(("disk.file", &disk.file)),
        Source::Disk(disk) if !disk.upload.is_empty() => Some(("disk.upload", &disk.upload)),
        Source::Disk(disk) => disk.data_disks.iter().find_map(|data| {
            match (data.file.is_empty(), data.upload.is_empty()) {
                (false, _) => Some(("disk.data_disks.file", data.file.as_str())),
                (_, false) => Some(("disk.data_disks.upload", data.upload.as_str())),
                (true, true) => None,
            }
        }),
        Source::Windows(windows) if !windows.iso_file.is_empty() => {
            Some(("windows.iso_file", &windows.iso_file))
        }
        Source::Image(_) | Source::Template(_) | Source::Ipsw(_) | Source::Windows(_) => None,
    }
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_https_url(value: &str) -> bool {
    value.starts_with("https://")
        && value.len() > "https://".len()
        && !value.chars().any(char::is_whitespace)
}

/// What a source takes besides its own fields.
struct Takes {
    steps: bool,
    systemd: bool,
    tpm: bool,
    build_machine: bool,
    disk_mib: bool,
}

/// Checks `req` before a node is asked: its source, and every field outside
/// it against what that source takes. A field a source does not take is
/// INVALID_ARGUMENT; a hypervisor not offering the guest's boot method is
/// FAILED_PRECONDITION.
pub(crate) fn validate(req: &api::BuildTemplateRequest) -> Result<(), Status> {
    let invalid = |message: String| Err(Status::invalid_argument(message));
    let source = of(req)?;
    let what = name(source);
    let takes = match source {
        Source::Image(image) => {
            if image.refs.is_empty() || image.refs.iter().any(|r| r.trim().is_empty()) {
                return invalid("an image source names at least one image reference".into());
            }
            let is_kit_set = image.refs.len() > 1;
            if is_kit_set && !req.steps.is_empty() {
                return invalid(
                    "a Kit set takes no steps; build on the template it makes to add some".into(),
                );
            }
            if is_kit_set && req.display.is_some() {
                return invalid("a Kit template has no display".into());
            }
            if req.name.is_empty() && !is_kit_set {
                return invalid("template name is required".into());
            }
            Takes {
                steps: true,
                systemd: true,
                tpm: false,
                build_machine: !req.steps.is_empty(),
                disk_mib: !req.steps.is_empty(),
            }
        }
        Source::Template(template) => {
            if template.name.is_empty() {
                return invalid("a template source names the template to build on".into());
            }
            Takes {
                steps: true,
                systemd: true,
                tpm: false,
                build_machine: !req.steps.is_empty(),
                disk_mib: !req.steps.is_empty(),
            }
        }
        Source::Disk(disk) => {
            let named: Vec<&str> = [
                ("file", &disk.file),
                ("url", &disk.url),
                ("image", &disk.image),
                ("upload", &disk.upload),
            ]
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(field, _)| field)
            .collect();
            match named.as_slice() {
                [] => {
                    return invalid(
                        "a disk source names a file, a url, an image or an upload".into(),
                    );
                }
                [_] => {}
                [..] => {
                    return invalid(format!(
                        "disk.{} are {} disks; give one",
                        named.join(" and disk."),
                        named.len()
                    ));
                }
            }
            if !disk.file.is_empty() && burrow_common::build::validate_name(&disk.file).is_err() {
                return invalid(format!(
                    "disk.file {:?} names a file in the node's imports directory, not a path",
                    disk.file
                ));
            }
            if !disk.url.is_empty() && !is_https_url(&disk.url) {
                return invalid(format!("disk.url {:?} is not an https URL", disk.url));
            }
            if !disk.upload.is_empty() && uuid::Uuid::parse_str(&disk.upload).is_err() {
                return invalid(format!(
                    "disk.upload {:?} is not a name ImportDisk returned",
                    disk.upload
                ));
            }
            if !disk.sha256.is_empty() && disk.file.is_empty() && disk.url.is_empty() {
                return invalid("disk.sha256 is taken with disk.file or disk.url".into());
            }
            if !disk.registry_secrets.is_empty()
                && disk.image.is_empty()
                && disk.data_disks.iter().all(|data| data.image.is_empty())
            {
                return invalid(
                    "disk.registry_secrets is taken with disk.image or a data disk's image".into(),
                );
            }
            check_data_disks(&disk.data_disks)?;
            if !disk.sha256.is_empty() && !is_sha256(&disk.sha256) {
                return invalid(format!(
                    "disk.sha256 {:?} is not a SHA-256 in hex",
                    disk.sha256
                ));
            }
            Takes {
                steps: false,
                systemd: false,
                tpm: true,
                build_machine: false,
                disk_mib: false,
            }
        }
        Source::Ipsw(ipsw) => {
            match (ipsw.path.as_str(), ipsw.is_latest) {
                ("", false) => {
                    return invalid("an ipsw source names a path or is_latest".into());
                }
                ("", true) => {}
                (path, false) if path.starts_with('/') => {}
                (path, false) => {
                    return invalid(format!(
                        "ipsw.path {path:?} is not an absolute path on the Mac node"
                    ));
                }
                (_, true) => {
                    return invalid("ipsw.path and ipsw.is_latest are two images; give one".into());
                }
            }
            Takes {
                steps: false,
                systemd: false,
                tpm: false,
                build_machine: true,
                disk_mib: true,
            }
        }
        Source::Windows(windows) => {
            if burrow_common::windows::edition(&windows.edition).is_none() {
                return invalid(format!(
                    "{:?} is not a Windows edition; the editions are {}",
                    windows.edition,
                    burrow_common::windows::names()
                ));
            }
            if !windows.iso_url.is_empty() && !windows.iso_file.is_empty() {
                return invalid(
                    "windows.iso_url and windows.iso_file are two installers; give one".into(),
                );
            }
            Takes {
                steps: false,
                systemd: false,
                tpm: true,
                build_machine: true,
                disk_mib: true,
            }
        }
    };
    if !takes.steps && !req.steps.is_empty() {
        return invalid(format!(
            "a {what} source takes no steps; build on the template it makes to add some"
        ));
    }
    if !req.allow_domains.is_empty() && req.steps.is_empty() {
        return invalid("allow_domains restricts the network of steps; give it with steps".into());
    }
    if !takes.systemd && req.is_systemd {
        return invalid(format!(
            "is_systemd is taken with an image or template source, not {what}"
        ));
    }
    if !takes.tpm && req.is_tpm {
        return invalid(format!(
            "is_tpm is taken with a disk or windows source, not {what}"
        ));
    }
    let without = match takes.steps {
        true => " without steps",
        false => "",
    };
    if !takes.build_machine && (req.build_vcpus != 0 || req.build_mem_mib != 0) {
        return invalid(format!(
            "a {what} build{without} runs no build machine; build_vcpus and build_mem_mib do \
             not apply"
        ));
    }
    if !takes.disk_mib && req.disk_mib != 0 {
        return invalid(format!(
            "a {what} build{without} keeps its disk's size; disk_mib does not apply"
        ));
    }
    match (held_file(source), req.node_id.is_empty()) {
        (Some(_), false) | (None, true) => {}
        (Some((field, _)), true) => {
            return invalid(format!(
                "a build from {field} names the node holding the file in node_id"
            ));
        }
        (None, false) => {
            return invalid(
                "node_id is taken only with disk.file, disk.upload or windows.iso_file; other \
                 builds are placed"
                    .into(),
            );
        }
    }
    let hypervisor = match req.hypervisor.as_str() {
        "" => None,
        name => Some(
            name.parse::<Hypervisor>()
                .map_err(Status::invalid_argument)?,
        ),
    };
    let Some(guest) = guest(source)? else {
        return Ok(());
    };
    let boots_kernel = match guest.boot() {
        BootMethod::Kernel => true,
        BootMethod::Firmware | BootMethod::Vz => false,
    };
    if !req.kernel.is_empty() && !boots_kernel {
        return invalid(format!(
            "a template booted by {} boots its own kernel; kernel is taken only with the \
             kernel boot method",
            guest.boot()
        ));
    }
    if let Some(hypervisor) = hypervisor
        && !hypervisor.boots().contains(&guest.boot())
    {
        return Err(Status::failed_precondition(format!(
            "{hypervisor} does not offer the {} boot method a {} {} template boots by; it \
             needs {}",
            guest.boot(),
            guest.os(),
            guest.kind(),
            guest.default_hypervisor()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each data disk names one disk or a size; a file or an upload among
    /// them puts the build on the node holding it, which the request names.
    #[test]
    fn data_disks_name_one_disk_and_their_node() {
        let request =
            |data_disks: Vec<api::DataDiskSource>, node_id: &str| api::BuildTemplateRequest {
                name: "vm".into(),
                source: Some(Source::Disk(api::DiskSource {
                    url: "https://example.com/disk.qcow2".into(),
                    guest_os: "linux".into(),
                    data_disks,
                    ..Default::default()
                })),
                node_id: node_id.into(),
                ..Default::default()
            };
        let data = |file: &str, size_mib: u32| api::DataDiskSource {
            file: file.into(),
            size_mib,
            ..Default::default()
        };
        assert!(validate(&request(vec![data("", 1024)], "")).is_ok());
        assert!(validate(&request(vec![data("d.raw", 0)], "node_a")).is_ok());
        let held = request(vec![data("", 1), data("d.raw", 0)], "");
        assert_eq!(
            held_file(held.source.as_ref().unwrap()),
            Some(("disk.data_disks.file", "d.raw"))
        );
        for refused in [
            request(vec![data("d.raw", 0)], ""),
            request(vec![data("d.raw", 1)], "node_a"),
            request(vec![data("", 0)], ""),
            request(vec![data("../d.raw", 0)], "node_a"),
            request((0..9).map(|_| data("", 1)).collect(), ""),
        ] {
            assert_eq!(
                validate(&refused).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{refused:?}"
            );
        }
    }

    fn image(refs: &[&str]) -> Source {
        Source::Image(api::ImageSource {
            refs: refs.iter().map(|r| r.to_string()).collect(),
            ..Default::default()
        })
    }

    fn disk(os: &str, boot: &str) -> Source {
        Source::Disk(api::DiskSource {
            url: "https://example.com/disk.qcow2".into(),
            guest_os: os.into(),
            boot: boot.into(),
            ..Default::default()
        })
    }

    fn template() -> Source {
        Source::Template(api::TemplateSource {
            name: "alpine".into(),
        })
    }

    fn ipsw() -> Source {
        Source::Ipsw(api::IpswSource {
            is_latest: true,
            ..Default::default()
        })
    }

    fn windows() -> Source {
        Source::Windows(api::WindowsSource {
            edition: "server-2022".into(),
            ..Default::default()
        })
    }

    fn request(source: Source) -> api::BuildTemplateRequest {
        api::BuildTemplateRequest {
            name: "t".into(),
            source: Some(source),
            ..Default::default()
        }
    }

    fn code(req: &api::BuildTemplateRequest) -> tonic::Code {
        validate(req)
            .err()
            .map_or(tonic::Code::Ok, |status| status.code())
    }

    /// Every source under every hypervisor: accepted where the hypervisor
    /// offers the guest's boot method, FAILED_PRECONDITION where it does not.
    #[test]
    fn each_source_runs_only_under_a_hypervisor_offering_its_boot_method() {
        use tonic::Code::{FailedPrecondition as No, InvalidArgument as Bad, Ok};
        let cases: [(&str, Source, [tonic::Code; 4]); 9] = [
            //                                  "", firecracker, cloud-hypervisor, vz
            ("image", image(&["alpine:3.20"]), [Ok, Ok, Ok, No]),
            ("linux disk", disk("linux", ""), [Ok, Ok, Ok, No]),
            (
                "linux disk kernel",
                disk("linux", "kernel"),
                [Ok, Ok, Ok, No],
            ),
            (
                "linux disk firmware",
                disk("linux", "firmware"),
                [Ok, No, Ok, No],
            ),
            ("windows disk", disk("windows", ""), [Ok, No, Ok, No]),
            (
                "windows disk kernel",
                disk("windows", "kernel"),
                [Bad, Bad, Bad, Bad],
            ),
            ("template", template(), [Ok, Ok, Ok, Ok]),
            ("ipsw", ipsw(), [Ok, No, No, Ok]),
            ("windows", windows(), [Ok, No, Ok, No]),
        ];
        for (what, source, expected) in cases {
            for (hypervisor, expected) in ["", "firecracker", "cloud-hypervisor", "vz"]
                .into_iter()
                .zip(expected)
            {
                let req = api::BuildTemplateRequest {
                    hypervisor: hypervisor.into(),
                    ..request(source.clone())
                };
                assert_eq!(code(&req), expected, "{what} under {hypervisor:?}");
            }
        }
        assert_eq!(
            code(&api::BuildTemplateRequest {
                hypervisor: "qemu".into(),
                ..request(image(&["alpine"]))
            }),
            tonic::Code::InvalidArgument
        );
    }

    /// The fields outside the source that each source takes, and the
    /// refusal of the rest.
    #[test]
    fn each_source_takes_only_the_fields_that_apply_to_it() {
        let step = vec![api::BuildStep { run: "true".into() }];
        let sources = [
            ("image", image(&["alpine"])),
            ("disk", disk("linux", "")),
            ("template", template()),
            ("ipsw", ipsw()),
            ("windows", windows()),
        ];
        //                  steps  systemd tpm    machine disk_mib kernel
        let takes = [
            ("image", [true, true, false, false, false, true]),
            ("disk", [false, false, true, false, false, true]),
            ("template", [true, true, false, false, false, true]),
            ("ipsw", [false, false, false, true, true, false]),
            ("windows", [false, false, true, true, true, false]),
        ];
        for ((what, source), (_, takes)) in sources.into_iter().zip(takes) {
            let base = request(source);
            let variants = [
                api::BuildTemplateRequest {
                    steps: step.clone(),
                    ..base.clone()
                },
                api::BuildTemplateRequest {
                    is_systemd: true,
                    ..base.clone()
                },
                api::BuildTemplateRequest {
                    is_tpm: true,
                    ..base.clone()
                },
                api::BuildTemplateRequest {
                    build_vcpus: 2,
                    build_mem_mib: 2048,
                    ..base.clone()
                },
                api::BuildTemplateRequest {
                    disk_mib: 4096,
                    ..base.clone()
                },
                api::BuildTemplateRequest {
                    kernel: "6.1".into(),
                    ..base.clone()
                },
            ];
            for (field, (variant, taken)) in
                ["steps", "systemd", "tpm", "machine", "disk_mib", "kernel"]
                    .into_iter()
                    .zip(variants.iter().zip(takes))
            {
                let expected = match taken {
                    true => tonic::Code::Ok,
                    false => tonic::Code::InvalidArgument,
                };
                assert_eq!(code(variant), expected, "{what} with {field}");
            }
        }
        // Steps run in a build machine, which an image or template build
        // then sizes, as it does the disk they write.
        for source in [image(&["alpine"]), template()] {
            let with_steps = api::BuildTemplateRequest {
                steps: step.clone(),
                build_vcpus: 2,
                build_mem_mib: 2048,
                disk_mib: 4096,
                allow_domains: vec!["pypi.org".into()],
                ..request(source)
            };
            assert_eq!(code(&with_steps), tonic::Code::Ok);
        }
    }

    #[test]
    fn a_source_is_required_and_checked_on_its_own_terms() {
        let bad = |source: Source| code(&request(source));
        assert_eq!(
            code(&api::BuildTemplateRequest::default()),
            tonic::Code::InvalidArgument
        );
        for source in [
            image(&[]),
            image(&["alpine", ""]),
            Source::Disk(api::DiskSource {
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                file: "../etc/passwd".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                url: "http://example.com/disk.raw".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                url: "https://example.com/disk.raw".into(),
                file: "disk.raw".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                url: "https://example.com/disk.raw".into(),
                sha256: "abc".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                image: "quay.io/containerdisks/fedora:40".into(),
                upload: uuid::Uuid::new_v4().to_string(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                upload: "../disk.raw".into(),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                image: "quay.io/containerdisks/fedora:40".into(),
                sha256: "a".repeat(64),
                guest_os: "linux".into(),
                ..Default::default()
            }),
            Source::Disk(api::DiskSource {
                url: "https://example.com/disk.raw".into(),
                registry_secrets: vec!["quay".into()],
                guest_os: "linux".into(),
                ..Default::default()
            }),
            disk("", ""),
            disk("macos", ""),
            Source::Template(api::TemplateSource::default()),
            Source::Ipsw(api::IpswSource::default()),
            Source::Ipsw(api::IpswSource {
                path: "restore.ipsw".into(),
                ..Default::default()
            }),
            Source::Ipsw(api::IpswSource {
                path: "/restore.ipsw".into(),
                is_latest: true,
            }),
            Source::Windows(api::WindowsSource {
                edition: "win95".into(),
                ..Default::default()
            }),
            Source::Windows(api::WindowsSource {
                edition: "server-2022".into(),
                iso_url: "https://example.com/w.iso".into(),
                iso_file: "w.iso".into(),
                ..Default::default()
            }),
        ] {
            assert_eq!(
                bad(source.clone()),
                tonic::Code::InvalidArgument,
                "{source:?}"
            );
        }
    }

    /// A file in a node's imports directory names its node, and only such a
    /// file takes one.
    #[test]
    fn a_node_is_named_only_for_a_file_it_holds() {
        let file = Source::Disk(api::DiskSource {
            file: "noble.raw".into(),
            guest_os: "linux".into(),
            ..Default::default()
        });
        let iso = Source::Windows(api::WindowsSource {
            edition: "server-2022".into(),
            iso_file: "w.iso".into(),
            ..Default::default()
        });
        let upload = Source::Disk(api::DiskSource {
            upload: uuid::Uuid::new_v4().to_string(),
            guest_os: "linux".into(),
            ..Default::default()
        });
        for source in [file, iso, upload] {
            assert_eq!(code(&request(source.clone())), tonic::Code::InvalidArgument);
            assert_eq!(
                code(&api::BuildTemplateRequest {
                    node_id: "n1".into(),
                    ..request(source)
                }),
                tonic::Code::Ok
            );
        }
        let container_disk = Source::Disk(api::DiskSource {
            image: "quay.io/containerdisks/fedora:40".into(),
            registry_secrets: vec!["quay".into()],
            guest_os: "linux".into(),
            ..Default::default()
        });
        assert_eq!(code(&request(container_disk.clone())), tonic::Code::Ok);
        for source in [
            image(&["alpine"]),
            disk("linux", ""),
            windows(),
            container_disk,
        ] {
            assert_eq!(
                code(&api::BuildTemplateRequest {
                    node_id: "n1".into(),
                    ..request(source)
                }),
                tonic::Code::InvalidArgument
            );
        }
    }

    /// A Kit set may go unnamed, takes no steps and has no display.
    #[test]
    fn a_kit_set_is_named_after_its_digests_and_takes_no_steps() {
        let set = || request(image(&["kit/a", "kit/b"]));
        assert_eq!(
            code(&api::BuildTemplateRequest {
                name: String::new(),
                ..set()
            }),
            tonic::Code::Ok
        );
        assert_eq!(
            code(&api::BuildTemplateRequest {
                name: String::new(),
                ..request(image(&["alpine"]))
            }),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(&api::BuildTemplateRequest {
                steps: vec![api::BuildStep { run: "true".into() }],
                ..set()
            }),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(&api::BuildTemplateRequest {
                display: Some(Default::default()),
                ..set()
            }),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            code(&api::BuildTemplateRequest {
                allow_domains: vec!["pypi.org".into()],
                ..request(image(&["alpine"]))
            }),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn a_build_without_a_hypervisor_gets_its_guests_first() {
        assert_eq!(default_hypervisor(&image(&["alpine"])), "");
        assert_eq!(default_hypervisor(&template()), "");
        assert_eq!(default_hypervisor(&disk("linux", "")), "firecracker");
        assert_eq!(
            default_hypervisor(&disk("linux", "firmware")),
            "cloud-hypervisor"
        );
        assert_eq!(default_hypervisor(&disk("windows", "")), "cloud-hypervisor");
        assert_eq!(default_hypervisor(&ipsw()), "vz");
        assert_eq!(default_hypervisor(&windows()), "cloud-hypervisor");
    }
}
