//! The upgrade bridge from the VMM versions of 0.4, which name no snapshot
//! format, deleted in 0.6.0.
//!
//! 0.4's Firecracker and Cloud Hypervisor write the first format of each
//! fork. Cloud Hypervisor's later builds write the same format. Firecracker's
//! write format 2 and also read format 1 for one release, so a snapshot of
//! 0.4's Firecracker is read as format 2.

use std::borrow::Cow;

/// What 0.4's builds report, and the format their snapshots restore under.
const PUBLISHED: [(&str, u32); 2] = [
    ("v1.16.2-burrow.2+d01c41fd", 2),
    ("v54.1.0-burrow.9+8850a314", 1),
];

/// `version` with the format its snapshots restore under, before any
/// transport Firecracker's version carries; any other as it is.
pub fn with_format(version: &str) -> Cow<'_, str> {
    let (build, transport) = match version.strip_suffix(".mmio") {
        Some(build) => (build, ".mmio"),
        None => (version, ""),
    };
    match PUBLISHED.iter().find(|(published, _)| *published == build) {
        Some((_, format)) => Cow::Owned(format!("{build}.snapshot.{format}{transport}")),
        None => Cow::Borrowed(version),
    }
}

#[cfg(test)]
mod tests {
    use super::super::restores_under;

    #[test]
    fn the_builds_of_0_4_restore_under_the_formats_that_read_them() {
        let ch = "v54.1.0-burrow.9+8850a314";
        assert!(restores_under(ch, ch));
        assert!(restores_under(ch, "v54.2.0-burrow.38+08f15394.snapshot.1"));
        assert!(!restores_under(ch, "v54.2.0-burrow.39+0123abcd.snapshot.2"));
        for fc in [
            "v1.16.2-burrow.2+d01c41fd",
            "v1.16.2-burrow.2+d01c41fd.mmio",
        ] {
            let transport = fc.strip_prefix("v1.16.2-burrow.2+d01c41fd").unwrap();
            assert!(restores_under(
                fc,
                &format!("v1.16.2-burrow.23+0123abcd.snapshot.2{transport}")
            ));
            assert!(!restores_under(
                fc,
                &format!("v1.16.2-burrow.24+0123abcd.snapshot.3{transport}")
            ));
        }
        assert!(!restores_under(
            "v1.16.2-burrow.2+d01c41fd.mmio",
            "v1.16.2-burrow.23+0123abcd.snapshot.2"
        ));
        assert!(!restores_under(
            "v1.16.2-burrow.2+d01c41fd",
            "v1.16.2-burrow.23+0123abcd.snapshot.2.mmio"
        ));
    }

    #[test]
    fn unreleased_builds_without_a_format_restore_under_no_other() {
        for (written, running) in [
            (
                "v1.16.2-burrow.7+9453d60f",
                "v1.16.2-burrow.23+0123abcd.snapshot.2",
            ),
            (
                "v54.1.0-burrow.14+6d5cd735",
                "v54.2.0-burrow.38+08f15394.snapshot.1",
            ),
            (
                "v1.16.2-burrow.6+0123abcd",
                "v1.16.2-burrow.23+0123abcd.snapshot.2",
            ),
        ] {
            assert!(!restores_under(written, running));
        }
    }
}
