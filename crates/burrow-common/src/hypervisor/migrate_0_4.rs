//! The upgrade bridge from VMM versions that name no snapshot format,
//! deleted in 0.6.0.
//!
//! The fork builds the node image pinned before versions named a format,
//! Firecracker v1.16.2-cav.7 and Cloud Hypervisor v54.1-cav.14, write the
//! first format of each fork. Cloud Hypervisor's next builds write the same
//! format. Firecracker's write format 2 and also read format 1 for one
//! release, so a snapshot of v1.16.2-cav.7 is read as format 2.

use std::borrow::Cow;

/// What those builds report, and the format their snapshots restore under.
const PUBLISHED: [(&str, u32); 2] = [
    ("v1.16.2-burrow.7+9453d60f", 2),
    ("v54.1.0-burrow.14+6d5cd735", 1),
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
    fn the_builds_before_formats_restore_under_the_formats_that_read_them() {
        let ch = "v54.1.0-burrow.14+6d5cd735";
        assert!(restores_under(ch, ch));
        assert!(restores_under(ch, "v54.2.0-burrow.37+0123abcd.snapshot.1"));
        assert!(!restores_under(ch, "v54.2.0-burrow.38+0123abcd.snapshot.2"));
        let fc = "v1.16.2-burrow.7+9453d60f.mmio";
        assert!(restores_under(
            fc,
            "v1.16.2-burrow.21+0123abcd.snapshot.2.mmio"
        ));
        assert!(!restores_under(fc, "v1.16.2-burrow.21+0123abcd.snapshot.2"));
        assert!(!restores_under(
            fc,
            "v1.16.2-burrow.22+0123abcd.snapshot.3.mmio"
        ));
        assert!(!restores_under(
            "v1.16.2-burrow.6+0123abcd",
            "v1.16.2-burrow.21+0123abcd.snapshot.2"
        ));
    }
}
