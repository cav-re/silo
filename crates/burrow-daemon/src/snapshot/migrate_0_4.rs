//! The upgrade bridge from 0.4's snapshot manifests, deleted in 0.6.0.
//!
//! 0.4 wrote no template kind or boot method into a manifest. Its snapshots
//! are read as of an empty kind and boot method, the guest OS's own: a Linux
//! image on a kernel, and a Windows disk on firmware.

/// Gives a manifest 0.4 wrote the kind and boot method it has no field for.
pub(super) fn fill(manifest: &mut serde_json::Value) {
    if let Some(fields) = manifest.as_object_mut() {
        for field in ["kind", "boot"] {
            fields.entry(field).or_insert_with(|| "".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{MANIFEST_FORMAT, parse_manifest, tests::manifest};

    #[test]
    fn a_manifest_0_4_wrote_is_read_as_its_guest_os_boots() {
        let mut written = serde_json::to_value(manifest("snap_1", "sbx_1", "")).unwrap();
        let fields = written.as_object_mut().unwrap();
        fields.remove("kind");
        fields.remove("boot");
        fields.insert("guest_os".into(), "linux".into());
        let read = parse_manifest(&serde_json::to_vec(&written).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(read.format, MANIFEST_FORMAT);
        assert_eq!((read.kind.as_str(), read.boot.as_str()), ("", ""));
        assert_eq!(
            burrow_vmm::Guest::from_record(&read.guest_os, &read.kind, &read.boot),
            Some(burrow_vmm::Guest::default())
        );
    }
}
