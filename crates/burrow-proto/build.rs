/// The audit payloads, which are written as JSON as well as sent as protobuf:
/// see `audit::Record`.
const AUDIT_PAYLOADS: [&str; 9] = [
    ".burrow.api.v1.EgressAudit",
    ".burrow.api.v1.ExecAudit",
    ".burrow.api.v1.FileAudit",
    ".burrow.api.v1.AccessAudit",
    ".burrow.api.v1.DisplayAudit",
    ".burrow.api.v1.RecordingAudit",
    ".burrow.api.v1.AccessIssuedAudit",
    ".burrow.api.v1.AccessRevokedAudit",
    ".burrow.api.v1.SecretAudit",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Vendored protoc so builds need no system protobuf on macOS or Linux.
    unsafe {
        std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    }
    let mut config = tonic_prost_build::configure()
        .skip_debug([
            ".burrow.node.v1.NodeRegistryCredential",
            ".burrow.guest.v1.SshHostKey",
        ])
        .type_attribute(
            ".burrow.api.v1.AuditRecord.payload",
            "#[derive(serde::Serialize, serde::Deserialize)] \
             #[serde(tag = \"kind\", content = \"payload\", rename_all = \"snake_case\")]",
        );
    for payload in AUDIT_PAYLOADS {
        config = config.type_attribute(
            payload,
            "#[derive(serde::Serialize, serde::Deserialize)] #[serde(default)]",
        );
    }
    config.compile_protos(
        &[
            "proto/common.proto",
            "proto/api.proto",
            "proto/node.proto",
            "proto/guest.proto",
        ],
        &["proto"],
    )?;
    Ok(())
}
