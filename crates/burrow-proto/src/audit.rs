//! The audit record, one shape wherever it is kept or shown.
//!
//! A node's JSON-lines audit file, the store's rows, `QueryAudit` and
//! `burrow audit --json` all carry the same object: the fields every record
//! has, a `kind`, and that kind's `payload`.
//!
//! ```json
//! {"at_unix_ms": 1767225600000, "node_id": "node_a", "sandbox_id": "sbx_…",
//!  "actor": "sandbox", "token_id": "", "is_allowed": false,
//!  "reason": "not in allowlist", "kind": "egress",
//!  "payload": {"source_ip": "10.99.0.6", "destination": "93.184.216.34:443",
//!              "host": "example.com", "port": 443, "bytes_sent": 0,
//!              "bytes_received": 0}}
//! ```

use serde::{Deserialize, Serialize};

use crate::api::v1 as api;
pub use api::audit_record::Payload;

/// `actor` for a sandbox's own traffic.
pub const ACTOR_SANDBOX: &str = "sandbox";
/// `actor` for a caller of the orchestrator's API.
pub const ACTOR_API: &str = "api";
/// `actor` for the holder of an Access token, which `token_id` names.
pub const ACTOR_ACCESS_TOKEN: &str = "access_token";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub at_unix_ms: i64,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub sandbox_id: String,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub token_id: String,
    pub is_allowed: bool,
    #[serde(default)]
    pub reason: String,
    /// Records of this sandbox lost since the one before this. Omitted when
    /// zero, which is the normal case.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_records: u64,
    #[serde(flatten)]
    pub payload: Payload,
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

impl Record {
    /// A record made now, allowed, of `payload`.
    pub fn now(actor: &str, sandbox_id: &str, payload: Payload) -> Self {
        Self {
            at_unix_ms: now_ms(),
            node_id: String::new(),
            sandbox_id: sandbox_id.to_string(),
            actor: actor.to_string(),
            token_id: String::new(),
            is_allowed: true,
            reason: String::new(),
            dropped_records: 0,
            payload,
        }
    }

    pub fn kind(&self) -> api::AuditKind {
        kind_of(&self.payload)
    }

    /// The payload alone, as JSON, which is what the store keeps beside the
    /// common fields.
    pub fn payload_value(&self) -> serde_json::Value {
        let tagged = serde_json::to_value(&self.payload).unwrap_or_default();
        tagged.get("payload").cloned().unwrap_or_default()
    }

    /// The payload of `kind` from the JSON [`Self::payload_value`] gave.
    pub fn payload_from(kind: &str, payload: serde_json::Value) -> Option<Payload> {
        serde_json::from_value(serde_json::json!({ "kind": kind, "payload": payload })).ok()
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub fn kind_of(payload: &Payload) -> api::AuditKind {
    use api::AuditKind as Kind;
    match payload {
        Payload::Egress(_) => Kind::Egress,
        Payload::Exec(_) => Kind::Exec,
        Payload::File(_) => Kind::File,
        Payload::Access(_) => Kind::Access,
        Payload::Display(_) => Kind::Display,
        Payload::Recording(_) => Kind::Recording,
        Payload::AccessIssued(_) => Kind::AccessIssued,
        Payload::AccessRevoked(_) => Kind::AccessRevoked,
        Payload::SecretUsed(_) => Kind::SecretUsed,
        Payload::SecretSet(_) => Kind::SecretSet,
        Payload::SecretDeleted(_) => Kind::SecretDeleted,
    }
}

impl api::AuditKind {
    /// The `kind` a record of this kind carries in JSON.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Egress => "egress",
            Self::Exec => "exec",
            Self::File => "file",
            Self::Access => "access",
            Self::Display => "display",
            Self::Recording => "recording",
            Self::AccessIssued => "access_issued",
            Self::AccessRevoked => "access_revoked",
            Self::SecretUsed => "secret_used",
            Self::SecretSet => "secret_set",
            Self::SecretDeleted => "secret_deleted",
        }
    }
}

impl From<Record> for api::AuditRecord {
    fn from(record: Record) -> Self {
        Self {
            at_unix_ms: record.at_unix_ms,
            kind: record.kind() as i32,
            node_id: record.node_id,
            sandbox_id: record.sandbox_id,
            actor: record.actor,
            token_id: record.token_id,
            is_allowed: record.is_allowed,
            reason: record.reason,
            dropped_records: record.dropped_records,
            payload: Some(record.payload),
        }
    }
}

impl TryFrom<api::AuditRecord> for Record {
    type Error = &'static str;

    fn try_from(record: api::AuditRecord) -> Result<Self, Self::Error> {
        Ok(Self {
            at_unix_ms: record.at_unix_ms,
            node_id: record.node_id,
            sandbox_id: record.sandbox_id,
            actor: record.actor,
            token_id: record.token_id,
            is_allowed: record.is_allowed,
            reason: record.reason,
            dropped_records: record.dropped_records,
            payload: record.payload.ok_or("an audit record carries no payload")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn egress() -> Record {
        Record {
            at_unix_ms: 7,
            node_id: "node_a".into(),
            sandbox_id: "sbx_1".into(),
            actor: ACTOR_SANDBOX.into(),
            token_id: String::new(),
            is_allowed: false,
            reason: "not in allowlist".into(),
            dropped_records: 0,
            payload: Payload::Egress(api::EgressAudit {
                source_ip: "10.99.0.6".into(),
                destination: "93.184.216.34:443".into(),
                host: "example.com".into(),
                port: 443,
                bytes_sent: 0,
                bytes_received: 0,
            }),
        }
    }

    #[test]
    fn a_record_is_one_object_with_a_kind_and_its_payload() {
        let value = serde_json::to_value(egress()).unwrap();
        assert_eq!(value["kind"], "egress");
        assert_eq!(value["sandbox_id"], "sbx_1");
        assert_eq!(value["payload"]["host"], "example.com");
        assert!(value.get("dropped_records").is_none());
        let back: Record = serde_json::from_value(value).unwrap();
        assert_eq!(back, egress());
    }

    #[test]
    fn every_kind_labels_as_its_json_kind() {
        let secret = api::SecretAudit {
            name: "github".into(),
            purpose: String::new(),
        };
        for payload in [
            Payload::Exec(Default::default()),
            Payload::File(Default::default()),
            Payload::Access(Default::default()),
            Payload::Display(Default::default()),
            Payload::Recording(Default::default()),
            Payload::AccessIssued(Default::default()),
            Payload::AccessRevoked(Default::default()),
            Payload::SecretUsed(secret.clone()),
            Payload::SecretSet(secret.clone()),
            Payload::SecretDeleted(secret.clone()),
            egress().payload,
        ] {
            let record = Record::now(ACTOR_API, "", payload);
            let value = serde_json::to_value(&record).unwrap();
            assert_eq!(value["kind"], record.kind().label());
            let stored = record.payload_value();
            assert_eq!(
                Record::payload_from(record.kind().label(), stored),
                Some(record.payload.clone())
            );
        }
    }

    #[test]
    fn the_proto_round_trips() {
        let proto = api::AuditRecord::from(egress());
        assert_eq!(proto.kind, api::AuditKind::Egress as i32);
        assert_eq!(Record::try_from(proto), Ok(egress()));
    }
}
