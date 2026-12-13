//! The secrets driver: what a sandbox's records and memory are sealed with.
//!
//! A persisted record's brokered header values, forward tokens and Kit
//! credentials are sealed under the node's vault, and again under the object
//! store's when the sandbox is kept there. Its memory snapshots are sealed
//! under its data key, which [`crate::keys`] fetches from the orchestrator.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use burrow_common::datakey::{DataKey, Keys, Kind};
use burrow_common::vault::{Error, Vault};
use burrow_proto::common::v1 as common;
use tonic::Status;

use crate::keys::DataKeys;

#[derive(Clone)]
pub(crate) struct Secrets {
    /// Seals the secrets a persisted record carries. The record in memory
    /// stays plain, since the proxy injects from it.
    vault: Arc<Vault>,
    /// Seals them for the object store; `None` without
    /// `--object-store-key-file`.
    store_vault: Option<Arc<Vault>>,
    keys: SandboxKeys,
}

impl Secrets {
    pub(crate) fn new(vault: Vault, store_vault: Option<Arc<Vault>>, keys: Arc<DataKeys>) -> Self {
        crate::keys::install(&keys);
        Self {
            vault: Arc::new(vault),
            store_vault,
            keys: SandboxKeys(keys),
        }
    }

    pub(crate) fn keys(&self) -> &SandboxKeys {
        &self.keys
    }

    /// Replaces every secret on a record with its sealed form, keyed by the
    /// sandbox and the place the value sits, for the row on disk.
    pub(crate) fn seal_record(&self, record: &mut common::Sandbox) -> Result<(), Error> {
        map_secrets(record, |context, value| self.vault.seal(context, value))
    }

    pub(crate) fn open_record(&self, record: &mut common::Sandbox) -> Result<(), Error> {
        map_secrets(record, |context, value| self.vault.unseal(context, value))
    }

    /// The record's brokered credentials sealed for the store, or `None` when
    /// it has some and there is no key to seal them with.
    #[allow(clippy::result_large_err)]
    pub(crate) fn seal_for_store(
        &self,
        record: &common::Sandbox,
    ) -> Result<Option<BTreeMap<String, String>>, Status> {
        let found = std::cell::RefCell::new(Vec::new());
        let mut copy = record.clone();
        map_secrets(&mut copy, |context, value| {
            found
                .borrow_mut()
                .push((context.to_string(), value.to_string()));
            Ok(value.to_string())
        })
        .map_err(|err| Status::internal(format!("reading the record's secrets: {err}")))?;
        let found = found.into_inner();
        if found.is_empty() {
            return Ok(Some(Default::default()));
        }
        let Some(vault) = &self.store_vault else {
            return Ok(None);
        };
        found
            .into_iter()
            .map(|(context, value)| {
                vault
                    .seal(&context, &value)
                    .map(|sealed| (context, sealed))
                    .map_err(|err| Status::internal(format!("sealing a secret: {err}")))
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Puts the brokered credentials stored with a sandbox back into the
    /// redacted record the orchestrator holds.
    #[allow(clippy::result_large_err)]
    pub(crate) fn unseal_from_store(
        &self,
        record: &mut common::Sandbox,
        sealed: &BTreeMap<String, String>,
    ) -> Result<(), Status> {
        map_secrets(record, |context, _| {
            let value = sealed.get(context).ok_or_else(|| {
                Error::Open(format!("{context}, which the stored state does not carry"))
            })?;
            match &self.store_vault {
                Some(vault) => vault.unseal(context, value),
                None => Err(Error::Key(
                    "this node has no --object-store-key-file".into(),
                )),
            }
        })
        .map_err(|err| {
            Status::failed_precondition(format!(
                "sandbox {}'s brokered credentials cannot be restored here: {err}",
                record.id
            ))
        })
    }
}

/// The data keys sandboxes seal their memory and stored state under.
#[derive(Clone)]
pub(crate) struct SandboxKeys(Arc<DataKeys>);

/// The node's sandbox keys, for a running sandbox, which has no manager at
/// hand.
pub(crate) fn sandbox_keys() -> SandboxKeys {
    SandboxKeys(crate::keys::installed())
}

impl SandboxKeys {
    pub(crate) fn data_keys(&self) -> &Arc<DataKeys> {
        &self.0
    }

    /// A sandbox's data key.
    pub(crate) async fn sandbox_key(&self, id: &str) -> Result<DataKey, Status> {
        self.0.get(Kind::Sandbox, id).await
    }

    /// Stops holding a sandbox's data key.
    pub(crate) fn forget(&self, id: &str) {
        self.0.forget(Kind::Sandbox, id);
    }

    /// Readies `spec` to run sandbox `id`; see [`DataKeys::prepare`].
    pub(crate) async fn prepare(
        &self,
        id: &str,
        spec: &mut burrow_vmm::MachineSpec,
    ) -> Result<(), Status> {
        self.0.prepare(id, spec).await
    }

    /// Gives `spec` the keys of the memory files it restores from.
    pub(crate) async fn open_chain(
        &self,
        spec: &mut burrow_vmm::MachineSpec,
    ) -> Result<(), Status> {
        self.0.open_chain(spec).await
    }

    /// What seals sandbox `id`'s memory, its key held until it stops running.
    pub(crate) async fn memory_sealer(
        &self,
        id: &str,
    ) -> Result<burrow_vmm::sealed::Sealer, Status> {
        let key = self.0.hold(Kind::Sandbox, id).await?;
        Ok(burrow_vmm::sealed::Sealer {
            owner: burrow_common::datakey::owner(Kind::Sandbox, id),
            key,
        })
    }

    /// The keys of the owners of whichever of `paths` are sealed.
    pub(crate) async fn for_files(&self, paths: &[PathBuf]) -> Result<Keys, Status> {
        self.0.for_files(paths).await
    }
}

/// Rewrites each secret on a record in place, passing `f` the value and a
/// context naming the sandbox and where the value sits.
fn map_secrets(
    record: &mut common::Sandbox,
    f: impl Fn(&str, &str) -> Result<String, Error>,
) -> Result<(), Error> {
    let id = &record.id;
    let apply = |place: String, value: &mut String| -> Result<(), Error> {
        *value = f(&format!("{id}/{place}"), value)?;
        Ok(())
    };
    if let Some(network) = record.policy.as_mut().and_then(|p| p.network.as_mut()) {
        for (i, rule) in network.rules.iter_mut().enumerate() {
            match rule.action.as_mut() {
                Some(common::request_rule::Action::SetHeaders(set)) => {
                    for (j, header) in set.headers.iter_mut().enumerate() {
                        apply(format!("rules/{i}/headers/{j}"), &mut header.value)?;
                    }
                }
                Some(common::request_rule::Action::Forward(forward))
                    if !forward.secret.is_empty() =>
                {
                    apply(format!("rules/{i}/forward"), &mut forward.secret)?;
                }
                _ => {}
            }
        }
    }
    for (service, value) in record.kit_credentials.iter_mut() {
        apply(format!("credentials/{service}"), value)?;
    }
    Ok(())
}
