use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::format::{rfc3339_from_unix_ms, sanitize};

pub async fn token(mut client: Client, command: TokenCommand) -> anyhow::Result<()> {
    match command {
        TokenCommand::Issue { id, ops, user, ttl } => {
            let grant = client
                .issue_access(api::IssueAccessRequest {
                    sandbox_id: id,
                    ops,
                    user: user.unwrap_or_default(),
                    ttl_secs: ttl,
                })
                .await?
                .into_inner();
            println!("endpoint  {}", sanitize(&grant.endpoint));
            println!("sandbox   {}", sanitize(&grant.sandbox_id));
            println!(
                "expires   {}",
                rfc3339_from_unix_ms(grant.expires_at_unix_ms)
            );
            println!("token     {}", sanitize(&grant.token));
        }
        TokenCommand::Revoke { id } => {
            let revoked = client
                .revoke_access(api::SandboxRef {
                    sandbox_id: id.clone(),
                })
                .await?
                .into_inner();
            let revoked_ms = revoked.revoked_at_ms;
            println!(
                "revoked every token for {id} issued by {}; ended {} open session(s) and killed \
                 {} command(s)",
                rfc3339_from_unix_ms(revoked_ms),
                revoked.ended_sessions,
                revoked.killed_commands
            );
        }
    }
    Ok(())
}

/// Exec and file access, shared by `create`, `run` and `fork`.
///
/// Every flag here takes something away. Naming none of them leaves the policy
/// sections unset, which is what a sandbox that may do anything looks like on
/// the wire, so an old client and a new one describe the same sandbox.
#[derive(ClapArgs)]
pub struct AccessFlags {
    /// Refuse `exec`, `run` and `connect` against this sandbox. It still
    /// boots, and its files can still be copied in and out.
    #[arg(long = "no-exec")]
    pub is_exec_denied: bool,
    /// Refuse uploads into this sandbox.
    #[arg(long = "no-upload")]
    pub is_upload_denied: bool,
    /// Refuse downloads out of this sandbox.
    #[arg(long = "no-download")]
    pub is_download_denied: bool,
    /// Absolute path uploads, downloads and listings are confined to, e.g.
    /// /work. Repeatable; at most 16. Without any, the whole filesystem is
    /// reachable.
    #[arg(long = "fs-scope")]
    pub fs_scopes: Vec<String>,
    /// Largest single upload accepted, in bytes. 0 (default) is unlimited.
    #[arg(long, default_value_t = 0)]
    pub max_upload_bytes: u64,
}

impl AccessFlags {
    pub fn is_stated(&self) -> bool {
        self.is_exec_denied
            || self.is_upload_denied
            || self.is_download_denied
            || !self.fs_scopes.is_empty()
            || self.max_upload_bytes != 0
    }

    /// The exec section, set only when the caller restricted exec.
    ///
    /// An absent section means "allowed" to the node, so sending one that says
    /// exactly that would be noise in every record.
    pub fn exec_policy(&self) -> Option<common::ExecPolicy> {
        self.is_exec_denied.then_some(common::ExecPolicy {
            is_exec_allowed: false,
        })
    }

    /// The fs section, set only when the caller restricted file access. One
    /// fs flag settles all four fields, since the message is enforced whole.
    pub fn fs_policy(&self) -> Option<common::FsPolicy> {
        let stated = self.is_upload_denied
            || self.is_download_denied
            || !self.fs_scopes.is_empty()
            || self.max_upload_bytes != 0;
        stated.then(|| common::FsPolicy {
            is_upload_allowed: !self.is_upload_denied,
            is_download_allowed: !self.is_download_denied,
            path_scopes: self.fs_scopes.clone(),
            max_upload_bytes: self.max_upload_bytes,
        })
    }
}

/// Exec and file access on a sandbox that already exists, for `config access`.
///
/// Separate from [`AccessFlags`] because the two mean different things by
/// silence: on a create, naming no flag leaves a section unset; here it leaves
/// the section as the node already has it, so tightening files need not restate
/// exec. Each allowance therefore has both spellings, and they conflict rather
/// than being resolved by argument order.
#[derive(ClapArgs)]
pub struct AccessUpdateFlags {
    /// Refuse `exec`, `run` and `connect` against this sandbox.
    #[arg(long = "no-exec", conflicts_with = "is_exec_allowed")]
    is_exec_denied: bool,
    /// Allow them again.
    #[arg(long = "allow-exec")]
    is_exec_allowed: bool,
    /// Refuse uploads into this sandbox.
    #[arg(long = "no-upload", conflicts_with = "is_upload_allowed")]
    is_upload_denied: bool,
    /// Allow uploads again.
    #[arg(long = "allow-upload")]
    is_upload_allowed: bool,
    /// Refuse downloads out of this sandbox.
    #[arg(long = "no-download", conflicts_with = "is_download_allowed")]
    is_download_denied: bool,
    /// Allow downloads again.
    #[arg(long = "allow-download")]
    is_download_allowed: bool,
    /// Absolute path uploads, downloads and listings are confined to.
    /// Repeatable; at most 16. Naming none while setting another fs flag
    /// reopens the whole filesystem, since the section is replaced whole.
    #[arg(long = "fs-scope")]
    fs_scopes: Vec<String>,
    /// Largest single upload accepted, in bytes. 0 is unlimited.
    #[arg(long)]
    max_upload_bytes: Option<u64>,
}

impl AccessUpdateFlags {
    /// The exec section, sent only when the caller said something about exec.
    pub fn exec_policy(&self) -> Option<common::ExecPolicy> {
        (self.is_exec_denied || self.is_exec_allowed).then_some(common::ExecPolicy {
            is_exec_allowed: !self.is_exec_denied,
        })
    }

    /// The fs section, sent only when the caller said something about files.
    /// One fs flag settles all four fields, because the node replaces the
    /// section whole.
    pub fn fs_policy(&self) -> Option<common::FsPolicy> {
        let stated = self.is_upload_denied
            || self.is_upload_allowed
            || self.is_download_denied
            || self.is_download_allowed
            || !self.fs_scopes.is_empty()
            || self.max_upload_bytes.is_some();
        stated.then(|| common::FsPolicy {
            is_upload_allowed: !self.is_upload_denied,
            is_download_allowed: !self.is_download_denied,
            path_scopes: self.fs_scopes.clone(),
            max_upload_bytes: self.max_upload_bytes.unwrap_or(0),
        })
    }
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Issue a token and print it with the endpoint it works at.
    Issue {
        id: String,
        /// What it may do: exec, files:read, files:write, display:view or
        /// display:control. Repeatable; the first three when left out.
        #[arg(long = "op")]
        ops: Vec<String>,
        /// Guest user every exec under it runs as, and every file transfer.
        #[arg(long)]
        user: Option<String>,
        /// Seconds it lasts, at most 3600. Five minutes when left out.
        #[arg(long, default_value_t = 0)]
        ttl: u32,
    },
    /// Refuse every token issued for a sandbox so far, and end the sessions
    /// they opened.
    Revoke { id: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Absent means allowed on the wire, so a create that restricted nothing
    /// must leave both sections unset rather than sending a permissive one.
    #[test]
    fn access_sections_are_sent_only_when_something_was_restricted() {
        let open = AccessFlags {
            is_exec_denied: false,
            is_upload_denied: false,
            is_download_denied: false,
            fs_scopes: vec![],
            max_upload_bytes: 0,
        };
        assert!(open.exec_policy().is_none());
        assert!(open.fs_policy().is_none());

        let scoped = AccessFlags {
            is_exec_denied: true,
            is_download_denied: true,
            fs_scopes: vec!["/work".into()],
            max_upload_bytes: 4096,
            ..open
        };
        assert!(!scoped.exec_policy().unwrap().is_exec_allowed);
        let fs = scoped.fs_policy().unwrap();
        assert!(fs.is_upload_allowed);
        assert!(!fs.is_download_allowed);
        assert_eq!(fs.path_scopes, vec!["/work".to_string()]);
        assert_eq!(fs.max_upload_bytes, 4096);

        // An exec restriction on its own leaves the fs section absent.
        let no_exec = AccessFlags {
            is_exec_denied: true,
            is_upload_denied: false,
            is_download_denied: false,
            fs_scopes: vec![],
            max_upload_bytes: 0,
        };
        assert!(no_exec.fs_policy().is_none());
    }

    /// On an update, silence about a section means "leave it", so a section is
    /// sent only when the caller spelled one of its flags either way.
    #[test]
    fn an_update_sends_only_the_sections_the_caller_named() {
        fn quiet() -> AccessUpdateFlags {
            AccessUpdateFlags {
                is_exec_denied: false,
                is_exec_allowed: false,
                is_upload_denied: false,
                is_upload_allowed: false,
                is_download_denied: false,
                is_download_allowed: false,
                fs_scopes: vec![],
                max_upload_bytes: None,
            }
        }
        assert!(quiet().exec_policy().is_none());
        assert!(quiet().fs_policy().is_none());

        // Tightening files says nothing about exec, which is the case the
        // node must not read as "allow everything".
        let files = AccessUpdateFlags {
            is_upload_denied: true,
            fs_scopes: vec!["/work".into()],
            ..quiet()
        };
        assert!(files.exec_policy().is_none());
        let fs = files.fs_policy().unwrap();
        assert!(!fs.is_upload_allowed);
        assert!(fs.is_download_allowed);
        assert_eq!(fs.path_scopes, vec!["/work".to_string()]);

        // Both spellings of an exec allowance produce a section; they differ
        // only in what it says.
        let denied = AccessUpdateFlags {
            is_exec_denied: true,
            ..quiet()
        };
        assert!(!denied.exec_policy().unwrap().is_exec_allowed);
        let allowed = AccessUpdateFlags {
            is_exec_allowed: true,
            ..quiet()
        };
        assert!(allowed.exec_policy().unwrap().is_exec_allowed);
        assert!(allowed.fs_policy().is_none());

        // A cap of 0 is "unlimited", and is distinguishable from not saying so.
        let uncapped = AccessUpdateFlags {
            max_upload_bytes: Some(0),
            ..quiet()
        };
        assert_eq!(uncapped.fs_policy().unwrap().max_upload_bytes, 0);
    }
}
