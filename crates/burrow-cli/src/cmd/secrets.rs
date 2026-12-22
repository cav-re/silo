use burrow_proto::api::v1 as api;
use clap::Subcommand;

use crate::client::Client;

pub async fn run(mut client: Client, command: SecretCommand) -> anyhow::Result<()> {
    match command {
        SecretCommand::Set {
            name,
            value,
            allowed_sandboxes,
            allowed_tags,
            is_product_key,
            is_registry_credential,
            lessee,
        } => {
            let value = match value {
                Some(value) => value,
                None => read_stdin_line()?,
            };
            client
                .set_secret(api::SetSecretRequest {
                    name: name.clone(),
                    value,
                    allowed_sandboxes,
                    allowed_tags,
                    is_product_key,
                    is_registry_credential,
                    lessee: lessee.unwrap_or_default(),
                })
                .await?;
            println!("stored {name}");
        }
        SecretCommand::SetRegistry {
            name,
            registry,
            username,
            is_password_stdin: _,
            lessee,
        } => {
            let password = read_stdin_line()?;
            let value = serde_json::json!({
                "registry": registry,
                "username": username,
                "password": password,
            });
            client
                .set_secret(api::SetSecretRequest {
                    name: name.clone(),
                    value: value.to_string(),
                    is_registry_credential: true,
                    lessee: lessee.unwrap_or_default(),
                    ..Default::default()
                })
                .await?;
            println!("stored {name} for {registry}");
        }
        SecretCommand::Ls => {
            let listed = client
                .list_secrets(api::ListSecretsRequest {})
                .await?
                .into_inner();
            for secret in listed.secrets {
                let scope: Vec<String> =
                    secret
                        .allowed_sandboxes
                        .iter()
                        .map(|entry| format!("sandbox={entry}"))
                        .chain(
                            secret
                                .allowed_tags
                                .iter()
                                .map(|entry| format!("tag:{entry}")),
                        )
                        .chain(secret.is_product_key.then(|| "product-key".to_string()))
                        .chain(secret.is_registry_credential.then(
                            || match secret.lessee.as_str() {
                                "" => "registry".to_string(),
                                lessee => format!("registry,lessee={lessee}"),
                            },
                        ))
                        .collect();
                if scope.is_empty() {
                    println!("{}", secret.name);
                } else {
                    println!("{}\t{}", secret.name, scope.join(","));
                }
            }
        }
        SecretCommand::Rm { name } => {
            client
                .delete_secret(api::DeleteSecretRequest { name: name.clone() })
                .await?;
            println!("deleted {name}");
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum SecretCommand {
    /// Store a secret. The value is read from --value, else from stdin.
    Set {
        /// Lowercase kebab-case, the `service` a kit credential names.
        name: String,
        #[arg(long)]
        value: Option<String>,
        /// Only this sandbox, by id or name, may use the secret. Repeatable;
        /// with no --allow-sandbox or --allow-tag, every sandbox may.
        #[arg(long = "allow-sandbox")]
        allowed_sandboxes: Vec<String>,
        /// Only sandboxes carrying this tag, as key=value, may use the secret.
        /// Repeatable.
        #[arg(long = "allow-tag")]
        allowed_tags: Vec<String>,
        /// The secret is a Windows product key, which `create
        /// --product-key-secret` may hand to a guest: anyone who can create a
        /// sandbox it is scoped to can read it there.
        #[arg(long = "product-key")]
        is_product_key: bool,
        /// The value is a registry credential, as JSON: a Docker config with
        /// one `auths` entry, or `{"registry": .., "username": ..,
        /// "password": ..}`. Only builds of --lessee may use it.
        #[arg(long = "registry", conflicts_with_all = ["allowed_sandboxes", "allowed_tags", "is_product_key"])]
        is_registry_credential: bool,
        /// With --registry: the lessee whose builds may use the credential.
        /// Omitted, only builds with no lessee may.
        #[arg(long, requires = "is_registry_credential")]
        lessee: Option<String>,
    },
    /// Store a registry's username and password or token for builds to pull
    /// with. The password is read from stdin.
    SetRegistry {
        /// Lowercase kebab-case, the name a build's --registry-secret gives.
        name: String,
        /// The registry host, e.g. `ghcr.io` or `registry.example.com:5000`.
        #[arg(long)]
        registry: String,
        /// The account to sign in as.
        #[arg(long)]
        username: String,
        /// Read the password or token from stdin.
        #[arg(long = "password-stdin", required = true)]
        is_password_stdin: bool,
        /// The lessee whose builds may use the credential. Omitted, only
        /// builds with no lessee may.
        #[arg(long)]
        lessee: Option<String>,
    },
    /// List secret names and their scopes. Values are never shown.
    #[command(visible_alias = "list")]
    Ls,
    /// Delete a secret.
    #[command(visible_alias = "remove")]
    Rm { name: String },
}

/// One line from stdin, without its line ending.
fn read_stdin_line() -> anyhow::Result<String> {
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}
