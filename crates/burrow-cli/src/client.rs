use burrow_proto::api::v1 as api;
use burrow_proto::api::v1::burrow_client::BurrowClient;
use burrow_proto::common::v1 as common;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};

pub type Client = BurrowClient<
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, BearerAuth>,
>;

pub type AccessClient = api::access_client::AccessClient<
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, BearerAuth>,
>;

/// Where a sandbox's exec, attach and file calls go: the node that holds it,
/// called with a token the orchestrator issues, or the orchestrator, which
/// relays them. Both serve the same calls.
pub enum Passage {
    Direct(AccessClient, Box<Renewal>),
    Relay(Client),
}

impl Passage {
    pub async fn exec(
        &mut self,
        input: impl Stream<Item = api::ExecInput> + Send + 'static,
    ) -> Result<tonic::Response<tonic::Streaming<api::ExecOutput>>, tonic::Status> {
        match self {
            Self::Direct(client, renewal) => {
                let renewals = renewal.as_ref().clone().stream(|renew| api::ExecInput {
                    input: Some(api::exec_input::Input::Renew(renew)),
                });
                client.exec(input.merge(renewals)).await
            }
            Self::Relay(client) => client.exec(input).await,
        }
    }

    pub async fn attach(
        &mut self,
        input: impl Stream<Item = api::AttachInput> + Send + 'static,
    ) -> Result<tonic::Response<tonic::Streaming<api::ExecOutput>>, tonic::Status> {
        match self {
            Self::Direct(client, renewal) => {
                let renewals = renewal.as_ref().clone().stream(|renew| api::AttachInput {
                    input: Some(api::attach_input::Input::Renew(renew)),
                });
                client.attach(input.merge(renewals)).await
            }
            Self::Relay(client) => client.attach(input).await,
        }
    }

    pub async fn fs(
        &mut self,
        req: api::FsRequest,
    ) -> Result<tonic::Response<api::FsResponse>, tonic::Status> {
        match self {
            Self::Direct(client, _) => client.fs(req).await,
            Self::Relay(client) => client.fs(req).await,
        }
    }
}

/// A token is renewed this long before it expires, or halfway through its
/// life if that is sooner.
const RENEW_AHEAD_MS: i64 = 30_000;

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// How long to wait before renewing a token that expires at `expires_at_ms`.
fn renew_in(expires_at_ms: i64, now_ms: i64) -> std::time::Duration {
    let left = expires_at_ms.saturating_sub(now_ms).max(0);
    let wait = left - (left / 2).min(RENEW_AHEAD_MS);
    std::time::Duration::from_millis(wait as u64)
}

/// What keeps a direct stream open past its first token: the orchestrator,
/// asked for the same grant again, and when the token in force expires. The
/// node ends a stream whose token expires, so a long exec, attach or display
/// session sends it a fresh one first.
#[derive(Clone)]
pub struct Renewal {
    pub client: Client,
    pub request: api::IssueAccessRequest,
    pub expires_at_ms: i64,
}

impl Renewal {
    /// Fresh tokens, each made a message by `wrap` before the token in force
    /// expires, for as long as the stream they are merged into is open.
    pub fn stream<T: Send + 'static>(self, wrap: fn(api::AccessRenew) -> T) -> ReceiverStream<T> {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            let Renewal {
                mut client,
                request,
                mut expires_at_ms,
            } = self;
            loop {
                tokio::select! {
                    _ = tx.closed() => return,
                    _ = tokio::time::sleep(renew_in(expires_at_ms, now_ms())) => {}
                }
                match client.issue_access(request.clone()).await {
                    Ok(grant) => {
                        let grant = grant.into_inner();
                        expires_at_ms = grant.expires_at_unix_ms;
                        let renew = api::AccessRenew { token: grant.token };
                        if tx.send(wrap(renew)).await.is_err() {
                            return;
                        }
                    }
                    Err(_) if now_ms() < expires_at_ms => tokio::select! {
                        _ = tx.closed() => return,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                    },
                    Err(_) => return,
                }
            }
        });
        ReceiverStream::new(rx)
    }
}

/// One sandbox's calls and the reference they carry: the id a token names
/// when direct, which the node matches exactly, or what the caller gave the
/// orchestrator, which resolves names.
pub struct Route {
    pub client: Passage,
    pub sandbox_id: String,
}

/// `--insecure`, which governs the node a token goes to as much as the
/// orchestrator, set once from the command line.
pub static INSECURE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether `--route orchestrator` was asked for, set once like `INSECURE`.
pub static RELAYED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

pub async fn route(client: &Client, sandbox: &str) -> anyhow::Result<Route> {
    route_granted(client, sandbox, None).await
}

/// [`route`], on `grant` when a create returned one rather than on a token
/// asked for now.
pub async fn route_granted(
    client: &Client,
    sandbox: &str,
    grant: Option<common::AccessGrant>,
) -> anyhow::Result<Route> {
    if *RELAYED.get().unwrap_or(&false) {
        return Ok(Route {
            client: Passage::Relay(client.clone()),
            sandbox_id: sandbox.to_string(),
        });
    }
    let direct = match grant {
        Some(grant) => {
            let request = api::IssueAccessRequest {
                sandbox_id: grant.sandbox_id.clone(),
                ..Default::default()
            };
            granted(client, request, grant).await?
        }
        None => direct(client, sandbox, &[]).await?,
    };
    Ok(Route {
        client: Passage::Direct(direct.access, Box::new(direct.renewal)),
        sandbox_id: direct.sandbox_id,
    })
}

/// A create that will exec asks for its sandbox's first token with it, one
/// round trip fewer before the command runs.
pub fn issuing_access(mut request: api::CreateSandboxRequest) -> api::CreateSandboxRequest {
    request.is_access_issued = !*RELAYED.get().unwrap_or(&false);
    request
}

/// A client of the node that holds a sandbox, the sandbox's id there, and
/// what renews the client's token.
pub struct Direct {
    pub access: AccessClient,
    pub sandbox_id: String,
    renewal: Renewal,
}

/// A client of the node that holds `sandbox`, on a token for `ops`.
pub async fn direct(client: &Client, sandbox: &str, ops: &[&str]) -> anyhow::Result<Direct> {
    let request = api::IssueAccessRequest {
        sandbox_id: sandbox.to_string(),
        ops: ops.iter().map(|op| op.to_string()).collect(),
        ..Default::default()
    };
    let grant = client
        .clone()
        .issue_access(request.clone())
        .await?
        .into_inner();
    granted(client, request, grant).await
}

/// A client of the node `grant` names, on its token, renewed by asking
/// `client` for `request` again.
async fn granted(
    client: &Client,
    request: api::IssueAccessRequest,
    grant: common::AccessGrant,
) -> anyhow::Result<Direct> {
    let channel = connect(&grant.endpoint, *INSECURE.get().unwrap_or(&false)).await?;
    let access =
        api::access_client::AccessClient::with_interceptor(channel, BearerAuth(Some(grant.token)))
            .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES);
    Ok(Direct {
        access,
        sandbox_id: grant.sandbox_id,
        renewal: Renewal {
            client: client.clone(),
            request,
            expires_at_ms: grant.expires_at_unix_ms,
        },
    })
}

/// One W3C trace context for every call this invocation makes, so the
/// orchestrator's and nodes' spans for a command join one trace.
static TRACEPARENT: std::sync::LazyLock<tonic::metadata::MetadataValue<tonic::metadata::Ascii>> =
    std::sync::LazyLock::new(|| {
        let span = uuid::Uuid::new_v4().simple().to_string();
        format!("00-{}-{}-01", uuid::Uuid::new_v4().simple(), &span[..16])
            .parse()
            .expect("a traceparent is ASCII")
    });

/// Attaches the bearer token, when one is configured, and the trace context.
#[derive(Clone)]
pub struct BearerAuth(pub Option<String>);

impl tonic::service::Interceptor for BearerAuth {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut()
            .insert("traceparent", TRACEPARENT.clone());
        if let Some(token) = &self.0 {
            let value = format!("Bearer {token}")
                .parse()
                .map_err(|_| tonic::Status::internal("malformed token"))?;
            req.metadata_mut().insert("authorization", value);
        }
        Ok(req)
    }
}

/// Loads the bearer token from `--api-key` or `--api-key-file`.
///
/// The file is read the way the daemons read theirs: the first non-blank,
/// non-`#` line, so a token file can be annotated. A file that cannot be read
/// is an error, not a silent fall back to calling unauthenticated.
pub fn load_api_key(
    inline: Option<&str>,
    path: Option<&std::path::Path>,
) -> anyhow::Result<Option<String>> {
    if let Some(value) = inline {
        return Ok(Some(value.to_string()));
    }
    let Some(path) = path else {
        return Ok(None);
    };
    let contents = std::fs::read_to_string(path)
        .map_err(|err| anyhow::anyhow!("cannot read --api-key-file {}: {err}", path.display()))?;
    let token = contents
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("--api-key-file {} holds no token", path.display()))?;
    Ok(Some(token))
}

/// Builds the channel to the orchestrator, refusing to leak the api key.
///
/// `https://` gets TLS against the platform's CA store. Plaintext is allowed
/// only to this machine, where there is no network to eavesdrop on; anywhere
/// else it needs `--insecure`, because the bearer token goes out in a header
/// on every call. An endpoint with no scheme counts as plaintext, which is
/// what tonic makes of it.
pub async fn connect(endpoint: &str, insecure: bool) -> anyhow::Result<tonic::transport::Channel> {
    let uri: tonic::transport::Uri = endpoint
        .parse()
        .map_err(|err| anyhow::anyhow!("{endpoint} is not a URL: {err}"))?;
    let mut builder = tonic::transport::Endpoint::from(uri.clone());

    if uri.scheme_str() == Some("https") {
        builder = builder.tls_config(
            tonic::transport::ClientTlsConfig::new()
                .with_native_roots()
                .with_enabled_roots(),
        )?;
    } else if !insecure && !is_loopback(uri.host().unwrap_or_default()) {
        anyhow::bail!(
            "refusing to send a bearer token in plaintext to {}: use https://, or pass \
             --insecure if the endpoint is reached over a network you trust",
            uri.host().unwrap_or(endpoint)
        );
    }

    Ok(builder.connect().await?)
}

/// Whether a host names this machine, where plaintext has no network to cross.
fn is_loopback(host: &str) -> bool {
    // A URL's v6 literal keeps its brackets; the address inside is what parses.
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|addr| addr.is_loopback())
}

#[cfg(test)]
mod tests {
    /// A token is renewed 30 s before it expires, or halfway through a
    /// shorter life, and at once when it is already due.
    #[test]
    fn a_token_is_renewed_before_it_expires() {
        use std::time::Duration;
        assert_eq!(super::renew_in(300_000, 0), Duration::from_secs(270));
        assert_eq!(super::renew_in(20_000, 0), Duration::from_secs(10));
        assert_eq!(super::renew_in(1_000, 2_000), Duration::ZERO);
    }

    #[test]
    fn every_call_carries_one_sampled_w3c_traceparent() {
        use tonic::service::Interceptor as _;
        let traceparent = |token: Option<&str>| {
            super::BearerAuth(token.map(String::from))
                .call(tonic::Request::new(()))
                .unwrap()
                .metadata()
                .get("traceparent")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        let first = traceparent(None);
        let parts: Vec<&str> = first.split('-').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!((parts[0], parts[3]), ("00", "01"));
        assert_eq!((parts[1].len(), parts[2].len()), (32, 16));
        assert!(
            parts[1..3]
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
        );
        assert_eq!(traceparent(Some("token")), first);
    }

    /// The api key travels in a header on every call, so plaintext to anywhere
    /// but this machine has to be asked for explicitly.
    #[test]
    fn only_this_machine_is_plaintext_by_default() {
        let loopback = super::is_loopback;
        assert!(loopback("127.9.9.9"));
        assert!(loopback("LocalHost"));
        // A URL keeps a v6 literal's brackets.
        assert!(loopback("[::1]"));

        assert!(!loopback("10.0.0.5"));
        assert!(!loopback("burrow.example.com"));
        assert!(!loopback(""));
    }

    /// Mirrors the daemons' token files, comments and all.
    #[test]
    fn a_token_file_yields_its_first_real_line() {
        let dir = std::env::temp_dir().join(format!("burrow-cli-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, "# rotated 2026-01-01\n\n  secret-token  \nolder\n").unwrap();

        assert_eq!(
            super::load_api_key(None, Some(&path)).unwrap(),
            Some("secret-token".to_string())
        );
        // --api-key wins, so a flag can override an environment-set file.
        assert_eq!(
            super::load_api_key(Some("inline"), Some(&path)).unwrap(),
            Some("inline".to_string())
        );
        assert_eq!(super::load_api_key(None, None).unwrap(), None);

        // A file that is there but holds nothing usable is an error, not a
        // silent fall back to calling unauthenticated.
        std::fs::write(&path, "# nothing but a comment\n").unwrap();
        assert!(super::load_api_key(None, Some(&path)).is_err());
        assert!(super::load_api_key(None, Some(&dir.join("absent"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
