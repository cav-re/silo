//! Tokens the orchestrator presents on a call to a node's API.
//!
//! Each node has a call key of its own, derived from the credential it was
//! issued ([`crate::nodecred::call_key`]), which never goes over the wire.
//! The orchestrator signs each call with the key of the node it goes to,
//! HMAC-SHA256 over that node's id, an expiry minutes out and the gRPC method
//! called, so a node holds no key that another node accepts, a token minted
//! for one method is refused by every other, and a token taken from one call
//! stops working soon after.
//!
//! It reads `bo2.<expiry ms>.<node id>.<tag>`, the tag base64url. The method
//! is signed but not carried: the node supplies the one it is serving.

use std::task::{Context, Poll};

use base64::Engine as _;
use ring::hmac;
use tower::{Layer, Service};

const PREFIX: &str = "bo2.";
pub const TTL_MS: i64 = 5 * 60 * 1000;
/// Node clocks are not the orchestrator's, so expiry is judged this loosely.
const SKEW_MS: i64 = 30 * 1000;

#[derive(Clone)]
pub struct Key(hmac::Key);

impl Key {
    pub fn new(secret: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("not a node call token")]
    Malformed,
    #[error("the token's signature does not verify")]
    Signature,
    #[error("the token is for node {0}")]
    OtherNode(String),
    #[error("the token expired")]
    Expired,
}

/// What is signed: the token's claims and the method it is for.
fn signed(claims: &str, method: &str) -> Vec<u8> {
    format!("{claims}\n{method}").into_bytes()
}

/// A token for one call of `method` (`/package.Service/Method`) to
/// `node_id`.
pub fn mint(key: &Key, node_id: &str, method: &str, now_ms: i64) -> String {
    let claims = format!("{PREFIX}{}.{node_id}", now_ms + TTL_MS);
    let tag = hmac::sign(&key.0, &signed(&claims, method));
    format!(
        "{claims}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
    )
}

/// Accepts `token` when one of `keys` signed it for `node_id` and `method`
/// and it has not expired.
pub fn verify(
    keys: &[Key],
    node_id: &str,
    method: &str,
    token: &str,
    now_ms: i64,
) -> Result<(), Refused> {
    let (claims, tag) = token.rsplit_once('.').ok_or(Refused::Malformed)?;
    let (expiry, named) = claims
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .ok_or(Refused::Malformed)?;
    let expiry: i64 = expiry.parse().map_err(|_| Refused::Malformed)?;
    let tag = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(tag)
        .map_err(|_| Refused::Malformed)?;
    if !keys
        .iter()
        .any(|key| hmac::verify(&key.0, &signed(claims, method), &tag).is_ok())
    {
        return Err(Refused::Signature);
    }
    if named != node_id {
        return Err(Refused::OtherNode(named.to_string()));
    }
    if now_ms > expiry + SKEW_MS {
        return Err(Refused::Expired);
    }
    Ok(())
}

/// The gRPC method a request calls, as its path: `/package.Service/Method`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalledMethod(pub String);

/// Records each request's [`CalledMethod`] in its extensions, where a tonic
/// interceptor, which never sees the URI, can read it.
#[derive(Debug, Clone, Copy, Default)]
pub struct CalledMethodLayer;

impl<S> Layer<S> for CalledMethodLayer {
    type Service = CalledMethodService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CalledMethodService { inner }
    }
}

#[derive(Debug, Clone)]
pub struct CalledMethodService<S> {
    inner: S,
}

impl<S, B> Service<http::Request<B>> for CalledMethodService<S>
where
    S: Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        let method = CalledMethod(request.uri().path().to_string());
        request.extensions_mut().insert(method);
        self.inner.call(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const M: &str = "/burrow.node.v1.NodeService/GetSandbox";

    fn keys() -> Vec<Key> {
        vec![Key::new(b"node-token")]
    }

    #[test]
    fn a_token_is_accepted_by_its_node() {
        let token = mint(&Key::new(b"node-token"), "node_a.b", M, NOW);
        assert_eq!(verify(&keys(), "node_a.b", M, &token, NOW), Ok(()));
        assert_eq!(verify(&keys(), "node_a.b", M, &token, NOW + TTL_MS), Ok(()));
    }

    #[test]
    fn any_configured_key_verifies_so_keys_can_be_rotated() {
        let token = mint(&Key::new(b"new"), "node_a", M, NOW);
        let keys = [Key::new(b"old"), Key::new(b"new")];
        assert_eq!(verify(&keys, "node_a", M, &token, NOW), Ok(()));
    }

    #[test]
    fn another_node_refuses_it() {
        let token = mint(&Key::new(b"node-token"), "node_a", M, NOW);
        assert_eq!(
            verify(&keys(), "node_b", M, &token, NOW),
            Err(Refused::OtherNode("node_a".into()))
        );
    }

    /// What node A holds signs nothing node B accepts, even a token that
    /// names B.
    #[test]
    fn a_nodes_own_key_cannot_call_another_node() {
        let a = Key::new(&crate::nodecred::call_key("secret-a"));
        let b = [Key::new(&crate::nodecred::call_key("secret-b"))];
        for named in ["node_a", "node_b"] {
            let token = mint(&a, named, M, NOW);
            assert_eq!(
                verify(&b, "node_b", M, &token, NOW),
                Err(Refused::Signature)
            );
        }
    }

    /// A token minted for one method is refused by every other, so one taken
    /// from a harmless call cannot be replayed against a destructive one.
    #[test]
    fn a_token_is_bound_to_its_method() {
        let token = mint(&Key::new(b"node-token"), "node_a", M, NOW);
        assert_eq!(
            verify(
                &keys(),
                "node_a",
                "/burrow.node.v1.NodeService/DestroySandbox",
                &token,
                NOW
            ),
            Err(Refused::Signature)
        );
    }

    #[tokio::test]
    async fn the_layer_records_the_called_method() {
        use tower::ServiceExt as _;
        let service =
            CalledMethodLayer.layer(tower::service_fn(|request: http::Request<()>| async move {
                Ok::<_, std::convert::Infallible>(
                    request.extensions().get::<CalledMethod>().cloned(),
                )
            }));
        let request = http::Request::builder()
            .uri("http://node:7071/burrow.node.v1.NodeService/GetSandbox?x=1")
            .body(())
            .unwrap();
        let seen = service.oneshot(request).await.unwrap();
        assert_eq!(seen, Some(CalledMethod(M.to_string())));
    }

    #[test]
    fn an_expired_token_is_refused_past_the_skew() {
        let token = mint(&Key::new(b"node-token"), "node_a", M, NOW);
        let expiry = NOW + TTL_MS;
        assert_eq!(
            verify(&keys(), "node_a", M, &token, expiry + SKEW_MS),
            Ok(())
        );
        assert_eq!(
            verify(&keys(), "node_a", M, &token, expiry + SKEW_MS + 1),
            Err(Refused::Expired)
        );
    }

    #[test]
    fn a_tampered_token_is_refused() {
        let token = mint(&Key::new(b"node-token"), "node_a", M, NOW);
        let retargeted = token.replacen("node_a", "node_b", 1);
        assert_eq!(
            verify(&keys(), "node_b", M, &retargeted, NOW),
            Err(Refused::Signature)
        );
        let extended = token.replacen(&(NOW + TTL_MS).to_string(), &(NOW * 2).to_string(), 1);
        assert_eq!(
            verify(&keys(), "node_a", M, &extended, NOW),
            Err(Refused::Signature)
        );
        let (claims, _) = token.rsplit_once('.').unwrap();
        let forged = format!("{claims}.AAAA");
        assert_eq!(
            verify(&keys(), "node_a", M, &forged, NOW),
            Err(Refused::Signature)
        );
    }

    #[test]
    fn another_key_or_garbage_is_refused() {
        let token = mint(&Key::new(b"other"), "node_a", M, NOW);
        assert_eq!(
            verify(&keys(), "node_a", M, &token, NOW),
            Err(Refused::Signature)
        );
        assert_eq!(
            verify(&keys(), "node_a", M, "node-token", NOW),
            Err(Refused::Malformed)
        );
        assert_eq!(
            verify(&keys(), "node_a", M, "bo2.soon.node_a.AAAA", NOW),
            Err(Refused::Malformed)
        );
    }
}
