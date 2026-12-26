//! The node's own edge router: serves `<port>-<sandbox-id>.<domain>` for the
//! sandboxes this node holds, and nothing else.
//!
//! This is the only edge. Routing published-port traffic through the control
//! plane would make it a bandwidth bottleneck and a single point of failure for
//! traffic that is not control traffic.
//!
//! Sandboxes are node-pinned, so a node-scoped hostname stays correct for a
//! sandbox's whole life and a client that resolves it lands where the sandbox
//! already is. That is what makes this listener possible at all: there is no
//! registry lookup and no second hop, and a request for
//! a sandbox this node does not hold is a 404. A node serving no edge has no
//! hostname routing, and its published ports are reachable at the node address
//! alone.
//!
//! A connection carries one request, because the hostname in that request is
//! what chose the sandbox, and every response tells the client to close it;
//! see [`relay`].
//!
//! Reading the head, validating it and rewriting it so a guest sees the real
//! client belong to [`burrow_common::edge`], whose tests check that faithfulness.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use burrow_common::edge::{
    BODY_TIMEOUT, Cidr, Exchange, IDLE_TIMEOUT, RESPONSE_HEAD_TIMEOUT, Routed, Target,
    close_response_head, read_response_head, respond, route,
};
use burrow_proto::common::v1 as common;

use crate::sandbox::SandboxManager;

pub struct NodeEdge {
    pub sandboxes: SandboxManager,
    /// Suffix stripped from `Host` before parsing, e.g. `.node-a.example.com`.
    /// A node's own, not the orchestrator's: the record has to resolve to this
    /// node, so the name has to be one this node alone answers for.
    pub domain: String,
    /// Peers whose forwarding headers are believed. Empty trusts nothing, which
    /// is the only safe default: anything else has to be an operator saying
    /// that this edge is unreachable except through those addresses.
    pub trusted_proxies: Vec<Cidr>,
    pub connections: Connections,
}

/// Connections the edge relays at once, in all and to one sandbox. A guest
/// that answers slowly holds each one until the idle timeout, so without
/// these its clients could hold the node's sockets and memory without end.
const MAX_CONNECTIONS: usize = 4096;
const MAX_SANDBOX_CONNECTIONS: usize = 256;
/// How long a guest has to accept a forwarded connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The connections being relayed, in all and per sandbox.
#[derive(Default)]
pub struct Connections(Arc<std::sync::Mutex<(usize, std::collections::HashMap<String, usize>)>>);

/// One connection counted in [`Connections`] until it is dropped.
struct Held {
    connections: Arc<std::sync::Mutex<(usize, std::collections::HashMap<String, usize>)>>,
    sandbox: Option<String>,
}

impl Connections {
    fn take(&self) -> Option<Held> {
        let mut held = self.0.lock().unwrap();
        if held.0 >= MAX_CONNECTIONS {
            return None;
        }
        held.0 += 1;
        Some(Held {
            connections: Arc::clone(&self.0),
            sandbox: None,
        })
    }
}

impl Held {
    /// Counts the connection against `sandbox` too, unless it is at its
    /// limit.
    fn to(&mut self, sandbox: &str) -> bool {
        let mut held = self.connections.lock().unwrap();
        let count = held.1.entry(sandbox.to_string()).or_default();
        if *count >= MAX_SANDBOX_CONNECTIONS {
            return false;
        }
        *count += 1;
        self.sandbox = Some(sandbox.to_string());
        true
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut held = self.connections.lock().unwrap();
        held.0 -= 1;
        if let Some(sandbox) = &self.sandbox
            && let Some(count) = held.1.get_mut(sandbox)
        {
            *count -= 1;
            if *count == 0 {
                held.1.remove(sandbox);
            }
        }
    }
}

impl NodeEdge {
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    tracing::warn!(%err, "node edge accept failed");
                    continue;
                }
            };
            let Some(held) = self.connections.take() else {
                tracing::debug!(%peer, "node edge at its connection limit");
                continue;
            };
            let edge = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(err) = edge.handle(stream, peer.ip(), held).await {
                    tracing::debug!(%err, "node edge connection ended");
                }
            });
        }
    }

    async fn handle(
        &self,
        mut client: TcpStream,
        peer: std::net::IpAddr,
        mut held: Held,
    ) -> std::io::Result<()> {
        // Routed before the sandbox is looked up, so a head that cannot be
        // forwarded does not first wake a suspended sandbox.
        let forward = match route(&mut client, peer, &self.domain, &self.trusted_proxies).await? {
            Routed::Forward(forward) => forward,
            Routed::Refused { status, message } => {
                return respond(&mut client, status, message).await;
            }
        };

        if !held.to(&forward.target.sandbox_id) {
            return respond(
                &mut client,
                503,
                "the sandbox has as many connections open as it may",
            )
            .await;
        }
        let guest = match self.resolve(&forward.target).await {
            Ok(guest) => guest,
            Err(Refusal { status, message }) => {
                return respond(&mut client, status, &message).await;
            }
        };

        let mut upstream =
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(guest)).await {
                Ok(connected) => connected?,
                Err(_) => {
                    return respond(
                        &mut client,
                        504,
                        "the sandbox did not accept the connection",
                    )
                    .await;
                }
            };
        upstream.write_all(&forward.head).await?;

        tracing::debug!(
            sandbox = forward.target.sandbox_id,
            %guest,
            "node edge forwarded a connection"
        );
        relay(
            &mut client,
            &mut upstream,
            &forward.exchange,
            &Timeouts::default(),
        )
        .await
    }

    /// The guest address to splice into, resuming a suspended sandbox first.
    async fn resolve(&self, target: &Target) -> Result<SocketAddr, Refusal> {
        // A sandbox this node does not hold is a 404 and stops here: the
        // hostname named this node, and this node is where it would be.
        let sandbox = self
            .sandboxes
            .get(&target.sandbox_id)
            .await
            .map_err(|_| Refusal::new(404, format!("no sandbox {} here", target.sandbox_id)))?;

        // The edge is documented as serving "a published guest port", not any
        // port the caller cares to name: a sandbox id is not a secret (it
        // appears in URLs, logs, API responses), so treating every guest port
        // as reachable this way would make "publish a port" decorative rather
        // than a boundary. Checked before the sandbox is woken, so naming an
        // unpublished port cannot be used to wake a parked tenant either.
        let ports = self.sandboxes.list_ports(&target.sandbox_id).await;
        if !is_port_published(&ports, target.port) {
            return Err(Refusal::new(
                404,
                format!(
                    "sandbox {} has no published port {}",
                    target.sandbox_id, target.port
                ),
            ));
        }

        if sandbox.record().state == common::SandboxState::Suspended as i32 {
            // Traffic for a parked sandbox is a request to wake it. Without
            // this, idle suspension would silently break every published port.
            tracing::info!(
                sandbox = sandbox.id(),
                "resuming a suspended sandbox for inbound traffic"
            );
            self.sandboxes
                .resume(&target.sandbox_id)
                .await
                .map_err(|err| {
                    Refusal::new(
                        502,
                        format!("could not resume {}: {}", target.sandbox_id, err.message()),
                    )
                })?;
        }

        // Traffic is use: a sandbox serving requests must not be reclaimed as
        // idle underneath the person using it.
        sandbox.touch();
        Ok(SocketAddr::from((sandbox.lease.guest_ip, target.port)))
    }
}

/// How long each part of a forwarded exchange may take.
struct Timeouts {
    response_head: Duration,
    idle: Duration,
    body: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            response_head: RESPONSE_HEAD_TIMEOUT,
            idle: IDLE_TIMEOUT,
            body: BODY_TIMEOUT,
        }
    }
}

/// Relays one request and its answer, and nothing else.
///
/// A connection is routed by the hostname in its first request, so a second
/// request on the same connection would reach the sandbox the first one chose,
/// whatever hostname it carried. A reverse proxy in front pools connections per
/// upstream, so that second request is routinely another tenant's.
///
/// Three things keep it to one. The head carries `Connection: close`, so the
/// guest ends the connection after answering, and that close is what ends the
/// copy of the response. The response head carries `Connection: close` whatever
/// the guest wrote, so the proxy in front does not reuse the connection. And
/// the client is read only as far as its own request body, so bytes pipelined
/// behind it are never delivered to a guest at all.
///
/// An upgrade is the exception, because a `101` is one request that never ends.
/// Only the guest can say whether it is one, and that answer cannot be read once
/// a blind copy is draining the same socket, so it is read here first.
///
/// The response head, the request body and any silence in both directions are
/// each bounded, so neither side can hold the connection open indefinitely.
async fn relay<C, U>(
    client: &mut C,
    upstream: &mut U,
    exchange: &Exchange,
    timeouts: &Timeouts,
) -> std::io::Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let activity = Activity::new();

    if exchange.is_upgrade_requested {
        let (head, status) = read_response_head(&mut upstream_read, timeouts.response_head).await?;
        if status != 101 {
            // Not an upgrade after all, so the connection is still a sequence
            // of requests and this one has had its answer. The write half is
            // closed so the guest finishes and lets go, since it was not told
            // to close; nothing further from the client goes upstream.
            client_write.write_all(&close_response_head(&head)).await?;
            let _ = upstream_write.shutdown().await;
            copy_watched(
                &mut upstream_read,
                &mut client_write,
                &activity,
                timeouts.idle,
            )
            .await?;
            let _ = client_write.shutdown().await;
            return Ok(());
        }
        client_write.write_all(&head).await?;
        let upward = async {
            let moved =
                copy_watched(client_read, &mut upstream_write, &activity, timeouts.idle).await;
            // The client half of a tunnel has ended, which the guest is
            // entitled to see.
            let _ = upstream_write.shutdown().await;
            moved
        };
        let downward = async {
            let moved = copy_watched(
                &mut upstream_read,
                &mut client_write,
                &activity,
                timeouts.idle,
            )
            .await;
            let _ = client_write.shutdown().await;
            moved
        };
        return tokio::try_join!(upward, downward).map(|_| ());
    }

    // Anything past an ordinary request's body is a second request, and this
    // connection belongs to the sandbox the first one named. A guest that reads
    // EOF before it has answered is entitled to abandon the request, so the
    // upstream write half is left open.
    let mut request = tokio::io::AsyncReadExt::take(client_read, exchange.body);
    let upward = async {
        tokio::time::timeout(
            timeouts.body,
            copy_watched(&mut request, &mut upstream_write, &activity, timeouts.idle),
        )
        .await
        .map_err(|_| timed_out("request body"))?
    };
    let downward = async {
        let (head, _) = read_response_head(&mut upstream_read, timeouts.response_head).await?;
        client_write.write_all(&close_response_head(&head)).await?;
        activity.touch();
        copy_watched(
            &mut upstream_read,
            &mut client_write,
            &activity,
            timeouts.idle,
        )
        .await?;
        let _ = client_write.shutdown().await;
        Ok(())
    };
    tokio::try_join!(upward, downward).map(|_| ())
}

fn timed_out(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{what} timed out"))
}

/// When either direction of a relay last moved a byte.
struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let now = self.start.elapsed().as_millis() as u64;
        self.last_ms.store(now, Ordering::Relaxed);
    }

    fn quiet_for(&self) -> Duration {
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }
}

/// Copies until `from` ends, failing once neither direction has moved a byte
/// for `idle`.
async fn copy_watched<R, W>(
    mut from: R,
    to: &mut W,
    activity: &Activity,
    idle: Duration,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut moved = 0u64;
    loop {
        let read = match tokio::time::timeout(idle, from.read(&mut buf)).await {
            Ok(read) => read?,
            Err(_) if activity.quiet_for() >= idle => return Err(timed_out("idle connection")),
            Err(_) => continue,
        };
        if read == 0 {
            return Ok(moved);
        }
        tokio::time::timeout(idle, to.write_all(&buf[..read]))
            .await
            .map_err(|_| timed_out("idle connection"))??;
        moved += read as u64;
        activity.touch();
    }
}

/// Whether `guest_port` is one of a sandbox's published ports.
///
/// `ports` is `(host_port, guest_port)` pairs, exactly as
/// [`crate::sandbox::SandboxManager::list_ports`] returns them.
fn is_port_published(ports: &[burrow_net::PortMap], guest_port: u16) -> bool {
    ports
        .iter()
        .any(|port| port.guest_port == guest_port && port.protocol == burrow_net::Protocol::Tcp)
}

/// An answer the edge gives instead of a guest.
struct Refusal {
    status: u16,
    message: String,
}

impl Refusal {
    fn new(status: u16, message: String) -> Self {
        Self { status, message }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_are_held_to_their_limits_and_given_back() {
        let connections = Connections::default();
        let mut held: Vec<Held> = (0..MAX_SANDBOX_CONNECTIONS)
            .map(|_| {
                let mut one = connections.take().unwrap();
                assert!(one.to("sbx-a"));
                one
            })
            .collect();
        let mut more = connections.take().unwrap();
        assert!(!more.to("sbx-a"));
        assert!(more.to("sbx-b"));
        held.push(more);
        while held.len() < MAX_CONNECTIONS {
            held.push(connections.take().unwrap());
        }
        assert!(connections.take().is_none());
        held.clear();
        let mut again = connections.take().unwrap();
        assert!(again.to("sbx-a"));
        drop(again);
        assert_eq!(connections.0.lock().unwrap().0, 0);
        assert!(connections.0.lock().unwrap().1.is_empty());
    }

    /// A node edge serving no sandboxes: enough for the answers that never
    /// reach a guest.
    async fn empty_edge(domain: &str) -> Arc<NodeEdge> {
        Arc::new(NodeEdge {
            sandboxes: crate::sandbox::tests::manager().await,
            domain: domain.into(),
            trusted_proxies: Vec::new(),
            connections: Default::default(),
        })
    }

    async fn ask(edge: Arc<NodeEdge>, host: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(edge.serve(listener));

        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        answer
    }

    fn published(
        host_port: u16,
        guest_port: u16,
        protocol: burrow_net::Protocol,
    ) -> burrow_net::PortMap {
        burrow_net::PortMap {
            host_port,
            guest_port,
            protocol,
        }
    }

    /// The edge must not treat every guest port as reachable just because
    /// the hostname names it, only a port the sandbox actually published.
    /// A UDP mapping is not one of them: the edge carries HTTP, so routing to
    /// it would splice an HTTP request into a port serving datagrams.
    #[test]
    fn only_a_published_tcp_port_is_reachable() {
        use burrow_net::Protocol;
        let ports = [
            published(20005, 8080, Protocol::Tcp),
            published(20006, 22, Protocol::Tcp),
            published(20007, 5353, Protocol::Udp),
        ];
        assert!(is_port_published(&ports, 8080));
        assert!(is_port_published(&ports, 22));
        assert!(!is_port_published(&ports, 6379));
        assert!(!is_port_published(&ports, 5353));
        assert!(!is_port_published(&[], 8080));
    }

    /// The whole point of the node edge: it answers for its own sandboxes and
    /// does not go looking for anyone else's.
    #[tokio::test]
    async fn a_sandbox_this_node_does_not_hold_is_a_404() {
        let answer = ask(
            empty_edge("node-a.local").await,
            "8000-sbx_elsewhere.node-a.local",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"), "{answer}");
        assert!(answer.contains("no sandbox sbx_elsewhere here"), "{answer}");
    }

    #[tokio::test]
    async fn a_hostname_outside_the_domain_is_a_404() {
        let answer = ask(empty_edge("node-a.local").await, "evil.example.com").await;
        assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"), "{answer}");
    }

    /// A stand-in guest: answers with `answer` once it has a head, and reports
    /// everything it was sent.
    fn guest(answer: &'static str) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<String>) {
        let (mut guest, upstream) = tokio::io::duplex(16 * 1024);
        let handle = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                match guest.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => seen.extend_from_slice(&buf[..read]),
                }
            }
            let _ = guest.write_all(answer.as_bytes()).await;
            // Anything else the edge forwards has to be waited for, or a test
            // that asserts nothing followed would pass by racing.
            let more =
                tokio::time::timeout(std::time::Duration::from_millis(200), guest.read(&mut buf))
                    .await;
            if let Ok(Ok(read)) = more {
                seen.extend_from_slice(&buf[..read]);
            }
            drop(guest);
            String::from_utf8_lossy(&seen).into_owned()
        });
        (upstream, handle)
    }

    /// Relays as [`NodeEdge::handle`] does: the head is already forwarded, and
    /// `pending` is what the client had sent behind it.
    ///
    /// Returns what the guest saw and what the client was answered.
    async fn relayed(
        head: &'static str,
        pending: &'static str,
        exchange: Exchange,
        answer: &'static str,
    ) -> (String, String) {
        let (mut upstream, guest) = guest(answer);
        let (mut caller, mut client) = tokio::io::duplex(16 * 1024);
        upstream.write_all(head.as_bytes()).await.unwrap();
        caller.write_all(pending.as_bytes()).await.unwrap();

        let relaying = tokio::spawn(async move {
            let _ = relay(&mut client, &mut upstream, &exchange, &Timeouts::default()).await;
        });
        let mut answered = Vec::new();
        caller.read_to_end(&mut answered).await.unwrap();
        // The client half of a tunnel is the test itself, and a tunnel ends
        // when both halves do.
        drop(caller);
        relaying.await.unwrap();
        (
            guest.await.unwrap(),
            String::from_utf8_lossy(&answered).into_owned(),
        )
    }

    /// The cross-tenant bug: a second request on the connection names another
    /// sandbox, and the connection was routed by the first. It must not reach
    /// the guest the first one chose.
    #[tokio::test]
    async fn a_second_request_never_reaches_the_first_sandboxs_guest() {
        let (seen, answered) = relayed(
            "GET /a HTTP/1.1\r\nHost: 8000-sbx_a.node-a.local\r\nConnection: close\r\n\r\n",
            "GET /b HTTP/1.1\r\nHost: 8000-sbx_b.node-a.local\r\n\r\n",
            Exchange {
                body: 0,
                is_upgrade_requested: false,
            },
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na",
        )
        .await;

        assert!(seen.contains("GET /a "), "{seen}");
        assert!(
            !seen.contains("sbx_b"),
            "the second request reached a guest:\n{seen}"
        );
        assert!(answered.starts_with("HTTP/1.1 200 OK\r\n"), "{answered}");
        assert!(answered.ends_with("\r\n\r\na"), "{answered}");
    }

    /// A guest that answers keep-alive must not leave the client's connection
    /// reusable: a proxy in front would send the next tenant's request down it,
    /// and this guest would be the one to answer.
    #[tokio::test]
    async fn the_response_closes_the_connection_whatever_the_guest_says() {
        let (_, answered) = relayed(
            "GET /a HTTP/1.1\r\nHost: 8000-sbx_a.node-a.local\r\nConnection: close\r\n\r\n",
            "",
            Exchange {
                body: 0,
                is_upgrade_requested: false,
            },
            "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
             Content-Length: 1\r\n\r\na",
        )
        .await;
        let head = answered
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .to_ascii_lowercase();
        assert!(head.contains("\r\nconnection: close"), "{answered}");
        assert!(!head.contains("keep-alive"), "{answered}");
        assert!(answered.ends_with("\r\n\r\na"), "{answered}");
    }

    /// A guest that answers and then holds the connection open is cut off
    /// once it goes quiet.
    #[tokio::test]
    async fn a_quiet_guest_is_cut_off() {
        let (mut guest, mut upstream) = tokio::io::duplex(16 * 1024);
        let (_caller, mut client) = tokio::io::duplex(16 * 1024);
        guest
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
        let exchange = Exchange {
            body: 0,
            is_upgrade_requested: false,
        };
        let timeouts = Timeouts {
            idle: std::time::Duration::from_millis(100),
            ..Timeouts::default()
        };
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            relay(&mut client, &mut upstream, &exchange, &timeouts),
        )
        .await
        .expect("the relay outlived its idle timeout");
        assert_eq!(ended.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        drop(guest);
    }

    /// A client that never finishes its body is cut off too.
    #[tokio::test]
    async fn a_request_body_that_never_arrives_is_cut_off() {
        let (_guest, mut upstream) = tokio::io::duplex(16 * 1024);
        let (mut caller, mut client) = tokio::io::duplex(16 * 1024);
        caller.write_all(b"hel").await.unwrap();
        let exchange = Exchange {
            body: 5,
            is_upgrade_requested: false,
        };
        let timeouts = Timeouts {
            body: std::time::Duration::from_millis(100),
            ..Timeouts::default()
        };
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            relay(&mut client, &mut upstream, &exchange, &timeouts),
        )
        .await
        .expect("the relay outlived its body timeout");
        assert_eq!(ended.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    /// An ordinary request still works, body and all, and ends when the guest
    /// closes after answering it.
    #[tokio::test]
    async fn a_request_with_a_body_is_relayed_whole() {
        let (seen, answered) = relayed(
            "POST / HTTP/1.1\r\nHost: 8000-sbx_a.node-a.local\r\n\
             Content-Length: 5\r\nConnection: close\r\n\r\n",
            "hello",
            Exchange {
                body: 5,
                is_upgrade_requested: false,
            },
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .await;

        assert!(seen.ends_with("hello"), "{seen}");
        assert!(answered.ends_with("\r\n\r\nok"), "{answered}");
    }

    /// A `101` is one request that never ends, so the tunnel keeps carrying
    /// bytes in both directions after it.
    #[tokio::test]
    async fn an_upgrade_still_tunnels_both_ways() {
        let (seen, answered) = relayed(
            "GET /ws HTTP/1.1\r\nHost: 8000-sbx_a.node-a.local\r\n\
             Upgrade: websocket\r\nConnection: upgrade\r\n\r\n",
            "FRAME",
            Exchange {
                body: 0,
                is_upgrade_requested: true,
            },
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\n\r\n",
        )
        .await;

        assert!(
            answered.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{answered}"
        );
        assert!(seen.ends_with("FRAME"), "{seen}");
    }

    /// A guest that declines the upgrade answered an ordinary request, so the
    /// connection is not a tunnel and carries nothing more.
    #[tokio::test]
    async fn a_declined_upgrade_carries_nothing_further() {
        let (seen, answered) = relayed(
            "GET /ws HTTP/1.1\r\nHost: 8000-sbx_a.node-a.local\r\n\
             Upgrade: websocket\r\nConnection: upgrade\r\n\r\n",
            "GET /b HTTP/1.1\r\nHost: 8000-sbx_b.node-a.local\r\n\r\n",
            Exchange {
                body: 0,
                is_upgrade_requested: true,
            },
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno",
        )
        .await;

        assert!(!seen.contains("sbx_b"), "{seen}");
        assert!(answered.starts_with("HTTP/1.1 200 OK\r\n"), "{answered}");
        assert!(answered.ends_with("no"), "{answered}");
    }
}
