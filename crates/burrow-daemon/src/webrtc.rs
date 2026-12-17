//! WebRTC for the display: the node's half of a browser's peer connection,
//! which carries a Display call's H.264 as RTP over UDP so a lost packet
//! damages a frame instead of stalling the stream behind it.
//!
//! The Display call opens and ends each peer, and carries its offer and
//! answer, so the DTLS fingerprint and the ICE credentials reach the browser
//! only over the authenticated call. The node is ICE-lite with one host
//! candidate, the advertised address, and every peer shares one UDP socket:
//! a STUN request is routed by the ufrag it names, and anything else by the
//! address a routed request came from. Datagrams that match no open peer are
//! dropped. Each peer runs in a task of its own, so a stream held up on its
//! call does not hold up the peer's handshake.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use str0m::bwe::{Bitrate, BweKind};
use str0m::change::SdpOffer;
use str0m::crypto::CryptoProvider;
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::Extension;
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Peers a node serves at once.
const MAX_PEERS: usize = 64;
/// Addresses one peer may be reached from, as ICE tries its pairs.
const MAX_ADDRS: usize = 8;
/// How long a peer has to connect before its stream stays on the call.
pub const CONNECT_WITHIN: Duration = Duration::from_secs(8);
const QUEUE: usize = 512;
const STUN_USERNAME: u16 = 0x0006;
const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

type Datagram = (Instant, SocketAddr, Vec<u8>);

/// The node's display media socket and the peers it serves.
pub struct Hub {
    socket: UdpSocket,
    advertise: SocketAddr,
    crypto: Arc<CryptoProvider>,
    routes: Mutex<Routes<mpsc::Sender<Datagram>>>,
}

impl Hub {
    pub async fn bind(listen: SocketAddr, advertise: SocketAddr) -> std::io::Result<Arc<Self>> {
        let hub = Arc::new(Self {
            socket: UdpSocket::bind(listen).await?,
            advertise,
            crypto: Arc::new(str0m::crypto::from_feature_flags()),
            routes: Mutex::new(Routes::default()),
        });
        tokio::spawn(Arc::clone(&hub).receive());
        Ok(hub)
    }

    async fn receive(self: Arc<Self>) {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, from) = match self.socket.recv_from(&mut buf).await {
                Ok(received) => received,
                Err(err) => {
                    tracing::debug!(%err, "display media socket");
                    continue;
                }
            };
            let datagram = &buf[..n];
            let to = self.routes.lock().unwrap().route(datagram, from).cloned();
            if let Some(to) = to {
                let _ = to.try_send((Instant::now(), from, datagram.to_vec()));
            }
        }
    }

    /// Answers a browser's offer with a peer that sends it video.
    pub fn answer(self: &Arc<Self>, offer: &str) -> Result<(Link, String), String> {
        let (peer, answer) = self.open(offer)?;
        let (commands, received) = mpsc::channel(8);
        let (told, happenings) = mpsc::channel(64);
        tokio::spawn(peer.run(received, told));
        let link = Link {
            commands,
            happenings,
            is_connected: false,
        };
        Ok((link, answer))
    }

    fn open(self: &Arc<Self>, offer: &str) -> Result<(Peer, String), String> {
        let offer = SdpOffer::from_sdp_string(offer).map_err(|err| format!("the offer: {err}"))?;
        let creds = IceCreds {
            ufrag: uuid::Uuid::new_v4().simple().to_string()[..16].to_string(),
            pass: uuid::Uuid::new_v4().simple().to_string(),
        };
        let now = Instant::now();
        let mut config = RtcConfig::new()
            .set_crypto_provider(Arc::clone(&self.crypto))
            .set_ice_lite(true)
            .set_local_ice_credentials(creds.clone())
            .clear_codecs()
            .enable_bwe(Some(Bitrate::kbps(2_000)))
            .set_extension(14, Extension::PlayoutDelay);
        config.codec_config().add_h264(
            Pt::new_with_value(102),
            Some(Pt::new_with_value(103)),
            true,
            0x42e01f,
        );
        let mut rtc = config.build(now);
        let candidate = Candidate::host(self.advertise, "udp").map_err(|err| err.to_string())?;
        rtc.add_local_candidate(candidate);
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|err| format!("the offer: {err}"))?;
        let (tx, rx) = mpsc::channel(QUEUE);
        self.routes.lock().unwrap().open(&creds.ufrag, tx)?;
        let mut peer = Peer {
            rtc,
            hub: Arc::clone(self),
            ufrag: creds.ufrag,
            inbound: rx,
            wake: now,
            opened: now,
            mid: None,
            pt: None,
            is_secure: false,
            state: State::Connecting,
        };
        let mut happened = Vec::new();
        peer.drain(&mut happened);
        Ok((peer, answer.to_sdp_string()))
    }
}

/// Where the shared socket's datagrams go.
struct Routes<T> {
    by_ufrag: HashMap<String, (T, Vec<SocketAddr>)>,
    by_addr: HashMap<SocketAddr, String>,
}

impl<T> Default for Routes<T> {
    fn default() -> Self {
        Self {
            by_ufrag: HashMap::new(),
            by_addr: HashMap::new(),
        }
    }
}

impl<T> Routes<T> {
    fn open(&mut self, ufrag: &str, to: T) -> Result<(), String> {
        if self.by_ufrag.len() >= MAX_PEERS {
            return Err(format!(
                "this node serves {MAX_PEERS} WebRTC displays already"
            ));
        }
        self.by_ufrag.insert(ufrag.to_string(), (to, Vec::new()));
        Ok(())
    }

    fn close(&mut self, ufrag: &str) {
        if let Some((_, addrs)) = self.by_ufrag.remove(ufrag) {
            for addr in addrs {
                self.by_addr.remove(&addr);
            }
        }
    }

    fn route(&mut self, datagram: &[u8], from: SocketAddr) -> Option<&T> {
        let ufrag = match stun_ufrag(datagram) {
            Some(ufrag) => {
                let (_, addrs) = self.by_ufrag.get_mut(ufrag)?;
                if !addrs.contains(&from) && addrs.len() < MAX_ADDRS {
                    addrs.push(from);
                    if let Some(old) = self.by_addr.insert(from, ufrag.to_string())
                        && let Some((_, addrs)) = self.by_ufrag.get_mut(&old)
                    {
                        addrs.retain(|addr| *addr != from);
                    }
                }
                ufrag
            }
            None => self.by_addr.get(&from)?,
        };
        self.by_ufrag.get(ufrag).map(|(to, _)| to)
    }
}

/// The node's own ufrag in a STUN request's USERNAME, which reads
/// `<receiver>:<sender>`.
fn stun_ufrag(datagram: &[u8]) -> Option<&str> {
    if datagram.len() < 20 || datagram[0] > 3 || datagram[4..8] != STUN_COOKIE {
        return None;
    }
    let mut attrs = datagram.get(20..)?;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + len)?;
        if kind == STUN_USERNAME {
            let username = std::str::from_utf8(value).ok()?;
            return username.split_once(':').map(|(ours, _)| ours);
        }
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Connecting,
    Connected,
    Closed,
}

/// What a peer tells its stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Happening {
    /// Video now goes over the peer.
    Connected,
    /// The peer is gone, or never connected: video goes over the call.
    Closed,
    Keyframe,
    /// The bandwidth estimate, in bits per second.
    Bitrate(u32),
}

/// Whether a peer that has not connected by `now` is given up.
fn is_given_up(state: State, opened: Instant, now: Instant) -> bool {
    state == State::Connecting && now >= opened + CONNECT_WITHIN
}

/// A stream's handle on its peer's task, which ends when this is dropped.
pub struct Link {
    commands: mpsc::Sender<Command>,
    pub happenings: mpsc::Receiver<Happening>,
    pub is_connected: bool,
}

enum Command {
    Write(Vec<u8>, Instant),
    Bitrate { min: u32, max: u32 },
}

impl Link {
    /// Sends one access unit, Annex B, taken at `at`.
    pub async fn write(&self, data: Vec<u8>, at: Instant) {
        let _ = self.commands.send(Command::Write(data, at)).await;
    }

    /// Lets the estimator probe up to `max` bits per second.
    pub async fn set_bitrate(&self, min: u32, max: u32) {
        let _ = self.commands.send(Command::Bitrate { min, max }).await;
    }
}

enum Wake {
    Datagram(Datagram),
    Timeout,
}

/// One browser's peer connection.
pub struct Peer {
    rtc: Rtc,
    hub: Arc<Hub>,
    ufrag: String,
    inbound: mpsc::Receiver<Datagram>,
    wake: Instant,
    opened: Instant,
    mid: Option<Mid>,
    pt: Option<Pt>,
    is_secure: bool,
    state: State,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.hub.routes.lock().unwrap().close(&self.ufrag);
    }
}

impl Peer {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>, told: mpsc::Sender<Happening>) {
        loop {
            let happened = tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Write(data, at)) => self.write(&data, at),
                    Some(Command::Bitrate { min, max }) => self.set_bitrate(min, max),
                    None => return,
                },
                wake = self.wait() => self.handle(wake),
            };
            for happening in happened {
                let is_closed = happening == Happening::Closed;
                if told.send(happening).await.is_err() || is_closed {
                    return;
                }
            }
        }
    }

    #[cfg(test)]
    fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Waits for a datagram or the peer's next timer.
    async fn wait(&mut self) -> Wake {
        let mut wake = self.wake;
        if self.state == State::Connecting {
            wake = wake.min(self.opened + CONNECT_WITHIN);
        }
        tokio::select! {
            datagram = self.inbound.recv() => match datagram {
                Some(datagram) => Wake::Datagram(datagram),
                None => Wake::Timeout,
            },
            _ = tokio::time::sleep_until(wake.into()) => Wake::Timeout,
        }
    }

    fn handle(&mut self, wake: Wake) -> Vec<Happening> {
        let mut happened = Vec::new();
        let input = match &wake {
            Wake::Datagram((at, from, data)) => match data.as_slice().try_into() {
                Ok(contents) => Input::Receive(
                    *at,
                    Receive {
                        proto: Protocol::Udp,
                        source: *from,
                        destination: self.hub.advertise,
                        contents,
                    },
                ),
                Err(_) => return happened,
            },
            Wake::Timeout => Input::Timeout(Instant::now()),
        };
        if self.rtc.accepts(&input)
            && let Err(err) = self.rtc.handle_input(input)
        {
            tracing::debug!(%err, "display peer input");
        }
        self.drain(&mut happened);
        if is_given_up(self.state, self.opened, Instant::now()) {
            tracing::info!("a display's WebRTC peer did not connect; video stays on the call");
            self.state = State::Closed;
        }
        if self.state == State::Closed {
            happened.push(Happening::Closed);
        }
        happened
    }

    fn write(&mut self, data: &[u8], at: Instant) -> Vec<Happening> {
        let mut happened = Vec::new();
        let (Some(mid), Some(pt)) = (self.mid, self.pt) else {
            return happened;
        };
        let ticks = at.duration_since(self.opened).as_micros() as u64 * 9 / 100;
        let time = MediaTime::new(ticks, Frequency::NINETY_KHZ);
        if let Some(writer) = self.rtc.writer(mid)
            && let Err(err) = writer
                .playout_delay(MediaTime::ZERO, MediaTime::ZERO)
                .write(pt, at, time, data.to_vec())
        {
            tracing::debug!(%err, "display peer write");
        }
        self.drain(&mut happened);
        happened
    }

    /// Starts video once DTLS is up and the video section is known.
    fn ready(&mut self, happened: &mut Vec<Happening>) {
        let Some(mid) = self
            .mid
            .filter(|_| self.is_secure && self.state == State::Connecting)
        else {
            return;
        };
        self.pt = self.rtc.writer(mid).and_then(|w| {
            w.payload_params()
                .find(|p| {
                    let spec = p.spec();
                    spec.codec == Codec::H264 && spec.format.packetization_mode == Some(1)
                })
                .map(|p| p.pt())
        });
        if self.pt.is_none() {
            tracing::info!("a display's WebRTC peer took no H.264 the node can send");
            self.state = State::Closed;
            return;
        }
        self.state = State::Connected;
        happened.push(Happening::Connected);
    }

    fn drain(&mut self, happened: &mut Vec<Happening>) {
        loop {
            let output = match self.rtc.poll_output() {
                Ok(output) => output,
                Err(err) => {
                    tracing::debug!(%err, "display peer");
                    self.state = State::Closed;
                    return;
                }
            };
            match output {
                Output::Timeout(at) => {
                    self.wake = at;
                    return;
                }
                Output::Transmit(transmit) => {
                    let _ = self
                        .hub
                        .socket
                        .try_send_to(&transmit.contents, transmit.destination);
                }
                Output::Event(event) => self.on_event(event, happened),
            }
        }
    }

    fn on_event(&mut self, event: Event, happened: &mut Vec<Happening>) {
        match event {
            Event::MediaAdded(added)
                if added.kind == MediaKind::Video && added.direction == Direction::SendOnly =>
            {
                self.mid.get_or_insert(added.mid);
                self.ready(happened);
            }
            Event::Connected => {
                self.is_secure = true;
                self.ready(happened);
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) | Event::Closed => {
                self.state = State::Closed;
            }
            Event::KeyframeRequest(_) => happened.push(Happening::Keyframe),
            Event::EgressBitrateEstimate(BweKind::Twcc { estimate, .. }) => {
                happened.push(Happening::Bitrate(
                    estimate.as_u64().min(u64::from(u32::MAX)) as u32,
                ));
            }
            _ => {}
        }
    }

    fn set_bitrate(&mut self, min: u32, max: u32) -> Vec<Happening> {
        self.rtc
            .bwe()
            .set_bitrate(Bitrate::bps(min.into()), Bitrate::bps(max.into()));
        let mut happened = Vec::new();
        self.drain(&mut happened);
        happened
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding_request(username: &str) -> Vec<u8> {
        let mut attr = STUN_USERNAME.to_be_bytes().to_vec();
        attr.extend_from_slice(&(username.len() as u16).to_be_bytes());
        attr.extend_from_slice(username.as_bytes());
        attr.resize(attr.len().next_multiple_of(4), 0);
        let mut message = vec![0x00, 0x01];
        message.extend_from_slice(&(attr.len() as u16 + 8).to_be_bytes());
        message.extend_from_slice(&STUN_COOKIE);
        message.extend_from_slice(&[7; 12]);
        message.extend_from_slice(&[0x80, 0x2a, 0, 4, 1, 2, 3, 4]);
        message.extend_from_slice(&attr);
        message
    }

    #[test]
    fn a_binding_request_names_the_nodes_ufrag() {
        assert_eq!(
            stun_ufrag(&binding_request("node1234:browser")),
            Some("node1234")
        );
        assert_eq!(stun_ufrag(&binding_request("nocolon")), None);
        let mut rtp = binding_request("node1234:browser");
        rtp[0] = 0x80;
        assert_eq!(stun_ufrag(&rtp), None);
        assert_eq!(stun_ufrag(&[0, 1, 0, 0]), None);
        let mut truncated = binding_request("node1234:browser");
        truncated.truncate(30);
        assert_eq!(stun_ufrag(&truncated), None);
    }

    #[test]
    fn datagrams_reach_only_open_peers() {
        let mut routes = Routes::default();
        let (a, b): (SocketAddr, SocketAddr) = (
            "10.0.0.1:5000".parse().unwrap(),
            "10.0.0.2:6000".parse().unwrap(),
        );
        let rtp = [0x80u8, 96, 0, 1];
        routes.open("one", 1).unwrap();
        routes.open("two", 2).unwrap();
        assert_eq!(routes.route(&rtp, a), None);
        assert_eq!(routes.route(&binding_request("nobody:x"), a), None);
        assert_eq!(routes.route(&rtp, a), None);
        assert_eq!(routes.route(&binding_request("one:x"), a), Some(&1));
        assert_eq!(routes.route(&rtp, a), Some(&1));
        assert_eq!(routes.route(&rtp, b), None);
        assert_eq!(routes.route(&binding_request("two:y"), b), Some(&2));
        assert_eq!(routes.route(&rtp, b), Some(&2));
        routes.close("one");
        assert_eq!(routes.route(&rtp, a), None);
        assert_eq!(routes.route(&binding_request("one:x"), a), None);
        assert_eq!(routes.route(&rtp, b), Some(&2));
    }

    #[test]
    fn an_address_follows_the_last_peer_it_proved() {
        let mut routes = Routes::default();
        let a: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        routes.open("one", 1).unwrap();
        routes.open("two", 2).unwrap();
        routes.route(&binding_request("one:x"), a);
        routes.route(&binding_request("two:x"), a);
        assert_eq!(routes.route(&[0x80, 96], a), Some(&2));
        routes.close("one");
        assert_eq!(routes.route(&[0x80, 96], a), Some(&2));
    }

    #[test]
    fn a_node_caps_its_peers() {
        let mut routes = Routes::default();
        for i in 0..MAX_PEERS {
            routes.open(&i.to_string(), i).unwrap();
        }
        assert!(routes.open("one more", 0).is_err());
        routes.close("0");
        assert!(routes.open("one more", 0).is_ok());
    }

    #[tokio::test]
    async fn an_offer_that_is_not_sdp_is_refused() {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let hub = Hub::bind(local, "127.0.0.1:9".parse().unwrap())
            .await
            .unwrap();
        assert!(hub.open("not an offer").is_err());
        assert!(hub.routes.lock().unwrap().by_ufrag.is_empty());
    }

    /// A browser's half, as str0m: offers to receive video and sends ICE
    /// checks from a socket of its own.
    #[tokio::test]
    async fn a_peer_connects_and_carries_h264() {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let probe = std::net::UdpSocket::bind(local).unwrap();
        let node_addr = probe.local_addr().unwrap();
        drop(probe);
        let hub = Hub::bind(node_addr, node_addr).await.unwrap();
        let browser = UdpSocket::bind(local).await.unwrap();
        let browser_addr = browser.local_addr().unwrap();
        let mut client = RtcConfig::new()
            .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
            .build(Instant::now());
        client.add_local_candidate(Candidate::host(browser_addr, "udp").unwrap());
        let mut change = client.sdp_api();
        change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
        let (offer, pending) = change.apply().unwrap();
        let (mut peer, answer) = hub.open(&offer.to_sdp_string()).unwrap();
        assert!(answer.contains("a=ice-lite"));
        assert!(answer.contains("a=fingerprint:sha-256"));
        assert!(answer.contains(&format!("a=ice-ufrag:{}", peer.ufrag)));
        assert!(answer.contains("packetization-mode=1"));
        let answer = str0m::change::SdpAnswer::from_sdp_string(&answer).unwrap();
        client.sdp_api().accept_answer(pending, answer).unwrap();

        let frame = [
            0u8, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f, 0x1a, 0x32, 0x35, 0x01, 0x40, 0x7a, 0x40, 0x3c,
            0x22, 0x11, 0xa8, 0, 0, 0, 1, 0x68, 0x1a, 0x34, 0xe3, 0xc8, 0, 0, 0, 1, 0x65, 0x88,
            0x84, 0x21, 0xa0,
        ];
        let mut buf = vec![0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut received = false;
        while !received {
            let wake = loop {
                match client.poll_output().unwrap() {
                    Output::Timeout(at) => break at,
                    Output::Transmit(t) => {
                        browser.send_to(&t.contents, t.destination).await.unwrap();
                    }
                    Output::Event(Event::MediaData(data)) => {
                        assert!(data.data.ends_with(&[0x65, 0x88, 0x84, 0x21, 0xa0]));
                        received = true;
                    }
                    Output::Event(_) => {}
                }
            };
            tokio::select! {
                got = browser.recv_from(&mut buf) => {
                    let (n, from) = got.unwrap();
                    let input = Input::Receive(Instant::now(), Receive {
                        proto: Protocol::Udp,
                        source: from,
                        destination: browser_addr,
                        contents: buf[..n].try_into().unwrap(),
                    });
                    client.handle_input(input).unwrap();
                }
                woke = peer.wait() => {
                    for happening in peer.handle(woke) {
                        assert_ne!(happening, Happening::Closed);
                        if happening == Happening::Connected {
                            peer.write(&frame, Instant::now());
                        }
                    }
                }
                _ = tokio::time::sleep_until(wake.into()) => {
                    client.handle_input(Input::Timeout(Instant::now())).unwrap();
                }
                _ = tokio::time::sleep_until(deadline) => panic!("the peer did not connect"),
            }
        }
        assert!(peer.is_connected());
        let ufrag = peer.ufrag.clone();
        drop(peer);
        assert!(!hub.routes.lock().unwrap().by_ufrag.contains_key(&ufrag));
    }

    #[test]
    fn a_peer_that_does_not_connect_is_given_up() {
        let opened = Instant::now();
        let later = opened + CONNECT_WITHIN;
        assert!(!is_given_up(State::Connecting, opened, opened));
        assert!(is_given_up(State::Connecting, opened, later));
        assert!(!is_given_up(State::Connected, opened, later));
    }
}
