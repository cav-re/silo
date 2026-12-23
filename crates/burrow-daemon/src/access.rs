//! The Access service: exec, files and the display for sandboxes on this
//! node, called by clients directly with a token from the orchestrator's
//! IssueAccess.
//!
//! The traffic skips the orchestrator, but nothing else does. Each call is
//! checked against the token here, and then runs through the same handler
//! the orchestrator's relay reaches, so the sandbox's exec and file policies
//! hold either way. The node token never enters into it: an Access token
//! reaches these calls and nothing else the node serves.
//!
//! Revocation works like a lock: RevokeAccess stamps the sandbox, to the
//! millisecond, every token issued at or before the stamp is refused from then
//! on, the sessions such tokens opened here are ended on the spot, and the
//! commands they started or typed into are killed. A token issued after the
//! stamp, within the same second included, is untouched. A node that has
//! stopped hearing from the orchestrator cannot know whether a revoke is
//! waiting for it, so it refuses every token until it hears again.
//!
//! A stream lasts as long as the token in force. A client keeps a long one
//! open by sending a fresh token down it before the last expires; one that
//! does not has its stream ended then. A revoke ends a stream however often
//! it was renewed, since it judges the session by the token that opened it.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use burrow_common::access::{
    Claims, OP_DISPLAY_CONTROL, OP_DISPLAY_VIEW, OP_EXEC, OP_FILES_READ, OP_FILES_WRITE, Verifier,
};
use burrow_proto::api::v1 as api;
use burrow_proto::api::v1::access_server::{Access, AccessServer};
use burrow_proto::audit::Payload;
use burrow_proto::node::v1::node_service_server::NodeService;
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

use crate::nodeapi::{BoxStream, Caller, NodeApi};

/// How long the node goes on accepting tokens without hearing from the
/// orchestrator. Six heartbeats: long enough to ride out one slow beat, short
/// enough that a revoke the node never received stops mattering soon.
const STALE_AFTER: Duration = Duration::from_secs(30);

/// The orchestrator's keys, and when it last confirmed them.
#[derive(Default)]
pub struct Keys {
    verifier: Verifier,
    heard: Option<Instant>,
}

pub type SharedKeys = Arc<RwLock<Keys>>;

/// Puts the orchestrator's announced keys in force, and notes that it was
/// heard from. Called on every registration and every heartbeat.
pub fn apply_keys(keys: &RwLock<Keys>, announced: &[burrow_proto::node::v1::AccessKey]) {
    let fresh = Verifier::new(
        announced
            .iter()
            .map(|key| (key.kid.clone(), key.public_key.clone())),
    );
    let mut held = keys.write().unwrap();
    if !held.verifier.same_keys(&fresh) {
        tracing::info!(keys = announced.len(), "access keys updated");
        held.verifier = fresh;
    }
    held.heard = Some(Instant::now());
}

/// Direct sessions open on this node, by sandbox, so a revoke can end them,
/// and the commands tokens drove, so it can kill those too.
#[derive(Default)]
pub struct Sessions {
    open: Mutex<HashMap<String, Vec<Arc<Session>>>>,
    /// Commands a token started, or typed into over Attach, with when the
    /// earliest such token was issued. Kept past the session: a command
    /// outlives the stream that started it.
    commands: Mutex<HashMap<String, HashMap<String, i64>>>,
}

pub struct Session {
    /// Cancelled by a revoke.
    ended: CancellationToken,
    /// Cancelled by a revoke, by the token in force expiring, or by the call
    /// finishing: what every stream, wait and recording the session holds
    /// stops on.
    closed: CancellationToken,
    /// When the token that opened it was issued, in unix milliseconds.
    issued_ms: i64,
    /// When the token in force expires, in unix milliseconds.
    expires_ms: tokio::sync::watch::Sender<i64>,
}

impl Session {
    /// Keeps the session open until `expires_ms`, if that is later than it
    /// would have closed.
    fn extend(&self, expires_ms: i64) {
        self.expires_ms.send_if_modified(|at| {
            let later = expires_ms > *at;
            if later {
                *at = expires_ms;
            }
            later
        });
    }

    /// Why a closed session closed.
    fn closing(&self) -> Status {
        match self.ended.is_cancelled() {
            true => revoked(),
            false => expired(),
        }
    }
}

/// Holds a session open for as long as the call it belongs to runs.
struct Held {
    sessions: Arc<Sessions>,
    sandbox: String,
    session: Arc<Session>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.session.closed.cancel();
        let mut open = self.sessions.open.lock().unwrap();
        if let Some(list) = open.get_mut(&self.sandbox) {
            list.retain(|held| !Arc::ptr_eq(held, &self.session));
            if list.is_empty() {
                open.remove(&self.sandbox);
            }
        }
    }
}

impl Sessions {
    /// Opens a session for a token issued at `issued_ms` that expires at
    /// `expires_ms`, which closes it then unless a renewal extends it.
    fn open(self: &Arc<Self>, sandbox: &str, issued_ms: i64, expires_ms: i64) -> Held {
        let ended = CancellationToken::new();
        let closed = ended.child_token();
        let (expires, mut deadline) = tokio::sync::watch::channel(expires_ms);
        let expiry = closed.clone();
        tokio::spawn(async move {
            loop {
                let left = deadline
                    .borrow_and_update()
                    .saturating_sub(burrow_common::unix_now_ms());
                if left <= 0 {
                    expiry.cancel();
                    return;
                }
                tokio::select! {
                    biased;
                    _ = expiry.cancelled() => return,
                    _ = deadline.changed() => {}
                    _ = tokio::time::sleep(Duration::from_millis(left as u64)) => {}
                }
            }
        });
        let session = Arc::new(Session {
            ended,
            closed,
            issued_ms,
            expires_ms: expires,
        });
        self.open
            .lock()
            .unwrap()
            .entry(sandbox.to_string())
            .or_default()
            .push(Arc::clone(&session));
        Held {
            sessions: Arc::clone(self),
            sandbox: sandbox.to_string(),
            session,
        }
    }

    /// Ends every session on `sandbox` whose token was issued at or before
    /// `revoked_ms`, returning how many there were.
    pub fn end_revoked(&self, sandbox: &str, revoked_ms: i64) -> usize {
        let mut open = self.open.lock().unwrap();
        let Some(list) = open.get_mut(sandbox) else {
            return 0;
        };
        let (ended, kept): (Vec<_>, Vec<_>) = list
            .drain(..)
            .partition(|session| session.issued_ms <= revoked_ms);
        if kept.is_empty() {
            open.remove(sandbox);
        } else {
            *list = kept;
        }
        for session in &ended {
            session.ended.cancel();
        }
        ended.len()
    }

    /// Notes that `session`'s token drove `command`. Returns whether the
    /// command is to be killed now: a revoke that ended the session before
    /// this could be noted did not know of it.
    fn own(&self, sandbox: &str, command: &str, session: &Session) -> bool {
        let mut commands = self.commands.lock().unwrap();
        let issued = commands
            .entry(sandbox.to_string())
            .or_default()
            .entry(command.to_string())
            .or_insert(session.issued_ms);
        *issued = (*issued).min(session.issued_ms);
        session.ended.is_cancelled()
    }

    /// Takes the commands on `sandbox` that a token issued at or before
    /// `revoked_ms` drove.
    pub fn take_revoked(&self, sandbox: &str, revoked_ms: i64) -> Vec<String> {
        let mut commands = self.commands.lock().unwrap();
        let Some(held) = commands.get_mut(sandbox) else {
            return Vec::new();
        };
        let mut revoked: Vec<String> = held
            .iter()
            .filter(|(_, issued)| **issued <= revoked_ms)
            .map(|(id, _)| id.clone())
            .collect();
        revoked.sort();
        held.retain(|_, issued| *issued > revoked_ms);
        if held.is_empty() {
            commands.remove(sandbox);
        }
        revoked
    }

    /// Forgets a sandbox that has left this node.
    pub fn forget(&self, sandbox: &str) {
        self.commands.lock().unwrap().remove(sandbox);
    }
}

/// Kills a command a revoked token drove, and everything in its process group.
pub async fn kill(api: &NodeApi, sandbox_id: &str, command_id: &str) {
    let req = Request::new(api::SignalCommandRequest {
        sandbox_id: sandbox_id.to_string(),
        command_id: command_id.to_string(),
        signal: 0,
    });
    match NodeService::signal_command(api, req).await {
        Ok(_) => {}
        // Already over, or pruned.
        Err(err)
            if matches!(
                err.code(),
                tonic::Code::FailedPrecondition | tonic::Code::NotFound
            ) => {}
        Err(err) => {
            tracing::warn!(command = command_id, %err, "could not kill a command started under a revoked token");
        }
    }
}

pub(crate) fn revoked() -> Status {
    Status::unauthenticated("this access token was revoked")
}

fn expired() -> Status {
    Status::unauthenticated("this access token expired")
}

pub struct AccessApi {
    pub api: Arc<NodeApi>,
    pub keys: SharedKeys,
    pub sessions: Arc<Sessions>,
    pub encoders: Arc<crate::h264::Encoders>,
    /// The display media socket, when browsers may take video over WebRTC.
    pub display_media: Option<Arc<crate::webrtc::Hub>>,
    pub recordings: Arc<crate::record::Recordings>,
}

impl AccessApi {
    fn claims<T>(&self, req: &Request<T>) -> Result<Claims, Status> {
        let token = req
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("expected a Bearer access token"))?;
        verify(&self.keys, token, &self.api.node_id())
    }

    /// What takes renewals for the stream `held` opened with `claims` for `op`.
    fn renewer(&self, claims: &Claims, sandbox_id: &str, op: &'static str, held: &Held) -> Renewer {
        Renewer {
            keys: Arc::clone(&self.keys),
            api: Arc::clone(&self.api),
            session: Arc::clone(&held.session),
            sandbox_id: sandbox_id.to_string(),
            op,
            user: claims.user.clone(),
        }
    }

    /// Checks a call against its token and opens a session for it.
    ///
    /// The session is registered before the revocation stamp is read. A revoke
    /// writes the stamp before ending sessions, so a call racing one either
    /// sees the stamp or is already registered to be ended.
    async fn admit(&self, claims: &Claims, sandbox_id: &str, op: &str) -> Result<Held, Status> {
        let admitted = self.admit_unaudited(claims, sandbox_id, op).await;
        if let Err(status) = &admitted {
            self.api.audit(
                &caller(claims),
                sandbox_id,
                Payload::Access(api::AccessAudit {
                    op: op.to_string(),
                    user: claims.user.clone(),
                }),
                Some(status.message()),
            );
        }
        admitted
    }

    async fn admit_unaudited(
        &self,
        claims: &Claims,
        sandbox_id: &str,
        op: &str,
    ) -> Result<Held, Status> {
        permit(claims, sandbox_id, op)?;
        let held = self.sessions.open(
            sandbox_id,
            claims.issued_ms(),
            (claims.exp as i64).saturating_mul(1000),
        );
        let record = self.api.sandboxes.get(sandbox_id).await?.record();
        if claims.issued_ms() <= record.access_revoked_at_ms {
            return Err(revoked());
        }
        tracing::info!(
            sandbox = sandbox_id,
            op,
            jti = claims.jti,
            user = claims.user,
            "direct access"
        );
        Ok(held)
    }
}

/// Whom a call made with `claims` is audited as.
fn caller(claims: &Claims) -> Caller {
    Caller::access_token(&claims.jti, &claims.user)
}

/// Checks `token` against the orchestrator's keys, for this node.
fn verify(keys: &RwLock<Keys>, token: &str, node_id: &str) -> Result<Claims, Status> {
    let keys = keys.read().unwrap();
    if keys.verifier.is_empty() {
        return Err(Status::unavailable(
            "this node has not been given the orchestrator's access keys yet",
        ));
    }
    if keys.heard.is_none_or(|at| at.elapsed() > STALE_AFTER) {
        return Err(Status::unavailable(format!(
            "this node has not heard from the orchestrator in {}s, so it cannot tell \
             which access tokens are revoked",
            STALE_AFTER.as_secs()
        )));
    }
    keys.verifier
        .verify(token, node_id)
        .map_err(|err| Status::unauthenticated(err.to_string()))
}

/// Takes the fresh tokens a client sends down an open stream, and keeps the
/// stream's session open for as long as each allows.
struct Renewer {
    keys: SharedKeys,
    api: Arc<NodeApi>,
    session: Arc<Session>,
    sandbox_id: String,
    op: &'static str,
    user: String,
}

impl Renewer {
    async fn renew(&self, token: &str) {
        match self.check(token).await {
            Ok(claims) => {
                self.session
                    .extend((claims.exp as i64).saturating_mul(1000));
                tracing::debug!(
                    sandbox = self.sandbox_id,
                    op = self.op,
                    jti = claims.jti,
                    "access renewed"
                );
            }
            Err(status) => tracing::info!(
                sandbox = self.sandbox_id,
                op = self.op,
                err = status.message(),
                "refused an access renewal"
            ),
        }
    }

    async fn check(&self, token: &str) -> Result<Claims, Status> {
        let claims = verify(&self.keys, token, &self.api.node_id())?;
        renews(&claims, &self.sandbox_id, self.op, &self.user)?;
        let record = self.api.sandboxes.get(&self.sandbox_id).await?.record();
        if claims.issued_ms() <= record.access_revoked_at_ms {
            return Err(revoked());
        }
        Ok(claims)
    }
}

/// Whether `claims` may carry on a stream opened for `op` on `sandbox_id` as
/// `user`: the same grant, freshly issued.
fn renews(claims: &Claims, sandbox_id: &str, op: &str, user: &str) -> Result<(), Status> {
    permit(claims, sandbox_id, op)?;
    if claims.user != user {
        return Err(Status::permission_denied(
            "this access token is for another user",
        ));
    }
    Ok(())
}

/// Passes `inbound` on with the renewals taken out and applied.
fn renewing<T: Send + 'static>(
    inbound: impl Stream<Item = Result<T, Status>> + Send + 'static,
    renewer: Renewer,
    token_of: fn(&T) -> Option<&str>,
) -> impl Stream<Item = Result<T, Status>> + Send + 'static {
    async_stream::stream! {
        tokio::pin!(inbound);
        while let Some(item) = inbound.next().await {
            if let Some(token) = item.as_ref().ok().and_then(token_of) {
                renewer.renew(token).await;
                continue;
            }
            yield item;
        }
    }
}

/// The display op a token holds: control, which includes viewing, or else
/// view, which `admit` refuses if the token lacks it too.
fn display_op(claims: &Claims) -> &'static str {
    match claims.allows(OP_DISPLAY_CONTROL) {
        true => OP_DISPLAY_CONTROL,
        false => OP_DISPLAY_VIEW,
    }
}

/// The longest a WaitForSettle call waits.
const MAX_SETTLE: Duration = Duration::from_secs(600);

fn region(region: Option<api::DisplayRegion>) -> Option<burrow_display::Rect> {
    region.map(|r| burrow_display::Rect::new(r.x, r.y, r.width, r.height))
}

/// The most image data a Screenshot or WaitForSettle message carries, well
/// under any client's message limit.
const SCREENSHOT_PIECE: usize = 1 << 20;

const JPEG_QUALITY: u8 = 90;

/// What `settled` shows, or `region` of it, as `format`, in pieces: the
/// first carries the size and format.
async fn screenshot(
    settled: crate::display::Settled,
    region: Option<burrow_display::Rect>,
    format: api::ImageFormat,
) -> Result<Vec<api::ScreenshotResponse>, Status> {
    let format = match format {
        api::ImageFormat::Jpeg => api::ImageFormat::Jpeg,
        api::ImageFormat::Unspecified | api::ImageFormat::Png => api::ImageFormat::Png,
    };
    let encoded = tokio::task::spawn_blocking(move || {
        let pixels = settled
            .screenshot(region)
            .map_err(Status::invalid_argument)?;
        let data = match format {
            api::ImageFormat::Jpeg => pixels.jpeg(JPEG_QUALITY).map_err(Status::internal)?,
            _ => pixels.png(),
        };
        Ok::<_, Status>((data, pixels.width, pixels.height))
    })
    .await
    .map_err(|err| Status::internal(format!("encoding the screenshot: {err}")))?;
    let (data, width, height) = encoded?;
    Ok(pieces(&data, width, height, format))
}

/// An image cut into Screenshot messages, the first with its size and format.
fn pieces(
    data: &[u8],
    width: u32,
    height: u32,
    format: api::ImageFormat,
) -> Vec<api::ScreenshotResponse> {
    let mut pieces: Vec<_> = data
        .chunks(SCREENSHOT_PIECE)
        .map(|piece| api::ScreenshotResponse {
            data: piece.to_vec(),
            ..Default::default()
        })
        .collect();
    if let Some(first) = pieces.first_mut() {
        first.width = width;
        first.height = height;
        first.format = format.into();
    }
    pieces
}

/// The size of the screen `viewer` shows, once it shows one, and the
/// display's preferred mode while the guest has switched its screen off.
async fn screen_size(
    viewer: &mut crate::display::Viewer,
    sandbox_id: &str,
) -> Result<(u32, u32), Status> {
    use tokio::sync::broadcast::error::RecvError;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut frame = viewer.frame.clone();
    let mut is_off = viewer.is_off;
    loop {
        if let Some(frame) = &frame {
            return Ok((frame.mode().width, frame.mode().height));
        }
        if is_off {
            return Ok(viewer.preferred);
        }
        match tokio::time::timeout_at(deadline, viewer.events.recv()).await {
            Err(_) => {
                return Err(Status::unavailable(format!(
                    "{sandbox_id}'s display did not answer"
                )));
            }
            Ok(Ok(crate::display::Event::Frame(new))) => {
                is_off = new.is_none();
                frame = new;
            }
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => {
                return Err(Status::unavailable(format!(
                    "{sandbox_id}'s display went away"
                )));
            }
        }
    }
}

impl AccessApi {
    async fn viewer(&self, sandbox_id: &str) -> Result<crate::display::Viewer, Status> {
        let socket = self.api.sandboxes.display_socket(sandbox_id).await?;
        self.api.sandboxes.sync_scroll(sandbox_id).await;
        let mut viewer = crate::display::watch(&socket)
            .await
            .map_err(|err| Status::unavailable(format!("{sandbox_id}'s display: {err}")))?;
        viewer.is_hidpi = self.api.sandboxes.is_hidpi(sandbox_id).await;
        Ok(viewer)
    }

    async fn own(&self, sandbox_id: &str, command_id: &str, held: &Held) {
        if self.sessions.own(sandbox_id, command_id, &held.session) {
            kill(&self.api, sandbox_id, command_id).await;
        }
    }
}

/// What notes an attacher's command as typed into by its token.
struct Typer {
    sessions: Arc<Sessions>,
    api: Arc<NodeApi>,
    session: Arc<Session>,
    sandbox_id: String,
    command_id: String,
}

impl Typer {
    fn own(&self) {
        if self
            .sessions
            .own(&self.sandbox_id, &self.command_id, &self.session)
        {
            let (api, sandbox_id, command_id) = (
                Arc::clone(&self.api),
                self.sandbox_id.clone(),
                self.command_id.clone(),
            );
            tokio::spawn(async move { kill(&api, &sandbox_id, &command_id).await });
        }
    }
}

fn permit(claims: &Claims, sandbox_id: &str, op: &str) -> Result<(), Status> {
    if claims.sub != sandbox_id {
        return Err(Status::permission_denied(
            "this access token is for another sandbox",
        ));
    }
    if !claims.allows(op) {
        return Err(Status::permission_denied(format!(
            "this access token does not allow {op}"
        )));
    }
    Ok(())
}

/// Passes `stream` on until its session is revoked or its token expires,
/// then fails it.
fn until_ended<T: Send + 'static>(
    stream: impl Stream<Item = Result<T, Status>> + Send + 'static,
    held: Held,
) -> impl Stream<Item = Result<T, Status>> + Send + 'static {
    async_stream::stream! {
        let closed = held.session.closed.clone();
        tokio::pin!(stream);
        loop {
            tokio::select! {
                _ = closed.cancelled() => {
                    yield Err(held.session.closing());
                    break;
                }
                item = stream.next() => match item {
                    Some(item) => yield item,
                    None => break,
                },
            }
        }
        drop(held);
    }
}

/// The service as the node serves it, with room for a full file chunk.
pub fn service<T: Access>(access: T) -> AccessServer<T> {
    AccessServer::new(access)
        .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
        .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
}

#[tonic::async_trait]
impl Access for AccessApi {
    type ExecStream = BoxStream<api::ExecOutput>;

    #[tracing::instrument(skip_all)]
    async fn exec(
        &self,
        req: Request<tonic::Streaming<api::ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let mut first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Exec stream closed before Start"))?;
        let Some(api::exec_input::Input::Start(start)) = first.input.as_mut() else {
            return Err(Status::invalid_argument("first Exec message must be Start"));
        };
        // A token naming a user confines every command to it. One that names
        // none is root's, and root may run a command as anyone.
        if !claims.user.is_empty() {
            if start.user.is_empty() {
                start.user = claims.user.clone();
            } else if start.user != claims.user {
                return Err(Status::permission_denied(format!(
                    "this access token runs commands as {}",
                    claims.user
                )));
            }
        }
        let sandbox_id = start.sandbox_id.clone();
        let held = self.admit(&claims, &sandbox_id, OP_EXEC).await?;
        let inbound = renewing(
            inbound,
            self.renewer(&claims, &sandbox_id, OP_EXEC, &held),
            |msg: &api::ExecInput| match &msg.input {
                Some(api::exec_input::Input::Renew(renew)) => Some(&renew.token),
                _ => None,
            },
        );
        let inbound = tokio_stream::once(Ok(first)).chain(Box::pin(inbound));
        let mut output = self
            .api
            .exec_stream(Box::pin(inbound), caller(&claims))
            .await?;

        // A command outlives the stream that started it, so ending the
        // session alone would leave whatever the revoked token ran still
        // running. Its id comes first, and is noted before the caller hears
        // of it, so a revoke kills it however long ago its stream went.
        let first = output.next().await;
        if let Some(Ok(api::ExecOutput {
            output: Some(api::exec_output::Output::CommandId(id)),
        })) = &first
        {
            self.own(&sandbox_id, id, &held).await;
        }
        let output = tokio_stream::iter(first).chain(output);
        Ok(Response::new(Box::pin(until_ended(output, held))))
    }

    type AttachStream = BoxStream<api::ExecOutput>;

    #[tracing::instrument(skip_all)]
    async fn attach(
        &self,
        req: Request<tonic::Streaming<api::AttachInput>>,
    ) -> Result<Response<Self::AttachStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Attach stream closed before Start"))?;
        let Some(api::attach_input::Input::Start(start)) = first.input.as_ref() else {
            return Err(Status::invalid_argument(
                "first Attach message must be Start",
            ));
        };
        let (sandbox_id, command_id) = (start.sandbox_id.clone(), start.command_id.clone());
        let held = self.admit(&claims, &sandbox_id, OP_EXEC).await?;
        let inbound = renewing(
            inbound,
            self.renewer(&claims, &sandbox_id, OP_EXEC, &held),
            |msg: &api::AttachInput| match &msg.input {
                Some(api::attach_input::Input::Renew(renew)) => Some(&renew.token),
                _ => None,
            },
        );
        // Typing into a command is as good as starting one: a shell runs what
        // it is told, so what the token typed is the token's to answer for.
        let typer = Typer {
            sessions: Arc::clone(&self.sessions),
            api: Arc::clone(&self.api),
            session: Arc::clone(&held.session),
            sandbox_id,
            command_id,
        };
        let mut noted = false;
        let inbound = inbound.map(move |msg| {
            if !noted && msg.as_ref().is_ok_and(|msg| msg.input.is_some()) {
                noted = true;
                typer.own();
            }
            msg
        });
        let inbound = tokio_stream::once(Ok(first)).chain(Box::pin(inbound));
        let output = self
            .api
            .attach_stream(Box::pin(inbound), caller(&claims))
            .await?;
        Ok(Response::new(Box::pin(until_ended(output, held))))
    }

    #[tracing::instrument(skip_all)]
    async fn fs(&self, req: Request<api::FsRequest>) -> Result<Response<api::FsResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let op = if crate::nodeapi::fs_is_write(&req) {
            OP_FILES_WRITE
        } else {
            OP_FILES_READ
        };
        let _held = self.admit(&claims, &req.sandbox_id, op).await?;
        self.api
            .fs_audited(req, &caller(&claims))
            .await
            .map(Response::new)
    }

    type WatchStream = BoxStream<api::WatchEvent>;

    #[tracing::instrument(skip_all)]
    async fn watch(
        &self,
        req: Request<tonic::Streaming<api::WatchInput>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Watch stream closed before Start"))?;
        let Some(api::watch_input::Input::Start(req)) = first.input else {
            return Err(Status::invalid_argument(
                "first Watch message must be Start",
            ));
        };
        let held = self.admit(&claims, &req.sandbox_id, OP_FILES_READ).await?;
        // Nothing else reads the request side, so the renewals are taken here.
        let renewals = renewing(
            inbound,
            self.renewer(&claims, &req.sandbox_id, OP_FILES_READ, &held),
            |msg: &api::WatchInput| match &msg.input {
                Some(api::watch_input::Input::Renew(renew)) => Some(&renew.token),
                _ => None,
            },
        );
        let closed = held.session.closed.clone();
        tokio::spawn(async move {
            tokio::pin!(renewals);
            loop {
                tokio::select! {
                    _ = closed.cancelled() => return,
                    item = renewals.next() => if item.is_none() {
                        return;
                    },
                }
            }
        });
        let stream = self.api.watch_as(req, caller(&claims)).await?;
        Ok(Response::new(Box::pin(until_ended(stream, held))))
    }

    type DisplayStream = BoxStream<api::DisplayOutput>;

    #[tracing::instrument(skip_all)]
    async fn display(
        &self,
        req: Request<tonic::Streaming<api::DisplayInput>>,
    ) -> Result<Response<Self::DisplayStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Display stream closed before Start"))?;
        let Some(api::display_input::Input::Start(start)) = first.input else {
            return Err(Status::invalid_argument(
                "first Display message must be Start",
            ));
        };
        let op = display_op(&claims);
        let access = match op {
            OP_DISPLAY_CONTROL => crate::rfb::Access::Control,
            _ => crate::rfb::Access::View,
        };
        let held = self.admit(&claims, &start.sandbox_id, op).await?;
        self.api.audit(
            &caller(&claims),
            &start.sandbox_id,
            Payload::Display(api::DisplayAudit {
                access: display_access(access).into(),
                protocol: match start.protocol() {
                    api::DisplayProtocol::H264 => "h264",
                    api::DisplayProtocol::Unspecified | api::DisplayProtocol::Rfb => "rfb",
                }
                .into(),
            }),
            None,
        );
        let inbound: BoxStream<api::DisplayInput> = Box::pin(renewing(
            inbound,
            self.renewer(&claims, &start.sandbox_id, op, &held),
            |msg: &api::DisplayInput| match &msg.input {
                Some(api::display_input::Input::Renew(renew)) => Some(&renew.token),
                _ => None,
            },
        ));
        let helper = match start.protocol() {
            api::DisplayProtocol::H264 => Some(self.encoders.start().await?),
            api::DisplayProtocol::Unspecified | api::DisplayProtocol::Rfb => None,
        };
        let mut viewer = self.viewer(&start.sandbox_id).await?;
        if helper.is_some() && access == crate::rfb::Access::Control {
            viewer.scroller = self.api.sandboxes.scroller(&start.sandbox_id).await;
        }
        let (sandboxes, id) = (self.api.sandboxes.clone(), start.sandbox_id.clone());
        let viewer = viewer.on_resize(Box::new(move |width, height| {
            let (sandboxes, id) = (sandboxes.clone(), id.clone());
            Box::pin(async move {
                let display = crate::oci::Display { width, height };
                if let Err(err) = sandboxes.keep_display(&id, display).await {
                    tracing::warn!(
                        sandbox = id,
                        err = err.message(),
                        "keeping a display's resolution"
                    );
                }
            })
        }));
        if let Some(helper) = helper {
            return Ok(Response::new(Box::pin(until_ended(
                relay_h264(inbound, viewer, access, helper, self.display_media.clone()),
                held,
            ))));
        }
        let name = self
            .api
            .sandboxes
            .get(&start.sandbox_id)
            .await?
            .record()
            .name;
        let name = match name.is_empty() {
            true => start.sandbox_id.clone(),
            false => name,
        };
        Ok(Response::new(Box::pin(until_ended(
            relay_rfb(inbound, viewer, access, name),
            held,
        ))))
    }

    type ScreenshotStream = BoxStream<api::ScreenshotResponse>;

    #[tracing::instrument(skip_all)]
    async fn screenshot(
        &self,
        req: Request<api::ScreenshotRequest>,
    ) -> Result<Response<Self::ScreenshotStream>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let op = display_op(&claims);
        let _held = self.admit(&claims, &req.sandbox_id, op).await?;
        self.api.audit(
            &caller(&claims),
            &req.sandbox_id,
            Payload::Display(api::DisplayAudit {
                access: display_access(match op {
                    OP_DISPLAY_CONTROL => crate::rfb::Access::Control,
                    _ => crate::rfb::Access::View,
                })
                .into(),
                protocol: "screenshot".into(),
            }),
            None,
        );
        let viewer = self.viewer(&req.sandbox_id).await?;
        let settled = crate::display::settle(viewer, Duration::ZERO, Duration::from_secs(10))
            .await
            .map_err(|err| Status::unavailable(format!("{}'s display: {err}", req.sandbox_id)))?;
        if !settled.is_quiet {
            return Err(Status::unavailable(format!(
                "{}'s display did not answer",
                req.sandbox_id
            )));
        }
        let pieces = screenshot(settled, region(req.region), req.format()).await?;
        Ok(Response::new(Box::pin(tokio_stream::iter(
            pieces.into_iter().map(Ok),
        ))))
    }

    type WaitForSettleStream = BoxStream<api::WaitForSettleResponse>;

    #[tracing::instrument(skip_all)]
    async fn wait_for_settle(
        &self,
        req: Request<api::WaitForSettleRequest>,
    ) -> Result<Response<Self::WaitForSettleStream>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let quiet = match req.quiet_ms {
            0 => Duration::from_millis(500),
            ms => Duration::from_millis(ms.into()),
        };
        let timeout = match req.timeout_ms {
            0 => Duration::from_secs(30),
            ms => Duration::from_millis(ms.into()),
        };
        if timeout > MAX_SETTLE {
            return Err(Status::invalid_argument("timeout_ms is at most 600000"));
        }
        let region = region(req.region);
        let viewer = self.viewer(&req.sandbox_id).await?;
        let started = Instant::now();
        let settled = tokio::select! {
            settled = crate::display::settle(viewer, quiet, timeout) => settled,
            _ = held.session.closed.cancelled() => return Err(held.session.closing()),
        }
        .map_err(|err| Status::unavailable(format!("{}'s display: {err}", req.sandbox_id)))?;
        if !settled.is_quiet {
            return Err(Status::deadline_exceeded(format!(
                "{}'s display did not settle in {} ms",
                req.sandbox_id,
                timeout.as_millis()
            )));
        }
        let waited_ms = started.elapsed().as_millis() as u32;
        let pieces = match req.screenshot {
            true => screenshot(settled, region, req.format()).await?,
            false => Vec::new(),
        };
        let mut messages: Vec<_> = pieces
            .into_iter()
            .map(|piece| api::WaitForSettleResponse {
                waited_ms: 0,
                screenshot: Some(piece),
            })
            .collect();
        match messages.first_mut() {
            Some(first) => first.waited_ms = waited_ms,
            None => messages.push(api::WaitForSettleResponse {
                waited_ms,
                screenshot: None,
            }),
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(
            messages.into_iter().map(Ok),
        ))))
    }

    #[tracing::instrument(skip_all)]
    async fn input(
        &self,
        req: Request<api::InputRequest>,
    ) -> Result<Response<api::InputResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let held = self
            .admit(&claims, &req.sandbox_id, OP_DISPLAY_CONTROL)
            .await?;
        let action = req
            .action
            .ok_or_else(|| Status::invalid_argument("Input needs an action"))?;
        let mut viewer = self.viewer(&req.sandbox_id).await?;
        let size = match crate::input::has_point(&action) {
            true => screen_size(&mut viewer, &req.sandbox_id).await?,
            false => (0, 0),
        };
        let steps = crate::input::plan(&action, size).map_err(Status::invalid_argument)?;
        // Spawned, so a caller that goes away leaves no key held down.
        tokio::spawn(async move {
            let closed = held.session.closed.clone();
            crate::input::run(&viewer, steps, &closed).await
        })
        .await
        .map_err(|err| Status::internal(err.to_string()))??;
        Ok(Response::new(api::InputResponse {}))
    }

    #[tracing::instrument(skip_all)]
    async fn start_recording(
        &self,
        req: Request<api::StartRecordingRequest>,
    ) -> Result<Response<api::StartRecordingResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        // The recording is a file the token's user writes in the sandbox.
        permit(&claims, &req.sandbox_id, OP_FILES_WRITE)?;
        let held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let max_fps = match req.max_fps {
            0 => crate::record::DEFAULT_FPS,
            fps if fps <= crate::record::MAX_FPS => fps,
            _ => return Err(Status::invalid_argument("max_fps is at most 60")),
        };
        let sandbox_id = req.sandbox_id.clone();
        let start = crate::record::Start {
            sandbox_id: req.sandbox_id,
            path: req.path,
            user: claims.user.clone(),
            max_fps,
            bitrate: req.bitrate_kbps.saturating_mul(1000),
        };
        let ended = held.session.closed.clone();
        let (recording_id, path) = self
            .recordings
            .start(&self.api, &self.encoders, start, ended, held)
            .await?;
        self.api.audit(
            &caller(&claims),
            &sandbox_id,
            Payload::Recording(api::RecordingAudit {
                recording_id: recording_id.clone(),
                action: "started".into(),
                path: path.clone(),
            }),
            None,
        );
        Ok(Response::new(api::StartRecordingResponse {
            recording_id,
            path,
        }))
    }

    #[tracing::instrument(skip_all)]
    async fn stop_recording(
        &self,
        req: Request<api::StopRecordingRequest>,
    ) -> Result<Response<api::StopRecordingResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let _held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let summary = self
            .recordings
            .stop(&req.sandbox_id, &req.recording_id)
            .await?;
        self.api.audit(
            &caller(&claims),
            &req.sandbox_id,
            Payload::Recording(api::RecordingAudit {
                recording_id: req.recording_id.clone(),
                action: "stopped".into(),
                path: summary.path.clone(),
            }),
            None,
        );
        Ok(Response::new(api::StopRecordingResponse {
            path: summary.path,
            bytes: summary.bytes,
            duration_ms: summary.duration_ms,
            frames: summary.frames,
        }))
    }
}

/// How a display session's access is audited.
fn display_access(access: crate::rfb::Access) -> &'static str {
    match access {
        crate::rfb::Access::Control => "control",
        crate::rfb::Access::View => "view",
    }
}

/// Serves `viewer` as H.264 over a Display call, a message each way per
/// stream message.
fn relay_h264(
    mut inbound: BoxStream<api::DisplayInput>,
    viewer: crate::display::Viewer,
    access: crate::rfb::Access,
    helper: crate::h264::Helper,
    hub: Option<Arc<crate::webrtc::Hub>>,
) -> impl Stream<Item = Result<api::DisplayOutput, Status>> + Send + 'static {
    let (to_session, from_client) = tokio::sync::mpsc::channel(256);
    let (to_client, from_session) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(Ok(api::DisplayInput {
            input: Some(api::display_input::Input::Data(data)),
        })) = inbound.next().await
        {
            if to_session.send(data).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        if let Err(err) =
            crate::h264::serve(viewer, access, helper, hub, from_client, to_client).await
        {
            tracing::debug!(%err, "display session ended");
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(from_session)
        .map(|data| Ok(api::DisplayOutput { data }))
}

/// Runs an RFB server for `viewer` over a Display call's byte stream.
fn relay_rfb(
    mut inbound: BoxStream<api::DisplayInput>,
    viewer: crate::display::Viewer,
    access: crate::rfb::Access,
    name: String,
) -> impl Stream<Item = Result<api::DisplayOutput, Status>> + Send + 'static {
    use tokio::io::AsyncWriteExt as _;

    // What the client sends is small and goes through a pipe; each server
    // message goes out whole as one stream message.
    let (from_client, mut to_server) = tokio::io::duplex(64 * 1024);
    let (to_client, from_session) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        if let Err(err) = crate::rfb::serve(from_client, to_client, viewer, access, &name).await {
            tracing::debug!(%err, "display session ended");
        }
    });
    tokio::spawn(async move {
        while let Some(Ok(api::DisplayInput {
            input: Some(api::display_input::Input::Data(data)),
        })) = inbound.next().await
        {
            if to_server.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = to_server.shutdown().await;
    });
    tokio_stream::wrappers::ReceiverStream::new(from_session)
        .map(|data| Ok(api::DisplayOutput { data }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_4k_screenshot_of_noise_goes_in_pieces_under_any_message_limit() {
        use prost::Message as _;

        let (width, height) = (3840, 2160);
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let rgb: Vec<u8> = (0..width * height * 3)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let png = crate::display::png(width, height, &rgb);
        assert!(png.len() > burrow_proto::MAX_MESSAGE_BYTES);
        let pieces = pieces(&png, width, height, api::ImageFormat::Png);
        assert!(pieces.iter().all(|piece| piece.encoded_len() < 4 << 20));
        assert_eq!((pieces[0].width, pieces[0].height), (width, height));
        assert_eq!(pieces[0].format(), api::ImageFormat::Png);
        assert!(pieces[1..].iter().all(|piece| piece.width == 0));
        let joined: Vec<u8> = pieces.iter().flat_map(|piece| piece.data.clone()).collect();
        assert_eq!(joined, png);
    }

    /// Answers Fs as a guest would, so the service's message limits are what
    /// a test meets.
    struct Echo;

    #[tonic::async_trait]
    impl Access for Echo {
        type ExecStream = BoxStream<api::ExecOutput>;
        async fn exec(
            &self,
            _: Request<tonic::Streaming<api::ExecInput>>,
        ) -> Result<Response<Self::ExecStream>, Status> {
            Err(Status::unimplemented("exec"))
        }
        type AttachStream = BoxStream<api::ExecOutput>;
        async fn attach(
            &self,
            _: Request<tonic::Streaming<api::AttachInput>>,
        ) -> Result<Response<Self::AttachStream>, Status> {
            Err(Status::unimplemented("attach"))
        }
        type WatchStream = BoxStream<api::WatchEvent>;
        async fn watch(
            &self,
            _: Request<tonic::Streaming<api::WatchInput>>,
        ) -> Result<Response<Self::WatchStream>, Status> {
            Err(Status::unimplemented("watch"))
        }
        type DisplayStream = BoxStream<api::DisplayOutput>;
        async fn display(
            &self,
            _: Request<tonic::Streaming<api::DisplayInput>>,
        ) -> Result<Response<Self::DisplayStream>, Status> {
            Err(Status::unimplemented("display"))
        }
        type ScreenshotStream = BoxStream<api::ScreenshotResponse>;
        async fn screenshot(
            &self,
            _: Request<api::ScreenshotRequest>,
        ) -> Result<Response<Self::ScreenshotStream>, Status> {
            Err(Status::unimplemented("screenshot"))
        }
        type WaitForSettleStream = BoxStream<api::WaitForSettleResponse>;
        async fn wait_for_settle(
            &self,
            _: Request<api::WaitForSettleRequest>,
        ) -> Result<Response<Self::WaitForSettleStream>, Status> {
            Err(Status::unimplemented("wait_for_settle"))
        }
        async fn input(
            &self,
            _: Request<api::InputRequest>,
        ) -> Result<Response<api::InputResponse>, Status> {
            Err(Status::unimplemented("input"))
        }
        async fn start_recording(
            &self,
            _: Request<api::StartRecordingRequest>,
        ) -> Result<Response<api::StartRecordingResponse>, Status> {
            Err(Status::unimplemented("start_recording"))
        }
        async fn stop_recording(
            &self,
            _: Request<api::StopRecordingRequest>,
        ) -> Result<Response<api::StopRecordingResponse>, Status> {
            Err(Status::unimplemented("stop_recording"))
        }
        async fn fs(
            &self,
            req: Request<api::FsRequest>,
        ) -> Result<Response<api::FsResponse>, Status> {
            use api::fs_request::Op;
            use api::fs_response::Result as Outcome;
            let result = match req.into_inner().op {
                Some(Op::Write(write)) => Outcome::Written(write.data.len() as u64),
                Some(Op::Read(read)) => Outcome::Data(vec![1; read.length as usize]),
                _ => return Err(Status::unimplemented("fs")),
            };
            Ok(Response::new(api::FsResponse {
                result: Some(result),
            }))
        }
    }

    /// A full chunk goes to the node and comes back from it in one call.
    #[tokio::test]
    async fn a_full_chunk_crosses_the_access_service() {
        use api::fs_request::Op;
        use api::fs_response::Result as Outcome;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service(Echo))
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let mut client = api::access_client::AccessClient::connect(format!("http://{addr}"))
            .await
            .unwrap()
            .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES);
        let chunk = burrow_proto::MAX_FILE_CHUNK;
        let call = |op| api::FsRequest {
            sandbox_id: "sbx_a".into(),
            op: Some(op),
            ..Default::default()
        };
        let written = client
            .fs(call(Op::Write(api::FsWrite {
                data: vec![0; chunk],
                ..Default::default()
            })))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(written.result, Some(Outcome::Written(chunk as u64)));
        let read = client
            .fs(call(Op::Read(api::FsRead {
                length: chunk as u32,
                ..Default::default()
            })))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(read.result, Some(Outcome::Data(data)) if data.len() == chunk));
    }

    fn claims(ops: &[&str]) -> Claims {
        Claims::new(
            "node_a",
            "sbx_a",
            ops.iter().map(|op| op.to_string()).collect(),
            String::new(),
            300,
        )
    }

    #[test]
    fn a_token_reaches_its_own_sandbox_only() {
        let held = claims(&[OP_EXEC]);
        assert!(permit(&held, "sbx_a", OP_EXEC).is_ok());
        assert_eq!(
            permit(&held, "sbx_b", OP_EXEC).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn a_token_does_only_what_it_names() {
        let held = claims(&[OP_FILES_READ]);
        assert!(permit(&held, "sbx_a", OP_FILES_READ).is_ok());
        assert!(permit(&held, "sbx_a", OP_FILES_WRITE).is_err());
        assert!(permit(&held, "sbx_a", OP_EXEC).is_err());
        assert!(permit(&held, "sbx_a", OP_DISPLAY_VIEW).is_err());
        let view = claims(&[OP_DISPLAY_VIEW]);
        assert!(permit(&view, "sbx_a", OP_DISPLAY_VIEW).is_ok());
        assert!(permit(&view, "sbx_a", OP_DISPLAY_CONTROL).is_err());
    }

    #[test]
    fn a_view_token_opens_a_view_only_display() {
        assert_eq!(display_op(&claims(&[OP_DISPLAY_VIEW])), OP_DISPLAY_VIEW);
        assert_eq!(
            display_op(&claims(&[OP_DISPLAY_VIEW, OP_DISPLAY_CONTROL])),
            OP_DISPLAY_CONTROL
        );
    }

    #[tokio::test]
    async fn ending_a_sandbox_s_sessions_fails_their_streams() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000, i64::MAX);
        let other = sessions.open("sbx_b", 1_000, i64::MAX);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        assert_eq!(sessions.end_revoked("sbx_a", 1_000), 1);
        let item = stream.next().await.unwrap();
        assert_eq!(item.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert!(stream.next().await.is_none());
        assert!(!other.session.ended.is_cancelled());
    }

    /// A stream opened with a token lasts no longer than the token.
    #[tokio::test]
    async fn a_stream_ends_when_its_token_expires() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000, burrow_common::unix_now_ms() + 100);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        let item = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("the stream outlived its token")
            .unwrap();
        let status = item.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
        assert!(status.message().contains("expired"), "{status}");
        assert!(stream.next().await.is_none());
        assert!(sessions.open.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_finished_session_leaves_the_registry() {
        let sessions = Arc::new(Sessions::default());
        drop(sessions.open("sbx_a", 1_000, i64::MAX));
        assert_eq!(sessions.end_revoked("sbx_a", 1_000), 0);
    }

    /// A token reissued a moment after a revoke, in the same second, keeps
    /// its session.
    #[tokio::test]
    async fn a_session_from_a_token_issued_after_the_revoke_is_kept() {
        let sessions = Arc::new(Sessions::default());
        let before = sessions.open("sbx_a", 1_793_000_000_400, i64::MAX);
        let after = sessions.open("sbx_a", 1_793_000_000_600, i64::MAX);
        assert_eq!(sessions.end_revoked("sbx_a", 1_793_000_000_500), 1);
        assert!(before.session.ended.is_cancelled());
        assert!(!after.session.ended.is_cancelled());
    }

    /// A command a revoked token started or typed into is killed however long
    /// ago its stream ended; one only a later token drove, or one on another
    /// sandbox, is left alone.
    #[tokio::test]
    async fn a_revoke_takes_every_command_its_tokens_drove() {
        let sessions = Arc::new(Sessions::default());
        let old = sessions.open("sbx_a", 400, i64::MAX);
        let new = sessions.open("sbx_a", 600, i64::MAX);
        let elsewhere = sessions.open("sbx_b", 400, i64::MAX);
        assert!(!sessions.own("sbx_a", "cmd_1", &old.session));
        assert!(!sessions.own("sbx_a", "cmd_2", &new.session));
        assert!(!sessions.own("sbx_a", "cmd_3", &new.session));
        assert!(!sessions.own("sbx_a", "cmd_3", &old.session));
        assert!(!sessions.own("sbx_b", "cmd_1", &elsewhere.session));
        drop((old, new, elsewhere));
        assert_eq!(sessions.take_revoked("sbx_a", 500), ["cmd_1", "cmd_3"]);
        assert!(sessions.take_revoked("sbx_a", 500).is_empty());
        assert_eq!(sessions.take_revoked("sbx_a", 700), ["cmd_2"]);
        assert_eq!(sessions.take_revoked("sbx_b", 500), ["cmd_1"]);
    }

    /// A command whose id arrives after a revoke has already ended its
    /// session is killed on the spot rather than missed.
    #[tokio::test]
    async fn a_command_noted_after_its_session_was_ended_is_killed() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 400, i64::MAX);
        sessions.end_revoked("sbx_a", 500);
        assert!(sessions.take_revoked("sbx_a", 500).is_empty());
        assert!(sessions.own("sbx_a", "cmd_1", &held.session));
    }

    /// A renewed stream carries on past the token it was opened with.
    #[tokio::test]
    async fn a_renewed_stream_outlives_its_first_token() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000, burrow_common::unix_now_ms() + 200);
        held.session.extend(burrow_common::unix_now_ms() + 60_000);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        let outlived = tokio::time::timeout(Duration::from_millis(600), stream.next()).await;
        assert!(outlived.is_err(), "the stream ended with its first token");
    }

    /// A renewal does not shield a stream from a revoke of the token that
    /// opened it.
    #[tokio::test]
    async fn a_revoke_ends_a_renewed_stream() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000, burrow_common::unix_now_ms() + 60_000);
        held.session.extend(burrow_common::unix_now_ms() + 120_000);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        assert_eq!(sessions.end_revoked("sbx_a", 1_000), 1);
        let status = stream.next().await.unwrap().unwrap_err();
        assert!(status.message().contains("revoked"), "{status}");
        assert!(stream.next().await.is_none());
    }

    /// A renewal for an earlier expiry than the one in force changes nothing.
    #[tokio::test]
    async fn a_renewal_never_shortens_a_stream() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000, burrow_common::unix_now_ms() + 60_000);
        held.session.extend(burrow_common::unix_now_ms() + 100);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        let outlived = tokio::time::timeout(Duration::from_millis(500), stream.next()).await;
        assert!(outlived.is_err(), "the renewal cut the stream short");
    }

    /// Only a fresh token for the same sandbox, op and user, signed by the
    /// orchestrator for this node, renews a stream.
    #[test]
    fn a_renewal_is_the_same_grant_freshly_issued() {
        let dir = tempfile::tempdir().unwrap();
        let signer = burrow_common::access::Signer::open(&dir.path().join("key")).unwrap();
        let keys = RwLock::new(Keys::default());
        apply_keys(
            &keys,
            &[burrow_proto::node::v1::AccessKey {
                kid: signer.kid().to_string(),
                public_key: signer.public_key().to_vec(),
            }],
        );
        let token = |sandbox: &str, ops: &[&str], user: &str| {
            let claims = Claims::new(
                "node_a",
                sandbox,
                ops.iter().map(|op| op.to_string()).collect(),
                user.to_string(),
                300,
            );
            signer.sign(&claims).unwrap()
        };
        let renewal = |token: &str| -> Result<(), Status> {
            let claims = verify(&keys, token, "node_a")?;
            renews(&claims, "sbx_a", OP_EXEC, "dev")
        };
        assert!(renewal(&token("sbx_a", &[OP_EXEC], "dev")).is_ok());
        assert!(renewal(&token("sbx_b", &[OP_EXEC], "dev")).is_err());
        assert!(renewal(&token("sbx_a", &[OP_FILES_READ], "dev")).is_err());
        assert!(renewal(&token("sbx_a", &[OP_EXEC], "")).is_err());
        assert!(renewal(&token("sbx_a", &[OP_EXEC], "root")).is_err());
        let elsewhere = signer
            .sign(&Claims::new(
                "node_b",
                "sbx_a",
                vec![OP_EXEC.into()],
                "dev".into(),
                300,
            ))
            .unwrap();
        assert!(renewal(&elsewhere).is_err());
        assert!(renewal("not a token").is_err());
    }
}
