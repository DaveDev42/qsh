//! `tunnel.open_many`: several forwards on one connection (ADR-0070).
//!
//! [`Ops::tunnel_open_many`] connects once, opens every forward in
//! command-line order on that connection and returns a [`TunnelManyHold`],
//! the multi-forward twin of [`TunnelHold`](super::TunnelHold): the caller
//! renders [`TunnelManyHold::data`] once and then holds it. With
//! `--supervise` one supervisor ([`super::supervise`]) keeps the connection
//! for all of them.
//!
//! The first open is never supervised (ADR-0023). By default one failing
//! forward fails the call and everything already opened is closed again;
//! with `allow_partial` the failure is reported as an `ok: false` element
//! and the rest stay up. That policy is [`open_all`], a state machine over a
//! [`ForwardOpener`], so it is tested without a network.
//!
//! **Where the authorization is.** Nowhere here, as for one forward: each
//! forward is its own request to the peer's ACL choke point (`-R` at
//! `RemoteForwardOpen`, `-L`/`-D` at every `TCP_CONNECT`). Nothing in this
//! module caches a decision across forwards (ADR-0070 decision 4-2).

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use qsh_proto::wire::{self, ForwardDirection};
use qsh_proto::{
    CliError, ErrorCode, ForwardOpenReq, ForwardResult, TunnelOpenMany, TunnelOpenManyReq,
};

use super::forward_set::{ParsedForward, validate_forward_set, with_index};
use super::supervise::{self, ForwardTag, RemoteHandle, RemoteSet, SuperviseTask};
use super::{
    LifecycleIds, Supervision, TunnelCloseSignal, map_local_forward_error,
    remote_forward_open_from_spec, remote_tunnel_dto, require_dial_filter_capability,
};
use crate::ops::session::Connected;
use crate::ops::{OpError, Ops};
use crate::tunnel::local::ForwardCarrier;
use crate::tunnel::remote::RemoteForwardAcceptor;
use crate::tunnel::{DynamicForwardHandle, LocalForwardHandle};

/// What the open policy needs from the thing that really opens forwards.
/// The real one talks to a peer; a test's records the calls.
pub(crate) trait ForwardOpener {
    /// What an opened forward is; handed back to [`Self::close`] to undo.
    type Open;

    /// Open the forward at `index`.
    fn open(&mut self, index: usize, forward: &ParsedForward) -> Result<Self::Open, OpError>;

    /// Undo an open that is being abandoned (listener closed, `-R`
    /// registration closed on the peer). Best effort.
    fn close(&mut self, index: usize, opened: Self::Open);
}

/// The outcome of [`open_all`]: one entry per forward, in command-line
/// order.
pub(crate) type OpenedSet<T> = Vec<Result<T, OpError>>;

/// The open policy of ADR-0070 decision 2-3/2-4.
///
/// Opens `forwards` in order. Without `allow_partial` the first failure
/// closes everything already opened, **latest first**, and is the error
/// (`details.forward_index` names it). With `allow_partial` a failure is
/// kept as an element and the rest go on; the call fails, with the first
/// failure's error, only when nothing opened at all.
pub(crate) fn open_all<O: ForwardOpener>(
    opener: &mut O,
    forwards: &[ParsedForward],
    allow_partial: bool,
) -> Result<OpenedSet<O::Open>, OpError> {
    let mut outcomes: OpenedSet<O::Open> = Vec::with_capacity(forwards.len());
    let mut first_failure: Option<OpError> = None;
    for (index, forward) in forwards.iter().enumerate() {
        match opener.open(index, forward) {
            Ok(opened) => outcomes.push(Ok(opened)),
            Err(err) => {
                let err = with_index(err, index);
                if !allow_partial {
                    abandon(opener, outcomes);
                    return Err(err);
                }
                first_failure.get_or_insert_with(|| err.clone());
                outcomes.push(Err(err));
            }
        }
    }
    if outcomes.iter().all(Result::is_err) {
        let err = first_failure
            .unwrap_or_else(|| OpError::new(ErrorCode::InvalidArgument, "no forward was given"));
        return Err(err);
    }
    Ok(outcomes)
}

/// Close what is open, latest first.
fn abandon<O: ForwardOpener>(opener: &mut O, outcomes: OpenedSet<O::Open>) {
    for (index, outcome) in outcomes.into_iter().enumerate().rev() {
        if let Ok(opened) = outcome {
            opener.close(index, opened);
        }
    }
}

/// The `error` object of a failed element.
fn cli_error(err: &OpError) -> CliError {
    CliError {
        code: err.code.clone(),
        message: err.message.clone(),
        retryable: err.retryable,
        details: err.details.clone(),
    }
}

/// What a forward of an open call holds on this side.
enum Resource {
    Local(LocalForwardHandle),
    Dynamic(DynamicForwardHandle),
    /// A `-R`: the registration is the peer's, the acceptor is shared
    /// ([`ManyRemote`]).
    Remote,
}

/// One forward the call holds.
struct HeldForward {
    /// Position on the command line.
    key: usize,
    tunnel_id: String,
    mode: &'static str,
    resource: Resource,
}

/// An opened forward before the call is assembled.
struct OpenedForward {
    held: HeldForward,
    result: ForwardResult,
    /// The `-R` request and answer, kept for the supervisor.
    remote: Option<(wire::RemoteForwardOpen, wire::RemoteForwardOpened)>,
}

/// How the `-R` forwards of a call are kept.
enum ManyRemote {
    None,
    /// One acceptor serves every registration of the connection.
    Direct {
        acceptor: RemoteForwardAcceptor,
        ids: Vec<(usize, String)>,
    },
    /// The supervisor owns the registrations; this only says goodbye.
    Supervised(RemoteHandle),
}

/// The real [`ForwardOpener`]: opens on one connection.
struct ConnectionOpener<'a> {
    conn: &'a mut Connected,
    connection: qsh_transport::Connection,
    wiring: Option<supervise::Wiring>,
    acceptor: Option<RemoteForwardAcceptor>,
    host: &'a str,
}

impl ForwardOpener for ConnectionOpener<'_> {
    type Open = OpenedForward;

    fn open(&mut self, index: usize, forward: &ParsedForward) -> Result<OpenedForward, OpError> {
        match forward {
            ParsedForward::Local(spec) => {
                let view = self.wiring.as_mut().map(|w| w.view_for(index));
                let connection = self.connection.clone();
                let handle = self.conn.runtime().block_on(async {
                    match view {
                        Some(view) => LocalForwardHandle::start_supervised(spec, view).await,
                        None => LocalForwardHandle::start(spec, connection).await,
                    }
                });
                let handle = handle.map_err(map_local_forward_error)?;
                let tunnel = handle.tunnel(self.host);
                Ok(OpenedForward {
                    result: ForwardResult::from_tunnel(index as u32, &tunnel),
                    held: HeldForward {
                        key: index,
                        tunnel_id: tunnel.tunnel_id,
                        mode: "local",
                        resource: Resource::Local(handle),
                    },
                    remote: None,
                })
            }
            ParsedForward::Dynamic { bind, listen_port } => {
                let view = self.wiring.as_mut().map(|w| w.view_for(index));
                let connection = self.connection.clone();
                let handle = self.conn.runtime().block_on(async {
                    match view {
                        Some(view) => {
                            DynamicForwardHandle::start_supervised(
                                bind.as_deref(),
                                *listen_port,
                                view,
                            )
                            .await
                        }
                        None => {
                            DynamicForwardHandle::start(bind.as_deref(), *listen_port, connection)
                                .await
                        }
                    }
                });
                let handle = handle.map_err(map_local_forward_error)?;
                let tunnel = handle.dynamic_tunnel(self.host);
                Ok(OpenedForward {
                    result: ForwardResult::from_dynamic(index as u32, &tunnel),
                    held: HeldForward {
                        key: index,
                        tunnel_id: tunnel.tunnel_id,
                        mode: "dynamic",
                        resource: Resource::Dynamic(handle),
                    },
                    remote: None,
                })
            }
            ParsedForward::Remote(spec) => {
                if self.acceptor.is_none() {
                    let connection = self.connection.clone();
                    self.acceptor = Some(
                        self.conn
                            .runtime()
                            .block_on(RemoteForwardAcceptor::spawn(connection)),
                    );
                }
                let open_req = remote_forward_open_from_spec(spec);
                let sent = open_req.clone();
                let opened = self.conn.run(move |s| Box::pin(s.rfwd_open(open_req)))?;
                if let Some(acceptor) = &self.acceptor {
                    acceptor.register(opened.forward_id.clone(), spec.host.clone(), spec.host_port);
                }
                let tunnel = remote_tunnel_dto(spec, &opened, self.host);
                Ok(OpenedForward {
                    result: ForwardResult::from_tunnel(index as u32, &tunnel),
                    held: HeldForward {
                        key: index,
                        tunnel_id: tunnel.tunnel_id,
                        mode: "remote",
                        resource: Resource::Remote,
                    },
                    remote: Some((sent, opened)),
                })
            }
        }
    }

    fn close(&mut self, _index: usize, opened: OpenedForward) {
        // A listener closes by dropping; a `-R` is asked to close on the
        // peer first, as `TunnelHold::close` does.
        if let Some((_, answer)) = &opened.remote {
            if let Some(acceptor) = &self.acceptor {
                acceptor.unregister(&answer.forward_id);
            }
            let close_req = wire::RemoteForwardClose {
                forward_id: answer.forward_id.clone(),
            };
            let _ = self.conn.run(move |s| Box::pin(s.rfwd_close(close_req)));
        }
        drop(opened);
    }
}

/// The forwards of a `tunnel.open_many` call, held until one end or all.
///
/// Field order is drop order: the listeners abort while the runtime they
/// run on still exists, the acceptor and the supervisor go before `conn`.
pub struct TunnelManyHold {
    forwards: Vec<HeldForward>,
    remote: ManyRemote,
    supervisor: Option<SuperviseTask>,
    conn: Connected,
    data: TunnelOpenMany,
}

/// How a held call ended.
struct ManyEnding {
    err: OpError,
}

impl TunnelManyHold {
    /// The envelope payload: one element per forward, in command-line
    /// order, failed ones included under `--allow-partial`.
    pub fn data(&self) -> &TunnelOpenMany {
        &self.data
    }

    fn facts(&self, forward: &HeldForward) -> LifecycleIds {
        LifecycleIds {
            tunnel_id: forward.tunnel_id.clone(),
            mode: forward.mode.to_string(),
            supervise: self.supervisor.is_some(),
            forward_index: Some(forward.key),
        }
    }

    /// Emit the `tunnel_opened` lifecycle record once per forward
    /// (ADR-0070 decision 3-5).
    pub fn announce_opened(&self) {
        for forward in &self.forwards {
            self.facts(forward).opened();
        }
    }

    /// The runtime this call runs on; see
    /// [`TunnelHold::runtime_handle`](super::TunnelHold::runtime_handle).
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.conn.runtime().handle().clone()
    }

    /// Block until no forward is left, and say why. A forward that ends
    /// while others go on is reported with a `tunnel_ended` lifecycle line
    /// and does not end the call (ADR-0070 decision 3-4); the call ends,
    /// with the error of the last forward to end, when none is left.
    pub fn hold(mut self) -> OpError {
        let handle = self.runtime_handle();
        let supervise = self.supervisor.is_some();
        let ending = {
            let forwards = &mut self.forwards;
            let supervisor = &mut self.supervisor;
            let conn = &mut self.conn;
            handle.block_on(wait_for_end(forwards, supervisor, conn, supervise))
        };
        self.close();
        ending.err
    }

    /// [`Self::hold`] that also returns when `shutdown` resolves: `None`
    /// then, a deliberate end that is not a failure.
    pub fn hold_until(mut self, shutdown: impl Future<Output = ()>) -> Option<OpError> {
        let handle = self.runtime_handle();
        let supervise = self.supervisor.is_some();
        let outcome = {
            let forwards = &mut self.forwards;
            let supervisor = &mut self.supervisor;
            let conn = &mut self.conn;
            handle.block_on(async move {
                tokio::select! {
                    ended = wait_for_end(forwards, supervisor, conn, supervise) => Some(ended),
                    () = shutdown => None,
                }
            })
        };
        self.close();
        outcome.map(|ending| ending.err)
    }

    /// [`Self::hold`] that also returns early, as a deliberate close, when
    /// `close_rx` delivers a reply channel; see
    /// [`TunnelHold::hold_until_closed`](super::TunnelHold).
    fn hold_until_closed(
        mut self,
        close_rx: tokio::sync::oneshot::Receiver<std::sync::mpsc::Sender<()>>,
    ) -> Option<OpError> {
        enum Outcome {
            Died(OpError),
            Closed(std::sync::mpsc::Sender<()>),
        }
        let handle = self.runtime_handle();
        let supervise = self.supervisor.is_some();
        let outcome = {
            let forwards = &mut self.forwards;
            let supervisor = &mut self.supervisor;
            let conn = &mut self.conn;
            handle.block_on(async move {
                tokio::select! {
                    ended = wait_for_end(forwards, supervisor, conn, supervise) => {
                        Outcome::Died(ended.err)
                    }
                    Ok(ack_tx) = close_rx => Outcome::Closed(ack_tx),
                }
            })
        };
        self.close();
        match outcome {
            Outcome::Died(err) => Some(err),
            Outcome::Closed(ack_tx) => {
                let _ = ack_tx.send(());
                None
            }
        }
    }

    /// Tear everything down: `-R` registrations are closed on the peer
    /// first (best effort), then the listeners, the supervisor and the
    /// connection go.
    pub fn close(mut self) {
        match &self.remote {
            ManyRemote::Direct { acceptor, ids } => {
                for (_, forward_id) in ids {
                    acceptor.unregister(forward_id);
                    let close_req = wire::RemoteForwardClose {
                        forward_id: forward_id.clone(),
                    };
                    let _ = self.conn.run(move |s| Box::pin(s.rfwd_close(close_req)));
                }
            }
            ManyRemote::Supervised(handle) => {
                let handle = handle.clone();
                self.conn.runtime().block_on(handle.close_best_effort());
            }
            ManyRemote::None => {}
        }
        drop(self.forwards);
        drop(self.remote);
        drop(self.supervisor.take());
        self.conn.close();
    }
}

/// The first listener of `forwards` to fail fatally, as the forward's key
/// and the error. Never resolves when there is no listener.
async fn first_listener_failure(forwards: &mut [HeldForward]) -> (usize, OpError) {
    type Failure<'a> = Pin<Box<dyn Future<Output = (usize, OpError)> + Send + 'a>>;
    let mut waits: Vec<Failure<'_>> = Vec::new();
    for forward in forwards.iter_mut() {
        let key = forward.key;
        match &mut forward.resource {
            Resource::Local(local) => waits.push(Box::pin(async move {
                let err = local.wait().await;
                (
                    key,
                    OpError::new(
                        ErrorCode::ConnectionFailed,
                        format!("the local forward's listener failed: {err}"),
                    ),
                )
            })),
            Resource::Dynamic(dynamic) => waits.push(Box::pin(async move {
                let err = dynamic.wait().await;
                (
                    key,
                    OpError::new(
                        ErrorCode::ConnectionFailed,
                        format!("the dynamic forward's listener failed: {err}"),
                    ),
                )
            })),
            Resource::Remote => {}
        }
    }
    if waits.is_empty() {
        return std::future::pending().await;
    }
    std::future::poll_fn(|cx| {
        for wait in &mut waits {
            if let Poll::Ready(done) = wait.as_mut().poll(cx) {
                return Poll::Ready(done);
            }
        }
        Poll::Pending
    })
    .await
}

/// The wait [`TunnelManyHold::hold`] and its siblings share.
async fn wait_for_end(
    forwards: &mut Vec<HeldForward>,
    supervisor: &mut Option<SuperviseTask>,
    conn: &mut Connected,
    supervise: bool,
) -> ManyEnding {
    enum Event {
        Listener(usize, OpError),
        Ended(usize, OpError),
        Carrier(OpError, Option<&'static str>),
    }
    let ended_line = |forward: &HeldForward, err: &OpError, cause: Option<&str>| {
        let ids = LifecycleIds {
            tunnel_id: forward.tunnel_id.clone(),
            mode: forward.mode.to_string(),
            supervise,
            forward_index: Some(forward.key),
        };
        ids.ended(err, cause);
    };
    loop {
        let event = {
            let carrier = async {
                match supervisor {
                    Some(supervisor) => match supervisor.next_event().await {
                        supervise::SuperviseEvent::Ended(end) => Event::Ended(end.key, end.err),
                        supervise::SuperviseEvent::Over(supervise::SuperviseEnd::Failed(err)) => {
                            Event::Carrier(err, None)
                        }
                    },
                    None => {
                        let (err, cause) = conn.wait_dead_with_cause().await;
                        Event::Carrier(err, cause)
                    }
                }
            };
            tokio::select! {
                (key, err) = first_listener_failure(forwards) => Event::Listener(key, err),
                event = carrier => event,
            }
        };
        match event {
            Event::Listener(key, err) | Event::Ended(key, err) => {
                if let Some(at) = forwards.iter().position(|f| f.key == key) {
                    let forward = forwards.remove(at);
                    ended_line(&forward, &err, None);
                }
                if forwards.is_empty() {
                    return ManyEnding { err };
                }
            }
            Event::Carrier(err, cause) => {
                for forward in forwards.iter() {
                    ended_line(forward, &err, cause);
                }
                return ManyEnding { err };
            }
        }
    }
}

impl Ops {
    /// `tunnel.open_many` (ADR-0070): two or more forwards, mixed `-L`,
    /// `-R` and `-D`, on one connection to one peer.
    ///
    /// Everything that can be refused without a peer is refused first
    /// ([`validate_forward_set`]); then the route is resolved and one
    /// connection made, `-D`'s capability gate runs once for the call, and
    /// the forwards open in command-line order under [`open_all`]'s
    /// policy. The returned [`TunnelManyHold`] is the call: render
    /// [`TunnelManyHold::data`] once and hold it.
    pub fn tunnel_open_many(&self, req: TunnelOpenManyReq) -> Result<TunnelManyHold, OpError> {
        let forwards = validate_forward_set(&req)?;
        let liveness = self.liveness()?;
        let (conn, seed) = self.connect_keeping_target(&req.host, liveness.tuning())?;
        let supervision =
            match self.supervision(req.supervise_ms, req.accept_hold_ms, seed, &conn, &liveness) {
                Ok(supervision) => supervision,
                Err(err) => {
                    conn.close();
                    return Err(err);
                }
            };
        if forwards.iter().any(ParsedForward::is_dynamic)
            && let Err(err) = require_dial_filter_capability(conn.capabilities())
        {
            conn.close();
            return Err(err);
        }
        Self::open_many_on(conn, &req, &forwards, supervision)
    }

    /// The post-connect half of [`Self::tunnel_open_many`].
    fn open_many_on(
        mut conn: Connected,
        req: &TunnelOpenManyReq,
        forwards: &[ParsedForward],
        supervision: Option<Supervision>,
    ) -> Result<TunnelManyHold, OpError> {
        let connection = conn.connection();
        let (supervision, wiring) = match supervision {
            Some(supervision) => {
                let initial = ForwardCarrier::Direct(connection.clone());
                let accept_hold = supervision.accept_hold;
                let recovery = supervision.recovery;
                let wiring = conn
                    .runtime()
                    .block_on(async { supervise::Wiring::new(initial, &recovery, accept_hold) });
                (Some(supervision), Some(wiring))
            }
            None => (None, None),
        };
        let mut opener = ConnectionOpener {
            conn: &mut conn,
            connection,
            wiring,
            acceptor: None,
            host: &req.host,
        };
        let outcomes = open_all(&mut opener, forwards, req.allow_partial);
        let ConnectionOpener {
            wiring, acceptor, ..
        } = opener;
        let outcomes = match outcomes {
            Ok(outcomes) => outcomes,
            Err(err) => {
                drop(wiring);
                drop(acceptor);
                conn.close();
                return Err(err);
            }
        };
        let mut held = Vec::new();
        let mut results = Vec::with_capacity(outcomes.len());
        let mut remote_entries = Vec::new();
        for (index, outcome) in outcomes.into_iter().enumerate() {
            match outcome {
                Ok(opened) => {
                    let OpenedForward {
                        held: forward,
                        result,
                        remote,
                    } = opened;
                    if let Some((sent, answer)) = remote {
                        remote_entries.push((forward.key, sent, answer));
                    }
                    results.push(result);
                    held.push(forward);
                }
                Err(err) => results.push(ForwardResult::failed(index as u32, cli_error(&err))),
            }
        }
        let data = TunnelOpenMany {
            host: req.host.clone(),
            supervised: supervision.is_some(),
            forwards: results,
        };
        let Some(supervision) = supervision else {
            let remote = match acceptor {
                Some(acceptor) => ManyRemote::Direct {
                    acceptor,
                    ids: remote_entries
                        .iter()
                        .map(|(key, _, answer)| (*key, answer.forward_id.clone()))
                        .collect(),
                },
                None => ManyRemote::None,
            };
            return Ok(TunnelManyHold {
                forwards: held,
                remote,
                supervisor: None,
                conn,
                data,
            });
        };
        let Supervision {
            seed,
            fingerprint,
            total,
            accept_hold: _,
            recovery,
            tuning,
        } = supervision;
        let parts = match Self::supervision_parts(&mut conn, seed) {
            Ok(parts) => parts,
            Err(err) => {
                drop(held);
                drop(acceptor);
                conn.close();
                return Err(err);
            }
        };
        let (remote_set, remote) = match (acceptor, remote_entries.is_empty()) {
            (Some(acceptor), false) => {
                let (set, handle) = RemoteSet::new(acceptor, remote_entries);
                (Some(set), ManyRemote::Supervised(handle))
            }
            _ => (None, ManyRemote::None),
        };
        let tags = held
            .iter()
            .map(|f| ForwardTag::new(f.key, f.tunnel_id.clone(), f.mode, true))
            .collect();
        let require_dial_filter = forwards.iter().any(ParsedForward::is_dynamic);
        let Some(wiring) = wiring else {
            conn.close();
            return Err(OpError::new(
                ErrorCode::Internal,
                "a supervised call lost its wiring",
            ));
        };
        let task = conn.runtime().block_on(async {
            supervise::spawn(
                wiring,
                supervise::Params {
                    route: parts.route,
                    fingerprint,
                    require_dial_filter,
                    total,
                    forwards: tags,
                    recovery,
                    tuning,
                },
                parts.session,
                remote_set,
            )
        });
        Ok(TunnelManyHold {
            forwards: held,
            remote,
            supervisor: Some(task),
            conn,
            data,
        })
    }

    /// [`Self::tunnel_open_many`] for a long-running host process that
    /// holds the call itself, the twin of [`Self::tunnel_open_and_hold`]:
    /// the call is kept alive on a background thread and registered in this
    /// `Ops`' hold table under **each** of its forwards' `tunnel_id`s, so a
    /// same-process `tunnel.close` of any of them closes the whole call
    /// (they share one connection). A nonzero `supervise_ms` is refused
    /// before anything connects.
    pub fn tunnel_open_many_and_hold(
        &self,
        req: TunnelOpenManyReq,
    ) -> Result<TunnelOpenMany, OpError> {
        super::reject_supervise_for_and_hold(req.supervise_ms)?;
        let hold = self.tunnel_open_many(req)?;
        let data = hold.data().clone();
        let ids: Vec<String> = data
            .forwards
            .iter()
            .filter_map(|f| f.tunnel_id.clone())
            .collect();
        self.register_many_hold(hold, ids);
        Ok(data)
    }

    fn register_many_hold(&self, hold: TunnelManyHold, ids: Vec<String>) {
        use std::sync::{Arc, Mutex};
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let shared: Arc<Mutex<Option<tokio::sync::oneshot::Sender<std::sync::mpsc::Sender<()>>>>> =
            Arc::new(Mutex::new(Some(close_tx)));
        {
            let mut table = self
                .tunnel_holds
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for id in &ids {
                // Each id gets its own signal; whichever fires first
                // forwards its reply channel to the one holder.
                let (tx, rx) = tokio::sync::oneshot::channel::<std::sync::mpsc::Sender<()>>();
                table.insert(id.clone(), tx as TunnelCloseSignal);
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    if let Ok(ack) = rx.blocking_recv() {
                        let first = shared
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take();
                        if let Some(first) = first {
                            let _ = first.send(ack);
                        }
                    }
                });
            }
        }
        let holds = std::sync::Arc::clone(&self.tunnel_holds);
        std::thread::spawn(move || {
            let outcome = hold.hold_until_closed(close_rx);
            if let Some(err) = outcome {
                let mut table = holds
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for id in &ids {
                    table.remove(id);
                }
                tracing::warn!(%err, "qsh: a held multi-forward tunnel ended on its own");
            }
        });
    }
}

/// Build the request the CLI sends for forwards parsed from `-L`/`-R`/`-D`
/// flags: kept here so a frontend only shuttles parsed halves.
pub fn forward_open_req_from_spec(
    direction: ForwardDirection,
    spec: &wire::ForwardSpec,
) -> ForwardOpenReq {
    ForwardOpenReq {
        mode: match direction {
            ForwardDirection::Local => "local",
            ForwardDirection::Remote => "remote",
        }
        .to_string(),
        bind: spec.bind.clone(),
        listen_port: u32::from(spec.listen_port),
        forward_host: Some(spec.host.clone()),
        forward_port: Some(u32::from(spec.host_port)),
    }
}

/// The `-D` counterpart of [`forward_open_req_from_spec`].
pub fn dynamic_open_req_from_spec(spec: &wire::DynamicSpec) -> ForwardOpenReq {
    ForwardOpenReq {
        mode: "dynamic".to_string(),
        bind: spec.bind.clone(),
        listen_port: u32::from(spec.listen_port),
        forward_host: None,
        forward_port: None,
    }
}

#[cfg(test)]
mod tests;
