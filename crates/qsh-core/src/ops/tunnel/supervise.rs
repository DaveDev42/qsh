//! The supervisor of a `--supervise` tunnel (ADR-0023).
//!
//! One task per tunnel, living inside the process that opened it
//! (decision 3). A `tunnel.open_many` call (ADR-0070) has one task for all
//! of its forwards: they share the connection, so they are lost, re-dialed
//! and re-established together. It owns the control stream of the current connection, a
//! `PathWatch` over it, and the `watch` channel the `-L`/`-D` accept loops
//! read their carrier from. It never touches the listener or the tunnel id.
//!
//! The carrier is a QUIC connection the supervisor re-dials to the address
//! the first open resolved. (ADR-0068 retired the other route, the one that
//! asked this machine's `qsh listen` daemon again.)
//!
//! ```text
//!   monitor ── path dead / control stream gone ──▶ Disconnected ──▶ attempt
//!      ▲                                                              │
//!      └──────── Live(new carrier) ◀── fingerprint + capability ◀─────┘
//! ```
//!
//! A carrier only becomes `Live` after the peer's TLS fingerprint matches the
//! first open's and the capability the first open relied on is still offered
//! (decisions 7-2 and 7-3). `-L`/`-D` send no control message on the new
//! connection: the peer authorizes every `TCP_CONNECT` per stream
//! (decision 8).
//!
//! The pure decisions (spacing, budget, retryability) live in
//! [`crate::tunnel::supervise`]; this module is the I/O around them.

use std::sync::Arc;
use std::time::Duration;

use qsh_proto::{ErrorCode, wire};
use rand::SeedableRng as _;
use rand::rngs::StdRng;
use serde::Serialize;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

use crate::client::pathwatch::{PathWatch, watch_path_with_wake};
use crate::client::reconnect::PathBinder;
use crate::client::wake::{self, WakeEvent};
use crate::client::{ControlIn, Session};
use crate::ops::exec::map_client_error;
use crate::ops::session::{Link, RecoveryConfig, probe_alive};
use crate::ops::{OpError, PeerTarget};
use crate::reconnect::{ReconnectCause, classify_connection_error};
use crate::tunnel::carrier::{ActivityHook, CarrierState, CarrierView, HoldSignal, hold_gate};
use crate::tunnel::local::ForwardCarrier;
use crate::tunnel::supervise::TARGET;
use crate::tunnel::supervise::backoff::{Backoff, Pacer, Waited};
use crate::tunnel::supervise::budget::Budget;
use crate::tunnel::supervise::classify::{Disposition, Source, classify};

mod remote;
pub(super) use remote::{RemoteHandle, RemoteSet};

/// The channel ends a supervised forward is built around. Created before
/// the listeners so each accept loop can be handed its [`CarrierView`], and
/// consumed by [`spawn`] once the forwards' `tunnel_id`s are known.
pub(super) struct Wiring {
    /// The view every forward starts from; a forward's own view adds its
    /// denial tag and accept-hold gate.
    base: CarrierView,
    tx: watch::Sender<CarrierState>,
    watch: PathWatch,
    denied_tx: mpsc::UnboundedSender<(usize, Arc<ForwardCarrier>)>,
    denied_rx: mpsc::UnboundedReceiver<(usize, Arc<ForwardCarrier>)>,
    initial: Arc<ForwardCarrier>,
    /// `--accept-hold`: how long a connection that arrives while
    /// disconnected may be kept.
    accept_hold: Option<Duration>,
    /// The supervisor's ends of the accept-hold gates, one per forward
    /// (the cap of held connections is per forward, ADR-0070 decision 1-8).
    holds: Vec<HoldSignal>,
}

impl Wiring {
    /// Wire supervised forwards over `initial`, the carrier the first open
    /// succeeded on. `accept_hold` is `--accept-hold` (decision 19): how
    /// long a connection that arrives while disconnected may be kept.
    pub(super) fn new(
        initial: ForwardCarrier,
        recovery: &RecoveryConfig,
        accept_hold: Option<Duration>,
    ) -> Self {
        let initial = Arc::new(initial);
        let (tx, rx) = watch::channel(CarrierState::Live(Arc::clone(&initial)));
        let watch = PathWatch::new(recovery.watch);
        let (denied_tx, denied_rx) = mpsc::unbounded_channel();
        let hook_watch = watch.clone();
        let activity: ActivityHook = Arc::new(move || hook_watch.activity());
        let base = CarrierView::watching(rx, Some(activity));
        Self {
            base,
            tx,
            watch,
            denied_tx,
            denied_rx,
            initial,
            accept_hold,
            holds: Vec::new(),
        }
    }

    /// The view to start a single forward's listener with.
    pub(super) fn view(&mut self) -> CarrierView {
        self.view_for(0)
    }

    /// The view for the forward numbered `key`: its own denial tag and its
    /// own accept-hold gate.
    pub(super) fn view_for(&mut self, key: usize) -> CarrierView {
        let mut view = self.base.clone().with_denied(key, self.denied_tx.clone());
        if let Some(window) = self.accept_hold {
            let (gate, signal) = hold_gate(window);
            view = view.with_hold(gate);
            self.holds.push(signal);
        }
        view
    }
}

/// Everything else the supervisor needs, all fixed at the first open.
pub(super) struct Params {
    /// How the carrier is found again.
    pub(super) route: Route,
    /// The peer fingerprint the first open verified (decision 7-2).
    pub(super) fingerprint: String,
    /// Whether the tunnel relies on `dial-filter.v1` (`-D`, decision 7-3).
    pub(super) require_dial_filter: bool,
    /// The disconnection budget (`--supervise`).
    pub(super) total: Duration,
    /// The forwards this supervisor keeps, in command-line order.
    pub(super) forwards: Vec<ForwardTag>,
    pub(super) recovery: RecoveryConfig,
    /// `[transport]` as read at the first open; every redial uses it.
    pub(super) tuning: qsh_transport::TransportTuning,
}

/// One forward a supervisor keeps: what its diagnostic lines name.
pub(super) struct ForwardTag {
    /// The forward's position on the command line; the key its denials and
    /// its end are reported under.
    pub(super) key: usize,
    pub(super) tunnel_id: String,
    /// `"local"`, `"remote"` or `"dynamic"`.
    pub(super) mode: &'static str,
    /// Whether the lines carry `forward_index` (a `tunnel.open_many` call).
    pub(super) numbered: bool,
    /// Cleared when this forward ended on its own while others went on.
    live: bool,
}

impl ForwardTag {
    pub(super) fn new(key: usize, tunnel_id: String, mode: &'static str, numbered: bool) -> Self {
        Self {
            key,
            tunnel_id,
            mode,
            numbered,
            live: true,
        }
    }
}

/// A forward that ended while the others kept going (ADR-0070 decision
/// 3-4).
pub(super) struct ForwardEnd {
    pub(super) key: usize,
    pub(super) err: OpError,
}

/// How a lost carrier is found again (decision 4).
pub(super) struct Route {
    /// The resolved peer; re-dialed as is, never re-resolved from
    /// `hosts.toml`.
    pub(super) target: Box<PeerTarget>,
    /// Shared with the tunnel's `Connected`, so closing the tunnel
    /// closes the current pair.
    pub(super) link: Link,
}

/// A running supervisor. Dropping it stops the supervision and releases
/// everything the task holds.
pub(super) struct SuperviseTask {
    handle: tokio::task::JoinHandle<SuperviseEnd>,
    ended: mpsc::UnboundedReceiver<ForwardEnd>,
}

/// How a supervised tunnel ended.
pub(super) enum SuperviseEnd {
    /// The budget ran out or an error that retrying cannot mend.
    Failed(OpError),
}

impl SuperviseTask {
    /// Resolves with how the tunnel ended. Never resolves while the tunnel
    /// is being kept alive.
    pub(super) async fn finished(&mut self) -> SuperviseEnd {
        match (&mut self.handle).await {
            Ok(end) => end,
            Err(err) => SuperviseEnd::Failed(OpError::new(
                ErrorCode::Internal,
                format!("the tunnel supervisor stopped unexpectedly: {err}"),
            )),
        }
    }
}

/// What a supervised multi-forward call's supervisor reports.
pub(super) enum SuperviseEvent {
    /// A forward ended while the tunnel as a whole went on.
    Ended(ForwardEnd),
    /// The tunnel is over.
    Over(SuperviseEnd),
}

impl SuperviseTask {
    /// The next forward that ended on its own, or the end of the tunnel.
    /// Cancel-safe.
    pub(super) async fn next_event(&mut self) -> SuperviseEvent {
        let ended = &mut self.ended;
        let handle = &mut self.handle;
        tokio::select! {
            Some(end) = ended.recv() => SuperviseEvent::Ended(end),
            end = async {
                match handle.await {
                    Ok(end) => end,
                    Err(err) => SuperviseEnd::Failed(OpError::new(
                        ErrorCode::Internal,
                        format!("the tunnel supervisor stopped unexpectedly: {err}"),
                    )),
                }
            } => SuperviseEvent::Over(end),
        }
    }
}

impl Drop for SuperviseTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Start supervising. Must run inside the tunnel's runtime.
pub(super) fn spawn(
    wiring: Wiring,
    params: Params,
    session: Session,
    remote: Option<RemoteSet>,
) -> SuperviseTask {
    let (ended_tx, ended) = mpsc::unbounded_channel();
    let mut supervisor = Supervisor::new(wiring, params);
    supervisor.remote = remote;
    supervisor.ended = Some(ended_tx);
    let handle = tokio::spawn(supervisor.run(session));
    SuperviseTask { handle, ended }
}

/// One supervise diagnostic line (decision 12). Field order is the wire
/// order: `supervise` is first.
#[derive(Serialize)]
struct Line<'a> {
    supervise: &'static str,
    at: String,
    tunnel_id: &'a str,
    mode: &'static str,
    route: &'static str,
    /// The host alias of a retired reverse route (decision 12); never set.
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outage_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slept_ms: Option<u64>,
    /// The registration generation a reverse carrier was confirmed at.
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    /// The id a `-R` tunnel had before it was re-opened (decision 13).
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_tunnel_id: Option<String>,
    /// The forward's position on the command line, for a call with several
    /// (ADR-0070 decision 3-5).
    #[serde(skip_serializing_if = "Option::is_none")]
    forward_index: Option<usize>,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Why a monitored carrier stopped being one.
enum Ended {
    /// The path died or the connection closed; `cause` is the diagnostic
    /// vocabulary word, absent when the loss does not say (a
    /// `LOCAL_CONTROL` end, decision 12).
    Lost(Option<&'static str>),
    /// The tunnel ends, without a retry.
    Fatal(OpError),
}

/// One failed re-establishment attempt.
struct AttemptError {
    op: OpError,
    source: Source,
    cause: Option<ReconnectCause>,
}

impl AttemptError {
    fn dial(op: OpError, cause: ReconnectCause) -> Self {
        Self {
            op,
            source: Source::LocalDial,
            cause: Some(cause),
        }
    }

    fn check(op: OpError) -> Self {
        Self {
            op,
            source: Source::SupervisorCheck,
            cause: None,
        }
    }
}

/// What a successful attempt produced: the new connection, its endpoint
/// and its control stream.
struct Established {
    endpoint: qsh_transport::Endpoint,
    connection: qsh_transport::Connection,
    session: Session,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Supervisor {
    params: Params,
    tx: watch::Sender<CarrierState>,
    watch: PathWatch,
    denied_rx: mpsc::UnboundedReceiver<(usize, Arc<ForwardCarrier>)>,
    current: Arc<ForwardCarrier>,
    /// How many times the carrier has been replaced. Peer denials only end
    /// the tunnel once this is nonzero: a tunnel that never lost its first
    /// connection behaves exactly as an unsupervised one there.
    generation: u32,
    pacer: Pacer<StdRng>,
    budget: Budget,
    /// Control pumps of superseded connections, kept so an old connection
    /// that comes back keeps being answered. Aborted with the supervisor.
    old_pumps: Vec<AbortOnDrop>,
    /// Tell each forward's accept-hold gate when an attempt runs or starts
    /// next.
    holds: Vec<HoldSignal>,
    /// The registrations the `-R` forwards keep on the peer.
    remote: Option<RemoteSet>,
    /// Where a forward that ended on its own is reported.
    ended: Option<mpsc::UnboundedSender<ForwardEnd>>,
}

impl Supervisor {
    fn new(wiring: Wiring, params: Params) -> Self {
        let Wiring {
            base: _,
            tx,
            watch,
            denied_tx: _,
            denied_rx,
            initial,
            accept_hold: _,
            holds,
        } = wiring;
        let backoff = Backoff::new(StdRng::from_rng(&mut rand::rng()));
        let pacer = Pacer::new(backoff, wake::subscribe());
        let budget = Budget::new(params.total, Instant::now());
        Self {
            params,
            tx,
            watch,
            denied_rx,
            current: initial,
            generation: 0,
            pacer,
            budget,
            old_pumps: Vec::new(),
            holds,
            remote: None,
            ended: None,
        }
    }

    /// An attempt is running or about to (accept-hold, decision 19).
    fn hold_attempting(&self) {
        for hold in &self.holds {
            hold.attempting();
        }
    }

    /// One line for `tag`, with the fields every line of a kind shares left
    /// for the caller to fill in.
    fn line_for<'a>(tag: &'a ForwardTag, kind: &'static str, at: &str) -> Line<'a> {
        Line {
            supervise: kind,
            at: at.to_string(),
            tunnel_id: &tag.tunnel_id,
            mode: tag.mode,
            route: "forward",
            host: None,
            cause: None,
            attempt: None,
            code: None,
            outage_ms: None,
            slept_ms: None,
            generation: None,
            previous_tunnel_id: None,
            forward_index: tag.numbered.then_some(tag.key),
        }
    }

    /// Emit one `kind` line per live forward (ADR-0070 decision 3-5: the
    /// `tunnel_id` is a required key, so a connection event is one line
    /// for each forward, all with the same `at`). `fill` adds what the
    /// event says.
    fn emit_each(&self, kind: &'static str, fill: impl Fn(&mut Line<'_>)) {
        self.emit_each_with(kind, |line, _| fill(line));
    }

    fn emit_each_with(&self, kind: &'static str, fill: impl Fn(&mut Line<'_>, usize)) {
        let at = crate::config::now_rfc3339();
        for tag in self.params.forwards.iter().filter(|tag| tag.live) {
            let mut line = Self::line_for(tag, kind, &at);
            fill(&mut line, tag.key);
            let json = serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string());
            tracing::info!(target: TARGET, "{}", json);
        }
    }

    /// One forward ended while others go on. `Some(err)` when it was the
    /// last live one, so the whole tunnel is over.
    fn end_forward(&mut self, key: usize, err: OpError) -> Option<OpError> {
        let others = self
            .params
            .forwards
            .iter()
            .filter(|tag| tag.live && tag.key != key)
            .count();
        if others == 0 {
            // The last one stays "live" so the lines saying the tunnel
            // gave up still name it.
            return Some(err);
        }
        if let Some(tag) = self.params.forwards.iter_mut().find(|tag| tag.key == key) {
            tag.live = false;
        }
        if let Some(ended) = &self.ended {
            let _ = ended.send(ForwardEnd { key, err });
        }
        None
    }

    fn outage_ms(&self) -> u64 {
        millis(self.budget.outage(Instant::now()))
    }

    async fn run(mut self, first: Session) -> SuperviseEnd {
        let mut session = first;
        loop {
            let ended = self.monitor(session).await;
            if let Some(remote) = &self.remote {
                remote.clear_pump();
            }
            match ended {
                Ended::Fatal(err) => return SuperviseEnd::Failed(self.give_up(err)),
                Ended::Lost(cause) => {
                    let now = Instant::now();
                    if self.budget.lost(now) {
                        self.pacer.backoff_mut().reset();
                    }
                    self.pacer.backoff_mut().lost(now);
                    // Before anything slow: new connections are refused, not
                    // queued, from this instant (decision 5). An accept-hold
                    // window opens with it, and first, so that no connection
                    // sees "down" without also seeing an attempt coming.
                    self.hold_attempting();
                    let _ = self.tx.send(CarrierState::Disconnected);
                    self.emit_each("lost", |line| line.cause = cause);
                    match self.reestablish().await {
                        Ok(next) => session = next,
                        Err(err) => return SuperviseEnd::Failed(self.give_up(err)),
                    }
                }
            }
        }
    }

    /// The tunnel is over: say so on the diagnostic channel and hand the
    /// error back for the caller to render.
    fn give_up(&self, err: OpError) -> OpError {
        let code = err.code.to_string();
        let outage = self.outage_ms();
        self.emit_each("gave_up", |line| {
            line.code = Some(code.clone());
            line.outage_ms = Some(outage);
        });
        err
    }

    /// Watch the current carrier until it is lost, or until a fatal answer.
    async fn monitor(&mut self, session: Session) -> Ended {
        let link = self.params.route.link.clone();
        self.monitor_forward(session, link).await
    }

    /// A peer `PERMISSION_DENIED` ends a forward of a tunnel that has
    /// already been re-established (decision 9); a first-connection denial
    /// behaves as it does without `--supervise`. The last forward's end is
    /// the tunnel's.
    fn denial_ends_the_forward(&self, denied: &Arc<ForwardCarrier>) -> bool {
        self.generation > 0 && Arc::ptr_eq(denied, &self.current)
    }

    /// [`Self::monitor`] on the forward route: a `PathWatch` over the
    /// control stream of the current connection.
    async fn monitor_forward(&mut self, session: Session, link: Link) -> Ended {
        enum Step {
            /// The watchdog declared the path dead.
            Dead,
            /// The control stream ended.
            PumpGone,
            /// Nothing to act on; look again.
            Again,
        }
        let connection = link.connection();
        let probes = Arc::new(Notify::new());
        self.watch.revive();
        let mut pump = tokio::spawn(control_pump(
            session,
            self.watch.clone(),
            Arc::clone(&probes),
            self.remote.as_mut().map(RemoteSet::pump_channel),
        ));
        let mut wake_log = wake::subscribe();
        let mut denied_open = true;
        loop {
            let dog = AbortOnDrop(tokio::spawn(watch_path_with_wake(
                connection.clone(),
                self.watch.clone(),
                Arc::clone(&probes),
                wake::subscribe(),
            )));
            let step = loop {
                let step = tokio::select! {
                    () = self.watch.dead() => Step::Dead,
                    _ = &mut pump => Step::PumpGone,
                    denied = async {
                        if denied_open {
                            self.denied_rx.recv().await
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        match denied {
                            Some((key, carrier)) => {
                                if self.denial_ends_the_forward(&carrier)
                                    && let Some(err) = self.end_forward(key, permission_denied())
                                {
                                    return Ended::Fatal(err);
                                }
                            }
                            None => denied_open = false,
                        }
                        Step::Again
                    }
                    changed = wake_log.changed() => {
                        if changed.is_ok() {
                            let event = *wake_log.borrow_and_update();
                            self.log_wake(event);
                        }
                        Step::Again
                    }
                };
                if !matches!(step, Step::Again) {
                    break step;
                }
            };
            drop(dog);
            match step {
                Step::Dead => {
                    if self.try_migrate(&link, &probes).await {
                        continue;
                    }
                    // Kept answering on its own so an old connection that
                    // comes back is not starved (decision 5).
                    self.old_pumps.retain(|p| !p.0.is_finished());
                    self.old_pumps.push(AbortOnDrop(pump));
                }
                Step::PumpGone | Step::Again => {}
            }
            return Ended::Lost(Some(cause_of(&connection)));
        }
    }

    /// Decision 4: after a death verdict, one cheap try to keep the same
    /// connection alive by moving to a new local socket.
    async fn try_migrate(&mut self, link: &Link, probes: &Arc<Notify>) -> bool {
        if !self.params.recovery.migration {
            return false;
        }
        let endpoint = link.endpoint();
        if PathBinder::rebind(&endpoint).is_err() {
            return false;
        }
        let rtt = link.connection().rtt();
        if probe_alive(&self.watch, probes, rtt).await {
            self.watch.revive();
            true
        } else {
            false
        }
    }

    fn log_wake(&self, event: WakeEvent) {
        self.emit_each("wake", |line| line.slept_ms = Some(event.slept_ms));
    }

    /// Attempt until a carrier is back or the tunnel must end.
    async fn reestablish(&mut self) -> Result<Session, OpError> {
        let mut attempt: u32 = 0;
        let mut last: Option<OpError> = None;
        loop {
            if self.budget.exhausted(Instant::now()) {
                return Err(last.unwrap_or_else(|| {
                    OpError::new(
                        ErrorCode::ConnectionFailed,
                        "the tunnel's connection was lost and the supervise budget is spent",
                    )
                }));
            }
            self.budget.note_attempt();
            attempt += 1;
            self.hold_attempting();
            let attempted = match self.attempt().await {
                Ok(mut next) => match self.reissue(&mut next).await {
                    Ok(reissued) => Ok((next, reissued)),
                    Err(err) => {
                        Self::discard(next);
                        Err(err)
                    }
                },
                Err(err) => Err(err),
            };
            match attempted {
                Ok((next, reissued)) => {
                    // Every forward that was to be re-opened was refused:
                    // nothing is left for the new carrier to carry.
                    if let Some(over) = self.every_forward_refused(reissued.as_ref()) {
                        Self::discard(next);
                        return Err(over);
                    }
                    return Ok(self.install(next, reissued));
                }
                Err(err) => {
                    if classify(err.source, &err.op.code, err.op.retryable) == Disposition::Stop {
                        return Err(err.op);
                    }
                    if err.cause == Some(ReconnectCause::Refused) {
                        self.pacer.backoff_mut().refused();
                    }
                    let code = err.op.code.to_string();
                    let outage = self.outage_ms();
                    self.emit_each("retry", |line| {
                        line.cause = err.cause.map(ReconnectCause::as_str);
                        line.attempt = Some(attempt);
                        line.code = Some(code.clone());
                        line.outage_ms = Some(outage);
                    });
                    last = Some(err.op);
                }
            }
            let remaining = self.budget.remaining(Instant::now());
            let holds = &self.holds;
            let waited = tokio::select! {
                waited = self.pacer.wait_planned(|delay| {
                    for hold in holds {
                        hold.next_in(delay);
                    }
                }) => waited,
                () = tokio::time::sleep(remaining) => {
                    return Err(last.unwrap_or_else(|| {
                        OpError::new(
                            ErrorCode::ConnectionFailed,
                            "the tunnel's connection was lost and the supervise budget is spent",
                        )
                    }));
                }
            };
            if let Waited::Woken(event) = waited {
                self.log_wake(event);
                self.budget.note_wake();
            }
        }
    }

    /// Swap the new carrier in and open the gate (decision 5).
    fn install(&mut self, next: Established, reissued: Option<remote::Reissued>) -> Session {
        let Established {
            endpoint,
            connection,
            session,
        } = next;
        // The old pair is dropped, not closed: connections a splice still
        // rides keep working until they end on their own.
        let _old = self.params.route.link.replace(endpoint, connection.clone());
        let carrier = Arc::new(ForwardCarrier::Direct(connection));
        self.current = Arc::clone(&carrier);
        self.generation = self.generation.saturating_add(1);
        self.budget.reestablished(Instant::now());
        let _ = self.tx.send(CarrierState::Live(carrier));
        for hold in &self.holds {
            hold.idle();
        }
        let previous = match reissued {
            Some(reissued) => self.adopt(reissued),
            None => Vec::new(),
        };
        let outage = self.outage_ms();
        self.emit_each_with("reestablished", |line, key| {
            line.outage_ms = Some(outage);
            line.previous_tunnel_id = previous
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, id)| id.clone());
        });
        session
    }

    /// A carrier that was dialed but could not be used: close it so the
    /// peer does not keep a connection nobody reads.
    fn discard(next: Established) {
        next.connection.close(0, b"done");
    }

    /// One attempt to get a verified carrier back.
    async fn attempt(&self) -> Result<Established, AttemptError> {
        self.attempt_forward(&self.params.route.target).await
    }

    /// One dial plus the two identity checks, bounded by
    /// [`PeerTarget::redial_deadline`]: `REDIAL_DEADLINE`, or the punch
    /// budget for a host that can be punched to. Every attempt runs the
    /// route again, so a blackout that moved this side's address ends in a
    /// new punch (ADR-0054 decision 18).
    async fn attempt_forward(&self, target: &PeerTarget) -> Result<Established, AttemptError> {
        let (endpoint, connection, session) =
            match tokio::time::timeout(target.redial_deadline(), dial(target, self.params.tuning))
                .await
            {
                Ok(result) => result?,
                Err(_) => {
                    return Err(AttemptError::dial(
                        OpError::new(
                            ErrorCode::ConnectionFailed,
                            "no response from the peer within the redial deadline",
                        ),
                        ReconnectCause::DialTimeout,
                    ));
                }
            };
        let seen = connection.peer_fingerprint().map(|fp| fp.to_string());
        if seen.as_deref() != Some(self.params.fingerprint.as_str()) {
            connection.close(0, b"peer changed");
            return Err(AttemptError::check(OpError::new(
                ErrorCode::AuthFailed,
                "the peer at this address is no longer the one the tunnel was opened to",
            )));
        }
        if self.params.require_dial_filter
            && !session
                .capabilities
                .iter()
                .any(|c| c == wire::CAP_DIAL_FILTER_V1)
        {
            connection.close(0, b"capability");
            return Err(AttemptError::check(
                super::dynamic_forward_capability_unsupported(),
            ));
        }
        Ok(Established {
            endpoint,
            connection,
            session,
        })
    }
}

/// Dial and negotiate. The same steps as `dial_peer`, keeping the failure's
/// kind so the retry line can name it (decision 12).
async fn dial(
    target: &PeerTarget,
    tuning: qsh_transport::TransportTuning,
) -> Result<(qsh_transport::Endpoint, qsh_transport::Connection, Session), AttemptError> {
    let device_name = target.identity.identity.device_id.clone();
    let dialer = qsh_transport::Dialer::new(target.identity.local.clone(), target.evaluator())
        .with_tuning(tuning);
    let address = target.address.clone();
    let dialed = crate::ops::route::dial_routed(
        &dialer,
        &address,
        &target.server_name,
        target.iroh.as_ref(),
        target.jump.as_ref(),
        target.key_fill().as_ref(),
        tuning,
        &crate::ops::SystemResolver,
        crate::ops::route::Dial::Redial,
    )
    .await
    .map_err(|route| {
        let cause = match &route.direct {
            crate::ops::route::DirectFail::Resolve(_) => ReconnectCause::Resolve,
            crate::ops::route::DirectFail::Dial { err, .. } => cause_of_dial_error(err),
            crate::ops::route::DirectFail::NoAddress => match &route.iroh {
                Some(op) if op.code == ErrorCode::AuthFailed => ReconnectCause::TlsRejected,
                _ => ReconnectCause::DialTimeout,
            },
            crate::ops::route::DirectFail::Chain(op) => match op.code {
                ErrorCode::AuthFailed => ReconnectCause::TlsRejected,
                ErrorCode::Timeout => ReconnectCause::DialTimeout,
                _ => ReconnectCause::Refused,
            },
        };
        AttemptError::dial(route.into_op(&address), cause)
    })?;
    let endpoint = dialed.endpoint.clone();
    let connection = dialed.connection.clone();
    match Session::negotiate(dialed.connection, &device_name).await {
        Ok(session) => Ok((endpoint, connection, session)),
        Err(err) => {
            connection.close(0, b"done");
            Err(AttemptError {
                op: map_client_error(err),
                source: Source::Peer,
                cause: None,
            })
        }
    }
}

/// The `cause` word for a failed dial (decision 12's mapping).
fn cause_of_dial_error(err: &qsh_transport::DialError) -> ReconnectCause {
    use qsh_transport::DialError;
    match err {
        DialError::Timeout(_) => ReconnectCause::DialTimeout,
        DialError::LocalRejected { .. } | DialError::RemoteRejected => ReconnectCause::TlsRejected,
        DialError::Refused | DialError::Connect(_) => ReconnectCause::Refused,
        DialError::Failed(inner) => {
            if inner.is_crypto_failure() {
                ReconnectCause::TlsRejected
            } else {
                ReconnectCause::Refused
            }
        }
        DialError::Setup(_) => ReconnectCause::Local,
    }
}

/// The `cause` word for a lost carrier: whatever the connection itself says,
/// else the watchdog's verdict.
fn cause_of(connection: &qsh_transport::Connection) -> &'static str {
    match connection.close_reason() {
        Some(err) => classify_connection_error(&err).as_str(),
        None => ReconnectCause::PathDead.as_str(),
    }
}

fn permission_denied() -> OpError {
    OpError::new(
        ErrorCode::PermissionDenied,
        "the peer's access policy no longer allows this forward; it changes only when the peer \
         restarts with a different acl.toml",
    )
}

/// Sole owner of one connection's control stream: sends the liveness pings
/// the watchdog asks for and feeds every answer to it.
///
/// A `-R` tunnel's pump also carries the holder's parting `RemoteForwardClose`
/// (decision 11): only the owner of the stream can send on it.
async fn control_pump(
    mut session: Session,
    watch: PathWatch,
    probes: Arc<Notify>,
    mut cmds: Option<mpsc::UnboundedReceiver<remote::PumpCmd>>,
) {
    loop {
        tokio::select! {
            biased;
            () = probes.notified() => {
                if session.send_ping().await.is_err() {
                    return;
                }
            }
            cmd = async {
                match &mut cmds {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => match cmd {
                Some(remote::PumpCmd::Close { forward_id, done }) => {
                    let _ = session.rfwd_close(wire::RemoteForwardClose { forward_id }).await;
                    let _ = done.send(());
                }
                None => cmds = None,
            },
            message = session.next_control() => match message {
                Ok(Some(ControlIn::Pong)) => watch.inbound(),
                Ok(Some(ControlIn::Ping { request_id })) => {
                    watch.inbound();
                    if session.send_pong(request_id).await.is_err() {
                        return;
                    }
                }
                Ok(Some(ControlIn::Request { request_id })) => {
                    watch.traffic();
                    if session.reject_unsupported(request_id).await.is_err() {
                        return;
                    }
                }
                Ok(Some(ControlIn::Event(_))) => watch.traffic(),
                Ok(None) | Err(_) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests;
