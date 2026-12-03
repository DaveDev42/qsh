//! The `-R` half of the supervisor (ADR-0023 decisions 7-4, 11, 13 and 14).
//!
//! A `-R` tunnel has no local listener to keep. What the supervisor keeps
//! is a registration on the peer, and a registration dies with the
//! connection that made it. Getting one back means asking again on the
//! new carrier: close the old `forward_id`, open the same bind again, and
//! point a fresh acceptor at the new `forward_id`. Every step goes through
//! the peer's choke point like the first open did (decision 8).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use qsh_proto::{ErrorCode, wire};
use tokio::sync::{mpsc, oneshot};

use super::{AttemptError, Established, Supervisor};
use crate::client::ClientError;
use crate::ops::exec::map_client_error;
use crate::tunnel::remote::RemoteForwardAcceptor;
use crate::tunnel::supervise::classify::{Disposition, Source, classify};

/// How many times a re-open that lost its bind race with the close it just
/// sent is sent again (decision 7-4). An old peer answers the close before
/// its listener is actually gone; one that has decision 16's fix never
/// needs this.
const BIND_RETRIES: u32 = 3;

/// The gap between those re-sends, on the tokio clock.
const BIND_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// How long the close-then-open on a fresh carrier may take in all. The
/// peer answers from memory and a single bind, so this only bounds a peer
/// that accepted the connection and then stopped answering; the attempt
/// then counts as a transient failure and the next one dials again.
const REISSUE_DEADLINE: Duration = Duration::from_secs(10);

/// The most a shutdown waits for the peer to acknowledge the close it is
/// sent (decision 11).
const SIGNAL_CLOSE_WAIT: Duration = Duration::from_secs(1);

/// A request for the task that owns the control stream.
pub(super) enum PumpCmd {
    Close {
        forward_id: String,
        done: oneshot::Sender<()>,
    },
}

/// What the tunnel's holder can reach while the supervisor runs.
struct Shared {
    /// The `(forward key, forward_id)` pairs the peer currently knows the
    /// tunnel's `-R` forwards by.
    ids: Mutex<Vec<(usize, String)>>,
    /// The command channel of the control pump of the live carrier; empty
    /// while the tunnel is disconnected.
    pump: Mutex<Option<mpsc::UnboundedSender<PumpCmd>>>,
}

/// The holder's end: enough to say goodbye to the peer on a shutdown.
#[derive(Clone)]
pub(in crate::ops::tunnel) struct RemoteHandle(Arc<Shared>);

impl RemoteHandle {
    /// Ask the peer to close the current registrations over the live
    /// carrier, if there is one, waiting at most [`SIGNAL_CLOSE_WAIT`] in
    /// all. Best effort: every failure is swallowed.
    pub(in crate::ops::tunnel) async fn close_best_effort(&self) {
        let pump = self
            .0
            .pump
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(pump) = pump else {
            return;
        };
        let ids = self.0.ids.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut waits = Vec::with_capacity(ids.len());
        for (_, forward_id) in ids {
            let (done, wait) = oneshot::channel();
            if pump.send(PumpCmd::Close { forward_id, done }).is_err() {
                return;
            }
            waits.push(wait);
        }
        let all = async {
            for wait in waits {
                let _ = wait.await;
            }
        };
        let _ = tokio::time::timeout(SIGNAL_CLOSE_WAIT, all).await;
    }
}

/// One `-R` forward the supervisor keeps: what it needs to ask for the same
/// registration again.
struct RemoteTunnel {
    /// The forward's key (its position on the command line).
    key: usize,
    /// The first open's request with `bind_port` set to the port it got,
    /// so a tunnel opened on port 0 asks for the same port again.
    open: wire::RemoteForwardOpen,
    /// Where this machine dials each accepted connection.
    target_host: String,
    target_port: u16,
    /// The registration's current id.
    forward_id: String,
}

/// The supervisor's `-R` state: the registrations it keeps, and what it
/// needs to ask for the same ones again. One acceptor serves all of them
/// on a connection, as it does for an unsupervised call.
pub(in crate::ops::tunnel) struct RemoteSet {
    /// Dispatches the current registrations' `TCP_ACCEPTED` streams.
    acceptor: RemoteForwardAcceptor,
    tunnels: Vec<RemoteTunnel>,
    shared: Arc<Shared>,
    /// The command channel of the first carrier, made with the set so a
    /// shutdown that arrives before the supervisor has started monitoring
    /// still reaches the peer.
    first_pump: Option<mpsc::UnboundedReceiver<PumpCmd>>,
}

impl RemoteSet {
    /// Take over the registrations the first open made. Each entry is the
    /// forward's key, the request that made it and the peer's answer.
    pub(in crate::ops::tunnel) fn new(
        acceptor: RemoteForwardAcceptor,
        entries: Vec<(usize, wire::RemoteForwardOpen, wire::RemoteForwardOpened)>,
    ) -> (Self, RemoteHandle) {
        let (pump_tx, first_pump) = mpsc::unbounded_channel();
        let ids = entries
            .iter()
            .map(|(key, _, opened)| (*key, opened.forward_id.clone()))
            .collect();
        let shared = Arc::new(Shared {
            ids: Mutex::new(ids),
            pump: Mutex::new(Some(pump_tx)),
        });
        let handle = RemoteHandle(Arc::clone(&shared));
        let tunnels = entries
            .into_iter()
            .map(|(key, mut open, opened)| {
                let target_host = open.forward_host.clone();
                let target_port = u16::try_from(open.forward_port).unwrap_or(u16::MAX);
                open.bind_port = opened.actual_port;
                RemoteTunnel {
                    key,
                    open,
                    target_host,
                    target_port,
                    forward_id: opened.forward_id,
                }
            })
            .collect();
        (
            Self {
                acceptor,
                tunnels,
                shared,
                first_pump: Some(first_pump),
            },
            handle,
        )
    }

    /// A fresh command channel for the control pump of a newly monitored
    /// carrier.
    pub(super) fn pump_channel(&mut self) -> mpsc::UnboundedReceiver<PumpCmd> {
        if let Some(first) = self.first_pump.take() {
            return first;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        *self.shared.pump.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    /// The carrier is gone; nobody can be asked anything over it.
    pub(super) fn clear_pump(&self) {
        *self.shared.pump.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Registrations made on a new carrier, not yet installed.
pub(super) struct Reissued {
    acceptor: RemoteForwardAcceptor,
    /// `(key, new forward_id)` of every forward that was re-opened.
    reopened: Vec<(usize, String)>,
    /// Forwards the peer refused in a way retrying does not mend (ADR-0070
    /// decision 3-4): each ends alone.
    refused: Vec<(usize, crate::ops::OpError)>,
}

impl Supervisor {
    /// Decision 7-4: on the new carrier, close each old registration and
    /// open the same one again, in command-line order (ADR-0070 decision
    /// 3-3). `Ok(None)` for a tunnel with no `-R`. A refusal that retrying
    /// cannot mend ends only that forward; any other failure fails the
    /// attempt, as it does for one forward.
    pub(super) async fn reissue(
        &self,
        next: &mut Established,
    ) -> Result<Option<Reissued>, AttemptError> {
        let Some(remote) = &self.remote else {
            return Ok(None);
        };
        match tokio::time::timeout(REISSUE_DEADLINE, self.reissue_on(remote, next)).await {
            Ok(result) => result.map(Some),
            Err(_) => Err(self.transient("the peer did not answer the re-opened forward in time")),
        }
    }

    async fn reissue_on(
        &self,
        remote: &RemoteSet,
        next: &mut Established,
    ) -> Result<Reissued, AttemptError> {
        let acceptor = self.new_acceptor(next).await;
        let mut reopened = Vec::new();
        let mut refused = Vec::new();
        for tunnel in &remote.tunnels {
            match Self::reissue_one(tunnel, &acceptor, next).await {
                Ok(forward_id) => reopened.push((tunnel.key, forward_id)),
                Err(err) => {
                    if classify(err.source, &err.op.code, err.op.retryable) == Disposition::Stop {
                        refused.push((tunnel.key, err.op));
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        Ok(Reissued {
            acceptor,
            reopened,
            refused,
        })
    }

    /// One forward's close-then-open on the new carrier.
    async fn reissue_one(
        remote: &RemoteTunnel,
        acceptor: &RemoteForwardAcceptor,
        next: &mut Established,
    ) -> Result<String, AttemptError> {
        let session = &mut next.session;
        // The old registration usually died with its connection, and a
        // peer that has already forgotten it says so. Both outcomes mean
        // the same thing: it is gone.
        let closed = session
            .rfwd_close(wire::RemoteForwardClose {
                forward_id: remote.forward_id.clone(),
            })
            .await;
        match closed {
            Ok(()) => {}
            Err(ClientError::Remote {
                code: ErrorCode::InvalidArgument,
                ..
            }) => {}
            Err(err) => return Err(Self::request_failed(err)),
        }
        let open = remote.open.clone();
        let mut resent = 0;
        let opened = loop {
            match session.rfwd_open(open.clone()).await {
                Ok(opened) => break opened,
                // The close was answered, yet the bind still fails: an
                // older peer whose listener is not gone yet. Only this
                // answer is worth re-sending; once the tries are spent the
                // port belongs to someone else.
                Err(ClientError::Remote {
                    code: ErrorCode::ConnectionFailed,
                    ..
                }) if resent < BIND_RETRIES => {
                    resent += 1;
                    tokio::time::sleep(BIND_RETRY_INTERVAL).await;
                }
                Err(err) => return Err(Self::request_failed(err)),
            }
        };
        acceptor.register(
            opened.forward_id.clone(),
            remote.target_host.clone(),
            remote.target_port,
        );
        Ok(opened.forward_id)
    }

    /// The acceptor for a new carrier.
    async fn new_acceptor(&self, next: &Established) -> RemoteForwardAcceptor {
        RemoteForwardAcceptor::spawn(next.connection.clone()).await
    }

    /// A request on the fresh carrier failed. A peer's answer is
    /// classified by its code and `retryable`; a carrier that broke under
    /// the request is an ordinary lost attempt.
    fn request_failed(err: ClientError) -> AttemptError {
        match err {
            ClientError::Remote { .. } | ClientError::Protocol(_) | ClientError::Unsupported(_) => {
                AttemptError::peer(map_client_error(err))
            }
            other => {
                let op = map_client_error(other);
                Self::transient_op(&op.message)
            }
        }
    }

    /// A failure the next attempt may not repeat: the carrier could not be
    /// used, through no answer of the peer's.
    fn transient(&self, what: &str) -> AttemptError {
        Self::transient_op(what)
    }

    fn transient_op(what: &str) -> AttemptError {
        let op = crate::ops::OpError::new(ErrorCode::ConnectionFailed, what.to_string());
        AttemptError {
            op,
            source: Source::LocalDial,
            cause: None,
        }
    }

    /// When the refusals in `reissued` cover every live forward, the error
    /// that ends the tunnel (the last forward's, ADR-0070 decision 3-4).
    pub(super) fn every_forward_refused(
        &self,
        reissued: Option<&Reissued>,
    ) -> Option<crate::ops::OpError> {
        let reissued = reissued?;
        let live = self.params.forwards.iter().filter(|tag| tag.live);
        let mut last = None;
        for tag in live {
            match reissued.refused.iter().find(|(key, _)| *key == tag.key) {
                Some((_, op)) => last = Some(op.clone()),
                None => return None,
            }
        }
        last
    }

    /// Make the new registrations the current ones: the old acceptor goes
    /// (connections it already relays drain on their own), the ids the
    /// forwards are known by change (decision 13) and a refused forward
    /// ends (ADR-0070 decision 3-4). Returns `(key, previous id)` for each
    /// forward that was re-opened.
    pub(super) fn adopt(&mut self, reissued: Reissued) -> Vec<(usize, String)> {
        let Some(remote) = self.remote.as_mut() else {
            return Vec::new();
        };
        let Reissued {
            acceptor,
            reopened,
            refused,
        } = reissued;
        remote.acceptor = acceptor;
        let mut previous = Vec::new();
        for (key, forward_id) in &reopened {
            if let Some(tunnel) = remote.tunnels.iter_mut().find(|t| t.key == *key) {
                previous.push((
                    *key,
                    std::mem::replace(&mut tunnel.forward_id, forward_id.clone()),
                ));
            }
            if let Some(tag) = self.params.forwards.iter_mut().find(|t| t.key == *key) {
                tag.tunnel_id = forward_id.clone();
            }
        }
        remote
            .tunnels
            .retain(|t| !refused.iter().any(|(key, _)| *key == t.key));
        *remote.shared.ids.lock().unwrap_or_else(|e| e.into_inner()) = remote
            .tunnels
            .iter()
            .map(|t| (t.key, t.forward_id.clone()))
            .collect();
        for (key, op) in refused {
            // The last live forward's refusal was handled before this
            // (`every_forward_refused`), so this one never ends the tunnel.
            let _ = self.end_forward(key, op);
        }
        previous
    }
}

/// Source used for failures classified by the peer's own answer.
impl AttemptError {
    fn peer(op: crate::ops::OpError) -> Self {
        Self {
            op,
            source: Source::Peer,
            cause: None,
        }
    }
}
