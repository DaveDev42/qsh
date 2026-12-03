//! Validation of the forward set one `tunnel.open_many` call carries
//! (ADR-0070 decisions 1-5 through 1-8).
//!
//! Pure functions: nothing here connects, binds or touches the filesystem,
//! so every rule that must hold "before anything exists" can be tested
//! without a peer. The order is the one a single-forward call already has:
//! each spec's shape and loopback rule, then the count and duplicate
//! listener addresses, then the `--supervise`/`--accept-hold`/`--wait`
//! combination.

use std::collections::HashMap;
use std::net::SocketAddr;

use qsh_proto::wire::{ForwardDirection, ForwardSpec};
use qsh_proto::{ErrorCode, ForwardOpenReq, TunnelOpenManyReq};

use crate::ops::OpError;
use crate::ops::tunnel::{
    SuperviseMode, check_supervise, map_local_forward_error, port, wait_budget_ms,
};

/// The most forwards one call may carry (ADR-0070 decision 1-5). A bound on
/// the listeners one holder owns, not a measured limit; changing the value
/// is additive.
pub const MAX_FORWARDS_PER_CALL: usize = 32;

/// One forward after its shape and loopback checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedForward {
    /// `-L`.
    Local(ForwardSpec),
    /// `-R`.
    Remote(ForwardSpec),
    /// `-D`.
    Dynamic {
        bind: Option<String>,
        listen_port: u16,
    },
}

impl ParsedForward {
    pub(crate) fn is_dynamic(&self) -> bool {
        matches!(self, Self::Dynamic { .. })
    }

    pub(crate) fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
}

/// The check every forward of a request gets, in command-line order. The
/// error names the forward by position in `details.forward_index`.
fn parse_one(index: usize, forward: &ForwardOpenReq) -> Result<ParsedForward, OpError> {
    let at = |err: OpError| with_index(err, index);
    let listen = |value: u32| port(value, "listen_port");
    match forward.mode.as_str() {
        "dynamic" => {
            let listen_port = listen(forward.listen_port).map_err(at)?;
            crate::tunnel::local::loopback_bind_addr(forward.bind.as_deref(), listen_port, "-D")
                .map_err(|err| at(map_local_forward_error(err)))?;
            Ok(ParsedForward::Dynamic {
                bind: forward.bind.clone(),
                listen_port,
            })
        }
        mode @ ("local" | "remote") => {
            let direction = if mode == "local" {
                ForwardDirection::Local
            } else {
                ForwardDirection::Remote
            };
            let host = forward.forward_host.clone().unwrap_or_default();
            if host.is_empty() {
                return Err(at(OpError::new(
                    ErrorCode::InvalidArgument,
                    "tunnel forward_host is empty",
                )));
            }
            let forward_port =
                port(forward.forward_port.unwrap_or(0), "forward_port").map_err(at)?;
            let spec = ForwardSpec {
                direction,
                bind: forward.bind.clone(),
                listen_port: listen(forward.listen_port).map_err(at)?,
                host,
                host_port: forward_port,
            };
            if direction == ForwardDirection::Local {
                crate::tunnel::local::check_bind(&spec)
                    .map_err(|err| at(map_local_forward_error(err)))?;
                Ok(ParsedForward::Local(spec))
            } else {
                Ok(ParsedForward::Remote(spec))
            }
        }
        other => Err(at(OpError::new(
            ErrorCode::InvalidArgument,
            format!("tunnel mode {other:?} is not one of \"local\", \"remote\", \"dynamic\""),
        ))),
    }
}

/// Attach the 0-based position of the forward an error is about.
pub(crate) fn with_index(err: OpError, index: usize) -> OpError {
    let mut details = match &err.details {
        serde_json::Value::Object(map) => map.clone(),
        _ => serde_json::Map::new(),
    };
    details.insert("forward_index".to_string(), serde_json::json!(index));
    err.with_details(serde_json::Value::Object(details))
}

/// Which side a duplicate rule applies to: `-L` and `-D` listen on this
/// machine, `-R` on the peer, so only the first two collide with each other.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Listener {
    ThisMachine(SocketAddr),
    Peer(String, u16),
}

fn listener_of(forward: &ParsedForward) -> Option<Listener> {
    let (bind, listen_port, flag) = match forward {
        ParsedForward::Local(spec) => (spec.bind.as_deref(), spec.listen_port, "-L"),
        ParsedForward::Dynamic { bind, listen_port } => (bind.as_deref(), *listen_port, "-D"),
        ParsedForward::Remote(spec) => {
            if spec.listen_port == 0 {
                return None;
            }
            // The peer resolves the bind; the unnamed default is its
            // loopback, so `None` and `127.0.0.1` name the same listener.
            let bind = spec
                .bind
                .as_deref()
                .unwrap_or("127.0.0.1")
                .to_ascii_lowercase();
            let bind = if bind == "localhost" {
                "127.0.0.1".to_string()
            } else {
                bind
            };
            return Some(Listener::Peer(bind, spec.listen_port));
        }
    };
    if listen_port == 0 {
        return None;
    }
    crate::tunnel::local::loopback_bind_addr(bind, listen_port, flag)
        .ok()
        .map(Listener::ThisMachine)
}

/// Refuse two forwards that would listen on the same address (ADR-0070
/// decision 1-6). `details` carries both positions.
pub(crate) fn check_duplicate_listeners(forwards: &[ParsedForward]) -> Result<(), OpError> {
    let mut seen: HashMap<Listener, usize> = HashMap::new();
    for (index, forward) in forwards.iter().enumerate() {
        let Some(listener) = listener_of(forward) else {
            continue;
        };
        if let Some(first) = seen.insert(listener, index) {
            return Err(OpError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "forwards {first} and {index} listen on the same address; \
                     one `tunnel open` cannot bind it twice"
                ),
            )
            .with_details(serde_json::json!({
                "forward_index": index,
                "first_forward_index": first,
            })));
        }
    }
    Ok(())
}

/// The shape of the whole forward set, with no connection involved.
fn check_set(forwards: &[ParsedForward]) -> Result<(), OpError> {
    if forwards.len() > MAX_FORWARDS_PER_CALL {
        return Err(OpError::new(
            ErrorCode::InvalidArgument,
            format!(
                "{} forwards in one `tunnel open`; the most is {MAX_FORWARDS_PER_CALL}",
                forwards.len()
            ),
        )
        .with_details(serde_json::json!({
            "forwards": forwards.len(),
            "max": MAX_FORWARDS_PER_CALL,
        })));
    }
    check_duplicate_listeners(forwards)
}

/// The `--supervise`/`--accept-hold`/`--wait` combination of a call
/// (ADR-0070 decision 1-8): ranges as for one forward, `--accept-hold` only
/// where some forward accepts on this machine, `--wait` never with `-D`.
fn check_options(
    forwards: &[ParsedForward],
    supervise_ms: Option<u32>,
    accept_hold_ms: Option<u32>,
    wait_ms: Option<u32>,
) -> Result<(), OpError> {
    let only_remote = !forwards.is_empty() && forwards.iter().all(ParsedForward::is_remote);
    let mode = if only_remote {
        SuperviseMode::Remote
    } else {
        SuperviseMode::Local
    };
    check_supervise(supervise_ms, accept_hold_ms, mode)?;
    wait_budget_ms(wait_ms)?;
    if wait_ms.unwrap_or(0) != 0 && forwards.iter().any(ParsedForward::is_dynamic) {
        return Err(OpError::new(
            ErrorCode::InvalidArgument,
            "tunnel wait_ms does not apply to a call with a dynamic forward",
        ));
    }
    Ok(())
}

/// Validate a whole `tunnel.open_many` request before anything is created
/// (ADR-0070 decision 1-7) and return its forwards parsed, in order.
pub(crate) fn validate_forward_set(req: &TunnelOpenManyReq) -> Result<Vec<ParsedForward>, OpError> {
    let mut parsed = Vec::with_capacity(req.forwards.len());
    for (index, forward) in req.forwards.iter().enumerate() {
        parsed.push(parse_one(index, forward)?);
    }
    if parsed.len() < 2 {
        return Err(OpError::new(
            ErrorCode::InvalidArgument,
            "tunnel.open_many needs at least two forwards; one forward is tunnel.open or tunnel.dynamic",
        ));
    }
    check_set(&parsed)?;
    check_options(&parsed, req.supervise_ms, req.accept_hold_ms, req.wait_ms)?;
    Ok(parsed)
}

#[cfg(test)]
mod tests;
