//! `tunnel.*` request and data types (`docs/CLI.md` §6.9).

use super::*;

// ---------------------------------------------------------------------------
// tunnel.* (`docs/CLI.md` §6.9, M4)
// ---------------------------------------------------------------------------

/// A tunnel entry as returned by `tunnel.open`/`tunnels`/`tunnel.close`
/// (`docs/CLI.md` §6.9, "Tunnel").
///
/// This is the JSON DTO: the wire `RemoteForwardOpen`/`RemoteForwardOpened`
/// and the localctl `LocalTunnel` carry `tunnel_id`/`mode`/`bind`/
/// `forward_to`/`actual_port` only, and the client `Ops` layer adds `host`
/// from its own local alias knowledge — the same pattern `Session.host`
/// uses over the wire `SessionInfo` (ADR-0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Tunnel {
    /// Opaque handle for `tunnel.close` / filtering `tunnels`.
    pub tunnel_id: String,
    /// Open string set: `"local"` (`-L`) or `"remote"` (`-R`) — same
    /// open-string discipline as `Host.connection_mode` (`docs/CLI.md`
    /// §10).
    pub mode: String,
    /// The `[bind:]listen_port` half of the forward spec, as bound.
    pub bind: String,
    /// The `host:host_port` half of the forward spec — the dial target, in
    /// the canonical form [`crate::wire::format_host_port`] produces (an
    /// IPv6 literal is bracketed: `"[::1]:5432"`).
    pub forward_to: String,
    /// The port actually bound — the kernel-assigned one for a `0`
    /// request, and the requested one when it was granted as asked
    /// (`docs/CLI.md` §6.9's `Tunnel` example carries it for a fixed-port
    /// forward). Optional because a tunnel that is not bound yet has no
    /// port to report; a producer that knows the bound port always fills
    /// it, so a reader never has to fall back to splitting `bind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_port: Option<u32>,
    /// Host alias this tunnel is on (`Ops`-filled; never present on the
    /// wire — ADR-0007, same rule as `Session.host`).
    pub host: String,
}

/// Request for `tunnel.open` (`docs/CLI.md` §6.9, `-L`/`-R`). `mode`
/// selects the direction (`"local"` for `-L`, `"remote"` for `-R` —
/// `wire::ForwardDirection`'s JSON mirror); `bind`/`listen_port`/
/// `forward_host`/`forward_port` are the already-parsed halves of the
/// `[bind:]listen_port:host:host_port` spec (`wire::parse_forward_spec`
/// parses the raw CLI string into these before a request is built — this
/// type never carries the unparsed string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelOpenReq {
    /// Host alias.
    pub host: String,
    /// `"local"` or `"remote"`.
    pub mode: String,
    /// The `[bind:]` prefix, when present; `None` = caller-side default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// The `listen_port` component.
    pub listen_port: u32,
    /// The `host` component of the forward spec (the dial target host —
    /// distinct from this request's own `host` field, which is the QSH
    /// peer).
    pub forward_host: String,
    /// The `host_port` component of the forward spec.
    pub forward_port: u32,
    /// How long, in milliseconds, to keep retrying route resolution when
    /// the initial attempt answers the retryable stale-registration
    /// branch (`docs/CLI.md` §6.9's `--wait`, issue #4 item 5a; the
    /// `HOST_NOT_FOUND`/`retryable: true`/`details.reason:
    /// "reverse_registration_stale"` shape `qsh-core`'s
    /// `ops::host::STALE_REGISTRATION_REASON` names) — any other error
    /// returns on the first attempt, unchanged. Additive-optional: absent
    /// or `0` means exactly one attempt, byte-identical to every request
    /// built before this field existed. Bound `0..=600_000`, enforced in
    /// `qsh-core`'s `Ops::tunnel_open`, not here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u32>,
    /// Supervise budget in milliseconds (`docs/CLI.md` §6.9's
    /// `--supervise`, ADR-0023 decision 1): how long the tunnel may stay
    /// disconnected in total before it gives up. Additive-optional: absent
    /// or `0` means the tunnel ends with its connection, byte-identical to
    /// every request built before this field existed. Bound `0..=86_400_000`,
    /// enforced in `qsh-core`'s `Ops`, not here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervise_ms: Option<u32>,
    /// How long, in milliseconds, a local accept is held while a
    /// supervised tunnel is disconnected instead of being refused at once
    /// (`docs/CLI.md` §6.9's `--accept-hold`, ADR-0023 decision 13).
    /// Additive-optional; needs a nonzero `supervise_ms`, refused on
    /// `"remote"` mode. Bound `0..=2_000`, enforced in `qsh-core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_hold_ms: Option<u32>,
}

/// Data payload of a successful `tunnel.open`: the opened tunnel, exactly
/// the shape `tunnels`/`tunnel.close` also return — same "the data payload
/// is a [`Tunnel`]" pattern `HostGetReq`/`SessionGetReq` already use for
/// their respective single-entity gets.
pub type TunnelOpenData = Tunnel;

/// Request for `tunnel.list` (`qsh tunnels`, `docs/CLI.md` §6.9). No
/// filters — every tunnel visible under the caller's ownership is
/// returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
pub struct TunnelListReq {}

/// Data payload of `tunnel.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelListData {
    /// Every tunnel visible to this caller.
    pub tunnels: Vec<Tunnel>,
}

/// Request for `tunnel.close` (`docs/CLI.md` §6.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelCloseReq {
    /// Opaque tunnel handle.
    pub tunnel_id: String,
}

/// Data payload of `tunnel.close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelCloseData {
    /// Opaque tunnel handle that was asked to be closed.
    pub tunnel_id: String,
    /// `true` if a tunnel was closed; `false` if none existed with that id
    /// (idempotent, same pattern as `TrustRemoveData::removed`).
    pub closed: bool,
}

// ---------------------------------------------------------------------------
// tunnel.dynamic (`-D`, `docs/CLI.md` §6.9, ADR-0019 decision 11)
// ---------------------------------------------------------------------------

/// Request for `tunnel.dynamic` (`-D`, ADR-0019 decision 11). A dedicated
/// request/data pair rather than a widened `TunnelOpenReq`/[`Tunnel`]: the
/// existing pair's `forward_host`/`forward_port` mean "the dial target",
/// which `-D` has none of at open time (the SOCKS client picks one per
/// `CONNECT`) — turning them `Option` or reinterpreting an empty value as
/// "no target" would be a type or meaning change either way, and
/// `docs/CLI.md` §10's additive-only rule allows neither on an existing
/// type (ADR-0019's own rationale section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelDynamicReq {
    /// Host alias to open the SOCKS5 listener's tunnel streams against.
    pub host: String,
    /// The `[bind:]` prefix, when present; `None` = loopback default —
    /// same convention as [`TunnelOpenReq::bind`]. A non-loopback value is
    /// refused (`INVALID_ARGUMENT`) before anything connects, never
    /// honored (ADR-0019 decision 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// The port to bind the SOCKS5 listener on.
    pub listen_port: u32,
    /// Supervise budget in milliseconds — same meaning and bound as
    /// [`TunnelOpenReq::supervise_ms`] (ADR-0023 decision 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervise_ms: Option<u32>,
    /// Accept-hold window in milliseconds — same meaning and bound as
    /// [`TunnelOpenReq::accept_hold_ms`] (ADR-0023 decision 13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_hold_ms: Option<u32>,
}

/// Data payload of a successful `tunnel.dynamic`: the opened `-D` listener
/// (ADR-0019 decision 11). Deliberately not a [`Tunnel`] — there is no
/// `forward_to`, because the destination is chosen per `CONNECT` by
/// whatever speaks SOCKS5 through this listener, not fixed at open time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DynamicTunnel {
    /// Opaque handle for `tunnel.close` — same id space as [`Tunnel::tunnel_id`],
    /// just never listed by `tunnel.list` (`-D` is a foreground holder like
    /// `tunnel.open`'s `"local"` mode, ADR-0019 decision 11).
    pub tunnel_id: String,
    /// Always `"dynamic"` — an open string, same discipline as
    /// [`Tunnel::mode`].
    pub mode: String,
    /// The `[bind:]listen_port` half, as bound — same shape and meaning as
    /// [`Tunnel::bind`].
    pub bind: String,
    /// The port actually bound — same type and meaning as
    /// [`Tunnel::actual_port`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_port: Option<u32>,
    /// The local protocol this listener speaks. Always `"socks5"` today;
    /// an open string in case a future SOCKS variant needs a second value
    /// (ADR-0019 decision 11).
    pub protocol: String,
    /// The dial policy every `CONNECT` on this listener rides
    /// (`StreamHeader.deny_host_local`, ADR-0019 decision 3). Always
    /// `"deny_host_local"` today; an open string for the same reason as
    /// `protocol`.
    pub dial_policy: String,
    /// Host alias this tunnel is on (`Ops`-filled; never present on the
    /// wire — ADR-0007, same rule as [`Tunnel::host`]).
    pub host: String,
}

// ---------------------------------------------------------------------------
// tunnel.open_many (`docs/CLI.md` §6.9, ADR-0070)
// ---------------------------------------------------------------------------

/// One forward of a [`TunnelOpenManyReq`] (ADR-0070): the already-parsed
/// halves of a `-L`/`-R` `[bind:]listen_port:host:host_port` spec, or of a
/// `-D` `[bind:]listen_port` spec (which has no dial target, so
/// `forward_host`/`forward_port` stay absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardOpenReq {
    /// `"local"` (`-L`), `"remote"` (`-R`) or `"dynamic"` (`-D`).
    pub mode: String,
    /// The `[bind:]` prefix, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// The `listen_port` component.
    pub listen_port: u32,
    /// The dial target host (`"local"`/`"remote"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_host: Option<String>,
    /// The dial target port (`"local"`/`"remote"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_port: Option<u32>,
}

/// Request for `tunnel.open_many` (ADR-0070): several forwards on one
/// connection to one peer. Built by the frontend only when a call carries
/// two or more forwards; a call with one forward is a [`TunnelOpenReq`] or
/// a [`TunnelDynamicReq`] and keeps their envelopes byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelOpenManyReq {
    /// Host alias.
    pub host: String,
    /// The forwards, in command-line order. At most 32.
    pub forwards: Vec<ForwardOpenReq>,
    /// Same meaning and bound as [`TunnelOpenReq::wait_ms`]; refused when
    /// any forward is `"dynamic"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u32>,
    /// One supervise budget for the whole call (ADR-0070 decision 1-8);
    /// otherwise as [`TunnelOpenReq::supervise_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervise_ms: Option<u32>,
    /// One accept-hold window for the whole call; otherwise as
    /// [`TunnelOpenReq::accept_hold_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_hold_ms: Option<u32>,
    /// Keep the forwards that opened when another one fails, reporting the
    /// failure as an `ok: false` element (`--allow-partial`). Default is
    /// all-or-nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_partial: bool,
}

/// One element of [`TunnelOpenMany::forwards`], in command-line order
/// (ADR-0070 decision 2-1). With `ok: true` it carries the fields of a
/// [`Tunnel`] (`mode` `"local"`/`"remote"`) or a [`DynamicTunnel`] (`mode`
/// `"dynamic"`) except `host`, which sits on the envelope; with `ok: false`
/// only `index` and `error`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardResult {
    /// Position in the command line, from 0.
    pub index: u32,
    /// Whether this forward opened.
    pub ok: bool,
    /// As [`Tunnel::tunnel_id`] (`ok: true` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<String>,
    /// `"local"`, `"remote"` or `"dynamic"` (`ok: true` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// As [`Tunnel::bind`] (`ok: true` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// As [`Tunnel::forward_to`] (`"local"`/`"remote"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_to: Option<String>,
    /// As [`Tunnel::actual_port`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_port: Option<u32>,
    /// As [`DynamicTunnel::protocol`] (`"dynamic"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// As [`DynamicTunnel::dial_policy`] (`"dynamic"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_policy: Option<String>,
    /// Why this forward did not open (`ok: false` only). The `code` is an
    /// [`ErrorCode`], never a new string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CliError>,
}

impl ForwardResult {
    /// The result of a `"local"`/`"remote"` forward that opened.
    pub fn from_tunnel(index: u32, tunnel: &Tunnel) -> Self {
        Self {
            index,
            ok: true,
            tunnel_id: Some(tunnel.tunnel_id.clone()),
            mode: Some(tunnel.mode.clone()),
            bind: Some(tunnel.bind.clone()),
            forward_to: Some(tunnel.forward_to.clone()),
            actual_port: tunnel.actual_port,
            protocol: None,
            dial_policy: None,
            error: None,
        }
    }

    /// The result of a `-D` forward that opened.
    pub fn from_dynamic(index: u32, tunnel: &DynamicTunnel) -> Self {
        Self {
            index,
            ok: true,
            tunnel_id: Some(tunnel.tunnel_id.clone()),
            mode: Some(tunnel.mode.clone()),
            bind: Some(tunnel.bind.clone()),
            forward_to: None,
            actual_port: tunnel.actual_port,
            protocol: Some(tunnel.protocol.clone()),
            dial_policy: Some(tunnel.dial_policy.clone()),
            error: None,
        }
    }

    /// The result of a forward that did not open.
    pub fn failed(index: u32, error: CliError) -> Self {
        Self {
            index,
            ok: false,
            tunnel_id: None,
            mode: None,
            bind: None,
            forward_to: None,
            actual_port: None,
            protocol: None,
            dial_policy: None,
            error: Some(error),
        }
    }
}

/// Data payload of a successful `tunnel.open_many` (ADR-0070 decision 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelOpenMany {
    /// Host alias every forward is on.
    pub host: String,
    /// Whether the call runs under `--supervise`.
    pub supervised: bool,
    /// One element per forward, in command-line order.
    pub forwards: Vec<ForwardResult>,
}
