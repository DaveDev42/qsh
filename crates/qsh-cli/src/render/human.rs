//! Human-readable text output. Kept deliberately dumb: it only formats
//! already-computed op results, never calls back into `qsh-core` logic.
//!
//! Results go to stdout, diagnostics and errors to stderr
//! (`docs/CLI.md` §2.2).

use std::io::{self, Write};

use qsh_core::trust::invite_address::InviteAddressAdvice;
use qsh_core::{ExecRunOutput, OpError, SessionReadOutput};
use qsh_proto::{
    AclCheckData, AclShowData, AuditQueryData, AuditRecordView, CapabilitiesData, CertInitData,
    CertIssueData, ConfigGetData, ConfigListData, ConfigSetData, ConfigUnsetData, DoctorData,
    DynamicTunnel, FileCopyData, Host, HostListData, IdentityExportData, IdentityInitData,
    IdentityMoveKeyData, KeyStoreKind, PairSshData, PairSshDirection, SchemaData,
    ServiceActivation, ServiceDeactivation, ServiceInstallData, ServiceStatusData,
    ServiceUninstallData, Session, SessionCloseData, SessionEvent, SessionListData,
    SessionOpenData, SessionResizeData, SessionWriteData, SetupRole, SetupRunData, SetupStatus,
    SetupStepId, TrustAcceptData, TrustAddCaData, TrustAddData, TrustGrantData, TrustInviteData,
    TrustListData, TrustPeer, TrustRemoveData, TrustRenameData, TrustSetIrohData, TrustSetJumpData,
    TrustSetRendezvousData, TrustSetRoleData, TrustSshPreviewData, Tunnel, TunnelCloseData,
    TunnelListData, TunnelOpenMany, VersionData,
};

use crate::stderr_note;

/// Print `qsh <version>` to stdout, plus the build commit when this binary
/// was compiled with one (`VersionData::build`, `docs/ROADMAP.md` M7 감사
/// 개정 ③).
pub fn print_version(data: &VersionData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match &data.build {
        Some(build) => writeln!(stdout, "qsh {} ({})", data.version, build.commit),
        None => writeln!(stdout, "qsh {}", data.version),
    }
}

/// Print a short summary of `qsh schema` — the supported schema versions
/// and the commands a schema was generated for. The full JSON Schema
/// documents are what `--json` returns; human mode is a pointer, not a
/// dump (`docs/CLI.md` §6.10).
pub fn print_schema(data: &SchemaData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "schemas: {}", data.schemas.join(", "))?;
    writeln!(stdout, "commands ({}):", data.commands.len())?;
    for command in data.commands.keys() {
        writeln!(stdout, "  {command}")?;
    }
    Ok(())
}

/// Print `qsh capabilities [host]`: the capability list, and which host
/// (if any) it was negotiated with.
pub fn print_capabilities(data: &CapabilitiesData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match &data.host {
        Some(host) => writeln!(stdout, "capabilities negotiated with {host}:")?,
        None => writeln!(stdout, "capabilities (local):")?,
    }
    if data.capabilities.is_empty() {
        return writeln!(stdout, "  (none)");
    }
    for capability in &data.capabilities {
        writeln!(stdout, "  {capability}")?;
    }
    Ok(())
}

/// Print `qsh doctor [host]` (`docs/CLI.md` §6.17): `overall` first, then
/// one line per finding in [`DoctorData::findings`]'s own order (whatever
/// deterministic diagnostic order `Ops::doctor` assembled them in — this
/// never re-sorts). Zero diagnostic logic here — every field is already
/// decided by `Ops::doctor`; this only formats it (`CLAUDE.md`'s crate
/// boundary). `overall` always exits `0` regardless of its value
/// (`docs/CLI.md` §6.17): a `"warn"`/`"error"` report is still a
/// successful `doctor.run` call.
///
/// `detail` is split into lines *before* sanitizing (verify round P3-6):
/// `acl_policy_missing`/`acl_policy_invalid`'s detail
/// (`crate::acl::StartupDiagnostic::render`) is a multi-line banner
/// (path/error code/detail/minimal `acl.toml` example/hint, `\n`-joined),
/// and running the old single-line `sanitize` over the whole string turned
/// every one of those newlines into U+FFFD, flattening the example into
/// one unreadable line. Splitting first and running `sanitize` on each
/// resulting line separately keeps its escape-injection defense intact —
/// every line the user sees is still individually sanitized, this only
/// stops it from also eating the line breaks *between* them. `--json`
/// never goes through this function at all, so it is unaffected.
pub fn print_doctor(data: &DoctorData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    for line in render_doctor_lines(data) {
        writeln!(stdout, "{line}")?;
    }
    Ok(())
}

/// The line-by-line body of [`print_doctor`], split out so the
/// multiline-detail/sanitize-per-line behavior (verify round P3-6) is
/// testable without a real stdout.
fn render_doctor_lines(data: &DoctorData) -> Vec<String> {
    let mut lines = vec![format!("overall: {}", sanitize(&data.overall))];
    if let Some(mode) = &data.mode {
        lines.push(match &data.mode_basis {
            Some(basis) => format!("mode: {} ({})", sanitize(mode), sanitize(basis)),
            None => format!("mode: {}", sanitize(mode)),
        });
    }
    if data.findings.is_empty() {
        lines.push("no findings".to_string());
    } else {
        lines.push(format!("{} finding(s):", data.findings.len()));
    }
    for finding in &data.findings {
        let mut detail_lines = finding.detail.lines();
        let first_line = detail_lines.next().unwrap_or("");
        lines.push(format!(
            "  [{}] {}: {}",
            sanitize(&finding.status),
            sanitize(&finding.code),
            sanitize(first_line)
        ));
        for line in detail_lines {
            lines.push(format!("      {}", sanitize(line)));
        }
        if let Some(remedy) = &finding.remedy {
            lines.push(format!("    remedy: {}", sanitize(remedy)));
        }
    }
    if let Some(transport) = &data.transport {
        lines.extend(render_doctor_transport(transport));
    }
    if let Some(punch) = &data.punch {
        lines.extend(render_doctor_punch(punch));
    }
    lines
}

/// The `punch` block of `qsh doctor <host>` (`docs/CLI.md` §6.17).
fn render_doctor_punch(p: &qsh_proto::DoctorPunch) -> Vec<String> {
    let mut lines = vec!["punch:".to_string()];
    let mut line = format!("  outcome: {}", sanitize(&p.outcome));
    if let Some(name) = &p.rendezvous {
        line.push_str(&format!(", via {}", sanitize(name)));
    }
    if let Some(reason) = &p.reason {
        line.push_str(&format!(", reason: {}", sanitize(reason)));
    }
    if let (Some(kind), Some(family)) = (&p.candidate_kind, &p.family) {
        line.push_str(&format!(
            ", {} candidate over {}",
            sanitize(kind),
            sanitize(family)
        ));
    }
    if let Some(ms) = p.elapsed_ms {
        line.push_str(&format!(", {ms} ms"));
    }
    lines.push(line);
    lines
}

/// The `transport` block of `qsh doctor <host>` (`docs/CLI.md` §6.17).
fn render_doctor_transport(t: &qsh_proto::DoctorTransport) -> Vec<String> {
    let datagram = t
        .max_datagram_bytes
        .map_or_else(|| "none".to_string(), |n| format!("{n} B"));
    let mut lines = vec![
        "transport:".to_string(),
        format!(
            "  rtt {:.1} ms (var {:.1}, min {:.1}), loss {:.1}%, max datagram {datagram}",
            t.rtt_ms, t.rtt_var_ms, t.min_rtt_ms, t.loss_pct
        ),
        format!(
            "  screen sync: {}, frame interval {} ms, keep-alive {} ms",
            sanitize(&t.screen_sync),
            t.frame_interval_ms,
            t.keep_alive_ms
        ),
        format!(
            "  bulk yield: {}, prediction: {}, nested: {}",
            sanitize(&t.bulk_yield),
            sanitize(&t.prediction),
            t.nested
        ),
    ];
    if !t.reasons.is_empty() {
        let reasons: Vec<String> = t.reasons.iter().map(|r| sanitize(r)).collect();
        lines.push(format!("  reasons: {}", reasons.join(", ")));
    }
    // The probe connection carries no keys and no bulk, so knob (a) and the
    // interactive rules cannot show what they would do in a session.
    lines.push(
        "  note: this probe carries no interactive traffic, so bulk yield reads off here"
            .to_string(),
    );
    lines
}

/// Print the device identity `qsh init` created (or found).
pub fn print_init(data: &IdentityInitData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "device_id:   {}", data.device_id)?;
    if let Some(ssh_fingerprint) = &data.ssh_fingerprint {
        // Two different values for one key (ADR-0026 결정 3): name both so
        // the operator never pastes the ssh-keygen one into trust.toml or
        // acl.toml.
        writeln!(stdout, "qsh fingerprint: {}", data.fingerprint)?;
        writeln!(stdout, "ssh fingerprint: {}", ssh_fingerprint)?;
    } else {
        writeln!(stdout, "fingerprint: {}", data.fingerprint)?;
    }
    writeln!(stdout, "key_store:   {}", data.key_store.as_str())?;
    writeln!(stdout, "config_dir:  {}", data.config_dir)?;
    writeln!(
        stdout,
        "{}",
        if data.created {
            "created"
        } else {
            "already initialized"
        }
    )
}

/// Print the outcome of `qsh identity export` (`docs/CLI.md` §6.11,
/// ADR-0013). Without `--out` the certificate's PEM text is the *only*
/// thing this prints, verbatim and with no added note, so
/// `qsh identity export | ssh box 'qsh trust add laptop --cert-file -'`
/// pipes cleanly. With `--out` it prints one line naming the path
/// instead, and the PEM itself never reaches stdout — the two fields are
/// mutually exclusive by construction (`Ops::identity_export`'s own doc).
pub fn print_identity_export(data: &IdentityExportData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match &data.cert_pem {
        Some(cert_pem) => write!(stdout, "{cert_pem}"),
        None => writeln!(
            stdout,
            "wrote {}",
            sanitize(data.path.as_deref().unwrap_or(""))
        ),
    }
}

/// Print the outcome of `qsh identity move-key` (`docs/CLI.md` §6.11,
/// ADR-0032 결정 15). One line for the move or for the no-op; when the old
/// entry could not be deleted, a second block says where the leftover copy
/// of the key is and that deleting it by hand is safe.
pub fn print_identity_move_key(data: &IdentityMoveKeyData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if !data.moved {
        return writeln!(
            stdout,
            "the device key is already in the {} key store; nothing changed",
            data.to.as_str()
        );
    }
    writeln!(
        stdout,
        "moved the device key from the {} key store to the {} key store",
        data.from.as_str(),
        data.to.as_str()
    )?;
    if data.stale_entry_left {
        let location = match data.from {
            KeyStoreKind::File => "identity/device.key in the config directory",
            KeyStoreKind::Platform => {
                "the OS credential store entry for service `qsh` (account: this device's id, \
                 `name` in `qsh identity export --json`)"
            }
        };
        writeln!(
            stdout,
            "warning: a copy of the key is still in the {} key store: {location}. \
             The identity already uses the {} key store; delete the old entry by hand.",
            data.from.as_str(),
            data.to.as_str()
        )?;
    }
    Ok(())
}

/// Print `qsh audit`'s records (`docs/CLI.md` §6.22): one table on stdout,
/// newest first, then the facts the table cannot show on stderr - the
/// retention horizon (`oldest_ts`), whether `--limit` cut the result, and
/// how many lines were skipped. Only the structural fields of the stored
/// records are shown; a skipped line contributes its count and nothing of
/// its content (ADR-0033 decisions 6 and 8). `request_id` is left out of
/// the table and stays in `--json`.
pub fn print_audit_query(data: &AuditQueryData) -> io::Result<()> {
    let result = print_audit_table(&data.records);
    match &data.oldest_ts {
        Some(oldest) => stderr_note!("qsh: oldest retained record: {}", sanitize(oldest)),
        None => stderr_note!("qsh: the audit log holds no records"),
    }
    if data.truncated {
        stderr_note!(
            "qsh: showing the newest {} matching records; more match, narrow the filters or raise --limit",
            data.records.len()
        );
    }
    if data.skipped_lines > 0 {
        stderr_note!(
            "qsh: skipped {} unreadable audit log lines",
            data.skipped_lines
        );
    }
    result
}

fn print_audit_table(records: &[AuditRecordView]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if records.is_empty() {
        return writeln!(stdout, "no audit records");
    }
    let rows: Vec<[String; 9]> = records
        .iter()
        .map(|r| {
            [
                sanitize(&r.ts),
                sanitize(&r.decision),
                sanitize(&r.principal),
                sanitize(&r.action),
                sanitize(&r.resource),
                r.rule.map_or_else(|| "-".to_string(), |n| n.to_string()),
                sanitize(&r.auth_path),
                sanitize(&r.peer_addr),
                r.role.as_deref().map_or_else(|| "-".to_string(), sanitize),
            ]
        })
        .collect();
    const HEADERS: [&str; 9] = [
        "TS",
        "DECISION",
        "PRINCIPAL",
        "ACTION",
        "RESOURCE",
        "RULE",
        "AUTH_PATH",
        "PEER",
        "ROLE",
    ];
    let mut widths = HEADERS.map(|h| h.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &[&str]| -> String {
        cells
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:width$}"))
            .collect::<Vec<_>>()
            .join("  ")
    };
    writeln!(stdout, "{}  COUNT", line(&HEADERS))?;
    for (row, record) in rows.iter().zip(records) {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        let count = record
            .count
            .map_or_else(|| "-".to_string(), |n| n.to_string());
        writeln!(stdout, "{}  {count}", line(&cells))?;
    }
    Ok(())
}

/// Print the CA root `qsh cert init` created (or found) — no key material,
/// just the fingerprint and where it lives on disk
/// (`docs/adr/0008-private-ca-cert-issuance.md` §4).
pub fn print_cert_init(data: &CertInitData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "fingerprint: {}", data.fingerprint)?;
    writeln!(stdout, "config_dir:  {}", data.config_dir)?;
    writeln!(
        stdout,
        "{}",
        if data.created {
            "created"
        } else {
            "already initialized"
        }
    )
}

/// Print the outcome of `qsh cert issue` — the device this cert now
/// authenticates as, and whether the leaf or the `trust.toml [[ca]]`
/// registration actually changed (both are independently idempotent, see
/// `Ops::cert_issue`'s own doc).
pub fn print_cert_issue(data: &CertIssueData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "device_id:   {}", data.device_id)?;
    writeln!(stdout, "fingerprint: {}", data.fingerprint)?;
    writeln!(
        stdout,
        "{}",
        if data.issued {
            "issued (CA-signed)"
        } else {
            "already CA-issued by this CA"
        }
    )?;
    let ca_verb = if data.ca.created {
        "registered"
    } else if data.ca.updated == Some(true) {
        "updated"
    } else {
        "already registered"
    };
    writeln!(
        stdout,
        "ca: {ca_verb} {} ({})",
        data.ca.name, data.ca.fingerprint
    )
}

/// Print the outcome of `qsh trust add`.
pub fn print_trust_add(data: &TrustAddData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let verb = if data.created {
        "pinned"
    } else if data.updated == Some(true) {
        // M7 Step 2 decision B: same identity, new address, applied
        // in place (`docs/CLI.md` §6.11's address-refresh path).
        "updated"
    } else {
        "already pinned"
    };
    writeln!(stdout, "{}", format_trust_pin_line(verb, &data.peer))
}

/// Print the outcome of `qsh trust add-ca` (`docs/CLI.md` §6.11,
/// ADR-0013) — append-only, so the only verbs are "registered" and
/// "already registered": a name collision under a *different* certificate
/// is `INVALID_ARGUMENT` (never reaches this renderer), not a silent
/// overwrite, so there is no "updated" verb here the way `trust add` has.
pub fn print_trust_add_ca(data: &TrustAddCaData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let verb = if data.created {
        "registered"
    } else {
        "already registered"
    };
    writeln!(stdout, "{verb} CA root {}", sanitize(&data.name))
}

/// The role column of the pinned-peer table (ADR-0045 결정 9): the role
/// string, or `(none, legacy)` for a pin whose `trust.toml` entry has no
/// `role` key. Both read as "no role granted"; the second says the pin
/// predates ADR-0045 and is authorized by `acl.toml` rows alone.
const LEGACY_ROLE_CELL: &str = "(none, legacy)";

fn role_cell(peer: &TrustPeer) -> &str {
    peer.role.as_deref().unwrap_or(LEGACY_ROLE_CELL)
}

/// The trailing `grants=… paths=… scope=…` summary of a pin that `trust
/// allow` extended (ADR-0051 decision 12), or `None` when the pin carries
/// none of the three keys. Unsanitized; the caller sanitizes.
fn grant_summary(peer: &TrustPeer) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(grants) = &peer.grants {
        parts.push(format!("grants={}", grants.join(",")));
    }
    if let Some(paths) = &peer.paths {
        parts.push(format!("paths={}", paths.join(",")));
    }
    if let Some(scope) = &peer.scope {
        parts.push(format!("scope={scope}"));
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Print the pinned-peer table.
pub fn print_trust_list(data: &TrustListData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.peers.is_empty() {
        return writeln!(stdout, "no trusted peers");
    }

    let width = |header: &str, field: fn(&TrustPeer) -> &str| {
        data.peers
            .iter()
            .map(|p| field(p).chars().count())
            .chain(std::iter::once(header.chars().count()))
            .max()
            .unwrap_or(0)
    };
    let name_w = width("NAME", |p| &p.name);
    let fp_w = width("FINGERPRINT", |p| &p.fingerprint);
    let addr_w = width("ADDRESS", |p| &p.address);
    let role_w = width("ROLE", role_cell);

    writeln!(
        stdout,
        "{:name_w$}  {:fp_w$}  {:addr_w$}  {:role_w$}  ADDED",
        "NAME", "FINGERPRINT", "ADDRESS", "ROLE"
    )?;
    for peer in &data.peers {
        // `name_w`/`fp_w`/`addr_w`/`role_w` above are computed over the
        // *raw* fields, same as `print_hosts` — `sanitize`'s 1:1
        // char-count invariant (`sanitize_preserves_char_count_for_control_
        // character_input`, this module's own test) means the column width
        // is identical either way, so the widths above never need to
        // change. `role` is sanitized too: an open string on the wire.
        writeln!(
            stdout,
            "{:name_w$}  {:fp_w$}  {:addr_w$}  {:role_w$}  {}",
            sanitize(&peer.name),
            sanitize(&peer.fingerprint),
            sanitize(&peer.address),
            sanitize(role_cell(peer)),
            peer.added_at
        )?;
        if let Some(summary) = grant_summary(peer) {
            writeln!(stdout, "  {}", sanitize(&summary))?;
        }
    }
    Ok(())
}

/// Print the outcome of `qsh trust remove`.
pub fn print_trust_remove(data: &TrustRemoveData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.removed {
        writeln!(stdout, "removed {}", sanitize(&data.name))?;
        writeln!(stdout, "{}", qsh_core::doctor::TRUST_NARROWING_SCOPE)
    } else {
        writeln!(stdout, "{} not found (nothing to do)", sanitize(&data.name))
    }
}

/// Print the outcome of `qsh trust iroh <name>` (`docs/CLI.md` §6.11,
/// ADR-0061 decisions 1 and 11). Prints the relay's scheme and host only.
pub fn print_trust_set_iroh(data: &TrustSetIrohData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let name = sanitize(&data.peer.name);
    if !data.peer.routes.iter().any(|r| r == "iroh") {
        return writeln!(stdout, "{name}: no iroh relay route");
    }
    let relay = data
        .peer
        .relay
        .as_deref()
        .and_then(qsh_core::trust::iroh_pin::relay_scheme_host)
        .map_or_else(
            || "the device relays ([iroh].relay_url)".to_string(),
            |label| sanitize(&label),
        );
    let key = if data.peer.key.is_some() {
        ""
    } else {
        "; no key is recorded yet, so it cannot be dialed by key (give --key)"
    };
    writeln!(stdout, "{name}: also reached over iroh via {relay}{key}")
}

/// Print the outcome of `qsh trust jump <name> [<hop>...]` (`docs/CLI.md`
/// §6.11, ADR-0056 decision 20).
pub fn print_trust_set_jump(data: &TrustSetJumpData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let name = sanitize(&data.peer.name);
    if data.peer.jump.is_empty() {
        return writeln!(stdout, "{name}: no jump chain");
    }
    let hops: Vec<String> = data.peer.jump.iter().map(|hop| sanitize(hop)).collect();
    writeln!(
        stdout,
        "{name}: reached through {}, first hop first",
        hops.join(", ")
    )
}

/// Print the outcome of `qsh trust rendezvous <name> [<peer>...]`
/// (`docs/CLI.md` §6.11, ADR-0054 decision 5).
pub fn print_trust_set_rendezvous(data: &TrustSetRendezvousData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let name = sanitize(&data.peer.name);
    if data.peer.rendezvous.is_empty() {
        return writeln!(stdout, "{name}: no rendezvous peers");
    }
    writeln!(
        stdout,
        "{name}: hole punching asks {} rendezvous peer(s), most preferred first",
        data.peer.rendezvous.len()
    )?;
    for fingerprint in &data.peer.rendezvous {
        writeln!(stdout, "  {}", sanitize(fingerprint))?;
    }
    Ok(())
}

/// Print the outcome of `qsh trust rename <old> <new>` (`docs/CLI.md`
/// §6.11). Takes effect at the next handshake with no restart; `acl.toml`
/// rows keep matching the old name until the daemon restarts and reloads
/// them (`acl.toml` has no hot reload) — worth one reminder line here since
/// nothing else in this command's own output says so. A pin that carries a
/// role loses its established connections (ADR-0031 결정 5), so that case
/// also prints the narrowing scope (결정 9).
pub fn print_trust_rename(data: &TrustRenameData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "renamed {} to {}",
        sanitize(&data.old_name),
        sanitize(&data.peer.name)
    )?;
    writeln!(
        stdout,
        "any acl.toml rows for either name need a restart to take effect"
    )?;
    if data.peer.role.is_some() {
        writeln!(stdout, "{}", qsh_core::doctor::TRUST_NARROWING_SCOPE)?;
    }
    Ok(())
}

/// A `config.toml` scalar as text: strings bare, numbers and booleans as
/// written.
fn config_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => sanitize(s),
        other => other.to_string(),
    }
}

/// The one-line reminder for a key a running process does not re-read.
const CONFIG_NEXT_START_NOTE: &str =
    "applies from the next start; a running qsh keeps the old value until it is restarted";

/// Print `qsh config get <key>` (`docs/CLI.md` §6.23): the bare value, or
/// `(unset)` when `config.toml` does not set the key.
pub fn print_config_get(data: &ConfigGetData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match &data.value {
        Some(value) => writeln!(stdout, "{}", config_scalar(value)),
        None => writeln!(stdout, "(unset)"),
    }
}

/// Print `qsh config set <key> <value>` (`docs/CLI.md` §6.23).
pub fn print_config_set(data: &ConfigSetData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let key = sanitize(&data.key);
    let value = config_scalar(&data.value);
    if !data.changed {
        return writeln!(stdout, "{key} already {value} (nothing to do)");
    }
    match &data.previous {
        Some(previous) => writeln!(stdout, "{key}: {} -> {value}", config_scalar(previous))?,
        None => writeln!(stdout, "{key}: (unset) -> {value}")?,
    }
    if data.applies_from.is_some() {
        writeln!(stdout, "{CONFIG_NEXT_START_NOTE}")?;
    }
    Ok(())
}

/// Print `qsh config unset <key>` (`docs/CLI.md` §6.23).
pub fn print_config_unset(data: &ConfigUnsetData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let key = sanitize(&data.key);
    if !data.changed {
        return writeln!(stdout, "{key} is not set (nothing to do)");
    }
    let previous = data
        .previous
        .as_ref()
        .map(config_scalar)
        .unwrap_or_default();
    writeln!(stdout, "{key}: {previous} -> (unset)")?;
    if data.applies_from.is_some() {
        writeln!(stdout, "{CONFIG_NEXT_START_NOTE}")?;
    }
    Ok(())
}

/// Print `qsh config list [--all]` (`docs/CLI.md` §6.23): one `key = value`
/// line per set key, `key (unset)` for the rest under `--all`.
pub fn print_config_list(data: &ConfigListData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.entries.is_empty() {
        return writeln!(stdout, "config.toml sets no keys");
    }
    for entry in &data.entries {
        let key = sanitize(&entry.key);
        match &entry.value {
            Some(value) => writeln!(stdout, "{key} = {}", config_scalar(value))?,
            None => writeln!(stdout, "{key} (unset)")?,
        }
    }
    Ok(())
}

/// Print the outcome of `qsh trust set-role <name> <role>` (`docs/CLI.md`
/// §6.11, ADR-0045 결정 8). A role applies from the peer's next request, so
/// there is no restart reminder for it; the one reminder is the opposite
/// one, that `acl.toml` rows the peer also matches still need a restart.
pub fn print_trust_set_role(data: &TrustSetRoleData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let name = sanitize(&data.peer.name);
    let role = data.peer.role.as_deref().map(sanitize).unwrap_or_default();
    if !data.changed {
        return writeln!(stdout, "{name} already has role {role} (nothing to do)");
    }
    let previous = data
        .previous_role
        .as_deref()
        .map(sanitize)
        .unwrap_or_else(|| LEGACY_ROLE_CELL.to_string());
    writeln!(stdout, "{name}: role {previous} -> {role}")?;
    if qsh_core::acl::role_change_narrows(data.previous_role.as_deref(), data.peer.role.as_deref())
    {
        // A lower role closes the peer's established connections within 2
        // seconds (ADR-0031 결정 5); the three-sentence scope is the whole
        // statement of what that does and does not reach (결정 9).
        writeln!(
            stdout,
            "takes effect from its next request; a lower role also closes the peer's established connections"
        )?;
        writeln!(stdout, "{}", qsh_core::doctor::TRUST_NARROWING_SCOPE)
    } else {
        writeln!(stdout, "takes effect from its next request")
    }
}

/// One pin's grant keys as `trust list` / `trust allow` show them:
/// `exec.run, forward.local` plus the scope and paths when they are set.
fn grants_summary(peer: &TrustPeer) -> String {
    let grants = peer
        .grants
        .as_deref()
        .map(|g| g.iter().map(|a| sanitize(a)).collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    if grants.is_empty() {
        return "(none)".to_string();
    }
    let mut out = grants;
    out.push_str(&format!(
        " (scope {})",
        sanitize(peer.scope.as_deref().unwrap_or("owned"))
    ));
    if let Some(paths) = peer.paths.as_deref() {
        let paths: Vec<String> = paths.iter().map(|p| sanitize(p)).collect();
        out.push_str(&format!(" within {}", paths.join(", ")));
    }
    out
}

/// Print the outcome of `qsh trust allow <name> <action>...` (`docs/CLI.md`
/// §6.11, ADR-0051 결정 12). A grant applies from the peer's next request,
/// so there is no restart reminder.
pub fn print_trust_allow(data: &TrustGrantData) -> io::Result<()> {
    if !data.changed {
        let mut stdout = io::stdout().lock();
        let name = sanitize(&data.peer.name);
        return writeln!(stdout, "{name} already has these grants (nothing to do)");
    }
    print_grant_change(data)
}

/// Print the outcome of `qsh trust deny <name> <action>...` (`docs/CLI.md`
/// §6.11, ADR-0051 결정 12).
pub fn print_trust_deny(data: &TrustGrantData) -> io::Result<()> {
    if !data.changed {
        let mut stdout = io::stdout().lock();
        let name = sanitize(&data.peer.name);
        return writeln!(stdout, "{name} holds none of these grants (nothing to do)");
    }
    print_grant_change(data)
}

/// The changed case of both: the pin's grants now, then when it applies. A
/// write that took access away also closes the peer's established
/// connections that lost an action within 2 seconds (ADR-0031 결정 5), with
/// the same scope statement `trust set-role` gives.
fn print_grant_change(data: &TrustGrantData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let name = sanitize(&data.peer.name);
    writeln!(stdout, "{name}: grants {}", grants_summary(&data.peer))?;
    if data.narrowed == Some(true) {
        writeln!(
            stdout,
            "takes effect from its next request; connections that lost an action are closed"
        )?;
        writeln!(stdout, "{}", qsh_core::doctor::TRUST_NARROWING_SCOPE)
    } else {
        writeln!(stdout, "takes effect from its next request")
    }
}

/// The one line `qsh trust add` adds when it is run again for a name that
/// is already pinned (ADR-0045 결정 8): a repeated `trust add` never changes
/// a role, whatever `--role` said. On stdout beside `print_trust_add`'s verb, human mode only.
pub fn print_trust_add_role_unchanged() -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "role is unchanged; use `qsh trust set-role <name> <role>`"
    )
}

/// Print `qsh trust ssh-preview` (`docs/CLI.md` §6.11, ADR-0026). One
/// block per key line, then the two cautions the data cannot carry: the
/// `<name>` placeholder in the pin command must change to the name the
/// device is pinned under, and the predicted qsh fingerprint only holds if
/// the other device imports this very key with `qsh init --import-ssh-key`.
/// The pin command is printed with the role an address-less `trust add`
/// gets (`TrustRole::default_for_trust_add`, ADR-0045), where the data
/// carries the bare command and an `[[acl]]` row draft; the draft is kept in
/// the JSON, which is additive-only, and left out of the human text because
/// the role already grants what the row would. Nothing is written anywhere.
pub fn print_trust_ssh_preview(data: &TrustSshPreviewData) -> io::Result<()> {
    use qsh_proto::SshPreviewStatus;

    let mut stdout = io::stdout().lock();
    if data.entries.is_empty() {
        return writeln!(stdout, "no key lines found");
    }
    // The preview's pin command has no address, so core's default for that
    // case is the role to show; the renderer only prints it.
    let pin_role = qsh_core::trust::TrustRole::default_for_trust_add(false);
    let mut any_ok = false;
    for entry in &data.entries {
        let status = match entry.status {
            SshPreviewStatus::Ok => "ok",
            SshPreviewStatus::UnsupportedKeyType => "unsupported key type (only ssh-ed25519)",
            SshPreviewStatus::RestrictedOptions => {
                "has options (command=, from=, ...); not previewed as a pin"
            }
            SshPreviewStatus::Malformed => "malformed",
        };
        writeln!(stdout, "line {}: {status}", entry.line)?;
        if let Some(comment) = &entry.comment {
            writeln!(stdout, "  comment:         {}", sanitize(comment))?;
        }
        if let Some(fingerprint) = &entry.ssh_fingerprint {
            writeln!(stdout, "  ssh fingerprint: {}", sanitize(fingerprint))?;
        }
        if let Some(fingerprint) = &entry.qsh_fingerprint {
            writeln!(stdout, "  qsh fingerprint: {}", sanitize(fingerprint))?;
        }
        if let Some(name) = &entry.already_pinned_as {
            writeln!(stdout, "  already pinned as {}", sanitize(name))?;
        }
        if let Some(command) = &entry.trust_command {
            any_ok = true;
            writeln!(stdout, "  pin:  {} --role {pin_role}", sanitize(command))?;
        }
    }
    if any_ok {
        writeln!(stdout, "replace <name> with the name to pin the key under")?;
        let names: Vec<&str> = qsh_core::trust::TrustRole::ALL
            .iter()
            .map(|role| role.as_str())
            .collect();
        writeln!(
            stdout,
            "--role picks what the key may do: {}; `qsh trust set-role` changes it later",
            names.join(", ")
        )?;
        writeln!(
            stdout,
            "the qsh fingerprint is right only if that device imports the same key with `qsh init --import-ssh-key`"
        )?;
    }
    Ok(())
}

/// `qsh pair accept`/`qsh trust accept` with no `--as`: on **stderr**,
/// name the self-asserted trust-store label that just got pinned and, when
/// the caller supplies one, the label `qsh_core::trust::suggested_peer_label`
/// derived from the dialed address (ADR-0012 결정 6, `docs/CLI.md` §6.11).
/// `suggested_label` is computed by the caller, in `qsh-cli`'s own dispatch
/// layer — this function only formats it, keeping with this module's
/// "never calls back into qsh-core logic" rule. Never touches stdout, so
/// `--json`/`--jsonl` sees no difference from it at all — `finish` only
/// ever reaches a human closure that calls this from human mode.
pub fn print_trust_accept_suggested_name(
    pinned_name: &str,
    suggested_label: Option<&str>,
) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    let pinned_name = sanitize(pinned_name);
    match suggested_label {
        Some(label) => writeln!(
            stderr,
            "qsh: pinned as {pinned_name:?} (self-asserted); consider `qsh trust rename {pinned_name:?} {}`",
            sanitize(label)
        ),
        None => writeln!(stderr, "qsh: pinned as {pinned_name:?} (self-asserted)"),
    }
}

/// Print the outcome of `qsh pair invite` (ADR-0002, `docs/CLI.md` §6.11).
/// The load-bearing line is `accept_command`: the operator copies it
/// verbatim to the other party (after filling in the placeholder address),
/// so it is printed on its own line, not folded into a sentence.
///
/// `advice` is the candidate-address block `Ops` already decided in full —
/// heading plus candidates, or the single "none" line. This function picks
/// nothing and formats nothing about it: it writes the lines it was
/// handed, in order. Any branch here would be a decision living in a
/// renderer (`docs/design/architecture.md` §1).
pub fn print_trust_invite(data: &TrustInviteData, advice: &InviteAddressAdvice) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "invite code: {}", data.code)?;
    writeln!(stdout, "expires:     {}", data.expires_at)?;
    if let Some(role) = &data.assigned_role {
        writeln!(stdout, "role:        {}", sanitize(role))?;
    }
    writeln!(stdout)?;
    writeln!(stdout, "Give this command to the other device's operator:")?;
    writeln!(stdout, "  {}", data.accept_command)?;
    writeln!(stdout)?;
    for line in advice.lines() {
        writeln!(stdout, "{line}")?;
    }
    Ok(())
}

/// Print the outcome of `qsh pair accept` (ADR-0002, `docs/CLI.md` §6.11).
/// Same verb logic as [`print_trust_add`] — a successful pairing exchange
/// ends in exactly the same local pin `trust add` would have written.
pub fn print_trust_accept(data: &TrustAcceptData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let verb = if data.created {
        "pinned"
    } else if data.updated == Some(true) {
        "updated"
    } else {
        "already pinned"
    };
    writeln!(stdout, "{}", format_trust_pin_line(verb, &data.peer))
}

/// Print the outcome of `qsh pair ssh` (ADR-0044, `docs/CLI.md` §6.11):
/// this machine's pin, the remote's pin and whether the confirming
/// handshake passed on stdout, then the notices `Ops` decided on stderr
/// (the two pins' roles, a changed role, a proxied ssh path). Every field
/// that came from the remote is sanitized here as well.
pub fn print_pair_ssh(data: &PairSshData, notices: &[String]) -> io::Result<()> {
    {
        let mut stdout = io::stdout().lock();
        let verb = if data.created {
            "pinned"
        } else {
            "already pinned"
        };
        writeln!(stdout, "{}", format_trust_pin_line(verb, &data.peer))?;
        let remote_verb = if data.remote.created {
            "pinned"
        } else {
            "already pinned"
        };
        match &data.remote.role {
            Some(role) => writeln!(
                stdout,
                "remote: {remote_verb} {} role {}",
                sanitize(&data.remote.name),
                sanitize(role)
            )?,
            None => writeln!(
                stdout,
                "remote: {remote_verb} {}",
                sanitize(&data.remote.name)
            )?,
        }
        match (&data.direction, &data.next_command) {
            // The reverse direction makes no dial; what is left to do is a
            // command on the remote (ADR-0044 decision 22).
            (PairSshDirection::Reverse, Some(command)) => {
                writeln!(stdout, "next, on the remote: {}", sanitize(command))?;
            }
            (PairSshDirection::Reverse, None) => {}
            (PairSshDirection::Forward, _) => match &data.verify_error {
                None if data.verified => writeln!(stdout, "verified")?,
                None => writeln!(stdout, "not verified")?,
                Some(error) => writeln!(stdout, "not verified: {}", sanitize(&error.message))?,
            },
        }
    }
    let mut stderr = io::stderr().lock();
    for notice in notices {
        writeln!(stderr, "qsh: {}", sanitize(notice))?;
    }
    Ok(())
}

/// Format one `{verb} {name} ({fingerprint}) [{address}]`-shaped result
/// line — the identical shape [`print_trust_add`] and [`print_trust_accept`]
/// both produce (a successful pairing exchange ends in exactly the same
/// local pin `trust add` would have written), split out so both callers
/// sanitize the peer-controlled fields in one place instead of twice, and
/// so the escape-injection defense is testable without a real stdout.
/// `name`/`fingerprint`/`address` all come from the wire (`fingerprint` is
/// this device's own observation, but `name` is the peer's self-reported
/// device name — a peer-controlled field printed on the very line that
/// also carries the fingerprint the operator is told to compare out of
/// band, `qsh_core::pairing`'s own doc on why that ordering matters).
fn format_trust_pin_line(verb: &str, peer: &TrustPeer) -> String {
    let name = sanitize(&peer.name);
    let fingerprint = sanitize(&peer.fingerprint);
    let mut line = if peer.address.is_empty() {
        format!("{verb} {name} ({fingerprint})")
    } else {
        format!(
            "{verb} {name} ({fingerprint}) [{}]",
            sanitize(&peer.address)
        )
    };
    // ADR-0045: a pin written now names its role. A pin with no `role` key
    // (written before ADR-0045) adds nothing here; `trust list` is where
    // `(none, legacy)` shows.
    if let Some(role) = &peer.role {
        line.push_str(&format!(" role {}", sanitize(role)));
    }
    line
}

/// `source`/`user` are `None` unless `hosts.toml` supplied them
/// (M7 plan Step 3 (004ebd2)) — rendered as `-`, the same placeholder idiom
/// used across `qsh`'s human tables for "not set", rather than an empty
/// cell that would be indistinguishable from a column-width bug.
fn host_field_or_dash(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("-")
}

/// Print the host table (`qsh hosts`, `docs/CLI.md` §6.1). The same name
/// appearing once per `connection_mode` is expected, not deduplicated —
/// `Ops::host_list` never merges forward and reverse entries.
pub fn print_hosts(data: &HostListData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.hosts.is_empty() {
        return writeln!(stdout, "no hosts");
    }

    let width = |header: &str, field: fn(&Host) -> &str| {
        data.hosts
            .iter()
            .map(|h| field(h).chars().count())
            .chain(std::iter::once(header.chars().count()))
            .max()
            .unwrap_or(0)
    };
    let name_w = width("NAME", |h| &h.name);
    let mode_w = width("MODE", |h| &h.connection_mode);
    let state_w = width("STATE", |h| &h.state);
    let addr_w = width("ADDRESS", |h| &h.address);
    let source_w = width("SOURCE", |h| host_field_or_dash(&h.source));

    writeln!(
        stdout,
        "{:name_w$}  {:mode_w$}  {:state_w$}  {:addr_w$}  {:source_w$}  USER",
        "NAME", "MODE", "STATE", "ADDRESS", "SOURCE"
    )?;
    for host in &data.hosts {
        writeln!(
            stdout,
            "{:name_w$}  {:mode_w$}  {:state_w$}  {:addr_w$}  {:source_w$}  {}",
            sanitize(&host.name),
            sanitize(&host.connection_mode),
            sanitize(&host.state),
            sanitize(&host.address),
            sanitize(host_field_or_dash(&host.source)),
            sanitize(host_field_or_dash(&host.user)),
        )?;
    }
    Ok(())
}

/// Print one host (`qsh host get <name>`) — the route
/// [`qsh_core::Ops::resolve_host_route`] would actually use.
pub fn print_host(data: &Host) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "name:            {}", sanitize(&data.name))?;
    writeln!(
        stdout,
        "connection_mode: {}",
        sanitize(&data.connection_mode)
    )?;
    writeln!(stdout, "state:           {}", sanitize(&data.state))?;
    writeln!(stdout, "address:         {}", sanitize(&data.address))?;
    writeln!(stdout, "device_id:       {}", sanitize(&data.device_id))?;
    writeln!(
        stdout,
        "source:          {}",
        sanitize(host_field_or_dash(&data.source))
    )?;
    writeln!(
        stdout,
        "user:            {}",
        sanitize(host_field_or_dash(&data.user))
    )
}

/// Print `qsh acl check`'s verdict (`docs/CLI.md` §6.15) — one line to
/// stdout: `"allow (role full)"` when a trust role granted it,
/// `"allow (rule 0)"` when a row did, bare `"deny"`/`"allow"` when the
/// decision stands without a basis (always the case for `"deny"`), or
/// `"deny (no policy loaded)"` when `acl.toml` is missing or failed to
/// parse and nothing else granted. Zero authorization logic here — every
/// field is already decided by `Ops::acl_check`; this only formats it. The
/// policy file path is a separate stderr hint, not part of the one-line
/// stdout summary.
pub fn print_acl_check(data: &AclCheckData) -> io::Result<()> {
    let decision = sanitize(&data.decision);
    let line = if data.granted_by.as_deref() == Some("role")
        && let Some(role) = &data.role
    {
        format!("{decision} (role {})", sanitize(role))
    } else if data.granted_by.as_deref() == Some("grant") {
        format!("{decision} (pin grant)")
    } else if let Some(rule) = data.rule {
        format!("{decision} (rule {rule})")
    } else if !data.policy.loaded {
        format!("{decision} (no policy loaded)")
    } else {
        decision
    };
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stderr_note!("qsh: acl.toml path: {}", sanitize(&data.policy.path));
    Ok(())
}

/// Print `qsh acl show`'s summary (`docs/CLI.md` §6.19): the principal's
/// trust role first, then the matching rows, the effective action set, and
/// notice lines. Zero authorization logic here; everything is already
/// decided by `Ops::acl_show`. The notices are prose that is deliberately
/// absent from the JSON (ADR-0025 decisions 2, 5 and 6, ADR-0045 결정 11):
/// the pin default (only when `--auth-path` was omitted), the unowned-
/// resource ceiling, and the two-line split between a role (takes effect on
/// the next request) and the rows (need a restart), the second being the
/// shared `ACL_RESTART_NOTICE` printed as its own line, byte for byte.
pub fn print_acl_show(data: &AclShowData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "principal: {} (auth_path: {})",
        sanitize(&data.principal),
        sanitize(&data.auth_path)
    )?;
    match (&data.role, &data.role_actions) {
        (Some(role), Some(actions)) if actions.is_empty() => {
            writeln!(stdout, "role: {} (grants no action)", sanitize(role))?;
        }
        (Some(role), Some(actions)) => {
            let actions: Vec<String> = actions.iter().map(|a| sanitize(a)).collect();
            writeln!(stdout, "role: {} ({})", sanitize(role), actions.join(", "))?;
        }
        (Some(role), None) => writeln!(stdout, "role: {}", sanitize(role))?,
        (None, _) => writeln!(
            stdout,
            "role: - (none applies: no pin of this name, or not a pin path)"
        )?,
    }
    if let Some(grants) = &data.pin_grants {
        let grants: Vec<String> = grants.iter().map(|a| sanitize(a)).collect();
        let scope = data.pin_grant_scope.as_deref().unwrap_or("owned");
        writeln!(
            stdout,
            "pin grants: {} (scope: {})",
            grants.join(", "),
            sanitize(scope)
        )?;
        if let Some(paths) = &data.pin_grant_paths {
            let paths: Vec<String> = paths.iter().map(|p| sanitize(p)).collect();
            writeln!(stdout, "      paths: {}", paths.join(", "))?;
        }
    }
    if data.policy.state.as_deref() == Some("invalid") {
        writeln!(
            stdout,
            "no policy loaded ({}): acl.toml is unusable, so every request is denied, role grants included",
            sanitize(&data.policy.path)
        )?;
    } else if !data.policy.loaded {
        writeln!(
            stdout,
            "no acl.toml ({}): requests are authorized by the role alone",
            sanitize(&data.policy.path)
        )?;
    } else if data.matching_rules.is_empty() {
        writeln!(
            stdout,
            "matching rules: none (policy loaded, {} rules)",
            data.policy.rules
        )?;
    } else {
        writeln!(stdout, "matching rules:")?;
        for rule in &data.matching_rules {
            let allow: Vec<String> = rule.allow.iter().map(|a| sanitize(a)).collect();
            writeln!(
                stdout,
                "  [{}] allow: {} (auth_path: {}, scope: {})",
                rule.index,
                allow.join(", "),
                sanitize(&rule.auth_path),
                sanitize(&rule.scope)
            )?;
            match &rule.paths {
                Some(paths) => {
                    let paths: Vec<String> = paths.iter().map(|p| sanitize(p)).collect();
                    writeln!(stdout, "      paths: {}", paths.join(", "))?;
                }
                None if rule.file_paths_missing => {
                    writeln!(stdout, "      grants no file access: the row has no paths")?;
                }
                None => {}
            }
        }
    }
    if data.effective_actions.is_empty() {
        writeln!(stdout, "effective actions: none")?;
    } else {
        let actions: Vec<String> = data.effective_actions.iter().map(|a| sanitize(a)).collect();
        writeln!(stdout, "effective actions: {}", actions.join(", "))?;
    }
    if data.auth_path_defaulted {
        writeln!(
            stdout,
            "note: --auth-path was omitted, so \"pin\" was evaluated; a row without auth_path also means \"pin\" and never matches a CA-authenticated peer (pass --auth-path ca)."
        )?;
    }
    writeln!(
        stdout,
        "note: the effective set assumes an unowned resource; for an owned resource (scope = \"owned\" or the tunnel role) it is an upper bound."
    )?;
    writeln!(
        stdout,
        "note: a role change takes effect on the next request, without a restart."
    )?;
    writeln!(stdout, "{}", qsh_core::acl::ACL_RESTART_NOTICE)?;
    Ok(())
}

/// `qsh exec` in human mode is a passthrough: the remote command's stdout
/// and stderr bytes go to ours, verbatim, and its exit code becomes ours
/// (the caller applies the `255 → 254` clamp, `docs/CLI.md` §4).
pub fn print_exec(output: &ExecRunOutput) -> io::Result<()> {
    if !output.stderr.is_empty() {
        let mut stderr = io::stderr().lock();
        stderr.write_all(&output.stderr)?;
        stderr.flush()?;
    }
    if !output.stdout.is_empty() {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&output.stdout)?;
        stdout.flush()?;
    }
    if let Some(signal) = &output.data.signal {
        stderr_note!("qsh: remote command terminated by {}", sanitize(signal));
    }
    Ok(())
}

/// Print the one-line summary of `qsh cp` (`docs/CLI.md` §6.21): the files,
/// bytes and time, with the skipped count when there is one. Failures were
/// already reported per item on stderr, and a failed copy has no summary.
pub fn print_file_copy(data: &FileCopyData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let files = if data.files == 1 { "file" } else { "files" };
    write!(
        stdout,
        "{} {} copied, {} in {:.1}s",
        data.files,
        files,
        super::cp::human_bytes(data.bytes),
        data.duration_ms as f64 / 1000.0
    )?;
    if data.skipped > 0 {
        write!(stdout, ", {} skipped", data.skipped)?;
    }
    writeln!(stdout)
}

/// Print the outcome of `qsh session open`.
pub fn print_session_open(data: &SessionOpenData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", sanitize(&data.session_ref))
}

/// Print one session (`qsh session get`).
pub fn print_session(session: &Session) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "session_ref:   {}", sanitize(&session.session_ref))?;
    writeln!(stdout, "host:          {}", sanitize(&session.host))?;
    writeln!(stdout, "state:         {}", sanitize(&session.state))?;
    writeln!(
        stdout,
        "writer:        {}",
        session
            .writer
            .as_deref()
            .map_or_else(|| "-".to_string(), sanitize)
    )?;
    writeln!(stdout, "created_at:    {}", sanitize(&session.created_at))?;
    writeln!(stdout, "last_sequence: {}", session.last_sequence)
}

/// Print the session table (`qsh sessions`). `filtered_from` is the number
/// of sessions the hosts returned when a filter narrowed them; it is
/// reported on stderr, never on stdout, and never in JSON (ADR-0033
/// decision 3, `docs/CLI.md` §2.2).
pub fn print_session_list(data: &SessionListData, filtered_from: Option<usize>) -> io::Result<()> {
    if let Some(total) = filtered_from {
        stderr_note!("qsh: showing {} of {} sessions", data.sessions.len(), total);
    }
    // Hosts the fan-out could not reach are a stderr diagnostic, never a
    // table row (`docs/CLI.md` §2.2, §6.2).
    for h in &data.unreachable {
        stderr_note!(
            "qsh: {}: unreachable: {} ({})",
            sanitize(&h.host),
            sanitize(&h.message),
            sanitize(&h.code)
        );
    }
    let mut stdout = io::stdout().lock();
    if data.sessions.is_empty() {
        return writeln!(stdout, "no sessions");
    }
    let rows: Vec<[String; 5]> = data
        .sessions
        .iter()
        .map(|s| {
            [
                sanitize(&s.session_ref),
                sanitize(&s.state),
                s.writer
                    .as_deref()
                    .map_or_else(|| "-".to_string(), sanitize),
                s.last_sequence.to_string(),
                sanitize(&s.created_at),
            ]
        })
        .collect();
    let headers = ["SESSION", "STATE", "WRITER", "SEQ", "CREATED"];
    let widths: Vec<usize> = (0..headers.len())
        .map(|i| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain(std::iter::once(headers[i].len()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: [&str; 5]| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i + 1 == cells.len() {
                    c.to_string()
                } else {
                    format!("{:w$}", c, w = widths[i])
                }
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    writeln!(stdout, "{}", line(headers))?;
    for row in &rows {
        writeln!(
            stdout,
            "{}",
            line([&row[0], &row[1], &row[2], &row[3], &row[4]])
        )?;
    }
    Ok(())
}

/// `qsh session read` in human mode: the raw session output goes to stdout
/// verbatim; every other event (`exit`, `writer_changed`, `closed`, `gap`)
/// is a one-line structural note on stderr so it never mixes into the
/// output stream.
pub fn print_session_read(output: &SessionReadOutput) -> io::Result<()> {
    if !output.output.is_empty() {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&output.output)?;
        stdout.flush()?;
    }
    let mut stderr = io::stderr().lock();
    for event in &output.data.events {
        match event {
            SessionEvent::Output { .. } | SessionEvent::Unknown(_) => {}
            SessionEvent::Gap {
                requested_after,
                available_from,
                ..
            } => writeln!(
                stderr,
                "qsh: session output gap: requested after {requested_after}, available from {available_from}"
            )?,
            SessionEvent::Exit {
                sequence,
                exit_code,
                signal,
                ..
            } => match (exit_code, signal) {
                (_, Some(signal)) => writeln!(
                    stderr,
                    "qsh: session exited (terminated by {}) at sequence {sequence}",
                    sanitize(signal)
                )?,
                (Some(code), None) => writeln!(
                    stderr,
                    "qsh: session exited with code {code} at sequence {sequence}"
                )?,
                (None, None) => writeln!(stderr, "qsh: session exited at sequence {sequence}")?,
            },
            SessionEvent::WriterChanged {
                sequence, writer, ..
            } => writeln!(
                stderr,
                "qsh: session writer is now {} (sequence {sequence})",
                writer.as_deref().map_or_else(|| "-".to_string(), sanitize)
            )?,
            SessionEvent::Closed {
                sequence, reason, ..
            } => writeln!(
                stderr,
                "qsh: session closed ({}) at sequence {sequence}",
                sanitize(reason)
            )?,
        }
    }
    stderr.flush()
}

/// Print the outcome of `qsh session write`.
pub fn print_session_write(data: &SessionWriteData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "wrote {} bytes", data.bytes_written)
}

/// Print the outcome of `qsh session resize`.
pub fn print_session_resize(data: &SessionResizeData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "resized to {}x{}", data.cols, data.rows)
}

/// Print the outcome of `qsh session close`.
pub fn print_session_close(data: &SessionCloseData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "closed {} (final sequence {})",
        sanitize(&data.session_ref),
        data.final_sequence
    )
}

/// Strip control characters (except `\t`) from text that may have been
/// influenced by a remote peer — error messages, signal names — so a
/// hostile host cannot smuggle terminal escape sequences or fake extra
/// lines into *our* diagnostics. Command output itself is passed through
/// verbatim on purpose (that is what the user asked to see). Also used by
/// the interactive TUI, which prints peer-supplied signal names and close
/// reasons onto a terminal it has just restored.
pub(crate) fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\t' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// Print one opened tunnel (`qsh tunnel open`, `docs/CLI.md` §6.9).
///
/// One line, the bound address first, because that is the thing the
/// operator has to point a client at — and with a `0` listen port it is
/// the only place the kernel-assigned port appears.
pub fn print_tunnel_open(tunnel: &Tunnel) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{} -> {} on {} ({})",
        sanitize(&tunnel.bind),
        sanitize(&tunnel.forward_to),
        sanitize(&tunnel.host),
        sanitize(&tunnel.tunnel_id)
    )
}

/// Print one opened `-D` listener (`qsh tunnel open --dynamic`,
/// `docs/CLI.md` §6.9). Mirrors [`print_tunnel_open`]'s shape, but there is
/// no `forward_to` to print — [`DynamicTunnel`] has none, by design
/// (ADR-0019 decision 11: SOCKS chooses a destination per CONNECT, not at
/// open time) — so `protocol`/`dial_policy` take that slot instead.
pub fn print_dynamic_tunnel_open(tunnel: &DynamicTunnel) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{} ({}, {}) on {} ({})",
        sanitize(&tunnel.bind),
        sanitize(&tunnel.protocol),
        sanitize(&tunnel.dial_policy),
        sanitize(&tunnel.host),
        sanitize(&tunnel.tunnel_id)
    )
}

/// Print the forwards of one `qsh tunnel open` call that carried several
/// (`docs/CLI.md` §6.9, ADR-0070): one line each in command-line order, a
/// failed one (`--allow-partial`) with its code and message in place of a
/// tunnel id.
pub fn print_tunnel_open_many(data: &TunnelOpenMany) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    for forward in &data.forwards {
        let field = |value: &Option<String>| sanitize(value.as_deref().unwrap_or("-"));
        if let (false, Some(error)) = (forward.ok, &forward.error) {
            writeln!(
                stdout,
                "#{} failed: {} {} on {}",
                forward.index,
                error.code,
                sanitize(&error.message),
                sanitize(&data.host)
            )?;
            continue;
        }
        match forward.mode.as_deref() {
            Some("dynamic") => writeln!(
                stdout,
                "#{} {} ({}, {}) on {} ({})",
                forward.index,
                field(&forward.bind),
                field(&forward.protocol),
                field(&forward.dial_policy),
                sanitize(&data.host),
                field(&forward.tunnel_id)
            )?,
            _ => writeln!(
                stdout,
                "#{} {} -> {} on {} ({})",
                forward.index,
                field(&forward.bind),
                field(&forward.forward_to),
                sanitize(&data.host),
                field(&forward.tunnel_id)
            )?,
        }
    }
    Ok(())
}

/// Print the tunnel table (`qsh tunnels`, `docs/CLI.md` §6.9). Only ever
/// daemon-held reverse-route tunnels — `Ops::tunnel_list`'s own doc on why
/// a forward-route `qsh tunnel open` is never listed here.
pub fn print_tunnels(data: &TunnelListData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.tunnels.is_empty() {
        return writeln!(stdout, "no tunnels");
    }

    let width = |header: &str, field: fn(&Tunnel) -> &str| {
        data.tunnels
            .iter()
            .map(|t| field(t).chars().count())
            .chain(std::iter::once(header.chars().count()))
            .max()
            .unwrap_or(0)
    };
    let id_w = width("TUNNEL_ID", |t| &t.tunnel_id);
    let mode_w = width("MODE", |t| &t.mode);
    let bind_w = width("BIND", |t| &t.bind);
    let fwd_w = width("FORWARD_TO", |t| &t.forward_to);

    writeln!(
        stdout,
        "{:id_w$}  {:mode_w$}  {:bind_w$}  {:fwd_w$}  HOST",
        "TUNNEL_ID", "MODE", "BIND", "FORWARD_TO"
    )?;
    for tunnel in &data.tunnels {
        writeln!(
            stdout,
            "{:id_w$}  {:mode_w$}  {:bind_w$}  {:fwd_w$}  {}",
            sanitize(&tunnel.tunnel_id),
            sanitize(&tunnel.mode),
            sanitize(&tunnel.bind),
            sanitize(&tunnel.forward_to),
            sanitize(&tunnel.host),
        )?;
    }
    Ok(())
}

/// Print the outcome of `qsh tunnel close`.
pub fn print_tunnel_close(data: &TunnelCloseData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if data.closed {
        writeln!(stdout, "closed {}", sanitize(&data.tunnel_id))
    } else {
        writeln!(
            stdout,
            "{} not found (nothing to do)",
            sanitize(&data.tunnel_id)
        )
    }
}

/// Announce a started `-L` forward on **stderr** (`qsh [user@]host -L …`).
///
/// stderr, not stdout: on the interactive form stdout is the remote
/// terminal's (`docs/CLI.md` §2.2). Structural only — a destination and a
/// bound address, never a byte of what the tunnel carries.
pub fn print_forward_started(tunnel: &Tunnel) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{}", forward_started_line(tunnel))
}

/// The line [`print_forward_started`] prints, without the newline. The `~#`
/// escape lists the forwards of the running client with the same lines.
pub fn forward_started_line(tunnel: &Tunnel) -> String {
    format!(
        "qsh: forwarding {} -> {} on {}",
        sanitize(&tunnel.bind),
        sanitize(&tunnel.forward_to),
        sanitize(&tunnel.host)
    )
}

/// [`print_forward_started`]'s `-D` twin, on **stderr**
/// (`qsh [user@]host -D …`). Same reasoning on stdout vs stderr.
pub fn print_dynamic_forward_started(tunnel: &DynamicTunnel) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{}", dynamic_forward_started_line(tunnel))
}

/// The line [`print_dynamic_forward_started`] prints, without the newline.
pub fn dynamic_forward_started_line(tunnel: &DynamicTunnel) -> String {
    format!(
        "qsh: dynamic forward ({}) listening on {} via {}",
        sanitize(&tunnel.protocol),
        sanitize(&tunnel.bind),
        sanitize(&tunnel.host)
    )
}

/// Print a human-readable error line to stderr.
pub fn print_error(err: &OpError) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{}", error_line(err))
}

/// The line [`print_error`] writes. A `HOST_NOT_FOUND` for a name nothing on
/// this machine mentions gets the next command `qsh pair ssh <name>`
/// appended (ADR-0044 decision 2). That is human mode only: the envelope's
/// `message` and `details` stay what they were, so `--json` consumers and
/// the `error.HOST_NOT_FOUND*` fixtures see no change.
fn error_line(err: &OpError) -> String {
    let message = sanitize(&err.message);
    let code = sanitize(err.code.as_str());
    match qsh_core::unconfigured_host_name(err) {
        Some(name) => format!(
            "qsh: {message}; or, if you can ssh to it, set it up with `qsh pair ssh {}` ({code})",
            sanitize(name)
        ),
        None => format!("qsh: {message} ({code})"),
    }
}

/// Print one informational stderr line of the automatic bootstrap
/// (ADR-0044 decision 2): the notice before ssh runs, and the lines
/// `qsh pair ssh` would print about the pins it wrote.
pub fn print_notice(line: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "qsh: {}", sanitize(line))
}

/// The stderr line for a host's answer to `-A` (ADR-0055 decisions 9, 16
/// and 19). `None` when forwarding works or was not asked for. Core decides
/// the word; this only words it.
pub fn agent_note(host: &str, outcome: Option<&str>) -> Option<String> {
    let host = sanitize(host);
    match outcome? {
        "denied" => Some(format!("agent forwarding to {host} was denied")),
        "unavailable" => Some(format!(
            "agent forwarding to {host} is unavailable: the host could not create the agent socket"
        )),
        "no_socket" => Some(format!(
            "agent forwarding to {host} has no effect here: the session was opened without -A, \
             so it has no agent socket (open it with `qsh session open -A`)"
        )),
        "unsupported" => Some(format!(
            "agent forwarding to {host} is not supported: the host or this route does not offer it"
        )),
        _ => None,
    }
}

/// Print [`agent_note`] to stderr, when there is one.
pub fn print_agent_note(host: &str, outcome: Option<&str>) -> io::Result<()> {
    match agent_note(host, outcome) {
        Some(line) => print_notice(&line),
        None => Ok(()),
    }
}

/// Print the outcome of `qsh service install` (`docs/CLI.md` §6.18). Zero
/// logic — `manager`/`mode`/`path` plus `created` in words, then one line
/// for what `activation` says (ADR-0032 decisions 4 and 18; ADR-0051 decision
/// 11), or, with `--no-activate`, the pointer at the activation recipe, and
/// one line for what `always_on` says. `hosts_sessions` is `[listen].serve`
/// as the caller read it after the install: a `listen` unit with it on also
/// hosts sessions (ADR-0059 decision 21), and a restart ends them.
pub fn print_service_install(data: &ServiceInstallData, hosts_sessions: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let manager = sanitize(&data.manager);
    writeln!(
        stdout,
        "{} {} unit for {} mode at {}",
        manager,
        if data.created { "wrote" } else { "rewrote" },
        sanitize(&data.mode),
        sanitize(&data.path)
    )?;
    match data.activation {
        None => writeln!(
            stdout,
            "Not activated (--no-activate). Run `qsh service install` to load and start it, or \
             activate it as docs/deploy/service.md describes (launchctl bootstrap on macOS, \
             systemctl --user enable --now on Linux, schtasks /Create then /Run on Windows)."
        ),
        Some(ServiceActivation::Started) => writeln!(stdout, "{manager} loaded and started it."),
        Some(ServiceActivation::AlreadyActive) => writeln!(
            stdout,
            "{manager} already runs it, so it was not restarted; a changed binary path applies \
             at the next restart. A restart ends every detached session \
             (docs/deploy/service.md, Notes for both)."
        ),
        Some(ServiceActivation::AlwaysOnPresent) => writeln!(
            stdout,
            "An always-on form of this unit is installed, so {manager} was not called. If the \
             binary path changed, repeat the always-on recipe in docs/deploy/service.md."
        ),
    }?;
    if hosts_sessions && data.mode == "listen" {
        writeln!(
            stdout,
            "This unit also hosts sessions ([listen].serve is on), so a restart ends every \
             detached session as well as every registration."
        )?;
    }
    if let Some(always_on) = &data.always_on {
        write_always_on(&mut stdout, always_on, true)?;
    }
    Ok(())
}

/// One line for what `--always-on` did (ADR-0051 decision 11).
fn write_always_on(
    stdout: &mut impl Write,
    always_on: &qsh_proto::ServiceAlwaysOn,
    install: bool,
) -> io::Result<()> {
    use qsh_proto::ServiceAlwaysOnState as State;
    if always_on.key_moved {
        writeln!(stdout, "The device key was moved to the key file first.")?;
    }
    match always_on.state {
        State::Enabled if install => writeln!(
            stdout,
            "Always-on is set up: the unit now starts with nobody logged in{}.",
            if always_on.firewall_rule {
                ", and the inbound UDP firewall rule is in place"
            } else {
                ""
            }
        ),
        State::AlreadyEnabled => writeln!(
            stdout,
            "The always-on daemon was already installed and was left as it is."
        ),
        State::Disabled => writeln!(
            stdout,
            "Always-on is reversed{}.",
            if always_on.firewall_rule {
                " and the firewall rule is removed"
            } else {
                ""
            }
        ),
        State::NotEnabled => writeln!(stdout, "There was no always-on form to reverse."),
        State::Enabled => Ok(()),
    }
}

/// Print the outcome of `qsh service uninstall` (`docs/CLI.md` §6.18),
/// with one line for what `deactivation` says (ADR-0032 decisions 5 and
/// 18). Without `--deactivate` the output is the flagless text, byte for
/// byte (ADR-0032 decision 1).
pub fn print_service_uninstall(data: &ServiceUninstallData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let manager = sanitize(&data.manager);
    if data.removed {
        writeln!(
            stdout,
            "{} removed the {} mode unit at {}",
            manager,
            sanitize(&data.mode),
            sanitize(&data.path)
        )?;
    } else {
        writeln!(
            stdout,
            "{} has nothing to remove for {} mode at {}",
            manager,
            sanitize(&data.mode),
            sanitize(&data.path)
        )?;
    }
    match data.deactivation {
        None => Ok(()),
        Some(ServiceDeactivation::Stopped) => {
            writeln!(
                stdout,
                "It was released from {manager} before the file was removed."
            )
        }
        Some(ServiceDeactivation::NotActive) => {
            writeln!(
                stdout,
                "{manager} had no registration for it, so nothing was released."
            )
        }
        Some(ServiceDeactivation::AlwaysOnPresent) => writeln!(
            stdout,
            "An always-on form of this unit is installed and was left as it is; release it with \
             `qsh service uninstall --always-on`."
        ),
    }?;
    if let Some(always_on) = &data.always_on {
        write_always_on(&mut stdout, always_on, false)?;
    }
    Ok(())
}

/// Print the outcome of `qsh service status` (`docs/CLI.md` §6.18).
/// Presence only, plus the run state when `--live` was given.
pub fn print_service_status(data: &ServiceStatusData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    write!(
        stdout,
        "{} unit for {} mode at {} is {}",
        sanitize(&data.manager),
        sanitize(&data.mode),
        sanitize(&data.path),
        if data.installed {
            "installed"
        } else {
            "not installed"
        }
    )?;
    match data.active {
        None => writeln!(stdout),
        Some(true) => writeln!(stdout, " and running"),
        Some(false) => writeln!(stdout, " and not running"),
    }
}

#[cfg(test)]
mod tests;

/// Print `qsh setup`'s plan or result (`docs/CLI.md` §6.20): one line per
/// step, then the `[[acl]]` rows to save and the commands to run next. Zero
/// decision logic here; `Ops::setup_run` already decided every status. The
/// invite line carries the code because it is the one place the operation
/// hands it out, exactly as `qsh pair invite` prints it.
pub fn print_setup_run(data: &SetupRunData) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "role: {}", setup_role_name(data.role))?;
    for step in &data.steps {
        writeln!(
            stdout,
            "  {:<10} {:<8} {}",
            setup_step_name(step.id),
            setup_status_name(step.status),
            sanitize(&step.command)
        )?;
        if let Some(detail) = &step.detail {
            writeln!(stdout, "             {}", sanitize(detail))?;
        }
        if step.id == SetupStepId::Invite
            && let Some(command) = step
                .result
                .as_ref()
                .and_then(|r| r.get("accept_command"))
                .and_then(|v| v.as_str())
        {
            writeln!(
                stdout,
                "             run on the other device: {}",
                sanitize(command)
            )?;
        }
    }
    if let Some(rows) = &data.acl_rows {
        let path = data
            .steps
            .iter()
            .find(|s| s.id == SetupStepId::Acl)
            .and_then(|s| s.result.as_ref())
            .and_then(|r| r.pointer("/0/policy/path"))
            .and_then(|v| v.as_str());
        match path {
            Some(path) => writeln!(stdout, "acl rows (save to {}):", sanitize(path))?,
            None => writeln!(stdout, "acl rows:")?,
        }
        for line in rows.lines() {
            writeln!(stdout, "  {}", sanitize(line))?;
        }
    }
    if data.complete {
        writeln!(stdout, "complete: nothing left to do on this machine")?;
    } else {
        writeln!(stdout, "not complete yet")?;
    }
    for command in &data.next {
        writeln!(stdout, "next: {}", sanitize(command))?;
    }
    Ok(())
}

fn setup_role_name(role: SetupRole) -> &'static str {
    match role {
        SetupRole::Host => "host",
        SetupRole::HostTo => "host_to",
        SetupRole::Client => "client",
        SetupRole::Listener => "listener",
    }
}

fn setup_step_name(id: SetupStepId) -> &'static str {
    match id {
        SetupStepId::Identity => "identity",
        SetupStepId::ModeConfig => "mode_config",
        SetupStepId::Acl => "acl",
        SetupStepId::PinCert => "pin_cert",
        SetupStepId::Pair => "pair",
        SetupStepId::Invite => "invite",
        SetupStepId::Service => "service",
        SetupStepId::Doctor => "doctor",
    }
}

fn setup_status_name(status: SetupStatus) -> &'static str {
    match status {
        SetupStatus::Done => "done",
        SetupStatus::Already => "already",
        SetupStatus::Pending => "pending",
        SetupStatus::Blocked => "blocked",
        SetupStatus::Skipped => "skipped",
    }
}
