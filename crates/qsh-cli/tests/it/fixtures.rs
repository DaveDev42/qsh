//! Golden `qsh.cli/v1` fixtures and their schema validation
//! (`docs/design/testing.md` L6).
//!
//! Three things happen here:
//!
//! 1. **Golden fixtures.** Each `golden_*` test reproduces one real
//!    (command, outcome) with the actual binary, normalizes the volatile
//!    fields away (`qsh_testkit::fixtures::normalize`) and compares the
//!    result to a checked-in file. Fixtures are **append-only**
//!    (`docs/CLI.md` §10): add new ones, never edit or delete an existing
//!    one. Re-run with `QSH_UPDATE_FIXTURES=1` only when adding a fixture.
//! 2. **Schema validation.** `schemars` derives the JSON Schema straight
//!    from the contract types in `qsh-proto`, and every fixture is
//!    validated against it — one source for the envelope shape.
//! 3. **`ErrorCode` reachability.** Every code in `ErrorCode::KNOWN` is
//!    either produced by a fixture or listed in [`DEFERRED`] with the
//!    milestone that will first produce it. The two lists must be
//!    disjoint, so adding a fixture for a code forces removing it here.
//!
//! `qsh schema --json` (M7 plan Step 1 (004ebd2)) serves exactly the schemas
//! this file validates fixtures against — both sides call
//! `qsh_proto::schema::{cli_v1_data_schema, cli_v1_envelope_schema}`
//! (`data_schema` below is a thin wrapper over the former), so there is
//! only ever one generator, never two hand-maintained copies of the same
//! table. `schema_command_output_matches_the_single_source_generator`
//! (below) is the mechanical proof of that, not just a doc claim.

use crate::common;
use crate::ssh_golden;

use std::collections::BTreeSet;
use std::io::BufRead as _;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;

#[cfg(unix)]
use common::FakeServiceManager;
use common::poll_until;
use common::{CLIENT_ALIAS, Fleet, HOST_ALIAS, Sandbox, ServeGuard, exit_code, sole_envelope};
use qsh_proto::ErrorCode;
use qsh_testkit::fixtures;
use serde_json::Value;

/// A deterministic, valid fingerprint (32 bytes, standard Base64) so the
/// `trust.*` fixtures never depend on a generated key.
const SAMPLE_FINGERPRINT: &str = "sha256:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Set this to regenerate every fixture this file owns instead of asserting
/// against it.
const UPDATE_ENV: &str = "QSH_UPDATE_FIXTURES";

/// `ErrorCode`s no fixture covers yet, each with the reason it has none.
/// Move a code out of this list the moment a fixture covers it — the
/// reachability test asserts the two sets are disjoint.
///
/// "No fixture" is not the same as "unreachable": several of these are
/// produced today on a path that has no `qsh.cli/v1` envelope to capture
/// (the interactive form has no machine mode, `docs/CLI.md` §7) or no
/// deterministic way to force one. The reason string has to say which,
/// because a stale "the next milestone will do it" hides a code that
/// quietly became reachable (`docs/design/testing.md` L6).
const DEFERRED: &[(&str, &str)] = &[
    (
        "RESUME_GAP",
        "event-only by contract (`docs/CLI.md` §3.3): leaving the replay \
         range is always delivered as a `session.gap` event, never as an \
         error envelope. Stays deferred until the P1 strict-read option",
    ),
    (
        "CANCELED",
        "no producer anywhere in the tree yet — reserved for caller-side \
         cancellation, which no M2 op offers",
    ),
    ("INTERNAL", "no deterministic producer"),
];

/// Fixture files whose producing test code is gone, but which stay on
/// disk byte-for-byte because fixtures are append-only (`docs/CLI.md`
/// §10) — a file, not a code path, is the unit of that rule.
/// [`every_error_code_is_covered_by_a_fixture_or_explicitly_deferred`]
/// excludes these from `covered`, so the `ErrorCode` reachability
/// discipline still asks for a *live* producer, never a retired one.
const RETIRED_PRODUCERS: &[(&str, &str)] = &[(
    "error.UNSUPPORTED.json",
    "-D stub refusal; -D implemented per ADR-0019. File kept byte-for-byte \
     (append-only).",
)];

/// Every fixture this milestone owes, so a silently-missing file fails
/// loudly instead of shrinking the covered surface.
const REQUIRED_FIXTURES: &[&str] = &[
    "version.json",
    "capabilities.json",
    "identity.export.json",
    "identity.init.created.json",
    "identity.init.existing.json",
    "identity.init.imported_ssh_key.json",
    "identity.move_key.moved.json",
    "identity.move_key.noop.json",
    "audit.query.json",
    "audit.query.truncated.json",
    "audit.query.iroh_relay.json",
    "audit.query.iroh_path.json",
    "doctor.run.keystore_session_bound.json",
    "doctor.run.client_mode.json",
    "doctor.run.server_mode.json",
    "doctor_transport.json",
    "doctor_screen_echo.json",
    "doctor_punch.json",
    "doctor_punch_failed.json",
    "doctor_agent_unreachable.json",
    "session.open.agent.json",
    "exec.run.agent_denied.json",
    "trust.ssh_preview.json",
    "error.UNSUPPORTED.ssh_key_encrypted.json",
    "error.UNSUPPORTED.ssh_key_type.json",
    "error.UNSUPPORTED.shell_command.json",
    "error.INVALID_ARGUMENT.ssh_key_malformed.json",
    "error.INVALID_ARGUMENT.ssh_key_identity_exists.json",
    "cert.init.json",
    "cert.issue.json",
    "trust.add.cert_file.json",
    "trust.add.json",
    "trust.add.updated.json",
    "trust.add_ca.json",
    "trust.list.json",
    "trust.list.with_role.json",
    "trust.add.with_role.json",
    "trust.invite.with_role.json",
    "trust.accept.with_role.json",
    "trust.set_role.json",
    "trust.set_role.unchanged.json",
    "trust.set_rendezvous.json",
    "trust.list.rendezvous.json",
    "trust.set_jump.json",
    "trust.list.jump.json",
    "trust.set_iroh.json",
    "trust.list.iroh.json",
    "doctor_jump_stream_carrier.json",
    "doctor_listen_serve_ignores_serve_bind.json",
    "doctor_serve_unit_beside_listen_serve.json",
    // ADR-0068 (v0.9.0): the retired reverse entry points and the doctor row
    // for what they left behind.
    "error.UNSUPPORTED.reverse_retired.json",
    "doctor_reverse_config_retired.json",
    "pair.ssh.jump.json",
    "pair.ssh.jump.refused.json",
    "trust.allow.json",
    "trust.allow.unchanged.json",
    "trust.deny.json",
    "error.INVALID_ARGUMENT.grant_forward_socks.json",
    "trust.list.with_grants.json",
    "acl.check.allow_by_grant.json",
    "acl.show.with_grants.json",
    "config.get.json",
    "config.get.unset.json",
    "config.set.json",
    "config.unset.json",
    "config.list.json",
    "error.INVALID_ARGUMENT.config_unknown_key.json",
    "error.CONFIG_ERROR.config_set_range.json",
    "trust.remove.json",
    "trust.remove.absent.json",
    "trust.invite.json",
    "trust.invite.assigned_name.json",
    "trust.accept.json",
    "trust.rename.json",
    "host.list.json",
    "host.get.json",
    "host.list.with_hosts_toml.json",
    "host.get.with_hosts_toml.json",
    "host.list.reverse_stale.json",
    "error.HOST_NOT_FOUND.reverse_stale.json",
    "error.HOST_NOT_FOUND.unconfigured.json",
    "error.HOST_NOT_FOUND.pinned_no_address.json",
    "error.HOST_NOT_FOUND.exec_pinned_no_address.json",
    "error.HOST_NOT_FOUND.exec_reverse_stale.json",
    "exec.run.json",
    "exec.run.signal.json",
    "error.INVALID_ARGUMENT.json",
    "error.CONFIG_ERROR.json",
    "error.HOST_NOT_FOUND.json",
    "error.CONNECTION_FAILED.json",
    "error.CONNECTION_FAILED.punch.json",
    "error.AUTH_FAILED.jump_target_pin.json",
    "error.PERMISSION_DENIED.jump_denied.json",
    "error.TIMEOUT.jump_handshake.json",
    "error.AUTH_FAILED.json",
    "error.TRUST_REQUIRED.json",
    "error.TIMEOUT.json",
    "session.open.json",
    "session.get.json",
    "session.list.json",
    "session.list.filtered.json",
    "session.read.json",
    "session.write.json",
    "session.resize.json",
    "session.close.json",
    "error.SESSION_NOT_FOUND.json",
    "error.SESSION_CONFLICT.json",
    "error.SESSION_CONFLICT.pin_conflict.json",
    "error.REMOTE_ERROR.remote_qsh_missing.json",
    "pair.ssh.json",
    "pair.ssh.unverified.json",
    "pair.ssh.replaced.json",
    "pair.ssh.reverse.json",
    "pair.ssh.installed.json",
    "error.UNSUPPORTED.json",
    "tunnel.open.json",
    "tunnel.dynamic.json",
    "error.INVALID_ARGUMENT.dynamic_bind.json",
    "tunnel.open_many.json",
    "tunnel.open_many.partial.json",
    "error.INVALID_ARGUMENT.tunnel_open_many_duplicate_bind.json",
    "error.CONNECTION_FAILED.tunnel_open_many_all_or_nothing.json",
    "tunnel.list.json",
    "tunnel.close.json",
    "error.PERMISSION_DENIED.json",
    "acl.check.allow.json",
    "acl.check.deny.json",
    "acl.show.json",
    "acl.show.no_policy.json",
    "acl.check.allow_by_role.json",
    "acl.check.missing_policy_role.json",
    "acl.show.with_role.json",
    "acl.show.with_role_punch.json",
    "acl.show.host_punch.json",
    "acl.show.with_role_agent.json",
    "acl.show.with_role_jump.json",
    "acl.show.forward_agent.json",
    // The golden test that exercises these two is `cfg(unix)` (path shaping
    // and the `paths` notation are host-specific), so on other targets this
    // list only proves the files exist.
    "acl.check.path.json",
    "acl.show.with_paths.json",
    "error.RESOURCE_EXHAUSTED.json",
    "service.install.activated.json",
    "service.install.always_on.json",
    "service.install.default_activated.json",
    "service.install.json",
    "service.status.json",
    "service.status.live.json",
    "service.uninstall.always_off.json",
    "service.uninstall.deactivated.json",
    "service.uninstall.json",
    "setup.run.host_pending_acl.json",
    "setup.run.client_complete.json",
    "setup.run.client_complete_without_acl.json",
    "setup.run.client_complete_judged_client.json",
    "setup.run.listener_pending_acl.json",
    "setup.run.host_complete_with_role.json",
    "setup.run.host_complete_with_role_punch.json",
    "setup.run.host_complete_with_role_agent.json",
    "setup.run.host_complete_with_role_jump.json",
    "error.INVALID_ARGUMENT.setup_missing_input.json",
    // `qsh cp` (`docs/CLI.md` §6.21, ADR-0029 decision 18·21). The golden test
    // is `cfg(unix)`: the fixtures hold unix path spelling, a unix host's mode
    // bits and a symlink inside the copied tree, so on other targets this list
    // only proves the files exist. A Windows host's `cp` is covered by
    // `windows_forward_e2e` and `windows_reverse_e2e` (`cp_round_trip`,
    // `cp_refuses_state_paths_and_reparse_points`).
    "file.copy.get.json",
    "file.copy.put.json",
    "error.file.copy.partial.json",
    "file.copy.tree.json",
];

// ---------------------------------------------------------------------------
// Fixture plumbing
// ---------------------------------------------------------------------------

fn updating() -> bool {
    match std::env::var(UPDATE_ENV) {
        Ok(value) => !value.is_empty() && value != "0",
        Err(_) => false,
    }
}

fn fixture_path(name: &str) -> PathBuf {
    fixtures::cli_v1_dir().join(name)
}

/// Compare one freshly-produced envelope to its fixture — or write it, when
/// running with `QSH_UPDATE_FIXTURES=1`.
fn check(name: &str, envelope: Value) {
    let actual = fixtures::normalize(envelope);
    if updating() {
        let path = fixture_path(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture dir");
        }
        let mut text = serde_json::to_string_pretty(&actual).expect("encode fixture");
        text.push('\n');
        std::fs::write(&path, text).expect("write fixture");
        eprintln!("regenerated {}", path.display());
        return;
    }
    let expected = fixtures::load_cli_v1(name);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output.\n\
         Fixtures are append-only: if this is an intentional contract change \
         it needs a new /v2 (docs/CLI.md §10). If you are adding a new \
         fixture, regenerate with {UPDATE_ENV}=1."
    );
}

/// Drop every key ADR-0045 added as an optional field, at any depth: `role`
/// and `assigned_role` (the trust commands and `acl check`/`acl show`),
/// `granted_by` and `role_actions` (`acl check`/`acl show`), and the `state`
/// of a `policy` object (`AclPolicyRef.state`). The role-writing commands
/// now always fill the first two (`trust add` writes `none` or `full`, an
/// invite carries its role) and the ACL queries always fill the rest, so the
/// fixtures that predate roles stay byte-for-byte untouched and are compared
/// with those keys removed from both sides. The role-bearing shapes have
/// their own fixtures (`trust.list.with_role.json`,
/// `trust.add.with_role.json`, `trust.invite.with_role.json`,
/// `trust.accept.with_role.json`, `trust.set_role*.json`,
/// `acl.check.allow_by_role.json`, `acl.check.missing_policy_role.json`,
/// `acl.show.with_role.json`) that compare in full.
fn strip_role_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in ["role", "assigned_role", "granted_by", "role_actions"] {
                map.remove(key);
            }
            if let Some(Value::Object(policy)) = map.get_mut("policy") {
                policy.remove("state");
            }
            map.values_mut().for_each(strip_role_keys);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_role_keys),
        _ => {}
    }
}

/// Drop a pin's `key` (ADR-0061 decision 3) from every `peer` object, at any
/// depth. Every dial path that passes the pin check now writes the peer
/// certificate's Ed25519 key into a pin that has none (`trust add
/// --cert-file` and `trust accept` record it as they pin), so the commands
/// that return the stored pin carry a `key` the fixtures recorded before
/// iroh never had. The key is a fresh value per sandbox, which `normalize`
/// leaves alone, so those fixtures are compared with it removed from both
/// sides and stay byte-for-byte untouched. The key-bearing shapes have
/// their own fixtures (`trust.set_iroh.json`, `trust.list.iroh.json`).
fn strip_pin_key(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Object(peer)) = map.get_mut("peer") {
                peer.remove("key");
            }
            map.values_mut().for_each(strip_pin_key);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_pin_key),
        _ => {}
    }
}

/// Drop `mode` and `mode_basis` (ADR-0066 decision 5) from every `doctor.run`
/// data object, at any depth (an object holding both `overall` and
/// `findings`, which also finds the `result` of a `setup.run` doctor step).
/// `doctor.run` now always says which kind of device it judged, so the
/// fixtures recorded before ADR-0066 stay byte-for-byte untouched and are
/// compared with the two keys removed from both sides. The shapes that carry
/// them have their own fixtures (`doctor.run.client_mode.json`,
/// `doctor.run.server_mode.json`) that compare in full.
fn strip_doctor_mode(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if map.contains_key("overall") && map.contains_key("findings") {
                map.remove("mode");
                map.remove("mode_basis");
            }
            map.values_mut().for_each(strip_doctor_mode);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_doctor_mode),
        _ => {}
    }
}

/// [`check`] for a fixture recorded before `doctor.run` said its `mode`.
fn check_without_doctor_mode(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_doctor_mode(&mut actual);
    strip_doctor_mode(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (doctor mode ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

/// [`check`] for a fixture that compares in full except for the pin `key`.
fn check_without_pin_key(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_pin_key(&mut actual);
    strip_pin_key(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (pin key ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

/// [`check`] for a fixture recorded before roles existed: never writes, and
/// compares with [`strip_role_keys`] (and [`strip_pin_key`]) applied to both
/// sides.
fn check_without_roles(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_role_keys(&mut actual);
    strip_role_keys(&mut expected);
    strip_pin_key(&mut actual);
    strip_pin_key(&mut expected);
    strip_forward_agent(&mut actual);
    strip_forward_agent(&mut expected);
    strip_doctor_mode(&mut actual);
    strip_doctor_mode(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (role keys ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

/// Drop `host.punch` (ADR-0054 decision 6) from every action list, at any
/// depth: an array entry (`effective_actions`, `role_actions`) or the
/// `, host.punch` token inside a grants sentence (`setup.run`'s `acl` step
/// detail). Every role but `none` now grants it, so the role-bearing
/// fixtures recorded before ADR-0054 (`acl.show.with_role.json`,
/// `setup.run.host_complete_with_role.json`) stay byte-for-byte untouched
/// (decision 21: existing fixtures are not edited) and are compared with the
/// action removed from both sides. The post-ADR-0054 shapes have their own
/// fixtures (`acl.show.with_role_punch.json`,
/// `setup.run.host_complete_with_role_punch.json`) that compare in full.
fn strip_host_punch(value: &mut Value) {
    strip_action(value, "host.punch");
    strip_action(value, "forward.agent");
    strip_action(value, "forward.jump");
}

/// Drop `forward.agent` (ADR-0055 decision 16) the same way: `full` and
/// `exec` grant it and a `forward.*` row covers it, so fixtures recorded
/// before M25 are compared with it removed from both sides, and the
/// post-M25 shapes have their own `*_agent` fixtures that compare in full.
fn strip_forward_agent(value: &mut Value) {
    strip_action(value, "forward.agent");
    strip_action(value, "forward.jump");
}

/// Drop `forward.jump` (ADR-0056 decision 18) the same way: `full` and
/// `tunnel` grant it and a `forward.*` row covers it, so fixtures recorded
/// before M26 are compared with it removed from both sides, and the post-M26
/// shapes have their own `*_jump` fixtures that compare in full.
fn strip_forward_jump(value: &mut Value) {
    strip_action(value, "forward.jump");
}

fn strip_action(value: &mut Value, action: &str) {
    match value {
        Value::Object(map) => map.values_mut().for_each(|v| strip_action(v, action)),
        Value::Array(items) => {
            items.retain(|item| item.as_str() != Some(action));
            items.iter_mut().for_each(|v| strip_action(v, action));
        }
        Value::String(text) if text.contains(&format!(", {action}")) => {
            *text = text.replace(&format!(", {action}"), "");
        }
        _ => {}
    }
}

/// [`check`] for a fixture recorded before `forward.agent` existed.
fn check_without_forward_agent(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_forward_agent(&mut actual);
    strip_forward_agent(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (forward.agent ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

/// [`check`] for a fixture recorded before `forward.jump` existed.
fn check_without_forward_jump(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_forward_jump(&mut actual);
    strip_forward_jump(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (forward.jump ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

/// [`check`] for a fixture recorded before `host.punch` existed: never
/// writes, and compares with [`strip_host_punch`] applied to both sides.
fn check_without_host_punch(name: &str, envelope: Value) {
    if updating() {
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_host_punch(&mut actual);
    strip_host_punch(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (host.punch ignored).\n\
         Fixtures are append-only (docs/CLI.md §10)."
    );
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("encode json")
}

/// Fixture-reading tests are meaningless mid-regeneration; skip them then.
fn skip_while_regenerating() -> bool {
    if updating() {
        eprintln!("{UPDATE_ENV} is set: skipping fixture validation");
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Golden fixtures produced by real runs
// ---------------------------------------------------------------------------

/// `qsh trust ssh-preview` (ADR-0026 결정 4): one file exercising every
/// entry status. The golden key makes both fingerprints deterministic, so
/// nothing but `request_id` is masked.
#[test]
fn golden_trust_ssh_preview_fixture() {
    let sandbox = Sandbox::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let file = format!(
        "# operators\n\n{}\ncommand=\"/bin/true\",no-pty {}\n{}\nnot a key line\n",
        ssh_golden::GOLDEN_PUB_LINE,
        ssh_golden::GOLDEN_PUB_LINE,
        ssh_golden::RSA_PUB_LINE,
    );
    ssh_golden::write(dir.path(), "authorized_keys", file.as_bytes());
    let args = ["trust", "ssh-preview", "authorized_keys", "--json"];
    let output = sandbox
        .command(&args)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("run qsh");
    assert_eq!(exit_code(&output), 0);
    let value = sole_envelope(&output.stdout, &args);
    assert_eq!(value["data"]["entries"].as_array().map(Vec::len), Some(4));
    check("trust.ssh_preview.json", value);
}

/// `qsh init --import-ssh-key` (ADR-0026): the success envelope and the four
/// refusals. Each fixture gets its own sandbox, run with the key directory
/// as the working directory and a relative key path, so the path inside an
/// error message is deterministic.
#[test]
fn golden_identity_init_import_ssh_key_fixtures() {
    fn run_import(sandbox: &Sandbox, key_dir: &std::path::Path, key: &str) -> (i32, Value) {
        let args = [
            "init",
            "--json",
            "--key-store",
            "file",
            "--import-ssh-key",
            key,
        ];
        let output = sandbox
            .command(&args)
            .current_dir(key_dir)
            .stdin(Stdio::null())
            .output()
            .expect("run qsh");
        (exit_code(&output), sole_envelope(&output.stdout, &args))
    }

    // The imported identity. `fingerprint` is masked by `normalize`; the
    // fixture keeps `ssh_fingerprint` verbatim because the golden key makes
    // it deterministic.
    let sandbox = Sandbox::new();
    let keys = tempfile::tempdir().expect("tempdir");
    ssh_golden::write(keys.path(), "id_ed25519", &ssh_golden::golden_key_file());
    let (code, imported) = run_import(&sandbox, keys.path(), "id_ed25519");
    assert_eq!(code, 0, "{imported}");
    assert_eq!(
        imported["data"]["ssh_fingerprint"],
        ssh_golden::GOLDEN_SSH_FINGERPRINT
    );
    check("identity.init.imported_ssh_key.json", imported);

    // A second import over the now-existing identity.
    let (code, exists) = run_import(&sandbox, keys.path(), "id_ed25519");
    assert_eq!(code, 255, "{exists}");
    assert_eq!(
        exists["error"]["message"],
        qsh_core::identity::IMPORT_SSH_KEY_IDENTITY_EXISTS
    );
    check(
        "error.INVALID_ARGUMENT.ssh_key_identity_exists.json",
        exists,
    );

    let refusals: [(&str, Vec<u8>, &str, &str); 3] = [
        (
            "encrypted",
            ssh_golden::encrypted_key_file(),
            "UNSUPPORTED",
            "error.UNSUPPORTED.ssh_key_encrypted.json",
        ),
        (
            "id_rsa",
            ssh_golden::rsa_key_file(),
            "UNSUPPORTED",
            "error.UNSUPPORTED.ssh_key_type.json",
        ),
        (
            "not_a_key",
            b"this is not an OpenSSH key\n".to_vec(),
            "INVALID_ARGUMENT",
            "error.INVALID_ARGUMENT.ssh_key_malformed.json",
        ),
    ];
    for (name, bytes, expected_code, fixture) in refusals {
        let sandbox = Sandbox::new();
        let keys = tempfile::tempdir().expect("tempdir");
        ssh_golden::write(keys.path(), name, &bytes);
        let (code, refused) = run_import(&sandbox, keys.path(), name);
        assert_eq!(code, 255, "{refused}");
        assert_eq!(refused["error"]["code"], expected_code, "{refused}");
        check(fixture, refused);
    }
}

/// Everything that needs neither a peer nor a network round trip.
#[test]
fn golden_local_fixtures() {
    let sandbox = Sandbox::new();

    let (code, version) = sandbox.json(&["version", "--json"]);
    assert_eq!(code, 0, "{version}");
    check("version.json", version);

    // `qsh capabilities` (no host): this build's own advertised set,
    // unprocessed (`docs/ROADMAP.md` M7 DoD 3's scope-creep tripwire,
    // M7 plan §4.1 #2 (004ebd2)). Unlike every other fixture in this function,
    // this one is **not** append-only in the strict "never touches again"
    // sense — its whole purpose is to fail loudly the moment
    // `wire::LOCAL_CAPABILITIES` changes, the same "diff review required"
    // discipline `docs/design/testing.md` documents for value-carrying
    // golden fixtures. A deliberate capability change updates this file
    // with `QSH_UPDATE_FIXTURES=1` and the diff gets reviewed like any
    // other contract change; it does not get a second, parallel file the
    // way an ordinary CLI fixture would.
    let (code, capabilities) = sandbox.json(&["capabilities", "--json"]);
    assert_eq!(code, 0, "{capabilities}");
    check("capabilities.json", capabilities);

    let (code, created) = sandbox.json(&["init", "--json", "--key-store", "file"]);
    assert_eq!(code, 0, "{created}");
    check("identity.init.created.json", created);

    let (code, existing) = sandbox.json(&["init", "--json", "--key-store", "file"]);
    assert_eq!(code, 0, "{existing}");
    check("identity.init.existing.json", existing);

    // `qsh cert init`/`qsh cert issue` (`docs/adr/0008-private-ca-cert-issuance.md`,
    // M7 plan Step 5 (004ebd2)): local-only, no peer — a private CA root, then
    // the promotion of this sandbox's own identity to CA-issued.
    // `device_id`/`fingerprint`/`config_dir` are all masked by
    // `fixtures::normalize` (fresh key material every run); `ca.name` is
    // the fixed `"local"` constant, so it stays in the fixture verbatim.
    let (code, cert_init) = sandbox.json(&["cert", "init", "--json"]);
    assert_eq!(code, 0, "{cert_init}");
    check("cert.init.json", cert_init);

    let (code, cert_issue) = sandbox.json(&["cert", "issue", "--json"]);
    assert_eq!(code, 0, "{cert_issue}");
    check("cert.issue.json", cert_issue);

    let (code, added) = sandbox.json(&[
        "trust",
        "add",
        "personal-mac",
        "--address",
        "personal-mac.example.com:4433",
        "--fingerprint",
        SAMPLE_FINGERPRINT,
        "--json",
    ]);
    assert_eq!(code, 0, "{added}");
    check_without_roles("trust.add.json", added);

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    check_without_roles("trust.list.json", listed);

    // `trust invite` (ADR-0002, M7 plan Step 4 (004ebd2), `docs/CLI.md` §6.11) is
    // pure local generation — no dial, no peer — so it belongs here rather
    // than in `golden_remote_fixtures`. `code`/`expires_at`/`accept_command`
    // are all volatile (fresh 160-bit secret + creation time every run) and
    // masked by `fixtures::normalize`.
    let (code, invited) = sandbox.json(&["trust", "invite", "--json"]);
    assert_eq!(code, 0, "{invited}");
    check_without_roles("trust.invite.json", invited);

    // `host.list`/`host.get` (`docs/CLI.md` §6.1) forward-only: no
    // localctl daemon runs in this sandbox (`Sandbox::command` scrubs
    // `XDG_RUNTIME_DIR` and no `<state_dir>/run` directory exists), so the
    // reverse source is empty and this is a pure local read — no dial, no
    // network round trip, which is exactly why it lives in this
    // `sandbox`-only test rather than `golden_remote_fixtures`.
    let (code, hosts) = sandbox.json(&["hosts", "--json"]);
    assert_eq!(code, 0, "{hosts}");
    check("host.list.json", hosts);

    let (code, host) = sandbox.json(&["host", "get", "personal-mac", "--json"]);
    assert_eq!(code, 0, "{host}");
    check("host.get.json", host);

    let (code, removed) = sandbox.json(&["trust", "remove", "personal-mac", "--json"]);
    assert_eq!(code, 0, "{removed}");
    check("trust.remove.json", removed);

    let (code, absent) = sandbox.json(&["trust", "remove", "personal-mac", "--json"]);
    assert_eq!(code, 0, "{absent}");
    check("trust.remove.absent.json", absent);

    let (code, invalid) = sandbox.json(&[
        "trust",
        "add",
        "personal-mac",
        "--fingerprint",
        "not-a-fingerprint",
        "--json",
    ]);
    assert_eq!(code, 255, "{invalid}");
    check("error.INVALID_ARGUMENT.json", invalid);

    let (code, missing_host) = sandbox.json(&["exec", "nowhere", "--json", "--", "true"]);
    assert_eq!(code, 255, "{missing_host}");
    check("error.HOST_NOT_FOUND.json", missing_host);

    // A sandbox that never ran `qsh init` has no identity to dial with.
    let uninitialized = Sandbox::new();
    let (code, config_error) = uninitialized.json(&["exec", HOST_ALIAS, "--json", "--", "true"]);
    assert_eq!(code, 255, "{config_error}");
    check("error.CONFIG_ERROR.json", config_error);

    // `-D`'s non-loopback `bind` refusal (ADR-0019 decision 9, `docs/CLI.md`
    // §6.9): `Ops::tunnel_dynamic` checks the bind shape
    // (`crate::tunnel::local::loopback_bind_addr`) before it ever resolves
    // the host, so — like the `-D` stub's own former producer this
    // replaces — a brand-new, uninitialized sandbox proves the same thing
    // `a_non_loopback_bind_is_refused_before…` proves for `-L` in
    // `tunnel_e2e.rs`: nothing downstream (identity, peer, ACL) ever ran.
    let no_identity = Sandbox::new();
    let (code, dynamic_bind) = no_identity.json(&[
        "tunnel",
        "open",
        "irrelevant-host",
        "--dynamic",
        "192.0.2.1:1080",
        "--json",
    ]);
    assert_eq!(code, 255, "{dynamic_bind}");
    assert_eq!(
        dynamic_bind["error"]["code"], "INVALID_ARGUMENT",
        "{dynamic_bind}"
    );
    check("error.INVALID_ARGUMENT.dynamic_bind.json", dynamic_bind);

    // `tunnel.open_many` (ADR-0070): two forwards on one listener address are
    // refused before any connection, so — like the `-D` bind refusal just
    // above — a brand-new sandbox with no identity and no host proves
    // nothing downstream ever ran. `details.forward_index` names the second
    // spec.
    let (code, duplicate_bind) = no_identity.json(&[
        "tunnel",
        "open",
        "irrelevant-host",
        "-L",
        "8080:localhost:1",
        "-D",
        "8080",
        "--json",
    ]);
    assert_eq!(code, 255, "{duplicate_bind}");
    assert_eq!(
        duplicate_bind["command"], "tunnel.open_many",
        "{duplicate_bind}"
    );
    assert_eq!(
        duplicate_bind["error"]["code"], "INVALID_ARGUMENT",
        "{duplicate_bind}"
    );
    assert_eq!(
        duplicate_bind["error"]["details"]["forward_index"], 1,
        "{duplicate_bind}"
    );
    check(
        "error.INVALID_ARGUMENT.tunnel_open_many_duplicate_bind.json",
        duplicate_bind,
    );

    // `acl check` (`docs/CLI.md` §6.15, M5 plan Step 7 (8237375)) is local and
    // needs no identity (`Ops::from_env` only resolves paths), so a fresh,
    // uninitialized sandbox works — it gets its own hand-written
    // `acl.toml`: one rule for `device:laptop` that allows `session.open`
    // only, so the same policy file produces both an "allow (rule 0)" and
    // a "no rule matched" deny fixture.
    let acl_sandbox = Sandbox::new();
    std::fs::write(
        acl_sandbox.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"session.open\"]\n",
    )
    .expect("write acl.toml fixture policy");

    let (code, allow) = acl_sandbox.json(&[
        "acl",
        "check",
        "--principal",
        "device:laptop",
        "--action",
        "session.open",
        "--resource",
        "exec",
        "--json",
    ]);
    assert_eq!(code, 0, "{allow}");
    assert_eq!(allow["data"]["decision"], "allow", "{allow}");
    check_without_roles("acl.check.allow.json", allow);

    let (code, deny) = acl_sandbox.json(&[
        "acl",
        "check",
        "--principal",
        "device:laptop",
        "--action",
        "exec.run",
        "--resource",
        "exec",
        "--json",
    ]);
    assert_eq!(code, 0, "{deny}");
    assert_eq!(deny["data"]["decision"], "deny", "{deny}");
    check_without_roles("acl.check.deny.json", deny);
}

/// `acl show` (`docs/CLI.md` §6.19, ADR-0025): local, needs no identity, so
/// it gets its own sandbox like `acl check` above. One policy with a
/// wildcard row and an exact row for `device:laptop` (so `matching_rules`
/// carries two rows and the effective set shows the always-denied gate at
/// work), and a second sandbox with no `acl.toml` for the no-policy shape.
#[test]
fn golden_acl_show_fixtures() {
    let loaded = Sandbox::new();
    std::fs::write(
        loaded.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"forward.*\", \"session.open\"]\n\n\
         [[acl]]\nprincipal = \"device:laptop\"\nscope = \"any\"\nallow = [\"exec.run\"]\n",
    )
    .expect("write acl.toml fixture policy");
    let (code, show) = loaded.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{show}");
    assert_eq!(show["data"]["policy"]["loaded"], true, "{show}");
    assert_eq!(
        show["data"]["effective_actions"],
        serde_json::json!([
            "exec.run",
            "session.open",
            "forward.local",
            "forward.remote",
            "forward.agent",
            "forward.jump"
        ]),
        "{show}"
    );
    check_without_roles("acl.show.json", show);

    let none = Sandbox::new();
    let (code, no_policy) = none.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{no_policy}");
    assert_eq!(no_policy["data"]["policy"]["loaded"], false, "{no_policy}");
    check_without_roles("acl.show.no_policy.json", no_policy);
}

/// The role dimension of `acl check` and `acl show` (ADR-0045 결정 10·11,
/// `docs/CLI.md` §6.15·§6.19). Own sandboxes with a hand-written
/// `trust.toml` (the role-writing commands are not what is under test), so
/// the legacy `acl.*` goldens above stay untouched.
#[test]
fn golden_acl_role_fixtures() {
    let write_trust = |sandbox: &Sandbox, role: &str| {
        std::fs::create_dir_all(sandbox.config_dir()).expect("create config dir");
        std::fs::write(
            sandbox.config_dir().join("trust.toml"),
            format!(
                "[[peer]]\n\
                 name = \"laptop\"\n\
                 fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
                 address = \"\"\n\
                 added_at = \"2026-10-12T00:00:00Z\"\n\
                 role = \"{role}\"\n"
            ),
        )
        .expect("write trust.toml fixture");
    };

    // A loaded policy with a row for someone else: the allow rests on the
    // role alone.
    let by_role = Sandbox::new();
    write_trust(&by_role, "exec");
    std::fs::write(
        by_role.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:other\"\nallow = [\"session.open\"]\n",
    )
    .expect("write acl.toml fixture policy");
    let (code, allow) = by_role.json(&[
        "acl",
        "check",
        "--principal",
        "device:laptop",
        "--action",
        "exec.run",
        "--resource",
        "exec",
        "--json",
    ]);
    assert_eq!(code, 0, "{allow}");
    assert_eq!(allow["data"]["granted_by"], "role", "{allow}");
    assert_eq!(allow["data"]["role"], "exec", "{allow}");
    assert!(allow["data"].get("rule").is_none(), "{allow}");
    check("acl.check.allow_by_role.json", allow);

    // No acl.toml at all: a policy with no rows, so the role still grants.
    let missing = Sandbox::new();
    write_trust(&missing, "full");
    let (code, allow) = missing.json(&[
        "acl",
        "check",
        "--principal",
        "device:laptop",
        "--action",
        "session.open",
        "--json",
    ]);
    assert_eq!(code, 0, "{allow}");
    assert_eq!(allow["data"]["decision"], "allow", "{allow}");
    assert_eq!(allow["data"]["policy"]["state"], "missing", "{allow}");
    assert_eq!(allow["data"]["policy"]["loaded"], false, "{allow}");
    check("acl.check.missing_policy_role.json", allow);

    // `acl show`: role first, then the union with a row.
    let show = Sandbox::new();
    write_trust(&show, "exec");
    std::fs::write(
        show.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"forward.*\"]\n",
    )
    .expect("write acl.toml fixture policy");
    let (code, shown) = show.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert_eq!(shown["data"]["role"], "exec", "{shown}");
    assert_eq!(
        shown["data"]["effective_actions"],
        serde_json::json!([
            "exec.run",
            "session.open",
            "session.list",
            "session.attach",
            "session.control",
            "forward.local",
            "forward.remote",
            "host.punch",
            "forward.agent",
            "forward.jump"
        ]),
        "{shown}"
    );
    check_without_host_punch("acl.show.with_role.json", shown.clone());
    check_without_forward_agent("acl.show.with_role_punch.json", shown.clone());
    check_without_forward_jump("acl.show.with_role_agent.json", shown.clone());
    check("acl.show.with_role_jump.json", shown);

    // `host.punch` (ADR-0054 decision 6): a `none` pin gets it from a row
    // alone, and `acl check` names the row as the basis.
    let punch = Sandbox::new();
    write_trust(&punch, "none");
    std::fs::write(
        punch.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"host.punch\"]\n",
    )
    .expect("write acl.toml fixture policy");
    let (code, shown) = punch.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert_eq!(
        shown["data"]["effective_actions"],
        serde_json::json!(["host.punch"]),
        "{shown}"
    );
    check("acl.show.host_punch.json", shown);

    // `forward.agent` (ADR-0055 decision 16): a `none` pin gets it from a
    // row alone.
    let agent = Sandbox::new();
    write_trust(&agent, "none");
    std::fs::write(
        agent.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"forward.agent\"]\n",
    )
    .expect("write acl.toml fixture policy");
    let (code, shown) = agent.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert_eq!(
        shown["data"]["effective_actions"],
        serde_json::json!(["forward.agent"]),
        "{shown}"
    );
    check("acl.show.forward_agent.json", shown);
}

/// `setup run` (`docs/CLI.md` §6.20, ADR-0024): three roles and the input
/// error. Every sandbox pins its key store to `file` in `config.toml`, so
/// the run never reaches the OS keychain. Step commands carry no absolute
/// path (the acl.toml path is only in `steps[acl].result[].policy.path`,
/// which `normalize` masks), so the fixtures are deterministic.
#[test]
fn golden_setup_run_fixtures() {
    let peer = Sandbox::initialized();
    let (code, exported) = peer.json(&["identity", "export", "--json"]);
    assert_eq!(code, 0, "{exported}");
    let cert_pem = exported["data"]["cert_pem"]
        .as_str()
        .expect("identity export carries cert_pem")
        .to_string();

    let with_config = |extra: &str| {
        let sandbox = Sandbox::new();
        std::fs::write(
            sandbox.config_dir().join("config.toml"),
            format!("[identity]\nkey_store = \"file\"\n{extra}"),
        )
        .expect("write config.toml");
        std::fs::write(sandbox.home_dir().join("peer.pem"), &cert_pem).expect("write peer cert");
        sandbox
    };

    let host = with_config("");
    // `--peer-role none` is the pre-role behavior (ADR-0045 결정 14): the
    // `acl` step prints rows. The role defaults have their own fixture below.
    let (code, host_run) = host.json(&[
        "setup",
        "host",
        "--peer",
        "laptop",
        "--peer-role",
        "none",
        "--json",
    ]);
    assert_eq!(code, 0, "{host_run}");
    assert_eq!(host_run["data"]["complete"], false, "{host_run}");
    check_without_roles("setup.run.host_pending_acl.json", host_run);

    // The same host with the role default (`full` on the invite): no rows,
    // no `acl.toml`, and `complete` is true (ADR-0045 결정 14).
    let role_host = with_config("");
    let (code, mut role_run) = role_host.json(&["setup", "host", "--peer", "laptop", "--json"]);
    assert_eq!(code, 0, "{role_run}");
    assert_eq!(role_run["data"]["complete"], true, "{role_run}");
    assert!(role_run["data"].get("acl_rows").is_none(), "{role_run}");
    assert!(!role_host.config_dir().join("acl.toml").exists());
    // The doctor step's `result` is the whole `doctor.run` data, which
    // carries PATH and temp-dir text that differ per machine.
    for step in role_run["data"]["steps"].as_array_mut().unwrap() {
        if step["id"] == "doctor" {
            step["detail"] = serde_json::json!("overall: <overall>");
            step["result"] = serde_json::json!({ "overall": "<overall>" });
        }
    }
    check_without_host_punch("setup.run.host_complete_with_role.json", role_run.clone());
    check_without_forward_agent(
        "setup.run.host_complete_with_role_punch.json",
        role_run.clone(),
    );
    check_without_forward_jump(
        "setup.run.host_complete_with_role_agent.json",
        role_run.clone(),
    );
    check("setup.run.host_complete_with_role_jump.json", role_run);

    // `setup.run.listener_pending_acl.json` was recorded from `qsh setup
    // listener`, retired by ADR-0068. The file stays registered and
    // unedited; this only checks that it still decodes.
    let frozen: qsh_proto::CliEnvelope =
        serde_json::from_value(fixtures::load_cli_v1("setup.run.listener_pending_acl.json"))
            .expect("setup.run.listener_pending_acl.json decodes as an envelope");
    assert!(frozen.ok);
    assert_eq!(frozen.data.expect("data")["complete"], false);

    let client = with_config("");
    // A doctor `overall` of "error" would keep `complete` false, and a
    // missing `acl.toml` is one such error on any machine, so the client
    // carries a policy.
    std::fs::write(
        client.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"exec.run\"]\n",
    )
    .expect("write acl.toml");
    let cert_path = client.home_dir().join("peer.pem");
    let (code, mut client_run) = client.json(&[
        "setup",
        "client",
        "laptop",
        "--address",
        "host.example:4433",
        "--peer-cert",
        cert_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{client_run}");
    assert_eq!(client_run["data"]["complete"], true, "{client_run}");
    // The doctor step's `result` is the whole `doctor.run` data: findings
    // carry PATH and temp-dir text that differ per machine, and their shape
    // is pinned by the `doctor.run` fixture. Even `overall` (warn on a
    // machine with a shadowing `qsh` on PATH, info elsewhere) is masked.
    for step in client_run["data"]["steps"].as_array_mut().unwrap() {
        if step["id"] == "doctor" {
            step["detail"] = serde_json::json!("overall: <overall>");
            step["result"] = serde_json::json!({ "overall": "<overall>" });
        }
    }
    check_without_roles("setup.run.client_complete.json", client_run);

    // The same client with no `acl.toml` at all (ADR-0038): `complete` is
    // true and the doctor step still reports `overall: "error"`. Doctor only
    // reports `acl_policy_missing` for a device it judges a server
    // (ADR-0066), so this client says so in `[doctor].mode`: a machine that
    // also serves is the case ADR-0038's exemption still covers.
    let bare = with_config("[doctor]\nmode = \"server\"\n");
    let cert_path = bare.home_dir().join("peer.pem");
    let (code, mut bare_run) = bare.json(&[
        "setup",
        "client",
        "laptop",
        "--address",
        "host.example:4433",
        "--peer-cert",
        cert_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{bare_run}");
    assert_eq!(bare_run["data"]["complete"], true, "{bare_run}");
    for step in bare_run["data"]["steps"].as_array_mut().unwrap() {
        if step["id"] == "doctor" {
            // `overall` is "error" on every machine here, so `detail` stays
            // as the CLI rendered it; only the machine-specific findings
            // are masked.
            assert_eq!(step["result"]["overall"], "error", "{step}");
            step["result"] = serde_json::json!({ "overall": "error" });
        }
    }
    check_without_roles("setup.run.client_complete_without_acl.json", bare_run);

    // The same bare client with nothing that says it serves (ADR-0066):
    // doctor judges it a client, finds nothing wrong with a missing
    // `acl.toml`, and the step says so in its `mode`.
    let judged = with_config("");
    let cert_path = judged.home_dir().join("peer.pem");
    let (code, mut judged_run) = judged.json(&[
        "setup",
        "client",
        "laptop",
        "--address",
        "host.example:4433",
        "--peer-cert",
        cert_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{judged_run}");
    assert_eq!(judged_run["data"]["complete"], true, "{judged_run}");
    for step in judged_run["data"]["steps"].as_array_mut().unwrap() {
        if step["id"] == "doctor" {
            assert_eq!(step["result"]["mode"], "client", "{step}");
            assert_ne!(step["result"]["overall"], "error", "{step}");
            step["detail"] = serde_json::json!("overall: <overall>");
            step["result"] = serde_json::json!({
                "mode": step["result"]["mode"],
                "mode_basis": step["result"]["mode_basis"],
                "overall": "<overall>",
            });
        }
    }
    // The pin's `key` is a fresh value per sandbox.
    strip_pin_key(&mut judged_run);
    check("setup.run.client_complete_judged_client.json", judged_run);

    let missing = with_config("");
    let (code, missing_run) = missing.json(&[
        "setup",
        "client",
        "laptop",
        "--address",
        "host.example:4433",
        "--json",
    ]);
    assert_eq!(code, 255, "{missing_run}");
    assert_eq!(
        missing_run["error"]["code"], "INVALID_ARGUMENT",
        "{missing_run}"
    );
    check(
        "error.INVALID_ARGUMENT.setup_missing_input.json",
        missing_run,
    );
}

/// `host.list`/`host.get`'s two new additive fields, `source` and `user`
/// (`docs/CLI.md` §5, M7 plan Step 3 (004ebd2)): a `hosts.toml` alongside
/// `trust.toml` exercises all three `source` values in one sandbox —
/// `"trust"` (pinned but absent from `hosts.toml`), `"hosts"` (named only
/// by `hosts.toml`, so unroutable at the trust/TLS layer — same code for
/// the "named by both, addresses disagree" case, since `source` reports
/// which side's *address* won, not which side merely names the host,
/// M7 plan Step 3 (a)-추기 ② (004ebd2)), and `"both"` (named by both, addresses
/// *agree*). `hosts-wins` below exercises the disagreeing-address shape
/// deliberately — it is the same shape the P2-0 redirect-detection fix
/// depends on (`docs/CLI.md` §5's threat note), so this golden fixture
/// doubles as its CLI/JSON-envelope-level proof. Its own sandbox —
/// `golden_local_fixtures` never writes a `hosts.toml`, which is exactly
/// the byte-identical-when-absent case
/// `absent_hosts_toml_is_byte_identical_to_pre_m7_step_3_forward_hosts`
/// (`ops/host.rs`) already pins at the `qsh-core` level; this is the same
/// guarantee proven at the CLI/JSON-envelope boundary.
#[test]
fn golden_host_fixtures_with_hosts_toml() {
    let sandbox = Sandbox::new();
    sandbox.init();

    // Named by `trust.toml` alone -> source: "trust".
    sandbox.trust_add(
        "trust-only",
        Some("trust-only.example.com:4433"),
        SAMPLE_FINGERPRINT,
    );
    // Named by both, addresses *disagree* -> `hosts.toml`'s address wins
    // and `source` reports "hosts". `trust.toml`'s address here is
    // deliberately wrong (never dialed by this fixture-only test) to make
    // the override visible in intent, not just in the normalized-away
    // `<address>` field.
    sandbox.trust_add(
        "hosts-wins",
        Some("trust-address.example.com:4433"),
        SAMPLE_FINGERPRINT,
    );
    // Named by both, addresses *agree* -> source: "both".
    sandbox.trust_add(
        "agree",
        Some("agree-address.example.com:4433"),
        SAMPLE_FINGERPRINT,
    );

    // hosts.toml: `hosts-only` (trust.toml has never heard of this name),
    // `hosts-wins` (its address here differs from the trust.toml pin
    // above, and its `user` has no `trust.toml` counterpart to conflict
    // with since `hosts.toml` is the only source of `user`), and `agree`
    // (its address here matches the trust.toml pin above exactly).
    std::fs::write(
        sandbox.config_dir().join("hosts.toml"),
        "[[host]]\n\
         name = \"hosts-wins\"\n\
         address = \"hosts-address.example.com:4433\"\n\
         user = \"dave\"\n\
         \n\
         [[host]]\n\
         name = \"hosts-only\"\n\
         address = \"hosts-only.example.com:4433\"\n\
         \n\
         [[host]]\n\
         name = \"agree\"\n\
         address = \"agree-address.example.com:4433\"\n",
    )
    .expect("write hosts.toml fixture");

    let (code, hosts) = sandbox.json(&["hosts", "--json"]);
    assert_eq!(code, 0, "{hosts}");
    check("host.list.with_hosts_toml.json", hosts);

    let (code, host) = sandbox.json(&["host", "get", "hosts-wins", "--json"]);
    assert_eq!(code, 0, "{host}");
    check("host.get.with_hosts_toml.json", host);
}

/// `trust add` re-run for a name already pinned under the *same*
/// fingerprint, but with a *new* `--address` (decision B, the M7 plan (004ebd2) Step
/// 2, `docs/CLI.md` §6.11's address-refresh path): `data.created` stays
/// `false`, and the new additive `data.updated` field is `true`. Its own
/// sandbox — `golden_local_fixtures` reuses `personal-mac` at a fixed
/// address for `trust.list.json`/`host.get.json`, and this scenario would
/// perturb both if it shared that sandbox.
#[test]
fn golden_trust_add_update_fixture() {
    let sandbox = Sandbox::new();

    let (code, added) = sandbox.json(&[
        "trust",
        "add",
        "personal-mac",
        "--address",
        "personal-mac.example.com:4433",
        "--fingerprint",
        SAMPLE_FINGERPRINT,
        "--json",
    ]);
    assert_eq!(code, 0, "{added}");
    assert_eq!(added["data"]["created"], true, "{added}");

    let (code, updated) = sandbox.json(&[
        "trust",
        "add",
        "personal-mac",
        "--address",
        "personal-mac.example.com:5544",
        "--fingerprint",
        SAMPLE_FINGERPRINT,
        "--json",
    ]);
    assert_eq!(code, 0, "{updated}");
    assert_eq!(updated["data"]["created"], false, "{updated}");
    assert_eq!(updated["data"]["updated"], true, "{updated}");
    check_without_roles("trust.add.updated.json", updated);
}

/// `trust list` with `role` keys in `trust.toml` (ADR-0045 결정 9): a pin
/// with an explicit role, a pin with the explicit `none`, and a pin with no
/// `role` key at all, whose JSON object must omit the field so a pre-ADR-0045
/// pin stays distinguishable from `none`. No command writes `role` yet (the
/// writing commands land in a later step), so the file is written by hand,
/// which is also how an operator would provision it. Its own sandbox so
/// `trust.list.json`'s single-pin store is not perturbed.
#[test]
fn golden_trust_list_with_role_fixture() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config_dir()).expect("create config dir");
    std::fs::write(
        sandbox.config_dir().join("trust.toml"),
        format!(
            "[[peer]]\n\
             name = \"phone\"\n\
             fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
             address = \"\"\n\
             added_at = \"2026-10-12T00:00:00Z\"\n\
             role = \"full\"\n\
             \n\
             [[peer]]\n\
             name = \"dial-target\"\n\
             fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
             address = \"dial-target.example.com:4433\"\n\
             added_at = \"2026-10-12T00:00:00Z\"\n\
             role = \"none\"\n\
             \n\
             [[peer]]\n\
             name = \"legacy\"\n\
             fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
             address = \"\"\n\
             added_at = \"2026-08-17T00:00:00Z\"\n"
        ),
    )
    .expect("write trust.toml fixture");

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    let peers = listed["data"]["peers"].as_array().expect("data.peers");
    assert_eq!(peers[0]["role"], "full", "{listed}");
    assert_eq!(peers[1]["role"], "none", "{listed}");
    assert!(
        peers[2].get("role").is_none(),
        "a pin with no `role` key must omit the field, not emit null: {listed}"
    );
    check("trust.list.with_role.json", listed);
}

/// A second valid fingerprint, for pins that must differ from
/// [`SAMPLE_FINGERPRINT`].
const OTHER_FINGERPRINT: &str = "sha256:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

/// `trust rendezvous` (ADR-0054 결정 5, `docs/CLI.md` §6.11) and a pin that
/// carries `rendezvous`. The key is omitted when the list is empty, so the
/// older `trust.*` goldens are untouched; these two are the shapes that have
/// it. Own sandbox, store written by hand like `golden_trust_list_with_role_fixture`.
#[test]
fn golden_trust_rendezvous_fixtures() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config_dir()).expect("create config dir");
    std::fs::write(
        sandbox.config_dir().join("trust.toml"),
        format!(
            "[[peer]]\n\
             name = \"lab-box\"\n\
             fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
             address = \"\"\n\
             added_at = \"2026-11-09T00:00:00Z\"\n\
             role = \"full\"\n\
             \n\
             [[peer]]\n\
             name = \"relay\"\n\
             fingerprint = \"{OTHER_FINGERPRINT}\"\n\
             address = \"relay.example.com:4433\"\n\
             added_at = \"2026-11-09T00:00:00Z\"\n\
             role = \"none\"\n"
        ),
    )
    .expect("write trust.toml fixture");

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    for peer in listed["data"]["peers"].as_array().expect("data.peers") {
        assert!(
            peer.get("rendezvous").is_none(),
            "a pin with no hints omits the key: {listed}"
        );
    }

    let (code, set) = sandbox.json(&["trust", "rendezvous", "lab-box", "relay", "--json"]);
    assert_eq!(code, 0, "{set}");
    assert_eq!(
        set["data"]["peer"]["rendezvous"],
        serde_json::json!([OTHER_FINGERPRINT]),
        "{set}"
    );
    check("trust.set_rendezvous.json", set);

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    check("trust.list.rendezvous.json", listed);

    let (code, cleared) = sandbox.json(&["trust", "rendezvous", "lab-box", "--clear", "--json"]);
    assert_eq!(code, 0, "{cleared}");
    assert!(
        cleared["data"]["peer"].get("rendezvous").is_none(),
        "--clear leaves no key: {cleared}"
    );
}

/// `trust jump` (ADR-0056 decision 20, `docs/CLI.md` §6.11) and a pin that
/// carries `jump`. The key is omitted when the list is empty, so the older
/// `trust.*` goldens are untouched.
#[test]
fn golden_trust_jump_fixtures() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config_dir()).expect("create config dir");
    std::fs::write(
        sandbox.config_dir().join("trust.toml"),
        format!(
            "[[peer]]\n\
             name = \"lab-box\"\n\
             fingerprint = \"{SAMPLE_FINGERPRINT}\"\n\
             address = \"10.0.0.7:4433\"\n\
             added_at = \"2026-11-09T00:00:00Z\"\n\
             role = \"full\"\n\
             \n\
             [[peer]]\n\
             name = \"relay\"\n\
             fingerprint = \"{OTHER_FINGERPRINT}\"\n\
             address = \"relay.example.com:4433\"\n\
             added_at = \"2026-11-09T00:00:00Z\"\n\
             role = \"full\"\n"
        ),
    )
    .expect("write trust.toml fixture");

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    for peer in listed["data"]["peers"].as_array().expect("data.peers") {
        assert!(
            peer.get("jump").is_none(),
            "a pin with no jump omits the key: {listed}"
        );
    }

    let (code, set) = sandbox.json(&["trust", "jump", "lab-box", "relay", "--json"]);
    assert_eq!(code, 0, "{set}");
    assert_eq!(
        set["data"]["peer"]["jump"],
        serde_json::json!(["relay"]),
        "{set}"
    );
    assert_eq!(set["data"]["changed"], true, "{set}");
    check("trust.set_jump.json", set);

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    check("trust.list.jump.json", listed);

    let (code, again) = sandbox.json(&["trust", "jump", "lab-box", "relay", "--json"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["data"]["changed"], false, "{again}");

    let (code, cleared) = sandbox.json(&["trust", "jump", "lab-box", "--clear", "--json"]);
    assert_eq!(code, 0, "{cleared}");
    assert!(cleared["data"]["peer"].get("jump").is_none(), "{cleared}");
}

/// `trust iroh` (ADR-0061 decisions 1, 3 and 11, `docs/CLI.md` §6.11) and a
/// pin that carries `routes`, `relay` and `key`. The three keys are omitted
/// when unset, so the older `trust.*` goldens are untouched.
#[test]
fn golden_trust_iroh_fixtures() {
    // The Ed25519 public key `07` x 32 and its SPKI SHA-256.
    const IROH_KEY: &str = "0707070707070707070707070707070707070707070707070707070707070707";
    const IROH_FINGERPRINT: &str = "sha256:XS16KUJTfwPOfDiK+1SGH7z4f0hUucDay22zqBcE3qM=";

    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config_dir()).expect("create config dir");
    std::fs::write(
        sandbox.config_dir().join("trust.toml"),
        format!(
            "[[peer]]\n\
             name = \"lab-box\"\n\
             fingerprint = \"{IROH_FINGERPRINT}\"\n\
             address = \"\"\n\
             added_at = \"2026-11-09T00:00:00Z\"\n\
             role = \"full\"\n"
        ),
    )
    .expect("write trust.toml fixture");

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    for peer in listed["data"]["peers"].as_array().expect("data.peers") {
        for key in ["routes", "relay", "key"] {
            assert!(
                peer.get(key).is_none(),
                "a pin with no iroh route omits {key}: {listed}"
            );
        }
    }

    let (code, set) = sandbox.json(&[
        "trust",
        "iroh",
        "lab-box",
        "--relay",
        "https://relay.example.com",
        "--key",
        IROH_KEY,
        "--json",
    ]);
    assert_eq!(code, 0, "{set}");
    assert_eq!(
        set["data"]["peer"]["routes"],
        serde_json::json!(["iroh"]),
        "{set}"
    );
    assert_eq!(set["data"]["changed"], true, "{set}");
    check("trust.set_iroh.json", set);

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    check("trust.list.iroh.json", listed);

    let args = [
        "trust",
        "iroh",
        "lab-box",
        "--relay",
        "https://relay.example.com",
        "--key",
        IROH_KEY,
        "--json",
    ];
    let (code, again) = sandbox.json(&args);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["data"]["changed"], false, "{again}");

    // A key that is not this pin's is refused and writes nothing.
    let wrong = "08".repeat(32);
    let (code, refused) = sandbox.json(&["trust", "iroh", "lab-box", "--key", &wrong, "--json"]);
    assert_ne!(code, 0, "{refused}");
    assert_eq!(refused["error"]["code"], "INVALID_ARGUMENT", "{refused}");

    // `--off` removes the route and its relay; the key is a fact about the
    // pin and stays.
    let (code, off) = sandbox.json(&["trust", "iroh", "lab-box", "--off", "--json"]);
    assert_eq!(code, 0, "{off}");
    let peer = &off["data"]["peer"];
    assert!(
        peer.get("routes").is_none() && peer.get("relay").is_none(),
        "{off}"
    );
    assert_eq!(peer["key"], IROH_KEY, "{off}");
}

/// `doctor.run` with `jump_stream_carrier` (ADR-0056 decision 22). The
/// code and the leading text are the production ones.
#[test]
fn golden_doctor_jump_stream_carrier_fixture() {
    use qsh_core::doctor::JUMP_STREAM_CARRIER;
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding};

    let data = DoctorData {
        overall: "ok".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: JUMP_STREAM_CARRIER.code.to_string(),
            status: "info".to_string(),
            detail: format!(
                "{} step 2 (lab): datagram too small",
                JUMP_STREAM_CARRIER.message
            ),
            remedy: None,
        }],
        transport: None,
        punch: None,
    };
    assert!(qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&data.findings[0].code.as_str()));
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check(
        "doctor_jump_stream_carrier.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `doctor.run` with the two combined-endpoint codes (ADR-0059 decision 22).
/// The codes and the leading text are the production ones.
#[test]
fn golden_doctor_combined_endpoint_fixtures() {
    use qsh_core::doctor::{LISTEN_SERVE_IGNORES_SERVE_BIND, SERVE_UNIT_BESIDE_LISTEN_SERVE};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding};

    for (name, diag, status, tail) in [
        (
            "doctor_listen_serve_ignores_serve_bind.json",
            &LISTEN_SERVE_IGNORES_SERVE_BIND,
            "info",
            "",
        ),
        (
            "doctor_serve_unit_beside_listen_serve.json",
            &SERVE_UNIT_BESIDE_LISTEN_SERVE,
            "warn",
            " (a serve service unit is registered)",
        ),
    ] {
        let data = DoctorData {
            overall: if status == "warn" { "warn" } else { "ok" }.to_string(),
            mode: None,
            mode_basis: None,
            findings: vec![DoctorFinding {
                code: diag.code.to_string(),
                status: status.to_string(),
                detail: format!("{}{tail}", diag.message),
                remedy: Some(diag.remedy.to_string()),
            }],
            transport: None,
            punch: None,
        };
        assert!(qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&data.findings[0].code.as_str()));
        let envelope = CliEnvelope {
            schema: CLI_SCHEMA_V1.to_string(),
            request_id: "01K0EXAMPLE".to_string(),
            command: "doctor.run".to_string(),
            ok: true,
            data: Some(serde_json::to_value(&data).expect("encode data")),
            error: None,
        };
        check(
            name,
            serde_json::to_value(&envelope).expect("encode envelope"),
        );
    }
}

/// The retired reverse entry points (ADR-0068): one real run of a retired
/// command that has an envelope, and the doctor row for what it left behind.
#[test]
fn golden_reverse_retired_fixtures() {
    use qsh_core::doctor::REVERSE_CONFIG_RETIRED;
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding};

    let sandbox = Sandbox::new();
    let (code, refused) = sandbox.json(&["setup", "listener", "--peer", "hub", "--json"]);
    assert_eq!(code, 255, "{refused}");
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["error"]["code"], "UNSUPPORTED", "{refused}");
    assert_eq!(refused["error"]["retryable"], false, "{refused}");
    assert_eq!(
        refused["error"]["details"]["reason"], "reverse_retired",
        "{refused}"
    );
    check("error.UNSUPPORTED.reverse_retired.json", refused);

    let data = DoctorData {
        overall: "warn".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: REVERSE_CONFIG_RETIRED.code.to_string(),
            status: "warn".to_string(),
            detail: format!(
                "{} (left over: [listen], [serve].to, listen service unit)",
                REVERSE_CONFIG_RETIRED.message
            ),
            remedy: Some(REVERSE_CONFIG_RETIRED.remedy.to_string()),
        }],
        transport: None,
        punch: None,
    };
    assert!(qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&"reverse_config_retired"));
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check(
        "doctor_reverse_config_retired.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `pair ssh` when `ssh -G` reports a `ProxyJump` whose hop is already a qsh
/// pin with an address (ADR-0056 decision 21): the target's pin stores the
/// chain and `data.jump` names it. The hop's address has port 0, which the
/// transport refuses at once (a closed port would wait out the 10 s
/// handshake), so the confirming dial does not succeed (`verified: false`)
/// while the pins stand.
#[test]
fn golden_pair_ssh_jump_fixture() {
    use crate::ssh_bootstrap::pair::{World, other_fingerprint, store};

    let mut w = World::new();
    w.fake.g_output(b"hostname box\nproxyjump hop\n");
    w.client
        .trust_add("hop", Some("127.0.0.1:0"), &other_fingerprint(5));
    let (code, got) = w.pair(&["box", "--remote-as", "laptop"]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["data"]["jump"], serde_json::json!(["hop"]), "{got}");
    assert_eq!(got["data"]["ssh_proxied"], false, "{got}");
    assert_eq!(
        got["data"]["peer"]["jump"],
        serde_json::json!(["hop"]),
        "{got}"
    );
    let store = store(&w.client);
    let pin = store.find("box").expect("box pin");
    assert_eq!(pin.jump, ["hop"]);
    // `pair.ssh.jump.json` was recorded against a closed port, whose dial
    // waits out the 10 s handshake; the fast port-0 hop gives a different
    // `verify_error.message` only. The old fixture stays byte-for-byte and is
    // compared with that one human-text field set aside; the new one pins
    // the current output whole.
    let without_message = |mut v: Value| {
        if let Some(obj) = v
            .pointer_mut("/data/verify_error")
            .and_then(Value::as_object_mut)
        {
            obj.remove("message");
        }
        v
    };
    let old = fixtures::load_cli_v1("pair.ssh.jump.json");
    assert_eq!(
        pretty(&without_message(fixtures::normalize(got.clone()))),
        pretty(&without_message(old)),
        "pair.ssh.jump.json differs beyond verify_error.message"
    );
    check("pair.ssh.jump.refused.json", got);
}

/// `qsh config get|set|unset|list` (ADR-0051 결정 10, `docs/CLI.md` §6.23):
/// a startup-only key (carries `applies_from`), a per-command key (does
/// not), an unset read, and the two refusals. Own sandbox, so the legacy
/// goldens' `config.toml` stays untouched.
#[test]
fn golden_config_fixtures() {
    let sandbox = Sandbox::new();
    let (code, set) = sandbox.json(&[
        "config",
        "set",
        "transport.keep_alive_ms",
        "10000",
        "--json",
    ]);
    assert_eq!(code, 0, "{set}");
    assert_eq!(set["data"]["applies_from"], "next_start", "{set}");
    check("config.set.json", set);

    let (code, per_command) = sandbox.json(&["config", "set", "ssh.bootstrap", "off", "--json"]);
    assert_eq!(code, 0, "{per_command}");
    assert!(
        per_command["data"].get("applies_from").is_none(),
        "{per_command}"
    );

    let (code, got) = sandbox.json(&["config", "get", "transport.keep_alive_ms", "--json"]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["data"]["value"], 10000, "{got}");
    check("config.get.json", got);

    let (code, absent) = sandbox.json(&["config", "get", "serve.bind", "--json"]);
    assert_eq!(code, 0, "{absent}");
    assert_eq!(absent["data"]["set"], false, "{absent}");
    assert!(absent["data"].get("value").is_none(), "{absent}");
    check("config.get.unset.json", absent);

    let (code, listed) = sandbox.json(&["config", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    assert_eq!(
        listed["data"]["entries"].as_array().map(Vec::len),
        Some(2),
        "{listed}"
    );
    check("config.list.json", listed);

    let (code, removed) = sandbox.json(&["config", "unset", "transport.keep_alive_ms", "--json"]);
    assert_eq!(code, 0, "{removed}");
    assert_eq!(removed["data"]["previous"], 10000, "{removed}");
    check("config.unset.json", removed);

    let (code, unknown) = sandbox.json(&["config", "set", "serve.bnid", "x", "--json"]);
    assert_eq!(code, 255, "{unknown}");
    assert_eq!(unknown["error"]["code"], "INVALID_ARGUMENT", "{unknown}");
    check("error.INVALID_ARGUMENT.config_unknown_key.json", unknown);

    let (code, range) = sandbox.json(&["config", "set", "transport.keep_alive_ms", "5", "--json"]);
    assert_eq!(code, 255, "{range}");
    assert_eq!(range["error"]["code"], "CONFIG_ERROR", "{range}");
    check("error.CONFIG_ERROR.config_set_range.json", range);
}

/// The role-writing commands (ADR-0045 결정 8, `docs/CLI.md` §6.11): an
/// explicit `trust add --role`, a `pair invite --role` whose role is fixed
/// by the issuer, and `trust set-role` both changing a role and finding it
/// already set. Own sandboxes so the legacy goldens' stores stay untouched.
#[test]
fn golden_trust_role_write_fixtures() {
    let sandbox = Sandbox::new();
    let (code, added) = sandbox.json(&[
        "trust",
        "add",
        "phone",
        "--fingerprint",
        SAMPLE_FINGERPRINT,
        "--role",
        "read-only",
        "--json",
    ]);
    assert_eq!(code, 0, "{added}");
    assert_eq!(added["data"]["peer"]["role"], "read-only", "{added}");
    check("trust.add.with_role.json", added);

    let (code, changed) = sandbox.json(&["trust", "set-role", "phone", "exec", "--json"]);
    assert_eq!(code, 0, "{changed}");
    assert_eq!(changed["data"]["previous_role"], "read-only", "{changed}");
    assert_eq!(changed["data"]["changed"], true, "{changed}");
    check("trust.set_role.json", changed);

    let (code, unchanged) = sandbox.json(&["trust", "set-role", "phone", "exec", "--json"]);
    assert_eq!(code, 0, "{unchanged}");
    assert_eq!(unchanged["data"]["changed"], false, "{unchanged}");
    check("trust.set_role.unchanged.json", unchanged);

    let issuer = Sandbox::initialized();
    let (code, invited) = issuer.json(&["pair", "invite", "--role", "tunnel", "--json"]);
    assert_eq!(code, 0, "{invited}");
    assert_eq!(invited["data"]["assigned_role"], "tunnel", "{invited}");
    check("trust.invite.with_role.json", invited);
}

/// Unix-only: the `--path` notation is host-specific (Windows spells drive
/// paths, ADR-0029 결정 23).
/// The pin grant commands (ADR-0051 결정 12, `docs/CLI.md` §6.11): `trust
/// allow` writing and finding nothing to write, `trust deny`, the grant keys in
/// `trust list`, and `acl check` / `acl show` accounting for them. Own sandbox
/// so the legacy goldens' stores stay untouched.
#[cfg(unix)]
#[test]
fn golden_trust_grant_fixtures() {
    let sandbox = Sandbox::new();
    let (code, added) = sandbox.json(&[
        "trust",
        "add",
        "phone",
        "--fingerprint",
        SAMPLE_FINGERPRINT,
        "--role",
        "none",
        "--json",
    ]);
    assert_eq!(code, 0, "{added}");

    let (code, allowed) = sandbox.json(&[
        "trust",
        "allow",
        "phone",
        "forward.local",
        "file.read",
        "--path",
        "/srv/share",
        "--scope",
        "any",
        "--json",
    ]);
    assert_eq!(code, 0, "{allowed}");
    assert_eq!(allowed["data"]["changed"], true, "{allowed}");
    assert_eq!(
        allowed["data"]["peer"]["grants"],
        serde_json::json!(["forward.local", "file.read"]),
        "{allowed}"
    );
    check("trust.allow.json", allowed);

    let (code, unchanged) = sandbox.json(&["trust", "allow", "phone", "forward.local", "--json"]);
    assert_eq!(code, 0, "{unchanged}");
    assert_eq!(unchanged["data"]["changed"], false, "{unchanged}");
    check("trust.allow.unchanged.json", unchanged);

    let (code, listed) = sandbox.json(&["trust", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    check("trust.list.with_grants.json", listed);

    let (code, checked) = sandbox.json(&[
        "acl",
        "check",
        "--principal",
        "device:phone",
        "--action",
        "forward.local",
        "--json",
    ]);
    assert_eq!(code, 0, "{checked}");
    assert_eq!(checked["data"]["granted_by"], "grant", "{checked}");
    check("acl.check.allow_by_grant.json", checked);

    let (code, shown) = sandbox.json(&["acl", "show", "--principal", "device:phone", "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert_eq!(shown["data"]["pin_grant_scope"], "any", "{shown}");
    check_ignoring_file_effective_actions("acl.show.with_grants.json", shown);

    let (code, denied) = sandbox.json(&["trust", "deny", "phone", "file.*", "--json"]);
    assert_eq!(code, 0, "{denied}");
    assert_eq!(denied["data"]["narrowed"], true, "{denied}");
    assert_eq!(
        denied["data"]["peer"]["grants"],
        serde_json::json!(["forward.local"]),
        "{denied}"
    );
    check("trust.deny.json", denied);

    let (code, refused) = sandbox.json(&["trust", "allow", "phone", "forward.socks", "--json"]);
    assert_ne!(code, 0, "{refused}");
    assert_eq!(refused["error"]["code"], "INVALID_ARGUMENT", "{refused}");
    check("error.INVALID_ARGUMENT.grant_forward_socks.json", refused);
}

/// `trust accept` (ADR-0002, M7 plan Step 4 (004ebd2), `docs/CLI.md` §6.11): a
/// live pairing round trip against a real `qsh serve`, redeemed with a real
/// `qsh trust invite --json` code. Own host + client — never `Fleet::start`,
/// which pre-pins both sides via `--fingerprint` and would defeat pairing's
/// own premise of two peers that do not already trust each other.
#[test]
fn golden_trust_accept_fixture() {
    let host = Sandbox::initialized();
    let client = Sandbox::initialized();
    let serve = ServeGuard::start(&host);

    let (code, invited) = host.json(&["trust", "invite", "--json"]);
    assert_eq!(code, 0, "{invited}");
    let invite_code = invited["data"]["code"].as_str().expect("data.code");

    let (code, accepted) = client.json(&["trust", "accept", serve.addr(), invite_code, "--json"]);
    assert_eq!(code, 0, "{accepted}");
    check_without_roles("trust.accept.json", accepted);
}

/// `trust accept --role` pins the responder with an explicit role
/// (ADR-0045 결정 8): the role keys stay in this fixture, which compares in
/// full (the pin `key` aside), unlike `trust.accept.json`.
#[test]
fn golden_trust_accept_with_role_fixture() {
    let host = Sandbox::initialized();
    let client = Sandbox::initialized();
    let serve = ServeGuard::start(&host);

    let (code, invited) = host.json(&["trust", "invite", "--json"]);
    assert_eq!(code, 0, "{invited}");
    let invite_code = invited["data"]["code"].as_str().expect("data.code");

    let (code, accepted) = client.json(&[
        "trust",
        "accept",
        serve.addr(),
        invite_code,
        "--role",
        "exec",
        "--json",
    ]);
    assert_eq!(code, 0, "{accepted}");
    assert_eq!(accepted["data"]["peer"]["role"], "exec", "{accepted}");
    check_without_pin_key("trust.accept.with_role.json", accepted);
}

/// Name-authority fixtures (ADR-0012 결정 3/4/6, `docs/CLI.md` §6.11):
/// `qsh pair invite --as` assigning the redeeming peer's name up front, and
/// `qsh trust rename` moving an existing pin to a new name without
/// unpinning it. Own sandboxes — neither perturbs `golden_local_fixtures`'
/// or `golden_cert_file_exchange_fixtures`'s stores, and neither needs a
/// live `qsh serve` (invite minting and rename are both local-store ops).
#[test]
fn golden_name_authority_fixtures() {
    let inviter = Sandbox::initialized();
    let (code, invited) = inviter.json(&["pair", "invite", "--as", "assigned-peer", "--json"]);
    assert_eq!(code, 0, "{invited}");
    // `assigned_name` is the one deterministic, test-chosen field on this
    // envelope — unlike `code`/`expires_at`/`accept_command`, `normalize`
    // does not mask it, so assert it verbatim before the fixture check
    // (which would otherwise silently accept a masked mismatch).
    assert_eq!(
        invited["data"]["assigned_name"], "assigned-peer",
        "{invited}"
    );
    check_without_roles("trust.invite.assigned_name.json", invited);

    let renamer = Sandbox::initialized();
    renamer.trust_add(
        "old-name",
        Some("personal-mac.example.com:4433"),
        SAMPLE_FINGERPRINT,
    );
    let (code, renamed) = renamer.json(&["trust", "rename", "old-name", "new-name", "--json"]);
    assert_eq!(code, 0, "{renamed}");
    assert_eq!(renamed["data"]["old_name"], "old-name", "{renamed}");
    assert_eq!(renamed["data"]["peer"]["name"], "new-name", "{renamed}");
    check_without_roles("trust.rename.json", renamed);
}

/// `qsh audit` (`docs/CLI.md` §6.22, ADR-0033 결정 9): a planted log with
/// fixed timestamps, so even `oldest_ts` (which `normalize` leaves alone) is
/// deterministic. The second fixture is cut by `--limit`, so `truncated` is
/// true.
#[test]
fn golden_audit_query_fixtures() {
    let sandbox = Sandbox::initialized();
    crate::audit_query::plant(&sandbox, &crate::audit_query::series(), None);

    let (code, all) = sandbox.json(&["audit", "--json"]);
    assert_eq!(code, 0, "{all}");
    assert_eq!(all["data"]["truncated"], false, "{all}");
    check("audit.query.json", all);

    let (code, cut) = sandbox.json(&["audit", "--limit", "2", "--json"]);
    assert_eq!(code, 0, "{cut}");
    assert_eq!(cut["data"]["truncated"], true, "{cut}");
    check("audit.query.truncated.json", cut);
}

/// `qsh audit` over the records of an iroh peer (`docs/CLI.md` §6.22,
/// ADR-0061 결정 6): `peer_addr` is `iroh:<fingerprint>`, and the additive
/// `peer_path` and `relay` keys show only on the records that carry them
/// (`relay` only on the relay-path one). A new fixture beside the existing
/// two, which stay as they were.
#[test]
fn golden_audit_query_iroh_relay_fixture() {
    let sandbox = Sandbox::initialized();
    crate::audit_query::plant(&sandbox, &crate::audit_query::iroh_series(), None);

    let (code, all) = sandbox.json(&["audit", "--json"]);
    assert_eq!(code, 0, "{all}");
    check("audit.query.iroh_relay.json", all);
}

/// `qsh audit --action connect --resource path` over an iroh connection's
/// path records (`docs/CLI.md` §6.22, ADR-0067): the filter keeps the two
/// `connect`/`path` records and drops the ordinary one.
#[test]
fn golden_audit_query_iroh_path_fixture() {
    let sandbox = Sandbox::initialized();
    crate::audit_query::plant(&sandbox, &crate::audit_query::iroh_path_series(), None);

    let (code, path) = sandbox.json(&[
        "audit",
        "--action",
        "connect",
        "--resource",
        "path",
        "--json",
    ]);
    assert_eq!(code, 0, "{path}");
    assert_eq!(path["data"]["records"].as_array().map(Vec::len), Some(2));
    check("audit.query.iroh_path.json", path);
}

/// `qsh identity move-key` (`docs/CLI.md` §6.11, ADR-0032 결정 15).
///
/// `identity.move_key.noop.json` is the real binary: the key is already in
/// the file store, so the run reaches no credential store. A spawned binary
/// cannot be given a fake platform store, and no test may touch the real
/// one, so `identity.move_key.moved.json` is produced in-process: the same
/// `Ops` call the binary makes, against a fake platform store, wrapped in
/// the same `qsh.cli/v1` envelope (`CliEnvelope`, the type the binary's
/// `Envelope::success` builds). Both go through `check`, so a drift in the
/// data shape fails here exactly as it would for a binary-produced fixture.
#[test]
fn golden_identity_move_key_fixtures() {
    use qsh_core::{Ops, Paths};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, IdentityMoveKeyReq, KeyStoreKind};

    let sandbox = Sandbox::initialized();
    let (code, noop) = sandbox.json(&["identity", "move-key", "--to", "file", "--json"]);
    assert_eq!(code, 0, "{noop}");
    assert_eq!(noop["data"]["moved"], false, "{noop}");
    check("identity.move_key.noop.json", noop);

    let ops = Ops::new(Paths::new(sandbox.config_dir(), sandbox.state_dir()));
    let platform = qsh_core::identity::MemoryKeyStore::new();
    ops.identity_move_key_with_platform_store(
        IdentityMoveKeyReq {
            to: KeyStoreKind::Platform,
        },
        &platform,
    )
    .expect("file -> platform");
    let moved = ops
        .identity_move_key_with_platform_store(
            IdentityMoveKeyReq {
                to: KeyStoreKind::File,
            },
            &platform,
        )
        .expect("platform -> file");
    assert!(moved.moved && !moved.stale_entry_left, "{moved:?}");
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "identity.move_key".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&moved).expect("encode data")),
        error: None,
    };
    check(
        "identity.move_key.moved.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `exec.run` against a host that predates `shell-command.v1` (ADR-0051
/// decision 6). The root ssh form (`qsh host command...`) refuses `--json`
/// (`docs/CLI.md` §7.2), so no spawned binary prints this envelope today;
/// the fixture pins the `qsh.cli/v1` failure the `exec.run` path maps the
/// client's refusal to. It is produced in-process: the client's own error,
/// mapped by the same `map_client_error` the binary uses, in the envelope
/// the binary's `Envelope::failure` builds.
#[test]
fn golden_shell_command_unsupported_fixture() {
    use qsh_core::client::ClientError;
    use qsh_core::ops::SHELL_COMMAND_UNSUPPORTED_MESSAGE;
    use qsh_core::ops::exec::map_client_error;
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, CliError};

    let err = map_client_error(ClientError::Unsupported(
        SHELL_COMMAND_UNSUPPORTED_MESSAGE.to_string(),
    ));
    assert_eq!(err.code, ErrorCode::Unsupported);
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "exec.run".to_string(),
        ok: false,
        data: None,
        error: Some(CliError {
            code: err.code.clone(),
            message: err.message.clone(),
            retryable: err.retryable,
            details: err.details.clone(),
        }),
    };
    check(
        "error.UNSUPPORTED.shell_command.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `doctor.run` with `keystore_session_bound` (`docs/CLI.md` §6.17,
/// ADR-0032 결정 15). The finding needs the always-on service forms
/// (`/Library/LaunchDaemons`, `/var/lib/systemd/linger`) and an identity
/// whose key lives in the platform store, none of which a spawned binary can
/// be given in a test, and no test may read the real ones. So the fixture is
/// produced in-process: the same `Ops` assembly the binary runs
/// ([`Ops::doctor_with_host_state`]), against a fake platform store and
/// tempdir roots, wrapped in the same `qsh.cli/v1` envelope the binary's
/// `Envelope::success` builds. Both OS shapes are laid down and the one for
/// the build target is read, so macOS and Linux produce the same bytes. The
/// Windows build reads its always-on form from the Task Scheduler instead of
/// from files, so this file-based fixture is skipped there.
#[test]
fn golden_doctor_keystore_session_bound_fixture() {
    use qsh_core::{DoctorHostState, Ops, Paths};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorReq, IdentityMoveKeyReq, KeyStoreKind};

    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return;
    }
    let sandbox = Sandbox::initialized();
    let run_dir = tempfile::tempdir().expect("run dir");
    let ops = Ops::new(
        Paths::new(sandbox.config_dir(), sandbox.state_dir()).with_runtime_dir(run_dir.path()),
    );
    // A policy file keeps `acl_policy_missing` (whose detail carries the
    // sandbox path) out of the envelope.
    std::fs::write(
        ops.paths().acl_file(),
        "[[acl]]\nprincipal = \"user:x\"\nallow = [\"exec.run\"]\n",
    )
    .expect("write acl.toml");
    let platform = qsh_core::identity::MemoryKeyStore::new();
    ops.identity_move_key_with_platform_store(
        IdentityMoveKeyReq {
            to: KeyStoreKind::Platform,
        },
        &platform,
    )
    .expect("file -> platform");

    // macOS: the LaunchDaemon plist under a tempdir root.
    let system_root = tempfile::tempdir().expect("system root");
    let plist = qsh_core::doctor::probe::macos_launchdaemon_path(system_root.path(), "serve");
    std::fs::create_dir_all(plist.parent().unwrap()).expect("LaunchDaemons dir");
    std::fs::write(&plist, b"<plist/>").expect("write plist");
    // Linux: a user unit for `serve` plus the linger marker for the account.
    let home = tempfile::tempdir().expect("home");
    let unit = qsh_core::doctor::probe::linux_systemd_user_unit_path(home.path(), "serve");
    std::fs::create_dir_all(unit.parent().unwrap()).expect("unit dir");
    std::fs::write(&unit, b"[Unit]").expect("write unit");
    let linger = tempfile::tempdir().expect("linger dir");
    std::fs::write(linger.path().join("golden-user"), b"").expect("linger marker");

    let host = DoctorHostState {
        keystore: &platform,
        home_dir: Some(home.path()),
        system_root: system_root.path(),
        linger_dir: linger.path(),
        username: Some("golden-user"),
    };
    let data = ops
        .doctor_with_host_state(
            DoctorReq {
                host: None,
                mode: None,
            },
            std::time::SystemTime::now(),
            &host,
        )
        .expect("doctor");
    assert!(
        data.findings
            .iter()
            .any(|f| f.code == "keystore_session_bound" && f.status == "warn"),
        "{:?}",
        data.findings
    );
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check_without_doctor_mode(
        "doctor.run.keystore_session_bound.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `doctor.run` for a client-only device and for the same device told to
/// judge itself a server (`docs/CLI.md` §6.17, ADR-0066). The device holds a
/// pin with no `acl.toml` row, which only a server reports
/// (`acl_principal_unmatched`). Produced in-process through
/// [`Ops::doctor_with_host_state`], so no `$PATH` or service state of the
/// machine running the test reaches the envelope; the file key store is read
/// from the sandbox, not the OS credential store.
#[test]
fn golden_doctor_mode_fixtures() {
    use qsh_core::identity::{FileKeyStore, KEY_FILE};
    use qsh_core::{DoctorHostState, Ops, Paths};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorReq};

    let sandbox = Sandbox::initialized();
    let run_dir = tempfile::tempdir().expect("run dir");
    let ops = Ops::new(
        Paths::new(sandbox.config_dir(), sandbox.state_dir()).with_runtime_dir(run_dir.path()),
    );
    std::fs::write(
        ops.paths().acl_file(),
        "[[acl]]\nprincipal = \"user:x\"\nallow = [\"exec.run\"]\n",
    )
    .expect("write acl.toml");
    sandbox.trust_add(
        "laptop",
        Some("laptop.example:4433"),
        &qsh_transport::Fingerprint::of_spki_der(b"laptop").to_string(),
    );
    let keystore = FileKeyStore::new(ops.paths().identity_dir().join(KEY_FILE));
    let system_root = tempfile::tempdir().expect("system root");
    let home = tempfile::tempdir().expect("home");
    let linger = tempfile::tempdir().expect("linger dir");
    let host = DoctorHostState {
        keystore: &keystore,
        home_dir: Some(home.path()),
        system_root: system_root.path(),
        linger_dir: linger.path(),
        username: Some("golden-user"),
    };
    for (mode, fixture, finding) in [
        (None, "doctor.run.client_mode.json", None),
        (
            Some("server".to_string()),
            "doctor.run.server_mode.json",
            Some("acl_principal_unmatched"),
        ),
    ] {
        let data = ops
            .doctor_with_host_state(
                DoctorReq { host: None, mode },
                std::time::SystemTime::now(),
                &host,
            )
            .expect("doctor");
        let reported = data
            .findings
            .iter()
            .any(|f| f.code == "acl_principal_unmatched");
        assert_eq!(
            reported,
            finding.is_some(),
            "{fixture}: {:?}",
            data.findings
        );
        let envelope = CliEnvelope {
            schema: CLI_SCHEMA_V1.to_string(),
            request_id: "01K0EXAMPLE".to_string(),
            command: "doctor.run".to_string(),
            ok: true,
            data: Some(serde_json::to_value(&data).expect("encode data")),
            error: None,
        };
        check(
            fixture,
            serde_json::to_value(&envelope).expect("encode envelope"),
        );
    }
}

/// `doctor.run` with the `transport` object and both transport `info`
/// findings (`docs/CLI.md` §6.17, ADR-0052 decision 14, decision 18 item 7).
///
/// A measurement connection's RTT is not reproducible, so the object is
/// built here with the values an old peer on a quiet 18 ms path would give:
/// no `screen.v1`, no DATAGRAM, the policy at rest. The findings are the
/// production ones (`qsh_core::doctor` constants) and the envelope is the one
/// the binary builds; a drift in either is a contract change.
#[test]
fn golden_doctor_transport_fixture() {
    use qsh_core::doctor::{DATAGRAM_UNAVAILABLE, SCREEN_SYNC_UNSUPPORTED};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding, DoctorTransport};

    let finding = |diag: &qsh_core::doctor::Diagnostic| DoctorFinding {
        code: diag.code.to_string(),
        status: "info".to_string(),
        detail: format!("{} (peer: host)", diag.message),
        remedy: Some(diag.remedy.to_string()),
    };
    let data = DoctorData {
        overall: "ok".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![
            finding(&SCREEN_SYNC_UNSUPPORTED),
            finding(&DATAGRAM_UNAVAILABLE),
        ],
        transport: Some(DoctorTransport {
            rtt_ms: 18.6,
            rtt_var_ms: 3.2,
            min_rtt_ms: 17.9,
            loss_pct: 0.0,
            max_datagram_bytes: None,
            screen_sync: "off".to_string(),
            frame_interval_ms: 20,
            bulk_yield: "off".to_string(),
            prediction: "off".to_string(),
            keep_alive_ms: 15_000,
            nested: false,
            reasons: vec!["datagram_unavailable".to_string(), "rtt_low".to_string()],
        }),
        punch: None,
    };
    // Every code the fixture names is a frozen doctor code.
    for f in &data.findings {
        assert!(
            qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&f.code.as_str()),
            "{}",
            f.code
        );
    }
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check(
        "doctor_transport.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `doctor.run` with `agent_unreachable` (`docs/CLI.md` §6.17, ADR-0055
/// decision 19). The finding is the production one; a drift in its code,
/// status or text is a contract change.
#[test]
fn golden_doctor_agent_unreachable_fixture() {
    use qsh_core::doctor::AGENT_UNREACHABLE;
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding};

    let data = DoctorData {
        overall: "warn".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: AGENT_UNREACHABLE.code.to_string(),
            status: "warn".to_string(),
            detail: AGENT_UNREACHABLE.message.to_string(),
            remedy: Some(AGENT_UNREACHABLE.remedy.to_string()),
        }],
        transport: None,
        punch: None,
    };
    assert!(qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&data.findings[0].code.as_str()));
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check(
        "doctor_agent_unreachable.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `session.open` and `exec.run` with the additive `agent` field
/// (ADR-0055 decision 19): the host's answer to `-A`. Without `-A` the key
/// is absent, which is why `session.open.json` and `exec.run.json` did not
/// change.
#[test]
fn golden_agent_result_fixtures() {
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, ExecRunData, SessionOpenData};

    let envelope = |command: &str, data: serde_json::Value| CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: command.to_string(),
        ok: true,
        data: Some(data),
        error: None,
    };
    let opened = SessionOpenData {
        session_ref: "box/01K0SESSION".to_string(),
        initial_sequence: 0,
        agent: Some("forwarded".to_string()),
    };
    check(
        "session.open.agent.json",
        serde_json::to_value(envelope(
            "session.open",
            serde_json::to_value(&opened).expect("encode data"),
        ))
        .expect("encode envelope"),
    );
    let ran = ExecRunData {
        stdout_b64: String::new(),
        stderr_b64: String::new(),
        remote_exit_code: 0,
        signal: None,
        duration_ms: 12,
        agent: Some("denied".to_string()),
    };
    check(
        "exec.run.agent_denied.json",
        serde_json::to_value(envelope(
            "exec.run",
            serde_json::to_value(&ran).expect("encode data"),
        ))
        .expect("encode envelope"),
    );
}

/// The certificate-file exchange path (`docs/CLI.md` §6.11, ADR-0013):
/// `identity export`, `trust add --cert-file`, and
/// `trust add-ca`. Its own three sandboxes, never `golden_local_fixtures`'
/// — a fresh pinned peer there would perturb `host.list.json`/
/// `host.get.json`, and it already carries a `[[ca]]` named `local` from
/// `cert issue`.
#[test]
fn golden_cert_file_exchange_fixtures() {
    let exporter = Sandbox::initialized();
    let (code, exported) = exporter.json(&["identity", "export", "--json"]);
    assert_eq!(code, 0, "{exported}");
    let cert_pem = exported["data"]["cert_pem"]
        .as_str()
        .expect("data.cert_pem")
        .to_string();
    check("identity.export.json", exported);

    // `--cert-file -`: the PEM arrives on stdin, exactly as
    // `qsh identity export | ssh box 'qsh trust add … --cert-file -'`
    // pipes it in practice.
    let pinner = Sandbox::initialized();
    let (code, added) = pinner.json_with_stdin(
        &[
            "trust",
            "add",
            "exported-peer",
            "--cert-file",
            "-",
            "--json",
        ],
        cert_pem.as_bytes(),
    );
    assert_eq!(code, 0, "{added}");
    assert_eq!(added["data"]["created"], true, "{added}");
    // The one property this path produces that `--fingerprint` doesn't
    // (a client-only pin, no `--address`) would otherwise be invisible in
    // the golden file: `normalize` masks `address` unconditionally, so
    // assert it here instead, before the mask erases it.
    assert_eq!(added["data"]["peer"]["address"], "", "{added}");
    check_without_roles("trust.add.cert_file.json", added);

    // `trust add-ca`'s foreign root: `cert init`'s own CA certificate
    // (`crates/qsh-core/src/ca.rs`'s `CA_CERT_FILE`, `<config_dir>/ca/
    // ca.pem`) is already a lone-`CERTIFICATE`-block PEM file, so no
    // second key pair needs generating here.
    let ca_owner = Sandbox::initialized();
    let (code, ca_init) = ca_owner.json(&["cert", "init", "--json"]);
    assert_eq!(code, 0, "{ca_init}");
    let ca_pem = std::fs::read_to_string(ca_owner.config_dir().join("ca").join("ca.pem"))
        .expect("read ca.pem");

    let ca_registrar = Sandbox::initialized();
    let (code, ca_added) = ca_registrar.json_with_stdin(
        &[
            "trust",
            "add-ca",
            "foreign-ca",
            "--cert-file",
            "-",
            "--json",
        ],
        ca_pem.as_bytes(),
    );
    assert_eq!(code, 0, "{ca_added}");
    assert_eq!(ca_added["data"]["created"], true, "{ca_added}");
    check("trust.add_ca.json", ca_added);
}

/// `qsh service install|status|uninstall` (`docs/CLI.md` §6.18, ROADMAP M9 (g)).
/// Its own fresh sandbox with no `config.toml` (so `infer_run_mode` falls
/// through to `"serve"`, identical on both CI legs — no identity needed,
/// neither op reads it) — never `golden_local_fixtures`', to keep this
/// scenario's writes to `sandbox.home_dir()` isolated from every other
/// fixture. Runs only on macOS/Linux, where the op is implemented; see
/// [`service_ops_on_windows_use_the_task_definition_file`] for the companion
/// half that keeps the Windows CI leg from silently skipping this file's
/// only exercise of `service.*`.
#[test]
fn golden_service_fixtures() {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return;
    }
    let sandbox = Sandbox::new();

    // 1. `status` before `install` — `installed: false`. Not a fixture:
    // the "before install" face is the less interesting one.
    let (code, status_before) = sandbox.json(&["service", "status", "--json"]);
    assert_eq!(code, 0, "{status_before}");
    assert_eq!(status_before["data"]["installed"], false, "{status_before}");

    // 2. `install` — the mechanical version of the milestone plan's completion criterion
    // "테스트가 tempdir 밖 파일을 만들지 않음을 단언": this assert runs
    // *before* `normalize` masks `data.path`, and it is the one check that
    // would catch a regression removing `HOME` from the sandbox harness
    // (guards `Sandbox::command_with_bin`'s `.env("HOME", …)` injection).
    let (code, installed) = sandbox.json(&["service", "install", "--no-activate", "--json"]);
    assert_eq!(code, 0, "{installed}");
    let path = installed["data"]["path"].as_str().expect("data.path");
    assert!(
        path.starts_with(sandbox.home_dir().to_str().expect("home_dir utf8")),
        "service install must only ever write under the sandbox's HOME, got {path}"
    );
    assert_eq!(installed["data"]["created"], true, "{installed}");
    check("service.install.json", installed);

    // 3. `status` after `install` — `installed: true`.
    let (code, status_after) = sandbox.json(&["service", "status", "--json"]);
    assert_eq!(code, 0, "{status_after}");
    assert_eq!(status_after["data"]["installed"], true, "{status_after}");
    check("service.status.json", status_after);

    // 4. `install` again — idempotent, `created: false`. Not a fixture.
    let (code, reinstalled) = sandbox.json(&["service", "install", "--no-activate", "--json"]);
    assert_eq!(code, 0, "{reinstalled}");
    assert_eq!(reinstalled["data"]["created"], false, "{reinstalled}");

    // 5. `uninstall` — `removed: true`.
    let (code, uninstalled) = sandbox.json(&["service", "uninstall", "--json"]);
    assert_eq!(code, 0, "{uninstalled}");
    assert_eq!(uninstalled["data"]["removed"], true, "{uninstalled}");
    check("service.uninstall.json", uninstalled);

    // 6. `uninstall` again — absent unit, `removed: false`. Not a fixture.
    let (code, reuninstalled) = sandbox.json(&["service", "uninstall", "--json"]);
    assert_eq!(code, 0, "{reuninstalled}");
    assert_eq!(reuninstalled["data"]["removed"], false, "{reuninstalled}");
}

/// `qsh service install --activate`, `uninstall --deactivate` and
/// `status --live` (`docs/CLI.md` §6.18, ADR-0032). The service manager is
/// a fake `launchctl`/`systemctl` script on `PATH` ([`FakeServiceManager`]):
/// the test never touches a real manager, and it also pins what the binary
/// asked of it (the documented argv, no restart). Unix only, because the
/// fake is a shell script; the Windows leg has
/// [`service_ops_on_windows_use_the_task_definition_file`].
///
/// The integration binary resolves the macOS always-on path under the real
/// root, so a developer Mac that has `/Library/LaunchDaemons/io.qsh.serve.plist`
/// gets `always_on_present` here instead of the golden envelopes. CI runners
/// carry no such file; remove it (or run on another machine) to reproduce.
///
/// Unix only: the fake manager is a shell script that stands in for
/// `launchctl`/`systemctl`. The Windows Task Scheduler arm of the same
/// envelopes is pinned in `qsh-core` over a recording runner
/// (`ops::service::tests::windows_manager`).
#[cfg(unix)]
#[test]
fn golden_service_activation_fixtures() {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return;
    }
    let sandbox = Sandbox::new();
    let manager = FakeServiceManager::new();

    // 1. `install --activate` writes the unit and loads it.
    let (code, installed) = manager.json(&sandbox, &["service", "install", "--activate", "--json"]);
    assert_eq!(code, 0, "{installed}");
    assert_eq!(installed["data"]["created"], true, "{installed}");
    assert_eq!(installed["data"]["activation"], "started", "{installed}");
    assert!(manager.loaded(), "the fake unit must be loaded");
    check("service.install.activated.json", installed);

    // 2. `status --live` reads one exit code: active.
    let (code, live) = manager.json(&sandbox, &["service", "status", "--live", "--json"]);
    assert_eq!(code, 0, "{live}");
    assert_eq!(live["data"]["installed"], true, "{live}");
    assert_eq!(live["data"]["active"], true, "{live}");
    check("service.status.live.json", live);

    // 3. `install --activate` again never restarts the loaded unit.
    let (code, again) = manager.json(&sandbox, &["service", "install", "--activate", "--json"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["data"]["created"], false, "{again}");
    assert_eq!(again["data"]["activation"], "already_active", "{again}");
    assert!(
        manager
            .calls()
            .iter()
            .all(|call| !call.contains("restart") && !call.contains("kickstart")),
        "no call may restart a unit: {:?}",
        manager.calls()
    );

    // 4. `uninstall --deactivate` releases the unit, then removes the file.
    let (code, uninstalled) = manager.json(
        &sandbox,
        &["service", "uninstall", "--deactivate", "--json"],
    );
    assert_eq!(code, 0, "{uninstalled}");
    assert_eq!(uninstalled["data"]["removed"], true, "{uninstalled}");
    assert_eq!(
        uninstalled["data"]["deactivation"], "stopped",
        "{uninstalled}"
    );
    assert!(!manager.loaded(), "the fake unit must be released");
    check("service.uninstall.deactivated.json", uninstalled);

    // 5. ADR-0051 decision 11: a flagless `install` activates, the same
    // envelope the hidden `--activate` alias gave in step 1 (a new fixture
    // pins the new default), and still never restarts.
    let (code, default) = manager.json(&sandbox, &["service", "install", "--json"]);
    assert_eq!(code, 0, "{default}");
    assert_eq!(default["data"]["activation"], "started", "{default}");
    assert!(manager.loaded(), "the default install must load the unit");
    check("service.install.default_activated.json", default);
    let (code, again) = manager.json(&sandbox, &["service", "install", "--json"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["data"]["activation"], "already_active", "{again}");
    let (code, _) = manager.json(
        &sandbox,
        &["service", "uninstall", "--deactivate", "--json"],
    );
    assert_eq!(code, 0);

    // 6. `--no-activate` is the old file-only form: the manager is never
    // called, and neither are `status` and `uninstall` without their flags.
    let before = manager.calls().len();
    let (code, plain) = manager.json(&sandbox, &["service", "install", "--no-activate", "--json"]);
    assert_eq!(code, 0, "{plain}");
    assert!(plain["data"].get("activation").is_none(), "{plain}");
    let (code, plain) = manager.json(&sandbox, &["service", "status", "--json"]);
    assert_eq!(code, 0, "{plain}");
    assert!(plain["data"].get("active").is_none(), "{plain}");
    let (code, plain) = manager.json(&sandbox, &["service", "uninstall", "--json"]);
    assert_eq!(code, 0, "{plain}");
    assert!(plain["data"].get("deactivation").is_none(), "{plain}");
    assert_eq!(
        manager.calls().len(),
        before,
        "flagless runs must not call the manager"
    );
}

/// `qsh service install --always-on` and `uninstall --always-on` on Linux
/// (ADR-0051 decision 11) over a fake `loginctl` and `systemctl` on `PATH`:
/// the envelopes, and the exact commands the binary asked for. The macOS
/// recipe needs `sudo`, so it and the Windows one are covered over a recording
/// runner in `qsh-core` (`ops::service::tests::always_on`).
#[cfg(unix)]
#[test]
fn golden_service_always_on_fixtures() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let sandbox = Sandbox::new();
    let manager = FakeServiceManager::new();

    let (code, installed) =
        manager.json(&sandbox, &["service", "install", "--always-on", "--json"]);
    assert_eq!(code, 0, "{installed}");
    assert_eq!(installed["data"]["activation"], "started", "{installed}");
    assert_eq!(
        installed["data"]["always_on"]["state"], "enabled",
        "{installed}"
    );
    assert!(
        manager
            .calls()
            .iter()
            .any(|call| call == "loginctl enable-linger qsh-test"),
        "{:?}",
        manager.calls()
    );
    check("service.install.always_on.json", installed);

    let (code, removed) =
        manager.json(&sandbox, &["service", "uninstall", "--always-on", "--json"]);
    assert_eq!(code, 0, "{removed}");
    assert_eq!(
        removed["data"]["always_on"]["state"], "disabled",
        "{removed}"
    );
    assert!(
        manager
            .calls()
            .iter()
            .any(|call| call == "loginctl disable-linger qsh-test"),
        "{:?}",
        manager.calls()
    );
    check("service.uninstall.always_off.json", removed);

    // Without a terminal and without `--move-key` the question is never
    // asked, and a key that needs no move does not trigger it.
    let (code, second) = manager.json(&sandbox, &["service", "install", "--always-on", "--json"]);
    assert_eq!(code, 0, "{second}");
}

/// The Windows twin of [`golden_service_fixtures`]: `service.*` there is the
/// Task Scheduler backend, which only writes, checks and removes the task
/// definition file under `<config_dir>\\service` (`docs/CLI.md` §6.18). No
/// `schtasks` is ever started, so the test runs against the real binary in a
/// sandbox like the macOS/Linux one. Exactly one of the two is non-trivial on
/// any given CI leg.
#[test]
fn service_ops_on_windows_use_the_task_definition_file() {
    if !cfg!(windows) {
        return;
    }
    let sandbox = Sandbox::new();
    let task = sandbox
        .config_dir()
        .join("service")
        .join("qsh-serve.task.xml");

    let (code, value) = sandbox.json(&["service", "status", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["data"]["manager"], "task_scheduler", "{value}");
    assert_eq!(value["data"]["installed"], false, "{value}");

    let (code, value) = sandbox.json(&["service", "install", "--no-activate", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["command"], "service.install", "{value}");
    assert_eq!(value["data"]["manager"], "task_scheduler", "{value}");
    assert_eq!(value["data"]["created"], true, "{value}");
    assert_eq!(
        value["data"]["path"].as_str().map(std::path::Path::new),
        Some(task.as_path()),
        "{value}"
    );
    assert!(task.is_file(), "the task definition file was written");

    let (code, value) = sandbox.json(&["service", "status", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["data"]["installed"], true, "{value}");

    let (code, value) = sandbox.json(&["service", "uninstall", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["data"]["removed"], true, "{value}");
    assert!(!task.exists(), "the task definition file was removed");

    // `status --live` with no task file is `active: false` without a scheduler
    // read, and `--activate` and `--deactivate` are not run here at all: they
    // would register and delete a real task of this machine. The recording
    // runner of `qsh-core` covers their `schtasks` argv.
    let (code, value) = sandbox.json(&["service", "status", "--live", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["data"]["installed"], false, "{value}");
    assert_eq!(value["data"]["active"], false, "{value}");
}

/// The dial-timeout path. Split out because it is the one scenario that
/// costs the full `CONNECTION_FAILED` dial timeout (~10s) — the exit-code
/// matrix uses the instant `:0` variant instead of paying it twice.
#[test]
fn golden_connection_failed_fixture() {
    let sandbox = Sandbox::initialized();
    // Port 9 (discard) with nothing bound: the dial simply gets no answer.
    sandbox.trust_add("unreachable", Some("127.0.0.1:9"), SAMPLE_FINGERPRINT);

    let (code, value) = sandbox.json(&["exec", "unreachable", "--json", "--", "true"]);
    assert_eq!(code, 255, "{value}");
    assert_eq!(value["error"]["code"], "CONNECTION_FAILED");
    check("error.CONNECTION_FAILED.json", value);
}

/// `CONNECTION_FAILED` that names a hole punch (ADR-0054 decision 17):
/// `details.punch{rendezvous, reason}` and the clause on the message. qsh no
/// longer punches (ADR-0068), so nothing builds this envelope any more. The
/// file stays registered and unedited and this test decodes it into the typed
/// DTO and pins its key values: `details.punch` is still part of the
/// `qsh.cli/v1` vocabulary.
#[test]
fn frozen_connection_failed_punch_fixture() {
    let env: qsh_proto::CliEnvelope =
        serde_json::from_value(fixtures::load_cli_v1("error.CONNECTION_FAILED.punch.json"))
            .expect("error.CONNECTION_FAILED.punch.json decodes as an envelope");
    assert!(!env.ok);
    assert_eq!(env.command, "exec.run");
    let error = env.error.expect("the envelope carries an error");
    assert_eq!(error.code, ErrorCode::ConnectionFailed);
    assert!(error.retryable);
    assert!(
        error
            .message
            .contains("hole punching via home failed: timeout")
    );
    assert_eq!(error.details["punch"]["rendezvous"], "home");
    assert_eq!(error.details["punch"]["reason"], "timeout");
}

/// The jump chain's failure report (ADR-0056 decision 12, `docs/CLI.md`
/// §3.2): `details.jump = {hop, hops, name, stage}` and the human prefix
/// `jump H/N (name): ` on the message. One fixture per code family a stage
/// fixes; `jump_failure_stage_table` in the testkit produces every stage
/// from a real chain.
#[test]
fn golden_jump_failure_fixtures() {
    use qsh_core::jump::{JumpFailure, Stage};
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, CliError};

    let cases = [
        (
            "error.AUTH_FAILED.jump_target_pin.json",
            JumpFailure {
                hop: 3,
                hops: 3,
                name: "target".into(),
                stage: Stage::Auth,
            },
            "the peer's fingerprint is not the pinned one",
        ),
        (
            "error.PERMISSION_DENIED.jump_denied.json",
            JumpFailure {
                hop: 2,
                hops: 3,
                name: "b".into(),
                stage: Stage::Denied,
            },
            "the previous peer refused to open this connection",
        ),
        (
            "error.TIMEOUT.jump_handshake.json",
            JumpFailure {
                hop: 2,
                hops: 2,
                name: "target".into(),
                stage: Stage::Handshake,
            },
            "no response within 10s",
        ),
    ];
    for (name, failure, message) in cases {
        let err = failure.into_op(message, None);
        assert!(err.message.starts_with("jump "));
        let envelope = CliEnvelope {
            schema: CLI_SCHEMA_V1.to_string(),
            request_id: "01JTESTTESTTESTTESTTESTTES".to_string(),
            command: "exec.run".to_string(),
            ok: false,
            data: None,
            error: Some(CliError {
                code: err.code.clone(),
                message: err.message.clone(),
                retryable: err.retryable,
                details: err.details.clone(),
            }),
        };
        check(name, serde_json::to_value(envelope).expect("envelope"));
    }
}

/// `PERMISSION_DENIED`'s first CLI-binary envelope producer (the M5 plan (8237375)
/// Step 6 PR 6b) — the former `DEFERRED` entry's own self-discharge
/// condition: "the moment `Fleet`/an equivalent gains a way to run the real
/// binary under a denying policy". `ServeGuard::start_without_policy`
/// (`common/mod.rs`, landed by PR 6a) is exactly that — a host with no
/// `acl.toml` at all loads `DenyAll` (`docs/design/architecture.md` §6),
/// which denies every action including ones no rule ever names.
///
/// `tunnel open --remote` is the producer named in that entry's item (3):
/// the peer's `forward.remote` ACL gate
/// (`Server::authorize_and_bind_remote_forward`) runs *before* any reply
/// goes out, so the deny is `tunnel.open`'s own top-level envelope, not a
/// mid-tunnel side channel the way `-L`'s per-connection refusal is (item
/// (2), still envelope-less). The spec is `docs/CLI.md` §6.9's own canonical
/// `-R` example (`qsh tunnel open server --remote 9000:localhost:9000
/// --json`) — loopback, so nothing about the bind itself is in question;
/// only the ACL gate that runs ahead of it is.
#[test]
fn golden_permission_denied_fixture() {
    let host = Sandbox::new();
    let client = Sandbox::new();
    let host_fp = host.fingerprint();
    let client_fp = client.fingerprint();
    host.trust_add(CLIENT_ALIAS, None, &client_fp);
    let serve = ServeGuard::start_without_policy(&host, &[]);
    client.trust_add(HOST_ALIAS, Some(serve.addr()), &host_fp);

    let (code, denied) = client.json(&[
        "tunnel",
        "open",
        HOST_ALIAS,
        "--remote",
        "9000:localhost:9000",
        "--json",
    ]);
    assert_eq!(code, 255, "{denied}");
    assert_eq!(denied["ok"], false, "{denied}");
    assert_eq!(denied["error"]["code"], "PERMISSION_DENIED", "{denied}");
    assert!(
        denied["data"].is_null(),
        "a denied op must carry no data: {denied}"
    );
    check("error.PERMISSION_DENIED.json", denied);
}

/// `RESOURCE_EXHAUSTED`'s first CLI-binary envelope producer (the M8 plan (3b23162)
/// Step 3, `docs/adr/0010-resource-quotas.md`) — the former `DEFERRED`
/// entry's own listed producers (`EXEC_OUTPUT_MAX`, broker backpressure, a
/// `LOCAL_CONTROL` conduit's in-flight cap) were each too expensive or too
/// deep in `qsh-testkit`/`qsh-core` machinery to stage behind a real
/// `CARGO_BIN_EXE_qsh` envelope; a saturated `[serve].
/// max_sessions_per_principal` is neither: one extra `config.toml` line on
/// an ordinary two-`session open`-calls scenario.
///
/// `max_sessions_per_principal = 1` (mirroring
/// `golden_permission_denied_fixture`'s hand-built host/client pair, not
/// `Fleet::start`, which has no seam for a caller-written `config.toml`
/// before `qsh serve` starts): the first `session open` succeeds and is
/// left running (`ServeGuard` kills the child on drop); the second is
/// refused before any PTY is spawned for it.
#[test]
fn golden_resource_exhausted_fixture() {
    let host = Sandbox::new();
    let client = Sandbox::new();
    let host_fp = host.fingerprint();
    let client_fp = client.fingerprint();
    host.trust_add(CLIENT_ALIAS, None, &client_fp);
    std::fs::write(
        host.config_dir().join("config.toml"),
        "[serve]\nmax_sessions_per_principal = 1\n",
    )
    .expect("write config.toml");
    let serve = ServeGuard::start(&host);
    client.trust_add(HOST_ALIAS, Some(serve.addr()), &host_fp);

    let shell = qsh_testkit::shell::pty_shell();
    let mut args = vec!["session", "open", HOST_ALIAS, "--json", "--"];
    args.extend(shell.iter().map(String::as_str));
    let (code, opened) = client.json(&args);
    assert_eq!(code, 0, "{opened}");

    let (code, refused) = client.json(&args);
    assert_eq!(code, 255, "{refused}");
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["error"]["code"], "RESOURCE_EXHAUSTED", "{refused}");
    assert_eq!(refused["error"]["retryable"], true, "{refused}");
    assert!(
        refused["data"].is_null(),
        "a refused op must carry no data: {refused}"
    );
    check("error.RESOURCE_EXHAUSTED.json", refused);
}

/// The reverse-stale fixtures (issue #4 items 4/3a) were recorded from a
/// live `qsh listen`/`qsh reverse` pair. ADR-0068 retired those commands, so
/// the files stay registered and unedited and this test only decodes them
/// into the typed DTOs and pins their key values: the wire vocabulary
/// (`connection_mode: "reverse"`, `reverse_registration_stale`) is still part
/// of the `qsh.cli/v1` contract.
#[test]
fn frozen_reverse_stale_fixtures() {
    use qsh_proto::{CliEnvelope, HostListData};

    let hosts: CliEnvelope =
        serde_json::from_value(fixtures::load_cli_v1("host.list.reverse_stale.json"))
            .expect("host.list.reverse_stale.json decodes as an envelope");
    assert!(hosts.ok);
    let list: HostListData = serde_json::from_value(hosts.data.expect("data"))
        .expect("host.list.reverse_stale.json data decodes as HostListData");
    assert_eq!(list.hosts.len(), 1);
    assert_eq!(list.hosts[0].name, "stale-only-host");
    assert_eq!(list.hosts[0].connection_mode, "reverse");
    assert_eq!(list.hosts[0].state, "stale");

    for name in [
        "error.HOST_NOT_FOUND.reverse_stale.json",
        "error.HOST_NOT_FOUND.exec_reverse_stale.json",
    ] {
        let env: CliEnvelope = serde_json::from_value(fixtures::load_cli_v1(name))
            .unwrap_or_else(|e| panic!("{name} decodes as an envelope: {e}"));
        assert!(!env.ok, "{name}");
        let error = env
            .error
            .unwrap_or_else(|| panic!("{name} carries an error"));
        assert_eq!(error.code, ErrorCode::HostNotFound, "{name}");
        assert!(error.retryable, "{name}");
        assert_eq!(
            error.details["reason"], "reverse_registration_stale",
            "{name}"
        );
    }
}

/// issue #3 item b2 (PR-D): the two remaining `HOST_NOT_FOUND` branches
/// `frozen_reverse_stale_fixtures` above does not cover — no `qsh
/// listen`/`qsh reverse` pair needed for either, since both are decided
/// from local trust/hosts state alone. `error.HOST_NOT_FOUND.json`
/// (`REQUIRED_FIXTURES`, driven by `qsh exec nowhere`) pins a different
/// call site's text (`Ops::resolve_peer_address`) and is untouched by
/// this test.
#[test]
fn golden_host_not_found_split_fixtures() {
    // Branch (i): unknown to trust.toml, hosts.toml and the registry.
    let unconfigured_sandbox = Sandbox::initialized();
    let (code, unconfigured) =
        unconfigured_sandbox.json(&["host", "get", "nowhere-at-all", "--json"]);
    assert_eq!(code, 255, "{unconfigured}");
    assert_eq!(
        unconfigured["error"]["code"], "HOST_NOT_FOUND",
        "{unconfigured}"
    );
    assert_eq!(unconfigured["error"]["retryable"], false, "{unconfigured}");
    check("error.HOST_NOT_FOUND.unconfigured.json", unconfigured);

    // Branch (iii): a client-only pin (`trust add` with no `--address`)
    // and no reverse registration at all, ever — distinct from
    // `frozen_reverse_stale_fixtures`'s same client-only pin shape once a
    // registration has gone stale.
    let pinned_sandbox = Sandbox::initialized();
    let fingerprint = pinned_sandbox.fingerprint();
    pinned_sandbox.trust_add("phone", None, &fingerprint);
    let (code, pinned) = pinned_sandbox.json(&["host", "get", "phone", "--json"]);
    assert_eq!(code, 255, "{pinned}");
    assert_eq!(pinned["error"]["code"], "HOST_NOT_FOUND", "{pinned}");
    assert_eq!(pinned["error"]["retryable"], false, "{pinned}");
    check("error.HOST_NOT_FOUND.pinned_no_address.json", pinned);
}

/// Issue #5: `qsh exec` shares `host.get`/attach's routing
/// (`Ops::resolve_host_route_with`) instead of the old forward-only
/// `resolve_peer`, so both of `resolve_route`'s addressless branches now
/// answer through `exec` too, with the identical wording
/// `frozen_reverse_stale_fixtures`/`golden_host_not_found_split_fixtures`
/// above already pin for `host get` — this test reaches the same two
/// branches through `exec` instead, to prove its routing produces that
/// same wording rather than the exec-specific "is not in the trust store"
/// text kept only for the wholly-unconfigured branch (unchanged,
/// `error.HOST_NOT_FOUND.json`, `qsh exec nowhere`).
#[test]
fn golden_exec_reverse_fixtures() {
    // A client-only pin (`trust add` with no `--address`) and no reverse
    // registration at all — `exec`'s own version of
    // `golden_host_not_found_split_fixtures`'s "phone" case above.
    let pinned_sandbox = Sandbox::initialized();
    let fingerprint = pinned_sandbox.fingerprint();
    pinned_sandbox.trust_add("tablet", None, &fingerprint);
    let (code, pinned) = pinned_sandbox.json(&["exec", "tablet", "--json", "--", "true"]);
    assert_eq!(code, 255, "{pinned}");
    assert_eq!(pinned["error"]["code"], "HOST_NOT_FOUND", "{pinned}");
    assert_eq!(pinned["error"]["retryable"], false, "{pinned}");
    check("error.HOST_NOT_FOUND.exec_pinned_no_address.json", pinned);
}

/// Everything that needs a live peer on the other end.
#[test]
fn golden_remote_fixtures() {
    let fleet = Fleet::start();

    let (code, exec) = fleet.exec_json(&["--", "sh", "-c", "echo out; echo err >&2; exit 7"]);
    assert_eq!(code, 7, "{exec}");
    check("exec.run.json", exec);

    // Signal exits are POSIX semantics; the fixture is asserted where a
    // signal can actually happen.
    #[cfg(unix)]
    {
        let (code, killed) = fleet.exec_json(&["--", "sh", "-c", "kill -9 $$"]);
        assert_eq!(code, 137, "{killed}");
        assert_eq!(killed["data"]["signal"], "SIGKILL");
        check("exec.run.signal.json", killed);
    }

    let (code, timeout) = fleet.exec_json(&["--timeout", "300", "--", "sleep", "5"]);
    assert_eq!(code, 255, "{timeout}");
    check("error.TIMEOUT.json", timeout);

    let rogue = fleet.rogue();
    let (code, auth_failed) = rogue.json(&["exec", HOST_ALIAS, "--json", "--", "true"]);
    assert_eq!(code, 255, "{auth_failed}");
    check("error.AUTH_FAILED.json", auth_failed);

    // `trust add` without `--fingerprint` observes the peer instead of
    // prompting, because machine mode never prompts (`docs/CLI.md` §2.1).
    let stranger = Sandbox::initialized();
    let (code, trust_required) = stranger.json(&[
        "trust",
        "add",
        HOST_ALIAS,
        "--address",
        fleet.addr(),
        "--json",
    ]);
    assert_eq!(code, 255, "{trust_required}");
    check("error.TRUST_REQUIRED.json", trust_required);
}

/// `tunnel.open`/`tunnel.list`/`tunnel.close` (`docs/CLI.md` §6.9, the M4 plan (8237375)
/// M4 Step 5 PR 5b).
///
/// `tunnel.open` needs a real peer (`Fleet`) — the `Tunnel` envelope it
/// prints is the DoD 1 shape (`docs/CLI.md` §6.9's own example), captured
/// from the standalone `qsh tunnel open --json` machine-mode form (not the
/// interactive `-L`/PTY one `tunnel_e2e.rs` covers). The forward
/// destination is never dialed at open time (only per accepted
/// connection), so it does not need to exist for this fixture — `--local`
/// only has to bind.
///
/// `tunnel.list`/`tunnel.close` need no peer at all here: both are pure
/// local reads/asks against this machine's localctl daemons
/// (`Ops::tunnel_list`/`Ops::tunnel_close`'s own docs), and
/// `Sandbox::command` scrubs `XDG_RUNTIME_DIR` exactly as it does for
/// `host.list` (`golden_local_fixtures`'s own comment) — no daemon exists
/// in this sandbox, so `tunnels` is the ordinary empty-list state and
/// `tunnel close` on a made-up id is the ordinary `closed: false` state.
/// Both are real, deterministic outcomes, not placeholders — the
/// daemon-held non-empty case is `crates/qsh-testkit/tests/it/reverse_tunnel.rs`'s
/// L3 job, which drives an actual resident daemon.
#[test]
fn golden_tunnel_fixtures() {
    let fleet = Fleet::start();
    let port = free_port();

    let mut command = fleet.client.command(&[
        "tunnel",
        "open",
        HOST_ALIAS,
        "--local",
        &format!("{port}:localhost:1"),
        "--json",
    ]);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qsh tunnel open");
    let mut stdout = std::io::BufReader::new(child.stdout.take().expect("tunnel open stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read the envelope line");
    assert!(!line.trim().is_empty(), "qsh tunnel open printed nothing");
    let opened: Value =
        serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("not JSON: {e}: {line:?}"));
    assert_eq!(opened["ok"], true, "{opened}");
    assert_eq!(opened["data"]["mode"], "local", "{opened}");
    check("tunnel.open.json", opened);

    let _ = child.kill();
    let _ = child.wait();

    // `tunnel.dynamic` (`-D`, ADR-0019 decision 11) is a separate op from
    // `tunnel.open` with its own data shape (`DynamicTunnel`, no
    // `forward_to`) — same one-envelope-then-hold shape as `--local`
    // above, against the same live, trusted `fleet`.
    let dynamic_port = free_port();
    let mut dynamic_command = fleet.client.command(&[
        "tunnel",
        "open",
        HOST_ALIAS,
        "--dynamic",
        &dynamic_port.to_string(),
        "--json",
    ]);
    let mut dynamic_child = dynamic_command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qsh tunnel open --dynamic");
    let mut dynamic_stdout =
        std::io::BufReader::new(dynamic_child.stdout.take().expect("tunnel open stdout"));
    let mut dynamic_line = String::new();
    dynamic_stdout
        .read_line(&mut dynamic_line)
        .expect("read the envelope line");
    assert!(
        !dynamic_line.trim().is_empty(),
        "qsh tunnel open --dynamic printed nothing"
    );
    let dynamic_opened: Value = serde_json::from_str(dynamic_line.trim())
        .unwrap_or_else(|e| panic!("not JSON: {e}: {dynamic_line:?}"));
    assert_eq!(dynamic_opened["ok"], true, "{dynamic_opened}");
    assert_eq!(
        dynamic_opened["data"]["mode"], "dynamic",
        "{dynamic_opened}"
    );
    check("tunnel.dynamic.json", dynamic_opened);

    let _ = dynamic_child.kill();
    let _ = dynamic_child.wait();

    // `tunnel.open_many` (ADR-0070): a mix of all three modes on one
    // connection is one envelope, `data.forwards[]` in command-line order.
    let (many_local, many_dynamic, many_remote) = (free_port(), free_port(), free_port());
    let (mut many_child, many_envelope) = spawn_tunnel_open(
        &fleet,
        &[
            "-D".to_string(),
            many_dynamic.to_string(),
            "-R".to_string(),
            format!("{many_remote}:localhost:1"),
            "-L".to_string(),
            format!("{many_local}:localhost:1"),
        ],
    );
    assert_eq!(many_envelope["ok"], true, "{many_envelope}");
    assert_eq!(
        many_envelope["command"], "tunnel.open_many",
        "{many_envelope}"
    );
    let modes: Vec<&str> = many_envelope["data"]["forwards"]
        .as_array()
        .expect("forwards array")
        .iter()
        .map(|f| f["mode"].as_str().expect("mode"))
        .collect();
    assert_eq!(modes, ["dynamic", "remote", "local"], "{many_envelope}");
    check("tunnel.open_many.json", many_envelope);
    let _ = many_child.kill();
    let _ = many_child.wait();

    // `--allow-partial`: the peer refuses the non-loopback `-R` (its message
    // is a constant of the host), the other two stay open, and the refusal is
    // an `ok: false` element in place.
    let (partial_local, partial_dynamic) = (free_port(), free_port());
    let (mut partial_child, partial) = spawn_tunnel_open(
        &fleet,
        &[
            "-L".to_string(),
            format!("{partial_local}:localhost:1"),
            "-R".to_string(),
            "0.0.0.0:19099:localhost:1".to_string(),
            "-D".to_string(),
            partial_dynamic.to_string(),
            "--allow-partial".to_string(),
        ],
    );
    assert_eq!(partial["ok"], true, "{partial}");
    assert_eq!(partial["data"]["forwards"][1]["ok"], false, "{partial}");
    assert_eq!(
        partial["data"]["forwards"][1]["error"]["code"], "INVALID_ARGUMENT",
        "{partial}"
    );
    check("tunnel.open_many.partial.json", partial);
    let _ = partial_child.kill();
    let _ = partial_child.wait();

    // All-or-nothing, the default: a listener port someone else holds fails
    // the call with that forward's code and `details.forward_index`, after
    // the forward before it was closed again.
    let busy = TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let busy_port = busy.local_addr().expect("busy address").port();
    let first_port = free_port();
    let (code, mut refused) = fleet.client.json(&[
        "tunnel",
        "open",
        HOST_ALIAS,
        "-L",
        &format!("{first_port}:localhost:1"),
        "-L",
        &format!("{busy_port}:localhost:1"),
        "--json",
    ]);
    assert_eq!(code, 255, "{refused}");
    assert_eq!(refused["command"], "tunnel.open_many", "{refused}");
    assert_eq!(refused["error"]["code"], "CONNECTION_FAILED", "{refused}");
    assert_eq!(refused["error"]["details"]["forward_index"], 1, "{refused}");
    TcpListener::bind(("127.0.0.1", first_port))
        .unwrap_or_else(|e| panic!("the first forward was not closed again: {e}"));
    // The OS's own words for "address in use" differ by platform; the
    // fixture pins the shape around them.
    refused["error"]["message"] = Value::String("bind 127.0.0.1:<port>: <os error>".into());
    check(
        "error.CONNECTION_FAILED.tunnel_open_many_all_or_nothing.json",
        refused,
    );
    drop(busy);

    let (code, listed) = fleet.client.json(&["tunnels", "--json"]);
    assert_eq!(code, 0, "{listed}");
    assert_eq!(listed["data"]["tunnels"].as_array().map(Vec::len), Some(0));
    check("tunnel.list.json", listed);

    let (code, closed) = fleet
        .client
        .json(&["tunnel", "close", "01NOSUCHTUNNEL", "--json"]);
    assert_eq!(code, 0, "{closed}");
    assert_eq!(closed["data"]["closed"], false, "{closed}");
    check("tunnel.close.json", closed);
}

/// Spawn `qsh tunnel open box <forwards…> --json` against `fleet`, read its
/// one envelope line and leave the process holding (the caller kills it).
fn spawn_tunnel_open(fleet: &Fleet, forwards: &[String]) -> (std::process::Child, Value) {
    let mut args: Vec<&str> = vec!["tunnel", "open", HOST_ALIAS];
    args.extend(forwards.iter().map(String::as_str));
    args.push("--json");
    let mut command = fleet.client.command(&args);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qsh tunnel open");
    let mut stdout = std::io::BufReader::new(child.stdout.take().expect("tunnel open stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read the envelope line");
    assert!(!line.trim().is_empty(), "qsh tunnel open printed nothing");
    let envelope: Value =
        serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("not JSON: {e}: {line:?}"));
    (child, envelope)
}

/// Pick a free TCP port on loopback by binding `:0` and reading it back —
/// same technique `tunnel_e2e.rs`'s own `free_port` uses, duplicated here
/// (fixture generation is deliberately self-contained, `fixtures.rs`'s own
/// module doc) rather than shared through `common`.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind to pick a free port");
    listener.local_addr().expect("picked port").port()
}

/// `session.list` with the three client-side filters set (`docs/CLI.md`
/// §6.2, ADR-0033 decisions 1-3). Two sessions on the host, one running and
/// one exited; the filter keeps only the running, writer-less one this
/// device can attach to. The JSON shape is `session.list.json`'s, with no
/// field for the filter.
#[test]
fn golden_session_list_filtered_fixture() {
    let fleet = Fleet::start();
    let client = &fleet.client;

    let open = |argv: &[&str]| {
        let mut args = vec!["session", "open", HOST_ALIAS, "--json", "--"];
        args.extend_from_slice(argv);
        let (code, opened) = client.json(&args);
        assert_eq!(code, 0, "{opened}");
        opened["data"]["session_ref"]
            .as_str()
            .expect("session_ref")
            .to_string()
    };
    let cat = qsh_testkit::shell::cat_argv();
    let cat: Vec<&str> = cat.iter().map(String::as_str).collect();
    let quick = qsh_testkit::shell::true_argv();
    let quick: Vec<&str> = quick.iter().map(String::as_str).collect();
    let running = open(&cat);
    let exited = open(&quick);
    poll_until(
        "the short-lived session to exit",
        std::time::Duration::from_secs(60),
        || {
            let (code, got) = client.json(&["session", "get", &exited, "--json"]);
            assert_eq!(code, 0, "{got}");
            (got["data"]["state"] == "exited").then_some(())
        },
    );

    let (code, listed) = client.json(&[
        "sessions",
        HOST_ALIAS,
        "--state",
        "running",
        "--writer",
        "none",
        "--attachable",
        "--json",
    ]);
    assert_eq!(code, 0, "{listed}");
    let sessions = listed["data"]["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 1, "{listed}");
    assert_eq!(sessions[0]["session_ref"], running.as_str(), "{listed}");
    check("session.list.filtered.json", listed);
}

/// The `session.*` value ops against a real `qsh serve` (PTY-backed
/// sessions, M2 Step 4): open → read → write → get → resize → list →
/// close → get (gone). A real PTY's byte stream is not reproducible
/// (prompt text differs per shell and platform), so the asserts here pin
/// invariants — cursor monotonicity and the shape of each envelope — while
/// the fixtures themselves mask payload and offsets.
#[test]
fn golden_session_fixtures() {
    let fleet = Fleet::start();
    let client = &fleet.client;

    let shell = qsh_testkit::shell::pty_shell();
    let mut open_args = vec!["session", "open", HOST_ALIAS, "--json", "--"];
    open_args.extend(shell.iter().map(String::as_str));
    let (code, opened) = client.json(&open_args);
    assert_eq!(code, 0, "{opened}");
    let session_ref = opened["data"]["session_ref"]
        .as_str()
        .expect("session_ref")
        .to_string();
    assert!(session_ref.starts_with(&format!("{HOST_ALIAS}/")));
    check("session.open.json", opened);

    // The shell writes its prompt as soon as the PTY is up; a long-poll
    // read from 0 returns it (no lease has been taken yet, so no control
    // events can interleave).
    let (code, read) = client.json(&[
        "session",
        "read",
        &session_ref,
        "--after",
        "0",
        "--wait",
        "5000",
        "--json",
    ]);
    assert_eq!(code, 0, "{read}");
    let events = read["data"]["events"].as_array().expect("events");
    assert!(!events.is_empty(), "{read}");
    assert!(
        events.iter().all(|e| e["type"] == "session.output"),
        "{read}"
    );
    // The reply carries the resume cursor a poller must feed back
    // (`--after`/`--ctl-after`, CLI.md §6.4): it is exactly the last
    // delivered output offset, and reading from 0 must have advanced it.
    let prompt_end = read["data"]["next_after"].as_u64().expect("next_after");
    assert!(prompt_end > 0, "{read}");
    assert_eq!(
        events.last().unwrap()["sequence"].as_u64(),
        Some(prompt_end),
        "{read}"
    );
    assert!(read["data"]["next_ctl_after"].is_u64(), "{read}");
    // One event in the fixture: the pull may split the banner in theory,
    // so keep the fixture to the first event only (shape is what it pins).
    let mut read_fixture = read.clone();
    read_fixture["data"]["events"] = Value::Array(vec![events[0].clone()]);
    check("session.read.json", read_fixture);

    // "hi\n" — the tty echoes it back, and the shell then reacts to it, so
    // the ring grows by *at least* the three bytes written.
    let (code, written) = client.json(&[
        "session",
        "write",
        &session_ref,
        "--data-b64",
        "aGkK",
        "--json",
    ]);
    assert_eq!(code, 0, "{written}");
    assert_eq!(written["data"]["bytes_written"], 3);
    check("session.write.json", written);

    // Bounded poll (no sleeps: each iteration is a real round trip) until
    // the echoed input has landed in the ring and the write's connection
    // has released its lease, so the snapshots below are stable.
    // Wall-clock bounded rather than iteration-bounded so a loaded box
    // does not fail spuriously.
    // A Windows console echoes the `hi` and waits: the bare LF is not an
    // Enter to its line editor, so only two bytes are certain to come back.
    let echoed = if cfg!(windows) { 2 } else { 3 };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let session = loop {
        let (code, session) = client.json(&["session", "get", &session_ref, "--json"]);
        assert_eq!(code, 0, "{session}");
        let last = session["data"]["last_sequence"]
            .as_u64()
            .expect("last_sequence");
        if last >= prompt_end + echoed && session["data"]["writer"].is_null() {
            break session;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "echoed output never reached the replay ring / lease never released: {session}"
        );
    };
    assert_eq!(session["data"]["state"], "running");
    check("session.get.json", session);

    let (code, resized) = client.json(&[
        "session",
        "resize",
        &session_ref,
        "--cols",
        "120",
        "--rows",
        "40",
        "--json",
    ]);
    assert_eq!(code, 0, "{resized}");
    check("session.resize.json", resized);

    let (code, listed) = client.json(&["sessions", HOST_ALIAS, "--json"]);
    assert_eq!(code, 0, "{listed}");
    assert_eq!(listed["data"]["sessions"].as_array().map(Vec::len), Some(1));
    check("session.list.json", listed);

    let (code, closed) = client.json(&["session", "close", &session_ref, "--json"]);
    assert_eq!(code, 0, "{closed}");
    // A live shell keeps producing output, so the final offset is only
    // bounded from below by what we have already observed.
    assert!(
        closed["data"]["final_sequence"]
            .as_u64()
            .expect("final_sequence")
            >= prompt_end + echoed,
        "{closed}"
    );
    check("session.close.json", closed);

    let (code, gone) = client.json(&["session", "get", &session_ref, "--json"]);
    assert_eq!(code, 255, "{gone}");
    assert_eq!(gone["error"]["code"], "SESSION_NOT_FOUND");
    check("error.SESSION_NOT_FOUND.json", gone);
}

/// `SESSION_CONFLICT` from the one producer the CLI reaches
/// deterministically: a write to a session whose child has already exited.
///
/// The code covers three broker refusals (`server/mod.rs`):
/// `BrokerError::Conflict` (a `no_steal` attach against a foreign lease,
/// which M2's CLI cannot ask for — `qsh attach` always sends
/// `no_steal: false` and there is no `--no-steal` flag), `NotWriter`, and
/// `NotRunning`. The last one needs nothing but a child that returned:
/// `session.write` checks the session's state before it checks the lease,
/// so an exited session refuses the write outright (`broker/session.rs`).
#[test]
fn golden_session_conflict_fixture() {
    let fleet = Fleet::start();
    let client = &fleet.client;

    let quick = qsh_testkit::shell::true_argv();
    let mut open_args = vec!["session", "open", HOST_ALIAS, "--json", "--"];
    open_args.extend(quick.iter().map(String::as_str));
    let (code, opened) = client.json(&open_args);
    assert_eq!(code, 0, "{opened}");
    let session_ref = opened["data"]["session_ref"]
        .as_str()
        .expect("session_ref")
        .to_string();

    // Bounded poll (each iteration is a real round trip, never a sleep)
    // until the host has reaped the child and the session has left
    // `running`. Wall-clock bounded so a loaded box does not fail
    // spuriously.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (code, session) = client.json(&["session", "get", &session_ref, "--json"]);
        assert_eq!(code, 0, "{session}");
        if session["data"]["state"] == "exited" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the session never reached `exited`: {session}"
        );
    }

    // "x" — the byte never reaches a pty; the state check refuses it first.
    let (code, conflict) = client.json(&[
        "session",
        "write",
        &session_ref,
        "--data-b64",
        "eA==",
        "--json",
    ]);
    assert_eq!(code, 255, "{conflict}");
    assert_eq!(conflict["error"]["code"], "SESSION_CONFLICT", "{conflict}");
    check("error.SESSION_CONFLICT.json", conflict);
}

/// `pair ssh` (ADR-0044, `docs/CLI.md` §6.11): the success shape with a
/// confirming handshake, the shape when the remote `qsh serve` is not
/// running (pins stand, `verified: false`), and the two refusals that have a
/// shape of their own: a pin conflict and a missing remote `qsh`. The remote
/// is a real `qsh pair ssh-respond` run by the fake `ssh`, so these are the
/// binary's own envelopes.
#[test]
fn golden_pair_ssh_fixtures() {
    use crate::ssh_bootstrap::pair::World;

    let w = World::new();
    let (code, got) = w.pair(&["box", "--remote-as", "laptop"]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["data"]["verified"], true, "{got}");
    check("pair.ssh.json", got);

    // Nothing listens where the remote says its serve binds, and the remote
    // is a qsh from before ADR-0051, which cannot start one itself.
    let mut w = World::new();
    w.fake.respond_as_old_qsh();
    let free = std::net::UdpSocket::bind("127.0.0.1:0").expect("free port");
    let spec = free.local_addr().expect("local addr").to_string();
    drop(free);
    std::fs::write(
        w.remote.config_dir().join("config.toml"),
        format!("[serve]\nbind = \"{spec}\"\n"),
    )
    .expect("write remote config");
    let (code, got) = w.pair(&["box", "--remote-as", "laptop"]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["data"]["verified"], false, "{got}");
    check("pair.ssh.unverified.json", got);

    // The name is already pinned here under another identity.
    let w = World::new();
    let stranger = Sandbox::initialized();
    w.client
        .trust_add("box", Some("203.0.113.9:4433"), &stranger.fingerprint());
    let (code, got) = w.pair(&["box", "--remote-as", "laptop"]);
    assert_eq!(code, 255, "{got}");
    assert_eq!(got["error"]["code"], "SESSION_CONFLICT", "{got}");
    check("error.SESSION_CONFLICT.pin_conflict.json", got);
}

/// `pair ssh --replace-pin` (ADR-0051 decision 5): both stale pins are
/// replaced and `data.replaced` names the fingerprints they held.
#[test]
fn golden_pair_ssh_replaced_fixture() {
    use crate::ssh_bootstrap::pair::{World, other_fingerprint};

    let w = World::new();
    w.client
        .trust_add("box", Some("203.0.113.9:4433"), &other_fingerprint(7));
    w.remote.trust_add("laptop", None, &other_fingerprint(9));
    let (code, got) = w.pair(&["box", "--remote-as", "laptop", "--replace-pin"]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["data"]["verified"], true, "{got}");
    check("pair.ssh.replaced.json", got);
}

/// `pair ssh --install-remote` (ADR-0051 decision 3, 14): the remote had no
/// `qsh`, so the call installed one and the envelope carries `installed`.
/// The remote is a real `qsh pair ssh-respond` run by the fake `ssh`, and
/// the install call is scripted.
#[test]
fn golden_pair_ssh_installed_fixture() {
    use crate::remote_install::{envelope, pair, remote};
    use crate::ssh_bootstrap::pair::World;

    let mut w = World::new();
    let r = remote(&mut w, 127, "0");
    let out = pair(&w, Some(&r), &["--install-remote"]);
    let got = envelope(&out);
    assert_eq!(got["ok"], true, "{got}");
    assert_eq!(
        got["data"]["installed"]["method"], "remote_installer",
        "{got}"
    );
    check("pair.ssh.installed.json", got);
}

/// `pair.ssh.reverse.json` was recorded from `pair ssh --reverse --to`
/// (ADR-0044 decision 22), which ADR-0068 retired. The file stays registered
/// and unedited; this test decodes it into the typed DTO and pins the shape.
#[test]
fn frozen_pair_ssh_reverse_fixture() {
    use qsh_proto::{CliEnvelope, PairSshData};

    let env: CliEnvelope = serde_json::from_value(fixtures::load_cli_v1("pair.ssh.reverse.json"))
        .expect("pair.ssh.reverse.json decodes as an envelope");
    assert!(env.ok);
    let data: PairSshData = serde_json::from_value(env.data.expect("data"))
        .expect("pair.ssh.reverse.json data decodes as PairSshData");
    assert_eq!(data.direction, qsh_proto::PairSshDirection::Reverse);
    assert!(!data.verified);
}

/// `pair ssh` against a remote where the shell cannot find `qsh` (ssh exit
/// 127 before any hello): `REMOTE_ERROR` with a `details.reason`. The fake
/// `ssh` needs no remote at all.
#[test]
fn golden_pair_ssh_remote_qsh_missing_fixture() {
    let mut fake = qsh_testkit::fake_ssh::FakeSsh::new();
    fake.exit(127);
    let client = Sandbox::initialized();
    std::fs::write(
        client.config_dir().join("config.toml"),
        format!("[ssh]\nprogram = '{}'\n", fake.program().display()),
    )
    .expect("write client config");
    let (code, got) = client.json(&["pair", "ssh", "box", "--json"]);
    assert_eq!(code, 255, "{got}");
    assert_eq!(got["error"]["code"], "REMOTE_ERROR", "{got}");
    assert_eq!(
        got["error"]["details"]["reason"], "remote_qsh_missing",
        "{got}"
    );
    check("error.REMOTE_ERROR.remote_qsh_missing.json", got);
}

// ---------------------------------------------------------------------------
// Contract checks over the whole fixture directory
// ---------------------------------------------------------------------------

#[test]
fn every_required_fixture_exists() {
    if skip_while_regenerating() {
        return;
    }
    let present: BTreeSet<String> = fixtures::all_cli_v1()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for required in REQUIRED_FIXTURES {
        assert!(
            present.contains(*required),
            "missing fixture {required} (regenerate with {UPDATE_ENV}=1); have {present:?}"
        );
    }
}

#[test]
fn every_fixture_is_a_wellformed_v1_envelope() {
    if skip_while_regenerating() {
        return;
    }
    let known: BTreeSet<&str> = ErrorCode::KNOWN.iter().map(ErrorCode::as_str).collect();
    for (name, fixture) in fixtures::all_cli_v1() {
        assert_eq!(fixture["schema"], "qsh.cli/v1", "{name}");
        assert!(
            fixture["command"].as_str().is_some_and(|c| !c.is_empty()),
            "{name}: missing command"
        );
        assert!(fixture["request_id"].as_str().is_some(), "{name}");
        let ok = fixture["ok"]
            .as_bool()
            .unwrap_or_else(|| panic!("{name}: ok"));
        let has_data = fixture.get("data").is_some();
        let has_error = fixture.get("error").is_some();
        assert_eq!(
            has_data, ok,
            "{name}: `data` is present iff `ok` (docs/CLI.md §3)"
        );
        assert_eq!(has_error, !ok, "{name}: `error` is present iff `!ok`");
        if let Some(error) = fixture.get("error") {
            let code = error["code"].as_str().unwrap_or_else(|| panic!("{name}"));
            assert!(
                known.contains(code),
                "{name}: {code} is not in ErrorCode::KNOWN — error codes come from the \
                 single enum in qsh-proto, never an ad hoc string"
            );
            assert!(error["message"].as_str().is_some(), "{name}");
            assert!(error["retryable"].as_bool().is_some(), "{name}");
        }
    }
}

/// ADR-0007 (결과 절): the resume token is never a property of any JSON
/// contract type (`qsh-proto` pins the schemas) **and never appears in a
/// fixture** — this is the fixture half. Checked structurally on every
/// object key at any depth, and textually so a token smuggled inside a
/// string value would trip it too.
#[test]
fn no_fixture_carries_a_resume_token() {
    if skip_while_regenerating() {
        return;
    }
    fn keys(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                out.extend(map.keys().cloned());
                map.values().for_each(|c| keys(c, out));
            }
            Value::Array(items) => items.iter().for_each(|c| keys(c, out)),
            _ => {}
        }
    }
    for (name, fixture) in fixtures::all_cli_v1() {
        let mut names = Vec::new();
        keys(&fixture, &mut names);
        assert!(
            !names
                .iter()
                .any(|k| k.contains("resume_token") || k == "token"),
            "{name}: exposes a token field ({names:?}) — ADR-0007"
        );
        let text = serde_json::to_string(&fixture).expect("encode");
        assert!(
            !text.contains("resume_token"),
            "{name}: mentions resume_token"
        );
    }
}

#[test]
fn every_fixture_validates_against_the_envelope_schema() {
    if skip_while_regenerating() {
        return;
    }
    let schema = qsh_proto::schema::cli_v1_envelope_schema().to_value();
    let validator = jsonschema::validator_for(&schema).expect("envelope schema is valid");
    for (name, fixture) in fixtures::all_cli_v1() {
        if !validator.is_valid(&fixture) {
            let errors: Vec<String> = validator
                .iter_errors(&fixture)
                .map(|e| e.to_string())
                .collect();
            panic!("{name} does not match the CliEnvelope schema: {errors:#?}");
        }
    }
}

#[test]
fn every_fixture_payload_validates_against_its_command_schema() {
    if skip_while_regenerating() {
        return;
    }
    for (name, fixture) in fixtures::all_cli_v1() {
        let Some(data) = fixture.get("data") else {
            continue;
        };
        let command = fixture["command"].as_str().expect("command");
        let schema = data_schema(command)
            .unwrap_or_else(|| panic!("{name}: no data schema registered for command {command}"));
        let validator = jsonschema::validator_for(&schema)
            .unwrap_or_else(|e| panic!("{command} data schema is invalid: {e}"));
        if !validator.is_valid(data) {
            let errors: Vec<String> = validator.iter_errors(data).map(|e| e.to_string()).collect();
            panic!("{name}: data does not match the {command} schema: {errors:#?}");
        }
    }
}

/// The JSON Schema of the `data` payload of one command — a thin wrapper
/// over [`qsh_proto::schema::cli_v1_data_schema`], the single source
/// `Ops::schema` (`qsh schema --json`) also reads from
/// (`crates/qsh-proto/src/schema.rs`, M7 plan Step 1 (b) (004ebd2)). Kept as a
/// local `-> Option<Value>` helper only so every call site below stays
/// unchanged.
fn data_schema(command: &str) -> Option<Value> {
    qsh_proto::schema::cli_v1_data_schema(command).map(|s| s.to_value())
}

/// `docs/design/testing.md` L6: every `ErrorCode` variant is either covered
/// by a fixture or explicitly deferred to a named milestone. A code that is
/// in neither list is a code nothing can ever produce.
#[test]
fn every_error_code_is_covered_by_a_fixture_or_explicitly_deferred() {
    if skip_while_regenerating() {
        return;
    }
    let known: BTreeSet<String> = ErrorCode::KNOWN
        .iter()
        .map(|code| code.as_str().to_string())
        .collect();
    let retired: BTreeSet<&str> = RETIRED_PRODUCERS.iter().map(|(name, _)| *name).collect();
    let covered: BTreeSet<String> = fixtures::all_cli_v1()
        .into_iter()
        .filter(|(name, _)| !retired.contains(name.as_str()))
        .filter_map(|(_, fixture)| {
            fixture
                .get("error")
                .and_then(|e| e["code"].as_str().map(str::to_string))
        })
        .collect();
    let deferred: BTreeSet<String> = DEFERRED
        .iter()
        .map(|(code, _)| (*code).to_string())
        .collect();

    let both: Vec<&String> = covered.intersection(&deferred).collect();
    assert!(
        both.is_empty(),
        "these codes now have a fixture and must be removed from DEFERRED: {both:?}"
    );

    let union: BTreeSet<String> = covered.union(&deferred).cloned().collect();
    let unreachable: Vec<&String> = known.difference(&union).collect();
    assert!(
        unreachable.is_empty(),
        "no fixture and no DEFERRED entry for: {unreachable:?}"
    );
    let stale: Vec<&String> = union.difference(&known).collect();
    assert!(
        stale.is_empty(),
        "these are not ErrorCode::KNOWN codes: {stale:?}"
    );
}

/// Guards the two tests above against passing vacuously: a schemars type
/// that generated a permissive `true` schema would validate anything.
#[test]
fn the_generated_schemas_actually_reject_wrong_shapes() {
    let envelope = qsh_proto::schema::cli_v1_envelope_schema().to_value();
    let validator = jsonschema::validator_for(&envelope).expect("envelope schema is valid");
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"schema": 1, "request_id": "r", "command": "c", "ok": true}),
        serde_json::json!({"schema": "qsh.cli/v1", "request_id": "r", "command": "c"}),
        serde_json::json!({
            "schema": "qsh.cli/v1", "request_id": "r", "command": "c", "ok": false,
            "error": {"code": "INTERNAL", "message": "m"}
        }),
    ] {
        assert!(
            !validator.is_valid(&bad),
            "the CliEnvelope schema accepted {bad}"
        );
    }

    let exec = data_schema("exec.run").expect("exec.run schema");
    let validator = jsonschema::validator_for(&exec).expect("exec.run schema is valid");
    for bad in [
        serde_json::json!({}),
        serde_json::json!({
            "stdout_b64": "", "stderr_b64": "", "remote_exit_code": "7",
            "signal": null, "duration_ms": 0
        }),
    ] {
        assert!(
            !validator.is_valid(&bad),
            "the ExecRunData schema accepted {bad}"
        );
    }
}

// ---------------------------------------------------------------------------
// `qsh schema --json` / `qsh capabilities [host]` (M7 plan Step 1 (004ebd2))
// ---------------------------------------------------------------------------

/// `qsh schema --json`'s own output has no checked-in golden fixture in
/// this file (deliberately — see this test's own doc for why), so its
/// contract is pinned structurally instead: the binary's `data` must equal
/// what calling `qsh_proto::schema` directly produces, command by command
/// and for the envelope. That is the actual "one source" claim
/// (`docs/design/testing.md` L6, M7 plan Step 1 (b) (004ebd2)) — not "the two
/// happen to agree today" but "there is only one generator function and
/// this command calls it".
///
/// No golden `schema.json` fixture: unlike every other command in
/// `REQUIRED_FIXTURES`, `schema.get`'s payload is a full registry dump
/// (envelope schema + one schema per known command) that grows every time
/// a later milestone step adds a new op/type — freezing it byte-for-byte
/// under the strict append-only rule (`docs/CLI.md` §10, this file's own
/// module doc) would make the very next plan step that adds an op a
/// forced fixture edit. `capabilities.json` above is the opposite case on
/// purpose: it must stay pinned so an *accidental* surface change is
/// caught (DoD 3's scope-creep tripwire); `schema.get`'s surface is
/// *expected* to grow, so this file proves it structurally instead of by
/// diffing bytes.
#[test]
fn schema_command_output_matches_the_single_source_generator() {
    let sandbox = Sandbox::new();
    let (code, response) = sandbox.json(&["schema", "--json"]);
    assert_eq!(code, 0, "{response}");

    let expected_envelope = qsh_proto::schema::cli_v1_envelope_schema().to_value();
    assert_eq!(response["data"]["envelope"], expected_envelope);

    let commands = response["data"]["commands"]
        .as_object()
        .expect("commands is an object");
    let expected_commands: BTreeSet<&str> = qsh_proto::schema::CLI_V1_SCHEMA_COMMANDS
        .iter()
        .copied()
        .collect();
    let actual_commands: BTreeSet<String> = commands.keys().cloned().collect();
    assert_eq!(
        actual_commands,
        expected_commands.iter().map(|s| s.to_string()).collect(),
        "qsh schema --json's commands map must name exactly \
         qsh_proto::schema::CLI_V1_SCHEMA_COMMANDS"
    );
    for command in qsh_proto::schema::CLI_V1_SCHEMA_COMMANDS {
        let expected = qsh_proto::schema::cli_v1_data_schema(command)
            .expect("registered command has a schema")
            .to_value();
        assert_eq!(
            commands[*command], expected,
            "schema.get's schema for {command} does not match \
             qsh_proto::schema::cli_v1_data_schema({command:?})"
        );
    }
}

/// `qsh capabilities <host>`: no dedicated wire op exists for this
/// (`crates/qsh-core/src/ops/session.rs`'s `Ops::capabilities` own doc) —
/// it dials, negotiates `Hello` exactly like every other value op, and
/// reports the intersection that connection's own handshake settled on.
/// Both peers in `Fleet` run the exact same build, so the negotiated set
/// equals `wire::LOCAL_CAPABILITIES` (a proper subset would also be a
/// valid negotiation outcome against a peer advertising less, but nothing
/// in this harness constructs one, so equality is the correct assertion
/// here).
#[test]
fn capabilities_host_form_reports_the_negotiated_set() {
    let fleet = Fleet::start();
    let (code, response) = fleet.client.json(&["capabilities", HOST_ALIAS, "--json"]);
    assert_eq!(code, 0, "{response}");
    assert_eq!(response["command"], "capabilities.get", "{response}");
    assert_eq!(response["data"]["host"], HOST_ALIAS, "{response}");

    let local: Vec<String> = qsh_proto::wire::LOCAL_CAPABILITIES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let reported: Vec<String> = response["data"]["capabilities"]
        .as_array()
        .expect("capabilities is an array")
        .iter()
        .map(|v| v.as_str().expect("capability is a string").to_string())
        .collect();
    assert_eq!(reported, local, "{response}");
}

#[cfg(unix)]
/// Drop the file actions from every `effective_actions` array. A file action
/// is in the set only once the always-deny gate stops covering it
/// (ADR-0029 결정 19), so a fixture that predates that comparison must not
/// depend on it; `matching_rules[].paths` and `acl check --path` carry the
/// `paths` contract.
fn strip_file_effective_actions(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Array(actions)) = map.get_mut("effective_actions") {
                actions.retain(|a| !a.as_str().is_some_and(|a| a.starts_with("file.")));
            }
            map.values_mut().for_each(strip_file_effective_actions);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_file_effective_actions),
        _ => {}
    }
}

#[cfg(unix)]
/// [`check`] with [`strip_file_effective_actions`] applied to both sides.
fn check_ignoring_file_effective_actions(name: &str, envelope: Value) {
    if updating() {
        let mut actual = fixtures::normalize(envelope);
        strip_file_effective_actions(&mut actual);
        check(name, actual);
        return;
    }
    let mut actual = fixtures::normalize(envelope);
    let mut expected = fixtures::load_cli_v1(name);
    strip_file_effective_actions(&mut actual);
    strip_file_effective_actions(&mut expected);
    assert_eq!(
        pretty(&actual),
        pretty(&expected),
        "fixture {name} no longer matches the binary's output (file effective actions ignored).\n\
         Fixtures are append-only: if this is an intentional contract change \
         it needs a new /v2 (docs/CLI.md §10)."
    );
}

/// `acl.toml` row `paths` (ADR-0029 결정 4·19, `docs/CLI.md` §6.15·§6.19).
/// Unix-only: path shaping and normalization are, and the `paths` notation
/// is host-specific. The `acl check --path /` request is covered by no row,
/// so its `deny` holds before and after the always-deny gate stops covering
/// `file.read`; the `acl show` golden ignores the file actions in
/// `effective_actions` for the same reason. A Windows host spells the same
/// rows with drive paths; `acl_check_path.rs` checks those decisions on
/// Windows.
#[cfg(unix)]
#[test]
fn golden_acl_paths_fixtures() {
    let sandbox = Sandbox::new();
    std::fs::write(
        sandbox.config_dir().join("acl.toml"),
        "[[acl]]\nprincipal = \"device:laptop\"\nallow = [\"file.read\"]\n\
         paths = [\"/srv/share\", \"/var/log\"]\n\n\
         [[acl]]\nprincipal = \"device:laptop\"\nallow = [\"file.write\"]\n\n\
         [[acl]]\nprincipal = \"device:laptop\"\nallow = [\"exec.run\"]\n",
    )
    .expect("write acl.toml fixture policy");

    let (code, checked) = sandbox.json(&[
        "acl",
        "check",
        "--principal",
        "device:laptop",
        "--action",
        "file.read",
        "--path",
        "/",
        "--json",
    ]);
    assert_eq!(code, 0, "{checked}");
    assert_eq!(checked["data"]["decision"], "deny", "{checked}");
    assert_eq!(checked["data"]["path"], "/", "{checked}");
    assert_eq!(checked["data"]["canonical_path"], "/", "{checked}");
    check("acl.check.path.json", checked);

    let (code, shown) = sandbox.json(&["acl", "show", "--principal", "device:laptop", "--json"]);
    assert_eq!(code, 0, "{shown}");
    let rules = &shown["data"]["matching_rules"];
    assert_eq!(
        rules[0]["paths"],
        serde_json::json!(["/srv/share", "/var/log"]),
        "{shown}"
    );
    assert!(rules[0].get("file_paths_missing").is_none(), "{shown}");
    assert!(rules[1].get("paths").is_none(), "{shown}");
    assert_eq!(rules[1]["file_paths_missing"], true, "{shown}");
    assert!(rules[2].get("paths").is_none(), "{shown}");
    assert!(rules[2].get("file_paths_missing").is_none(), "{shown}");
    check_ignoring_file_effective_actions("acl.show.with_paths.json", shown);
}

// ---------------------------------------------------------------------------
// qsh cp (docs/CLI.md §6.21)
// ---------------------------------------------------------------------------

/// Where the `qsh.event/v1` line fixtures live. They are not `qsh.cli/v1`
/// envelopes, so `fixtures::all_cli_v1` and its envelope checks never see
/// them (`cli-v1` had no event fixture before `file.entry`).
fn event_fixture_path(name: &str) -> PathBuf {
    fixtures::cli_v1_dir()
        .parent()
        .expect("fixtures dir")
        .join("event-v1")
        .join(name)
}

/// Replace the transfer's scratch directory with a fixed token, so the paths
/// in `entries` and `failures` are stable across runs, and mask each entry's
/// `mode`, which follows the runner's umask when `--preserve` is absent.
#[cfg(unix)]
fn mask_work_dir(value: &Value, work: &std::path::Path) -> Value {
    fn mask_mode(v: &mut Value) {
        match v {
            Value::Object(map) => {
                if let Some(mode) = map.get_mut("mode") {
                    *mode = Value::from(0);
                }
                map.values_mut().for_each(mask_mode);
            }
            Value::Array(items) => items.iter_mut().for_each(mask_mode),
            _ => {}
        }
    }
    let text = serde_json::to_string(value).expect("encode");
    let text = text.replace(&work.display().to_string(), "<work>");
    let mut masked: Value = serde_json::from_str(&text).expect("decode");
    mask_mode(&mut masked);
    masked
}

/// `qsh cp` goldens: a put and a get of one file, the partial-failure
/// envelope, and the `file.entry` event line of `--jsonl`. The host pins the
/// client with the `full` role, so no `acl.toml` is involved. Unix only: the
/// fixtures hold unix path spelling, mode bits and a symlink in the copied
/// tree; the same operations on a Windows host are `route_cases::cp_round_trip`
/// and `cp_refuses_state_paths_and_reparse_points` in `windows_forward_e2e`
/// and `windows_reverse_e2e`.
#[cfg(unix)]
#[test]
fn golden_cp_fixtures() {
    let host = Sandbox::initialized();
    let client = Sandbox::initialized();
    host.trust_add_with_role(CLIENT_ALIAS, None, &client.fingerprint(), "full");
    let serve = ServeGuard::start(&host);
    client.trust_add(HOST_ALIAS, Some(serve.addr()), &host.fingerprint());
    let work = tempfile::tempdir().expect("work dir");
    let work_path = std::fs::canonicalize(work.path()).expect("canonical work dir");
    let local = work_path.join("local.txt");
    std::fs::write(&local, b"hello from the client\n").expect("write local source");
    let remote_dir = work_path.join("remote");
    std::fs::create_dir(&remote_dir).expect("remote dir");
    let remote_file = format!("{HOST_ALIAS}:{}", remote_dir.join("hello.txt").display());

    // put
    let (code, put) = client.json(&["cp", "--json", local.to_str().unwrap(), &remote_file]);
    assert_eq!(code, 0, "{put}");
    assert_eq!(put["data"]["direction"], "put", "{put}");
    check("file.copy.put.json", mask_work_dir(&put, &work_path));

    // get
    let back = work_path.join("back.txt");
    let (code, get) = client.json(&["cp", "--json", &remote_file, back.to_str().unwrap()]);
    assert_eq!(code, 0, "{get}");
    assert_eq!(get["data"]["direction"], "get", "{get}");
    assert_eq!(
        std::fs::read(&back).expect("downloaded copy"),
        b"hello from the client\n"
    );
    check("file.copy.get.json", mask_work_dir(&get, &work_path));

    // partial failure: a missing second source, the first still copied
    let missing = work_path.join("missing.txt");
    let (code, partial) = client.json(&[
        "cp",
        "--json",
        local.to_str().unwrap(),
        missing.to_str().unwrap(),
        &format!("{HOST_ALIAS}:{}", remote_dir.display()),
    ]);
    assert_eq!(code, 255, "{partial}");
    assert_eq!(partial["error"]["details"]["copied"], 1, "{partial}");
    assert_eq!(partial["error"]["details"]["failed"], 1, "{partial}");
    check(
        "error.file.copy.partial.json",
        mask_work_dir(&partial, &work_path),
    );

    // A recursive put: a directory made, a nested one, a file in each, and a
    // symlink inside the tree that is skipped. The files finish in parallel,
    // so the entries are sorted by path to make the golden deterministic.
    let tree = work_path.join("tree");
    std::fs::create_dir_all(tree.join("sub")).expect("tree dirs");
    std::fs::write(tree.join("a.txt"), b"alpha\n").expect("tree file");
    std::fs::write(tree.join("sub/b.txt"), b"beta\n").expect("tree file");
    std::os::unix::fs::symlink("a.txt", tree.join("link")).expect("tree symlink");
    let (code, copied) = client.json(&[
        "cp",
        "--json",
        "-r",
        tree.to_str().unwrap(),
        &format!("{HOST_ALIAS}:{}", work_path.join("tree-copy").display()),
    ]);
    assert_eq!(code, 0, "{copied}");
    assert_eq!(copied["data"]["files"], 2, "{copied}");
    assert_eq!(copied["data"]["directories"], 2, "{copied}");
    assert_eq!(copied["data"]["skipped"], 1, "{copied}");
    let mut masked = mask_work_dir(&copied, &work_path);
    if let Some(entries) = masked["data"]["entries"].as_array_mut() {
        entries.sort_by_key(|e| e["remote_path"].as_str().unwrap_or_default().to_string());
    }
    check("file.copy.tree.json", masked);

    // The `file.entry` event line (--jsonl): the first stdout line.
    let output = client.qsh(&["cp", "--jsonl", local.to_str().unwrap(), &remote_file]);
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let first = stdout.lines().next().expect("a file.entry line");
    let event: Value = serde_json::from_str(first).expect("event line is JSON");
    assert_eq!(event["type"], "file.entry", "{event}");
    assert_eq!(event["schema"], "qsh.event/v1", "{event}");
    let actual = fixtures::normalize(mask_work_dir(&event, &work_path));
    let path = event_fixture_path("event.file.entry.json");
    if updating() {
        std::fs::create_dir_all(path.parent().unwrap()).expect("create event fixture dir");
        let mut text = serde_json::to_string_pretty(&actual).expect("encode fixture");
        text.push('\n');
        std::fs::write(&path, text).expect("write event fixture");
        eprintln!("regenerated {}", path.display());
    } else {
        let expected: Value = serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("reading {}: {e}", path.display())),
        )
        .expect("event fixture is JSON");
        assert_eq!(pretty(&actual), pretty(&expected), "event.file.entry.json");
    }
}

/// The `file.entry` event fixture is a contract anchor of its own: it must
/// decode into [`qsh_proto::FileEntryEvent`] and encode back to the same
/// object, so a renamed or retyped field fails here even though the golden
/// test that regenerates it is unix-only and masks `mode`. `all_cli_v1` never
/// sees it (it is not an envelope), so this is the only check that covers it
/// on every platform.
#[test]
fn file_entry_event_fixture_round_trips_through_the_proto_type() {
    if skip_while_regenerating() {
        return;
    }
    let path = event_fixture_path("event.file.entry.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let fixture: Value = serde_json::from_str(&text).expect("event fixture is JSON");
    let event: qsh_proto::FileEntryEvent =
        serde_json::from_value(fixture.clone()).expect("fixture decodes as a FileEntryEvent");
    assert_eq!(event.schema, qsh_proto::event::EVENT_SCHEMA);
    assert_eq!(event.event_type, qsh_proto::event::FILE_ENTRY_EVENT_TYPE);
    let again = serde_json::to_value(&event).expect("encode");
    assert_eq!(pretty(&again), pretty(&fixture), "event.file.entry.json");
}

/// `qsh doctor <host>` against a peer that has `screen.v1` and the DATAGRAM
/// path but not `screen-echo.v1` (ADR-0053 decision 11): the one new `info`
/// finding, with the production constant's wording.
#[test]
fn golden_doctor_screen_echo_fixture() {
    use qsh_core::doctor::SCREEN_ECHO_UNSUPPORTED;
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope, DoctorData, DoctorFinding, DoctorTransport};

    let data = DoctorData {
        overall: "ok".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: SCREEN_ECHO_UNSUPPORTED.code.to_string(),
            status: "info".to_string(),
            detail: format!("{} (peer: host)", SCREEN_ECHO_UNSUPPORTED.message),
            remedy: Some(SCREEN_ECHO_UNSUPPORTED.remedy.to_string()),
        }],
        transport: Some(DoctorTransport {
            rtt_ms: 92.4,
            rtt_var_ms: 6.1,
            min_rtt_ms: 88.0,
            loss_pct: 0.0,
            max_datagram_bytes: Some(1200),
            screen_sync: "datagram".to_string(),
            frame_interval_ms: 20,
            bulk_yield: "off".to_string(),
            prediction: "display".to_string(),
            keep_alive_ms: 15_000,
            nested: false,
            reasons: vec!["rtt_high".to_string()],
        }),
        punch: None,
    };
    assert!(
        qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&data.findings[0].code.as_str()),
        "{}",
        data.findings[0].code
    );
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(&data).expect("encode data")),
        error: None,
    };
    check(
        "doctor_screen_echo.json",
        serde_json::to_value(&envelope).expect("encode envelope"),
    );
}

/// `qsh doctor <host>` against a host with no direct path whose punch through
/// a rendezvous peer stood (ADR-0054 decision 20): `punch_succeeded` and the
/// `punch` object. The findings are the production constants'; the object is
/// built with what a punch over a home NAT would report. No address anywhere.
#[test]
fn golden_doctor_punch_fixture() {
    use qsh_core::doctor::PUNCH_SUCCEEDED;
    use qsh_proto::{DoctorData, DoctorFinding, DoctorPunch};

    let data = DoctorData {
        overall: "ok".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: PUNCH_SUCCEEDED.code.to_string(),
            status: "info".to_string(),
            detail: format!(
                "{} (host: laptop, rendezvous: hub, candidate: reflexive, family: ipv4)",
                PUNCH_SUCCEEDED.message
            ),
            remedy: Some(PUNCH_SUCCEEDED.remedy.to_string()),
        }],
        transport: None,
        punch: Some(DoctorPunch {
            rendezvous: Some("hub".to_string()),
            outcome: "succeeded".to_string(),
            reason: None,
            candidate_kind: Some("reflexive".to_string()),
            family: Some("ipv4".to_string()),
            elapsed_ms: Some(412),
        }),
    };
    check("doctor_punch.json", doctor_envelope(&data));
}

/// The failing side of the same: `punch_failed` (`warn`) with the closed
/// reason, and the object without a candidate.
#[test]
fn golden_doctor_punch_failed_fixture() {
    use qsh_core::doctor::PUNCH_FAILED;
    use qsh_proto::{DoctorData, DoctorFinding, DoctorPunch};

    let data = DoctorData {
        overall: "warn".to_string(),
        mode: None,
        mode_basis: None,
        findings: vec![DoctorFinding {
            code: PUNCH_FAILED.code.to_string(),
            status: "warn".to_string(),
            detail: format!(
                "{} (host: laptop, rendezvous: hub, reason: timeout)",
                PUNCH_FAILED.message
            ),
            remedy: Some(PUNCH_FAILED.remedy.to_string()),
        }],
        transport: None,
        punch: Some(DoctorPunch {
            rendezvous: Some("hub".to_string()),
            outcome: "failed".to_string(),
            reason: Some("timeout".to_string()),
            candidate_kind: None,
            family: None,
            elapsed_ms: Some(8003),
        }),
    };
    check("doctor_punch_failed.json", doctor_envelope(&data));
}

/// The `doctor.run` envelope the binary builds around `data`, after checking
/// every code in it is a frozen one.
fn doctor_envelope(data: &qsh_proto::DoctorData) -> Value {
    use qsh_proto::{CLI_SCHEMA_V1, CliEnvelope};

    for f in &data.findings {
        assert!(
            qsh_core::doctor::EXPECTED_DOCTOR_CODES.contains(&f.code.as_str()),
            "{}",
            f.code
        );
    }
    let envelope = CliEnvelope {
        schema: CLI_SCHEMA_V1.to_string(),
        request_id: "01K0EXAMPLE".to_string(),
        command: "doctor.run".to_string(),
        ok: true,
        data: Some(serde_json::to_value(data).expect("encode data")),
        error: None,
    };
    serde_json::to_value(&envelope).expect("encode envelope")
}
