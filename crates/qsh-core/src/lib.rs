//! `qsh-core`: all business logic, exposed as a typed operation layer.
//!
//! [`ops::Ops`] is the single API every frontend (`qsh-cli`'s human/JSON
//! renderers, and any long-running external process — e.g. an agent tool —
//! integrating over `qsh.cli/v1`) calls through — see
//! `docs/CLI.md` §11. Renderers and adapters contain zero auth, ACL or
//! session logic; if something has to be reimplemented in a frontend to
//! work, it belongs here instead.
//!
//! - [`config`]: config/state path resolution and `config.toml`.
//! - [`identity`]: device keypair, certificate and the 3-mode key store.
//! - [`ca`]: the private CA root and device-leaf issuance (`qsh cert`,
//!   `docs/adr/0008-private-ca-cert-issuance.md`).
//! - [`trust`]: `trust.toml` — pinned peers, private CA roots, and the
//!   [`qsh_transport::TrustEvaluator`] the verifier is driven by.
//! - [`hosts`]: `hosts.toml` — the host profile address book layered over
//!   `trust`'s pinned peers (M7 plan Step 3 (004ebd2)). Never a trust source.
//! - [`mod@file`]: remote file operations; today only the shared path judgement
//!   [`file::guard`] (`docs/adr/0029-file-copy.md`).
//! - [`ssh_bootstrap`]: the ssh child, `ssh -G` and argument building behind
//!   `qsh pair ssh` (`docs/adr/0044-ssh-bootstrap.md`).
//! - [`ops`]: the typed operation façade.

/// A host-absolute test path: `C:`-prefixed on Windows, where a bare `/srv`
/// is not absolute and pin-grant `paths` are validated against the host style.
#[cfg(all(test, windows))]
macro_rules! abs_path {
    ($p:literal) => {
        concat!("C:", $p)
    };
}
#[cfg(all(test, not(windows)))]
macro_rules! abs_path {
    ($p:literal) => {
        $p
    };
}

pub mod acl;
pub mod adapt;
pub mod admission;
pub mod agent;
pub mod audit;
pub mod broker;
pub mod ca;
pub mod client;
pub mod client_path;
pub mod config;
pub mod config_edit;
pub mod datagram;
pub mod doctor;
pub mod exec;
pub mod file;
pub(crate) mod fsutil;
pub mod handshake;
pub mod hosts;
pub mod identity;
pub mod input_times;
pub mod iroh_serve;
pub mod iroh_settings;
pub mod jump;
pub mod lifecycle;
pub mod localctl;
pub mod ops;
pub mod pairing;
pub mod prompts;
pub mod pty;
pub mod punch;
pub mod quota;
pub mod reconnect;
pub mod reset_key;
pub mod resume;
pub mod retired;
pub mod route_memory;
pub mod screen;
pub mod serve;
pub mod server;
pub mod session_stream;
pub mod setup;
pub mod shell;
pub mod ssh_bootstrap;
pub mod telemetry;
pub mod trust;
pub mod tunnel;
#[cfg(windows)]
pub(crate) mod winproc;

pub use client::linkstatus::LinkStatus;
pub use client::pathwatch::PathWatchConfig;
pub use config::{AgentForwardMode, Config, Paths, SshBootstrapMode, SshConfig, now_rfc3339};
pub use doctor::{CONTROLLER_UNREACHABLE, Diagnostic, DiagnosticId};
pub use hosts::{HostEntry, HostsFile};
pub use identity::{Identity, KeyStore, KeyStoreError, LoadedIdentity};
pub use ops::service::{
    CommandRunner, DOC_EXAMPLE_CONTROLLER, DOC_EXAMPLE_EXE_LINUX, DOC_EXAMPLE_EXE_MACOS,
    DOC_EXAMPLE_EXE_WINDOWS, DOC_EXAMPLE_HOME_MACOS, DOC_EXAMPLE_USER_SID,
    INTERACTIVE_CALL_DEADLINE, MANAGER_CALL_DEADLINE, MANAGER_STDERR_CAP, ManagerClock,
    ManagerOutput, ManagerRunner, RunError, SERVICE_RUN_MODES, SERVICE_UNSUPPORTED_PLATFORM,
    ServiceInstallOptions, SystemManagerClock, TaskDefinitionReader, TaskLogonType, TaskStateQuery,
    UnreadableTaskScheduler, encode_task_file, launchd_bootout_argv, launchd_bootstrap_argv,
    launchd_print_argv, launchd_print_system_argv, launchdaemon_install_argvs,
    launchdaemon_remove_argvs, loginctl_disable_linger_argv, loginctl_enable_linger_argv,
    netsh_firewall_add_argv, netsh_firewall_delete_argv, render_launchd_plist,
    render_launchdaemon_plist, render_systemd_unit, render_windows_always_on_task,
    render_windows_task, schtasks_create_always_on_argv, schtasks_create_argv,
    schtasks_delete_argv, schtasks_end_argv, schtasks_query_argv, schtasks_run_argv,
    systemd_daemon_reload_argv, systemd_disable_now_argv, systemd_enable_now_argv,
    systemd_is_active_argv, windows_elevation_probe_argv,
};
pub use ops::{
    AclCheckOp, AclShowOp, AttachHandle, AuditQueryOp, AutoBootstrap, AutoBootstrapReport,
    CancelToken, CapabilitiesOp, CertInitOp, CertIssueOp, ConfigGetOp, ConfigListOp, ConfigSetOp,
    ConfigUnsetOp, DetachFlush, DoctorHostState, DoctorOp, DoctorThreshold, ExecCommand, ExecRunOp,
    ExecRunOutput, ExecStdin, FILE_COPY_PARALLEL, FileCopyError, FileCopyObserver, FileCopyOp,
    FileProgress, HostGetOp, HostListOp, HostRoute, INVITE_CODE_PROMPT, INVITE_CODE_STDIN_MAX,
    IdentityExportOp, IdentityInitOp, IdentityMoveKeyOp, InteractiveOptions, InviteCodeSource,
    MAX_FORWARDS_PER_CALL, OpError, Operation, Ops, PairSshEnv, PairSshOp, PairSshOutput, Predict,
    RecoveryConfig, SchemaOp, ScreenAttach, ScreenSync, ServiceInstallOp, ServiceStatusOp,
    ServiceUninstallOp, SessionAttachOp, SessionAttachStream, SessionCloseOp, SessionFilter,
    SessionGetOp, SessionListOp, SessionOpenOp, SessionReadOp, SessionReadOutput, SessionReader,
    SessionResizeOp, SessionWriteOp, SetupRunOp, SilentObserver, SshRevival, StatusLine,
    TrustAcceptOp, TrustAddCaOp, TrustAddOp, TrustAllowOp, TrustDenyOp, TrustInviteOp, TrustListOp,
    TrustRemoveOp, TrustRenameOp, TrustSetIrohOp, TrustSetJumpOp, TrustSetRendezvousOp,
    TrustSetRoleOp, TrustSshPreviewOp, TunnelCloseOp, TunnelDynamicOp, TunnelHold, TunnelListOp,
    TunnelManyHold, TunnelOpenManyOp, TunnelOpenOp, VersionOp, cert_file_fingerprint_conflict,
    dynamic_open_req_from_spec, forward_open_req_from_spec, meets_threshold, normalize_invite_code,
    parse_dynamic_forwards, parse_local_forwards, parse_remote_forwards, read_cert_file_arg,
    resolve_invite_code_source, unconfigured_host_name,
};
pub use setup::SetupEnv;
pub use trust::{SharedTrustStore, TrustStore};

// Certificate-derived identity types belong to the transport layer, but they
// are part of `Ops`' public surface (fingerprints, principals), so frontends
// can name them without depending on `qsh-transport` themselves
// (`docs/design/architecture.md` §1 dependency matrix).
pub use qsh_transport::{Fingerprint, Principal};
