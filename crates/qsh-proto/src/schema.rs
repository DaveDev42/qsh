//! The single source of the JSON Schemas `crates/qsh-cli/tests/it/fixtures.rs`
//! validates every golden fixture against and `qsh schema --json` serves
//! (`docs/design/testing.md` L6, `docs/CLI.md` §10, §6.10). One function
//! each side calls, so the fixture validator and the CLI surface cannot
//! independently drift the way two hand-maintained tables would
//! (M7 plan Step 1 (b) (004ebd2)).

use schemars::{Schema, schema_for};

use crate::types::{
    AclCheckData, AclShowData, AuditQueryData, CapabilitiesData, CertInitData, CertIssueData,
    CliEnvelope, ConfigGetData, ConfigListData, ConfigSetData, ConfigUnsetData, DoctorData,
    DynamicTunnel, ExecRunData, FileCopyData, Host, HostListData, IdentityExportData,
    IdentityInitData, IdentityMoveKeyData, PairSshData, SchemaData, ServiceInstallData,
    ServiceStatusData, ServiceUninstallData, Session, SessionCloseData, SessionListData,
    SessionOpenData, SessionReadData, SessionResizeData, SessionWriteData, SetupRunData,
    TrustAcceptData, TrustAddCaData, TrustAddData, TrustGrantData, TrustInviteData, TrustListData,
    TrustRemoveData, TrustRenameData, TrustSetIrohData, TrustSetJumpData, TrustSetRendezvousData,
    TrustSetRoleData, TrustSshPreviewData, TunnelCloseData, TunnelListData, TunnelOpenData,
    TunnelOpenMany, VersionData,
};

/// Every `docs/CLI.md` §2.4 dotted command name [`cli_v1_data_schema`] has
/// a schema for, sorted. Not just [`cli_v1_data_schema`]'s `match` arms —
/// callers that need to *enumerate* the registered set (`Ops::schema`,
/// `fixtures.rs`'s own coverage tests) read this instead of guessing at it
/// from the match.
pub const CLI_V1_SCHEMA_COMMANDS: &[&str] = &[
    "acl.check",
    "acl.show",
    "audit.query",
    "capabilities.get",
    "cert.init",
    "cert.issue",
    "config.get",
    "config.list",
    "config.set",
    "config.unset",
    "doctor.run",
    "exec.run",
    "file.copy",
    "host.get",
    "host.list",
    "identity.export",
    "identity.init",
    "identity.move_key",
    "pair.ssh",
    "schema.get",
    "service.install",
    "service.status",
    "service.uninstall",
    "session.close",
    "session.get",
    "session.list",
    "session.open",
    "session.read",
    "session.resize",
    "session.write",
    "setup.run",
    "trust.accept",
    "trust.add",
    "trust.add_ca",
    "trust.allow",
    "trust.deny",
    "trust.invite",
    "trust.list",
    "trust.remove",
    "trust.rename",
    "trust.set_iroh",
    "trust.set_jump",
    "trust.set_rendezvous",
    "trust.set_role",
    "trust.ssh_preview",
    "tunnel.close",
    "tunnel.dynamic",
    "tunnel.list",
    "tunnel.open",
    "tunnel.open_many",
    "version.get",
];

/// The JSON Schema (schemars, draft 2020-12) of one command's `data`
/// payload, or `None` if `command` has none registered — mirror
/// [`CLI_V1_SCHEMA_COMMANDS`] when adding an arm here; a mismatch between
/// the two is a bug in this module, not in a caller.
///
/// Pure: `schema_for!` is a pure function of the type (schemars' own derive
/// determinism), so two calls for the same `command` always produce the
/// same value — this is what lets `qsh schema --json`'s output and
/// `fixtures.rs`'s validator be proven identical by construction rather
/// than by copying bytes around.
pub fn cli_v1_data_schema(command: &str) -> Option<Schema> {
    Some(match command {
        "acl.check" => schema_for!(AclCheckData),
        "acl.show" => schema_for!(AclShowData),
        "audit.query" => schema_for!(AuditQueryData),
        "capabilities.get" => schema_for!(CapabilitiesData),
        "cert.init" => schema_for!(CertInitData),
        "cert.issue" => schema_for!(CertIssueData),
        "config.get" => schema_for!(ConfigGetData),
        "config.list" => schema_for!(ConfigListData),
        "config.set" => schema_for!(ConfigSetData),
        "config.unset" => schema_for!(ConfigUnsetData),
        "doctor.run" => schema_for!(DoctorData),
        "exec.run" => schema_for!(ExecRunData),
        "file.copy" => schema_for!(FileCopyData),
        "host.get" => schema_for!(Host),
        "host.list" => schema_for!(HostListData),
        "identity.export" => schema_for!(IdentityExportData),
        "identity.init" => schema_for!(IdentityInitData),
        "identity.move_key" => schema_for!(IdentityMoveKeyData),
        "pair.ssh" => schema_for!(PairSshData),
        "schema.get" => schema_for!(SchemaData),
        "service.install" => schema_for!(ServiceInstallData),
        "service.status" => schema_for!(ServiceStatusData),
        "service.uninstall" => schema_for!(ServiceUninstallData),
        "session.close" => schema_for!(SessionCloseData),
        "session.get" => schema_for!(Session),
        "session.list" => schema_for!(SessionListData),
        "session.open" => schema_for!(SessionOpenData),
        "session.read" => schema_for!(SessionReadData),
        "session.resize" => schema_for!(SessionResizeData),
        "session.write" => schema_for!(SessionWriteData),
        "setup.run" => schema_for!(SetupRunData),
        "trust.accept" => schema_for!(TrustAcceptData),
        "trust.add" => schema_for!(TrustAddData),
        "trust.add_ca" => schema_for!(TrustAddCaData),
        "trust.allow" => schema_for!(TrustGrantData),
        "trust.deny" => schema_for!(TrustGrantData),
        "trust.invite" => schema_for!(TrustInviteData),
        "trust.list" => schema_for!(TrustListData),
        "trust.remove" => schema_for!(TrustRemoveData),
        "trust.rename" => schema_for!(TrustRenameData),
        "trust.set_iroh" => schema_for!(TrustSetIrohData),
        "trust.set_jump" => schema_for!(TrustSetJumpData),
        "trust.set_rendezvous" => schema_for!(TrustSetRendezvousData),
        "trust.set_role" => schema_for!(TrustSetRoleData),
        "trust.ssh_preview" => schema_for!(TrustSshPreviewData),
        "tunnel.close" => schema_for!(TunnelCloseData),
        "tunnel.dynamic" => schema_for!(DynamicTunnel),
        "tunnel.list" => schema_for!(TunnelListData),
        "tunnel.open" => schema_for!(TunnelOpenData),
        "tunnel.open_many" => schema_for!(TunnelOpenMany),
        "version.get" => schema_for!(VersionData),
        _ => return None,
    })
}

/// The JSON Schema of the `qsh.cli/v1` envelope itself ([`CliEnvelope`]).
pub fn cli_v1_envelope_schema() -> Schema {
    schema_for!(CliEnvelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registered_command_has_a_schema() {
        for command in CLI_V1_SCHEMA_COMMANDS {
            assert!(
                cli_v1_data_schema(command).is_some(),
                "{command} is in CLI_V1_SCHEMA_COMMANDS but cli_v1_data_schema has no arm for it"
            );
        }
    }

    #[test]
    fn cli_v1_schema_commands_is_sorted_and_deduplicated() {
        let mut sorted = CLI_V1_SCHEMA_COMMANDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted, CLI_V1_SCHEMA_COMMANDS,
            "CLI_V1_SCHEMA_COMMANDS must be sorted with no duplicates"
        );
    }

    #[test]
    fn unknown_command_has_no_schema() {
        assert!(cli_v1_data_schema("nonexistent.op").is_none());
    }

    #[test]
    fn schema_generation_is_deterministic() {
        let a = cli_v1_data_schema("version.get").unwrap().to_value();
        let b = cli_v1_data_schema("version.get").unwrap().to_value();
        assert_eq!(a, b);
        assert_eq!(
            cli_v1_envelope_schema().to_value(),
            cli_v1_envelope_schema().to_value()
        );
    }
}
