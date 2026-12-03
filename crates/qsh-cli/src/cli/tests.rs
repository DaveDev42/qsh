use super::*;
use clap::CommandFactory as _;

#[test]
fn cli_definition_is_valid() {
    Cli::command().debug_assert();
}

/// `qsh schema` takes no arguments; `qsh capabilities [host]` takes an
/// optional positional (`docs/CLI.md` §6.10) — same shape as
/// `qsh sessions [host]`.
#[test]
fn schema_and_capabilities_parse_per_cli_md() {
    assert!(matches!(
        Cli::try_parse_from(["qsh", "schema"]).unwrap().command,
        Some(Command::Schema)
    ));
    assert!(Cli::try_parse_from(["qsh", "schema", "extra"]).is_err());

    assert!(matches!(
        Cli::try_parse_from(["qsh", "capabilities"])
            .unwrap()
            .command,
        Some(Command::Capabilities { host: None })
    ));
    let cli = Cli::try_parse_from(["qsh", "capabilities", "personal-mac"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(Command::Capabilities { host: Some(ref h) }) if h == "personal-mac"
    ));
}

#[test]
fn key_store_flag_parses_and_rejects_unknown_modes() {
    let cli = Cli::try_parse_from(["qsh", "init", "--key-store", "file"]).unwrap();
    match cli.command.unwrap() {
        Command::Init { key_store, .. } => assert_eq!(key_store, Some(KeyStoreMode::File)),
        other => panic!("expected init, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "init", "--key-store", "keychain"]).is_err());
}

/// `-L` is repeatable, scoped to the interactive form, and left
/// **unparsed** by clap so a malformed spec is an `INVALID_ARGUMENT`
/// operation error (exit 255) rather than a clap usage error (exit 2)
/// — `docs/CLI.md` §6.9, and this flag's own doc.
#[test]
fn local_forward_is_repeatable_and_scoped_to_the_interactive_form() {
    let cli = Cli::try_parse_from([
        "qsh",
        "dave@box",
        "-L",
        "8080:localhost:3000",
        "-L",
        "127.0.0.1:9090:db.internal:5432",
    ])
    .unwrap();
    assert!(cli.command.is_none());
    assert_eq!(
        cli.interactive.local_forward,
        vec![
            "8080:localhost:3000".to_string(),
            "127.0.0.1:9090:db.internal:5432".to_string(),
        ]
    );

    // Garbage is accepted by clap and refused later, with a code.
    assert_eq!(
        Cli::try_parse_from(["qsh", "box", "-L", "nonsense"])
            .unwrap()
            .interactive
            .local_forward,
        vec!["nonsense".to_string()]
    );
    // …but only on the form that has a target: `-L` is not a global
    // flag, and `qsh attach` takes none (`docs/CLI.md` §7).
    assert!(Cli::try_parse_from(["qsh", "-L", "8080:localhost:3000"]).is_err());
    assert!(
        Cli::try_parse_from(["qsh", "attach", "box/01K0", "-L", "8080:localhost:3000"]).is_err()
    );
    assert!(Cli::try_parse_from(["qsh", "hosts", "-L", "8080:localhost:3000"]).is_err());
}

/// `-R` is `-L`'s twin: repeatable, scoped to the interactive form,
/// unparsed by clap for the same reason (`docs/CLI.md` §6.9), and free
/// to coexist with `-L` on the same invocation — `docs/CLI.md` §6.9
/// treats them as companion flags of the interactive form, not mutually
/// exclusive.
#[test]
fn remote_forward_is_repeatable_scoped_to_the_interactive_form_and_coexists_with_local() {
    let cli = Cli::try_parse_from([
        "qsh",
        "dave@box",
        "-R",
        "9000:127.0.0.1:22",
        "-L",
        "8080:localhost:3000",
        "-R",
        "127.0.0.1:9001:127.0.0.1:23",
    ])
    .unwrap();
    assert_eq!(
        cli.interactive.remote_forward,
        vec![
            "9000:127.0.0.1:22".to_string(),
            "127.0.0.1:9001:127.0.0.1:23".to_string(),
        ]
    );
    assert_eq!(
        cli.interactive.local_forward,
        vec!["8080:localhost:3000".to_string()]
    );

    assert!(Cli::try_parse_from(["qsh", "-R", "9000:127.0.0.1:22"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "attach", "box/01K0", "-R", "9000:127.0.0.1:22"]).is_err());
}

/// The specs of a `tunnel open` flag, as typed.
fn specs(values: &[ForwardArg]) -> Vec<&str> {
    values.iter().map(|v| v.spec.as_str()).collect()
}

/// `qsh tunnel open` takes a bare host and at least one of
/// `--local`/`-L`, `--remote`/`-R`, or `--dynamic`/`-D` (`docs/CLI.md`
/// §6.9, ADR-0070) — none is a clap usage error (exit 2), because a
/// tunnel with no forward is nothing. The three flags repeat and mix.
#[test]
fn tunnel_open_takes_a_bare_host_and_exactly_one_of_local_or_remote() {
    let cli = Cli::try_parse_from([
        "qsh",
        "tunnel",
        "open",
        "box",
        "--local",
        "8080:localhost:3000",
    ])
    .unwrap();
    match cli.command.unwrap() {
        Command::Tunnel(TunnelCmd::Open(args)) => {
            assert_eq!(args.host, "box");
            assert_eq!(specs(&args.local), ["8080:localhost:3000"]);
            assert!(args.remote.is_empty());
        }
        other => panic!("expected tunnel open, got {other:?}"),
    }
    // `-L` is the short form of the same flag.
    let cli =
        Cli::try_parse_from(["qsh", "tunnel", "open", "box", "-L", "1:h:2", "--json"]).unwrap();
    assert!(cli.wants_json());

    let cli = Cli::try_parse_from([
        "qsh",
        "tunnel",
        "open",
        "box",
        "--remote",
        "9000:127.0.0.1:22",
    ])
    .unwrap();
    match cli.command.unwrap() {
        Command::Tunnel(TunnelCmd::Open(args)) => {
            assert!(args.local.is_empty());
            assert_eq!(specs(&args.remote), ["9000:127.0.0.1:22"]);
        }
        other => panic!("expected tunnel open, got {other:?}"),
    }
    // `-R` is the short form of the same flag.
    assert!(Cli::try_parse_from(["qsh", "tunnel", "open", "box", "-R", "1:h:2"]).is_ok());

    assert!(Cli::try_parse_from(["qsh", "tunnel", "open", "box"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "tunnel", "open", "-L", "1:h:2"]).is_err());
    // `-D` is a third mode.
    let cli = Cli::try_parse_from(["qsh", "tunnel", "open", "box", "-D", "1080"]).unwrap();
    match cli.command.unwrap() {
        Command::Tunnel(TunnelCmd::Open(args)) => {
            assert!(args.local.is_empty());
            assert!(args.remote.is_empty());
            assert_eq!(specs(&args.dynamic), ["1080"]);
        }
        other => panic!("expected tunnel open, got {other:?}"),
    }
}

/// ADR-0070 decision 1-1: the three flags repeat and mix, and the
/// command-line order across flags is recoverable from the stamps.
#[test]
fn tunnel_open_forwards_repeat_and_mix_in_command_line_order() {
    let cli = Cli::try_parse_from([
        "qsh",
        "tunnel",
        "open",
        "box",
        "-D",
        "1080",
        "-R",
        "9000:localhost:9000",
        "-L",
        "8080:localhost:3000",
        "-L",
        "5432:db:5432",
        "--supervise",
        "600000",
    ])
    .unwrap();
    let Command::Tunnel(TunnelCmd::Open(args)) = cli.command.unwrap() else {
        panic!("expected tunnel open");
    };
    assert_eq!(specs(&args.local), ["8080:localhost:3000", "5432:db:5432"]);
    assert_eq!(specs(&args.remote), ["9000:localhost:9000"]);
    assert_eq!(specs(&args.dynamic), ["1080"]);
    let mut all: Vec<(usize, &str)> = [&args.local, &args.remote, &args.dynamic]
        .into_iter()
        .flatten()
        .map(|f| (f.seq, f.spec.as_str()))
        .collect();
    all.sort_unstable();
    let order: Vec<&str> = all.into_iter().map(|(_, spec)| spec).collect();
    assert_eq!(
        order,
        [
            "1080",
            "9000:localhost:9000",
            "8080:localhost:3000",
            "5432:db:5432"
        ]
    );
    assert!(!args.allow_partial);
    // `--dynamic` twice and the mixes are clap-valid now.
    for argv in [
        ["qsh", "tunnel", "open", "box", "-D", "1080", "-D", "1081"],
        ["qsh", "tunnel", "open", "box", "-L", "1:h:2", "-R", "3:h:4"],
        ["qsh", "tunnel", "open", "box", "-D", "1080", "-L", "1:h:2"],
    ] {
        assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
    }
    let cli = Cli::try_parse_from([
        "qsh",
        "tunnel",
        "open",
        "box",
        "-L",
        "1:h:2",
        "-L",
        "3:h:4",
        "--allow-partial",
    ])
    .unwrap();
    let Command::Tunnel(TunnelCmd::Open(args)) = cli.command.unwrap() else {
        panic!("expected tunnel open");
    };
    assert!(args.allow_partial);
}

/// `--wait` (`docs/CLI.md` §6.9, issue #4 item 5a): defaults to `0`
/// when absent, parses as a plain millisecond count when given, and
/// conflicts with `--dynamic` (it builds a separate request this flag
/// never reaches) but not with `--local`/`--remote`. The bound
/// (`0..=600_000`) is enforced in `qsh-core` (`Ops::tunnel_open`'s
/// `wait_budget_ms`), not by clap here, so an out-of-range value
/// still parses at this layer and only fails once the request
/// reaches `Ops`.
#[test]
fn tunnel_open_wait_defaults_to_zero_and_parses_when_given() {
    let cli = Cli::try_parse_from(["qsh", "tunnel", "open", "box", "-L", "1:h:2"]).unwrap();
    match cli.command.unwrap() {
        Command::Tunnel(TunnelCmd::Open(args)) => assert_eq!(args.wait, 0),
        other => panic!("expected tunnel open, got {other:?}"),
    }

    let cli = Cli::try_parse_from([
        "qsh", "tunnel", "open", "box", "-L", "1:h:2", "--wait", "30000",
    ])
    .unwrap();
    match cli.command.unwrap() {
        Command::Tunnel(TunnelCmd::Open(args)) => assert_eq!(args.wait, 30_000),
        other => panic!("expected tunnel open, got {other:?}"),
    }

    // Parses fine at this layer even out of `Ops`'s bound — clap does
    // not enforce `0..=600_000` here (this file's own doc on `wait`).
    assert!(
        Cli::try_parse_from([
            "qsh", "tunnel", "open", "box", "-L", "1:h:2", "--wait", "700000",
        ])
        .is_ok()
    );
}

/// `--wait` together with `--dynamic` (`-D`) is a clap usage error,
/// not a silent no-op — `-D` builds `TunnelDynamicReq`, which has no
/// `wait_ms` field, so before this `conflicts_with` existed the value
/// simply vanished (issue #4 item 5a review finding).
#[test]
fn tunnel_open_wait_conflicts_with_dynamic() {
    assert!(
        Cli::try_parse_from([
            "qsh", "tunnel", "open", "box", "-D", "1080", "--wait", "30000",
        ])
        .is_err()
    );
}

#[test]
fn global_flags_work_before_and_after_the_subcommand() {
    for args in [
        ["qsh", "--json", "-vv", "trust", "list"],
        ["qsh", "trust", "list", "--json", "-vv"],
    ] {
        let cli = Cli::try_parse_from(args).unwrap();
        assert!(cli.wants_json());
        assert_eq!(cli.verbose, 2);
    }
}

#[test]
fn quiet_and_verbose_are_mutually_exclusive() {
    assert!(Cli::try_parse_from(["qsh", "-q", "-v", "version"]).is_err());
}

#[test]
fn exec_takes_argv_after_double_dash_and_global_flags_before_it() {
    let cli = Cli::try_parse_from([
        "qsh",
        "exec",
        "box",
        "--json",
        "--timeout",
        "5000",
        "--env",
        "A=1",
        "--",
        "sh",
        "-c",
        "echo -n hi --json",
    ])
    .unwrap();
    assert!(cli.wants_json());
    match cli.command.unwrap() {
        Command::Exec(args) => {
            assert_eq!(args.host, "box");
            assert_eq!(args.timeout, Some(5000));
            assert_eq!(args.env.len(), 1);
            assert_eq!(args.env[0].name, "A");
            assert_eq!(args.env[0].value, "1");
            assert_eq!(args.argv, ["sh", "-c", "echo -n hi --json"]);
        }
        other => panic!("expected exec, got {other:?}"),
    }
    // No command after `--` is a usage error (exit 2), not a runtime one.
    assert!(Cli::try_parse_from(["qsh", "exec", "box"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "exec", "box", "--"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "exec", "box", "--env", "novalue", "--", "true"]).is_err());
}

#[test]
fn serve_bind_is_optional() {
    let cli = Cli::try_parse_from(["qsh", "serve"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Serve {
            bind: None,
            to: None,
            name: None,
            on_demand: false,
        }
    ));
    let cli = Cli::try_parse_from(["qsh", "serve", "--bind", "127.0.0.1:0"]).unwrap();
    match cli.command.unwrap() {
        Command::Serve { bind, to, name, .. } => {
            assert_eq!(bind.as_deref(), Some("127.0.0.1:0"));
            assert_eq!(to, None);
            assert_eq!(name, None);
        }
        other => panic!("expected serve, got {other:?}"),
    }
}

/// ADR-0051 결정 2: `--on-demand` is accepted, hidden from `--help`, and off
/// by default.
#[test]
fn serve_on_demand_is_a_hidden_flag_that_defaults_off() {
    let cli = Cli::try_parse_from(["qsh", "serve", "--on-demand"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Serve {
            on_demand: true,
            ..
        }
    ));
    let cli = Cli::try_parse_from(["qsh", "serve"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Serve {
            on_demand: false,
            ..
        }
    ));
    let help = <Cli as clap::CommandFactory>::command()
        .find_subcommand_mut("serve")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(!help.contains("on-demand"));
}

/// ROADMAP M9 (b) (ADR-0012 결정 2/4): `qsh serve --to <controller>` and `qsh
/// reverse <controller>` must parse to the same controller literal and
/// the same offered name — the CLI layer's only obligation is that both
/// spellings hand `run_serve`/`run_reverse` identical inputs (`main.rs`'s
/// `run_reverse` is where they actually converge, not here — this test
/// only pins the parse side).
#[test]
fn serve_to_and_reverse_converge_on_the_same_controller_and_offered_name() {
    let via_serve =
        Cli::try_parse_from(["qsh", "serve", "--to", "box", "--name", "laptop"]).unwrap();
    let (serve_to_target, serve_to_name) = match via_serve.command.unwrap() {
        Command::Serve { to, name, bind, .. } => {
            assert_eq!(bind, None);
            (to.unwrap(), name)
        }
        other => panic!("expected serve, got {other:?}"),
    };

    let via_reverse =
        Cli::try_parse_from(["qsh", "reverse", "box", "--offered-name", "laptop"]).unwrap();
    let (reverse_controller, reverse_offered_name) = match via_reverse.command.unwrap() {
        Command::Reverse {
            controller,
            offered_name,
        } => (controller, offered_name),
        other => panic!("expected reverse, got {other:?}"),
    };

    assert_eq!(serve_to_target, reverse_controller);
    assert_eq!(serve_to_name, reverse_offered_name);
}

/// ROADMAP M9 (b): `--to` and `--bind` both parse together at
/// the clap layer — clap has no `conflicts_with` between them on purpose
/// (`cli.rs`'s own doc on `Serve::bind`) so the exit code for combining
/// them is `qsh-core`'s `INVALID_ARGUMENT` (255), not clap's usage error
/// (2). This test pins that clap itself does not reject the combination.
#[test]
fn serve_to_and_bind_together_still_parse_at_the_clap_layer() {
    let cli =
        Cli::try_parse_from(["qsh", "serve", "--to", "box", "--bind", "127.0.0.1:0"]).unwrap();
    match cli.command.unwrap() {
        Command::Serve { to, bind, name, .. } => {
            assert_eq!(to.as_deref(), Some("box"));
            assert_eq!(bind.as_deref(), Some("127.0.0.1:0"));
            assert_eq!(name, None);
        }
        other => panic!("expected serve, got {other:?}"),
    }
}

/// ROADMAP M9 (b): `qsh reverse` is hidden from `qsh --help`'s
/// `Commands:` block (`#[command(hide = true)]`, ADR-0012 결정 2/4) but
/// still parses and still has its own `--help` in full — `hide` only
/// removes it from the parent listing.
#[test]
fn reverse_is_hidden_from_help_but_still_parses() {
    // `reverse` legitimately appears in prose elsewhere in the top-level
    // help (`serve`'s and `listen`'s own one-line descriptions both
    // mention it) — what must not exist is a `Commands:` entry naming it:
    // exactly a two-space indent (clap's subcommand-list indent, never
    // used for wrapped description text) followed immediately by the bare
    // word `reverse`.
    let top_level_help = Cli::command().render_help().to_string();
    assert!(
        !top_level_help.lines().any(|line| {
            line.strip_prefix("  ")
                .is_some_and(|rest| !rest.starts_with(' ') && rest.starts_with("reverse"))
        }),
        "qsh --help must not list the hidden `reverse` alias as a Commands: entry: {top_level_help:?}"
    );

    let cli = Cli::try_parse_from(["qsh", "reverse", "box"]).unwrap();
    match cli.command.unwrap() {
        Command::Reverse {
            controller,
            offered_name,
        } => {
            assert_eq!(controller, "box");
            assert_eq!(offered_name, None);
        }
        other => panic!("expected reverse, got {other:?}"),
    }

    let reverse_help = Cli::command()
        .find_subcommand("reverse")
        .expect("hidden subcommand must still be reachable by name")
        .clone()
        .render_help()
        .to_string();
    assert!(reverse_help.contains("controller"));
}

/// ADR-0035 decision 27: `qsh service run` is the Task Scheduler task's
/// action, hidden from `qsh service --help` (and so from the generated man
/// pages) but parseable, with the controller required for `reverse` alone.
#[test]
fn service_run_is_hidden_from_help_and_man() {
    let service_help = Cli::command()
        .find_subcommand("service")
        .expect("service subcommand exists")
        .clone()
        .render_help()
        .to_string();
    assert!(
        !service_help.lines().any(|line| {
            line.strip_prefix("  ")
                .is_some_and(|rest| !rest.starts_with(' ') && rest.starts_with("run"))
        }),
        "qsh service --help must not list the hidden `run` subcommand: {service_help:?}"
    );
    assert!(
        Cli::command()
            .find_subcommand("service")
            .unwrap()
            .find_subcommand("run")
            .expect("hidden subcommand must still be reachable by name")
            .is_hide_set()
    );

    for mode in ["serve", "listen"] {
        match Cli::try_parse_from(["qsh", "service", "run", mode])
            .unwrap()
            .command
            .unwrap()
        {
            Command::Service(ServiceCmd::Run {
                mode: parsed,
                controller: None,
            }) => assert_eq!(parsed, mode),
            other => panic!("expected service run {mode}, got {other:?}"),
        }
    }
    match Cli::try_parse_from(["qsh", "service", "run", "reverse", "box"])
        .unwrap()
        .command
        .unwrap()
    {
        Command::Service(ServiceCmd::Run { mode, controller }) => {
            assert_eq!(mode, "reverse");
            assert_eq!(controller.as_deref(), Some("box"));
        }
        other => panic!("expected service run reverse, got {other:?}"),
    }
    // The controller is required for `reverse`, and the mode set is closed.
    assert!(Cli::try_parse_from(["qsh", "service", "run", "reverse"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "service", "run", "bogus"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "service", "run"]).is_err());
}

/// ADR-0035 decision 22: `qsh internal console-ctrl` is the host's own
/// helper, hidden from `qsh --help` and so from the generated man pages, but
/// reachable by name.
#[test]
fn console_ctrl_is_hidden_from_help_and_man() {
    let help = Cli::command().render_help().to_string();
    assert!(
        !help.contains("internal") && !help.contains("console-ctrl"),
        "qsh --help must not list the hidden `internal` subcommand: {help:?}"
    );
    let internal = Cli::command()
        .find_subcommand("internal")
        .expect("hidden subcommand must still be reachable by name")
        .clone();
    assert!(internal.is_hide_set());
    assert!(
        internal
            .find_subcommand("console-ctrl")
            .expect("the helper entry")
            .get_name()
            == "console-ctrl"
    );
    // A hidden command has no man page: the generator skips hidden
    // subcommands, and `docs/man/` carries none for these names.
    let man_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs")
        .join("man");
    for page in ["qsh-internal.1", "qsh-internal-console-ctrl.1"] {
        assert!(!man_dir.join(page).exists(), "{page} must not exist");
    }
}

/// The helper takes a process id and `c` or `break`, nothing else; anything
/// else is a usage error before any console is touched.
#[test]
fn console_ctrl_rejects_anything_but_a_pid_and_c_or_break() {
    use qsh_core::pty::console_ctrl::CtrlKind;

    for (pid, word, kind) in [("4242", "c", CtrlKind::C), ("1", "break", CtrlKind::Break)] {
        match Cli::try_parse_from(["qsh", "internal", "console-ctrl", pid, word])
            .unwrap()
            .command
            .unwrap()
        {
            Command::Internal(InternalCmd::ConsoleCtrl {
                pid: parsed,
                kind: k,
            }) => {
                assert_eq!(parsed.to_string(), pid);
                assert_eq!(k, kind);
            }
            other => panic!("expected internal console-ctrl, got {other:?}"),
        }
    }
    for bad in [
        &["0", "c"][..],
        &["4294967295", "c"],
        &["-1", "c"],
        &["abc", "c"],
        &["5", "C"],
        &["5", "ctrl-c"],
        &["5"],
        &["5", "c", "extra"],
        &[],
    ] {
        let mut argv = vec!["qsh", "internal", "console-ctrl"];
        argv.extend_from_slice(bad);
        assert!(
            Cli::try_parse_from(&argv).is_err(),
            "{argv:?} must be refused"
        );
    }
    assert!(Cli::try_parse_from(["qsh", "internal"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "internal", "bogus", "5", "c"]).is_err());
}

#[test]
fn listen_bind_is_optional() {
    let cli = Cli::try_parse_from(["qsh", "listen"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Listen {
            bind: None,
            serve: false
        }
    ));
    let cli = Cli::try_parse_from(["qsh", "listen", "--bind", "127.0.0.1:0"]).unwrap();
    match cli.command.unwrap() {
        Command::Listen { bind, serve } => {
            assert_eq!(bind.as_deref(), Some("127.0.0.1:0"));
            assert!(!serve);
        }
        other => panic!("expected listen, got {other:?}"),
    }
}

#[test]
fn reverse_requires_controller_and_offered_name_is_optional() {
    let cli = Cli::try_parse_from(["qsh", "reverse", "personal-mac"]).unwrap();
    match cli.command.unwrap() {
        Command::Reverse {
            controller,
            offered_name,
        } => {
            assert_eq!(controller, "personal-mac");
            assert!(offered_name.is_none());
        }
        other => panic!("expected reverse, got {other:?}"),
    }
    let cli =
        Cli::try_parse_from(["qsh", "reverse", "personal-mac", "--offered-name", "phone"]).unwrap();
    match cli.command.unwrap() {
        Command::Reverse {
            controller,
            offered_name,
        } => {
            assert_eq!(controller, "personal-mac");
            assert_eq!(offered_name.as_deref(), Some("phone"));
        }
        other => panic!("expected reverse, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "reverse"]).is_err());
}

#[test]
fn session_subcommands_parse_per_cli_md() {
    let cli = Cli::try_parse_from([
        "qsh", "session", "open", "box", "--env", "A=1", "--term", "xterm", "--cols", "80",
        "--rows", "24", "--json", "--", "claude", "--json",
    ])
    .unwrap();
    assert!(cli.wants_json());
    match cli.command.unwrap() {
        Command::Session(SessionCmd::Open(args)) => {
            assert_eq!(args.host, "box");
            assert_eq!(args.env[0].name, "A");
            assert_eq!(args.term.as_deref(), Some("xterm"));
            assert_eq!((args.cols, args.rows), (Some(80), Some(24)));
            assert_eq!(args.argv, ["claude", "--json"]);
        }
        other => panic!("expected session open, got {other:?}"),
    }
    // No `--` ⇒ login shell (empty argv), unlike exec.
    let cli = Cli::try_parse_from(["qsh", "session", "open", "box"]).unwrap();
    assert!(matches!(cli.command.unwrap(),
        Command::Session(SessionCmd::Open(SessionOpenArgs { ref argv, .. })) if argv.is_empty()
    ));
    assert!(Cli::try_parse_from(["qsh", "session", "open", "box", "--cols", "0"]).is_err());

    let cli = Cli::try_parse_from([
        "qsh",
        "session",
        "read",
        "box/01K0",
        "--after",
        "42",
        "--wait",
        "30000",
        "--limit-bytes",
        "1024",
    ])
    .unwrap();
    match cli.command.unwrap() {
        Command::Session(SessionCmd::Read(args)) => {
            assert_eq!(args.session_ref, "box/01K0");
            assert_eq!(args.after, 42);
            assert_eq!(args.wait, Some(30000));
            assert_eq!(args.limit_bytes, Some(1024));
            assert!(!args.follow);
        }
        other => panic!("expected session read, got {other:?}"),
    }
    let cli = Cli::try_parse_from(["qsh", "session", "read", "box/01K0"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Session(SessionCmd::Read(SessionReadArgs {
            after: 0,
            wait: None,
            ..
        }))
    ));

    // write: exactly one source.
    assert!(Cli::try_parse_from(["qsh", "session", "write", "box/01K0"]).is_err());
    assert!(
        Cli::try_parse_from([
            "qsh",
            "session",
            "write",
            "box/01K0",
            "--stdin",
            "--data-b64",
            "Yw=="
        ])
        .is_err()
    );
    let cli =
        Cli::try_parse_from(["qsh", "session", "write", "box/01K0", "--data-b64", "Yw=="]).unwrap();
    assert!(matches!(cli.command.unwrap(),
        Command::Session(SessionCmd::Write(SessionWriteArgs { stdin: false, ref data_b64, .. }))
            if data_b64.as_deref() == Some("Yw==")
    ));
    let cli = Cli::try_parse_from(["qsh", "session", "write", "box/01K0", "--stdin"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Session(SessionCmd::Write(SessionWriteArgs {
            stdin: true,
            data_b64: None,
            ..
        }))
    ));

    // resize: both dimensions, 1..=65535.
    let cli = Cli::try_parse_from([
        "qsh", "session", "resize", "box/01K0", "--cols", "120", "--rows", "40",
    ])
    .unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Session(SessionCmd::Resize {
            cols: 120,
            rows: 40,
            ..
        })
    ));
    assert!(
        Cli::try_parse_from(["qsh", "session", "resize", "box/01K0", "--cols", "120"]).is_err()
    );
    assert!(
        Cli::try_parse_from([
            "qsh", "session", "resize", "box/01K0", "--cols", "70000", "--rows", "1"
        ])
        .is_err()
    );

    // close: --signal is normalized to the canonical form or rejected
    // as a usage error (exit 2).
    for (given, canonical) in [
        ("term", "SIGTERM"),
        ("SIGKILL", "SIGKILL"),
        ("Hup", "SIGHUP"),
    ] {
        let cli = Cli::try_parse_from(["qsh", "session", "close", "box/01K0", "--signal", given])
            .unwrap();
        match cli.command.unwrap() {
            Command::Session(SessionCmd::Close { signal, .. }) => {
                assert_eq!(signal.as_deref(), Some(canonical), "{given}");
            }
            other => panic!("expected session close, got {other:?}"),
        }
    }
    for bad in ["STOP", "TSTP", "9", "nope"] {
        assert!(
            Cli::try_parse_from(["qsh", "session", "close", "box/01K0", "--signal", bad]).is_err(),
            "{bad}"
        );
    }

    // sessions [host]
    let cli = Cli::try_parse_from(["qsh", "sessions"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Sessions {
            host: None,
            state: None,
            writer: None,
            attachable: false,
        }
    ));
    let cli = Cli::try_parse_from(["qsh", "sessions", "box", "--json"]).unwrap();
    assert!(
        matches!(cli.command.unwrap(), Command::Sessions { host: Some(ref h), .. } if h == "box")
    );

    // The three filters (ADR-0033 decision 1) combine with a host.
    let cli = Cli::try_parse_from([
        "qsh",
        "sessions",
        "box",
        "--state",
        "running",
        "--writer",
        "none",
        "--attachable",
    ])
    .unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Sessions {
            host: Some(ref h),
            state: Some(ref st),
            writer: Some(ref w),
            attachable: true,
        } if h == "box" && st == "running" && w == "none"
    ));
    // A filter flag needs its value; `--attachable` takes none.
    assert!(Cli::try_parse_from(["qsh", "sessions", "--state"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "sessions", "--writer"]).is_err());
}

/// The bare `qsh [user@]host` form and `qsh attach` (`docs/CLI.md` §7).
#[test]
fn the_interactive_forms_parse_per_cli_md() {
    // `qsh host` and `qsh user@host`, with the subcommand slot empty.
    let cli = Cli::try_parse_from(["qsh", "personal-mac"]).unwrap();
    assert!(cli.command.is_none());
    assert_eq!(
        cli.interactive.target,
        Some(Target {
            user: None,
            host: "personal-mac".into()
        })
    );
    assert_eq!(cli.interactive.escape_char, None);

    let cli = Cli::try_parse_from(["qsh", "dave@personal-mac", "-vv"]).unwrap();
    assert_eq!(
        cli.interactive.target,
        Some(Target {
            user: Some("dave".into()),
            host: "personal-mac".into()
        })
    );
    assert_eq!(cli.verbose, 2);

    // A subcommand name still wins over the positional.
    let cli = Cli::try_parse_from(["qsh", "sessions"]).unwrap();
    assert!(cli.interactive.target.is_none());
    assert!(matches!(cli.command, Some(Command::Sessions { .. })));

    // `--escape-char <c>|none`, on both interactive forms only.
    let cli = Cli::try_parse_from(["qsh", "box", "--escape-char", "none"]).unwrap();
    assert_eq!(cli.interactive.escape_char, Some(EscapeChar(None)));
    let cli = Cli::try_parse_from(["qsh", "box", "--escape-char", "^"]).unwrap();
    assert_eq!(cli.interactive.escape_char, Some(EscapeChar(Some(b'^'))));
    for bad in ["", "~~", "tilde", "é", " "] {
        assert!(
            Cli::try_parse_from(["qsh", "box", "--escape-char", bad]).is_err(),
            "{bad:?}"
        );
    }
    // Scoped to the interactive forms: a usage error anywhere else.
    assert!(Cli::try_parse_from(["qsh", "--escape-char", "none", "sessions"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "--escape-char", "none"]).is_err());

    // `qsh attach <session-ref>` takes the same flag.
    let cli = Cli::try_parse_from(["qsh", "attach", "box/01K0", "--escape-char", "none"]).unwrap();
    match cli.command.unwrap() {
        Command::Attach(args) => {
            assert_eq!(args.session_ref, "box/01K0");
            assert_eq!(args.escape_char, Some(EscapeChar(None)));
        }
        other => panic!("expected attach, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "attach"]).is_err());
}

/// `[user@]host` splitting (`docs/CLI.md` §7): `user@` is a hint, and
/// the host half is what has to be there.
#[test]
fn target_parsing_splits_at_the_last_at_sign() {
    assert_eq!(
        parse_target("dave@box").unwrap(),
        Target {
            user: Some("dave".into()),
            host: "box".into()
        }
    );
    assert_eq!(
        parse_target("dave@corp@box").unwrap(),
        Target {
            user: Some("dave@corp".into()),
            host: "box".into()
        }
    );
    assert_eq!(
        parse_target("box").unwrap(),
        Target {
            user: None,
            host: "box".into()
        }
    );
    for bad in ["", "@box", "dave@", "@"] {
        assert!(parse_target(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn trust_add_requires_a_name_only() {
    let cli = Cli::try_parse_from(["qsh", "trust", "add", "mac"]).unwrap();
    match cli.command.unwrap() {
        Command::Trust(TrustCmd::Add(args)) => {
            assert_eq!(args.name, "mac");
            assert!(args.address.is_none() && args.fingerprint.is_none());
        }
        other => panic!("expected trust add, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "trust", "add"]).is_err());
}

/// ROADMAP M9 DoD 4 (ADR-0012 결정 3/4): `qsh pair invite` and the hidden
/// `qsh trust invite` parse to the same argument shape — the CLI layer's
/// only obligation is that both spellings hand `run_trust_invite`
/// identical inputs (`main.rs` is where they actually converge).
#[test]
fn pair_invite_and_trust_invite_converge_on_the_same_parse() {
    let via_pair = Cli::try_parse_from(["qsh", "pair", "invite", "--as", "workbench"]).unwrap();
    let pair_as_name = match via_pair.command.unwrap() {
        Command::Pair(PairCmd::Invite { as_name, .. }) => as_name,
        other => panic!("expected pair invite, got {other:?}"),
    };

    let via_trust = Cli::try_parse_from(["qsh", "trust", "invite", "--as", "workbench"]).unwrap();
    let trust_as_name = match via_trust.command.unwrap() {
        Command::Trust(TrustCmd::Invite { as_name, .. }) => as_name,
        other => panic!("expected trust invite, got {other:?}"),
    };

    assert_eq!(pair_as_name, trust_as_name);
    assert_eq!(pair_as_name.as_deref(), Some("workbench"));

    // `--as` stays optional on both spellings.
    assert!(matches!(
        Cli::try_parse_from(["qsh", "pair", "invite"])
            .unwrap()
            .command,
        Some(Command::Pair(PairCmd::Invite {
            as_name: None,
            role: None
        }))
    ));
    assert!(matches!(
        Cli::try_parse_from(["qsh", "trust", "invite"])
            .unwrap()
            .command,
        Some(Command::Trust(TrustCmd::Invite {
            as_name: None,
            role: None
        }))
    ));
}

/// The `pair accept`/`trust accept` counterpart, over all four argument
/// forms `pair accept` and the hidden `trust accept` must parse
/// identically (ADR-0013 decision 8): positional code, `--code-stdin`,
/// neither, and `--as`.
#[test]
fn pair_accept_and_trust_accept_converge_on_the_same_parse() {
    fn accept_fields(
        cmd: Command,
    ) -> (String, Option<String>, bool, Option<String>, Option<String>) {
        match cmd {
            Command::Pair(PairCmd::Accept {
                address,
                code,
                code_stdin,
                as_name,
                role,
            })
            | Command::Trust(TrustCmd::Accept {
                address,
                code,
                code_stdin,
                as_name,
                role,
            }) => (address, code, code_stdin, as_name, role),
            other => panic!("expected an accept command, got {other:?}"),
        }
    }

    let forms: &[&[&str]] = &[
        &["box", "the-code"],
        &["box", "--code-stdin"],
        &["box"],
        &["box", "the-code", "--as", "chosen-name"],
        &["box", "the-code", "--role", "exec"],
    ];
    for args in forms {
        let mut pair_argv = vec!["qsh", "pair", "accept"];
        pair_argv.extend_from_slice(args);
        let mut trust_argv = vec!["qsh", "trust", "accept"];
        trust_argv.extend_from_slice(args);

        let pair = accept_fields(Cli::try_parse_from(pair_argv).unwrap().command.unwrap());
        let trust = accept_fields(Cli::try_parse_from(trust_argv).unwrap().command.unwrap());
        assert_eq!(pair, trust, "argument form {args:?} diverged");
    }
}

/// ADR-0012 결정 4: the pre-rename spellings are hidden subcommands, not
/// clap aliases — gone from `qsh trust --help`'s listing but still parse
/// and still render their own `--help` in full, the same shape as
/// `reverse_is_hidden_from_help_but_still_parses`.
#[test]
fn trust_invite_and_trust_accept_are_hidden_from_help_but_still_parse() {
    let trust_help = Cli::command()
        .find_subcommand("trust")
        .expect("trust subcommand exists")
        .clone()
        .render_help()
        .to_string();
    for hidden in ["invite", "accept"] {
        assert!(
            !trust_help.lines().any(|line| {
                line.strip_prefix("  ")
                    .is_some_and(|rest| !rest.starts_with(' ') && rest.starts_with(hidden))
            }),
            "qsh trust --help must not list the hidden `{hidden}` subcommand: {trust_help:?}"
        );
    }

    assert!(matches!(
        Cli::try_parse_from(["qsh", "trust", "invite"])
            .unwrap()
            .command,
        Some(Command::Trust(TrustCmd::Invite {
            as_name: None,
            role: None
        }))
    ));
    assert!(matches!(
        Cli::try_parse_from(["qsh", "trust", "accept", "box"])
            .unwrap()
            .command,
        Some(Command::Trust(TrustCmd::Accept { .. }))
    ));

    for hidden in ["invite", "accept"] {
        let help = Cli::command()
            .find_subcommand("trust")
            .unwrap()
            .clone()
            .find_subcommand(hidden)
            .expect("hidden subcommand must still be reachable by name")
            .clone()
            .render_help()
            .to_string();
        assert!(!help.is_empty());
    }

    // `qsh pair --help` never lists the hidden pre-rename spellings either
    // (they simply do not exist under `pair` — `PairCmd` has no hidden
    // variants of its own).
    let pair_help = Cli::command()
        .find_subcommand("pair")
        .expect("pair subcommand exists")
        .clone()
        .render_help()
        .to_string();
    assert!(pair_help.contains("invite"));
    assert!(pair_help.contains("accept"));
}

#[test]
fn trust_rename_takes_two_required_positionals() {
    let cli = Cli::try_parse_from(["qsh", "trust", "rename", "old", "new"]).unwrap();
    match cli.command.unwrap() {
        Command::Trust(TrustCmd::Rename { old, new }) => {
            assert_eq!(old, "old");
            assert_eq!(new, "new");
        }
        other => panic!("expected trust rename, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "trust", "rename", "old"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "trust", "rename"]).is_err());
}

/// ADR-0045 결정 8: the role-writing commands take an optional `--role`
/// (validated in `qsh-core`, not by clap), and `trust set-role` takes the
/// name and the role positionally, both required.
#[test]
fn role_flags_and_trust_set_role_parse() {
    match Cli::try_parse_from(["qsh", "trust", "add", "mac", "--role", "read-only"])
        .unwrap()
        .command
        .unwrap()
    {
        Command::Trust(TrustCmd::Add(args)) => assert_eq!(args.role.as_deref(), Some("read-only")),
        other => panic!("expected trust add, got {other:?}"),
    }
    match Cli::try_parse_from(["qsh", "trust", "add", "mac"])
        .unwrap()
        .command
        .unwrap()
    {
        Command::Trust(TrustCmd::Add(args)) => assert!(args.role.is_none()),
        other => panic!("expected trust add, got {other:?}"),
    }
    match Cli::try_parse_from(["qsh", "pair", "invite", "--role", "tunnel"])
        .unwrap()
        .command
        .unwrap()
    {
        Command::Pair(PairCmd::Invite { role, .. }) => assert_eq!(role.as_deref(), Some("tunnel")),
        other => panic!("expected pair invite, got {other:?}"),
    }
    match Cli::try_parse_from(["qsh", "trust", "set-role", "phone", "exec"])
        .unwrap()
        .command
        .unwrap()
    {
        Command::Trust(TrustCmd::SetRole { name, role }) => {
            assert_eq!((name.as_str(), role.as_str()), ("phone", "exec"));
        }
        other => panic!("expected trust set-role, got {other:?}"),
    }
    assert!(Cli::try_parse_from(["qsh", "trust", "set-role", "phone"]).is_err());
}

fn os(args: &[&str]) -> Vec<std::ffi::OsString> {
    args.iter().map(std::ffi::OsString::from).collect()
}

/// The top-level subcommand names. A new one changes what `qsh <word>`
/// means for anyone with a host of that name, so adding one is a decision:
/// edit this list in the same change and pick a name no common host uses
/// (ADR-0051 decision 6).
#[test]
fn top_level_subcommand_names_are_deliberate() {
    let mut names = subcommand_names();
    names.sort();
    names.dedup();
    assert_eq!(
        names,
        [
            "acl",
            "attach",
            "audit",
            "capabilities",
            "cert",
            "config",
            "cp",
            "doctor",
            "exec",
            "help",
            "host",
            "hosts",
            "identity",
            "init",
            "internal",
            "listen",
            "pair",
            "reverse",
            "schema",
            "serve",
            "service",
            "session",
            "sessions",
            "setup",
            "trust",
            "tunnel",
            "tunnels",
            "version",
        ]
    );
}

#[test]
fn first_operand_skips_options_and_their_values() {
    let operand = |args: &[&str]| first_operand(&os(args));
    assert_eq!(operand(&["qsh", "box"]), Some(("box".into(), false)));
    assert_eq!(
        operand(&["qsh", "-p", "22", "box"]),
        Some(("box".into(), false))
    );
    assert_eq!(
        operand(&["qsh", "-p22", "box"]),
        Some(("box".into(), false))
    );
    assert_eq!(
        operand(&["qsh", "-tN", "-l", "u", "box"]),
        Some(("box".into(), false))
    );
    assert_eq!(
        operand(&["qsh", "--escape-char", "x", "box"]),
        Some(("box".into(), false))
    );
    assert_eq!(
        operand(&["qsh", "--json", "version"]),
        Some(("version".into(), false))
    );
    assert_eq!(
        operand(&["qsh", "--", "version"]),
        Some(("version".into(), true))
    );
    assert_eq!(operand(&["qsh", "--json"]), None);
}

#[test]
fn only_the_first_operand_can_be_a_subcommand() {
    let norm = |args: &[&str]| -> Vec<String> {
        normalize_args(os(args))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    // A host: the words after it become the command, subcommand names too.
    assert_eq!(
        norm(&["qsh", "box", "version"]),
        ["qsh", "box", "--", "version"]
    );
    assert_eq!(
        norm(&["qsh", "box", "-p", "22", "ls", "-l"]),
        ["qsh", "box", "-p", "22", "--", "ls", "-l"]
    );
    // A subcommand, an explicit `--`, or no command: untouched.
    assert_eq!(
        norm(&["qsh", "exec", "box", "--", "id"]),
        ["qsh", "exec", "box", "--", "id"]
    );
    assert_eq!(
        norm(&["qsh", "--", "box", "version"]),
        ["qsh", "--", "box", "version"]
    );
    assert_eq!(norm(&["qsh", "box"]), ["qsh", "box"]);

    let parse = |args: &[&str]| Cli::try_parse_from(normalize_args(os(args))).unwrap();
    let cli = parse(&["qsh", "box", "version"]);
    assert!(cli.command.is_none());
    assert_eq!(cli.interactive.command, ["version"]);
    let cli = parse(&["qsh", "version"]);
    assert!(matches!(cli.command, Some(Command::Version)));
    let cli = parse(&["qsh", "--", "version"]);
    assert_eq!(cli.interactive.target.unwrap().host, "version");
    let cli = parse(&["qsh", "-tt", "-l", "bob", "-p", "2222", "box", "top", "-b"]);
    assert_eq!(cli.interactive.force_tty, 2);
    assert_eq!(cli.interactive.user().as_deref(), Some("bob"));
    assert_eq!(cli.interactive.ssh_port.as_deref(), Some("2222"));
    assert_eq!(cli.interactive.command, ["top", "-b"]);
}

#[test]
fn root_form_usage_errors_are_told_from_subcommand_ones() {
    assert!(is_root_form_usage_error(&os(&["qsh", "--bogus"])));
    assert!(is_root_form_usage_error(&os(&["qsh", "-Z", "box"])));
    assert!(is_root_form_usage_error(&os(&["qsh", "--", "exec"])));
    assert!(!is_root_form_usage_error(&os(&["qsh", "exec"])));
    assert!(!is_root_form_usage_error(&os(&["qsh", "--json", "exec"])));
}

/// `--predict` and `--status-line` (ADR-0053 decisions 10 and 11): on both
/// interactive forms only, with closed value sets and no default at the
/// parser (the config key and the built-in default sit behind `Ops`).
#[test]
fn predict_and_status_line_flags_parse_on_both_interactive_forms() {
    let cli = Cli::try_parse_from(["qsh", "box"]).unwrap();
    assert_eq!(cli.interactive.predict, None);
    assert_eq!(cli.interactive.status_line, None);

    for (value, want) in [
        ("auto", Predict::Auto),
        ("always", Predict::Always),
        ("never", Predict::Never),
    ] {
        let cli = Cli::try_parse_from(["qsh", "box", "--predict", value]).unwrap();
        assert_eq!(cli.interactive.predict, Some(want));
        let cli = Cli::try_parse_from(["qsh", &format!("--predict={value}"), "box"]).unwrap();
        assert_eq!(cli.interactive.predict, Some(want));
    }
    for (value, want) in [("on", StatusLine::On), ("off", StatusLine::Off)] {
        let cli = Cli::try_parse_from(["qsh", "box", "--status-line", value]).unwrap();
        assert_eq!(cli.interactive.status_line, Some(want));
    }
    for bad in ["sometimes", "ON", "", "off"] {
        assert!(
            Cli::try_parse_from(["qsh", "box", "--predict", bad]).is_err(),
            "--predict {bad:?}"
        );
    }
    for bad in ["auto", "never", "", "yes"] {
        assert!(
            Cli::try_parse_from(["qsh", "box", "--status-line", bad]).is_err(),
            "--status-line {bad:?}"
        );
    }

    // Not subcommand flags: they need the interactive target.
    assert!(Cli::try_parse_from(["qsh", "--predict", "never", "sessions"]).is_err());
    assert!(Cli::try_parse_from(["qsh", "--status-line", "off"]).is_err());

    let cli = Cli::try_parse_from([
        "qsh",
        "attach",
        "box/01K0",
        "--predict=always",
        "--status-line=off",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Attach(args)) => {
            assert_eq!(args.predict, Some(Predict::Always));
            assert_eq!(args.status_line, Some(StatusLine::Off));
        }
        other => panic!("expected attach, got {other:?}"),
    }
}

/// ADR-0054 decisions 4, 5, 19: `--no-punch` and `--rendezvous <peer>` are
/// global, `--rendezvous` takes one name and not with `--no-punch`, and
/// `trust rendezvous` takes a name with peers or `--clear`.
#[test]
fn punch_flags_and_trust_rendezvous_parse() {
    let cli = Cli::try_parse_from(["qsh", "exec", "box", "--no-punch", "--", "true"]).unwrap();
    assert!(cli.no_punch);
    assert_eq!(cli.rendezvous, None);
    let cli =
        Cli::try_parse_from(["qsh", "--rendezvous", "relay", "exec", "box", "--", "true"]).unwrap();
    assert_eq!(cli.rendezvous.as_deref(), Some("relay"));
    assert!(
        Cli::try_parse_from(["qsh", "--no-punch", "--rendezvous", "r", "exec", "box"]).is_err()
    );

    let cli = Cli::try_parse_from(["qsh", "trust", "rendezvous", "box", "r1", "r2"]).unwrap();
    match cli.command.unwrap() {
        Command::Trust(TrustCmd::Rendezvous { name, peers, clear }) => {
            assert_eq!(name, "box");
            assert_eq!(peers, ["r1", "r2"]);
            assert!(!clear);
        }
        other => panic!("expected trust rendezvous, got {other:?}"),
    }
    let cli = Cli::try_parse_from(["qsh", "trust", "rendezvous", "box", "--clear"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Trust(TrustCmd::Rendezvous { clear: true, .. })
    ));
    assert!(Cli::try_parse_from(["qsh", "trust", "rendezvous", "box", "r1", "--clear"]).is_err());
}

/// ADR-0056 decision 20: `--jump` is global; the short `-J` is accepted by
/// the root form and by the commands that reach a host; `trust jump` takes a
/// name with hops or `--clear`; `-W` is still refused.
#[test]
fn jump_flags_and_trust_jump_parse() {
    let cli = Cli::try_parse_from(["qsh", "--jump", "a,b", "exec", "box", "--", "true"]).unwrap();
    assert_eq!(cli.jump_global.as_deref(), Some("a,b"));
    let cli = Cli::try_parse_from(["qsh", "exec", "box", "--jump", "a", "--", "true"]).unwrap();
    assert_eq!(cli.jump_global.as_deref(), Some("a"));
    for argv in [
        vec!["qsh", "exec", "box", "-J", "a", "--", "true"],
        vec!["qsh", "attach", "box", "-J", "a"],
        vec!["qsh", "session", "open", "box", "-J", "a"],
        vec!["qsh", "tunnel", "open", "box", "-J", "a", "-L", "1:h:2"],
        vec!["qsh", "cp", "-J", "a", "f", "box:/f"],
    ] {
        Cli::try_parse_from(argv.clone()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    }

    let cli = Cli::try_parse_from(["qsh", "trust", "jump", "box", "a", "b"]).unwrap();
    match cli.command.unwrap() {
        Command::Trust(TrustCmd::Jump { name, hops, clear }) => {
            assert_eq!(name, "box");
            assert_eq!(hops, ["a", "b"]);
            assert!(!clear);
        }
        other => panic!("expected trust jump, got {other:?}"),
    }
    let cli = Cli::try_parse_from(["qsh", "trust", "jump", "box", "--clear"]).unwrap();
    assert!(matches!(
        cli.command.unwrap(),
        Command::Trust(TrustCmd::Jump { clear: true, .. })
    ));
    assert!(Cli::try_parse_from(["qsh", "trust", "jump", "box", "a", "--clear"]).is_err());
}

/// The operand scan skips the value of `--jump` and `--rendezvous`, so
/// `qsh --jump a exec box` is the `exec` subcommand and not a host `a`.
#[test]
fn normalize_args_skips_long_option_values() {
    let args: Vec<std::ffi::OsString> = ["qsh", "--jump", "a", "exec", "box", "--", "true"]
        .into_iter()
        .map(Into::into)
        .collect();
    assert_eq!(normalize_args(args.clone()), args);
}
