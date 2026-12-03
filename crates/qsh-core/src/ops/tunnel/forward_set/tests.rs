use super::*;

fn fwd(mode: &str, bind: Option<&str>, listen_port: u32) -> ForwardOpenReq {
    ForwardOpenReq {
        mode: mode.to_string(),
        bind: bind.map(str::to_string),
        listen_port,
        forward_host: (mode != "dynamic").then(|| "db.internal".to_string()),
        forward_port: (mode != "dynamic").then_some(5432),
    }
}

fn req(forwards: Vec<ForwardOpenReq>) -> TunnelOpenManyReq {
    TunnelOpenManyReq {
        host: "box".to_string(),
        forwards,
        wait_ms: None,
        supervise_ms: None,
        accept_hold_ms: None,
        allow_partial: false,
    }
}

fn refused(req: &TunnelOpenManyReq) -> OpError {
    let err = validate_forward_set(req).expect_err("must be refused");
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    err
}

#[test]
fn a_valid_mixed_set_parses_in_order() {
    let parsed = validate_forward_set(&req(vec![
        fwd("dynamic", None, 1080),
        fwd("remote", None, 9000),
        fwd("local", None, 8080),
        fwd("local", Some("127.0.0.1"), 5432),
    ]))
    .unwrap();
    assert_eq!(parsed.len(), 4);
    assert!(parsed[0].is_dynamic());
    assert!(parsed[1].is_remote());
}

#[test]
fn tunnel_forward_set_rejects_duplicate_listener_addresses() {
    // -L and -L, -L and -D (same machine), -R and -R (same peer).
    for (a, b, second) in [
        (fwd("local", None, 8080), fwd("local", None, 8080), 1),
        (fwd("local", None, 1080), fwd("dynamic", None, 1080), 1),
        (
            fwd("dynamic", None, 1080),
            fwd("local", Some("localhost"), 1080),
            1,
        ),
        (fwd("remote", None, 9000), fwd("remote", None, 9000), 1),
    ] {
        let err = refused(&req(vec![fwd("local", None, 7000), a, b]));
        assert_eq!(err.details["forward_index"], second + 1, "{err}");
        assert_eq!(err.details["first_forward_index"], second, "{err}");
    }
    // -L and -R are different machines: no conflict. Different bind
    // addresses of one port do not conflict either.
    validate_forward_set(&req(vec![
        fwd("local", None, 8080),
        fwd("remote", None, 8080),
        fwd("local", Some("::1"), 9090),
        fwd("local", Some("127.0.0.1"), 9090),
    ]))
    .unwrap();
}

#[test]
fn listen_port_zero_never_collides() {
    let zero = |direction| {
        ParsedForward::Local(ForwardSpec {
            direction,
            bind: None,
            listen_port: 0,
            host: "h".to_string(),
            host_port: 1,
        })
    };
    check_duplicate_listeners(&[zero(ForwardDirection::Local), zero(ForwardDirection::Local)])
        .unwrap();
    let remote = ParsedForward::Remote(ForwardSpec {
        direction: ForwardDirection::Remote,
        bind: None,
        listen_port: 0,
        host: "h".to_string(),
        host_port: 1,
    });
    check_duplicate_listeners(&[remote.clone(), remote]).unwrap();
}

#[test]
fn tunnel_forward_set_caps_at_32() {
    let many = |n: usize| {
        req((0..n)
            .map(|i| fwd("local", None, 20_000 + u32::try_from(i).unwrap()))
            .collect())
    };
    assert_eq!(validate_forward_set(&many(32)).unwrap().len(), 32);
    let err = refused(&many(33));
    assert_eq!(err.details["max"], 32);
    assert_eq!(err.details["forwards"], 33);
}

#[test]
fn a_bad_spec_is_refused_with_its_position_before_anything_else() {
    let err = refused(&req(vec![
        fwd("local", None, 8080),
        fwd("local", Some("0.0.0.0"), 8081),
        fwd("local", None, 8080),
    ]));
    assert_eq!(err.details["forward_index"], 1, "{err}");
    assert!(err.message.contains("loopback"), "{}", err.message);
    let err = refused(&req(vec![
        fwd("dynamic", None, 1080),
        fwd("dynamic", Some("192.0.2.1"), 1081),
    ]));
    assert_eq!(err.details["forward_index"], 1, "{err}");
    let err = refused(&req(vec![fwd("local", None, 1), fwd("socks", None, 2)]));
    assert_eq!(err.details["forward_index"], 1, "{err}");
    // A -R bind is the peer's to judge, not this side's.
    validate_forward_set(&req(vec![
        fwd("remote", Some("0.0.0.0"), 9000),
        fwd("local", None, 1),
    ]))
    .unwrap();
}

#[test]
fn fewer_than_two_forwards_is_not_a_many_call() {
    refused(&req(vec![]));
    refused(&req(vec![fwd("local", None, 1)]));
}

/// The `--supervise`/`--accept-hold`/`--wait` combination table.
#[test]
fn option_combinations() {
    let local_dynamic = || vec![fwd("local", None, 8080), fwd("dynamic", None, 1080)];
    let remotes = || vec![fwd("remote", None, 9000), fwd("remote", None, 9001)];
    let mixed_remote = || vec![fwd("remote", None, 9000), fwd("local", None, 8080)];
    let with = |forwards: Vec<ForwardOpenReq>, supervise, hold, wait| TunnelOpenManyReq {
        supervise_ms: supervise,
        accept_hold_ms: hold,
        wait_ms: wait,
        ..req(forwards)
    };
    // (forwards, supervise, accept_hold, wait, ok)
    let table = [
        (local_dynamic(), None, None, None, true),
        (local_dynamic(), Some(600_000), None, None, true),
        (local_dynamic(), Some(600_000), Some(500), None, true),
        (local_dynamic(), None, Some(500), None, false),
        (local_dynamic(), Some(86_400_001), None, None, false),
        (local_dynamic(), Some(1000), Some(2001), None, false),
        // --accept-hold on -R only is refused, as for one -R.
        (remotes(), Some(1000), Some(500), None, false),
        (remotes(), Some(1000), None, None, true),
        // A -L among the -R makes it effective for those forwards.
        (mixed_remote(), Some(1000), Some(500), None, true),
        // --wait never with -D, fine otherwise.
        (local_dynamic(), None, None, Some(5000), false),
        (mixed_remote(), None, None, Some(5000), true),
        (mixed_remote(), None, None, Some(600_001), false),
    ];
    for (i, (forwards, supervise, hold, wait, ok)) in table.into_iter().enumerate() {
        let result = validate_forward_set(&with(forwards, supervise, hold, wait));
        assert_eq!(result.is_ok(), ok, "row {i}: {result:?}");
        if let Err(err) = result {
            assert_eq!(err.code, ErrorCode::InvalidArgument, "row {i}");
        }
    }
}
