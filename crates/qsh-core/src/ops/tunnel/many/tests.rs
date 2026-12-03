//! L2: the open policy of `tunnel.open_many` without a network
//! (ADR-0070 decisions 2-3 and 2-4).

use qsh_proto::wire::{ForwardDirection, ForwardSpec};

use super::*;

fn local(port: u16) -> ParsedForward {
    ParsedForward::Local(ForwardSpec {
        direction: ForwardDirection::Local,
        bind: None,
        listen_port: port,
        host: "h".to_string(),
        host_port: 1,
    })
}

/// Records every open and close, and fails the opens it was told to.
#[derive(Default)]
struct Script {
    fail_at: Vec<usize>,
    calls: Vec<String>,
}

impl ForwardOpener for Script {
    type Open = usize;

    fn open(&mut self, index: usize, _forward: &ParsedForward) -> Result<usize, OpError> {
        self.calls.push(format!("open {index}"));
        if self.fail_at.contains(&index) {
            Err(OpError::new(
                ErrorCode::ConnectionFailed,
                format!("port of forward {index} is in use"),
            ))
        } else {
            Ok(index)
        }
    }

    fn close(&mut self, index: usize, opened: usize) {
        assert_eq!(index, opened);
        self.calls.push(format!("close {index}"));
    }
}

fn four() -> Vec<ParsedForward> {
    (1..=4).map(|p| local(8000 + p)).collect()
}

#[test]
fn every_forward_opens_in_command_line_order() {
    let mut script = Script::default();
    let opened = open_all(&mut script, &four(), false).unwrap();
    assert_eq!(opened.len(), 4);
    assert_eq!(script.calls, ["open 0", "open 1", "open 2", "open 3"]);
}

#[test]
fn a_failure_cancels_everything_opened_latest_first_and_stops_there() {
    let mut script = Script {
        fail_at: vec![2],
        ..Script::default()
    };
    let err = open_all(&mut script, &four(), false).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConnectionFailed);
    assert_eq!(err.details["forward_index"], 2);
    // Forward 3 is never tried; 1 closes before 0.
    assert_eq!(
        script.calls,
        ["open 0", "open 1", "open 2", "close 1", "close 0"]
    );
}

#[test]
fn the_first_forward_failing_closes_nothing() {
    let mut script = Script {
        fail_at: vec![0],
        ..Script::default()
    };
    let err = open_all(&mut script, &four(), false).unwrap_err();
    assert_eq!(err.details["forward_index"], 0);
    assert_eq!(script.calls, ["open 0"]);
}

#[test]
fn allow_partial_keeps_the_rest_and_reports_the_failure_in_place() {
    let mut script = Script {
        fail_at: vec![1, 3],
        ..Script::default()
    };
    let opened = open_all(&mut script, &four(), true).unwrap();
    assert!(opened[0].is_ok() && opened[2].is_ok());
    let err = opened[1].as_ref().unwrap_err();
    assert_eq!(err.code, ErrorCode::ConnectionFailed);
    assert_eq!(err.details["forward_index"], 1);
    assert_eq!(opened[3].as_ref().unwrap_err().details["forward_index"], 3);
    assert!(!script.calls.iter().any(|c| c.starts_with("close")));
}

#[test]
fn allow_partial_with_nothing_opened_is_the_all_or_nothing_error() {
    let mut script = Script {
        fail_at: vec![0, 1, 2, 3],
        ..Script::default()
    };
    let err = open_all(&mut script, &four(), true).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConnectionFailed);
    // The first failure speaks for the call.
    assert_eq!(err.details["forward_index"], 0);
}

#[test]
fn a_failed_element_serializes_without_a_tunnel_id() {
    let err = with_index(OpError::new(ErrorCode::ConnectionFailed, "in use"), 3);
    let value = serde_json::to_value(ForwardResult::failed(3, cli_error(&err))).unwrap();
    assert_eq!(value["index"], 3);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "CONNECTION_FAILED");
    assert!(value.get("tunnel_id").is_none(), "{value}");
}
