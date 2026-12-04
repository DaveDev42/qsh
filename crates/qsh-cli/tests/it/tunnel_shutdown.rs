//! The shipped `qsh tunnel open` without `--supervise`: SIGTERM and SIGINT
//! close every forward, close the connection and exit `0` (ADR-0071, which
//! amends ADR-0023 decision 11; `docs/CLI.md` §6.14).
//!
//! What matters on the wire side is the host's `-R` listener: it must be
//! gone when the holder exits, not 45 s later at the idle timeout
//! (`MAX_IDLE_TIMEOUT`). The host runs on this machine, so "the host port is
//! free" is a plain `bind` on loopback. unix only: the signals are POSIX
//! (the Windows stop is `CTRL_BREAK`, which `tunnel_supervise_cli.rs` covers
//! for the same handler).

use crate::common;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use qsh_testkit::net_probe::free_port;
use serde_json::Value;
use std::io::{BufRead as _, BufReader, Read as _};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use common::{Fleet, HOST_ALIAS, poll_until};

/// Far under the 45 s idle timeout a host would otherwise wait out.
const FREE_WITHIN: Duration = Duration::from_secs(8);

struct Holder {
    child: Child,
    envelope: Value,
}

impl Holder {
    fn start(fleet: &Fleet, forwards: &[(&str, String)]) -> Self {
        let mut args = vec!["tunnel".to_string(), "open".into(), HOST_ALIAS.into()];
        for (flag, spec) in forwards {
            args.push((*flag).to_string());
            args.push(spec.clone());
        }
        args.push("--json".into());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut child = fleet
            .client
            .command(&refs)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn qsh tunnel open");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout pipe"));
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read the envelope");
        assert!(!line.trim().is_empty(), "no envelope");
        let envelope: Value = serde_json::from_str(line.trim()).expect("envelope is JSON");
        assert_eq!(envelope["ok"], true, "{envelope}");
        Self { child, envelope }
    }

    /// Send `signal` at once and return the exit code and stderr.
    fn stop(&mut self, signal: Signal) -> (i32, String) {
        kill(Pid::from_raw(self.child.id() as i32), signal).expect("send the signal");
        let until = Instant::now() + FREE_WITHIN;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                break status;
            }
            assert!(Instant::now() < until, "qsh tunnel open ignored {signal:?}");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut stderr = String::new();
        if let Some(mut err) = self.child.stderr.take() {
            let _ = err.read_to_string(&mut stderr);
        }
        (status.code().expect("died of a signal"), stderr)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn remote_spec(port: u16) -> String {
    format!("{port}:127.0.0.1:9")
}

/// The host holds `port` while a holder is up.
fn host_listens(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// Wait until `port` can be bound here, i.e. the host released its listener.
fn wait_port_free(port: u16, started: Instant) {
    poll_until(
        &format!("host port {port} to be released"),
        FREE_WITHIN,
        || TcpListener::bind(("127.0.0.1", port)).ok().map(drop),
    );
    assert!(started.elapsed() < FREE_WITHIN, "released too late");
}

/// A fresh `-R` open of the same bind succeeds right after the stop: the
/// restart case the field report was about.
fn reopen_succeeds(fleet: &Fleet, port: u16) {
    let mut again = Holder::start(fleet, &[("--remote", remote_spec(port))]);
    assert_eq!(again.envelope["data"]["actual_port"], port);
    let (code, stderr) = again.stop(Signal::SIGTERM);
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn sigterm_on_an_unsupervised_remote_tunnel_exits_zero_and_frees_the_host_port() {
    let fleet = Fleet::start();
    let port = free_port();
    let mut holder = Holder::start(&fleet, &[("--remote", remote_spec(port))]);
    assert!(host_listens(port), "the host must hold the -R port");

    let started = Instant::now();
    let (code, stderr) = holder.stop(Signal::SIGTERM);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.contains("shutting down"), "stderr: {stderr}");
    wait_port_free(port, started);
    reopen_succeeds(&fleet, port);
}

#[test]
fn sigint_on_an_unsupervised_remote_tunnel_exits_zero_and_frees_the_host_port() {
    let fleet = Fleet::start();
    let port = free_port();
    let mut holder = Holder::start(&fleet, &[("--remote", remote_spec(port))]);
    assert!(host_listens(port));

    let started = Instant::now();
    let (code, stderr) = holder.stop(Signal::SIGINT);
    assert_eq!(code, 0, "stderr: {stderr}");
    wait_port_free(port, started);
}

#[test]
fn sigterm_on_an_unsupervised_open_many_exits_zero_and_frees_every_host_port() {
    let fleet = Fleet::start();
    let (first, second) = (free_port(), free_port());
    let local = free_port();
    let mut holder = Holder::start(
        &fleet,
        &[
            ("--remote", remote_spec(first)),
            ("--remote", remote_spec(second)),
            ("--local", format!("{local}:127.0.0.1:9")),
        ],
    );
    assert_eq!(holder.envelope["command"], "tunnel.open_many");
    assert!(host_listens(first) && host_listens(second));

    let started = Instant::now();
    let (code, stderr) = holder.stop(Signal::SIGTERM);
    assert_eq!(code, 0, "stderr: {stderr}");
    wait_port_free(first, started);
    wait_port_free(second, started);
    TcpListener::bind(("127.0.0.1", local)).expect("the local listener went with the process");
    reopen_succeeds(&fleet, first);
}

#[test]
fn sigterm_on_an_unsupervised_dynamic_tunnel_exits_zero() {
    let fleet = Fleet::start();
    let port = free_port();
    let mut holder = Holder::start(&fleet, &[("--dynamic", port.to_string())]);
    let (code, stderr) = holder.stop(Signal::SIGTERM);
    assert_eq!(code, 0, "stderr: {stderr}");
    TcpListener::bind(("127.0.0.1", port)).expect("the listener went with the process");
}

/// The contrast that makes the tests above mean something: a holder that
/// dies without closing (SIGKILL) leaves the host's listener standing,
/// because the host only learns at its idle timeout.
#[test]
fn sigkill_still_leaves_the_host_listener_until_the_idle_timeout() {
    let fleet = Fleet::start();
    let port = free_port();
    let mut holder = Holder::start(&fleet, &[("--remote", remote_spec(port))]);
    holder.child.kill().expect("kill");
    let _ = holder.child.wait();
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        host_listens(port),
        "after SIGKILL the host keeps the -R listener (ADR-0071 consequences)"
    );
}
