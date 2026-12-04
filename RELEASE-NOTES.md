# Release notes

One section per release tag, newest first. Each section says what the tag
ships, which parts of it are signed, how to check any of that yourself,
and what is still unproven. A section whose heading reads `<tag>` is a
placeholder for the next tag; the commit that bumps the version replaces
it with that tag's name.

The GitHub Release page for a tag carries the commit list; this file
carries the parts that do not change commit to commit.

## `v0.10.1`

Every `qsh tunnel open` now stops cleanly on SIGTERM and SIGINT, with or
without `--supervise` (ADR-0071), and busy forwards on one connection no
longer delay interactive echo. No contract change beyond the exit status
below.

### Changes

- A holder without `--supervise` used to die on SIGTERM with the default
  disposition: exit 143, nothing sent to the peer. A `-R` holder's listener
  then stayed bound on the host until the 45 s idle timeout, so a restarted
  holder failed to bind for about a minute (53 to 61 s measured on a
  Windows hub). Now SIGTERM and SIGINT (on Windows Ctrl-C, `CTRL_BREAK` and
  console close) close every forward, send a best-effort
  `RemoteForwardClose` for each `-R`, close the connection so the peer gets
  `CONNECTION_CLOSE`, and exit 0. This covers a single forward, `--dynamic`
  and multi-forward calls. `--supervise` behaves as before.
- Exit status on SIGTERM or SIGINT is 0, not a signal status. A service
  manager or script that read the old signal death as the stop result sees
  0 instead.
- Splice pumps now yield to other tasks sooner when several of them are
  busy at once: each pump's share shrinks with the number of busy pumps,
  so four saturated forwards on one connection keep the PTY echo under the
  same bound as one (ADR-0070 개정 이력). One or two busy pumps keep the
  old 128 KiB step and single-stream throughput.
- No wire, envelope, `ErrorCode` or help text change.

### What is still unproven

- SIGKILL, a crash, power loss and a dead network still leave the host's
  `-R` listener until the 45 s idle timeout. A restarted holder can fail to
  bind in that window. A test pins this limit.
- Not measured on a Windows host: whether the same address can be bound
  again right after the host drops the listener. The tests run on Linux
  only; no CI job sends the Windows stop event.
- Not measured over an iroh relay path or during a heavy transfer: whether
  `CONNECTION_CLOSE` reaches the peer within the bounded close wait. If it
  does not, the host falls back to the idle timeout.
- The four-forward echo acceptance test once ran past its 180 s limit on a
  CI runner without reproducing locally in 36 runs. Its teardown is now
  bounded so a recurrence names the step that stalled.

Everything `v0.10.0` lists is still unproven too, except the echo margin
with four forwards, which this release addresses.

## `v0.10.0`

One `qsh tunnel open` can now carry several forwards over one connection
(ADR-0070). The `qsh.cli/v1` contract grows additively; a call with one
forward prints the same bytes as before.

### Changes

- `--local`, `--remote` and `--dynamic` repeat and mix in one call, up to
  32 forwards, opened in command-line order over a single connection. A
  machine that held one process per forward to the same peer can hold one
  process, one connection and one relay home link instead.
- A call with two or more forwards reports the new op `tunnel.open_many`,
  whose `data.forwards[]` holds one result per forward. A call with one
  forward still reports `tunnel.open` or `tunnel.dynamic`.
- By default the call is all or nothing: if any forward fails to open, the
  ones already open are closed and the call fails with that forward's
  error, its position in `details.forward_index`. `--allow-partial` keeps
  the forwards that opened and reports the failures as elements.
- Under `--supervise` one supervisor redials for the whole call and
  re-issues each `-R` on the new connection. A `-R` the host refuses on
  re-issue ends alone; the others keep running. Supervise and lifecycle
  lines on stderr gain an optional `forward_index` on multi-forward calls.
- Each forward is authorized and audited on its own, exactly as a separate
  call would be. Wire format and capabilities are unchanged, so older hosts
  serve these calls as they are.

### What is still unproven

- Whether one combined call comes back from sleep with a single reconnect
  on a real machine behind a corporate VPN (the `office` campaign).
- The four-forward echo acceptance test measured 6.6 ms locally but
  11.1 ms once on a CI runner against its 10 ms budget, then passed on a
  rerun. It runs four floods and both ends on one small runner; whether
  the miss was CPU contention or scheduling between forwards is not yet
  separated.

Everything `v0.9.4` lists is still unproven too.

## `v0.9.4`

A patch release for macOS hosts that run `qsh serve` as a LaunchAgent. No
contract change.

### Changes

- The macOS binary now embeds an `Info.plist` with the bundle identifier
  `io.qsh.qsh` and a Local Network usage string, and the release signs it
  under that identifier instead of `qsh`. Until now it was a bare binary
  with nothing to identify it from one release to the next, so macOS asked
  for Local Network access again after every upgrade of a `qsh serve`
  LaunchAgent. The first release with the plist is still a new program to
  macOS and asks once more.

### What is still unproven

Whether macOS keeps the answer across the next upgrade. Apple's TN3179 says
Local Network privacy tracks a program by its code signature but also
uses the main executable's UUID, which changes with every build. Only the
upgrade after this one will show which wins.

Everything `v0.9.3` lists is still unproven too.

## `v0.9.3`

A patch release that fixes a `qsh serve` that stopped answering over the
relay and never came back. No contract change.

### Changes

- `iroh` and `iroh-relay` are now 1.5.0. In 1.4.1, while the relay actor
  was stuck dialing a relay that never answered, it stopped reading its
  inbox. On a network whose NAT maps each destination to a different
  address, iroh reports a network change about every 20 seconds, and those
  messages filled the actor's channel (the log repeats `dropping message
  for relay actor, channel is full`). From then on, connections reached the
  daemon over the relay but their handshakes timed out. In the field, one
  `qsh serve` on an office peer stayed in that state for 13 hours, until it
  was restarted. iroh 1.5.0 serves the inbox while it dials and has a
  regression test for this case. Outbound connections from the same
  machine (`qsh tunnel open`, the supervised links) were not affected.
- `curve25519-dalek` is now 5.1.0 (RUSTSEC-2026-0620).

### Unchanged

- The `qsh.cli/v1` contract, the wire format and every file format load as
  before. No config key is added or removed.
- Send fairness on iroh connections: iroh 1.5.0 always round-robins
  streams of one priority and deprecated the switch qsh used to turn it on.

### What is still unproven

Everything `v0.9.2` lists, plus this: the fix comes from iroh's own test.
The 13-hour failure has not been reproduced against a qsh daemon, so only
a long run on the affected network will show it is gone.

## `v0.9.2`

A patch release that lets client connections reach a peer behind a
symmetric NAT directly. No contract change.

### Changes

- Client commands (`exec`, `attach`, `cp`, `tunnel open` and the rest) now
  ask the router for a port mapping when they open an iroh endpoint, the
  same way `qsh serve` has since `v0.8.0`. Until now only the daemon did, so
  a connection from a home machine to a peer behind a fully symmetric NAT
  stayed on the relay every time: in our field logs, 2,507 of 2,507 such
  connections from one client and 1,578 of 1,578 from another. With a
  mapped address in its candidate list the client can be reached by the
  peer's punch, as the daemon already could. See ADR-0069.
- The dial does not wait for the mapping. The connection starts on the
  relay as before and moves to the direct path once the mapping is up. A
  command that finishes in under a second may end before that happens.
- The mapping is deleted when the client exits. After a crash the router
  drops it when its lifetime runs out (one hour for PCP, two for NAT-PMP
  and UPnP).
- `[iroh].portmap = false` turns the mapping off for clients as well as
  for the daemon.
- When `qsh pair ssh` streams a binary to a macOS remote, it no longer
  clears `com.apple.quarantine` on it. A file written by `cat` and `cp` never carries
  that attribute, so there was nothing to clear.
- `url` is now 2.5.9 (RUSTSEC-2026-0592).

### Unchanged

- The `qsh.cli/v1` contract, the wire format and every file format load as
  before. No config key is added or removed.

### What is still unproven

Everything `v0.9.1` lists, plus this: the client mapping has unit tests only.
A host whose default gateway is not the router (a VM in NAT mode, such as
WSL2 by default) gets no mapping and stays on the relay.

## `v0.9.1`

A patch release that fixes router port mapping on hosts with more than one
network interface. No contract change.

### Changes

- `qsh serve` now runs its own port-mapping client. iroh's built-in one only
  tried UPnP, sending SSDP from `0.0.0.0`, and on a host with several
  interfaces (the Windows case that showed it) the discovery left through
  the wrong one and no mapping was made. The daemon now probes PCP and
  NAT-PMP first and falls back to UPnP, and keeps the mapping alive.
- The mapped address is advertised like a configured address, so peers
  behind other NATs can dial it directly. See ADR-0064's revision history.
- The log says what the router offered (`router port-mapping protocols
  found`) and when the mapped address is published (`advertising the
  address the router mapped`).

### Unchanged

- The `qsh.cli/v1` contract, the wire format and every file format load as
  before. No config key is added or removed.

### What is still unproven

Everything `v0.9.0` lists, plus this: the mapping was measured on one
Windows host behind one router. Other routers, and routers that offer only
UPnP, have only the unit tests.

## `v0.9.0`

A minor release that removes reverse connections and qsh's own hole
punching. NAT traversal is left to the iroh route (ADR-0061 to ADR-0064):
pin a host's key and `qsh` reaches it over a relay, and goes direct when
iroh can punch through or the daemon has mapped a port. See ADR-0068. The
release also records iroh path changes in the audit log (ADR-0067).

### Removed

- Reverse connections: `qsh listen` (with or without `--serve`),
  `qsh serve --to` and `--name`, the hidden `qsh reverse`, controller
  registration, the reverse registry and routing through it, and the
  combined listen-and-serve endpoint (ADR-0059).
- The surfaces that only served them: `qsh setup listener`,
  `qsh setup host --to`, `qsh pair ssh --reverse`, the `listen` and
  `reverse` modes of `qsh service install` and `qsh service run`, and the
  local control daemon with its `qsh.local.v1` protocol.
- qsh's own hole punching (ADR-0054): the client's punch route, the
  mediator and target services, and `--rendezvous`.
- Each removed command and flag still parses. It exits 255 with
  `UNSUPPORTED`, `details.reason` is `"reverse_retired"`, and the message
  names the replacement: run `qsh serve` on the target and pin its key.
  `qsh listen` and `qsh setup listener` are hidden from `--help`, and their
  man pages are gone.
- `--no-punch`, `[punch].mode` and `qsh trust rendezvous` still parse and
  do nothing.

### Changes

- `qsh serve` refuses to start when `config.toml` still has `[serve].to` or
  `[reverse].controller`, so a device that used to dial out does not start
  listening on `[::]:4433` without anyone noticing.
- `qsh doctor` has a new finding, `reverse_config_retired` (warn). It names
  the leftover keys (`[listen]`, `[serve].to`, `[reverse]`,
  `[recovery].reverse_min_dead_after_ms`, `[recovery].reverse_strikes`) and
  any leftover `listen` or `reverse` service unit. `qsh config set` on those
  keys returns `UNSUPPORTED`. `qsh config unset` still works, so you can
  clean them up.
- Leftover `[listen]` and `[reverse]` tables no longer make doctor judge a
  device a server (ADR-0066).
- `qsh hosts` lists only hosts this device dials itself. `qsh tunnel list`
  returns an empty list and `qsh tunnel close` reports `closed: false`,
  because the only tunnels they managed lived in the removed daemon.
- `qsh serve` writes an audit record for each iroh connection's path:
  `action` `connect`, `resource` `path`, with `peer_path` `direct` or
  `relay`. It writes one when it starts watching the connection, and one
  each time the path moves between relay and direct. A new kind must hold
  for two one-second samples, and a connection gets at most 16 change
  records. Read them with
  `qsh audit --action connect --resource path`. The record is an
  observation: a failed write never closes the connection. See ADR-0067.

### Unchanged

- The `qsh.cli/v1` contract, the wire format and every file format load as
  before. No field is removed. `connection_mode: "reverse"` and `lost_at`
  just stop appearing. The trust role `reverse` and the ACL action
  `host.reverse` still parse and now have no effect. Doctor's reverse and
  punch finding codes stay in the vocabulary and no longer fire.
- `qsh serve` still answers an old `qsh serve --to` with `UNSUPPORTED`, as
  it did before. Every build still advertises the `punch.v1` capability,
  which now means "understood, not performed".
- `-R` tunnels (`forward.remote`), jumps through `qsh serve` hosts, direct
  dialing by address, and the iroh route work as in `v0.8.2`.

### Upgrading

- Before upgrading, run `qsh service status` on every device and
  `qsh service uninstall` any `listen` or `reverse` unit. Otherwise a unit
  that restarts on exit will keep hitting `UNSUPPORTED`.
- Move a reverse-only device to `qsh serve` and pin its key on the
  devices that reach it: `qsh trust add <name> --key ...`.
- A network that blocks the relay (TCP 443) and does not let a device be
  reached by address leaves no way in. Reverse connections and qsh's
  punching used to cover that case. You can run your own relay with
  `[iroh].relay_url`.

### What is still unproven

Everything `v0.8.2` lists, plus these:

- The path records are tested with a fake path source. On real networks,
  the relay-to-direct moves were measured before this release
  (ADR-0064's revision history), but the records themselves have not yet
  been read from a device that moved.
- The Windows-only test files were only built in CI, never on a
  developer machine.

### Assets and signing

Unchanged from `v0.8.0`, with `v0.9.0` in the asset names.

## `v0.8.2`

A patch release on top of `v0.8.1`. `qsh doctor` no longer warns about a
pin that the iroh route can dial by its key.

### Changes

- A pin written the way `v0.8.0` writes it (name, key and role, no address)
  made `qsh doctor` report `host_pinned_without_address` as a `warn`, although
  `qsh` reaches that host over the iroh route with no address at all. On a
  client-only device with such pins, `overall` came out `warn` instead of
  `ok`. Doctor now skips a pin that this command would dial over the iroh
  route: the pin has a key, its `routes` include `iroh`, and neither
  `--no-iroh` nor `[iroh].mode = "off"` turns the route off. With the route
  off, the finding comes back. See ADR-0063 (revision history) and
  `docs/CLI.md` §6.17.
- No change to `qsh.cli/v1`, the wire format or any file format.

### Upgrading

- Nothing to do. A script that gated a client-only device on
  `qsh doctor --fail-on warn` and failed on this finding now passes.

### What is still unproven

Everything `v0.8.1` lists, except the first item: `v0.8.1` was run on the
client-only laptop (Dave-MBP16) and judged it a client with basis
`no_server_signal`. That run is what found the finding this release fixes.

### Assets and signing

Unchanged from `v0.8.0`, with `v0.8.2` in the asset names.

## `v0.8.1`

A patch release on top of `v0.8.0`. `qsh doctor` now tells a client-only
device from a server, and no longer reports server problems on a device that
only dials out.

### Changes

- `qsh doctor` judges each device as a `client` (it only dials out) or a
  `server` (it takes inbound connections), and says which in the report:
  `data.mode` is `"client"` or `"server"`, and `data.mode_basis` says why.
  The human output prints it on the line after `overall`, for example
  `mode: client (no_server_signal)`. See ADR-0066.
- Before, doctor treated every device as a server. A laptop that runs no
  `qsh serve` or `qsh listen`, with `role none` pins and an `acl.toml` that
  your deployment renders for every device, reported
  `acl_principal_unmatched` for each pin with no row, and `acl_policy_missing`
  once the file was gone, both as errors, plus `service_not_registered`. It
  now comes out `ok`, with or without the file.
  `qsh doctor --fail-on error` exits 0 on it.
- What makes a device a server, in the order doctor looks: a `[serve]`,
  `[listen]` or `[reverse]` table with a key in `config.toml`; a registered
  service unit (any of `serve`, `listen`, `reverse`); a `serve.json`, even
  one a crashed `qsh serve` left behind, or a live `qsh listen`; a pin whose
  role is not `none`; a live invite that pins a role other than `none`. Any
  one of them makes the device a server. With none of them it is a client.
  An `acl.toml` is not a sign either way, because deployments put one on
  every device.
- You can set the judgment. `qsh doctor --mode auto|client|server` for one
  run, or `qsh config set doctor.mode client|server` for the device. The flag
  wins over the key, the key wins over what doctor infers. A new device
  that has not started `qsh serve` yet and has no pin with a role looks like
  a client; give it `--mode server` or `doctor.mode = server` to get the
  server checks. `qsh serve` and `qsh listen` still print their own startup
  diagnostic for a missing or broken `acl.toml`, and the ACL itself still
  denies everything it does not allow.
- A device judged a client leaves out the checks that only matter for
  inbound connections: `acl_policy_missing`, `acl_principal_unmatched`,
  `acl_ca_auth_path_missing`, `acl_forward_socks_ineffective`,
  `acl_file_paths_missing`, `service_not_registered`,
  `service_restart_drops_sessions`, `systemd_linger_disabled`,
  `launchagent_session_scoped`, `logon_task_session_scoped`,
  `keystore_session_bound`, `bindv6only_blocks_ipv4`,
  `listen_serve_ignores_serve_bind`, `serve_unit_beside_listen_serve` and
  `agent_dir_unusable`. `acl_policy_invalid` still shows, as a `warn`
  instead of an `error`: a file that does not parse would deny everything if
  the device ever served. Every other check runs as before, so an expired
  certificate or a clock that is off is still an error on a client.
- A server device gets the same report as before.
- `qsh setup host`, `qsh setup host --to` and `qsh setup listener` ask doctor
  to judge the device a server, so their `complete` stays `false` without an
  `acl.toml` or a role, as in `v0.8.0`. `qsh setup client` leaves the judgment
  to doctor, so a client-only device finishes with `complete: true` and no
  exemption. The exemption from ADR-0038 stays for a client that also serves.
- `qsh.cli/v1` gets `mode` on the `doctor.run` request and `mode` and
  `mode_basis` on its data, all optional. No new error code, no new finding
  code. `config get`, `config set` and `config list` know the new key
  `doctor.mode`.
- A jump chain whose path is healthy no longer falls back to the stream
  carrier after an idle gap. The silence clock ignores any send within 200 ms
  of a received datagram, where before it ignored only the first one. When two
  datagrams arrived in one batch, the inner endpoint's two ack-only replies
  both started the clock, and on Windows 12 of 20 runs of the idle-gap test
  failed (0 of 30 after the fix). A real blackhole is still detected within
  the window plus 200 ms. See ADR-0058, decision 1 (revision history).
- Test only: `qsh doctor` on a device with `role none` pins and no
  `acl.toml` is now pinned by a regression test (it reports
  `acl_policy_missing` and not `acl_principal_unmatched`, as a server).

### Upgrading

- A script that gates a client-only device on `qsh doctor --fail-on error`
  or on `overall` used to fail there and now passes. If one of your devices is
  a server that shows none of the signs above, doctor now judges it a client
  and its `acl_policy_missing` is gone from the report. Set
  `doctor.mode = server` on it, or pass `--mode server` in the script.
- Nothing else changes for a device that serves.
- Every file that loaded under `v0.8.0` loads the same way. `doctor.mode` is
  unknown to `v0.8.0`, which ignores it (and reports it as `config_unknown_key`).

### What is still unproven

Everything `v0.8.0` lists, plus these items:

- The judgment was tested against temporary config directories, injected
  service-unit locations and a fake `$HOME`. It was not run against the
  devices that motivated it (the client-only laptop), so it is not checked
  that each of their files and processes reads as "no server signal".
- A running `qsh listen` is detected through its localctl endpoint in the
  runtime directory. On Windows that is the named-pipe listing, which was
  not exercised in this release's tests.

### Assets and signing

Unchanged from `v0.8.0`, with `v0.8.1` in the asset names.

## `v0.8.0`

A minor release that changes defaults so a typical device needs no
`config.toml`, no `acl.toml`, and a `trust.toml` pin of three lines.

### Changes

- `qsh serve` and `qsh listen` bring up their iroh endpoint when
  `[iroh].enable` is not set. Before, you had to write `enable = true`.
  `enable = false` still keeps the daemon off every relay, and so does
  `--no-iroh` on `qsh serve` or `qsh listen` for one run. `qsh serve
  --on-demand` never opens an endpoint. A daemon that is on only because
  `enable` is unset keeps running when the endpoint cannot be set up and
  says so on stderr; a written `enable = true` still stops it with
  `CONFIG_ERROR`. See ADR-0063.
- A `[[peer]]` in `trust.toml` is valid with just a `key` (the peer's
  Ed25519 public key, 64 hex characters, the same value as its iroh endpoint
  id). Its `fingerprint` is derived from the key. If a pin has both, they
  must match, as before; a pin with neither is `CONFIG_ERROR`. `address`
  and `added_at` can be left out. `routes` can be left out too: a pin that
  has a key and no address defaults to `routes = ["iroh"]`, and every other
  pin keeps the old default (direct and hole punching only). A `routes`
  line you write wins, an empty list included.
- A pin is now three lines:

  ```toml
  [[peer]]
  name = "office"
  key  = "<iroh endpoint key>"
  role = "tunnel"
  ```

- What qsh writes is shorter. A pin it creates or changes has no empty
  `address`, no `added_at` when there is none, no `routes` equal to the
  default, and no `fingerprint` when it has a `key`. A pin it leaves alone
  is written back as it was read, and a pin it changes keeps the lines its
  table already had. The one case where qsh adds `routes = []` is a key
  taken from `qsh trust add --cert-file` for a pin with no address, so that
  pin keeps not using the relay.
- `trust.list` and the other `qsh.cli/v1` outputs are unchanged: they still
  carry `fingerprint`, `address` and `added_at`, filled in. No new fields,
  no new error codes. `acl.toml` stays optional and is read as before;
  default-deny and the rule that a pin with no `role` grants nothing are
  unchanged.
- The `--no-iroh` flag now also keeps the iroh endpoint of `qsh serve` and
  `qsh listen` down. The registration dial of `qsh serve --to` still
  follows `[iroh].mode` only.
- A daemon (`qsh serve`, `qsh listen`) now asks the router for a port
  mapping through UPnP, NAT-PMP or PCP and advertises the mapped address with
  its other addresses. A peer behind a fully symmetric NAT, where hole
  punching cannot start, can send first to that address and connect
  directly. In a field test on 2026-11-13, the same two machines connected
  directly 43 times in 50 with iroh's port mapping on, and could not with
  0.7.x, which left it out of the build. The setting is `[iroh].portmap`;
  unset means on. While the daemon runs the router has one UDP entry
  described as `iroh-portmap`, and the daemon sends UPnP, NAT-PMP and PCP
  requests to the default gateway at start and after a network change. A
  router that supports none of them does not answer, and the daemon runs as
  before. Set `[iroh].portmap = false` and restart to leave the router alone.
  `[iroh].enable = false` and `--no-iroh` have no endpoint and so no mapping.
  Client commands (`qsh exec`, `qsh attach`, `qsh serve --to`'s registration
  dial) never ask for a mapping. This builds the iroh `portmapper` feature in,
  which adds `portmapper`, `igd-next` and a few small crates. All are MIT or
  Apache-2.0 except `attohttpc` (MPL-2.0, used unmodified), which has its own
  exception in `deny.toml`. See ADR-0064, which revises ADR-0054's decision not to use these
  protocols for the daemon endpoint.

### What changes on the network

A daemon with no `[iroh]` section now keeps one HTTPS (TCP 443) connection
to one of n0's public relays open (`aps1-1`, `usw1-1`, `use1-1`, `euc1-1`
under `relay.n0.iroh.link`, the fastest that answers). The relay sees
ciphertext, your endpoint id, and when and how much you connect. Public
relays have rate limits and their terms can change. A network that blocks
outbound TCP 443 to those hosts leaves the endpoint without a home relay;
the direct UDP listener is unaffected. To opt out, write this in
`config.toml`, or run `qsh config set iroh.enable false` and restart:

```toml
[iroh]
enable = false
```

The same daemon also talks to your router. At start, and again after a
network change, it sends UPnP (SSDP multicast plus HTTP to the gateway),
NAT-PMP and PCP requests to the default gateway, and if the router agrees it
holds one UDP mapping described as `iroh-portmap` until the daemon stops
(or, after a crash, until the router's lease of at most two hours runs out).
Anyone on the LAN can see that traffic, and a host firewall or macOS may ask
about local network access. IPv4 only. To keep the relay but leave the router
alone:

```toml
[iroh]
portmap = false
```

### Upgrading

- Daemons contact n0's public relays by default now. If your policy does
  not allow that, set `[iroh] enable = false` before you restart the new
  binary, or start the daemon with `--no-iroh`. A config that already
  says `enable = false` behaves as before and contacts no relay.
- Daemons also ask the router for a port mapping by default (see above).
  Where a router entry or LAN UPnP traffic is not acceptable, set
  `[iroh] portmap = false` before you restart the new binary. The key is
  unknown to `v0.7.x`, which ignores it.
- A pin with a key, no address and no `routes` line, for example an
  inbound-only client pin whose key qsh filled in after a direct connection,
  is now a pin the relay route can dial. `qsh exec <that name>` used to
  fail with `HOST_NOT_FOUND` and now tries the relay. Write `routes = []`
  on the pin to keep the old behavior.
- Every file that loaded under `v0.7.x` loads the same way. A file that
  uses the shorter pin form does not load in `v0.7.x` (it needs a
  `fingerprint`), so upgrade every device that reads a shared `trust.toml`
  before you write short pins into it. For the relay route to work both
  ends need `v0.7.2` or later (see its notes).
- `[serve].bind` already defaults to `[::]:4433`. `[identity].key_store`
  defaults to `auto`, not `file`: the platform store when it works and a
  file when it does not. Neither default changed.

### What is still unproven

Everything `v0.7.2` lists, plus these items:

- No test starts a daemon on its default relays. The daemon tests use an
  in-process relay or switch the endpoint off, and the default-on path is
  checked by reading the settings a default config produces.
- Whether a daemon with no reachable relay (TCP 443 blocked) logs and
  retries in a way that is quiet enough was not measured.

### Assets and signing

Unchanged from `v0.7.2`, with `v0.8.0` in the asset names.

## `v0.7.2`

A patch release on top of `v0.7.1`. The iroh relay route no longer depends
on one relay being up.

### Changes

- On 2026-11-13 the default relay, `aps1-1.relay.n0.iroh.link`, went down
  (TCP connections refused). qsh pinned that one relay, so every iroh link
  died with it while n0's other relays were fine. qsh now keeps a list of
  candidate relays. By default the list is n0's four public relays:
  `aps1-1`, `usw1-1`, `use1-1` and `euc1-1` under `relay.n0.iroh.link`.
  A daemon (`qsh serve`, `qsh listen`, `qsh serve --to`) homes on the
  candidate that answers fastest. When that relay stops answering for
  three seconds, the daemon asks iroh to measure the candidates again and
  moves to another one, without a restart or a config change. In the
  in-process tests the move takes about three seconds; iroh's own timer
  did not move the daemon within 20 seconds. A client dial offers every
  candidate in the host's address, so it reaches the host wherever it is
  homed, and a dead or silent candidate does not use up the dial time.
  Discovery stays off: the candidates come from your configuration, and
  nothing is published or looked up. See ADR-0062 and protocol §22.11.
- `[iroh].relay_url` takes one URL as before, or a list of up to eight
  (`relay_url = ["https://a.example", "https://b.example"]`).
  `qsh config set iroh.relay_url "https://a.example,https://b.example"`
  writes the list. One URL means one relay and no failover. An empty list,
  a URL that is not `https`, or more than eight entries is `CONFIG_ERROR`.
- A pin's own `relay` (`qsh trust iroh --relay`) is still one URL. A pin
  that has one dials only that relay and does not fail over. Leave it
  unset to use the device's list.
- `details.iroh.reason` is `relay_unreachable` only when no candidate
  could be reached. If one candidate answers a check, no relay reason is
  given; if a reachable one fails at TLS or the WebSocket upgrade, that
  stage is the reason.
- `serve.json`'s optional `iroh` object gains `relays`, the candidate list.
  `relay` is the relay the endpoint was on when the file was written.

### What changes on the network

A client dial connects to every candidate relay, so by default it talks to
four n0 hosts instead of one. Set `iroh.relay_url` to a single URL to keep
the old behavior. If you run your own `iroh-relay`, list it alone, or list
it next to n0's relays if you want n0 as a fallback; the daemon picks by
latency, not by order.

### Upgrading

Upgrade both ends. A `v0.7.1` or older client dials only `aps1-1` unless
its `relay_url` says otherwise, while a `v0.7.2` daemon homes on whichever
candidate answers fastest (with `aps1-1` down, never that one). The old
client then cannot reach the new daemon. A `v0.7.2` client reaching an old
daemon works, since the daemon's relay is among the four it offers.
A pin created with `qsh trust iroh --relay <url>` keeps naming that one
relay and does not fail over. Run `qsh trust iroh <name> --off` and then
`qsh trust iroh <name>` (the key stays) to clear its `relay` and use the
device's list.

### What is still unproven

Everything `v0.7.1` lists, plus these items:

- The failover was tested against two in-process relays on loopback, with a
  relay stopped under a running daemon, one relay down from the start, and
  one that accepts TCP and never answers. It was not run against the public
  n0 relays, and not on the corporate network (corp VPN) behind which the
  relay route was measured. On the public relays, which answer address
  discovery, a net report should end sooner than in the tests.
- Moving from a relay to a direct path is unchanged by this release. The
  `v0.7.0` item about that upgrade still stands.
- What happens to a connection that is already up when its relay dies was
  not measured. The tests cover the new dial and the recovery re-dial that
  starts right after the relay dies, not the old connection's last moments.

### Assets and signing

Unchanged from `v0.7.1`, with `v0.7.2` in the asset names.

## `v0.7.1`

A patch release on top of `v0.7.0`. It fixes one cause of intermittent
failures on the iroh relay route.

### Fixes

- `qsh serve` and a separate `qsh listen` on one machine, both with
  `iroh.enable = true`, shared the device key and so one iroh endpoint id.
  A relay keeps one home connection per id, so the later process took the
  relay from the earlier one without an error. A client dial then landed
  on whichever process held the relay at that moment, and a `listen`
  closes a connection that is not a host request ("punch done"). The
  client saw `CONNECTION_FAILED` or `no response from <host> over the
  iroh relay route`, intermittently, because the two processes could take
  the relay back from each other. Now one process per state directory
  opens the endpoint, guarded by an advisory lock on `iroh-endpoint.lock`.
  A second daemon starts without the relay endpoint and prints why. Use
  `qsh listen --serve` to serve and control from one process, or set
  `iroh.enable = false` for one of them. See protocol §22.9.
- A long-running `qsh serve` or `qsh listen` with `iroh.enable = true` did
  not keep telling peers its public address, so a relay connection to it
  never moved to a direct path through a network that passes UDP only for
  flows both sides send into. iroh rebuilds the address set from every net
  report (every 20 to 26 seconds in a daemon), and on the later runs its
  QUIC address discovery probe to the public n0 relay often times out
  (about half of them in one measurement, every one in a capture of a
  long-running daemon). A report without the probe's answer dropped the
  public address, so a client that dialed in during the gap saw only the
  daemon's private addresses in its `remote_candidates` and neither side
  started punching. The daemon endpoint now keeps the last public address
  a report found, replaces it when a report finds another, and drops it
  after ten minutes without a confirming report. In a network-namespace
  lab with two masquerade NATs and the relay refusing the daemon's
  address discovery after the first report, `v0.7.0` showed the client only
  the private address and stayed on the relay; with the fix the client saw
  the public address and moved to a direct path. See protocol §22.10.

### What is still unproven

Everything `v0.7.0` lists, plus these items:

- Whether the public-address fix is enough on the corporate network
  (corp VPN) that passes UDP only for flows both sides send into was not
  measured there; the namespace lab models that filter with masquerade
  NATs. If a field pair still stays on the relay after `v0.7.1`, capture
  `RUST_LOG=iroh=debug` from both ends and check that the client's
  `remote_candidates` for the host include its public address.
- A first relay dial that hangs until the dial budget ends is not
  retried. It is still possible when the relay's first connection stalls.
- The `unable to send to relay actor, already closed` warning at client
  exit comes from iroh's shutdown order. It was not reproduced and qsh
  does not filter it.

### Assets and signing

Unchanged from `v0.7.0`, with `v0.7.1` in the asset names.

## `v0.7.0`

A minor release on top of `v0.6.0`. It adds an optional iroh relay route
(M28, ADR-0061) for hosts that a direct dial and hole punching cannot
reach, and fixes a false fallback in jump chains (ADR-0058). The relay
route is off until you enable it, so a setup that does not use it sees one
change only (see "Behavior changes to expect").

### Behavior changes to expect

- After a direct or punched connection passes a pin check, the client
  writes the host's public key as `key` into that pin in `trust.toml`,
  under the file lock and only when the pin has none. It never creates a
  pin and never overwrites a key. The write goes through the same code as
  other `trust.*` edits, so hand-written comments and layout in
  `trust.toml` are normalized on that first write. Pairing and
  `trust add --cert-file` fill the key the same way.
- A jump chain on a healthy path no longer falls back to the carrier
  stream after an idle gap (see "Fixes").

### New features

- Optional iroh relay route (M28, ADR-0061). For a pinned host, a relay
  route can reach it when UDP is blocked and an iroh relay is reachable
  over HTTPS. On the host, `iroh.enable = true` makes `qsh serve` and
  `qsh listen` open an iroh endpoint beside the UDP socket. On the client,
  `qsh trust iroh <name> [--relay <url>] [--key <hex>] [--off]` adds
  `routes = ["iroh"]` to a pin, and `--no-iroh` or `iroh.mode = "off"`
  skips the route.
- Route order. The direct dial and hole punching go first. The relay
  starts beside them after `iroh.head_start_ms` (1000 ms), and the first
  connection that stands wins. A pin with no address goes straight to the
  relay. The client remembers a blocked direct route per pin (ten minutes,
  doubling to an hour, cleared on a network change) in `route-cache.json`
  and skips it while the memory holds.
- `qsh serve --to` can register with a controller over the relay. The
  controller applies the same `host.reverse` check as for a direct
  registration and records the iroh peer in the audit log.
- Sessions resume across routes, because resume is keyed on the peer's key
  and not on its address.
- When the relay stage fails, errors carry `details.iroh.reason`
  (`relay_unreachable`, `relay_tls`, `relay_upgrade` or
  `no_relay_configured`). The reason comes from probing the relay from the
  outside (resolve, connect, TLS, `/ping`, upgrade). The probe runs only
  when the deadline leaves room for it, and not when the peer was missing
  or refused the connection.
- The default relay is the public n0 relay, which has rate limits. Set
  `iroh.relay_url` or `--relay` to use your own `iroh-relay`. The relay
  sees ciphertext, both endpoint ids and timing. Relay TLS is checked
  against the OS trust store. Hosts with a private CA and `-J` chains
  cannot use the route.
- The release binaries include iroh by default, so they carry more
  dependencies than `v0.6.0`.

### Fixes

- Per-process client key and in-band proof. A client used to open its iroh
  endpoint with the device key, so two qsh processes on one machine shared
  an endpoint id and the relay dropped whichever connected first. The
  client now opens each endpoint with a random key and proves its qsh
  identity inside the connection. One unidirectional stream carries 97
  bytes (version, public key, signature), and the signature covers this
  connection's TLS exporter and both endpoint ids. The host decides pin,
  role, ACL, audit and admission from the proven key, and closes with
  `0x1001` when the proof is late, wrong or not a pin. Daemon endpoints
  still use the device key as their endpoint id.
- Close latency. Short iroh commands waited about a second at exit, even on
  loopback. The relay never answers the close of the address-discovery
  connection, so iroh waited out the closing period. `wait_idle` now waits
  at most 150 ms for the peer's `CONNECTION_CLOSE` and closes the endpoint
  in the background. A process-wide handle keeps a closing endpoint alive,
  which stops the drop error that was logged at exit.
- Direct fallback for a resting pin. When iroh cannot stand within 2
  seconds (half that for a short dial), the direct dial and punching now
  start beside it, so the fallback fits inside the deadline. The relay
  diagnostic no longer skips the proxy when it checks TCP.
- Jump silence clock (ADR-0058 decision 1, amended). The first datagram
  sent after one was received no longer starts the silence clock, so an
  ack-only reply after an idle gap on a healthy path does not trigger the
  silence fallback. A real blackhole is still detected within the
  deadline, because the clock starts at the second send.

### Interoperability

- The wire format change is additive. The only new wire element is the
  97-byte client proof, which exists only on the iroh route. No tag or
  field number was reused, and no capability string was added.
- `v0.6.0` and earlier peers keep working for everything they supported.
  The relay route needs `v0.7.0` on both the client and the host. The pin
  `key` field is optional, and an older client ignores it.

### Contract changes

- `qsh.cli/v1` and `qsh.event/v1` stay additive-only. New optional fields:
  `routes`, `relay` and `key` on pins, `peer_path` and `relay` on audit
  records of iroh connections, `iroh` on `serve.json`, and `details.iroh`
  (with `reason`) on errors. New operation: `trust.set_iroh`. A refusal by
  the host is `AUTH_FAILED` with `details.category: "remote_rejected"`. No
  existing field changed type or was removed. No new `ErrorCode`.
- New config keys: the six `[iroh]` keys, listed in `docs/CLI.md` §6.23.
  New global flag: `--no-iroh`.
- Three new append-only fixtures: `audit.query.iroh_relay.json`,
  `trust.list.iroh.json` and `trust.set_iroh.json`. Existing fixtures and
  `capabilities.json` are unchanged.
- The man pages in `docs/man/` were regenerated, and `qsh-trust-iroh.1` is
  new.

### Assets and signing

Unchanged from `v0.6.0`: the same nine assets plus `SHA256SUMS`, with
`v0.7.0` in the names. `.github/workflows/release.yml` is identical to the
one that built `v0.6.0`.

### What is still unproven

Everything `v0.6.0` lists, plus these items:

- The iroh relay route has been tested only against an in-process relay.
  A standalone probe connected through a TLS-intercepting corporate VPN to
  a home machine, but qsh itself has not run on that network or any other
  real one. The head start, the route memory and the relay's rate limits
  are unmeasured in the field.
- The upgrade from a relay path to a direct path inside qsh is not tested
  directly. The standalone probe saw it happen, but no qsh test does.
- Pairing over the relay, the effect of relay latency on the silence
  rules, and discovery traffic have no test.
- The jump silence fix has a unit test and an acceptance test that was
  previously ignored. It has not run against a real multi-hop chain.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.6.0`

A minor release on top of `v0.5.8`. It ships the P2 milestones M21 to M26
(ADR-0050 to ADR-0058), the combined `listen --serve` endpoint (M27,
ADR-0059), and a security fix for direct dials (ADR-0060). Upgrade your
clients. The fix is client-side, and it changes which servers a client
accepts (see "Security fix" and "Behavior changes").

### Security fix

- A client that dialed a host by name accepted any server whose key was
  pinned anywhere in the client's trust store, not only the key pinned
  under that name. Take a client C with three pins: `ctl` (host A's key and
  address), `other` (host B's key and address) and `mm` (host A's key with
  host B's address). `qsh exec mm -- …` ran on B, and B's audit log
  recorded an allowed `exec.run` from C. Authentication itself was not
  bypassed, because B is a host C had pinned. But a name no longer meant
  one key, so a command, a piped secret, a `qsh cp` upload or a `-L`
  tunnel could land on a different pinned machine than the name promised.
  Editing a `hosts.toml` address or one `trust.toml` address field was
  enough to trigger it. It was reproduced on 0.4.3 and the same code path
  was still in `v0.5.8`.
- A direct dial by name now accepts only the server whose key matches that
  name's pin. The check runs inside the TLS handshake, so a wrong server
  gets no client certificate and no stream, and its audit log records
  nothing. It covers `exec`, `session open`, `attach`, `cp`,
  `capabilities`, `tunnel open` (including supervised redials), the
  interactive form and its session recovery, the route and SSH-bootstrap
  revival paths, and the registration dial of `qsh serve --to`. Jump hops
  and hole punching already bound each step to its pin (ADR-0056, ADR-0054)
  and are unchanged. The refusal is the existing `AUTH_FAILED` with
  `details.category: "untrusted"`. There is no new error code and no new
  JSON field.
- A name with no pin (for example a name that exists only in `hosts.toml`,
  or a controller that trusts only a CA) now accepts only a server whose
  certificate chains to the trusted CA. It no longer accepts a server that
  is pinned under some other name.
- Servers are not affected: a server still accepts any client whose key is
  pinned or chains to its CA, and the ACL decides what that client may do.
  Upgrading clients is what closes the hole. An old client talking to a new
  server stays exposed.

### Behavior changes to expect

These follow from the fix and can break setups that worked before.

- A name whose address belongs to a different pinned host now fails with
  `AUTH_FAILED` (`untrusted`). If you meant to reach that host through an
  alias, re-pin the alias to that host's key.
- A pinned host whose key was replaced, including a new key signed by your
  CA, is refused under its old name. A CA signature on the same key keeps
  working, because the pin is the SPKI hash and `qsh cert issue` does not
  change it. A new key needs re-pinning through the normal path, for
  example `qsh pair ssh --replace-pin`.
- A `hosts.toml` name with no pin that points at a self-signed host which
  you had pinned under another name is refused. Pin the host under that
  name, or use the pinned name.
- A pin whose fingerprint cannot be read gives `CONFIG_ERROR`. It is not
  treated as an unpinned name.
- A long-lived supervised tunnel or a session in recovery keeps the pin it
  started with. If that pin is replaced meanwhile, the redial is refused
  until the command is started again.
- `qsh service install` now activates the unit by default. `--no-activate`
  restores the old write-the-file-only behavior (ADR-0051).
- In an interactive terminal, `--screen-sync` defaults to `auto`, and the
  status line defaults to on. When the host supports screen sync, the
  client draws the host's screen state instead of replaying its bytes.
  `--screen-sync=off` restores the byte path. `--json`, `--jsonl`, `exec`,
  `session read`, tunnels and `qsh cp` are unchanged.

### New features

- First connection without setup, and `ssh` compatibility (M21,
  ADR-0051). `qsh [ssh options] [user@]host [command…]` follows `ssh`
  syntax. It reads `~/.ssh/config` through `ssh -G` and takes `-l -p -i -F
  -o -C -4 -6 -J -t -T -tt -N -f -E -e`. It rejects the options it cannot
  honor (`-X -Y -W -M -S -O -w -b -B -c -m -Q`). Usage errors exit 255 as
  `ssh` does. The escape sequences follow `ssh` (`~.` ends the session and
  exits 255, `~d` detaches, plus `~^Z`, `~#`, `~&`). A trailing command
  runs in the remote account's shell through the new `shell_command` field,
  so Windows hosts take it too. On a first connection, one command finds
  the remote `qsh`, or installs it with your consent into `~/.local/bin`
  (`--install-remote`), starts a user-level `qsh serve` on demand, pins the
  keys, and then connects over QUIC. `qsh service install` activates by
  default, and `--always-on` runs the per-OS recipe for staying up after
  logout. New: `qsh config get|set|unset|list`, `qsh trust allow|deny`
  (grants finer than a role), and pin replacement on re-pairing.
- Screen-state sync and adaptive transport (M22, ADR-0052). In the
  interactive form the host keeps the terminal state and sends the client
  only the difference from the current screen. A reattach gets one current
  screen. When output backs up, intermediate screens are skipped.
  Scrollback lines that scroll off the top still reach the local terminal.
  Updates use QUIC DATAGRAM with a stream fallback. An adaptive policy,
  computed from connection statistics, sets bulk-transfer yielding, the
  update interval, the carrier, the prediction switch and a shorter
  keep-alive after NAT rebinding. `qsh doctor <host>` now reports a
  measured `data.transport`.
- Local echo prediction and status line (M23, ADR-0053). Typed
  characters are drawn at once, underlined until the host confirms them,
  and turned off for echo-off input, full-screen programs and repeated
  mispredictions. Secret input is never drawn. When the host stops
  answering, the top line shows `qsh: last reply Ns ago`. Flags are
  `--predict=auto|always|never` and `--status-line=on|off`, with config
  keys under `[interactive]`.
- Hole punching (M24, ADR-0054). A client that cannot reach a host
  directly asks a peer both can reach (a rendezvous, normally the
  controller a `qsh serve --to` host registered with) to exchange
  candidate addresses, then both sides send at once and the first
  completed handshake is used. There is no relay, TURN or public STUN
  server. If punching fails, the client falls through to the next route.
  Direct dial and punching race, and recovery and `--supervise` re-resolve
  the route on each attempt. New: `--rendezvous <peer>`, a pin
  `rendezvous` list, `qsh trust rendezvous`, and the `host.punch` ACL
  action.
- Agent forwarding (M25, ADR-0055). `-A` (and `-a`, `-o
  ForwardAgent=yes|no|<path>|$VAR`, and the `agent.forward` config key)
  lets the remote session use the local ssh-agent. It is off by default
  and gated by the new `forward.agent` ACL action, which the `full` and
  `exec` roles grant. It also works over reverse routes and on Windows
  (named pipe). `qsh cp -A` exits 2.
- Jump chaining (M26, ADR-0056 to ADR-0058). `-J <hops>`, the global
  `--jump`, `-o ProxyJump=hops|none` and a pin-level `jump` list (set with
  `qsh trust jump`) carry the QUIC connection through intermediate qsh
  peers. Each hop relays UDP and never sees the session. The final host is
  authenticated against its own pin, and every hop is checked against its
  own pin. New ACL action: `forward.jump`. The SSH bootstrap copies a
  `ProxyJump` chain into the pin when every hop is a qsh pin.
- Combined endpoint (M27, ADR-0059). `qsh listen --serve` (or
  `[listen].serve = true`) makes one `qsh listen` process also act as an
  inbound `qsh serve` on the same UDP socket. It takes registrations from
  `serve --to` hosts and also serves sessions, exec, tunnels, files, agent
  forwarding, jump relay and pairing. Connections are sorted by
  `Hello.reverse` (registration), a first `PunchRequest` (punching), or
  forward otherwise. There is no wire change, and the flag does not
  persist: set the config key to keep it. Serving several listeners over
  one connection is out of scope.
- Smaller changes since `v0.5.8` include a Windows host fix that stopped
  `Ctrl-C` from being ignored in children, a fix for a localctl bind
  `umask` that blocked concurrently created directories, and a fix for an
  agent probe that took a delayed old frame as a live path.

### Interoperability

- The wire format is frozen (`docs/design/protocol.md` §16) and every
  change since `v0.5.8` is additive: new optional fields on existing
  messages (`shell_command`, `login_shell`, `ScreenRequest`, agent and
  screen channels, grant results), new control and response tags in the
  90s and 16 to 18, new session frames (screen update, ack, history,
  echo), `StreamKind` values `AGENT` and `JUMP`, and new datagram kinds. No tag or field number was reused or
  renumbered. Unknown fields are ignored and unknown stream kinds are
  reset.
- New features are negotiated as the intersection of the capability
  strings both sides advertise. This build adds `shell-command.v1`,
  `screen.v1`, `datagram.v1`, `screen-echo.v1`, `punch.v1`, `agent.v1` and
  `jump.v1`. A feature that needs a capability the peer lacks is not used,
  or fails with `UNSUPPORTED` before anything is sent.
- `v0.5.x` and `v0.4.x` peers keep working with this build for everything
  they supported before: attach, exec, sessions, tunnels, `cp`, pairing,
  reverse registration and resume. The combined endpoint is invisible to
  them, and an old client reaches it as it would reach a `qsh serve`.
- What needs both sides on `v0.6.0`: screen sync, datagram transport and
  prediction (host must advertise `screen.v1`, `datagram.v1`,
  `screen-echo.v1`; otherwise the client uses the byte path and `--predict`
  has nothing to draw on), `shell_command` on a Windows host or a trailing
  command run through the remote shell, hole punching (the target and the
  rendezvous both need `punch.v1`), agent forwarding (the host needs
  `agent.v1`), and jump chaining (every hop and the final host need
  `jump.v1`).
- The ADR-0060 check runs in the client, so it does not change what an
  old host accepts. The registration dial of a `v0.6.0` `qsh serve --to`
  host also refuses a controller address that answers with a key other
  than the controller's pin.

### Contract changes

- `qsh.cli/v1` and `qsh.event/v1` stay additive-only. New optional fields
  and operations include `agent` on session and exec results, `jump` on
  pins, `pair.ssh` results and error `details`, `always_on` on
  `service.install` and `service.uninstall`, `data.transport` on
  `doctor.run`, and `shell_command` on the session open request. New
  operations: `config.get|set|unset|list`, `trust.allow|deny`,
  `trust.set_jump` and `trust.set_rendezvous`. No existing field
  changed type or was removed. No new `ErrorCode`.
- The ACL action vocabulary grows by three, to 14: `host.punch`,
  `forward.agent` and `forward.jump` are new (a `trust allow` or an
  `[[acl]]` row can name them), and `acl show` / `acl check` list them.
  Roles grant them as documented in `docs/CLI.md` §2.5. The always-deny
  gate and default-deny are unchanged.
- The doctor code set grows from 28 to 40: `screen_sync_unsupported`,
  `datagram_unavailable`, `screen_echo_unsupported`, `punch_failed`,
  `punch_no_rendezvous`, `punch_succeeded`, `agent_unreachable`,
  `agent_dir_unusable`, `jump_hop_missing`, `jump_stream_carrier`,
  `listen_serve_ignores_serve_bind` and `serve_unit_beside_listen_serve`.
  Each has a new append-only fixture. Existing fixtures are unchanged.
  `capabilities.json` was regenerated for the seven new capability strings.
- New config keys include `[interactive].screen_sync`,
  `[interactive].predict`, `[interactive].status_line`, `agent.forward`,
  and `[listen].serve`, listed in
  `docs/CLI.md` §6.23. Keys read only at startup report
  `applies_from: "next_start"`.
- The man pages in `docs/man/` were regenerated.

### Assets and signing

Unchanged from `v0.5.8`: the same nine assets plus `SHA256SUMS`, with
`v0.6.0` in the names. `.github/workflows/release.yml` is identical to the
one that built `v0.5.8`.

### What is still unproven

Everything `v0.5.8` lists, plus these items from the P2 work:

- Hole punching has been measured only on simulated NATs and the Linux
  kernel's own NAT in a network namespace (`punch-netns`, nine pairs
  matched expectation in CI), not on real networks. The real-network round
  in `docs/campaigns/m24-punch.md` (phone tethering behind CGNAT, a home
  router, an office network, an IPv6-only network) has not been run.
  `punch-netns` is not yet a required check.
- The `--always-on` recipe (linger, LaunchDaemon, a Windows `Password`
  task) is tested only down to the bytes it writes. Nobody has yet logged
  out and checked that `qsh serve` stays up on each OS.
- The Windows remote install script (`--install-remote` against a Windows
  OpenSSH Server without `qsh`) is covered by string tests only.
- The P0 rounds `v0.5.8` lists as open stay open: the macOS x86_64 clean
  install and Gatekeeper rounds, the musl check on an old glibc
  distribution, the SC1 stopwatch runs, and 60 or more real-device
  mobility runs.
- Throughput with screen sync on is 0.61 to 0.64 times the byte path in
  the local test, close to the 0.5 floor the acceptance criterion sets. A
  shared CI runner has gone over the idle-memory and echo-latency limits
  once each in recent runs, and those limits are watched.
- Combined `listen --serve` has acceptance tests (one endpoint serving
  registration and forward at once, the role matrix, recovery after a 5
  second blackhole). It has had no soak run and no real-network trial.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.8`

A patch release on top of `v0.5.7` with one interactive client fix,
found while running round W1 of `docs/campaigns/p1-windows.md`. The wire
format gains one optional field (see below). The shape of `qsh.cli/v1`
and `qsh.event/v1` and the doctor code set are unchanged. `v0.5.7` and
earlier `v0.5.x` and `v0.4.x` peers interoperate with this build.

### Fixes

- Reattaching to a session with `qsh attach` (or the interactive form)
  could type stray bytes such as `^[[23;1R` or `^[[>0;10;1c` into the
  remote shell. The replayed history still held the terminal queries a
  program had sent earlier (cursor position, device attributes, mode and
  colour queries). The local terminal answered them again, and the client
  forwarded those answers to the remote PTY as input. The host now reports
  where the replay ends (`SessionAttached.output_end`, a new optional wire
  field 7). The interactive renderer drops terminal queries from the
  replayed bytes only. Live output is written unchanged, so a running
  program still gets its answers. The wire, the ring, `--json`/`--jsonl`
  output and `qsh session read` stay byte-exact (ADR-0048).
  A `v0.5.8` client attached to an older host does not get the boundary
  and behaves as `v0.5.7` did. Upgrade the host to get the fix.

### Assets and signing

Unchanged from `v0.5.7`: the same nine assets plus `SHA256SUMS`, with
`v0.5.8` in the names. The `aarch64-apple-darwin` asset is now built on
the `macos-15` runner instead of `macos-14`, which GitHub retired on
2026-11-02.

### What is still unproven

Everything `v0.5.7` lists, with these changes from the rounds run on
`v0.5.7`:

- W1 (interactive Windows client in conhost and Windows Terminal, with
  Linux and macOS remotes), W6 (logon task form), W10 variant A
  (always-on form without a stored password) and W11a (a downloaded
  release asset run past SmartScreen) passed. The input was sent by a
  driver script running in the logged-on desktop session, and the screen
  was captured to judge the result. No person typed the keys.
- The reattach fix above has unit tests and an end-to-end PTY test. It
  has not yet been re-run in the W1 setup on Windows.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.7`

A patch release on top of `v0.5.6` with one SSH bootstrap fix, found
while running round R1 of `docs/campaigns/p1-ssh-bootstrap.md`. The wire
format, the shape of `qsh.cli/v1` and `qsh.event/v1`, and the doctor code
set are unchanged, so `v0.5.6` and earlier `v0.5.x` and `v0.4.x` peers
interoperate with this build as before.

### Fixes

- `qsh pair ssh` and the automatic bootstrap in machine mode (`--json`,
  or a stdin that is not a terminal) could still ask a question on the
  terminal when the target is reached through `ProxyJump`. OpenSSH does
  not pass `-o BatchMode=yes` to the `ssh -W` child it starts for the
  jump hop, so that child asked about the jump host's host key on the
  inherited terminal. qsh now starts the responder `ssh` without a
  controlling terminal and with `SSH_ASKPASS_REQUIRE=never`. On Linux and
  macOS the hop fails at once instead of prompting. On Windows the hop
  runs on a hidden console, the bootstrap ends at the 60-second `hello`
  limit, and a kill-on-close job object ends the hop together with its
  parent. Human mode and the user's own ssh options are unchanged
  (ADR-0044).

### Assets and signing

Unchanged from `v0.5.6`: the same nine assets plus `SHA256SUMS`, with
`v0.5.7` in the names.

### What is still unproven

Everything `v0.5.6` lists, with these changes from the rounds run on
`v0.5.6`:

- The SSH bootstrap campaign passed (R1 to R5). R1 to R4 ran in
  containers on one physical machine, each with its own network namespace
  and `sshd`, and R5 used a Windows client. Passphrases and host key
  answers were typed by a script, not by hand.
- W12 passed with a Windows client and a Linux remote in a container.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.6`

A patch release on top of `v0.5.5` with two Windows client fixes and one
wording fix, found while running round W3a (a Windows `qsh listen` with
Linux and macOS targets, `docs/campaigns/p1-windows.md`). The wire format,
the shape of `qsh.cli/v1` and `qsh.event/v1`, and the doctor code set are
unchanged, so `v0.5.5` and earlier `v0.5.x` and `v0.4.x` peers
interoperate with this build as before.

### Fixes

- Windows client: characters outside the Basic Multilingual Plane, such
  as emoji, typed into an attached session reached the remote shell as
  U+FFFD. The console input was read with `ReadFile` under code page
  65001, which converts each UTF-16 unit separately and breaks a surrogate
  pair. A console stdin is now read with `ReadConsoleW` and converted to
  UTF-8 by qsh, with a pair split across two reads kept whole. Korean and
  other BMP text was not affected, and a piped stdin is read as before
  (ADR-0035).
- Windows client: `qsh pair ssh` started from a Windows OpenSSH session
  without a pty (`ssh winbox 'qsh pair ssh …'`) timed out with
  `bootstrap_timeout` at the `hello` stage. `sshd` puts a
  `<guid>_POSIX_FD_STATE` variable in that session, and the `ssh.exe`
  child qsh started took it as the description of its own pipes and hung.
  qsh now removes that variable from the environment of every `ssh` it
  starts on Windows (ADR-0044).
- `qsh cp`: the human-readable line for an upload now reads
  `local -> remote`. It printed `remote -> local` for both directions,
  which was right only for a download. JSON output is unchanged.

### Assets and signing

Unchanged from `v0.5.5`: the same nine assets plus `SHA256SUMS`, with
`v0.5.6` in the names.

### What is still unproven

Everything `v0.5.5` lists, with these changes from the rounds run on
`v0.5.5`:

- W2 passed with a Linux client (WSL2 on the Windows machine) and a macOS
  client.
- W3a ran once with a Linux target (WSL2) and a macOS target at the same
  time. Registration, `qsh cp`, both tunnel directions and the daemon
  restart passed; attach failed only on emoji input, fixed above. W3a's
  attach check is rerun on this tag. The console in that round was the
  ConPTY of an `ssh -tt` session, not Windows Terminal or a conhost
  window, so W1 has still not been run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.5`

A patch release on top of `v0.5.4` with two fixes found while running the
Windows host round W2 with a Linux client
(`docs/campaigns/p1-windows.md`). The wire format, the shape of
`qsh.cli/v1` and `qsh.event/v1`, and the doctor code set are unchanged, so
`v0.5.4` and earlier `v0.5.x` and `v0.4.x` peers interoperate with this
build as before.

### Fixes

- Windows host: `qsh session close --signal USR1` (or `USR2`) sets the
  session's named event. When the program waits on that event and then
  exits by itself, `session.exit` now carries the program's exit code and
  `"signal": null`, as a unix host reports for a program that handles
  `SIGUSR1` and exits. `v0.5.4` reported `"exit_code": null` with
  `"signal": "SIGUSR1"` in that case. A program that ignores the event is
  still ended by the close escalation and reports that step's signal
  (ADR-0047).
- `qsh doctor`: the `udp_egress_blocked` remedy no longer says an overlay
  such as Tailscale works around a Windows target's firewall. Windows
  Defender Firewall drops a peer's packets for a `qsh.exe` that was never
  allowed, over an overlay too. The remedy also stopped promising that a
  Private-only choice exists: on Windows 11 25H2 the dialog's Allow opens
  both the Private and Public profiles. The README and `docs/CLI.md`
  §6.13 say the same.

### Assets and signing

Unchanged from `v0.5.4`: the same nine assets plus `SHA256SUMS`, with
`v0.5.5` in the names.

### What is still unproven

Everything `v0.5.4` lists, with this change from the round run on
`v0.5.4`:

- W2 ran once with a Linux client (a WSL2 distribution on the Windows
  machine) and failed on the two points fixed above. Attach, Korean input,
  full-screen vim with resizing, new PowerShell sessions, detach and
  resume all passed. W2 is rerun on this tag, and W3a has still not been
  run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.4`

A patch release on top of `v0.5.3` with one fix found while running the
Windows host round W3b with a Linux controller
(`docs/campaigns/p1-windows.md`). The wire format, `qsh.cli/v1`,
`qsh.event/v1` and the doctor code set are unchanged, so `v0.5.3` and
earlier `v0.5.x` and `v0.4.x` peers interoperate with this build as before.

### Fixes

- Reverse route: when another process closes a tunnel with
  `qsh tunnel close`, a `qsh tunnel open --remote` started without
  `--supervise` still ends with `CONNECTION_FAILED` and a `tunnel_ended`
  line, as on `v0.5.3`. On `v0.5.3` it could also print a tokio panic
  (`JoinHandle polled after completion`) on stderr as it exited, if the
  close landed while it was waiting 200 ms to retry its `TCP_ACCEPTED`
  claim. The tunnel and its port were already gone, so only the message
  was wrong. The cleanup path no longer polls the finished claim attempt
  a second time.

### Assets and signing

Unchanged from `v0.5.3`: the same nine assets plus `SHA256SUMS`, with
`v0.5.4` in the names.

### What is still unproven

Everything `v0.5.3` lists, with these changes from the rounds run on
`v0.5.3`:

- W3b passed with a Linux controller. The controller was a WSL2
  distribution on the Windows machine itself, dialed at its own Tailscale
  address, which the campaign now allows. The path between two physical
  machines was covered by the macOS controller run on `v0.5.2`.
- W7 passed in both variants after the Windows `qsh serve` was allowed
  through the firewall.
- W2 and W3a have still not been run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.3`

A patch release on top of `v0.5.2` with three fixes found while running
the Windows host rounds W3b and W7 on real machines
(`docs/campaigns/p1-windows.md`). The wire format, `qsh.cli/v1`,
`qsh.event/v1` and the doctor code set are unchanged, so `v0.5.2` and
earlier `v0.5.x` and `v0.4.x` peers interoperate with this build as before.

### Fixes

- Reverse route: a `qsh tunnel open --remote` started without
  `--supervise` now ends when another process closes its tunnel with
  `qsh tunnel close`. It exits 255 with `CONNECTION_FAILED` and a
  `tunnel_ended` line. On `v0.5.2` it stayed running after the close and
  logged a failed `TCP_ACCEPTED` claim every 200 ms until it got a signal
  (ADR-0023 revision history).
- `qsh pair ssh` against a Windows OpenSSH Server whose default shell is
  `cmd.exe` now reports a missing remote `qsh` as `REMOTE_ERROR` with
  `details.reason: "remote_qsh_missing"`. A missing command makes
  `cmd.exe /c` exit 1, not 9009 as ADR-0044 assumed, so `v0.5.2` reported
  `remote_command_failed`. ssh's stderr is now relayed through qsh as it
  arrives instead of being inherited. qsh keeps the last 4 KiB in memory
  to classify an early exit and never writes it anywhere. Password,
  passphrase and host key prompts use the terminal and are unaffected
  (ADR-0044 revision history).
- Windows: `qsh doctor` no longer reports `keystore_session_bound` for a
  task registered with a `Password` principal. A measurement on
  Windows 11 25H2 showed such a task reads the Credential Manager key
  without an interactive session. `docs/deploy/service.md` now also says
  the account needs the "Log on as a batch job" right
  (`SeBatchLogonRight`), without which the task fails with `0x80070569`
  before qsh runs (ADR-0032 revision history).

### Assets and signing

Unchanged from `v0.5.2`: the same nine assets plus `SHA256SUMS`, with
`v0.5.3` in the names.

### What is still unproven

Everything `v0.5.2` lists, with these changes from the rounds run on
`v0.5.2`:

- W3b passed with a macOS controller. The Linux controller variant has
  not been run.
- W7 ran with a macOS client. Variant A (`cmd.exe`) failed on the
  missing-`qsh` check, which this release fixes, and is to be rerun on
  this tag. The checks that need inbound UDP to the Windows `qsh serve`
  through its firewall are still open in both variants.
- W2 and W3a have still not been run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.2`

A patch release on top of `v0.5.1`. It picks up dependency fixes for
RUSTSEC-2026-0385 and RUSTSEC-2026-0386, and `qsh service status --live`
now reads the state of a macOS LaunchDaemon install. The wire format, `qsh.cli/v1`,
`qsh.event/v1` and the doctor code set are unchanged, so `v0.5.1`,
`v0.5.0` and `v0.4.x` peers interoperate with this build as before.

### Fixes

- `ctutils` goes to 0.4.4 for RUSTSEC-2026-0385: its `const fn` mask
  generation and its `u128` comparison on 32-bit targets were not
  constant time. It comes in through `digest` and `sha2`, and through
  `hmac` and `hkdf` on the Linux Secret Service path. The `v0.5.1` assets
  were built with 0.4.3.
- `tokio` goes to 1.53.3 for RUSTSEC-2026-0386: the safe `AsyncFd`
  constructors accepted any raw file descriptor, which breaks I/O safety.
  qsh registers two descriptors this way, the PTY master and a `dup` of
  a local control socket. Each is an `OwnedFd` that the `AsyncFd` owns
  until it drops it, so neither could be closed or replaced underneath
  it. Both now go through the `unsafe` `AsyncFd::register` constructors
  that 1.53.3 adds, and the minimum `tokio` version is now 1.53.3.
- macOS: when the always-on LaunchDaemon form of a unit is installed,
  `qsh service status --live` now runs `launchctl print
  system/io.qsh.<mode>`, which needs no root. Exit 0 reports
  `active: true` and exit 113 (not loaded) reports `active: false`. Any
  other exit status is still `INTERNAL` with `details.step: "live"` and
  names the `sudo` command to run. On `v0.5.1` this case always ended in
  that error. Exit 0 means loaded, so a daemon that is loaded but not
  running also reads as `active: true` (ADR-0032 revision history).

### Assets and signing

Unchanged from `v0.5.1`: the same nine assets plus `SHA256SUMS`, with
`v0.5.2` in the names.

### What is still unproven

Everything `v0.5.1` lists, with these changes from the rounds run on
`v0.5.1` (`docs/campaigns/p1-windows.md`):

- The Credential Manager round trip (W8) passed in full, including the
  check after a reboot.
- The `cargo install` route (W11c) passed, including the check that
  `qsh version` prints the commit.
- The Windows host rounds (W2, W3b, W7), the Windows `qsh listen` round
  (W3a) and the macOS Keychain `qsh identity move-key` round trip have
  still not been run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.1`

A patch release on top of `v0.5.0`. It fixes a Windows host that did not
accept IPv4 peers on the default bind, a shared admission bucket for IPv4
peers, and a missing commit in `qsh version` for `cargo install` builds.
The wire format, `qsh.cli/v1`, `qsh.event/v1` and the doctor code set are
unchanged, so `v0.5.0` and `v0.4.x` peers interoperate with this build as
they did with `v0.5.0`.

### Fixes

- Windows: `qsh serve` and `qsh listen` on the default `[::]:4433` now
  accept IPv4 peers. Windows opens new IPv6 sockets IPv6-only, so on
  `v0.5.0` those listeners silently refused every IPv4 peer, including
  Tailscale and most LAN addresses. The listener now clears
  `IPV6_V6ONLY` the way the client already did, which matches the Linux
  default (ADR-0046). If you worked around this with
  `--bind 0.0.0.0:4433`, that still works; you can drop it to accept IPv6
  peers too.
- `qsh doctor`'s `bindv6only_blocks_ipv4` now fires only when the OS
  refuses to clear `IPV6_V6ONLY`. On `v0.5.0` it fired on every Windows
  machine with an IPv6 wildcard bind.
- On a dual-stack listener an IPv4 peer shows up as an IPv4-mapped IPv6
  address. The per-source handshake rate limit keyed all such peers into
  one `::/64` bucket, so one IPv4 client could use up the limit for every
  other IPv4 client. Mapped addresses are now keyed as the plain IPv4
  address (ADR-0009 revision history). Linux hosts on the default bind
  have had this since the limiter landed. On Windows it appears only with
  the IPv4 fix above.
- `qsh version` in a build from `cargo install --locked --git
  https://github.com/DaveDev42/qsh --tag v0.5.1 qsh-cli` now prints the
  commit, read from the git checkout cargo made. Release assets carry
  the commit as before. A build from a working tree without
  `QSH_BUILD_COMMIT` still prints none.
- `rustls-webpki` goes to 0.103.16 for RUSTSEC-2026-0382. qsh uses webpki
  path validation only for CA-authenticated peers, whose anchors are
  your own CA, so the distrusted public intermediates in the advisory do
  not apply.

### Assets and signing

The same nine assets plus `SHA256SUMS` as `v0.5.0`, with `v0.5.1` in the
names. Signing is unchanged: both macOS binaries are Developer ID signed
and notarized, nothing is stapled, Linux assets are not code-signed, and
the Windows assets and `install.ps1` are not Authenticode signed. Every
asset has a build provenance attestation.

### What is still unproven

Everything `v0.5.0` lists below, with these changes from the first
Windows rounds (`docs/campaigns/p1-windows.md` section 7, run by an
agent on `v0.5.0`):

- The Credential Manager round trip (W8) passed except the check after a
  reboot, which has not been run.
- `install.ps1` without admin rights (W11b) passed.
- The `cargo install` route (W11c) built and installed without admin
  rights, but failed its check that `qsh version` prints the commit. This
  release fixes that, and the round runs again on this tag.
- The Windows host rounds (W2, W3b, W7) and the Windows `qsh listen`
  round (W3a) have not been run. They run on this tag because of the
  IPv4 fix above.
- The Linux Secret Service `qsh identity move-key` round trip passed in a
  container. The macOS Keychain round trip has not been run.

### Not for production use

Unchanged from `v0.5.0`.

## `v0.5.0`

This release closes milestones M15 to M17, M19 and M20: trust roles,
`qsh cp`, the ssh bootstrap, trust revocation that closes open
connections, the operations surface, and Windows as a full client and
host. M14 (TCP/TLS fallback) was withdrawn (ADR-0043) and M18
(session home) has not started. `docs/CLI.md` moves from v0.25 to v0.56;
its status header lists each delta.

### Compatibility with `v0.4.x`

The wire format changes only by addition, and `v0.4.x` peers interoperate
with this build in both directions. They do not get the new file
operations.

- `wire/v1.proto` adds `FileReadOpen`, `FileWriteOpen`, `FileListOpen` and
  `FileMkdirOpen` (control message numbers 80 to 83), their four
  responses (11 to 14), `StreamKind.FILE_DATA = 5` and the `FileFrame`
  messages. No existing field, number or message changed. `local/v1.proto`
  changed in a comment only.
- Hello advertises a new capability string, `file.v1`, on every platform.
  Capabilities are negotiated as the intersection of both sides, so a
  `v0.4.x` peer ignores the string. This build never sends a file
  operation to a peer that did not advertise `file.v1`.
- This build as client, `v0.4.x` host: `qsh cp` fails with `UNSUPPORTED`
  and says the peer does not advertise `file.v1`. Nothing is sent.
  Everything else works as before.
- `v0.4.x` client, this build as host: it never sends a file operation, so
  nothing changes for it. Its requests are authorized the same way.
- Reverse route: `qsh cp` needs `file.v1` on the target and on the
  controller's `qsh listen` daemon. A `qsh listen` process that started
  before the upgrade keeps relaying its old capability set, so restart it
  after upgrading. The error text says so.
- `qsh.cli/v1` and `qsh.event/v1` stay additive. New fields and commands
  only; the golden `capabilities.json` gains `file.v1` and the other
  fixtures are append-only. No new schema major.
- `trust.toml` gains an optional `role` key per `[[peer]]`. A `v0.4.x`
  binary reading a file written by this build ignores the key, so after a
  downgrade those pins fall back to `acl.toml` alone.

### Trust roles replace the need for an `acl.toml`

A trust pin now carries one role: `full`, `exec`, `tunnel`, `read-only`,
`reverse` or `none` (ADR-0045). A role grants a fixed set of actions, and
registering a peer now grants authority by default. This changes what
happens after pairing.

- `qsh pair invite` and `qsh trust add` without `--address` give the new
  pin role `full`. `qsh trust add --address` and `qsh pair accept` give
  `none`, because the pin only names a machine you dial. `--role`
  overrides any default. `qsh trust set-role <name> <role>` changes one
  later. `pair invite --role` fixes the role the host will give the
  redeeming peer; the redeemer cannot choose it.
- Existing pins have no `role` key and are judged as `none`. Upgrading does
  not widen anyone's access, and `acl.toml` keeps working for them as
  before. To move such a peer onto a role, run `qsh trust set-role`.
- A role and an `acl.toml` row are combined by union. `acl.toml` is now
  optional: with no file, roles still work. A file that does not parse
  still denies every request, role grants included. `forward.socks` is in
  no role, and the always-deny gate runs before roles.
- Roles are read on every request, so `trust set-role` and `trust remove`
  apply without a restart. `acl.toml` still has no hot reload. If
  `trust.toml` cannot be parsed, pin authentication keeps using the last
  good snapshot and role grants stop until the file parses again.
- `qsh acl show`, `qsh acl check` and `qsh doctor` report roles
  (`docs/CLI.md` §6.15, §6.17, §6.19).
- `full` lets the serve account reach any path through `qsh cp`, which is
  as strong as `exec.run`. Grant it deliberately.

### Closing connections when trust is withdrawn

`qsh trust remove`, lowering a role with `qsh trust set-role`, and renaming
a pin that has a role now close that peer's open connections on this device
within 2 seconds, in a running `qsh serve`, `qsh listen` or `qsh serve
--to` (ADR-0031). Before, an established connection kept its authority
until it dropped. Sessions are not ended; a closed connection detaches
them. The change applies to this device only. For up to 2 seconds a request
on the old connection can still pass on an `acl.toml` row.

### `qsh cp`

`qsh cp [-r] [-p] [-q] [--no-clobber] SRC... DST` copies between this
machine and a qsh host with scp's operand syntax, `[user@]host:path`
(ADR-0029, `docs/CLI.md` §6.21). It works over forward and reverse routes.
Transfers are checked with BLAKE3 and written to a temporary file that is
renamed into place, so an overwrite replaces the destination file rather
than writing into it. Remote paths under qsh's own config, state and
runtime directories are always refused, whatever the role or `paths` row,
and every such denial is the same `PERMISSION_DENIED`.

What it is not: scp's transport options are refused, remote-to-remote
copy is refused, there is no resume, a tree copy is not atomic and exits
`255` on a partial failure, and symlinks found inside a tree are skipped
and reported. `acl.toml` rows can carry a `paths` list to limit file
actions.

### SSH bootstrap

If you can already `ssh` to a machine, `qsh pair ssh <dest>` pins both
machines to each other over that connection (ADR-0044). The remote pin
gets role `full` unless you pass `--role`; the pin on this machine gets
`none`. `qsh pair ssh <dest> --reverse --to <address>` sets up a reverse
target the same way (remote pin `full`, this machine's pin `reverse`). In
human mode, `qsh <host>` and `qsh cp` on a name with no pin run the same
bootstrap on their own and print a line to stderr first. `--json`,
`--jsonl` and `[ssh].bootstrap = "off"` never start it. It uses the
system `ssh`, so `~/.ssh/config`, ssh-agent and known_hosts apply. It
does not install qsh on the remote or start `qsh serve`. The remote end
is the hidden `qsh pair ssh-respond`.

### Operations surface

- `qsh service install --activate`, `--deactivate` and `--live` call
  `launchctl`, `systemctl --user` or `schtasks`, and only when you pass the
  flag. Always-on recipes (Linux linger, a macOS LaunchDaemon, a Windows
  boot task) are documented in `docs/deploy/service.md` and qsh does not
  set them up. `qsh doctor` has new findings: `keystore_session_bound`,
  `launchagent_session_scoped` and `logon_task_session_scoped`.
- `qsh identity move-key --to file|platform` moves the device key between
  stores without changing the fingerprint.
- `qsh sessions` takes `--state`, `--writer` and `--attachable`.
- `qsh audit` queries this machine's audit log. It is local only and has no
  wire message. Nothing deletes or shortens the log.
- `README.md` was rewritten around the first-run flow.

### Windows

Windows 10 1809 or later runs both ends with the same features as Linux
and macOS (ADR-0035).

- Client: interactive attach on the console (raw VT input, resize
  polling), `exec`, `-L`/`-R`/`-D`, `qsh cp`, `qsh listen` and `serve --to`
  over a named pipe, the ssh bootstrap, `qsh service` on Task Scheduler,
  and sleep detection.
- Host: PTY sessions on ConPTY with each session in a Job Object, `exec` in
  a Job Object, the seven session signals mapped to console events,
  `qsh cp` (drive paths; UNC and device paths are refused), `setup host`,
  `pair invite` and `pair ssh-respond`.
- Files that qsh keeps private get an owner-only DACL, the device key can
  live in Credential Manager, and the audit log is locked with `LockFileEx`.
  Where an owner-only DACL cannot be applied (FAT/exFAT, a share without
  ACLs), qsh creates nothing and fails with `CONFIG_ERROR`.
- The first inbound bind triggers a Windows Defender Firewall prompt per
  executable path. See Known limitations in the README.

### Fixes and internal changes

- Several flaky tests were fixed on the test side (supervised tunnels,
  reverse registration budgets, trust withdrawal on `listen`), with no
  product behavior change.
- A Windows client attached to a Windows host session no longer lets the
  host's win32 input mode request reach the local console, which had made
  `~d` at the start of a line stop working.
- `qsh-core` and `qsh-cli` no longer depend on `quinn`. They use the neutral
  types in `qsh-transport`, and `cargo xtask arch` enforces it.
  Behavior is unchanged.
- Rust toolchain 1.99.0 (was 1.98.1). `rustls` 0.23.46, which fixes a
  certificate decompression advisory. The keychain code moved from
  `keyring` 3.6 to `keyring-core` 1 with per-platform store crates; the
  stored format (service `qsh`, account `device_id`, base64 PKCS#8) is
  unchanged. A Linux Secret Service round trip between the old and new
  binaries passed in both directions. A real macOS Keychain round trip
  has not been run on this build.
- Integration tests in each crate are now a single `tests/it` binary.

### Assets and signing

Nine assets plus `SHA256SUMS`. Windows aarch64 and the Windows installer
are new.

| Platform | Asset |
|---|---|
| macOS, Apple silicon | `qsh-v0.5.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `qsh-v0.5.0-x86_64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc) | `qsh-v0.5.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux aarch64 (glibc) | `qsh-v0.5.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64 (static, musl) | `qsh-v0.5.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 (static, musl) | `qsh-v0.5.0-aarch64-unknown-linux-musl.tar.gz` |
| Windows x86_64 | `qsh-v0.5.0-x86_64-pc-windows-msvc.zip` |
| Windows aarch64 | `qsh-v0.5.0-aarch64-pc-windows-msvc.zip` |
| Windows installer | `install.ps1` |

Each archive holds the binary and the generated man pages under `man/`.
Every asset, `SHA256SUMS` included, has a build provenance attestation;
`gh attestation verify qsh-v0.5.0-x86_64-unknown-linux-gnu.tar.gz --repo
DaveDev42/qsh` checks one, and it establishes which workflow and commit
built the file, not that the code is correct.

Installing on macOS and Linux is unchanged from `v0.4.0` (Homebrew on
Apple silicon, `scripts/install.sh`, or by hand), with `v0.5.0` in place of
`v0.4.0` in the asset names. On Windows there are three routes: the
release zip, `install.ps1`, and `cargo install --locked --git
https://github.com/DaveDev42/qsh qsh-cli` (which builds the default branch
unless you add `--tag v0.5.0`, and installs no man pages). `install.ps1`
checks the zip against `SHA256SUMS` before it opens it and does not run
`gh attestation verify`; run that by hand on the zip.

What is signed and what is not:

- Both macOS binaries are Developer ID signed and notarized, as in
  `v0.4.0`. Nothing is stapled.
- Linux assets are not code-signed.
- The Windows assets and `install.ps1` are not Authenticode signed.
  Authenticode signing was planned and withdrawn on 2026-10-19 because of
  cost, and Scoop and winget distribution was withdrawn the same day
  (ADR-0035 revision history). Expect a SmartScreen warning for a `qsh.exe`
  taken from a browser-downloaded zip and started from Explorer, and a
  block on a PC with Smart App Control on. A downloaded `install.ps1` may
  need `Unblock-File`. `irm ... | iex`, a `qsh.exe` started from a
  terminal, and a `cargo install` build are not affected. Integrity rests
  on `SHA256SUMS` and the provenance attestation.

### What is still unproven

- Windows has CI coverage on `windows-latest` (ConPTY sessions, signals,
  Job Objects, both routes) but no hands-on round: `docs/campaigns/p1-windows.md`
  has not been run. Real suspend and resume on Windows and the
  `cargo install` check are in that campaign.
- `docs/campaigns/p1-ssh-bootstrap.md` has had no round. The bootstrap is
  tested against a fake `ssh`, not against real OpenSSH with ProxyJump,
  ssh-agent or an encrypted key.
- `decode_file_frame` and `parse_ssh_bootstrap_line` have had CI smoke
  fuzz runs only, not the cumulative 72 hours the project asks for before a
  public beta.
- The `qsh setup` stopwatch round (`p1-setup-stopwatch`), the supervised
  tunnel sleep and network-switch rounds (`p1-supervise-wake`), and the
  P0 campaigns (clean-VM install on macOS, the SC1 stopwatch, the
  real-device mobility round) are open. M18 waits on the mobility round.
- The `v0.4.3` aarch64 musl old-glibc check passed, but an agent ran it in a
  container, and a person should repeat it.
- The macOS Keychain round trip and `qsh identity move-key` on a real
  Keychain have not been run.

### Not for production use

Unchanged from `v0.3.0` and `v0.4.0`: the independent protocol and
key-lifecycle review is not contracted, the wire format is not frozen, and
the campaigns a person runs by hand are still open. This release widens
what a new pin is allowed to do by default; read the roles section before
you pair machines you do not control.

## `v0.4.3`

A maintenance release. It updates dependencies and closes milestone M13.
It has no wire or `qsh.cli/v1` contract change, and `v0.4.x` peers
interoperate with it in both directions. The defaults and the
`config.toml` keys from `v0.4.2` are unchanged.

### Dependencies

- Lockfile refresh within semver for the workspace and `fuzz/`, including
  `quinn-proto` 0.11.19, `quinn-udp` 0.5.16 and `tokio` 1.53.2.
- Major bumps: `nix` 0.31, `sha2` 0.11, `base64` 0.23, `ulid` 3,
  `rand` 0.10, `toml` 1.1, and `jsonschema` 0.58 (tests only). Session
  and request ID strings, digest bytes and base64 output are unchanged.
  Resume tokens and the stateless reset key still come from the
  OS-seeded generator.
- `toml` 1.1 implements TOML 1.1. Every file that parsed before parses
  the same way. A few inputs that TOML 1.0 rejected are now accepted:
  newlines and a trailing comma inside an inline table, the `\e` and
  `\xHH` escapes, and times without seconds. That applies to
  `config.toml`, `acl.toml`, `trust.toml` and `hosts.toml`. A file that
  still does not parse keeps the old behavior: a broken `acl.toml` denies
  every request, and a broken `config.toml` stops startup with
  `CONFIG_ERROR`. The parser's message text in those errors may read
  differently.
- Still on the old versions: `keyring` stays on 3.6, because 4.x
  redesigns how the secret store is chosen and needs a hands-on check
  against a real Keychain and Secret Service. The Rust toolchain stays
  on 1.98.1.

### Internal

- Test modules in source files over about 800 lines moved to sibling
  `tests.rs` files. Test names and counts are unchanged.
- Duplicated test helpers were merged, two stale `dead_code` allowances
  were removed, and code comments now cite symbols instead of line
  numbers.
- CI moved to `actions/checkout` v7 and `setup-rust-toolchain` v2. The
  release workflow keeps its existing action versions.

### Assets and signing

The same as `v0.4.0`: the same seven assets plus `SHA256SUMS`, the same
install paths, the same provenance check, and the same Developer ID
signing and notarization of both macOS binaries. See "What is in the
archives" and "What is signed and what is not" under `v0.4.0` below,
with `v0.4.3` in place of `v0.4.0` in the asset names.

## `v0.4.2`

Reverse registrations hold up better on lossy links and on overloaded
hosts. This release finishes issues #10 and #11. It has no wire or
`qsh.cli/v1` contract change, and `v0.4.x` peers interoperate with it.
`docs/CLI.md` moves from v0.21 to v0.25.

Upgrade both ends of a reverse link. Each end runs its own path watch,
and an older build at either end keeps its 1-second detection and
closes the connection first.

### Reverse registrations ride out about 4 seconds of silence

- The path watch on a reverse registration, on both the `qsh listen`
  side and the `qsh serve --to` side, now declares the path dead after
  about 4.25 to 4.5 seconds of silence instead of about 1 second
  (`min_dead_after` 4250 ms, 3 strikes at 250 ms, ADR-0041). The longest
  uplink loss bursts measured in #10 were 2.1 to 3.6 seconds, and a
  registration now rides them out. A path that is really gone takes about
  3.25 seconds longer to detect.
- Interactive attach and supervised tunnels keep their 1-second budget.
- Tunnel traffic carried over a registration now counts as use of the
  registration. Before, a registration busy only with tunnel data fell
  back to the idle probe cadence after 15 seconds and took about
  20 seconds to notice a dead path. A registration with no traffic at all
  still uses the idle cadence, and detection there takes about 20 to 25
  seconds.

### New `config.toml` keys

All optional. Without them, behavior is the same as the defaults above.
A value out of range stops startup with `CONFIG_ERROR`. Nothing is
clamped.

- `[transport].keep_alive_ms`: QUIC keep-alive interval, default 15000,
  range 1000 to 20000 (ADR-0021).
- `[recovery].probe_interval_ms`, `min_dead_after_ms`, `strikes`: the
  path watch of interactive attach and supervised tunnels, default 250,
  1000 and 3, with `probe_interval_ms × strikes + min_dead_after_ms` at
  most 2000 (ADR-0021). `qsh serve` has no path watch of its own for
  these connections, so only the client's values matter.
- `[recovery].reverse_min_dead_after_ms`, `reverse_strikes`: the reverse
  registration's watch, default 4250 and 3, with the same formula at most
  5000 (ADR-0041). `probe_interval_ms` is shared. Each end reads its own
  file, so the two ends can be tuned separately. The default sits at the
  5000 ceiling, so raising one value means lowering another.

### An overloaded host no longer reads its own stall as a dead path

- When the path watch's own timer fires more than one probe interval
  late, the process was not running, and that time is not counted as
  silence on the path. That tick cannot declare the path dead (ADR-0042).
  This covers the scheduler stalls in #11. A peer that is itself starved
  still stops answering, so the healthy end can still cut a registration
  once the silence passes its 5-second budget.
- In `qsh serve --to`, when registrations keep ending within 60 seconds,
  the redial delay doubles from the second such loss, up to 8 seconds.
  A registration that lasts 60 seconds, or a wake from sleep, resets the
  count. The usual backoff after failed dials is unchanged.

### Diagnostics

- A `qsh::reverse` `lost` line with `cause=path_dead`, when this
  process's own watch made the call, now carries `srtt_ms`,
  `silence_ms` (how long this end saw no sign of life) and
  `tick_gap_ms` (how late this watch's worst tick fired). A stall of a
  few seconds then reads differently from a path that went away, without
  a packet capture.
- `cause` is classified more precisely: a stateless reset is now
  `peer_closed` and a `Hello` reply that never came is now
  `dial_timeout`; both used to be `local`. `docs/CLI.md` §6.13 lists
  every code path that still produces `cause=local`.

### Assets and signing

The same as `v0.4.0`: the same seven assets plus `SHA256SUMS`, the same
install paths, the same provenance check, and the same Developer ID
signing and notarization of both macOS binaries. See "What is in the
archives" and "What is signed and what is not" under `v0.4.0` below,
with `v0.4.2` in place of `v0.4.0` in the asset names.

## `v0.4.1`

A patch release with one fix. There is no wire or contract change, and
`v0.4.0` peers interoperate with it.

### Fix

- `PathWatch` now also counts received UDP datagrams (quinn's
  `udp_rx.datagrams`) as proof the path is alive. Before, a `Pong` stuck
  in QUIC's ordered loss recovery on a lossy link could leave the watch
  with no sign of life, and it reported a false `path_dead` while packets
  were still arriving (DaveDev42/qsh#10, PR #12, commit 91d9154).

What this means in use:

- The fix applies per end. On a reverse link (`qsh listen` with
  `qsh serve --to`), upgrade both ends.
- A real blackout is detected on the same schedule as before.
- A reverse controller may now report `replaced` instead of `lost` when
  the target dials back first, because the two ends no longer give up on
  the old path at the same tick.

### Assets and signing

The same as `v0.4.0`: the same seven assets plus `SHA256SUMS`, the same
install paths, the same provenance check, and the same Developer ID
signing and notarization of both macOS binaries. See "What is in the
archives" and "What is signed and what is not" under `v0.4.0` below,
with `v0.4.1` in place of `v0.4.0` in the asset names.

## `v0.4.0`

The first release with Developer ID signed, notarized macOS binaries, and
the first to carry the P1 work: milestones M11 and M12 in full and most of
M13. `docs/CLI.md` moves from v0.13 to v0.21; its status header lists
each delta. Every contract change is additive. Existing golden fixtures
are unchanged and the wire format is unchanged. A `v0.3.0` peer and a
`v0.4.0` peer still talk to each other, but run the same build at both
ends where you can: the controller's `qsh listen` relays streams for
local clients, and the relay fixes below only take effect once it runs
this build.

### New commands and options

- `qsh setup` runs the steps of one of four roles in a fixed order
  (`docs/CLI.md` §6.20, ADR-0024). It calls the existing operations only
  and never writes `acl.toml`. For the `client` role, a missing
  `acl.toml` no longer stops it from reporting `complete` (ADR-0038).
- `qsh tunnel open --supervise <ms>` keeps `-L`, `-D` and `-R` forwards
  alive across reconnects: the local listener stays bound, the peer's
  fingerprint is checked again, and a supervised `-R` is reissued on the
  new connection. `--accept-hold <ms>` (at most 2000, needs
  `--supervise`, `-L` and `-D` only) holds a connection accepted during
  a disconnect for up to that long when a reconnect is under way or due
  within that time, then sends it over the new connection in accept
  order; otherwise the connection is refused at once, as before (§6.9,
  §6.14, ADR-0023).
- `qsh acl show --principal <principal>` summarizes, read-only, what
  this machine's `acl.toml` allows that one principal (§6.19,
  ADR-0025).
- `qsh init --import-ssh-key <path>` uses an unencrypted Ed25519 OpenSSH
  key as the device key, and `qsh trust ssh-preview <path>` prints the
  pin commands and a draft ACL for each line of an `authorized_keys`
  file (§6.11, ADR-0026).
- `qsh doctor --fail-on <warn|error>` exits `1` when a finding at or
  above that level is present. Without the option, exit code and stdout
  are byte-for-byte what they were (§6.17, ADR-0027).
- `qsh doctor` gains two findings. `acl_forward_socks_ineffective`
  (warn) flags a `forward.socks` grant with no `forward.local` for the
  same principal: `forward.socks` authorizes nothing by itself, and `-D`
  is authorized per CONNECT as `forward.local`.
  `service_restart_drops_sessions` (info) appears when a service unit
  for `qsh serve` or `qsh serve --to` is registered, as a reminder that
  a service-manager restart ends the sessions it holds.

### Behavior changes

- `serve`, `listen`, `serve --to` and `tunnel open` write a timestamped
  `qsh::lifecycle` JSON line to stderr when they start serving and when
  they stop or end (`--quiet` turns these off). On SIGTERM, `serve` and
  `serve --to` also write a `drained` line saying how many sessions the
  drain closed and whether the 60-second drain timed out (§6.12, §6.13,
  §6.14).
- The client notices a wake from sleep, probes the path at once, and
  declares it lost within about two seconds. After a wake the
  `serve --to` target resets its backoff (§6.13).
- A QUIC idle timeout is reported as `cause=idle_timeout` on
  `qsh::reverse` lines instead of `path_dead`.
- A tunnel stream whose local side has not accepted a byte for over a
  second counts as stalled. When more than three streams on one
  connection are stalled, or the peer reports it is blocked on
  connection credit while any stream is stalled, the oldest stalled
  stream is reset. Before, four unread tunnel streams could use up the
  whole connection receive window and freeze the session's terminal
  output (ADR-0037).
- Inbound `qsh serve` and `qsh listen` keep their stateless reset key
  in `config_dir/stateless_reset.key` (mode 0600, created on first
  start). After a restart, a client still attached to the old process
  learns within about one round trip that the connection is gone,
  instead of waiting out the 45-second idle timeout (ADR-0036).
- The client no longer sends SNI in its TLS ClientHello (ADR-0040,
  decision 2). Encrypted ClientHello is not implemented, because the
  TLS library has no server-side support; DNS over HTTPS is not
  implemented either (ADR-0039).

### Fixes

- `qsh doctor`'s UDP probe sent a datagram a healthy QUIC server
  ignores, so working hosts were reported as `udp_egress_blocked`
  (issue #7). The probe is now a padded QUIC packet with an unsupported
  version, which a QUIC server answers with Version Negotiation, so a
  healthy qsh listener no longer looks like blocked UDP.
- Resolving a peer or controller name waits at most 10 seconds and then
  fails with `CONNECTION_FAILED`. A resolver that never answered used to
  hold `attach`, session commands, `exec` without `--timeout`,
  `pair accept`, the fingerprint probe behind `trust add`, and the
  `serve --to` reconnect loop indefinitely.
- `qsh listen`'s local relay could drop the target's final `ExecExit` or
  its last session replies when one direction closed first, so a local
  client saw its command or session end without the closing frames.
- The host returns an exec quota slot before it sends `ExecExit`, so a
  new exec started right after the previous one's result no longer hits
  the quota.
- `RemoteForwardClose` now waits up to one second for the listener to
  be released before it replies, so reopening the same bind right away
  no longer races the old listener.
- `serve` and `listen` register their signal handlers at startup, so a
  `SIGTERM` sent right after the listening line stops them cleanly.

### What is in the archives

Seven assets plus a `SHA256SUMS` file. Linux aarch64 (static, musl) is
new in this release.

| Platform | Asset |
|---|---|
| macOS, Apple silicon | `qsh-v0.4.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `qsh-v0.4.0-x86_64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc) | `qsh-v0.4.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux aarch64 (glibc) | `qsh-v0.4.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64 (static, musl) | `qsh-v0.4.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 (static, musl) | `qsh-v0.4.0-aarch64-unknown-linux-musl.tar.gz` |
| Windows x86_64 | `qsh-v0.4.0-x86_64-pc-windows-msvc.zip` |

Each `.tar.gz` holds the `qsh` binary and the generated man pages under
`man/`. The Windows `.zip` holds the binary alone.

### Three ways to install

**Homebrew**, Apple silicon only. The formula points at the
`aarch64-apple-darwin` tarball and puts the man pages on your `MANPATH`.

```bash
brew install DaveDev42/tap/qsh
```

**The installer script**, macOS and Linux. It picks the asset for your
platform, checks it against the release's `SHA256SUMS`, and installs to
`~/.local/bin` by default (`QSH_INSTALL_DIR` overrides it). It never
calls `sudo`. Two changes since `v0.3.0`:

- When the GitHub CLI is installed and logged in, the installer runs
  `gh attestation verify` on the archive and installs nothing if that
  fails. Without a usable `gh` it says "provenance not verified" on
  stderr and installs on the checksum alone. `QSH_INSECURE_SKIP_VERIFY=1`
  skips both checks, with a warning.
- It installs the man pages to
  `${XDG_DATA_HOME:-~/.local/share}/man/man1` (`QSH_MAN_DIR` overrides it, `QSH_NO_MAN=1` skips them). A problem
  with the man pages prints a warning and leaves the binary installed.

`QSH_LIBC=musl` selects the static Linux build, on x86_64 and now on
aarch64.

```bash
curl -fsSL https://raw.githubusercontent.com/DaveDev42/qsh/main/scripts/install.sh | sh
```

**By hand.** Download the asset, check it against `SHA256SUMS`, put `qsh`
on your `PATH`. Windows has no installer path, so this is the only one
there.

### Verifying provenance

Every asset, `SHA256SUMS` included, has a build provenance attestation
from the workflow run that built it:

```bash
gh attestation verify qsh-v0.4.0-x86_64-unknown-linux-gnu.tar.gz --repo DaveDev42/qsh
```

What that establishes is the same as for `v0.3.0` below: which workflow
and commit produced the file, not whether the code is correct.

### What is signed and what is not

- **Both macOS binaries are signed and notarized.** This tag is cut
  with all six Apple credentials configured. Each binary is signed with
  the Developer ID Application certificate of team `MU784AJZSW` under the
  hardened runtime with a trusted timestamp. The workflow fails the build
  unless Apple's notary service returns `Accepted`. The signing
  identity stays the same from release to release, so macOS sees each
  upgrade as the same developer's binary. Earlier releases were ad-hoc
  signed, and each new build looked like a different program to macOS.
  Whether every permission prompt stays quiet across upgrades is not
  something this release tests.
- **Linux and Windows assets are not code-signed.** Provenance
  attestation and the checksum file are what you get.
- **Nothing is stapled.** qsh ships a bare executable inside a `.tar.gz`,
  and a ticket cannot be stapled to one. Gatekeeper checks the
  notarization online, so a first run on a machine with no route to
  Apple is not guaranteed to be admitted.

Check what you have:

```bash
codesign -dv --verbose=4 $(which qsh)   # Authority=Developer ID Application: ...
spctl -a -vvv -t execute $(which qsh)   # the verdict Gatekeeper would reach
```

### Gates this build passed

The seven gates from `CLAUDE.md` and the interactive acceptance job ran
green on the tagged commit, and the release-profile functional smoke
ran on every build leg, as for `v0.3.0`. Before the tag, the full
workspace suite also ran 30 times in a row on Linux with every CPU kept
busy by other processes, with no failures. The flaky tests that earlier
runs of that loop surfaced were fixed first.

### Not for production use

Nothing here changes what the `v0.3.0` section says: the independent
protocol and key-lifecycle review is not contracted, the wire format is
not frozen, and the campaigns a person runs by hand are still open. The
clean-machine install rounds for macOS can now be run against a signed
release, which `v0.3.0` could not offer.

## `v0.3.0`

First release cut after the M10 release pipeline landed. It also carries
the fix for issue #5. `qsh exec <host>` used to look only at the forward
address book, so a host reachable through a live reverse registration
held by `qsh listen` failed with `CONNECTION_FAILED` against a stale
forward address. It now follows the same routing priority as `host get`
and attach (`docs/CLI.md` §6.1, §6.8). `docs/CLI.md` moves to v0.13 for
this one delta (§6.1, §6.8, §6.13).

The wire format does not change, but the controller's `qsh listen` has
to run this build or a newer one, because its resident daemon now relays
the `EXEC_DATA` stream (`docs/design/protocol.md` §11). An older
`qsh listen` rejects that stream with `INVALID_ARGUMENT`, and `qsh exec`
from this build reports it as a stale `qsh listen` to restart or upgrade.

### What is in the archives

Six assets plus a `SHA256SUMS` file:

| Platform | Asset |
|---|---|
| macOS, Apple silicon | `qsh-v0.3.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `qsh-v0.3.0-x86_64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc) | `qsh-v0.3.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux aarch64 (glibc) | `qsh-v0.3.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64 (static, musl) | `qsh-v0.3.0-x86_64-unknown-linux-musl.tar.gz` |
| Windows x86_64 | `qsh-v0.3.0-x86_64-pc-windows-msvc.zip` |

Each `.tar.gz` holds the `qsh` binary and the generated man pages under
`man/`. The Windows `.zip` holds the binary alone.

### Three ways to install

**Homebrew**, Apple silicon only. The formula points at the
`aarch64-apple-darwin` tarball, so this path inherits that one asset's
signing status, and it is the only path that puts the man pages on your
`MANPATH`.

```bash
brew install DaveDev42/tap/qsh
```

**The installer script**, macOS and Linux. It picks the asset for your
platform, checks it against the release's `SHA256SUMS` before unpacking,
and installs to `~/.local/bin` by default (`QSH_INSTALL_DIR` overrides
it). It never calls `sudo`, and it does not install the man pages. Set
`QSH_LIBC=musl` for the static Linux x86_64 build.

```bash
curl -fsSL https://raw.githubusercontent.com/DaveDev42/qsh/main/scripts/install.sh | sh
```

**By hand.** Download the asset, check it against `SHA256SUMS`, put `qsh`
on your `PATH`. Windows has no installer path, so this is the only one
there.

### Verifying provenance

Every asset in this release, `SHA256SUMS` included, has a build
provenance attestation produced by the same workflow run that built it.
With the GitHub CLI:

```bash
gh attestation verify qsh-v0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo DaveDev42/qsh
```

Add `--signer-workflow DaveDev42/qsh/.github/workflows/release.yml` to
pin which workflow signed it rather than trusting any workflow in the
repository.

What this establishes is narrow: the exact file you hold came out of a
workflow in this repository, on a GitHub-hosted runner, from a named
commit. It says nothing about whether the code at that commit is correct
or safe to run. The `SHA256SUMS` check the installer already does
answers a different question: it catches a truncated or corrupted
download, not a compromised release. A checksum is not a signature.

### What is signed and what is not

- **Linux and Windows assets are not code-signed at all.** There is no
  signing step for them in the release workflow, and none is planned for
  v1. Provenance attestation and the checksum file are what you get.
- **macOS assets are signed only when the release is cut on a repository
  with all six Apple credentials configured.** When they are, both macOS
  binaries are signed with a Developer ID certificate under the hardened
  runtime and with a trusted timestamp, then submitted to Apple's notary
  service, and the workflow fails the build unless the notary returns
  `Accepted`. When the credentials are absent the build stays green and
  ships an ad-hoc signed binary, the same thing a local
  `cargo build --release` produces; a partial set of credentials is
  treated as a misconfiguration and fails the tag outright.
  For this tag, `Check for Apple signing secrets` in the release run
  log says which case applied. v0.3.0 is cut without the Apple
  credentials configured, so both macOS binaries in this release are
  ad-hoc signed, not notarized.
- **Nothing is stapled.** `xcrun stapler` attaches a ticket to a `.app`,
  `.dmg` or `.pkg`, and qsh ships a bare executable inside a `.tar.gz`.
  Gatekeeper confirms the notarization online instead, so a first run on
  a machine with no route to Apple is not guaranteed to be admitted.
- **The installer clears the quarantine attribute** after it copies the
  binary into place, best effort, so an install through that path
  normally does not reach Gatekeeper; `scripts/install.sh` does not
  check the result, so macOS may still object. A manual download
  always reaches Gatekeeper.

Check what you actually have:

```bash
codesign -dv --verbose=4 $(which qsh)   # Developer ID build vs Signature=adhoc
spctl -a -vvv -t execute $(which qsh)   # the verdict Gatekeeper would reach
```

### The musl binary

The `x86_64-unknown-linux-musl` asset is statically linked, for
distributions whose glibc is older than the gnu build needs. It is never
auto-selected: a glibc system runs the gnu build, and guessing would move
people off the tested artifact quietly.

One caveat on memory. The 30 MB idle-listener target in `docs/PRD.md`
§13 is claimed for the glibc build only. The gnu build carries a
jemalloc dependency; the musl build does not, because that dependency
targets a glibc allocator behavior musl does not have. The soak and
adversarial-load campaigns are run on the glibc build. What the musl
asset is checked for before release is the functional smoke and the
static-link evidence, not an idle memory number.

### Gates this build passed

- The release-profile functional smoke ran on every build leg:
  `init` to mutual trust to `exec --json` to a PTY shell to `~d` detach
  to `qsh attach`. On Windows it stops after `exec --json`, since there
  is no PTY client off unix. This is the shipped binary being tested, not
  a debug build.
- A 60-second total blackout of the reverse route, resumed on the same
  session with its replay ring intact, runs in the acceptance job on
  every merge.
- A 30-minute full blackout runs on demand in a separate workflow and
  was judged once. What that run measured: the attach that was holding
  the connection when the blackout started does not itself survive 30
  minutes at shipped defaults. What survives is the session, which the
  same `session_ref` reattaches to once the blackout lifts.

### Not for production use

That line in the README is not boilerplate. Two things are open.

The independent review of the protocol and key lifecycle that
`docs/PRD.md` §15 requires has not been contracted, and the wire-format
freeze waits on the same decision. Until then the wire format can still
change.

The campaigns a person has to run by hand are open too: installing on
clean machines of the four platforms, the installer or a manual
download everywhere and Homebrew on Apple silicon, the Gatekeeper
verdict on a quarantined download, the musl binary on an old-glibc
distribution, the two connect-time stopwatch rounds, and the
real-device Wi-Fi-to-tethering mobility rounds. The fuzz, soak and
adversarial-load campaigns are closed.

`README.md`'s "Known limitations" section lists what this build does
not do; "Product boundary" next to it says what it will never do. The
ones most likely to matter on a first install: sessions do not survive
a restart of the listener process that holds them, tunnels do not
resume the way sessions do, `acl.toml` has no hot reload and is never
written for you, and Windows is a client-side platform only.

### Installing from crates.io

Not yet. The four contract crates are cleared to publish and CI dry-runs
the publish, but nothing has been pushed to the registry. Until it is,
`cargo install --locked --git https://github.com/DaveDev42/qsh qsh-cli`
is the `cargo install` route.
