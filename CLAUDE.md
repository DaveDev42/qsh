# CLAUDE.md

QSH is a QUIC-based direct-connect remote shell (single Rust binary `qsh`) that decouples PTY session lifetime from QUIC connection lifetime, so the same shell survives IP changes, sleep, and network switches without a relay server.

`docs/PRD.md` and `docs/CLI.md` are the binding contract for behavior, wire format, and JSON envelope shape. `docs/adr/` holds architecture decision records (ADRs). Read the relevant PRD/CLI.md section and any related ADR before proposing a change to protocol, wire format, or JSON contract, and do not re-litigate a decision that already has an accepted ADR; propose a new ADR instead if you believe it's wrong.

## Session onboarding

1. Open `docs/ROADMAP.md` and read the `현재 위치` line at the top. It names the current milestone, or says that none is open and which human-owned items remain. A current milestone can be ahead of earlier milestones still waiting on campaigns a person runs. The current milestone's acceptance criteria are the definition of done — build to them, not past them.
2. Open `PLAN.md` — the execution plan for the current milestone (ordered PR-sized steps with per-step tests and completion criteria). It is a living doc: when a milestone is done, it is fully replaced by the next milestone's plan. If it is a placeholder, the open human-owned items in its §0 are the live state.
3. Before implementing, read the matching sections of `docs/design/protocol.md` (wire protocol), `docs/design/architecture.md` (crates, modules, key mechanisms), `docs/design/testing.md` (which tests the milestone owes), and the `docs/CLI.md` contract for any command you touch.
4. Features deferred to P1/P2 stay deferred: reserved flags parse and return `UNSUPPORTED`; do not implement them early. Only an accepted ADR moves one into the current milestone, as ADR-0019 did for `-D`.

## Document map

- `PLAN.md` — execution plan for the current milestone, or a placeholder when no milestone is open; the file's title says which. Replaced wholesale when a milestone closes; the superseded plan is deleted (git history keeps it) and the `docs/ROADMAP.md` closing note records the commit that last held it.
- `RELEASE-NOTES.md` — one section per release tag, what each tag ships, what is signed and what is not
- `docs/PRD.md` — product requirements (binding)
- `docs/CLI.md` — CLI / JSON contract (binding)
- `docs/ROADMAP.md` — milestones M0–M10 (P0) and M11–M20 (P1) with scope and acceptance criteria
- `docs/design/protocol.md` — wire protocol design (frames, streams, resume, reverse)
- `docs/design/architecture.md` — crate/module design and key mechanisms
- `docs/design/testing.md` — per-layer test strategy and CI discipline
- `docs/design/threat-model.md` — threat model: assets, trust boundaries, entry points, threats → controls → pinned tests, residual risks
- `docs/design/reexec-estimate.md` — costed estimate for graceful re-exec; the recorded decision is not in v1
- `docs/deploy/service.md` — systemd/launchd unit examples (`qsh service install` itself is M9)
- `docs/deploy/release-secrets.md` — names, issuance and rotation of the release workflow's secrets (never values)
- `docs/man/` — generated man pages; regenerate with `cargo xtask man`, never hand-edit a `.1` file
- `docs/campaigns/` — manual campaigns a person runs and records: `m2-mobility`, `m7-stopwatch`, `m8-fuzz`, `m8-soak`, `m8-adversarial-load`, `m9-stopwatch`, `m10-clean-vm`, `p1-setup-stopwatch`, `p1-supervise-wake`, `p1-aarch64-musl`, `p1-ssh-bootstrap`, `p1-windows`, `m24-punch` (historical: qsh hole punching was retired by ADR-0068)
- `scripts/README.md` — installer and campaign harnesses under `scripts/`
- `fuzz/README.md` — the twenty-six cargo-fuzz targets, why `fuzz/` sits outside the workspace, how to run a campaign
- `docs/adr/` — architecture decision records, indexed with their status in `docs/adr/README.md`. Only an accepted (`승인됨`) ADR is settled; proposed (`제안됨`) and reserved (`예약됨`) ones are not.

## Commands

- `cargo fmt --all` (`--check` in CI)
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo nextest run --workspace`
- `cargo test --workspace --doc`
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps`
- `cargo xtask arch` (dependency-direction and module bans below; `cargo xtask` is an alias for `cargo run -p xtask --`, defined in `.cargo/config.toml`)
- `cargo deny check`

All seven must be green before a commit. `.github/workflows/ci.yml` runs the same set plus an interactive acceptance job (`tui_expect`, `blackout` (PRD §13's 60-second round over a forward connection; `.github/workflows/long.yml` runs the 30-minute round on dispatch), `ctrl_c_reaches_a_flooding_session_within_budget`, `tunnel_throughput`, `tunnel_echo_under_load`, `four_forwards_saturated_pty_echo_p95_under_measured_rtt_plus_10ms`, `tunnel_stalled_streams`, `file_copy_echo_under_load`, `cp_many_small_files`, `file_copy_echo_under_load`, `cp_many_small_files_stays_within_the_echo_budget`, `socks_curl`, `supervised_dynamic_listener_stays_bound_through_a_50_second_blackhole_and_connects_after_it`, `screen_sync_staleness_under_loss`, the two `status_line` tests (forward blackhole and forward idle), the `predict_accept` tests (`a_predicted_keystroke_is_drawn_before_the_echo_arrives`, `predicted_display_holds_under_loss_and_reorder`, `a_host_without_screen_echo_gets_no_predictions`; `a_misprediction_is_rolled_back_to_the_host_screen`, `secret_input_is_never_drawn`, `a_tentative_epoch_is_never_drawn` and the Windows-only `windows_host_predictions_confirm_in_cmd_and_pwsh` also run on every OS in the `test` job), the three `bulk_yield` tests (deep queue, shallow queue, `adaptive = off`) under `QSH_ACCEPTANCE_SLOW`, the two `jump_perf` tests (`jump_echo_overhead_per_hop`, `jump_tunnel_throughput`) and `jump_loss::jump_chain_under_loss_on_every_link`, all under `QSH_ACCEPTANCE_SLOW`), which is also required for merge. A separate, not yet required `acceptance-macos` job runs the slow `predict_accept::` set on macOS.

A push to main runs `test` and `clippy` on ubuntu-24.04 only and skips pushes that change only prose no test reads; pull requests, `workflow_dispatch` and the nightly `schedule` run the full OS matrix (Linux x64/arm64, macOS, Windows) and `acceptance-macos`. `fuzz-smoke.yml` and `load.yml` run nightly (fuzz-smoke also on pull requests), and each nightly skips itself when main has not moved. So a macOS/Windows/arm64 regression pushed straight to main surfaces in the next nightly, not on the push: for a change with platform-specific code (`cfg(windows)`, `cfg(target_os = "macos")`, PTY/console, sockets), land it through a pull request so the full matrix runs first.

Batch pushes to main: push once per finished, locally green unit of work, not once per commit. Each push of code starts CI, and a push that lands while the previous run is still going cancels it, but the cancelled minutes are spent anyway (2026-11 had days of 79 and 154 runs).

Nextest gives each test its own process; PTY/termios and other global-state tests corrupt each other under `cargo test`'s shared process, so `cargo test --workspace` has been red from baseline since M7 for that reason (`acl::load`, `localctl::daemon`). A red `cargo test` proves nothing; rerun under nextest.

Integration tests: each of `qsh-cli`, `qsh-core`, `qsh-testkit` and `qsh-transport` has exactly one integration-test binary, `tests/it/main.rs`, and every former `tests/<name>.rs` is the module `tests/it/<name>.rs` (shared helpers `common/`, `ssh_golden/`, `support/` live beside them). Each separate file used to link the whole workspace with debuginfo (~200 MB each, hundreds of GB of `target/`), so do not add a top-level `tests/<name>.rs`: add `tests/it/<name>.rs` and a `mod <name>;` line in `tests/it/main.rs`. Nextest names there are `<name>::<test>`, so select one former file with `cargo nextest run -p qsh-cli --test it -E 'test(/^<name>::/)'` (never `--test <name>`). `xtask/tests/install_script.rs` is the only other integration file and stays alone (one file, nothing to merge). Filtersets that anchor on a bare test name need the module prefix (`/^(?:\w+::)?name/`).

`docs/man/` is gated by the test `checked_in_man_pages_match_the_generator` in `xtask/src/man.rs`, which compares the checked-in `.1` set and bytes against what the current clap tree renders; xtask is a workspace member so it already runs inside `cargo nextest run --workspace`, and there is no separate CI step. When it fails, run `cargo xtask man` and commit the diff.

`.config/nextest.toml` also defines `--profile load` and `--profile soak`, used by `.github/workflows/load.yml` and `scripts/soak/run.sh`; neither is part of the PR gate.

## Workspace map

- `crates/qsh-proto` — contract layer: wire framing, JSON contract types, `ErrorCode`. sans-IO, no async. This is the fuzz surface.
- `crates/qsh-transport` — quinn/rustls glue only. No session or ACL knowledge.
- `crates/qsh-core` — ALL business logic: typed `Ops` facade, session broker, ACL choke point, identity/trust.
- `crates/qsh-cli` (package `qsh-cli`, binary `qsh`) — thin frontends only: clap, human/JSON/JSONL renderers, interactive TUI.
- `crates/qsh-testkit` — test harness.
- `xtask` — arch-lint, the man-page generator, and the nightly perf judge (`cargo xtask arch|man|perf-judge`)

## Hard architecture rules (docs/design/architecture.md §1, enforced by xtask arch)

- Allowed dependency matrix (exactly what `xtask arch` enforces): `qsh-proto` → nothing; `qsh-transport` → `qsh-proto`; `qsh-core` → `qsh-proto`, `qsh-transport`; `qsh-cli` → `qsh-core` and `qsh-proto` (contract types only — never `qsh-transport`); `qsh-testkit` → anything. Never backwards.
- Renderers contain **zero** auth/ACL/session logic. They call only the typed `Ops` layer.
- The built-in MCP adapter was retired in M8 Step 6 (ADR-0011); the agent-facing surface is the `qsh.cli/v1` JSON/JSONL CLI alone.
- `xtask arch`'s module bans are path-scoped: `crates/qsh-core/src/broker/`, `crates/qsh-core/src/setup/`, `crates/qsh-core/src/` (the `quinn::` and `.quinn(` tokens only) and `crates/qsh-cli/src/` by directory, `localctl/transport/unix.rs`, `localctl/transport/windows.rs` and `file/guard.rs` by exact file. Flattening a scoped directory to a `.rs` file silently drops its ban, and turning a scoped file into a directory makes `cargo xtask arch` fail. Update `xtask/src/arch.rs` in the same commit as any such move.

`qsh-core` and `qsh-cli` never name the QUIC stack: they use `qsh_transport`'s neutral `Connection`/`SendStream`/`RecvStream`/`Endpoint` and error types, and `xtask arch` rejects a `quinn` manifest entry in either crate.

If a change requires putting logic in `qsh-cli` to make something work, that's a signal the logic belongs in `qsh-core`'s `Ops` facade instead — move it, don't work around arch-lint.

## Contract stability rules

- `qsh.cli/v1` and `qsh.event/v1` are **additive-only**: new optional fields are fine; removals or type changes require a new `/v2`.
- JSON fixtures under `crates/qsh-cli/tests/fixtures/` are **append-only** — never edit or delete an existing fixture; add a new one and register it in `REQUIRED_FIXTURES`. The single exception is the value-bearing golden `capabilities.json`, regenerated with `QSH_UPDATE_FIXTURES=1` and reviewed with the same weight as a contract change (`docs/design/testing.md` L6).
- Every machine-mode stdout line must be **pure JSON**. Diagnostics, logs, and progress go to stderr only, never stdout, in `--json`/`--jsonl` mode.
- Error codes come from the single `ErrorCode` enum in `qsh-proto` — never invent an ad hoc error string elsewhere.

## Security defaults

- Authorization is default-deny, evaluated at a single choke point before any resource exists: a request is allowed only when the peer's pin `role` (`trust.toml`, ADR-0045) or an `[[acl]]` row grants it, and the always-deny gate (`forward.socks`) is checked before either. A missing `acl.toml` means no rows and the roles still work. An unparseable `acl.toml` denies every request from every peer, roles included. If a `trust.toml` reload fails to parse or read, role grants stop until a reload succeeds, while pin authentication keeps using the last good snapshot. The process still binds and still answers; it just refuses. `acl.toml` loads once at startup, with no hot reload; roles are read on every decision.
- Never create a resource (session, tunnel, listener) before authorization succeeds.
- Remote file ops never reach qsh's own config, state or runtime paths, whatever the role or `paths` row says; every denial there is the same uniform `PERMISSION_DENIED`.
- Fail closed on any ambiguous auth/ACL state. The audit writer is fail-closed too: no durable record, no operation.
- Never log key material or PTY/command contents — audit records are structural (op, principal, result) and have no field that could hold a payload.

## Conventions

- Language: English in `README.md`, `CLAUDE.md`, `RELEASE-NOTES.md`, `scripts/README.md`, `fuzz/README.md`, and all code comments; Korean in `docs/**`, `PLAN.md`, `scripts/stopwatch/README.md`, and commit messages (`type(scope): 요약 — 상세`).
- Cite durable anchors only: an ADR, a `docs/design/*` or `docs/campaigns/*` section, `docs/CLI.md` §N, a test name, or a commit hash. A step of a superseded plan is cited with the commit that held it, for example `M3 plan Step 5 (8237375)`. Never a `PLAN.md` step number (steps are renumbered when a milestone rolls) and never a session scratchpad file (`BRIEF-*`, `REVIEW-*`, `ARBITRATION-*`, `PROGRESS-*`), none of which exist in this repository.
- Once a source file passes roughly 800 lines, its inline `#[cfg(test)]` module moves to a sibling `tests.rs` reached by `mod tests;`; `crates/qsh-core/src/pty/` is the pattern to copy.
- `PLAN.md` and `docs/ROADMAP.md` are edited by the main session only.
- This repository is public. Never write the maintainer's employer, its machines' real host names, its VPN product, its domains, or any public IP that is not from a documentation range into files, commit or tag messages, issues, PRs or release notes. Call such a peer `office` (a remote peer behind a corporate VPN) and use `203.0.113.0/24` for example addresses. The history was rewritten on 2026-11-17 to remove these; keep it that way.

## Autonomy scope

- Do without asking: fixes and tests. Commit to main and push each finished unit once the seven pre-commit checks (see Commands) are green and the public-repo banned-words rule (see Conventions) is satisfied. Covers platform-neutral code and docs.
- Stop and report (do only the rest): tag pushes and releases; repository settings; platform-specific code goes through a PR (see Commands); `PLAN.md` and `docs/ROADMAP.md` stay main-session only (see Conventions).
- How to land: follow the repository rules above (direct commit to main, batched pushes), through the normal pre-commit checks.
- The global confirmation rules (Slack, hard-to-undo actions, guards) do not widen under this section.
- Anything that differs per task is edited, for that task only, when the task starts. (Dave 2026-12-04)
