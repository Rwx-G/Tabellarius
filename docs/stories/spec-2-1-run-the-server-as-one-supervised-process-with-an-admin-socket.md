---
title: 'Story 2.1: Run the server as one supervised process with an admin socket'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: '28af7cfc7b5a4addacdc8eb4720be9c1852695ed'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The binary checks its registries and exits; nothing opens the epic 1 store in a running process, supervises it, or lets an Operator act on it. Every later story needs that process.

**Approach:** Add `tabellarius serve`: a minimal bootstrap file, the store opened under its lock, one cancellation tree, systemd readiness and watchdog, a bounded drain, structured logs without personal data, and `/api/v1/admin` on a local Unix socket that the CLI calls. No mail protocol yet.

## Boundaries & Constraints

**Always:**
- **Bootstrap:** TOML, `/etc/tabellarius/tabellarius.toml` or `--config`. Keys: `data_directory`, `host_name`, `log_level`, `master_key_credential`, `[[listeners]]` (`protocol`, `address`). An unknown key, a missing key or an address that does not parse stops the start before any store or listener opens, naming file and key. A well-formed listener whose protocol this build does not serve is refused alone, in the log; the others open. This build serves none.
- **Start order:** registries, bootstrap, uid check, Master key, store (`open_with_intents`), listeners and admin socket, then `READY=1`. A bind failure means no `READY=1` and a non-zero exit. Uid 0 is refused before the data directory is touched, so root never owns a file in it.
- **Admin socket:** `admin.sock` in `$RUNTIME_DIRECTORY`, default `/run/tabellarius`; `--socket` on the CLI. The peer UID comes from the socket credentials; only uid 0 and the server's own uid pass, checked before any byte is parsed. Handlers receive `Principal::LocalPeer`.
- **CLI:** `tabellarius admin status` is the first command: version, uptime, databases, open intents, internal failures. The CLI never opens a store; a missing or refused socket reports "server not running".
- **Supervision:** one cancellation tree. A dead writer exits non-zero through `exit_status`. `WATCHDOG=1` follows a round trip through every open writer within half of `WATCHDOG_USEC`.
- **Drain:** on SIGTERM or SIGINT, stop accepting, protocol goodbyes, in-flight commits, writer flush, exit 0, all within 1.5 s, store close included.
- **Containment:** a panicking connection task ends alone and increments the internal-failure counter of the metrics registry.
- **Logs:** `tracing` to stderr for the journal. Every connection has a root span `conn_id`, `protocol`, `peer`; `peer` is a pseudonym under `MacLabel::DailyLogPseudonym`. No full address at the default level. Each stream is registered in `registry::lifecycle`.
- **Background:** `Store::maintain` on a timer; each `intent_sweep` failure logged at start.
- **Argument parser (owner decision 2026-12-22):** `clap` 4.6 with `derive`, default features off plus `std`, `help`, `usage`, `error-context` and `suggestions`; it joins the Stack table.
- Other dependencies come from the spine Stack table at its versions. New crates `http` and `admin` follow `layers.toml`.

**Never:** no TCP HTTP listener, metrics endpoint or admin web surface; no settings registry (story 2.2: the drain deadline is a constant until then); no systemd unit file (2.14); no offline store access from the CLI; no test-only switch in the shipped binary.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Start | valid file, credential present | store open, socket bound, then `READY=1` | N/A |
| Bad bootstrap | unknown key; missing key; bad address | non-zero exit, nothing opened | names file and key |
| Unserved protocol | `protocol = "smtp"` | that listener refused, process runs | logged error |
| Second server | same data directory | second exits non-zero, first keeps serving, its socket intact | names the lock |
| Stale socket | file left by a killed server | replaced once the lock is held | N/A |
| Uid 0 | `serve` as root | exits, data directory untouched | points to the service user |
| Foreign uid | connects despite file mode | closed before any handler | counted, logged |
| CLI, no server | socket absent or refusing | non-zero exit, no store opened | "server not running" |
| SIGTERM | commit in flight | commit durable, exit 0 within 1.5 s | cut at deadline without an acknowledgement |
| Dead writer | writer task ends | non-zero exit | names the store, an account by pseudonym |
| Blocked writer | one writer held | watchdog pings stop | logged |
| Panic | handler panics | other connections served, counter +1 | logged without payload |

</frozen-after-approval>

## Code Map

- `crates/tabellarius/src/main.rs` -- registry checks and test-only refusal to keep first; `registry.rs::lifecycle` takes `LogStream`s; `exit_status.rs` drops its `dead_code` expectation (its comment names story 2.14, now 2.1).
- `crates/store/src/lib.rs` -- `open_with_intents`, `intent_sweep`, `stopped_writer`, `close`. `writers_alive` only reads a flag: the watchdog needs a new round-trip probe through each writer queue (`writer.rs`), which must not commit.
- `crates/store/src/maintenance.rs` -- `maintain(&dyn AlertSink)`, `MaintenanceReport`. The `alert` crate arrives in 2.3; inject a sink that logs.
- `crates/crypto/src/master_key.rs` -- `load` uses the constant `CREDENTIAL_NAME`; take the name as a parameter, validated as a single path component.
- `crates/crypto/src/working.rs` -- `DailyLogPseudonym` exists, server DEK only, scoped by day; `store` must hand out that key as it does `lookup_key`.
- `crates/types/src/actor.rs` -- `Principal::LocalPeer`; `clock.rs` -- `Clock`; `limits.rs` -- thread counts, memory budget (`PROCESS_BASELINE_BYTES`).
- `clippy.toml` -- `Instant::now` banned; enabling `tokio::time` makes its `allow-invalid` flag stale, so remove it and extend `tests/fixtures/clock-gate`. Same for `hyper_util` client entries if the CLI brings them in.
- `scripts/check.sh`, `tests/e2e/sut/Dockerfile` -- both run the binary with no arguments.
- `../Lorica/lorica/src/startup/{drain,supervisor}.rs` -- read-only reference; record provenance if code is reused.

## Tasks & Acceptance

**Execution:**
- [x] `crates/crypto/src/master_key.rs` -- credential name parameter -- the bootstrap names it.
- [x] `crates/store/src/{lib,writer}.rs` -- writer round-trip probe and log pseudonym key -- watchdog and log privacy.
- [x] `crates/http` -- serve one connection over any stream with graceful close; body, header and time limits -- shared by later listeners.
- [x] `crates/admin` -- `/api/v1/admin` router, `status` handler, `LocalPeer` extraction -- AD-31 handler home.
- [x] `crates/tabellarius/src/` -- modules for command line, bootstrap, supervisor, listeners, socket, watchdog, logging, metrics, CLI client -- the wiring.
- [x] `fuzz/` -- bootstrap parser target with seeds -- every parser has one.
- [x] Tests -- one per matrix row; process-level tests start the real binary under a non-root uid, with a test `NOTIFY_SOCKET`; invalid registries through a self-executing test harness, not a shipped switch.
- [x] `scripts/check.sh`, `nightly.yml` -- startup gate, 3 s from exec to first accepted connection on the reference data set; adapt the two argument-less callers.
- [x] `deny.toml`, `THIRD_PARTY.md`, spine Stack, `CHANGELOG.md`, `docs/testing.md`, `docs/security/threat-model.md` -- new crates and the admin socket.

**Acceptance Criteria:**
- Given the idle server on the reference load, when the S4 budget is checked, then `limits::MEMORY_BUDGET` still sums below its ceiling with the new crates counted.
- Given any log line at the default level in the test suite, when it is scanned, then it holds no full address, account id or secret.
- Given `sh scripts/check.sh`, when it runs, then it exits 0.

## Implementation Notes

- The modules of the binary are a library in the same package, so the fuzz target reaches the bootstrap parser; `main.rs` only calls it. `supervisor::serve` takes the registries and a function over the admin router and the background tasks, which the process tests use to inject what the binary has no switch for.
- Cargo unifies the test features of the store into the package's own binary, which then refuses to start. The process tests therefore build the shipped binary once more, in `tmp/server-binary` of the target directory.
- The drain gives connections `DRAIN_DEADLINE` minus `DRAIN_STORE_RESERVE`, and the whole drain ends `DRAIN_EXIT_RESERVE` before the deadline so the process is gone in time. A cut drain exits 0: nothing cut was acknowledged.
- Beyond the pseudonyms chosen where a line is written, a filter on the log output replaces addresses and account ids, because store errors name account databases by path.
- `clippy.toml` also bans `hyper::client::conn::http1` (AD-14), which the CLI client brings into the graph; the client carries the one exception.
- The startup data set has the reference number of accounts with keys and empty databases: nothing stores mail yet.
- The idle release server on that data set holds 2.0 MiB of `RssAnon` after its first maintenance round (one reading, 2026-12-22, in the CI image), for a `PROCESS_BASELINE_BYTES` of 8 MiB that also covers what later stories bring.

## Spec Change Log

## Review Triage Log

B: Blind Hunter, V: Verification Gap, E: Edge Case Hunter.

| # | Finding | Verdict | Route | Evidence |
|---|---|---|---|---|
| B1 | watchdog: one late round always misses the period | medium | patch | ping at 0, probe gives up at 3P/4, sleep P/4: the next ping is at P or later |
| B2 | signals unhandled while the store opens | medium | patch | `StopSignals::listen` runs in `start`, after the open; as PID 1 the signal is lost |
| B3 | wall-clock anomaly logged every round | medium | patch | its Debug text holds the current reading, so `Repeats` never matches; the wider claim on intent retries is one line per retry, acceptable |
| B4 | `LoggedAlerts` never reports a recurrence | low | patch | a set filled for the life of the process; collecting per round and passing through `Repeats` is a direct correction |
| B5 | internal-failure counter misses pool and background panics | medium | patch | the hook logs every panic, only `reap` counts |
| B6 | a 500 of the admin API is neither logged nor withheld | medium | patch | `status` returns `error.to_string()`; nothing logs it |
| B7 | accept error floods the log and delays the stop | medium | patch | 100 ms sleep inside the select arm, one error line each |
| B8 | filter pseudonym depends on the text around the address | low | patch | `=` is legal in a local part, so narrowing the scan would leak; the document must not promise linkability for filtered addresses |
| B9 | bare IP addresses pass the filter, undocumented | low | patch | documentation: the limits listed omit it |
| B10 | journal lines carry no priority | medium | patch | journald files every line at one level; `journalctl -p err` finds nothing |
| B11 | no root span on background jobs | medium | patch | the spine Logging row requires `job`; `admit` also logs one refusal outside its span |
| B12 | IPv4 address accepted as `host_name` | medium | patch | all-digit labels pass; the name later feeds the banner and certificates |
| B13 | bootstrap FIFO blocks the start | low | patch | `File::open` waits for a writer before logging starts; the credential loader already refuses it |
| B14 | duplicate listeners accepted | low | reject | the bind failure of the protocol story will name the address; a guard adds a rule for a rare mistake |
| B15 | blocking connect can hang the bind | low | reject | needs another data directory, the same runtime directory and a hung server with a full backlog |
| B16 | supervision paths without tests | medium | patch | cap, `InUse`, exit 65 and maintenance are V2, V3, V4, V7; a background task that ends early joins them |
| B17 | in-flight commit test depends on timing | medium | patch | a count of 1,000,000 must outlast the signal and end within 1 s |
| B18 | startup gate passes with no test run | medium | patch | `cargo test --exact` exits 0 on no match |
| B19 | 408 for a slow handler whose commit may land | medium | patch | a queued batch commits although its caller is dropped; 408 invites a repeat |
| B20 | spec ticks `deny.toml` and `THIRD_PARTY.md`, memory not measured | low | reject | spec wording; the notes say neither needed a change. The idle memory is measured with the patches and recorded below |
| V1 | `log_level` and `master_key_credential` not checked through `serve` | medium | patch | filed evidence |
| V2 | exit 65 never seen as a process status | medium | patch | filed evidence |
| V3 | maintenance loop and its log not verified | medium | patch | filed evidence |
| V4 | live socket of another server not tested | medium | patch | filed evidence |
| V5 | bind failure test ignores the notify socket | medium | patch | filed evidence |
| V6 | resumed watchdog pings not tested | medium | patch | filed evidence; same root as B1 |
| V7 | connection cap not verified | medium | patch | filed evidence |
| V8 | status route checked only on zero values | medium | patch | filed evidence |
| V9 | store errors logged without their cause | medium | patch | `StoreError::Io` and `Key` leave the source out of their text; `describe` is used for the Master key only |
| V10 | startup gate selects by name | medium | patch | same as B18 |
| E1 | open failure without cause | medium | patch | same as V9 |
| E2 | maintenance failure without cause | medium | patch | same as V9 |
| E3 | wall-clock text changes | medium | patch | same as B3 |
| E4 | failed write to stderr aborts the process | high | patch | verified in tracing-subscriber 0.3.23: the builder sets `log_internal_errors(true)`, the fallback `eprintln!` panics, the hook logs and panics again |
| E5 | quoted or doubled `@` leaves the domain | low | patch | after the replacement the rest starts with `@` and has no local part |
| E6 | literal without closing bracket passes | low | patch | `domain` returns nothing, so nothing is replaced |
| E7 | escaped combining character cuts the local part | low | patch | the scan stops at the backslash |
| E8 | pool panic not counted | medium | patch | same as B5 |
| E9 | busy pool delays the probes | false | reject | a writer runs on that pool: one that cannot be scheduled for half the period is unresponsive, which is what the probe reports |
| E10 | `WATCHDOG_USEC=0` spins | low | reject | systemd omits the variable when the watchdog is off |
| E11 | `READY=1` not sent, server runs on | low | patch | returning the error is a direct correction |
| E12 | signal during the open | medium | patch | same as B2 |
| E13 | `RUNTIME_DIRECTORY` relative or not UTF-8 | low | reject | systemd sets it, absolute |
| E14 | accept error flood | medium | patch | same as B7 |
| E15 | stopping server may remove the socket of the next | low | patch | removing the file before closing the listener is a reorder |
| E16 | client blames the user for any closed connection | medium | patch | a drain or a crash closes it too |
| E17 | status output lost with exit 0 | low | patch | the write result is dropped |
| E18 | IPv4 host name | medium | patch | same as B12 |
| E19 | listener port 0 | low | patch | parses, would bind a random port |
| E20 | bootstrap FIFO | low | patch | same as B13 |
| E21 | two pseudonyms after a rotation and a restart | low | patch | documentation: the statement on one day must name the exception |
| E22 | startup gate | medium | patch | same as B18 |
| E23 | policy test checks nothing once no entry waits | low | patch | one assertion restores the removed one |
| E24 | `deny.toml`, `THIRD_PARTY.md` claim | low | reject | same as B20 |

## Design Notes

- **Listener errors.** Stories 2.1 and 13.1 differ on an invalid listener. Read together: a file that does not parse stops the start; an entry that parses but cannot be served closes that listener only.
- **Admin origin.** AD-16 mentions a bootstrap key for the admin origin; it joins the file with the admin listener (epic 11), and is an unknown key until then.
- **Route classes.** The AD-31 authenticator enum has no class for the CLI socket, which authenticates at accept, not per route. The enum starts with the first TCP route (story 2.7).

- **Working rules.** The tree is shared with an orchestrator that owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0 (writer probe added to the store)
- `sh scripts/check.sh release` -- expected: exit 0
