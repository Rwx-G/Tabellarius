---
title: 'Story 2.3: Resolve DNS through one DNSSEC-validating resolver'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'a92376134cd3dfb698e03cdea2eeea2761b0ee63'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** ACME, DANE, blocklists and sender authentication will all rest on DNS answers, and nothing yet says whether an answer was authenticated. Conditions an Operator must hear about only reach the log.

**Approach:** Add the crate `dns`, owner of the only resolver, with typed answers and a validation self-check, and the crate `alert`, which records deduplicated alerts in `global.db`. Show both with `tabellarius admin dns status` and `tabellarius admin alerts list`.

## Boundaries & Constraints

**Always:**
- **Answers:** every lookup returns `Secure`, `Insecure`, `Bogus` or `Unavailable`. `Bogus` carries no record. A proven absence (NXDOMAIN, no data) is distinct from `Unavailable` and is itself `Secure` or `Insecure`. A timeout, SERVFAIL, REFUSED or missing configuration is `Unavailable`.
- **Resolver:** `hickory-resolver` 0.26 with `dnssec-aws-lc-rs`, validating in process over the host's nameservers, built in one place in `dns` from a `ResolverConfig` and `ResolverOpts` only, so epic 4 can move that construction into `mail-auth`. A trust anchor file may be given to the crate; the binary never gives one.
- **Validation state:** unavailable until the self-check proves it at startup, and whenever a periodic re-run fails. The check resolves the apex of the trust anchor's zone (the root by default) and needs `Secure`. While unavailable, no answer is `Secure`. It runs in the background: `READY=1` never waits for the network, and a host without DNS still starts.
- **DANE alert:** one alert says validation is unavailable and DANE is disabled; it clears when the check passes again.
- **Blocklists:** the caller gives the zone and its documented codes. Documented code: `Listed(code)`; NXDOMAIN: `NotListed`; anything else, an undocumented code included: `Unavailable`, and an undocumented code raises an alert naming the zone. A mix of documented and undocumented codes is `Unavailable`.
- **Alerts:** typed events in `types::alert`, each with a deduplication key, raised through `AlertSink`, which never blocks nor fails its caller. While a condition holds, one open alert; raising it again commits nothing. It clears when the condition ends, and a later return opens a new one, across restarts too. A burst is bounded in memory; an alert that cannot be stored is logged.
- **Sources connected here:** op log growth, consumer lag (cleared once a maintenance round no longer reports them), each `intent_sweep` failure at start, DNS validation, undocumented blocklist codes.
- **Retention:** cleared alerts are pruned 30 days after they cleared, by an op with an absolute cutoff.
- **Cache:** capped by a `dns` line of `limits::MEMORY_BUDGET`, taken from an existing line so the total does not grow; its usage is a metric.
- **Ban:** building a resolver or calling a name lookup outside `dns` fails clippy.

**Never:** no `mail-auth` yet, no DANE, no MX logic, no dispatch of alerts (epic 13), no acknowledgement command, no fallback to public resolvers, no lookup of a third party's test domain, no setting (story 2.2 lands in parallel), no test-only switch in the shipped binary.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Signed name | valid chain | `Secure` with records | N/A |
| Unsigned delegation | no DS, proven | `Insecure` with records | N/A |
| Broken signature | DS matches no key | `Bogus`, no record | N/A |
| Signed absence | NXDOMAIN with proof | absent, `Secure` | N/A |
| Upstream strips DNSSEC | no RRSIG | state unavailable, nothing `Secure` | one alert |
| Nameservers down | timeouts | `Unavailable` | one alert |
| No usable `resolv.conf` | missing, empty | server starts, all `Unavailable`; read again at the next check | logged, one alert |
| Recovery | check passes again | `Secure` answers again | alert cleared |
| Blocklist | documented; NXDOMAIN; undocumented | `Listed`; `NotListed`; `Unavailable` | alert for the last |
| Alert raised at every round | condition holds | one open alert, no further op | N/A |
| Condition ends, returns | after a restart too | cleared, then a new alert | N/A |
| `global.db` refuses the op | writer stopped, disk full | caller unaffected | logged, tried again when raised again |
| `alerts list` | open and cleared | open ones first, with times | N/A |

</frozen-after-approval>

## Code Map

- `crates/types/src/alert.rs` -- `Alert`, `AlertSink`, `RecordingAlerts`; events join here with their key. `crates/types/src/family.rs`: code 5 for `alert` (story 2.2 takes 3 and 4 in parallel).
- `crates/tabellarius/src/maintenance.rs` -- `Repeats` deduplicates logged alerts per round and `log_sweep` logs sweep failures: alerts now go to `alert`, still with one log line when one opens or clears.
- `crates/tabellarius/src/supervisor.rs` -- `job` spawns background work under a `job` span; `start` and `drain` order; the store must have no other owner when it closes.
- `crates/tabellarius/src/admin_socket.rs`, `crates/admin/src/lib.rs` -- `admin` has an `alert` edge but no `dns` edge (AD-2): the binary adds the DNS route to the router under `/api/v1/admin`.
- `crates/tabellarius/src/{command_line,admin_client}.rs` -- CLI pattern (`status`).
- `crates/types/src/limits.rs` -- `MOKA_CACHES_BYTES` is the line to split; the budget is at its ceiling.
- `clippy.toml` -- `hickory_resolver` entries carry `allow-invalid`, stale once the crate lands: remove the flag, check each path still resolves in 0.26.4, extend `tests/fixtures/clock-gate`.
- `deny.toml` -- `chacha20` is allowed under `rand` for this crate.
- `hickory-resolver` 0.26.4 -- `ResolverOpts::{validate, trust_anchor (a file path), cache_size}`; look at how it reports proof per record and per negative answer, whether an expired or mixed answer can pass as authenticated, and whether it exposes cache usage.
- `tests/e2e/` -- `dns/` holds the signed `test.` zone (`secure.test`, `www.insecure.test`, `www.bogus.test`); `start.sh` exports only the DS, the crate needs the DNSKEY as a file. `run.sh` has one command, `smoke`; the nightly workflow runs it.
- `crates/store/tests/fixtures/ops/`, `crates/tabellarius/src/registry.rs` -- id list, golden envelopes, family registration.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- events and keys, family id, limits -- shared vocabulary.
- [x] `crates/alert` -- ops (raise, clear, prune), table, sink with a bounded queue, listing -- AD-32.
- [x] `crates/dns` -- resolver, answers, self-check, blocklist lookup, cache usage -- AD-29.
- [x] `crates/admin`, `crates/tabellarius` -- `admin alerts list`, `admin dns status`, background jobs, metrics, alert sources.
- [x] `clippy.toml`, `tests/fixtures/clock-gate` -- the ban with its fixture.
- [x] `tests/e2e/`, `nightly.yml` -- command `dns` running the crate against the signed zone.
- [x] Tests -- one per matrix row; in the PR tier against an in-process DNS server on loopback, no network; DNSSEC rows also in the harness; replay of the `alert` family.
- [x] Spine (AD-29 wording if it differs, Stack), `CHANGELOG.md`, `docs/testing.md`, `docs/security/threat-model.md` (what `Secure` rests on).

**Acceptance Criteria:**
- Given `sh tests/e2e/run.sh dns`, when it runs, then the three names answer `Secure`, `Insecure` and `Bogus`.
- Given a server with no network at all, when it starts, then it is ready within the startup limit and `admin dns status` says validation is unavailable and why.
- Given the drain, when a lookup or an alert is pending, then the drain deadline still holds.
- Given `sh scripts/check.sh`, when it runs, then it exits 0.

## Implementation Notes

- Aliases are followed one by one (`inquiry.rs`) when the library calls an answer broken, because it checks the proof of an absence against the name asked and not against the end of the alias.
- Measured on 250 signed zones with RSA-sized keys, in a debug build: about 15 KiB held and 33 KiB counted per zone. The 4 MiB budget is never passed, and a resolver is replaced after about 122 such zones.
- `once_cell` is a direct dependency for its `std` feature, without which `hickory` does not link (approved by the owner on 2026-12-22).
- Two limits of the library stay, both on the refusing side and written in the crate documentation: a DNAME target written in capitals, and the absences below a parent zone with too many NSEC3 iterations.

## Spec Change Log

- 2026-12-22, trust anchor: the frozen text builds the resolver from `ResolverConfig` and `ResolverOpts` only. That holds for the root keys, the only ones the binary uses. A trust anchor file goes through `ResolverBuilder::with_trust_anchor`, since hickory 0.26.4 reads the file of `ResolverOpts::trust_anchor` only to turn validation on.

## Review Triage Log

B: Blind Hunter, V: Verification Gap, E: Edge Case Hunter.

| # | Finding | Verdict | Route | Evidence |
|---|---|---|---|---|
| V0 | an alias to an absent name or type answers `Bogus` | high | patch | `verify_nsec` checks the denial against the name asked, not the target; the fixture `nowhere.test.` exists and is never asked |
| B1 | an NXDOMAIN under an NSEC3 opt-out span is `Secure` | high | patch | hickory reads the flag for DS and delegations only; opt-out proves no absence |
| E6, E7 | one lost packet or a failed NS query makes a good name `Bogus` | high | patch | `missing_link` fetches again and never asks the question again; NS is not in its list |
| B8, E8 | a bogus answer costs an unbounded number of queries | medium | patch | one pair per ancestor of each alias target, nothing remembered |
| E9 | the self-check passes when only denials are dropped | medium | patch | it asks a positive answer only |
| E10 | names under a signed DNAME answer `Bogus` | medium | patch | the synthesized CNAME is unsigned by design (RFC 6672) |
| E11, E12 | a chain cut by the depth limit reads as an absence; an absence behind an alias as `Unavailable` | medium | patch | `negative` and the soft-limit arm of `Answer::new` |
| B6, B7, V12, E1, E2, E3, E4, E5 | the cache count misses errors, timeouts, renewed records, keys and concurrent answers | medium | patch | `Usage::count` charges one flat amount and the last message, once |
| B9 | a resolver just withdrawn can come back | low | patch | the `_` arm of `with_room` takes `None` for unchanged |
| B10 | the old resolver stays when a new one cannot be built | low | patch | two exits before `serve` |
| B11 | one lost packet disables validation and opens an alert | medium | patch | no second try before the state changes |
| B12, E16 | a search domain that does not parse removes all DNS | medium | patch | `parse_resolv_conf` fails before the list is dropped |
| B13 | lines of `resolv.conf` dropped without a word | low | patch | the library warns under a target the log hides |
| E17, E18 | `timeout:0` and scoped addresses fail without saying so | low | patch | glibc reads 0 as 1; the scope is lost in the conversion |
| B14 | other calls resolve names | medium | patch | `NameServerPool`, and the `connect` of both `TcpStream`s takes a host name |
| B15, E13, E14, E15 | blocklists: dots, case, an empty address, a race on clearing | medium | patch | `Listed(vec![])` is a listing under no code |
| B2, E19 | an alert of the startup sweep that is not stored never comes back | medium | patch | raised once, while the sink counts on repetition |
| B3, E20, B5, E21 | alerts of a kind this build does not know stay open for ever | low | patch | neither cleared nor pruned nor counted |
| B4 | alerts about what no longer exists stay open | low | patch and hand-over | consumers: cleared at start. A destroyed account: story 12.5. A list no longer configured: the blocklist story of epic 4 |
| B16 | truncation and TCP are not tested | medium | patch | the test nameserver has UDP only |
| B17 | trust anchor errors not tested | low | patch | three variants |
| B18 | the text of an open alert keeps the first reason | low | patch | an op per change would grow the log; the text points to `admin dns status` |
| B19 | the alerts API gives neither kind nor subject | medium | patch | free text only |
| B20 | the design note on the trust anchor is wrong | medium | corrected here, hand-over | the option is ignored by 0.26.4; see the change log |
| B21 | documents left behind | low | patch | `CONTRIBUTING.md`, one comment; the epics by the orchestrator |
| E22, E23 | an alert dated by a wrong host clock is pruned early or late | low | reject | a clock wrong by more than the 30 days of retention; the store reports it as an anomaly |
| E24 | an empty anchor file passes the healthcheck | low | patch | the pipe hides the status |
| V1 | the maintenance round is tested piece by piece | medium | patch | `run` could drop each piece unseen |
| V2 | no server test has a failed sweep | medium | patch | no handler in the test registries |
| V3, V4 | the periodic check and a change of nameserver are not tested | medium | patch | every test calls `check` |
| V5 | the downgrade of an answer in flight is not tested | medium | patch | a frozen constraint |
| V6 | the quiet period is tested from zero only | low | patch | both instants coincide |
| V7 | the drain test cannot fail for a lookup | medium | patch | its endless commit reaches the deadline anyway |
| V8 | the log of an alert not stored is not tested | low | patch | nothing captures it |
| V9 | the root keys are never seen to work | medium | patch, nightly | the reviewer proposed to defer; a nightly run with a network asks the root zone only |
| V10 | the gauge is not tied to the resolver in a test | low | patch | the reviewer proposed to defer; the closure can be a function of `metrics` |

## Design Notes

- **No fork now.** The root keys need no builder option, so epic 4 can still build the resolver through `mail-auth`. The signed zone of the harness needs one: epic 4 either keeps testing DNSSEC on the resolver of `dns` alone, or vendors the constructor spike S6 names.
- **The self-check asks only the root zone**, which every validating host contacts anyway; no third party learns anything.
- **Working rules.** This is a git worktree beside another story's work; edit nothing outside it. The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` and `TABELLARIUS_TARGET_VOLUME=tabellarius-target-2-3` in Git Bash on every call (and that volume for any `docker run` of your own), and do not edit a script while it runs. Files stay LF, without U+2014 or emoji.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` and `sh tests/e2e/run.sh dns` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
