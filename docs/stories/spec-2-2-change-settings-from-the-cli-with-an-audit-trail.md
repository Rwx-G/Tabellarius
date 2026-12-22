---
title: 'Story 2.2: Change settings from the CLI with an audit trail'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'b6f9bc20bc89675fffe6901b3ab79cd304a75323'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The running server has no setting an Operator can change, and nothing records who changed what. Every later story registers settings and audits its actions.

**Approach:** Add the crates `config` (registered, typed settings stored in `global.db`, read through live handles) and `audit` (append-only entries chained by MAC, accounts named by pseudonym), with `tabellarius admin config list|get|set` and `tabellarius admin audit verify` over the admin socket.

## Boundaries & Constraints

**Always:**
- **Registration:** a setting declares its dotted snake_case key, reason to exist, type, safe default, bounds, and whether a change needs a restart, weakens security, and is public. An invalid registration (key form, duplicate, default outside bounds) refuses the start like the other registries.
- **First setting:** `server.drain_deadline`, a duration, default 1.5 s, bounds 1 s to 30 s, live: read when a drain begins.
- **Values:** typed (boolean, integer, duration, text), text form on the command line (`1500ms`, `30s`, `24h` for a duration), stored with an explicit kind code.
- **Change:** validated before the op is built. The settings op and its audit entry commit in one `global.db` batch; handles are updated after the commit and before the reply, in commit order. A caller that goes away (request timeout, closed connection) never leaves a committed value unpublished. The reply says when a value applies at the next start.
- **Reads:** `config` alone reads the settings table; services hold per-section handles.
- **Audit entry:** built by `audit::entry(action, target)` for the caller's batch; actor, reason, client and time are those of the batch. `audit::record` commits a batch of its own and returns only once it is durable, for actions that are not `global.db` ops. `audit` is the only writer of entries.
- **Chain:** each entry's MAC covers a canonical, versioned encoding of all its fields and the previous MAC, under `MacLabel::AuditMac` of the newest server DEK generation, computed in `prepare` and carried by the logged op, so replay reproduces it. The entry names the generation, which stays live while an entry needs it.
- **Pseudonyms:** an account, as target or as actor, is named only by a keyed pseudonym resolved in `prepare`; its mapping is in a separate table with an op that deletes a row. An account keeps its pseudonym while its mapping exists, across a DEK rotation.
- **Verification:** walks the chain in pages through the read pool, reports the first entry that fails, and detects a missing entry, the last ones included.
- Every new table registers its lifecycle, every op variant its golden fixture and id line; the replay property test covers both families through the binary's own registry.

**Never:** no signed checkpoints, pruning or off-host anchoring (12.8, 13.8); no export or import of settings; no per-domain settings; no secret values; no new dependency outside the Stack table; no test-only setting in the shipped binary.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Valid change | `config set server.drain_deadline 3s` | one batch: op and entry naming `LocalPeer { uid }` with old and new value; handle and `config get` give 3 s; next drain uses it | N/A |
| Restart-only setting | valid value | stored; CLI says it applies at the next start; handle keeps the old value | N/A |
| Same value again | equal to the stored one | "unchanged", nothing committed | N/A |
| Unknown key | `config set nope 1` | nothing committed | names the key |
| Wrong type or out of bounds | `soon`; `45s` | nothing committed | names key, type or bound |
| Weakening setting | registered as such | entry marked; flagged in `config list` | N/A |
| Commit fails | writer refuses the batch | no op, no entry, handle unchanged | error to the CLI |
| Stored value this build refuses | bounds narrowed, type changed | safe default in use, shown as such in `list` | logged at start |
| Stored key this build lacks | row of another build | kept, ignored | logged at start |
| `audit::record` fails | commit refused | the caller's action does not run | typed error |
| Entry altered | one byte in a copy | verification fails at exactly that entry | names its position; non-zero exit |
| Entry removed | first, middle or last | verification fails | names the gap |
| Mapping deleted | account pseudonym row gone | chain still verifies | N/A |
| Two changes at once | same key | both audited in commit order; the handle holds the last | N/A |

</frozen-after-approval>

## Code Map

- `crates/store/src/ops.rs` -- `OpFamily`, `Table::keyed_hash` (`KeyedHashColumns` keeps a server DEK generation a row names from being retired). `rotation.rs:707` does the check: a generation the audit log still needs is a normal state, so maintenance must not log it as a failure.
- `crates/store/src/tx.rs` -- `Prepare` has `seq`, queries and `allocate`; it lacks the batch's actor and time and a MAC key of the newest server DEK. Add them for `global.db`; `Tx` gets no key.
- `crates/store/src/keyed.rs` -- how the store hands out server-DEK keys (`log_pseudonym_key`, `keyed_hasher`); verification needs the audit key of a named generation.
- `crates/crypto/src/working.rs` -- `MacLabel::AuditMac` exists; add a label for audit pseudonyms with its frozen test vector.
- `crates/types/src/family.rs`, `lifecycle.rs`, `limits.rs` -- register family codes 3 and 4, the retention of audit entries, page size and text caps. NFR-23 gives authentication and security events 6 months; the audit log uses the same, enforced by story 12.8.
- `crates/store/tests/fixtures/ops/` -- `registered-ids.txt` and one golden envelope per variant, compared by `crates/tabellarius/src/registry.rs`, where the families join.
- `crates/store/src/replay_tests.rs` -- the property test on the store's test families; model for one over the binary's registry that fails when a registered family has no generator.
- `crates/tabellarius/src/supervisor.rs` -- `DRAIN_DEADLINE` is used by the socket patience and the drain; the reserves stay constants. `crates/types/src/limits.rs` holds the const assertion on them.
- `crates/admin/src/` -- `router`, `LocalPeer`, problem documents. A slow request is dropped after `ADMIN_REQUEST_TIMEOUT` while a queued batch still commits (`crates/http/src/connection.rs`).
- `crates/tabellarius/src/{command_line,admin_client}.rs` -- commands and client; only `GET` exists.
- `layers.toml` -- rows `config` (`audit`, `store`), `audit` (`alert`, `store`, `crypto`) and `admin` already allow every edge.

## Tasks & Acceptance

**Execution:**
- [x] `crates/crypto`, `crates/types` -- label, family ids, limits, lifecycle values -- shared vocabulary.
- [x] `crates/store` -- `Prepare` gains the batch's actor and time and the server MAC key; a verification key per generation -- the chain is computed in the writer.
- [x] `crates/audit` -- ops, tables, `entry`, `record`, pseudonym mapping and its deletion, `verify` -- AD-18.
- [x] `crates/config` -- registration, typed values and text form, ops, table, load, `set`, section handles -- AD-23.
- [x] `crates/admin`, `crates/tabellarius` -- routes `GET settings`, `PUT settings/{key}` and `GET audit/verify`; commands `admin config list|get|set` (`--reason`) and `admin audit verify`; the drain reads the handle.
- [x] `fuzz/` -- target for the setting value parser, with seeds.
- [x] Tests -- one per matrix row; the change, the refusal, the drain and the verification also through the real binary; a frozen vector of the entry encoding and MAC.
- [x] Spine AD-18 (signature of `audit::entry`), `CHANGELOG.md`, `docs/security/threat-model.md` (what the chain shows and does not: root and the server DEK holder), `docs/testing.md` if a tier changes.

**Acceptance Criteria:**
- Given a server killed right after the reply to `config set`, when it restarts, then the new value is in use and the chain verifies.
- Given a server DEK rotation between two entries, when the chain is verified, then it passes across both generations.
- Given `audit_entries` and its op log, when scanned after an audited action naming an account, then the entry itself holds no account id; the op log residue is stated in the lifecycle registry.
- Given `sh scripts/check.sh`, when it runs, then it exits 0.

## Implementation Notes

- The old value of an entry is the text the change overwrote, even one this build refused, and is absent when nothing was stored.
- `admin audit verify` exits with 3 on an altered log, so a script tells it from a server it cannot reach.
- The start checks the record of the last entry only. Last entries removed behind an intact record are found by the verification, not at the start; nothing appended there hides them.
- Handed over: a setting about a person (2.7), a new chain behind a recorded break (12.8), `TimeoutStopSec=` (2.14).

## Spec Change Log

## Review Triage Log

B: Blind Hunter, V: Verification Gap, E: Edge Case Hunter.

| # | Finding | Verdict | Route | Evidence |
|---|---|---|---|---|
| B1, E9 | the table of pseudonyms has no MAC, and nothing says so | medium | patch (documentation) | `verify` reads two tables only; a MAC would hold the key generation live as long as the account exists, and the pages are authenticated already, so the limit is stated |
| B2 | a setting holding a personal address would put it in clear in entries | medium | patch and story 2.7 | no such setting exists; the ACME contact is the first (2.7), so the criterion goes there and the registration documents the rule now |
| B3 | `Unchanged` hides a value still pending | medium | patch | `Outcome::Unchanged` has no `at_next_start` |
| B4 | the old value of an entry can be the default in place of a refused stored value | medium | patch | `State::change` maps `Refused` and none to `slot.default()`; the text overwritten is lost |
| B5, E7 | the verification may outlast the 30 s of a request | low | keep, measured | 800,000 entries a second in release: 1,000,000 in 1.2 s, half the limit is 15 s; the figure and its test are in `docs/testing.md` |
| B6 | an altered log and an unreachable server exit alike | medium | patch | both give `FAILURE` |
| B7 | a broken end shows only when a change is refused | medium | patch | nothing reads the end at start |
| B8 | the refusal for a broken end hides its cause from the caller | medium | patch | `store_failure` answers every store error alike |
| B9 | old server DEK generations stay live | low | patch (documentation) | by design until 12.8 prunes; the threat model does not say it |
| B10 | `store` says every keyed row is bounded in life | low | patch | the paragraph after the new one contradicts it |
| B11, E4 | U+2028, U+2029 and bidi controls pass as one line | medium | patch | `char::is_control` is category Cc only |
| B12 | a long drain could meet the watchdog | none | reject | systemd v257 `service_set_state` stops the watchdog in every state but start-post, running, reload and mounting |
| B13 | "entry 0, the last one found" | low | patch | `Failure::End` has no case for an empty log |
| B14 | deleting a pseudonym leaves no entry | low | reject | its one caller is the destruction of the account (12.5), audited itself; an entry of its own could not name the account. The crate documentation says so |
| B15 | the story file is not filled in | none | reject | done when the story closes |
| B16 | comments not rewrapped | low | patch | `registry.rs` |
| E1 | a list between publication and bookkeeping shows a wrong state | low | patch | two locks taken one after the other |
| E2, V9 | a stored text that is not UTF-8 stops the start | medium | patch | `load` reads `String`; contrary to the frozen intent |
| E3, V10 | a stored value equal to the default is shown as never set | low | patch | `state_of` compares with the default |
| E5 | a blank reason is recorded | low | patch | only the command refuses the empty one |
| E6 | a key that does not decode is refused in plain text | low | patch | `PathRejection` is axum's own answer |
| E8 | an older end with later entries fails on a key conflict | medium | patch | `next_place` checks the MAC only |
| E10 | an entry below position 1 is never read | low | patch | the walk starts at 1 |
| V1 | the codes of the kinds are not pinned | medium | patch | the test checks a round trip only |
| V2 | no test shows that a pseudonym is keyed | medium | patch | plain id and position would pass every test |
| V3 | verification during appends is not tested | medium | patch | no concurrent test |
| V4 | the wait of the drain for an abandoned change is not tested | medium | patch | no process test has one alive at the stop |
| V5 | no test accepts a value equal to a bound | medium | patch | accepted values lie strictly inside |
| V6 | the notes of `config get` are not tested | low | patch | the helper drops standard error |
| V7 | the restart and public flags are not tested up to the list | low | patch | only `weakens_security` is |
| V8 | the answer to a change that died is not tested | low | patch | the reviewer proposed to defer; mapping the errors in a function of its own makes it testable now |

## Design Notes

- **Actor from the batch.** AD-18 writes `audit::entry(actor, action, target, reason)`; the batch already carries both, and one source means an entry cannot name another actor than its op.
- **Actions are a closed enum in `audit`** with stable dotted names (`setting.change`), so no service invents a format and the console can list them.
- **A stored value this build refuses** falls back to the safe default instead of refusing the start: no command could repair it, since only the running server opens the store.
- **External addresses** (AD-18, story 11.11) get their own mapping table then; accounts only now.
- **Working rules.** The tree is shared with an orchestrator that owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0 (store writer touched)
- `sh scripts/check.sh startup` -- expected: exit 0
