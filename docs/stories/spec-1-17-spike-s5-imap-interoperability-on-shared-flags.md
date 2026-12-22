---
title: 'Story 1.17: Spike S5, IMAP interoperability on shared flags'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s3-tls/VERDICT.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-7 gives messages several Mailbox memberships with shared flags and keywords (only `\Deleted` per membership), so IMAP COPY adds a membership instead of a copy. Real clients and imaptest assume independent copies. Nothing yet shows that Thunderbird, iOS Mail and the Gmail app live with it, nor that the pinned `imap-codec` 2.0.0-alpha.10 and `imap-types` 2.0.0-alpha.8 carry what such a server needs.

**Approach:** A throwaway prototype IMAP server in `spikes/s5-imap/` (own `[workspace]`, Docker) on the pinned crates, with AD-7 semantics over a scratch database. Dovecot imaptest runs against it in Docker, and every divergence caused by shared flags is listed with its reason. The week with real clients needs the owner's devices: the spike ships a runbook for it and the verdict marks those cells pending (owner renegotiation 2026-12-20: autonomous epic, owner-only steps deferred). Gaps found in the crates are written up as upstream issue or PR drafts; opening them is outward-facing and waits for the owner.

## Boundaries & Constraints

**Always:**
- Own `[workspace]`, committed `Cargo.lock`. Dependencies are Stack rows with their pins: `imap-codec = "=2.0.0-alpha.10"`, `imap-types = "=2.0.0-alpha.8"`, tokio 1.54.1, rustls 0.23.48 / tokio-rustls 0.26.6 on aws-lc-rs 1.19.0, rusqlite 0.43.0 (`bundled`) for the scratch database. Anything else is reported, not added. Lockfile versions match the Stack (`cargo update --precise` if cargo resolves newer).
- AD-7 semantics: messages immutable; membership `(mailbox_id, uid, message_id, modseq)`; COPY adds a membership, MOVE changes it; `\Seen`, `\Flagged`, `\Answered`, `\Draft` and keywords live on the message, `\Deleted` on the membership; expunging the last membership outside Trash moves the message to Trash, expunging from Trash destroys it; UIDVALIDITY stable across restarts.
- Commands needed by the three target clients and imaptest: CAPABILITY, STARTTLS and implicit TLS (993, self-signed throwaway certificate), LOGIN and AUTHENTICATE PLAIN, NAMESPACE, ID, ENABLE, LIST (with SPECIAL-USE roles Inbox, Junk, Sent, Drafts, Trash, Archive), LSUB/SUBSCRIBE, STATUS, SELECT/EXAMINE, FETCH, STORE, SEARCH, UID variants, COPY, MOVE, EXPUNGE and UID EXPUNGE, APPEND, CREATE/DELETE/RENAME, IDLE, NOOP, CLOSE/UNSELECT, LOGOUT; CONDSTORE if the clients or imaptest need it, otherwise recorded as absent.
- Every membership and flag change is visible to other sessions on the same mailbox (untagged FETCH / EXPUNGE / EXISTS), since shared flags change several mailboxes at once.
- imaptest is built from a pinned source (version or commit, SHA-256) in Docker and run against the prototype: its scripted tests and a stress run with its consistency checks. Results recorded; each failure classified as shared-flags divergence (with reason), prototype bug (fixed when small, else recorded), or crate gap.
- Owner runbook `RUNBOOK.md` for the week with Thunderbird, iOS Mail and the Gmail app: how to run the prototype on a reachable host, what to do daily, and what to record per client (duplicates, lost flags, resync loops, which clients set `$Junk`/`$NotJunk` without a human action, which Mailbox the Gmail app treats as All Mail, whether "Report spam" moves to Junk). The server logs every command per client in a form that answers those questions.
- Author `Romain G.`; no em dash; LF shell scripts; no commit; no upstream issue or PR opened.

**Never:** no workspace member, no `deny.toml`, `layers.toml` or workflow change, no new dependency outside the Stack without reporting it, no spine edit other than the S5 result in Deferred and the spike table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| FR-54 testable | copy to Archive, STORE `\Deleted` and EXPUNGE in Inbox | Archive membership survives, not `\Deleted` | test fails |
| Shared flag | STORE `+FLAGS \Seen` on the Inbox membership | the Archive membership shows `\Seen`; a session on Archive gets an untagged FETCH | test fails |
| Last membership | EXPUNGE the only membership outside Trash | message appears in Trash with a new UID | test fails |
| Trash expunge | EXPUNGE in Trash | message destroyed | test fails |
| MOVE | UID MOVE Inbox to Archive | one membership, in Archive; COPYUID/ MOVE response codes | test fails |
| Restart | stop and start the server | UIDVALIDITY and UIDs unchanged | test fails |
| imaptest | scripted tests and stress run | results recorded, divergences classified | recorded, not hidden |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-7 (L187-191), AD-20 (L312-316), spike table S5 row (L618), Deferred L672-673 (§13 Q2, Q4, Q5), Stack rows imap-codec / imap-types.
- PRD `prd.md`: FR-54 L618, FR-55 L628; §13 Q2, Q4, Q5.
- `spikes/s3-tls/` (story 1.3): spike layout, Dockerfile pattern, rustls server config with a throwaway certificate.

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s5-imap/{Cargo.toml,Cargo.lock,src/}`: prototype server, scratch store, unit tests for the matrix rows.
- [x] `spikes/s5-imap/imaptest/` and `run.sh`: pinned imaptest build, scripted and stress runs, `results/`, no container left.
- [x] `spikes/s5-imap/RUNBOOK.md`: the owner's client week.
- [x] `spikes/s5-imap/upstream/`: issue or PR drafts for every crate gap found (text and patch, not opened).
- [x] `spikes/s5-imap/VERDICT.md`: matrix, imaptest results and divergence list, crate gaps and pin decision, client cells marked pending.
- [x] Spine spike table and Deferred updated with the S5 result.

**Acceptance Criteria:**
- Given `sh spikes/s5-imap/run.sh`, when it finishes, then every matrix row has its evidence, imaptest results are in `results/` with each failure classified, and no container is left.
- Given the verdict, when the spike closes, then the pins are confirmed or changed, the client cells are pending with the runbook, and the spine records the result.

## Verification

**Commands:**
- `sh spikes/s5-imap/run.sh` -- expected: exit 0, results written.
- `sh scripts/check.sh` -- expected: still exit 0.

## Implementation Notes

- COPY into a Mailbox that already holds the message adds no membership, answers with the existing UID in COPYUID and clears that membership's `\Deleted` (one membership per Mailbox and message, as JMAP `mailboxIds` is a set). MOVE into the same Mailbox gives a new UID, as imaptest expects. Recorded in VERDICT.md as a proposed AD-7 precision.
- The pinned crates have no chrono re-export, so INTERNALDATE goes through the codec (a formatted FETCH line decoded by `ResponseCodec`) instead of adding chrono; `upstream/04-datetime-constructors.md`.
- The SQLite scratch store is one file per account; the root `deny.toml` bans `rusqlite` outside the store crates, so `cargo deny` on the spike graph fails `bans` by design (recorded in `results/deny.txt`, not a run failure).
- Prototype bugs found by imaptest and fixed in the spike: keywords reached FETCH before an untagged FLAGS announced them; STORE skipped the FETCH for a message expunged by another session; ENVELOPE dropped `addr-spec (comment)` names and source routes; SEARCH FROM/TO/CC/BCC missed addresses with comments inside.
- Review round 1 fixes: run.sh fails a stress run that stalls, is forced to stop or exits non-zero, judges scripted failures before skips and checks the exit code, classifies per run (shared-flags rows only for the shared-* runs), and records the restart snapshot step in matrix.jsonl. The matrix now also asserts nothing reaches Trash in FR-54, `\Flagged` kept and no `\Deleted` in Trash, CONDSTORE CHANGEDSINCE across Mailboxes, and flags and HIGHESTMODSEQ across the restart. Fixed: tokenizer spin on a stray `)`, BODYSTRUCTURE panic on a multipart cut at the depth limit, password leak in unparsed lines with odd spacing, credential continuation before STARTTLS, no TLS handshake or IDLE limit, accept-error spin, RENAME case-insensitive inferiors, stale subscriptions on DELETE and RENAME. The command log carries a run id and separates whole-mailbox content fetches from flags-only syncs, with per-hour counts. imaptest is fetched by commit and verified; the throwaway certificate carries serverAuth; the runbook binds 993 to one address and lists what the log holds.
- The earlier `inbox` stress stall was imaptest 2.4.5's: a checkpoint starting as the stop timer fires is never closed. The run now lasts 55 s with a 10 s checkpoint; evidence in VERDICT.md.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap; the orchestrator's rerun confirmed the stall).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Stress stalls and non-zero exits never fail the run; control run reported "No error" | high | rerun 2026-12-20: `imaptest-stress-inbox.txt` holds 138 `stalled` lines and "stopping immediately", recorded as 0 errors | patch |
| 2 | Scripted test with failures and skips recorded as skip; exit ignored | medium | `skip` branch tested before failed groups | patch |
| 3 | Classification ignores the run; speculative keyword row; comment says substring | medium | `classify` matches kind and text only | patch |
| 4 | `restart-before` unguarded and not recorded | low | not appended to `matrix.jsonl`, aborts under `set -e` | patch |
| 5 | Matrix asserts less than the verdict claims (Trash flags, FR-54 Trash, restart flags and HIGHESTMODSEQ, EXAMINE failure) | medium | fetched values never asserted; blank snapshots compare equal | patch |
| 6 | CONDSTORE never checked over the wire | medium | only store-level modseq tests | patch |
| 7 | Stray `)` in an address loops forever | high | tokenizer default branch does not advance on `)` | patch |
| 8 | Multipart cut at depth 32 panics BODYSTRUCTURE | medium | `Vec1::try_from(empty).expect` | patch |
| 9 | Password logged for a LOGIN line with leading or double space | high | redaction keys on the exact second token | patch |
| 10 | AUTHENTICATE/LOGIN offered in clear before STARTTLS | medium | continuation sent before the TLS check | patch |
| 11 | No TLS handshake timeout, accept loop spins, dead IDLE never reclaimed | medium | public week host per RUNBOOK | patch |
| 12 | COPY onto an existing membership keeps `\Deleted` | medium | existing membership returned unchanged | patch |
| 13 | RENAME uses case-insensitive LIKE; subscriptions left stale | medium | SQLite LIKE folds ASCII case | patch |
| 14 | DELETE moving sole copies to Trash untested | low | only an empty-mailbox delete is tested | patch |
| 15 | Resync metric counts CHANGEDSINCE and FLAGS-only fetches; report has no time buckets; ids merge across restarts; counters untested | medium | `all` computed before CHANGEDSINCE filtering; one total per log | patch |
| 16 | RUNBOOK exposure (all interfaces, port 143), missing serverAuth EKU, log contents unstated | medium | Docker publishes past host firewalls; iOS requires the EKU | patch |
| 17 | imaptest archive hash not stable, commit never verified | low | GitHub generated archives; `IMAPTEST_COMMIT` only written | patch |
| 18 | `results/` and `Cargo.lock` missing, results empty | false | excluded from the review diff; the orchestrator's rerun was rewriting `results/` during the review | reject |
| 19 | `s5-imap matrix` with no arguments panics | low | developer-only invocation, fixed in `run.sh` | reject |
| 20 | Totals grep misses a 4-digit first column | low | cosmetic evidence tail | reject |
| 21 | leftovers() reports 0 when docker fails | low | the daemon is required for the whole run | reject |
| 22 | Duplicate matrix row lines hide a failure | low | each row is written once per run | reject |
| 23 | `print!` panics on a broken stdout | low | container stdout is the Docker log | reject |
| 24 | Non-LIST untagged line parsed as a mailbox in the matrix client | low | the prototype sends only LIST responses to LIST | reject |
