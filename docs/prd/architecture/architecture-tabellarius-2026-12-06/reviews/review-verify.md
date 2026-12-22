# Verification review: revised ARCHITECTURE-SPINE.md (Tabellarius, 2026-12-06)

- Reviewed: `ARCHITECTURE-SPINE.md` (637 lines, status draft), same folder.
- Against: the five earlier reports in `reviews/` (rubric, adversarial, reconcile-prd, reconcile-research, versions), the triage entries of `.memlog.md` (lines 32 to 49), `docs/prd/prd-tabellarius-2026-12-06/prd.md`, the repository `deny.toml` and `.claude/rules/tabellarius-git.md`.
- Author: Romain G.
- Method: read-only. Line numbers refer to the spine unless another file is named. Mermaid syntax was checked by reading, not by rendering. The dependency graph was checked by hand (topological order given in section 3).

## Verdict

The revision closes every critical finding and nearly every high one: the op mechanism, table ownership, derived and journal classes, restore epoch, intents, key hierarchy, API surfaces, CLI lock and the AD-2 allow-list are now real contracts. It also introduces four high-severity seams. `queue` is named as a caller of `delivery` although `delivery` depends on `queue`. The allow-list lacks edges that MVP-A rules require (MTA-STS fetch, DKIM key import, IMAP quota). The same-transaction audit rule has no multi-family transaction API behind it. And intents that start in an `account.db` (Forwarding, Sieve redirect, vacation, learner votes) cannot be found by a sweep that never scans account databases. All four are decisions to write down, not redesigns.

Counts for the critical and high findings of the five reports: 47 items, **42 CLOSED, 5 PARTIAL, 0 OPEN**.

New findings in this review: 4 high, 12 medium, 14 low. Medium ids skip N-M5: that finding (the intent enum in `store` cannot call the crates that complete its flows) was merged into N-H4.

## 1. Status of earlier critical and high findings

The versions report has no severity scale. Its five "needs a change before stories bind" items (`.memlog.md` line 32: "versions (5 fixes)") are counted as high here.

### 1.1 Rubric (1 critical, 8 high)

| ID | Status | Closed by | Note |
| --- | --- | --- | --- |
| C-1 Op mechanism and table ownership | CLOSED | AD-5 Mechanism, AD-4 ownership table, AD-3 (`store::Tx`, `rusqlite` restricted, nobody else persists until S1 exits) | Owning crates still write SQL through `store::Tx`, so an S1 flip touches them; contained by the "until S1 exits" rule |
| H-1 AD-2 enforcement and diagram | CLOSED | AD-2 exhaustive table, `layers.toml` CI check | Residual low: no mechanism named for L1 purity (external `tokio`, `rand` in the L1 closure) |
| H-2 DNS owner | CLOSED | AD-29 | `mail-auth` resolver injection deferred to S6 with an exit rule |
| H-3 local delivery owner | PARTIAL | AD-28 | AD-28 names `queue` as a caller, which the allow-list forbids (cycle). See N-H1 |
| H-4 admin API on web host | CLOSED | AD-31 API surfaces, AD-25 | |
| H-5 AD-22 self-contradiction | CLOSED | AD-22 `min_reader_version`, AD-5 Evolution | PRD FR-87 MVP-A wording ("refuses a schema newer than the binary") needs the owner's agreement with the relaxed rule (low L-7) |
| H-6 two audit mechanisms | PARTIAL | AD-18, AD-11 (audit removed from consumers), audit edges for `auth`, `directory`, `config`, `identity`, `queue` | Same-transaction rule has no transaction API (N-H3); audited reads have no compliant writer (N-M6) |
| H-7 CLI second writer | CLOSED | AD-30 Lock, CLI principals | |
| H-8 key hierarchy, server blobs | CLOSED | AD-9 Hierarchy, AD-4 `queue/blobs/` and `shadow/` | |

### 1.2 Adversarial (4 critical, 18 high)

| ID | Status | Closed by | Note |
| --- | --- | --- | --- |
| H-1 Op type ownership | CLOSED | AD-5 Mechanism | |
| H-2 variants append-only vs contract | CLOSED | AD-5 Evolution, AD-22 | |
| H-3 blob GC race | CLOSED | AD-8 Blob collection | Residual low L-12 on queue references |
| H-4 restore rewinds UIDs | CLOSED | AD-26 Epoch, AD-7, AD-6 | Epoch is server-wide; conflicts with FR-63 per-account restore (N-M10) |
| H-5 truncation vs consumers | CLOSED | AD-5 Retention, AD-11 watermarks | AD-26 destruction truncation wording conflicts (N-M1) |
| H-6 derived state in `apply` | CLOSED | AD-17 derived class, AD-5 Derived rows and "apply reads no blob", AD-21 | |
| H-7 store-derived inputs race | CLOSED | AD-5 Determinism (`prepare`) | |
| H-8 no journal class | CLOSED | AD-17 journal, AD-4 rows | Queue attempt authority ambiguous (N-M11) |
| H-9 no local delivery owner | PARTIAL | AD-28 | Same as rubric H-3, see N-H1 |
| H-10 submit vs enqueue_system | CLOSED | AD-13 source table | |
| H-11 outbound body location | CLOSED | AD-4 `queue/blobs/` | |
| H-12 multi-recipient intent | CLOSED | AD-8 Inbound acknowledgement, AD-27 | |
| H-13 backup consistent cut | CLOSED | AD-26 Manifest barrier | |
| H-14 shredding in shared stores | CLOSED | AD-26 Destruction, account sets sealed under the account DEK | Other accounts' op logs not covered (N-M1) |
| H-15 hold queue authority | CLOSED | AD-27 authoritative store, AD-13 `queue.db` authority | |
| H-16 suppression and delivery records | CLOSED | AD-4 owners, `http -> identity`, `smtp -> queue` | ER cardinality still wrong (L-3) |
| H-17 spam learning write path | PARTIAL | AD-20 single learner, training state in `account.db`, vote rows | Vote rows are a cross-store write from an `account.db` consumer with no intent path the sweep can find (N-H4) |
| H-18 expunge from Junk trains ham | CLOSED | AD-20 | |
| H-19 Collected recipients vs Known correspondents | CLOSED | AD-4 `pim`, AD-28 last sentence | Wording residual L-6 |
| H-20 portal calls loopback admin API | CLOSED | AD-31, AD-25 | |
| H-21 CLI second writer | CLOSED | AD-30 | |
| H-29 HIGHESTMODSEQ decreases | CLOSED | AD-6 | |

### 1.3 Reconcile PRD (6 high)

| ID | Status | Closed by |
| --- | --- | --- |
| H1 delete from Junk trains ham | CLOSED | AD-20 |
| H2 outbound content home | CLOSED | AD-4 `queue/blobs/`, AD-8 Order (commit before every success reply), AD-26 Destruction |
| H3 portal and webmail API | CLOSED | AD-31, AD-25 |
| H4 AD-22 rollback contradiction | CLOSED | AD-22, AD-5 Evolution |
| H5 CLI second writer and principal | CLOSED | AD-30 |
| H6 system traffic bypasses ceiling | CLOSED | AD-13 table (server ceiling on every row, per-Alias limit, forwards on account limits) |

### 1.4 Reconcile research (5 high)

| ID | Status | Closed by |
| --- | --- | --- |
| F-1 DNS owner | CLOSED | AD-29, S6 |
| F-2 Op dispatch vs dependency direction | CLOSED | AD-5 Mechanism, AD-3 |
| F-3 key hierarchy and generations | CLOSED | AD-9, AD-10 At rest, AD-18 versioned MAC key |
| F-4 session and CSRF contract | CLOSED | AD-31 Sessions (placement issue N-M8) |
| F-5 portal vs loopback admin API | CLOSED | AD-31 |

### 1.5 Versions (5 required fixes)

| Item | Status | Closed by |
| --- | --- | --- |
| 2.6 TypeScript 7 vs Svelte tooling | CLOSED | Stack pins 6.0.3 |
| 2.7 `totp-rs` vs AD-10 | CLOSED | AD-10 (TOTP in `crypto`), Stack drops `totp-rs` |
| 2.8 `mail-auth` without crypto backend | CLOSED | Stack (`default-features = false`, `aws-lc-rs`); resolver side effect deferred to S6 |
| 2.9 `forbid(unsafe_code)` vs `store::vfs` | CLOSED | AD-2 and AD-15 (`vfs` its own crate with `deny`) |
| 2.10 `ring` and OpenSSL bans absent from `deny.toml` | PARTIAL | Spine states the target (AD-10, AD-24, source tree), but the repository `deny.toml` still has no `[bans] deny` entry, allows `MPL-2.0` globally (AD-24 says crate-scoped exceptions only) and allows the `OpenSSL` license |

### 1.6 Medium findings spot check: still OPEN or PARTIAL and able to split two units

| Report and ID | Status | Gap |
| --- | --- | --- |
| Rubric M-1, PRD M5 (missing edges) | PARTIAL | The table exists but still lacks required edges (N-H2) |
| Rubric M-8 (deny mechanism) | PARTIAL | Same as versions 2.10 |
| PRD M1 (stores missing from layout) | PARTIAL | Import reports (FR-72) and the last consistency-check result (FR-68) have no table; AD-17's CI test fails on the first story that adds one (N-M13) |
| PRD M2 (op-log retention vs deletion) | PARTIAL | Truncation still depends on backup success; only an alert bounds it (N-M1) |
| Adversarial H-40 (restore resurrects deletions) | PARTIAL | AD-26 relies on deletions "recorded in off-host audit checkpoints", but AD-18 does not put deletions in checkpoints and the channels (webhook, external address) give restore nothing to read back (N-M7) |
| Research F-9 (persistence controls) | PARTIAL | Step-up and redirect confirmation closed (AD-31); FR-21 notifications to the User have no path (N-M9) |
| Research F-14 (Lorica ACME reuse) | OPEN | AD-24 copies `lorica-acme`, whose Route53 challenger sits behind a `route53` Cargo feature with the AWS SDK. AD-23 forbids capability features, and the SDK's TLS stack is unchecked against the `ring` ban. One agent copies it as is, another drops Route53 |

Every other medium of the four severity-rated reports was found closed (rubric M-2 to M-7, M-9 to M-21; adversarial H-22 to H-28, H-30 to H-39, H-41; PRD M3, M4, M6 to M15; research F-6 to F-8, F-10 to F-13).

## 2. New findings

## High

- **N-H1. `queue` is named as a caller of `delivery` although `delivery` depends on `queue`**
  - Scope: cross-module (`queue`, `delivery`, `smtp`), AD-2, AD-13, AD-28
  - File anchor: ARCHITECTURE-SPINE.md:346 (AD-28 "`smtp`, `queue` (local recipients of a submission) ... call it"); rows at lines 74 and 75
  - Issue: AD-28 lists `queue` among the callers of `delivery::deliver`. The `queue` row has no `delivery` edge, and adding one makes a cycle (`delivery -> queue`). AD-13 (line 231) says instead that `delivery::submit` splits local recipients at submission time, so local recipients never reach `queue.db`. The two texts disagree. Neither handles the cases where the queue must hand mail back to `delivery`:
    - held and scheduled messages with local recipients (FR-45): `queue.db` is their authority, release happens later;
    - non-delivery reports and delay notices that queue workers detect (FR-42), and Administrator deletes with a report (FR-43); these need `delivery::send_system`.
    The spine also never says whether the outbound worker lives in `queue` (AD-30 "queue workers", runtime view `Q --> OUT`) or in `smtp` (`.memlog.md` line 26).
  - Impact: one agent delivers local recipients at submit time, so undo send and scheduled send silently skip local recipients. Another adds `queue -> delivery` and the `layers.toml` check fails, after which every outbound epic waits on a spine change. DSN generation lands in whichever crate the first agent picks.
  - Remediation direction: name the crate that owns the outbound worker and the release loop (`smtp`, which already depends on both `delivery` and `queue`, or a release task in `delivery` that polls `queue`). State that it hands released local recipients to `delivery::deliver` and builds DSNs through `delivery::send_system`. Remove `queue` from AD-28's caller list. State in AD-13 that a submission with `hold_until` keeps its local recipients in `queue.db` until release.
  - Confidence: verified
  - Effort: low

- **N-H2. The allow-list lacks edges that MVP-A rules require**
  - Scope: AD-2 table versus AD-14, AD-16, AD-12, FR rows of the capability map
  - File anchor: ARCHITECTURE-SPINE.md:69 (`smtp` row, no `fetch`), :68 (`migrate`, no `identity`), :70 (`imap`, no `directory`)
  - Issue: each item below is a rule elsewhere in the spine that names a crate the caller's row does not list. The first four are `MVP-A`:
    1. MTA-STS (FR-41, AD-13 "then MTA-STS `enforce`"): AD-14 makes `fetch` the only client for policies. `smtp`, `queue` and `delivery` have no `fetch` edge, and `tls` cannot have one (`fetch -> tls`).
    2. DKIM key import with selectors (FR-72, Cutover-critical): DKIM keys are owned by `identity` (AD-4 line 129), and `migrate` has no `identity` edge.
    3. Quota on IMAP APPEND and the QUOTA extension (FR-15, FR-53): the limit is a `directory` attribute (AD-4 line 125, AD-23). AD-5 forbids `prepare` and `apply` from reading another store, so the caller must supply it, and `imap` has no `directory` edge.
    4. Expected DKIM records (FR-4, FR-5): `dnscheck` computes expected records (AD-16 Host set) but has no `identity` edge for the DKIM public keys. TLSA at `MVP-A+` would also need `acme`.
    5. Shadow sample bodies on the content origin (FR-35, FR-67, week-16 slice): `content` serves a Shadow principal (AD-16), but `shadow/` is owned by `spam` and `content` has no `spam` edge.
    6. `MVP-A+` and `MVP-B`:
       - `content -> audit` (FR-70 audited content access);
       - `content -> fetch` (image proxy, FR-84);
       - `jmap -> fetch` (one-click unsubscribe, FR-83);
       - `jmap -> directory` (MaskedEmail, Identity and Quota objects that AD-6 names).
  - Impact: the CI check stops each story at its first build, which is the intended safety net, but five MVP-A epics then wait on spine amendments. The risk is that agents route around the gap: quota passed as a cached copy inside `store`, Shadow bodies read through raw `store` tables. Both break AD-3.
  - Remediation direction: add `fetch` to `smtp` (or to whichever crate owns the outbound worker, see N-H1), and add `identity` to `migrate` and `dnscheck`, `directory` to `imap` and `jmap`, and `spam`, `audit` and `fetch` to `content`, plus `fetch` to `jmap`. Each keeps the graph acyclic, as checked against the order in section 3. Alternatively, state for item 3 that the quota limit is copied into `account.db` by a `directory` intent.
  - Confidence: verified
  - Effort: low

- **N-H3. Same-transaction writes across op families have no defined API**
  - Scope: cross-module (`store`, `audit`, every `global.db` owner, `delivery`), AD-5, AD-18, AD-28
  - File anchor: ARCHITECTURE-SPINE.md:275 (AD-18 "When the action is a `global.db` op, the entry is written in the same transaction"); :157 (AD-5 Same transaction)
  - Issue: AD-18 requires an `audit` family op in the same transaction as a `directory`, `auth`, `identity` or `config` op. AD-28's `DeliverMessage` likewise commits with `pim` (Collected recipients) and `filters` (vacation once-per-sender state) effects. AD-5 defines one family's `apply` per op, but no submission of several ops from several families as one transaction. The named API `audit::record(actor, action, target, reason)` reads as a call that commits on its own. The MAC chain input (previous entry) is store-derived, so it must be computed in `prepare`. AD-5 implies this but AD-18 does not say it.
  - Impact: the first agent to build `audit` fixes the shape for every caller. If `record` commits by itself, a crash between the audit commit and the directory commit leaves exactly the unaudited or phantom action AD-18 exists to prevent. If it computes the chain from the read pool, two concurrent records fork the chain. Delivery side effects split across transactions, so after a crash a vacation reply can go out twice or a Collected recipient can be lost.
  - Remediation direction: add to AD-5 that a writer submission is an ordered batch of ops, possibly from several families, applied and logged in one transaction. State that `audit::record` returns an op to append to the caller's batch for `global.db` actions, and submits its own batch only for audit-before-act. Its MAC link is computed in `prepare`.
  - Confidence: verified
  - Effort: low

- **N-H4. Intents that start in an `account.db` cannot be found by the sweep, and the sweep has no home**
  - Scope: cross-module (`store`, `delivery`, `filters`, `spam`), AD-27, AD-8, AD-20
  - File anchor: ARCHITECTURE-SPINE.md:340 (AD-27 "the startup sweep completes open intents through an exhaustive match without scanning account databases"); AD-4 line 141 lists `intents` in `account.db`
  - Issue: AD-27 records an intent "in the store where the flow starts". Several MVP-A flows start in an account store:
    - single-target delivery whose recipient has User Forwarding (FR-16), a Sieve redirect or a vacation reply (FR-29): the account commit happens first, then the `queue.db` entry;
    - the spam learner's vote rows in `global.db` (AD-20), written behind a watermark held in `account.db` (AD-11).
    A sweep that never scans account databases cannot see these intents. The spine also fixes neither the commit order of account-to-queue flows nor where the exhaustive match lives. `store::Intent` is in `store`, and `store` cannot call `delivery`, `pim` or `queue`, which complete the flows.
  - Impact: a crash after the account commit and `250`, but before the forward or redirect is queued, loses the forward silently, and the sender has already been told the mail was accepted. Votes are lost or doubled. Agents will each pick their own order and sweep location; one scans every account database at start and breaks NFR-7 at 500 accounts.
  - Remediation direction: either require account-to-other-store flows to commit their first half outside the account (the `queue.db` entry or the vote first, intent there), or keep a `global.db` index of accounts with open intents, written by the follow-up step. Place the sweep in the binary, or behind an intent-completer registry modeled on `OpFamily`, with a CI test that every intent variant has a completer.
  - Confidence: verified (text); likely (impact)
  - Effort: low

## Medium

- **N-M1. AD-26 destruction truncation contradicts AD-5 retention and misses other accounts' logs**
  - Scope: `store`, AD-5, AD-26
  - File anchor: ARCHITECTURE-SPINE.md:333 ("their op logs are then truncated below that snapshot") vs :161
  - Issue: AD-5 keeps the log back to the older of the latest verified snapshot and the lowest consumer watermark. AD-26 truncates "below that snapshot" once consumers have passed the purge. A consumer between the purge and the snapshot loses entries it has not read. Nothing alerts on a stalled consumer (AD-5 alerts only on growth without a verified snapshot), so a stalled `notify` blocks truncation and keeps account destruction pending forever. The deleted account's hosted address also stays in the op logs of other accounts (Collected recipients, FR-61 second bullet), which no rule truncates.
  - Impact: lost consumer input, or FR-61 completion dates that never arrive; residual personal data outside backups.
  - Remediation direction: truncate below `min(snapshot, watermarks)` in AD-26, add a consumer-lag alert to AD-5, and either include affected account logs in the destruction flow or state that their normal truncation (next verified backup) bounds the residue.
  - Confidence: verified
  - Effort: low

- **N-M2. Multi-target inbound after `250`: quota, reserve and Sieve reject are undefined**
  - Scope: `smtp`, `delivery`, AD-8, AD-28; FR-15, FR-27, FR-29
  - File anchor: ARCHITECTURE-SPINE.md:182
  - Issue: on the multi-target path, Sieve, the per-recipient verdict and quota admission run after `250`. FR-29's discard-and-record rule covers Sieve. Nothing covers an over-quota recipient after `250`, where FR-27 forbids a report back and FR-15 assumes a temporary error. FR-29 keys "reject at SMTP time" on the number of SMTP recipients, while AD-8 keys on target stores. An Alias expanding to two accounts is one recipient but two stores. Two RCPTs to the same account (`user` and `user+tag`) are two recipients but one store.
  - Impact: one agent bounces (backscatter, breaks FR-27), one delivers over quota, one retries forever. Sieve `reject` behaves differently for Aliases.
  - Remediation direction: state the after-`250` outcome per step: over quota delivers anyway and records it, or holds and retries for a bounded time with a Delivery record; never a report. Define "single recipient" for FR-29 as one RCPT that resolves to one target.
  - Confidence: verified
  - Effort: low

- **N-M3. Consumer watermarks are classed op-logged; AD-17 has no class for transactional bookkeeping**
  - Scope: `store`, AD-4, AD-11, AD-17
  - File anchor: ARCHITECTURE-SPINE.md:130 ("intents, op logs, consumer watermarks | `store` | op-logged")
  - Issue: if a watermark advance is an op, it lands in the log its own consumer reads. The learner then sees its own advance, advances again, and never goes quiet. Every advance also bumps the account `seq`, which AD-6 exposes as the JMAP state. No AD-17 class fits a watermark: it must commit in the same transaction as the consumer's effects (AD-11), so journal does not fit; it must survive restarts, so ephemeral does not fit; and it must not be logged. The learner's watermark in `account.db` is not registered at all.
  - Impact: a feedback loop or spurious state changes, depending on the implementer. Replay then either restores watermarks or replays every consumer, and after a restore `notify` re-sends old alerts.
  - Remediation direction: add a fifth class (durable, transactional, not logged, excluded from replay equality) for watermarks, schema versions and the op log itself. Register the `account.db` watermark. State what replay does with watermarks.
  - Confidence: verified
  - Effort: low

- **N-M4. AD-12 makes `directory` call `auth`, which the graph forbids**
  - Scope: `directory`, `auth`, AD-12, AD-2
  - File anchor: ARCHITECTURE-SPINE.md:217 ("`identity` and `directory` request creation and revocation through it") vs :77 and :78
  - Issue: `auth -> directory` exists, so `directory -> auth` is a cycle. Account creation with a password (FR-10, FR-72 imported hashes) and credential purge on deletion (FR-61) need an orchestrator. `admin` and `migrate` can be that orchestrator, but the destruction sweep cannot (N-H4).
  - Impact: a `directory` agent writes credential rows itself (breaks AD-12) or stalls on CI.
  - Remediation direction: replace "and `directory`" with "callers that create or delete accounts (`admin`, `migrate`, the destruction flow) call `auth` in the same batch (N-H3)".
  - Confidence: verified
  - Effort: low

- **N-M6. Audited reads have no compliant writer**
  - Scope: `admin`, `store`, `content`, `audit`, AD-18
  - File anchor: ARCHITECTURE-SPINE.md:275 ("`admin` only reads")
  - Issue: FR-66 (Administrator export of another account, `MVP-A`) and FR-70 (content access, `MVP-A+`) must be audited before content is served, by "the service performing the action". `store` cannot depend on `audit` (cycle), `content` has no `audit` edge, and `admin` may only read. Command-line actions (FR-23) are in the same position.
  - Impact: export ships unaudited, or `admin` writes audit entries against the rule.
  - Remediation direction: allow `admin` handlers (and the binary for the CLI socket) to call `audit::record` for read-type actions they serve, or give `content` an `audit` edge (N-H2) and route exports through a service that has one.
  - Confidence: verified
  - Effort: low

- **N-M7. Off-host checkpoints carry no deletions and cannot be read back by restore**
  - Scope: `audit`, `notify`, restore, AD-18, AD-26, AD-32
  - File anchor: ARCHITECTURE-SPINE.md:332
  - Issue: AD-26 re-applies "account deletions recorded in off-host audit checkpoints". AD-18 defines checkpoints as signed chain anchors and does not say they carry deletion tombstones. They travel to a webhook or an external mail address (AD-32), from which restore has no retrieval path. AD-18 says checkpoints go "through `notify`", but neither crate depends on the other; the injected `AlertSink` path is implied, not stated.
  - Impact: a disaster restore resurrects deleted accounts (FR-61). Agents invent a checkpoint format each.
  - Remediation direction: state that each checkpoint includes destroyed-account tombstones since the previous one, that the Operator supplies the saved checkpoints (file or mailbox export) to `restore`, which refuses to open listeners without them or an explicit override, and that `audit` emits checkpoints as alert events.
  - Confidence: verified (text); likely (impact)
  - Effort: medium

- **N-M8. The only session extractor lives in an L3 crate that `jmap` and `dav` cannot use**
  - Scope: `http`, `jmap`, `dav`, AD-31, AD-2
  - File anchor: ARCHITECTURE-SPINE.md:370
  - Issue: `http` (L3) owns the only session extractor and state-change guard. `jmap` (cookie sessions for the Webmail, FR-78) and `dav` are L3 and may not depend on `http`.
  - Impact: `jmap` grows a second extractor, or the binary wraps it in an unstated way and handlers lack a principal type.
  - Remediation direction: put the principal type and extractor in `auth` or `types`, and state that the binary applies `http`'s guard layer to every router it mounts on the web host.
  - Confidence: verified
  - Effort: low

- **N-M9. Notifications to Users have no path**
  - Scope: `auth`, `filters`, `directory`, `store`, `notify`, AD-32
  - File anchor: ARCHITECTURE-SPINE.md:379
  - Issue: AD-32 dispatches alerts to the Administrator's configured channels. FR-21 (new App password, Forwarding, new device), FR-15 (quota at 80 and 95 percent, delivered over quota) and FR-10 (2FA reset) notify the User. None of `auth`, `filters`, `directory` or `store` has a `delivery` edge.
  - Impact: each producer invents a path, or the notifications are skipped, which weakens FR-21's persistence controls.
  - Remediation direction: extend the alert event with an optional User target that `notify` delivers through `delivery::deliver` with origin `Notification`.
  - Confidence: verified
  - Effort: low

- **N-M10. The server-wide restore epoch conflicts with per-account restore and FR-53**
  - Scope: `store`, AD-26, AD-7
  - File anchor: ARCHITECTURE-SPINE.md:331
  - Issue: "a restore ... starts a new restore epoch: every mailbox gets a new UIDVALIDITY". FR-63 `MVP-A+` restores one account or Mailbox into the live server "without touching other accounts". FR-53 says UIDVALIDITY never changes "across restarts, upgrades and imports", and does not list restore.
  - Impact: a per-account restore forces a full resync on every client of every User, or the agent scopes the epoch per account against the text.
  - Remediation direction: scope the epoch: a full restore or promotion advances it server-wide, while a partial restore creates new Mailboxes and changes nothing else. Record the UIDVALIDITY exception as a PRD clarification for the owner.
  - Confidence: verified
  - Effort: low

- **N-M11. Queue attempt authority and outbound limit counters are ambiguous**
  - Scope: `queue`, `delivery`, AD-13, AD-4, AD-17
  - File anchor: ARCHITECTURE-SPINE.md:231 ("Queue entries carry ... per-attempt outcome") vs :139 ("delivery attempts ... journal")
  - Issue: per-attempt outcome is both op-logged (queue entry) and journal (attempts table). Retry, expiry, REQUIRETLS readiness and DSN decisions need one authority. Outbound limit counters (FR-39 per day, the 14-day warm-up cap, per-Alias limits) are registered nowhere. If they are ephemeral, a restart resets the daily limits.
  - Impact: replay rebuilds a queue whose retry state disagrees with the journal; restart loops bypass the abuse limits.
  - Remediation direction: state that the queue entry carries the state the scheduler needs (op-logged) and the journal carries the telemetry. Register the limit counters as journal or op-logged with a stated restart behavior.
  - Confidence: verified
  - Effort: low

- **N-M12. Alerts depend on the `global.db` writer, which some alerts report on**
  - Scope: `alert`, `notify`, `store`, AD-32, AD-5, AD-30
  - File anchor: ARCHITECTURE-SPINE.md:379 ("recorded as `global.db` ops")
  - Issue: when the `global.db` writer stops on an unknown op variant (AD-5) or the hard disk floor is reached (AD-8), the alert cannot be recorded, and `notify` reads only recorded alerts. The watchdog then restarts the process into the same condition.
  - Impact: a silent crash loop in exactly the cases where the Operator most needs to know.
  - Remediation direction: let `notify` dispatch a small fixed set of fatal alerts directly from memory (webhook, local log) when the `global.db` writer is unavailable. Make the unknown-variant stop a startup refusal with a clear journal message, not a restart loop.
  - Confidence: likely
  - Effort: low

- **N-M13. Import jobs and reports have no table and no path from the console**
  - Scope: `admin`, `migrate`, `tabellarius`, AD-4, AD-30, AD-31
  - File anchor: ARCHITECTURE-SPINE.md:66 (`admin` row, no `migrate`); AD-4 table
  - Issue: AD-30 runs `import` through the admin socket inside `serve`. AD-31 puts the admin surface handlers in `admin`. But `admin` (L4) cannot call `migrate` (L4). Import reports (FR-72) and the last consistency-check result (FR-68) have no table, so AD-17's CI test fails on the first story that stores one.
  - Impact: the Cutover epic invents a report store and a route outside the surfaces.
  - Remediation direction: register both tables (owner `migrate` and `store`), and state that the binary mounts the import routes on the admin surface, or allow `admin -> migrate`.
  - Confidence: verified
  - Effort: low

## Low

- **L-1. AD-2 and AD-32 disagree on who receives an injected `AlertSink`**
  - Scope: AD-2, AD-32
  - File anchor: ARCHITECTURE-SPINE.md:379 ("crates without a store edge") vs :61 ("without depending on `alert`")
  - Issue: `queue`, `delivery`, `store`, `auth` have a store edge but no `alert` edge.
  - Impact: a literal reader of AD-32 finds no way to raise FR-39 or FR-90 alerts from `queue` or `delivery`.
  - Remediation direction: use AD-2's wording in AD-32.
  - Confidence: verified
  - Effort: low

- **L-2. Forks are outside the allow-list and the scope mapping**
  - Scope: AD-2, AD-24, Conventions
  - File anchor: ARCHITECTURE-SPINE.md:97, :69
  - Issue: L1 rows may use "their forks", but `smtp-proto-tab` is used by `smtp` (L3), whose row does not list it. No row owns `mail-auth-reports-tab`. `third_party/`, `fuzz/`, `tests/e2e/` and `layers.toml` have no commit scope.
  - Impact: the `layers.toml` check either ignores forks or fails on `smtp`.
  - Remediation direction: state whether forks are checked, and add them to the rows and scopes.
  - Confidence: verified
  - Effort: low

- **L-3. ER cardinalities on queue entries and Delivery records**
  - Scope: Core entities diagram
  - File anchor: ARCHITECTURE-SPINE.md:560 to 563
  - Issue: `||` on both `SENDING_IDENTITY` and `ACCOUNT` makes every queue entry belong to exactly one of each, though DSNs, reports and Alias forwards belong to neither. The same holds for Delivery records against `QUEUE_ENTRY` and `INBOUND_RECORD`. `CREDENTIAL` hangs only off `ACCOUNT`, though Sending identities have credentials (FR-47).
  - Impact: agents modeling from the diagram add impossible foreign keys.
  - Remediation direction: use `|o--o{` for these relationships and add `SENDING_IDENTITY ||--o{ CREDENTIAL`.
  - Confidence: verified
  - Effort: low

- **L-4. Runtime view lacks JMAP submission and egress**
  - Scope: Runtime view diagram
  - File anchor: ARCHITECTURE-SPINE.md:511 to 521
  - Issue: no `SVC --> DLV` edge (JMAP submission, `notify`), and no `fetch` or DNS egress.
  - Impact: low; the diagram reads as if only SMTP listeners reach `delivery`.
  - Remediation direction: add the edge and an egress node.
  - Confidence: verified
  - Effort: low

- **L-5. CLI socket principal missing from AD-31**
  - Scope: AD-30, AD-31
  - File anchor: ARCHITECTURE-SPINE.md:371
  - Issue: `/api/v1/admin` accepts "Administrator sessions and FR-23 tokens"; AD-30's `LocalPeer { uid }` is not listed.
  - Impact: low.
  - Remediation direction: add it.
  - Confidence: verified
  - Effort: low

- **L-6. AD-28 citation and Collected-recipient wording**
  - Scope: AD-28
  - File anchor: ARCHITECTURE-SPINE.md:344, :346
  - Issue: Binds cites FR-72 (directory import), which does not go through delivery; the mail import is FR-73. "Records Collected recipients for submissions" sits in `deliver`, which only handles local recipients, while external recipients of a submission enter through `submit`.
  - Impact: low.
  - Remediation direction: cite FR-73 and move the Collected-recipients step to `submit`.
  - Confidence: verified
  - Effort: low

- **L-7. PRD clarifications not tracked for the owner**
  - Scope: AD-9, AD-10, AD-22, Deferred
  - File anchor: ARCHITECTURE-SPINE.md:630
  - Issue:
    - User mail in `queue/blobs/` is under the server DEK, against FR-60's per-account wording.
    - AD-22 relaxes FR-87 MVP-A's "refuses a schema newer than the binary".
    - AD-10's plaintext retry meets NFR-18 but SM-C4 names "plaintext fallback" as a counter-metric.
    "The NFR-18 reading" in Deferred is ambiguous between the one-provider and plaintext readings.
  - Impact: the owner may reject a rule after stories build on it.
  - Remediation direction: list the three items explicitly under owner confirmations.
  - Confidence: verified
  - Effort: low

- **L-8. `deny.toml` does not yet match AD-10 and AD-24**
  - Scope: repository `deny.toml`
  - File anchor: deny.toml:14 to 34
  - Issue: no `ring` or OpenSSL bans, `MPL-2.0` and `OpenSSL` allowed globally, `wildcards = "allow"`.
  - Impact: the first `Cargo.toml` can pull a banned crate without failing.
  - Remediation direction: land the bans and the crate-scoped exception with the first `Cargo.toml`.
  - Confidence: verified
  - Effort: low

- **L-9. Sandbox needs syscalls that no allowed crate provides safely**
  - Scope: `sandbox`, AD-15, AD-19, Stack
  - File anchor: ARCHITECTURE-SPINE.md:281
  - Issue: `RLIMIT_AS`, `RLIMIT_CPU` and `NO_NEW_PRIVS` need `pre_exec` (unsafe) or a safe wrapper such as `rustix`, which is not in the Stack. AD-15 grants `unsafe` only to `vfs`. The Stack also lacks `serde` and `serde_json` (JSON APIs, `postcard`) and the HTTP client crate behind `fetch`.
  - Impact: the sandbox story asks for an unsafe exception or a new dependency mid-story.
  - Remediation direction: pin `rustix` (or set limits in the child after exec) and the missing crates.
  - Confidence: likely
  - Effort: low

- **L-10. Web sessions are ephemeral**
  - Scope: AD-4, AD-17
  - File anchor: ARCHITECTURE-SPINE.md:127
  - Issue: every restart or upgrade signs every User out, although FR-22 sets 30-day User sessions.
  - Impact: a UX regression on every upgrade.
  - Remediation direction: decide deliberately, or use journal.
  - Confidence: verified
  - Effort: low

- **L-11. Egress registry location unstated**
  - Scope: AD-14
  - File anchor: ARCHITECTURE-SPINE.md:237
  - Issue: `admin` reads the registry but has no `fetch` or `dns` edge.
  - Impact: low.
  - Remediation direction: place the registry in `types` or `config`.
  - Confidence: verified
  - Effort: low

- **L-12. Blob collection re-checks queue references that cannot exist**
  - Scope: AD-8, AD-4
  - File anchor: ARCHITECTURE-SPINE.md:183
  - Issue: queued bodies live in `queue/blobs/`, yet the account writer re-checks "queue entries, holds". Either queue entries reference account blobs, which is a cross-store reference the account writer cannot check atomically, or the text is dead.
  - Impact: one agent implements cross-store references, another does not.
  - Remediation direction: state that queue entries never reference account blobs.
  - Confidence: verified
  - Effort: low

- **L-13. AD-5 proof excludes only derived tables**
  - Scope: AD-5
  - File anchor: ARCHITECTURE-SPINE.md:162
  - Issue: journal and ephemeral tables must also be excluded from the logical-dump equality.
  - Impact: a false CI failure.
  - Remediation direction: exclude every non-op-logged class.
  - Confidence: verified
  - Effort: low

- **L-14. Test tiers omit NFR-3, NFR-4, NFR-6 (MVP-A) and NFR-7 measurements**
  - Scope: Conventions, Test tiers
  - File anchor: ARCHITECTURE-SPINE.md:398
  - Issue: SM-8 requires NFR-1 to NFR-4 "in CI".
  - Impact: gates measured late.
  - Remediation direction: add them to the nightly tier.
  - Confidence: verified
  - Effort: low

## 3. AD-2 allow-list checks

- **L3 to L3 edges:** none. The `smtp`, `imap`, `jmap`, `dav` and `http` rows list only L2 and L1 crates. `admin` and `webmail` (L4) depend on `http` (L3), which points down.
- **Cycles:** none. The topological order is `crypto`, `sandbox`, `vfs`, `store`, `dns`, `tls`, `fetch`, `audit`, `alert`, `config`, `directory`, `auth`, `identity`, `pim`, `spam`, `search`, `content`, `filters`, `queue`, `delivery`, `notify`, `dnscheck`, `acme`, then the L1 codecs below them and the L3, L4 and L5 crates above. Each crate depends only on crates earlier in that list. The edges proposed in N-H2 keep this order valid. `queue -> delivery` (N-H1) and `directory -> auth` (N-M4) would each close a cycle.
- **Source tree:** all 38 crates of the table, `types` included, appear under `crates/`, and no other crate is listed there.
- **Commit scopes:** all 38 crates are mapped. Every scope used is in `.claude/rules/tabellarius-git.md`; `eas` is unused, as expected. Forks and non-crate paths are unmapped (L-2).
- **Rule-required edges found missing:** N-H2 items 1 to 6, N-H1 (`queue -> delivery`, impossible), N-M4 (`directory -> auth`, impossible), N-M6 (audited reads), N-M8 (`jmap` and `dav` to the session extractor), N-M9 (User notifications), N-M13 (`admin -> migrate`), L-11 (egress registry).
- **Rule-required edges found present:**
  - `alert`: `spam`, `notify`, `dnscheck`, `acme` depend on it directly; other producers get an injected `AlertSink` (AD-2).
  - `audit`: `smtp`, `queue`, `identity`, `auth`, `directory`, `filters`, `config`, `delivery` depend on it.
  - `dns`: `smtp`, `spam`, `dnscheck`, `acme`, `fetch`, `tls`.
  - Session and web routing: `http -> auth`, `http -> content`, `http -> identity` (unsubscribe), `http -> directory` (host set, autoconfig), `http -> acme` (HTTP-01).
  - Callers of `delivery`: `notify`, `smtp`, `jmap`, `migrate`.
  - `migrate -> spam` (ImportBootstrap).
  - `spam -> pim` (Known correspondents), `spam -> sandbox` (image role).
  - `admin`: every FR-68 and FR-71 view except import reports.

## 4. Mermaid diagrams

| Diagram | Syntax | Consistency with the rules |
| --- | --- | --- |
| Layer overview (lines 36 to 45) | Valid: quoted labels, one chained edge | L2, L3 and L1 lists match the AD-2 table exactly. The chain reads as strict adjacency, while AD-2 allows any downward edge; acceptable as an overview |
| Runtime view (lines 502 to 536) | Valid: quoted subgraph titles, cylinder nodes with quoted labels, `&` fan-out, edges to subgraph ids (`KEK --> P`, `P <--> SB`) | Matches AD-8 and AD-13 (`:25` and submission into `delivery`, `delivery` to `queue` and `store`). Port 80 present; earlier M-16 closed. Missing `SVC --> DLV` and egress (L-4) |
| Core entities (lines 547 to 564) | Valid: all relationship operators well formed, multi-word labels quoted | Earlier L-2 fixed (membership one-or-more, shared blobs, DEK generations). Queue entry, Delivery record and credential cardinalities wrong (L-3) |

## 5. FR and NFR citations in Binds lines

Every cited identifier exists in the PRD (FR-1 to FR-98, NFR-1 to NFR-33, CR-1 to CR-5, SM-3, SM-4). The earlier citation findings are closed:
- AD-14 now cites FR-41 and FR-83;
- AD-7 cites FR-79;
- AD-13 no longer duplicates FR-45 and adds FR-16, FR-29, FR-57 and FR-83;
- AD-25 adds NFR-28;
- the capability map adds NFR-9, NFR-10 and CR-1 to CR-5.

Remaining issues:

| AD | Citation issue | Severity |
| --- | --- | --- |
| AD-28 | FR-72 should be FR-73 (mail import); FR-16 (forwarded spam filed or dropped at delivery) missing | low |
| AD-16 | FR-79 is a weak fit; FR-52 (unsubscribe on the web host) and FR-22's content-origin refusal are the closer bindings | low |
| AD-26 | FR-53 not cited although AD-26 overrides its "UIDVALIDITY never changes" (N-M10) | low |
| AD-32 | FR-7 (refused blocklist alert), FR-6 (expiry warning), FR-15 and FR-21 (User notifications, N-M9) missing | low |
| AD-21 | FR-97 used in the rule, not in Binds | low |
| AD-30 | FR-23 (CLI reachable by service user and root, audited under the system user) missing | low |
| AD-1 | FR-17 (hash concurrency cap) is what the argon2 semaphore implements | info |
| AD-6 | NFR-23 (30-day change log) missing | info |

## Architecture summary

### Top 3 leverage points

1. **Define the writer submission as a multi-family batch (N-H3).** One sentence in AD-5 makes AD-18's same-transaction audit buildable. It also gives AD-28's delivery side effects (Collected recipients, vacation state) atomicity, and gives N-M4 its orchestration point.
2. **Fix the outbound worker's home and the intent sweep (N-H1, N-H4).** Naming the crate that runs release, retries and DSNs, and requiring account-originated flows to record their intent outside the account store, settles undo and scheduled send for local recipients, DSN generation, Forwarding crash safety and learner votes together.
3. **Complete the allow-list (N-H2, N-M8, N-M13).** About ten edges, all checked acyclic. Without them five MVP-A epics stop at the CI gate on their first build.

### Top 3 strengths to preserve

1. **The persistence contract is now mechanical:**
   - an `OpFamily` registry with a CI uniqueness test;
   - a `prepare` step for store-derived inputs;
   - four lifecycle classes;
   - variant rollout across minors;
   - the restore epoch;
   - the barrier manifest with open intents.
   Together they close every critical finding of the earlier round.
2. **An exhaustive, acyclic allow-list checked in CI.** Every crate in it is also in the source tree and the scope mapping. The missing edges found here would therefore surface as build failures, not as silent couplings.
3. **Boundary owners with enforcement:** one resolver (AD-29), one fetcher (AD-14), one TLS config builder (AD-10), one session guard (AD-31), opaque key handles (AD-9) and one sandbox client (AD-19). Each is backed by `clippy::disallowed_methods`, `cargo deny` wrappers or a router test.
