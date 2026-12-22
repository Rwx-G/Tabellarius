---
title: 'Adversarial review: Architecture Spine, Tabellarius'
reviewed: docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md
against: docs/prd/prd-tabellarius-2026-12-06/prd.md
created: '2026-12-06'
author: 'Romain G.'
method: 'compliant-but-incompatible unit pairs'
---

# Adversarial review: Architecture Spine

## Verdict

The spine is strong on single-writer storage, crypto provider discipline and HTTP origin separation, but it leaves the shape and lifecycle of the `Op` type, the local delivery pipeline, the restore story and several shared tables unowned, so two agents can each obey every AD and still ship a server that loses acknowledged mail, rewinds IMAP UIDs under an unchanged UIDVALIDITY, or trains the spam filter backwards.

## Method

For each hole: two units one level below the spine (crates, epics, stories, or a crate and a later phase) that each comply with every AD and convention to the letter, the exact point where they diverge, a severity, and the AD text that closes it. Severity scale:

- **critical**: silent loss of acknowledged data, RFC-breaking client corruption, or a contract that cannot be implemented without violating another AD.
- **high**: divergence that breaks an MVP-A gate (SM-1 to SM-5, FR-61, FR-63) or a security requirement.
- **medium**: divergence that causes rework, duplicated logic or a later-phase blocker.
- **low**: ambiguity that a reviewer would catch, but that costs a round trip.

Findings are numbered H-1 to H-42 and grouped by theme. A contradiction table and a consolidated list of proposed AD changes follow.

## Summary by severity

| Severity | Findings |
| --- | --- |
| critical | H-1, H-2, H-3, H-4 |
| high | H-5 to H-21, H-29 |
| medium | H-22 to H-28, H-30 to H-41 |
| low | H-42 (seven small ambiguities) |

---

## A. The operation log itself

### H-1: Nobody owns the `Op` type, its encoding or its discriminants [critical]

- **Unit A:** `directory` epic. Following the Operations convention ("each owning crate defines its variants in an `ops` module"), it defines `directory::ops::DirectoryOp { CreateAccount, CreateAlias, ... }` with its own `apply`, and serializes with `postcard` derive order.
- **Unit B:** `auth` epic, same convention, defines `auth::ops::AuthOp { CreateAppPassword, ... }` serialized with `serde_json` tagged by name, and appends it to the same `global.db` `oplog`.
- **Divergence:** AD-5 says every mutation is "a variant of a typed, versioned `Op` enum, applied by `apply(&mut Tx, &Op)`". `store` sits below `directory`, `queue`, `spam`, `auth`, `audit`, `config` (AD-2), so a single `Op` enum in `store` cannot name their types, and per-crate enums cannot be dispatched or decoded by `store` without a registry the spine never mentions. Each epic invents its own: different encodings in one `oplog` table, discriminants that collide when two crates both start numbering at 0 inside `global.db`, and a replay tool in `store` that cannot decode anything. The CI replay test (AD-5) is unbuildable until someone decides.
- **Proposed rule (amend AD-5):** "The op log row is `(seq, owner: u16, variant: u16, version: u8, payload)` with a payload codec fixed by the spine; `types` holds the owner registry (one reserved owner id per crate) and every owning crate registers a decoder and an `apply` through a `store::OpHandler` trait; a CI test fails on duplicate `(owner, variant)` pairs or a variant whose number changed."

### H-2: Op variants are append-only forever (AD-5) but expand-then-contract drops them (AD-22) [critical]

- **Unit A:** `store` migration story for minor N+1 follows AD-22: "drops, renames and changed meanings ship in the next minor after code stopped using them", so it removes `SetKeywordsV1` from the decoder.
- **Unit B:** `backup` and replication consumer follow AD-5: "Op variants are append-only". A restore (AD-26) of a 14-day backup taken under minor N replays a tail containing `SetKeywordsV1` and aborts.
- **Second divergence, rollback:** FR-87 `MVP-A+` requires minor N-1 to run on a store migrated by N. N adds `DeliverMessageV2` (allowed by AD-22) and emits it immediately. The Operator rolls back to N-1; its op decoder, its spam learner (AD-20) and its backup job meet an unknown variant. Whether they crash, skip or stall is undefined, and skipping silently desynchronizes derived state.
- **Proposed rule (amend AD-5 and AD-22):** "A new op variant ships decode-and-apply-only in minor N and may be emitted only from minor N+1 (or behind a store-recorded `min_reader_version` raised by the upgrade); a variant is never removed from the decoder while any retained backup or log tail can contain it; a binary that meets an unknown variant stops that store's writer and consumers, it never skips."

### H-3: Content-addressed blob ids race the blob collector [critical]

- **Unit A:** `store` delivery path follows AD-8 and AD-9: the blob id is HMAC of the plaintext, so an identical message delivered twice to one account maps to the same path. The writer notices the file exists and skips the write (a natural optimization), or renames over it.
- **Unit B:** `store` blob collector follows AD-8: "deletes unreferenced blobs after a 24-hour grace". It lists blobs whose mtime is over 24 hours, checks references through the read pool, then deletes.
- **Divergence:** a message is destroyed from Trash (blob now unreferenced, mtime 3 days old). A newsletter with the same bytes arrives; Unit A sees the file, skips or renames, commits the row and answers `250`. Unit B, which computed its candidate list a moment earlier, deletes the file. Result: a durable row without its blob, which AD-8 says can never happen, for mail that was acknowledged.
- **Proposed rule (amend AD-8):** "Blob deletion is serialized with the account writer: the collector deletes a blob only from inside the writer task after re-checking references in the same critical section, and a write that finds an existing blob touches it (or records a pending reference) inside that same section; a blob referenced by a queue entry, a hold-queue item, an upload or an open intent counts as referenced."

### H-4: A restore or a failover rewinds `seq` and UIDs under an unchanged UIDVALIDITY [critical]

- **Unit A:** `store` backup and restore story (AD-26): restore applies each tail up to the manifest. The live host died 20 hours after the last backup (UJ-7).
- **Unit B:** `imap` and `jmap` follow AD-6 and AD-7: "UIDVALIDITY is per mailbox and never changes"; JMAP state strings are the account `seq`.
- **Divergence:** after restore, `uidnext` and `seq` are back where the backup left them. New deliveries reuse UIDs 4101 to 4180 that Thunderbird and the Gmail app already cached for different messages, under the same UIDVALIDITY. RFC 3501 and 9051 forbid that; clients show the wrong body or silently miss mail. JMAP clients holding state `seq=9000` see the server reach 9000 again with different content and believe they are in sync. The same happens on an FR-98 failover to a lagging standby.
- **Proposed rule (amend AD-7 and AD-26):** "Every store records a restore epoch; a restore or promotion that may have lost committed changes advances each mailbox `uidnext` and the account `seq` past any value the lost interval could have issued (bounded by recorded high-water marks shipped off host with each backup manifest and audit checkpoint), and if no bound is known it changes UIDVALIDITY, which is the only exception to its immutability; JMAP state strings embed the restore epoch."

### H-5: Op-log truncation at the snapshot races every durable consumer [high]

- **Unit A:** `store` follows AD-5: "the log is kept back to the latest verified snapshot", so the daily backup truncates the log.
- **Unit B:** `notify` and `audit` consumers follow AD-11: "Server-wide consumers read the `global.db` and `queue.db` op logs the same way"; the spam learner (AD-20) reads account op logs; FR-98 replication will too.
- **Divergence:** the learner was lagging (account handle closed, IDLE-only, process restarted) when the snapshot truncated the log; the Junk moves of that window never train. A broadcast is not durable, and `changelog` (AD-6) does not carry `origin` or the client id that AD-20 needs, so the learner cannot fall back to it. Conversely, if the backup target is unreachable for a week, no snapshot is verified and the log grows until FR-64 trips.
- **Proposed rule (amend AD-5 and AD-11):** "Every durable consumer registers a watermark stored in the database it reads, updated in the same transaction as its own effects; the log is truncated only below `min(latest verified snapshot, every registered watermark)`, and a consumer is notified through the bus but always reads the op log, never the broadcast payload."

### H-6: Derived state written by `apply` is not deterministic across binary versions [high]

- **Unit A:** `search` epic follows AD-21: "FTS rows are written by `apply` in the same transaction as the message". It extracts text from the decrypted blob inside `apply` with `mail-parser` 1.0.4 and the SQLite 3.54.1 `unicode61 remove_diacritics 2` tokenizer.
- **Unit B:** `deps` bump to libsqlite3-sys with newer Unicode tables, or a `mime` fix in text extraction. The CI replay test (AD-5) replays the corpus log with the new binary.
- **Divergence:** AD-5 forbids `apply` from reading "other stores", yet text is only in the blob file, so Unit A either reads files inside `apply` (arguably a violation) or carries the full extracted text in the op (doubling the log size). Either way, replay with a newer tokenizer produces a different FTS index, so "identical logical dumps" fails, and a standby on another version diverges. The same holds for Bayes token updates if the spam team tokenizes inside `apply`, and for `tabellarius check` repairing the index outside any op (FR-65).
- **Proposed rule (amend AD-5 and AD-17):** "The lifecycle registry has a third class, **derived**: tables rebuildable from op-logged state by a versioned builder (FTS index, Bayes tokens, counters); derived tables are excluded from logical-dump equality, carry their builder version, are rebuilt in the background when it changes, and their rebuild is never an op; `apply` never reads blobs."

### H-7: Store-derived inputs resolved outside the writer race each other [high]

- **Unit A:** `smtp` delivery task builds `DeliverMessage` per AD-5 ("ids, UIDs, thread choice ... resolved before the `Op` is built") by reading `uidnext` and the references index through the read pool (AD-3).
- **Unit B:** `imap` APPEND task does the same for the same account at the same moment.
- **Divergence:** both read `uidnext = 812`, both build ops with UID 812, the second commit violates the `(mailbox_id, uid)` primary key (AD-7) after the blob is already written and the client is waiting. Two messages of one Conversation arriving together each see no thread and create two threads, which AD-7 says are "never merged". Quota checks race the same way (two deliveries both fit, together they exceed).
- **Proposed rule (amend AD-5):** "Inputs derived from the target store's own state (UIDs, `seq`, thread choice, quota admission, dedupe decisions) are resolved inside the writer task in a `prepare` step serialized with `apply`; only inputs external to the store (clock, randomness, network results, spam verdict, Sieve outcome) are resolved by the caller before submitting the op."

### H-8: Two-class lifecycle (op-logged or ephemeral) has no place for durable telemetry [high]

- **Unit A:** `smtp` writes each rejection-log entry (FR-27, 30-day retention, searchable) as a `global.db` op, as AD-5 requires for anything persistent and not ephemeral, with `synchronous = FULL` (AD-8).
- **Unit B:** `auth` records App password last use (FR-19) on every IMAP and SMTP sign-in the same way; `queue` records every delivery attempt; greylisting triplets and the 7-day post-quantum fallback memory (FR-41) need to survive restarts.
- **Divergence:** under a spam flood or a phone reconnect storm, the single `global.db` writer (AD-3) spends its time fsyncing telemetry, and administrative ops queue behind it (NFR-3 1-second responsiveness). Teams that notice declare these tables ephemeral instead, which loses the rejection log on every upgrade (SM-4 counts from it) and resets FR-20's "recent successful sign-in" so an ongoing spraying attack locks out the owner right after a restart.
- **Proposed rule (amend AD-5 and AD-17):** "The registry adds a **journal** class: durable, batched (group commit at most every second), outside the op log and replay, pruned by retention, and never referenced by op-logged rows; rejection log, attempt telemetry, last-use stamps, greylist and transport-fallback memory are journal tables."

---

## B. Cross-store flows and shared tables

### H-9: No crate owns local delivery [high]

- **Unit A:** `smtp` (L3) implements the inbound pipeline: recipient resolution, Sieve, spam verdict, quota, thread choice, `DeliverMessage`.
- **Unit B:** `queue` (L2) must deliver a submitted message to a local recipient, a DSN to a local sender, a Sieve redirect to a local address and an Alias fan-out; `notify` (L2) delivers locally "as a local delivery op" (AD-13, FR-90); `migrate` delivers imports.
- **Divergence:** `queue` and `notify` cannot call `smtp` (AD-2: L2 never depends on L3, and `queue` does not depend on `sieve`). Each builds its own `DeliverMessage`: Unit B skips Sieve and the verdict, so mail from one local user to another bypasses the recipient's rules and spam layers; `notify` ignores quota bypass rules differently from FR-15's "delivered even when over quota"; FTS and thread choice differ per path.
- **Proposed rule (new AD):** "An L2 `delivery` crate owns local delivery: `delivery::deliver(message, recipients, origin)` runs resolution, Sieve, verdict, quota and thread choice and is the only builder of `DeliverMessage`; `smtp`, `queue`, `notify` and `migrate` call it with an `origin` that selects which steps apply."

### H-10: `queue::submit` versus `queue::enqueue_system` is not mapped to sources [high]

- **Unit A:** `sieve` integration routes Sieve redirects and vacation replies through `queue::enqueue_system` because they are machine-generated.
- **Unit B:** `queue` enforces limits and suspension only in `queue::submit` (AD-13: "`queue::submit` alone enforces account, identity and server limits ... and suspension").
- **Divergence:** a compromised account confirms one redirect (FR-21) and floods an external address through a mailing list it joined; every copy bypasses FR-39, including the server-wide ceiling and suspension, so SM-5 reputation burns. If instead the Alias-forwarding team uses `submit`, a spam burst to an Alias forwarding to Gmail hits per-account limits of nobody (an Alias has no account) and the inbound side starts answering temporary errors because of outbound limits. FR-32's "automatic replies, redirects ... never add an address" also depends on which path sets which flag.
- **Proposed rule (amend AD-13):** "The spine lists every outbound source with its entry point: account-attributed mail (submission, Sieve redirect, vacation, User Forwarding) goes through `queue::submit` with an `origin` that selects limits and collected-recipient behavior; `enqueue_system` is reserved for mail with no account principal (DSN, reports, external notifications) and is still counted against the server-wide ceiling."

### H-11: The outbound message body has no storage location [high]

- **Unit A:** `queue` stores the body as a blob under the submitting account (AD-4 lists blobs only under `accounts/<id>/blobs`).
- **Unit B:** `identity` and `queue` for Sending identities, DSNs and reports have no account; they keep the body in the spool, or in a `queue.db` BLOB column.
- **Divergence:** the spool is "encrypted under an ephemeral per-process key" (AD-4), so a body left there is unreadable after any restart and the queued mail is lost; a body in a `queue.db` column bloats the single queue writer and its op log; a body referenced from an account blob directory is invisible to the account blob collector (H-3) and is crypto-shredded with the account while still queued. Scheduled send (FR-45) a week out is the worst case.
- **Proposed rule (amend AD-4):** "`queue/blobs/` holds queued bodies encrypted under a queue key derived from the KEK; queue entries reference only queue blobs; the spool is never a resting place for anything after `250`."

### H-12: Multi-recipient inbound cannot record an intent anywhere durable [high]

- **Unit A:** `smtp` follows AD-8: "250 only after every recipient's commit is durable", one `account.db` commit per recipient plus a `queue.db` commit for external Alias targets.
- **Unit B:** `store` follows AD-27: "a flow that writes two stores records an intent in the first commit under a deterministic id ... a startup sweep completes every open intent".
- **Divergence:** the spool cannot hold the intent (ephemeral key), so the first commit is some recipient's `account.db`. The startup sweep must then open every `account.db` to find open intents (AD-3 lazy handles, NFR-7 3-second start at 500 accounts). A team that skips the sweep for speed leaves recipients 2 to N undelivered after a crash, while the sender got no `250` and retries in a new transaction with a new spool id, so recipient 1 gets the message twice. AD-27's "Prevents" claims exactly the opposite.
- **Proposed rule (amend AD-8 and AD-27):** "Inbound mail with more than one target store is first committed once to a durable `queue.db` inbound record (body in `queue/blobs/`), the `250` follows that commit, and fan-out to account stores is an idempotent intent keyed by that record; open intents are indexed in the first store so the sweep never scans account databases."

### H-13: Backups are not a consistent cut when flows run in both directions [high]

- **Unit A:** JMAP submission (MVP-B) commits the Sent copy and an intent in `account.db`, then the queue entry in `queue.db`.
- **Unit B:** hold-queue cancel (FR-45) commits `Canceled` in `queue.db` first, then returns the draft in `account.db`; account deletion commits in `global.db` first, then purges `queue.db` and other accounts.
- **Divergence:** AD-26 snapshots each store and records its `seq`, but says nothing about when. Whatever snapshot order the backup team picks, one of these flows has its second half in a snapshot whose first half (the intent) is not in the other, so restore yields a sent message with no Sent copy, or a queue entry for a draft that no longer exists, and the sweep cannot repair it because the intent is gone. Restore drills (SM-2) pass on quiet test data and fail in production.
- **Proposed rule (amend AD-26):** "A backup takes its manifest at a barrier: every store writer pauses between transactions, the manifest records every `seq` and every open intent, writers resume, and copying proceeds from those positions; restore re-applies the manifest's open intents before opening listeners."

### H-14: Account data in shared stores survives crypto-shredding [high]

- **Unit A:** `store` implements FR-61 by destroying the DEK (AD-9), which shreds `account.db` and blobs, including in backups once the keyring generation is gone.
- **Unit B:** `queue` keeps the account's Delivery history and queued bodies in `queue.db`; `global.db` holds its credentials, Masked aliases, audit entries, per-account contributions to server-wide spam state, and the wrapped DEK itself inside the `global.db` op-log tail (the DEK is a random input resolved before the op, AD-5).
- **Divergence:** after destruction, "no row, file or live key of the account remains outside backups" (FR-61) is false for every op-log row in the tail since the last snapshot, including the wrapped DEK, which with the KEK on the same host decrypts the "destroyed" account. Which key encrypts an account's backup set is unspecified, so one team makes deleted accounts restorable for 14 days and another makes them unrecoverable at once; the Admin console's promised "complete in backups" date cannot be computed.
- **Proposed rule (amend AD-9 and FR-61 mapping):** "Account destruction is a documented multi-store flow that ends with a forced verified snapshot and log truncation of `global.db` and `queue.db`, so no op-log row naming the account survives on the live host; account backups are sealed under a key derived from the account DEK, and the completion date is the expiry of the oldest retained backup containing the wrapped DEK."

### H-15: Hold queue and Scheduled Mailbox are two authorities for one state machine [high, MVP-B]

- **Unit A:** `queue` owns held entries (AD-13 `hold_until`) and releases them at their time.
- **Unit B:** `store` and `imap` own the `Scheduled` Mailbox membership (FR-45: "Scheduled messages appear in a Mailbox with the `Scheduled` attribute, visible over IMAP"); a User deletes the message there to cancel.
- **Divergence:** release (queue first, then move to Sent in `account.db`) and an IMAP cancel (account first, then cancel the queue entry) run concurrently; both first commits succeed, the second halves are idempotent no-ops, the message leaves the server and the User sees it canceled. "Edited until release" on immutable messages (AD-7) means a new message and a new blob; which queue entry follows the edit is undefined.
- **Proposed rule (new, under AD-27):** "Every entity whose state spans two stores names one authoritative store for its state machine; for held messages it is `queue.db`, and every cancel, edit or release from any protocol is a `queue` op whose effect on `account.db` follows as an intent; IMAP deletion in `Scheduled` is translated to a `queue` cancel before the membership changes."

### H-16: Suppression lists and Delivery records have writers that cannot reach the owner [high]

- **Unit A:** `http` serves the List identity unsubscribe endpoint (capability map: `identity`, `queue`, `http`; FR-52 "served on the Web host from MVP-A").
- **Unit B:** `queue` owns `queue.db`, where AD-4 puts suppression lists and Delivery history; `smtp` must also add suppressions for `mailto:` unsubscribes, and write inbound Delivery records for Sieve discards (FR-29) and dropped forwarded spam (FR-16).
- **Divergence:** `http` depends only on `auth`, `tls`, `acme`, `fetch` (AD-2), so the endpoint either grows an undeclared dependency or writes through another path. Inbound "Delivery records" have no queue entry, while the core entity diagram makes every `DELIVERY_EVENT` belong to a `QUEUE_ENTRY`, so the `smtp` team invents a fake entry or a second table.
- **Proposed rule (amend AD-3 and the entity diagram):** "Suppression lists are owned by `identity` and Delivery history by `queue`, each written only through its owner's API, whatever the front-end; a Delivery record references either a queue entry or an inbound transaction id, and the spine's dependency diagram lists every edge needed for these writes."

### H-17: Spam learning has no defined write path, retention or idempotence store [high]

- **Unit A:** `imap` epic, reading AD-20 ("a training event is an op ... that adds or removes a Junk-role membership"), updates Bayes tokens inside `apply` of the membership op.
- **Unit B:** `spam` epic, reading AD-11 (spam learner is a consumer), updates tokens asynchronously from the op log, and updates server-wide reputation in `global.db`.
- **Divergence:** both ship: every Junk move trains twice. If only Unit B ships, its `global.db` write is a second store with no intent (AD-27) and no watermark (H-5), so a crash double-trains or skips; FR-31's "idempotent and reversible" needs a per-message trained state that neither AD places. The Organization rule (two accounts must agree) needs per-account votes in `global.db`, which FR-61 then requires deleting, but those votes are already folded into aggregates.
- **Proposed rule (amend AD-20):** "Training is performed only by the `spam` learner from the op log behind a watermark; per-message training state and per-account Bayes tokens live in `account.db` and are written by `spam` ops; server-wide state is updated from per-account vote rows keyed by account, so deleting an account subtracts its votes."

### H-18: Expunging spam from Junk trains it as ham [high]

- **Unit A:** `imap` implements AD-7: a User expunges a message from Junk; its last membership outside Trash is removed, so the message moves to Trash, with `origin = User` on the removal.
- **Unit B:** `spam` implements AD-20 literally: an op with `origin = User` that "removes a Junk-role membership" is a training event, which FR-34 counts as a false positive ("Junk moves out of Junk").
- **Divergence:** every User who cleans their Junk folder trains every spam message as ham and inflates the false-positive count. SM-4 is measured from these counts; the filter degrades exactly as Users do the right thing.
- **Proposed rule (amend AD-20):** "A Junk removal trains as not-spam only when the same user action leaves the message with a membership in a Mailbox whose role is neither Trash nor Junk; removal into Trash, destruction, and system-generated moves never train, and the training classifier is a pure function of the op tested against IMAP MOVE, COPY plus EXPUNGE, STORE `\Deleted` plus EXPUNGE, and JMAP `mailboxIds` patches."

### H-19: Collected recipients and Known correspondents are two representations [high]

- **Unit A:** `dav` epic implements FR-59 as a system CardDAV address book of vCards, editable by the User (FR-59 "that the User can edit").
- **Unit B:** `spam` epic reads the `correspondents` table that AD-4 lists in `account.db` for the Known correspondent signal (FR-32).
- **Divergence:** a User deletes a contact in DAVx5; the vCard goes, the correspondent row stays, the sender keeps its Known correspondent exemption from Junk (FR-27). Who writes on submission is also open: `smtp` after `queue::submit`, `jmap` assuming `queue` does it, `migrate` seeding from Sent (FR-74); JMAP submissions get zero or two entries. FR-61's removal of a deleted account's addresses from every other account's collected recipients is an N-store flow that AD-27 (two stores) does not cover.
- **Proposed rule (amend AD-3):** "`correspondents` is the single source, owned by `spam` in `account.db`; the system address book is a read-write CardDAV projection of it whose edits become `spam` ops; it is written only by `queue::submit` (origin-filtered) and by `migrate`, and account deletion enqueues one idempotent purge intent per affected account."

### H-20: The account portal calls an admin API that lives on loopback and accepts only Administrator tokens [high]

- **Unit A:** `admin` follows AD-25 ("Admin console and portal call only the admin API"), AD-23 (one `/api/v1`) and AD-16 (admin listener on loopback by default).
- **Unit B:** `http` follows AD-16: the portal is served on the public web host, and "admin endpoints reachable from the web host" is what AD-16 prevents; FR-23 says the admin API "accepts only per-Administrator tokens".
- **Divergence:** a User's browser on the web host cannot reach a loopback listener, and a User is not an Administrator. One team mounts `/api/v1` on the web host (breaking AD-16), another builds portal-only endpoints (breaking AD-25's "no private endpoints for one screen"). In MVP-B the Webmail "absorbs the portal pages" yet "calls only JMAP" (AD-25), and JMAP has no standard objects for App passwords, 2FA, sessions, Delivery history or the Spam metric, so a third copy appears as private JMAP capabilities.
- **Proposed rule (amend AD-16, AD-23, AD-25):** "The versioned API has two surfaces over one service layer: `/api/v1/admin` on the admin listener for Administrator principals, and `/api/v1/account` on the web host for the signed-in User scoped to their own account; the portal and the Webmail settings both use `/api/v1/account`, and no private JMAP capability duplicates it."

### H-21: Standalone CLI commands become a second writer [high]

- **Unit A:** the binary epic implements `tabellarius import`, `check`, `backup` and `keys` as CLI subcommands that link `migrate` and `store` and open the data directory themselves, which is the natural shape for a long-running import with progress output.
- **Unit B:** `serve` holds the single writer per store and allocates `seq` in its writer task (AD-3, AD-5).
- **Divergence:** SQLite lets both processes write under WAL locking, so nothing fails loudly; both allocate the same `seq`, both allocate UIDs, and the op log forks. AD-1 says `serve` is the only long-lived process but does not forbid a CLI from opening stores, and AD-23 only routes the CLI through the Unix socket for the admin API.
- **Proposed rule (amend AD-1):** "Only `serve` opens stores while it runs, enforced by an exclusive lock on the data directory; every CLI command that reads or writes a store goes through the Unix socket to `serve`, and `restore` and offline tools run only when the lock is free."

---

## C. Ownership gaps in the dependency graph

### H-22: No crate owns DNS resolution [medium, high for DANE]

- **Unit A:** `smtp` builds a `hickory-resolver` for SPF, DKIM, DMARC lookups via `mail-auth`.
- **Unit B:** outbound delivery builds its own for MX, TLSA and MTA-STS; `spam` builds one for DNSBL; `fetch` resolves and pins (AD-14); `dnscheck` checks records.
- **Divergence:** five caches against the NFR-1 memory budget, five DNSSEC validation configurations, and FR-7's "DANE is disabled with a visible warning when validation is unavailable" decided in one place and ignored in another; FR-7's "refused code counts as unavailable" implemented once.
- **Proposed rule (amend AD-2):** "An L2 `dns` crate owns the only resolver, its cache cap and the validation state; every crate resolves through it, and constructing another resolver is a `clippy::disallowed_methods` error."

### H-23: The dependency diagram cannot express writes the PRD requires [medium]

- **Unit A:** `acme` depends only on `tls` (AD-2) yet must persist certificates and the ACME account key in `global.db` (AD-4); `tls` depends only on `crypto` yet must read groups and cipher suites as "audited runtime settings" (AD-10).
- **Unit B:** `auth` must write audit entries for FR-21 events but does not depend on `audit`; `admin` must render Shadow-sample messages and manage Sending identities but depends on neither `mime`, `spam` nor `identity`; outbound delivery needs `fetch` for MTA-STS but `queue` does not depend on it; `http` must serve the content origin (bodies and attachments) without `store`.
- **Divergence:** one agent treats the diagram as exhaustive and writes certificates to files (breaking AD-4) or adds a `store` read inside `tls`; another adds edges freely. Both cite AD-2.
- **Proposed rule (amend AD-2):** "The diagram is exhaustive and versioned with the spine: adding an edge is a spine change; static data such as certificates and TLS settings is pushed into `tls` and `acme` by the binary through callbacks, never pulled; the content origin is served by one named crate."

### H-24: The content origin has two possible implementers [medium]

- **Unit A:** MVP-A `admin` and portal (FR-67) need sanitized bodies on the content origin and build signed URLs and a body endpoint inside `admin`.
- **Unit B:** MVP-B `jmap` and `webmail` build their own body and attachment endpoint for the Webmail.
- **Divergence:** two signing keys, two URL formats, two sanitizer call sites, exactly the "per-feature" drift AD-16 exists to prevent; Shadow-sample messages belong to no account, so "signed URLs bound to the account and the object" (FR-67) has no account to bind.
- **Proposed rule (amend AD-16):** "One `content` service (L2) owns URL signing, the content-origin routes and the call to the `mime` sanitizer; URLs bind a principal and an object, where the principal is an account or the Shadow sample store."

### H-25: Key material rule is unimplementable as written [medium]

- **Unit A:** `crypto` and `store::vfs` follow AD-9: "Only `store::vfs` and `crypto` touch key material".
- **Unit B:** `tls` must hand private keys to rustls; DKIM signing in the release path hands keys to `mail-auth`; `auth` holds TOTP seeds and the App password MAC key; `queue` signs `b+<token>` return paths and SRS; `identity` signs unsubscribe tokens; `audit` holds the chain MAC key; the content service holds the URL key.
- **Divergence:** each team either copies raw key bytes out of `crypto` (violating AD-9) or reimplements signing in `crypto` with a bespoke API; key types "do not implement `Debug`" only in the copy that `crypto` owns.
- **Proposed rule (amend AD-9):** "`crypto` exposes opaque handles (`MacKey`, `SigningKey`, `SealKey`) with operations, plus the adapters rustls and `mail-auth` need; no other crate ever holds key bytes, and the list of purpose labels is closed and kept in `crypto`."

### H-26: Notifications have no source for non-mutation events [medium]

- **Unit A:** `notify` follows AD-11 and reads `global.db` and `queue.db` op logs.
- **Unit B:** `acme` (no store dependency) fails a renewal; disk thresholds, clock drift and blocklist status are observations, not mutations; DNS check results are declared ephemeral (AD-5), so drift (FR-5) never reaches the op log.
- **Divergence:** these producers cannot call `notify` (it depends on `queue`, so `queue` cannot depend on it either), and they have no op to emit. Each invents a channel (a global `static`, a direct webhook call, a log line), and FR-90's required events are covered unevenly.
- **Proposed rule (amend AD-11):** "An `alerts` table in `global.db`, owned by a tiny L2 `alert` crate below every producer, records each alert as an op through `alert::raise`; `notify` consumes that table, and the binary injects `alert::raise` into crates that do not depend on `store`."

### H-27: Settings ownership versus entity attributes [medium]

- **Unit A:** `config` stores per-account quota and per-identity limits as settings keys (`queue.limits.identity.<id>.per_hour`) following the Settings convention.
- **Unit B:** `directory` stores quota on the account row; `identity` stores limits on the identity row.
- **Divergence:** quota is read from two places; the CR-4 TOML export either contains every account and identity or none; FR-15 per-domain quotas need a usage sum that lives in `global.db` while usage counters live in each `account.db` (`tabellarius check` verifies "quota counters"), so admission control reads stale or remote data.
- **Proposed rule (amend AD-23):** "Settings are only server-wide or per-domain policy keys; attributes of an entity (quota, limits, type) belong to the entity's owner; usage counters live in `account.db`, and the per-domain sum is a derived table refreshed from account events."

### H-28: Credentials of Sending identities have two owners [medium]

- **Unit A:** `auth` owns credentials in `global.db` (AD-4, AD-12 types include "Sending identity credential").
- **Unit B:** `identity` creates and deletes Sending identities "each with one or more credentials" (FR-47), and does not depend on `auth`.
- **Divergence:** `identity` writes credential rows itself, so the credential table has two writers with two hash schemes (FR-19 fast keyed hash versus argon2id).
- **Proposed rule (amend AD-12):** "`auth` is the only writer of credentials of every type; `identity` and `directory` request creation and revocation through `auth`."

---

## D. Protocol semantics

### H-29: HIGHESTMODSEQ can decrease after pruning [high]

- **Unit A:** `store` prunes deletion records after 30 days (AD-6, NFR-23).
- **Unit B:** `imap` computes `HIGHESTMODSEQ = max(membership.modseq, vanished.modseq)` exactly as AD-6 states.
- **Divergence:** a mailbox whose last change was an expunge 31 days ago sees its HIGHESTMODSEQ drop after pruning. RFC 7162 forbids a decrease; CONDSTORE clients conclude nothing changed and keep stale state.
- **Proposed rule (amend AD-6):** "Each mailbox stores a monotonic `highestmodseq` and a `vanished_floor` (the highest pruned modseq); QRESYNC requests below the floor get a full resync, and pruning is an op with an explicit cutoff."

### H-30: Event channels die with the writer handle [medium]

- **Unit A:** `store` closes per-account handles after 5 idle minutes (AD-3) and creates the broadcast channel with the handle.
- **Unit B:** `imap` IDLE holds "only a read connection" (AD-3) and a broadcast receiver (AD-11).
- **Divergence:** the next delivery reopens the handle with a new channel; the IDLE receiver on the old channel sees `Closed`, which is not `Lagged`, so the AD-11 resync path does not fire, and the Gmail app misses the FR-53 one-minute push.
- **Proposed rule (amend AD-11):** "The per-account channel lives in an account registry entry that outlives the writer handle while any subscriber exists; a receiver that sees `Closed` resubscribes and resyncs from `changelog`."

### H-31: JMAP object types whose state is not in `account.db` [medium, MVP-B]

- **Unit A:** `jmap` follows AD-6: "JMAP state strings are the account `seq`".
- **Unit B:** `EmailSubmission` lives in `queue.db`; `Identity` (Send-as), `MaskedEmail` (needed server-wide for SMTP resolution) and `Quota` limits live in `global.db`.
- **Divergence:** changes there do not bump the account `seq`, so `/changes` misses them, or the `jmap` team writes a changelog row into `account.db` from those flows without an intent (AD-27).
- **Proposed rule (amend AD-6):** "Every JMAP type maps to one store; a change in `global.db` or `queue.db` that a JMAP type exposes emits an idempotent `TouchChangelog` intent into each affected `account.db`, so the account `seq` stays the only counter."

### H-32: JMAP destroy versus IMAP expunge-to-Trash [medium]

- **Unit A:** `jmap` implements `Email/set destroy` per RFC 8621: the message is gone.
- **Unit B:** `imap` implements AD-7: expunging the last membership outside Trash moves it to Trash.
- **Divergence:** the same User action from a third-party JMAP client destroys mail an IMAP client would have kept; quota and Spam metric diverge. AD-7 binds only IMAP vocabulary.
- **Proposed rule (amend AD-7):** "AD-7's lifecycle is protocol-neutral: removing the last membership outside Trash by any protocol, including JMAP destroy and `mailboxIds` patches, moves to Trash; only an action on a message whose sole membership is Trash destroys it."

### H-33: The authentication matrix leaves JMAP open to the account password with 2FA on [medium, security]

- **Unit A:** `auth` follows AD-12: "the account password is refused on IMAP, SMTP and DAV once 2FA is on".
- **Unit B:** `jmap` lets third-party clients authenticate with HTTP Basic (FR-78).
- **Divergence:** JMAP is absent from the 2FA clause, so Basic with the account password is accepted, a full 2FA bypass for mail read and send. The same gap opens for `managesieve` and `eas` later.
- **Proposed rule (amend AD-12):** "The acceptance matrix is an allow-list per protocol with default deny: the account password is accepted only on the web sign-in (plus 2FA when on) and on non-web protocols only while 2FA is off; every new protocol starts with App passwords only."

### H-34: Vacation and Forwarding each have two homes [medium]

- **Unit A:** `sieve` implements the portal's vacation responder and simple Forwarding (FR-29) by generating Sieve in the User's script.
- **Unit B:** `jmap` implements `VacationResponse` (FR-78) as its own record; `directory` implements User Forwarding as an address expansion at RCPT time, like an Alias.
- **Divergence:** two vacation replies or none; RCPT-time forwarding never files spam to the forwarding User's Junk (FR-16) and escapes the redirect confirmation of FR-21.
- **Proposed rule (amend AD-3):** "Vacation state and User Forwarding are owned by `sieve` in `account.db`; the portal, JMAP `VacationResponse` and ManageSieve are views on that state; only Administrator Aliases and Catch-all expand at RCPT time in `directory`."

### H-35: Image validation and attachment extraction versus the sandbox and in-transaction FTS [medium, MVP-B and later]

- **Unit A:** the image proxy (FR-84) "validates the image before serving it", which a `jmap` story does with an in-process decoder.
- **Unit B:** AD-19: "the main process never decodes images".
- **Divergence, second pair:** FR-97 attachment indexing needs sandbox extraction, which is asynchronous, while AD-21 requires FTS rows to be written by `apply` in the same transaction as the message, so delivery waits on the sandbox (NFR-4) or AD-21 is broken.
- **Proposed rule (amend AD-19 and AD-21):** "Image validation is header and magic-byte inspection in process, full decode only in the sandbox; attachment-content indexing is a derived table (H-6) filled asynchronously by a sandbox-backed builder, not by `apply`."

---

## E. Lifecycle, audit and operations

### H-36: Audit pseudonymization breaks the MAC chain; audit writes are not tied to the action [medium]

- **Unit A:** `audit` chains entries with a KEK-derived MAC over the full entry, account id included (AD-18).
- **Unit B:** account deletion pseudonymizes the account in past entries (AD-18, FR-61); KEK rotation changes the MAC key.
- **Divergence:** rewriting the account field invalidates every MAC computed over it; checkpoints only cover pruning. Separately, `config` commits a setting change and then calls `audit::record` in a second transaction: a crash between them leaves an unaudited change, and since `admin` "only reads", the reason an Administrator typed (FR-70) has no way into the entry.
- **Proposed rule (amend AD-18):** "Entries store the account only as a keyed pseudonym from the start (the mapping lives in a deletable table) and the chain MAC is versioned by key generation; every mutating service API takes an `Actor { principal, reason, client }` and writes its audit entry in the same transaction as its op."

### H-37: Shadow mode sample has no store [medium]

- **Unit A:** `spam` keeps the encrypted sample (up to 5,000 messages, FR-35) in a `global.db` BLOB table.
- **Unit B:** `admin` labeling expects account-style blobs on the content origin; the sample recipients may not be accounts yet.
- **Divergence:** 375 MB of mail in `global.db` and its op log and backups, or a directory outside AD-4's tree ("nothing else is written there"); deletion at the end of Shadow mode means millions of row deletions instead of one key destruction.
- **Proposed rule (amend AD-4):** "`shadow/` is a store kind with its own DEK and blobs, journal-class (H-8), excluded from backups, and deleted by destroying its DEK when Shadow mode ends."

### H-38: Disk reserve blocks the operations that free space [medium]

- **Unit A:** `store` follows AD-8: "Below the disk reserve, writers answer temporary errors before starting a transaction."
- **Unit B:** `admin` deletes an account, empties Trash, or prunes retention to recover space; FR-64 requires reads and Administrator actions to keep working; FR-15 quota notifications must still be delivered.
- **Divergence:** every one of those is a writer transaction, plus its audit entry, so the server cannot dig itself out.
- **Proposed rule (amend AD-8):** "Each op declares whether it grows storage; below the reserve only growing ops from external input are refused, while shrinking, administrative and audit ops proceed within a small dedicated margin."

### H-39: Expand-then-contract over lazily migrated account databases [medium]

- **Unit A:** `store` migrates account DBs "on open plus a background sweep" (AD-22).
- **Unit B:** minor N+1 ships the contract step for a column minor N stopped using.
- **Divergence:** an account untouched during minor N (sweep interrupted, account suspended) is still on schema N-1 when N+1 arrives; N+1 refuses or misreads it. A lazy migration on open also triggers AD-22's "snapshot precedes every migration" on the hot path of an IMAP login.
- **Proposed rule (amend AD-22):** "An upgrade refuses to start a minor that contracts a schema while any store reports an older schema version; the pre-upgrade snapshot covers lazily migrated stores, so no snapshot runs at open time."

### H-40: Restore resurrects deleted accounts; account ids can be reused [medium]

- **Unit A:** restore (AD-26) of a set taken before a deletion brings the account back, including on a disaster restore after which nobody remembers the deletion; FR-63 `MVP-A+` per-account restore can do it into the live server.
- **Unit B:** `directory` allocates account ids as SQLite rowids (AD-3 conventions allow it), and SQLite reuses the highest rowid after a delete.
- **Divergence:** a GDPR deletion silently undone; a per-account restore or an audit pseudonym pointing at a different person who received the reused id.
- **Proposed rule (amend the Identifiers convention and AD-26):** "Entity ids are never reused (random 128-bit or `AUTOINCREMENT`); destroyed-account tombstones are written to the audit checkpoint sink off host, and restore re-applies every tombstone newer than its manifest before opening listeners."

### H-41: DEK rotation changes blob ids [medium]

- **Unit A:** `crypto` rotates an account DEK in the background (FR-60) and re-derives all subkeys, including the blob-id MAC key (AD-9).
- **Unit B:** `store` computes blob ids with the current key for dedupe and paths.
- **Divergence:** the same content gets a new id after rotation, dedupe stops working, and re-encrypting old blobs means renaming every blob and rewriting every row referencing it, which is an op per message.
- **Proposed rule (amend AD-9):** "The blob-id key is a per-account random key that never rotates, wrapped like the DEK; blob headers carry the sealing key generation, so rotation re-seals in place without renaming."

### H-42: Smaller ambiguities [low]

- **Limits in L0 versus settings in L2 (AD-15):** `types::limits` cannot read `global.db`; `mime` uses the constant while `smtp` passes the setting. Rule: `types` defines a `Limits` value with defaults, `config` produces a snapshot, callers pass it to L1 crates.
- **Policy inside `apply`:** a `store` story checks quota inside `apply` through a `moka` cache of the global setting, which is non-deterministic. Rule: `apply` never validates policy; admission happens in `prepare` (H-7) and ops carry the resolved values.
- **IMAP THREAD versus stored threads (AD-7):** RFC 5256 `THREAD=REFERENCES` computed per request groups differently from the never-merged stored threads. Rule: IMAP THREAD returns stored threads and the divergence is listed in the imaptest configuration (FR-54 pattern).
- **Server-generated strings:** decoded remote answers (FR-51) and DSN text are produced in Rust while AD-25 puts the EN/FR catalog in `frontend/`. Rule: the backend stores codes and parameters, and one catalog compiles into both Rust and the SPAs.
- **CLI principal:** FR-23 forbids tokens from changing 2FA, while FR-11's root-only 2FA reset goes through the same API over the Unix socket. Rule: principals are `AdminSession`, `ApiToken` and `LocalPeer { uid }` with an explicit capability matrix.
- **Sandbox client:** AD-19 defines the child, not the caller; P3 PDF preview and P4 AI each write a spawner, and sandbox memory escapes the NFR-1 gate measured on one process. Rule: one L2 `sandbox` client crate owns spawning, pooling, frame schema and a memory budget that counts children.
- **Retention pruning as ops:** AD-5 implies it, AD-17 does not say it; a `queue` story prunes Delivery history with a plain `DELETE`. Rule: every retention prune is an op with an absolute cutoff.

---

## Rules that contradict each other

| Rules | Contradiction | Finding |
| --- | --- | --- |
| AD-5 vs AD-22 | Op variants are append-only, never changed; expand-then-contract drops and changes meanings in the next minor. | H-2 |
| AD-7 vs AD-26 (and FR-98) | UIDVALIDITY never changes; restore and failover rewind UIDs. | H-4 |
| AD-7 vs AD-20 | Expunge from Junk is a User-origin Junk removal, which AD-20 trains as ham. | H-18 |
| AD-8 vs AD-27 | The only pre-`250` durable medium (spool) has an ephemeral key, so it cannot hold the intent multi-recipient delivery needs. | H-12 |
| AD-4 vs AD-13 | Queued bodies must survive restarts; the only listed non-account blob location is the ephemeral spool. | H-11 |
| AD-16 vs AD-23 and AD-25 | The portal calls only the admin API; the admin API is on loopback and must not be reachable from the web host; FR-23 tokens are Administrator-only. | H-20 |
| AD-25 vs FR-85 | The Webmail calls only JMAP but absorbs portal pages with no JMAP equivalent. | H-20 |
| AD-9 vs AD-10, FR-40, FR-19 | Only `crypto` touches key material; TLS, DKIM, TOTP and token signing need keys in other crates. | H-25 |
| AD-5 vs AD-21 | `apply` reads no other store; FTS rows written in `apply` need text that lives in the blob. | H-6 |
| AD-19 vs FR-84 | Main process never decodes images; the image proxy validates images. | H-35 |
| AD-21 vs FR-97 | FTS rows in the same transaction; attachment extraction is asynchronous in the sandbox. | H-35 |
| AD-18 (append-only, MAC chain) vs AD-18 and FR-61 (pseudonymize) | Rewriting entries invalidates their MACs. | H-36 |
| AD-1 vs AD-3 | `serve` is the only long-lived process, but CLI commands such as import are long-running and nothing stops them opening stores. | H-21 |
| AD-2 diagram vs AD-4, AD-10, AD-18 | `acme` and `tls` must persist or read state without a `store` edge; `auth` must audit without an `audit` edge; `http` must serve unsubscribe and content without `identity` or `store`. | H-16, H-23 |
| AD-6 vs FR-78 | One account counter; several JMAP types live in `global.db` and `queue.db`. | H-31 |
| AD-8 vs FR-64 | Writers refuse below the reserve; Administrator actions must keep working. | H-38 |
| AD-14 vs FR-4 `MVP-A+` and AD-23 | "ACME is the only other HTTP client", yet DNS provider APIs and the CLI over the Unix socket are HTTP clients. | low, fold into AD-14 wording |

## Consolidated proposed changes

New ADs:

1. **Op registry and codec** (H-1): owner and variant ids in `types`, fixed payload codec, `OpHandler` trait, CI uniqueness test.
2. **Local delivery service** (H-9): L2 `delivery` crate, the only builder of `DeliverMessage`.
3. **Entity authority across stores** (H-15, H-31): each cross-store entity names its authoritative store; changes elsewhere follow as intents.
4. **Shared resolver** (H-22) and **alerts** (H-26): L2 `dns` and `alert` crates.
5. **Content service** (H-24) and **sandbox client** (H-42).

Amendments:

- AD-1: data-directory lock; CLI goes through `serve` (H-21).
- AD-2: diagram exhaustive and versioned; push-style injection for `tls` and `acme` (H-23).
- AD-4: `queue/blobs/` and `shadow/` store kinds (H-11, H-37).
- AD-5: variant emission one minor after introduction, never-skip on unknown variants (H-2); `prepare` step in the writer (H-7); derived and journal classes (H-6, H-8); truncation at `min(snapshot, watermarks)` (H-5).
- AD-6: stored `highestmodseq` and `vanished_floor` (H-29); JMAP non-account types via changelog intents (H-31).
- AD-7: restore epoch and the single UIDVALIDITY exception (H-4); protocol-neutral lifecycle (H-32).
- AD-8: blob collection serialized with the writer (H-3); durable inbound record before `250` for multi-target mail (H-12); growth-aware disk reserve (H-38).
- AD-9: opaque key handles (H-25); non-rotating blob-id key (H-41); destruction flow with forced snapshot of shared stores (H-14).
- AD-11: account registry owns channels (H-30); consumers read the log behind watermarks (H-5).
- AD-12: allow-list matrix with default deny; `auth` sole credential writer (H-33, H-28).
- AD-13: source-to-entry-point table (H-10).
- AD-16, AD-23, AD-25: `/api/v1/admin` and `/api/v1/account` (H-20).
- AD-18: pseudonymous-from-the-start entries, `Actor` parameter, same-transaction audit (H-36).
- AD-20: single learner, Trash-aware training classification (H-17, H-18).
- AD-22: no contract while any store lags (H-39).
- AD-26: barrier manifest with open intents (H-13); tombstones re-applied on restore (H-40).
- Identifiers convention: ids never reused (H-40).
