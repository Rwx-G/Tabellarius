---
name: 'Tabellarius'
type: architecture-spine
purpose: build-substrate
altitude: initiative
paradigm: 'layered modular monolith: one process, domain services behind typed operations, single writer per store, deterministic operation log'
scope: 'Tabellarius mail server and webmail, whole system: MVP-A (Cutover and public-release gates) and MVP-B designed; P2 to MAT mapped, not designed'
status: final
created: '2026-12-06'
updated: '2026-12-06'
author: 'Romain G.'
binds: ['FR-1..FR-90', 'FR-91..FR-98 (mapped only)', 'NFR-1..NFR-33', 'CR-1..CR-5']
sources:
  - docs/prd/prd-tabellarius-2026-12-06/prd.md
  - docs/prd/prd-tabellarius-2026-12-06/addendum.md
  - docs/briefs/brief-tabellarius-2026-12-06/brief.md
  - docs/briefs/brief-tabellarius-2026-12-06/addendum.md
  - docs/briefs/brief-tabellarius-2026-12-06/research/architecture.md
  - docs/briefs/brief-tabellarius-2026-12-06/research/crates.md
  - docs/briefs/brief-tabellarius-2026-12-06/research/security.md
  - ../Lorica (read-only reference)
companions:
  - .memlog.md
  - extract-architecture.md
  - extract-lorica.md
  - extract-versions.md
  - reviews/
---

# Architecture Spine: Tabellarius

## Design Paradigm

A **layered modular monolith**. One binary, one process, one Tokio runtime. Crates form six layers. Protocol front-ends are thin adapters over domain services (ports and adapters). Every persistent change is a typed, deterministic operation applied by the single writer of its store and logged in the same transaction, so protocol counters, learning, audit, backup and future replication all read one ordered history.

```mermaid
flowchart TB
  L5["L5 binary: tabellarius (CLI, wiring, listeners, signals, sd_notify)"]
  L4["L4 applications: admin, webmail, migrate"]
  L3["L3 front-ends: smtp, imap, jmap, dav, http (later eas, managesieve)"]
  L2["L2 services: delivery, queue, identity, auth, directory, filters, pim, spam, search, content, notify, dnscheck, acme, fetch, tls, dns, audit, alert, config, store, vfs, sandbox, crypto"]
  L1["L1 pure codecs: mime, sieve, query, jmap-proto, dav-proto, third_party forks (mail-auth-tab, which signs with a clock, is L2)"]
  L0["L0 foundations: types"]
  L5 --> L4 --> L3 --> L2 --> L1 --> L0
```

## Invariants & Rules

`[ADOPTED]` marks a rule settled by the owner or by the final PRD; changing it goes back to the owner. Unmarked rules are architecture decisions recorded in `.memlog.md`; changing one is a spine update.

### AD-1: One process, no worker model [ADOPTED]

- **Binds:** all; NFR-1, NFR-2, NFR-3, NFR-7, NFR-14
- **Prevents:** per-protocol daemons or Lorica-style identical workers that split single-writer stores, push fan-out and the shared rate limiter into distributed state.
- **Rule:** `tabellarius serve` is the only process that opens stores while it runs. One multi-thread Tokio runtime, one task per connection, background jobs on the same runtime; blocking work (SQLite, fsync, blob I/O) runs on one bounded blocking pool, and argon2 behind a semaphore. Sizes (`min(cores, 4)` workers, 16 blocking threads, 2 concurrent hashes, confirmed by S4) live in `types::limits`; the process runs on glibc malloc (S4), whose arenas the systemd unit caps (`MALLOC_ARENA_MAX`) at `types::limits::GLIBC_MALLOC_ARENAS`, to which a test holds the unit. The only child processes are sandbox roles (AD-19). No external database, cache or daemon is required for a working server.

### AD-2: Crate layers and an exhaustive dependency allow-list

- **Binds:** all crates
- **Prevents:** protocol crates reaching into each other, codecs doing I/O, dependency cycles, silent new couplings.
- **Rule:** a crate may depend only on the crates its row lists below; the table is exhaustive and lives in `layers.toml`, checked in CI against `cargo metadata`. Adding an edge is a spine change. L3 crates never depend on another L3 crate. L1 crates are pure (no I/O, no Tokio, no clock, no randomness) and each has a fuzz target. Every crate may also depend on `types`. Crates that must raise alerts, read settings or follow the served host set (AD-16) without depending on `alert`, `config` or `directory` receive an `AlertSink`, a settings handle (traits in `types`) or a host-set handle (a `tokio::sync::watch` receiver of `types::host::HostSet`) injected by the binary. Crates live in `crates/<name>` as `tabellarius-<name>`; forks in `third_party/<name>-tab` (AD-24).

| Crate | Layer | May depend on |
| --- | --- | --- |
| `tabellarius` | L5 | every crate |
| `admin` | L4 | `http`, `delivery`, `queue`, `identity`, `auth`, `directory`, `filters`, `pim`, `spam`, `search`, `content`, `dnscheck`, `acme`, `tls`, `audit`, `alert`, `config`, `store`, `mime` |
| `webmail` | L4 | `http` |
| `migrate` | L4 | `delivery`, `directory`, `auth`, `identity`, `filters`, `pim`, `spam`, `audit`, `alert`, `store`, `mime`, `sieve`, `dav-proto` |
| `smtp` | L3 | `delivery`, `queue`, `identity`, `auth`, `directory`, `spam`, `tls`, `dns`, `fetch`, `audit`, `store`, `crypto`, `mime`, `smtp-proto-tab`, `mail-auth-reports-tab` |
| `imap` | L3 | `delivery`, `store`, `search`, `auth`, `directory`, `query`, `mime` |
| `jmap` | L3 | `delivery`, `queue`, `identity`, `directory`, `store`, `search`, `filters`, `pim`, `auth`, `content`, `fetch`, `query`, `jmap-proto`, `mime` |
| `dav` | L3 | `pim`, `auth`, `dav-proto` |
| `http` | L3 | `auth`, `content`, `identity`, `directory`, `tls`, `acme` |
| `delivery` | L2 | `queue`, `identity`, `directory`, `filters`, `pim`, `spam`, `search`, `audit`, `store`, `mime`, `sieve`, `dns` |
| `queue` | L2 | `identity`, `spam`, `directory`, `audit`, `store`, `crypto`, `mime` |
| `identity` | L2 | `auth`, `directory`, `audit`, `store`, `crypto` |
| `auth` | L2 | `directory`, `audit`, `store`, `tls`, `crypto` |
| `directory` | L2 | `audit`, `store` |
| `filters` | L2 | `directory`, `audit`, `store`, `sieve` |
| `pim` | L2 | `store`, `dav-proto` |
| `spam` | L2 | `pim`, `search`, `sandbox`, `dns`, `fetch`, `alert`, `store`, `mime`, `mail-auth-tab` |
| `search` | L2 | `store`, `query`, `mime` |
| `content` | L2 | `spam`, `audit`, `fetch`, `store`, `crypto`, `mime` |
| `notify` | L2 | `delivery`, `fetch`, `alert`, `store` |
| `dnscheck` | L2 | `identity`, `directory`, `acme`, `dns`, `alert`, `store` |
| `acme` | L2 | `tls`, `dns`, `alert`, `store`, `crypto` |
| `fetch` | L2 | `tls`, `dns` |
| `tls` | L2 | `dns`, `crypto` |
| `dns` | L2 | `crypto`, `mail-auth-tab` |
| `audit` | L2 | `alert`, `store`, `crypto` |
| `alert` | L2 | `store` |
| `config` | L2 | `audit`, `store` |
| `store` | L2 | `vfs`, `crypto` |
| `vfs` | L2 | `crypto` |
| `sandbox` | L2 | `types` only |
| `crypto` | L2 | `types` only |
| `mime`, `sieve`, `query` | L1 | `types` only |
| `jmap-proto`, `dav-proto` | L1 | `jmap-tools-tab`; `calcard-tab` |

Forks under `third_party/` are checked like crates: each may be used only by the rows that list it. Import routes are mounted on the admin surface by the binary, since `admin` and `migrate` share L4.

### AD-3: Single writer per store, typed operations only

- **Binds:** FR-60 to FR-66, NFR-11, NFR-12, NFR-15; every crate that persists state
- **Prevents:** two writers on one database, front-ends issuing SQL, two crates writing one table under different rules.
- **Rule:** `store` owns every database connection and one writer task per database; reads use a small read pool in WAL mode. Each table has exactly one owning crate (AD-4), an L2 crate or, for its import, import mapping and Cutover tables, `migrate`; the owner defines its operations; other crates use that crate's API, never its tables. L3, L4 and L5 crates never hold a connection or write SQL, except `migrate` for its own tables. Only `store`, `vfs` and the owning crate's code handed a `store::Tx` touch SQLite: op `apply`, derived-row builders, and the journal and ephemeral writers registered for its tables (AD-17); `migrate` is the one L4 crate handed a `Tx`, for its own tables only; `rusqlite` and `libsqlite3-sys` are restricted to `store` and `vfs` by `cargo deny` wrappers, and no crate other than `store` persists state until S1 exits. Per-account handles open lazily and close after 5 idle minutes; an IDLE session keeps only a read connection.

### AD-4: Store layout and table ownership

- **Binds:** FR-14, FR-21, FR-27, FR-35, FR-44, FR-45, FR-60, FR-61, FR-63, FR-65, FR-66, FR-75, FR-76, FR-82, FR-84, FR-85; `store` and every owning crate
- **Prevents:** state outside the known tree, a table with two owners or none, deletion or export that misses data.
- **Rule:** persistent state lives only in this tree under the data directory; each table group has the owner listed. Lifecycle classes are defined in AD-17.

```text
/var/lib/tabellarius/
  .lock                         exclusive lock held by serve (AD-30)
  server.keys                   wrapped server DEK generations, server lookup key and audit checkpoint signing key generations, sealed under the KEK, read before global.db opens (AD-9, AD-18)
  global.db                     server-wide state, under the server DEK
  queue.db                      outbound and inbound transit state, under the server DEK
  queue/blobs/                  queued and in-transit bodies, under the server DEK
  accounts/<id>/account.db      one account, under its DEK
  accounts/<id>/blobs/ab/cd/<blob-id>   immutable account blobs
  shadow/                       Shadow mode sample: own DEK and blobs, excluded from backups
  spool/                        in-flight DATA before 250 only, ephemeral per-process key
```

| Store | Table group | Owner | Class |
| --- | --- | --- | --- |
| `server.keys` | wrapped server DEK generations, server lookup key, audit checkpoint signing key generations and their public keys | `store` | key file (AD-9, AD-17, AD-18) |
| `global.db` | domains with the postmaster account and the MTA-STS mode of each, accounts with their state and attributes (quota, type, language), User preferences (undo window, single-key shortcut switch, theme), Send-as grants, Aliases, Masked aliases and their refusal records, Catch-all | `directory` | op-logged |
| `global.db` | credentials of every type, pending Activation links, WebAuthn and TOTP material, session revocations (ended session ids, per-account session epoch) | `auth` | op-logged |
| `global.db` | sessions (creation, idle renewal) | `auth` | journal |
| memory of the process, in no file | rate-limit state | `auth` | ephemeral |
| `global.db` | sign-in last use, authentication and security events | `auth` | journal |
| `global.db` | sign-ins with the credential of a Sending identity, refused ones included | `auth` | journal |
| `global.db` | Sending identities with their senders, sources and limits, DKIM keys, bounce, SRS and unsubscribe key rings (of the bounce keys the version, the generation of the server DEK and the times, never a key: each is derived, AD-9; an unsubscribe key is random and sealed under the server DEK, and sealed again when that rotates, for a derived one would hold its generation back for half a year) | `identity` | op-logged |
| `global.db` | keyring (KEK generation ids, wrapped per-account and Shadow DEK generations; never the server DEK) | `store` | op-logged |
| `global.db`, `queue.db` | intents, op logs, consumer watermarks, schema versions | `store` | bookkeeping |
| `global.db` | consistency check results | `store` | journal |
| `global.db` | import jobs and reports | `migrate` | journal |
| `global.db` | Cutover record (relay start, final delta, MX switch, SM-4 results, close) | `migrate` | op-logged |
| `global.db` | settings | `config` | op-logged |
| `global.db` | audit log (MAC chain, AD-18), signed audit checkpoints, audit pseudonym map | `audit` | op-logged |
| `global.db` | alerts | `alert` | op-logged |
| `global.db` | certificates, ACME account | `acme` | op-logged |
| `global.db` | what each account says of a sender, by keyed hashes, and of a text, by its fuzzy hash (`spam_votes`), and which accounts are closed, whose votes wait (`spam_silent_voters`); the reputation of a sender is counted from them for each copy | `spam` | op-logged |
| `global.db` | texts of spam known again, by their fuzzy hash (`spam_texts`): those of the Operator, and those the learner counts from the votes | `spam` | op-logged |
| `global.db` | server-wide spam statistics, made of the counts of the accounts once a day (AD-17) | `spam` | derived |
| `global.db` | rejection log, greylist (keyed hashes, no address) | `spam` | journal |
| `global.db` | reports of the Shadow modes that ended (counts, no personal data) | `spam` | op-logged |
| `global.db` | DNS check results | `dnscheck` | ephemeral |
| `queue.db` | outbound messages with their waiting recipients (`outbound_messages`, `outbound_recipients`, `outbound_accounts`), holds, inbound records, Delivery history (`delivery_records`, `delivery_events`), kept from the close of the message for the time a setting says, or from the refusal for a suppressed recipient that had no message | `queue` | op-logged |
| `queue.db` | delivery attempts (also the TLS-RPT source), transport fallback memory (`tls_fallbacks`, one row for each MX host), outbound limit counters | `queue` | journal |
| `queue.db` | the MTA-STS policies of the domains mail went to, until they expire (`mta_sts_policies`) | `queue` | journal |
| `queue.db` | DMARC evaluation rows for aggregate reports, without local recipient addresses | `queue` | journal |
| `queue.db` | Suppression lists (`sending_suppressions`, by identity and address: an entry is in the commit that ends its recipient) | `identity` | op-logged |
| `queue.db` | the recipients List mail was sent to (`sending_recipients`, by identity and address), noted in the commit of the submission and kept for 180 days after the last one: whom a link to unsubscribe is of, without an address in it | `identity` | op-logged |
| `account.db` | mailboxes, messages, memberships, threads, keywords, quota counters, changelog, vanished records, blob references, uploads | `store` | op-logged |
| `account.db` | op log, consumer watermarks, schema version | `store` | bookkeeping |
| `account.db` | full-text index | `search` | derived |
| `account.db` | the author of each message, by registered domain and address (`message_authors`): whether somebody wrote before (story 4.10) | `search` | derived |
| `account.db` | the last day the learner looked at, and from where on it learns (`spam_learning`, one row) | `spam` | op-logged |
| `account.db` | the messages the filter was wrong about (`spam_mistakes`, a row for each while the User does not take it back), how it judged each message there is (`spam_judged`), what it judged each week (`spam_weeks`) and since when that is counted (`spam_metric`, one row) | `spam` | op-logged |
| `account.db` | how many examples of each label have a token (`spam_tokens`) | `spam` | derived |
| `account.db` | the verdict of each message, as bytes only `spam` reads (`verdicts`) | `store` | op-logged |
| `account.db` | the messages an account learned from, with their label, hashed tokens and hashes of pictures (`spam_examples`): so many of each label, and longer than the message | `spam` | op-logged |
| `account.db` | address books, contacts and the addresses they are found by (`address_books`, `contacts`, `contact_addresses`); Collected recipients is a book with a role | `pim` | op-logged |
| `account.db` | what the names and the domains of the contacts look like (`contact_index`), made again with each version of Unicode | `pim` | derived |
| `account.db` | calendars | `pim` | op-logged |
| `account.db` | Sieve scripts, vacation, User Forwarding, redirect confirmations | `filters` | op-logged |
| `account.db` | JMAP Identities (id, address, display name, reply-to, signatures; plus-address Identities included) | `directory` | op-logged |
| `account.db` | per-sender remote image allowances | `content` | op-logged |
| `account.db` | import mapping (source Mailbox and message key to message and membership) | `migrate` | op-logged, pruned by an op with an explicit cutoff when the Operator closes the migration |
| `shadow/sample.db` | Shadow mode sample: messages with their verdicts and labels, counts | `spam` | journal, destroyed when the mode ends |

Backups go to a separate target (FR-63, AD-26). The Master key never lives in the data directory (AD-9).

### AD-5: Deterministic operation log for every store

- **Binds:** NFR-15, FR-98, FR-63, FR-87; `store` and every owning crate
- **Prevents:** state that replay cannot rebuild, op encodings that collide, races on store-derived values, replicas that diverge.
- **Rule:**
  - **Mechanism.** `store` defines an `OpFamily` trait and an envelope `(seq, family, variant, version, origin, actor, client, at, payload)`; family ids are registered in `types`, one per owning crate; payloads use `postcard` under an exact pin. Every op variant has a golden byte fixture in `store`'s tests; a codec upgrade must reproduce every fixture byte for byte. `seq` is strictly increasing, not contiguous (AD-6 import raise); consumers, backups and `tabellarius check` compare positions by order only. The binary assembles one registry that the writers, replay and `tabellarius check` share. A CI test fails on a duplicate `(family, variant)` or a renumbered variant.
  - **Same transaction.** Every persistent mutation of an op-logged table is an op, applied by its family's `apply` and appended to that database's `oplog` in the same transaction. A writer submission is an ordered batch of ops, possibly from several families, applied and logged in one transaction; owning crates expose functions that return ops for a caller's batch as well as functions that submit their own. `global.db`, `queue.db` and each `account.db` have their own `oplog` and `seq`.
  - **Determinism.** Callers resolve external inputs (clock, randomness, network results, spam verdict, Sieve outcome) before building the op. Inputs derived from the target store (UIDs, `seq`, thread choice, quota admission, dedupe) are resolved inside the writer in a `prepare` step serialized with `apply`. `apply` reads nothing outside its transaction: no clock, randomness, network, blob, setting cache or other store, and validates no policy.
  - **Derived rows.** A submission may carry derived rows (AD-17) that the writer writes in the same transaction without logging them; replay rebuilds them with their builder. Each op variant declares the derived tables it changes, and a batch without their rows (or with a table's rows twice) is refused before anything runs; each variant also declares whether it grows storage. A derived table whose builder name or version changed, or that is no longer registered, is dropped at open and rebuilt (story 1.12). A derived table may follow the ops of another family: it names the variants whose batches must carry its rows, and that family does not know it. It may consist of FTS5 indexes, the one kind of virtual table a schema creates. Its builder works at once, from the op-logged tables, or in steps that its family submits between other batches, each committed with the position it reached; a replay leaves a table built in steps empty and stale (story 3.9).
  - **Evolution.** An op variant is decodable in minor N and emitted only from minor N+1; a variant is never removed from the decoder while a retained backup can contain it. A binary that meets an unknown family or variant refuses to start, with a clear journal message naming the store and variant; it never skips and never restart-loops. Account stores open lazily, so `global.db` records every `(family, variant, version)` any binary has emitted, and a binary that cannot read one refuses to start without enumerating accounts (story 1.11).
  - **Retention.** The log is kept back to the older of the latest verified backup snapshot and the lowest durable consumer watermark (AD-11). Log growth past a threshold without a verified snapshot, and a consumer lagging past a threshold, raise alerts.
  - **Replay.** Replay sets every consumer watermark to the position it reached, so consumers do not repeat effects that the replayed ops already contain. Replay runs in chunked transactions onto an empty database, marks it in progress until derived tables are rebuilt (an unfinished replay refuses to open), and sets the watermarks a database holds for its own log; watermarks a target holds for another database's log are restored with that database by the backup story. Retention records the truncation floor, and a consumer below it gets a typed error instead of starting mid-log. A `seq` raise is capped at 2^62 (story 1.14).
  - **Proof.** CI property test: random op sequences on two empty stores give identical logical dumps of op-logged tables (derived, journal, bookkeeping and ephemeral excluded); replaying the test corpus onto an empty store matches the original.
  - **Progress counter.** The op log head (the `oplog` AUTOINCREMENT high-water in `sqlite_sequence`) doubles as each database's progress counter for freshness checks (AD-9); replay rebuilds it exactly.

### AD-6: One change counter per account drives every sync protocol [ADOPTED]

- **Binds:** FR-53, FR-58, FR-73, FR-78, FR-91; `store`, `imap`, `jmap`, `dav`, `migrate`, later `eas`
- **Prevents:** per-protocol counters that disagree after the same change, decreasing MODSEQs, JMAP types whose changes no client sees.
- **Rule:** the account `seq` is the only change counter. JMAP state strings and DAV sync tokens are the restore epoch (AD-26) plus the account `seq`; `Foo/changes` reads `changelog`. IMAP `MODSEQ` is per membership, set from `seq`; each mailbox stores a monotonic `highestmodseq` and a `vanished_floor` (highest pruned modseq). At the start of every import pass (the first, every delta and the final delta of the Cutover), before that pass writes any membership, `migrate` raises the account `seq` above the highest source `HIGHESTMODSEQ` read in that pass, by a `store` op carrying that value; a pass that reads a lower value raises nothing. Every imported MODSEQ therefore exceeds what Dovecot clients cached (FR-73). Each Mailbox stores `import_modseq` (0 when native), set by the `migrate` import op; an imported Mailbox starts with `vanished_floor` 0. A QRESYNC whose modseq is below `vanished_floor` or `import_modseq` answers `VANISHED` for every UID below `UIDNEXT` without a membership: true without a record, and cheaper for the client than a full resync. Change log and deletion records are pruned after 30 days by an op with an explicit cutoff. Every JMAP type maps to one store; a JMAP Identity is an `account.db` row (AD-4), unrelated to Sending identities. A change in `global.db` or `queue.db` that a JMAP type of an account exposes (EmailSubmission, MaskedEmail, Quota, and a grant, Alias or Masked alias change that removes an address, which deletes the matching Identity rows) adds a changelog entry to that `account.db` through an idempotent intent (AD-27).

### AD-7: Mail data model [ADOPTED]

- **Binds:** FR-53 to FR-55, FR-79, FR-81, FR-93
- **Prevents:** IMAP and JMAP disagreeing on what a label, a copy, a deletion, a flag or a conversation is.
- **Rule:** messages are immutable and have one or more mailbox memberships `(mailbox_id, uid, message_id, modseq, received_at)` with primary key `(mailbox_id, uid)`; `received_at` is that of the message, which never changes, so an index gives a page of a Mailbox by date without a sort. Keywords and system flags belong to the message, except `\Deleted`, which belongs to the membership. The lifecycle is protocol-neutral: removing the last membership outside Trash, by IMAP EXPUNGE, JMAP destroy or a `mailboxIds` patch, moves the message to Trash; only removal of a message whose sole membership is Trash destroys it. A Mailbox below Trash counts as Trash, since some clients delete a folder by moving it there: what is expunged in it is destroyed (owner, 2026-12-23). No Mailbox with a role ever goes below Trash, by its own rename or with one above it. Two exceptions destroy instead, on every protocol (owner): a draft superseded by a save of the same draft (FR-54), so automatic draft saves never fill Trash while a draft the User deletes still goes there. A save is a `\Draft` message appended to, or created in, the Drafts-role Mailbox, by any origin but `Import`; a COPY or MOVE there is none. The message destroyed is the one message carrying `\Draft` that the op removes, whose last membership is in Drafts, added before the latest save, which is still there and is a version of the same draft (it has the same Message-ID, or the same `In-Reply-To` and the same base subject, where two without one are equal), and removed by EXPUNGE, JMAP destroy or a `mailboxIds` patch within 60 s of that save, by op `at`. One save supersedes one draft at most: the first removal of a draft from Drafts spends it. Every doubt goes to Trash: a version whose subject the User changed, several drafts in one op, or an op with as many messages as one may have, which may be a slice of a longer removal. `prepare` resolves this on the state the op finds, that is after the ops before it in its batch, so `\Draft` and `\Deleted` changes never share a batch with the removal that follows them: a front-end never puts STORE and EXPUNGE in one batch; and a removal with origin `Import`, which mirrors the source. The draft rule binds IMAP from story 3.7 and JMAP alike. COPY adds a membership, MOVE changes it; a Mailbox holds at most one membership of a message, so a COPY or MOVE onto an existing one adds nothing, reports its UID in COPYUID and clears its `\Deleted` (S5); a MOVE into the same Mailbox gives the message a new UID there and the old one vanishes, since the membership found is the one being moved; `\Deleted` is copied with the other flags and lives on each membership independently. Threads are assigned at insert from references and normalized subject and never merged; the subject is that of RFC 5256, without the reply and forward prefixes clients write in other languages either, since a message keeps its thread for ever; IMAP THREAD returns stored threads. UIDVALIDITY is per mailbox and changes only at a restore epoch (AD-26). It is fixed when the Mailbox is created: the time of the batch in seconds, or one more than the last one given in the account when that is higher, so no two Mailboxes of an account ever have the same one, a destroyed one included. A new account has one Mailbox of each of the six roles, whose values are set apart in `global.db` when the account is created, above those of the account before it, so accounts created in the same second share none and one address that passes from one to the other is no confusion for a client (story 2.5). Names follow RFC 9979. A Mailbox name is kept in NFC, for lookup as for creation, and holds no character that shows nothing, but for U+FE0F after a character that shows and U+200C or U+200D between two, which emoji and scripts need, and no level that starts or ends with white space; names that differ by case alone are two Mailboxes, but for the Inbox.

### AD-8: Write ordering, acknowledgement and blob collection

- **Binds:** FR-24, FR-64, NFR-11, NFR-12
- **Prevents:** a success reply for data a crash can lose, rows without blobs, a server that cannot free its own disk.
- **Rule:**
  - **Order.** Encrypted spool, blob written to a temporary file, fsync, rename, directory fsync, then the database commit with `synchronous = FULL`, then the protocol success reply.
  - **Inbound acknowledgement.** Recipient resolution, Sieve, vacation and User Forwarding are evaluated before the reply. Mail whose targets are one account store and no outbound copy answers `250` after that account's commit. Any other mail (several accounts, an Alias with an external target, a forward, a Sieve redirect or a vacation reply) answers `250` after one `queue.db` inbound record and its body in `queue/blobs/` are durable, then fans out through `delivery` as idempotent intents (AD-27). The spool never holds anything after `250`. A sender waits ten minutes for that reply (RFC 5321, section 4.5.3.2.6), so a message that is not read to its end and judged within `SMTP_DELIVERY_TIMEOUT` is given up with a temporary error and cannot be stored afterwards. Before anything of it is stored, `delivery::Reception` asks once whether the message was given up: from there on the commit is waited for and the reply says what became of it. The server layers of the spam filter are asked before that point, and what they find goes into the inbound record, so no copy is refused after the `250` (story 4.1). Both ways keep the promise of that `250`: `delivery::Reception` alone chooses between them, and `smtp` hands it the accounts of every recipient. The accounts are looked at again when the message has its turn to be stored. When every one was closed since `RCPT`, the message is refused for good; when none takes mail and one of them is missing, that is a fault of the server, thus a temporary error (story 2.10). One account that takes mail is enough for a record, and those closed by then or before their copy get none. While `limits::INBOUND_OPEN_RECORDS_MAX` records are open, mail that needs a record gets a temporary error and an alert says so; mail for one account goes on.
  - **Submission acknowledgement (story 5.2).** The order is the same: the body once in `queue/blobs/`, then one commit of `queue.db` with the message, a Delivery record for each recipient, the external ones as due and, when some are local, an inbound record with the intent of its fan-out, then the reply. Both rows name the same body, which goes when the last of them closed. When a commit fails, `delivery::Submissions` says whether nothing is stored or whether that is not known. The latter is a temporary error too, so the client may send again, and both messages then leave.
  - **Quota.** A recipient whose account is already at quota, or whose declared `SIZE` exceeds the remainder, is refused at RCPT with a temporary error. At end of data the temporary error applies when the message has one target account; with several targets, a target the message itself pushes over quota is handled as below, since SMTP has one end-of-data reply per transaction (FR-15, owner-confirmed); the overshoot is bounded by the maximum message size and the next message is refused at RCPT.
  - **After `250`.** A step that fails after the reply never sends a report back: an over-quota recipient is delivered and the event recorded and notified (FR-15); a Sieve `reject` becomes a discard with a record (FR-29); below the disk reserve the inbound record is held and retried for a bounded time with a Delivery record. FR-29's "single recipient" means one RCPT that resolves to one target.
  - **Blob collection.** Blob deletion runs inside the account writer: references (message rows, uploads) are re-checked in the same step that deletes, and a write that reuses an existing blob records its reference in that same step. Queue entries never reference account blobs; a submission copies its body into `queue/blobs/`. Unreferenced blobs are deleted after a 24-hour grace, except a queue blob its owner releases: its id is never drawn again, so nothing can start to name it, and its file is deleted right after the commit that dropped the last reference, by the queue writer, which re-checks that no row names it (story 2.12); what a crash leaves goes with the collection. Tables register their blob-reference columns (checked to exist at open; SQLite is built with `SQLITE_DQS=0`); the writer refuses a reference `apply` writes that `prepare` did not check; collection lists outside the writer, deletes in bounded writer steps that re-check each file, and needs the grace by wall time plus an earlier pass at least an hour before by the monotonic clock. Queue blobs carry their own `QueueBlobId` and only the server DEK (story 1.15).
  - **Disk reserve.** Each op declares whether it grows storage. Below the reserve (FR-64), only growing ops from external input (SMTP DATA, APPEND, uploads, imports) are refused with a temporary error. Shrinking, administrative, audit and notification ops proceed down to a smaller hard floor, below which every write stops.

### AD-9: Encryption at rest and key hierarchy [ADOPTED]

- **Binds:** FR-3, FR-14, FR-60, FR-61, FR-63, FR-65; `crypto`, `vfs`, `store`
- **Prevents:** plaintext metadata or index pages on disk, keys copied into feature crates, a KEK rotation that rewrites every database, rotation that renames blobs, keyed lookups that stop matching after a rotation, two copies of the server DEK.
- **Rule:**
  - **Hierarchy.** The Master key (KEK) has generations and comes only from a systemd encrypted credential. KEK generations wrap a server DEK (`global.db`, `queue.db`, `queue/blobs/`, server-side token and URL keys, audit MAC) and per-account DEK generations; `shadow/` has its own DEK. Wrapped server DEK generations and the audit checkpoint signing key generations (AD-18) live only in `server.keys` beside `global.db`, each entry sealed under one live KEK generation with format version and generation ids, replaced atomically (temporary file, fsync, rename) by `store` only at setup and on KEK, server DEK or checkpoint key rotation, and copied outside the seal into every backup set (AD-26); S2 fixes its byte format. Per-account and Shadow DEK generations are wrapped in the `global.db` keyring, which never holds the server DEK. A KEK rotation is complete only when `server.keys` and the keyring both name the new generation; retirement reads both. Every working key is derived from a DEK with HKDF-SHA-256 and a label from a closed list kept in `crypto`, never from the KEK, so KEK rotation re-wraps only. DEK rotation keeps several generations live until no item names the old one. The per-account blob-id key is random, wrapped like a DEK, and never rotates.
  - **Queue bodies (owner).** Queued and in-transit bodies in `queue/blobs/` are sealed under the server DEK, not a per-account key (FR-60). Account destruction does not crypto-erase its still-queued messages; they expire with the queue.
  - **Keyed lookups.** A keyed hash used for lookup (credential verifiers, session and API token hashes, recovery codes, Activation links) records the key generation it was computed under; a lookup tries every live generation, newest first, and a matching row is re-hashed under the newest generation on its next successful use. A server DEK generation is not retired while a keyed-hash row names it; rows with a bounded life (sessions, links, tokens) expire. Permanent lookup records (deleted Masked alias refusal records, FR-14) use the server lookup key: random, sealed under the KEK in `server.keys`, never rotated.
  - **Items.** Every encrypted item carries format version, algorithm, key generation and nonce. Blobs are sealed in 64 KiB AES-256-GCM chunks with chunk index and final-chunk flag as associated data; a blob id is HMAC-SHA-256 of the plaintext under the blob-id key, so rotation re-seals in place. Each blob has a random salt in its header and its own sealing key derived from the DEK with that salt, chunk nonces are the chunk index, and the final chunk's associated data binds the blob id (opening takes the expected id) or, for an item, a caller context, so spliced chunks, swapped blobs and moved items fail (story 1.8). A sealer that hits any error refuses every later call. Equal ids within an account reveal equal plaintexts, and the sealed length reveals the plaintext length.
  - **Pages.** Database pages are encrypted by the `vfs` crate through aws-lc-rs; S2 fixes the nonce scheme (AES-256-GCM-SIV or bounded subkeys) and the reserved bytes, and the VFS implements the WAL shared-memory methods. SQLite temporary storage is in memory (`SQLITE_TEMP_STORE=3` at build time). The full-text index lives inside the encrypted `account.db`.
  - **Handles.** Only `crypto` decrypts key bytes. It hands out opaque handles (seal, MAC, signer, rustls signing key) that do not expose bytes, do not implement `Debug` and zeroize on drop.
  - **Shredding.** Account deletion destroys the account DEK generations after the FR-61 grace period (AD-26 for shared stores). The end of a Shadow mode destroys the Shadow DEK in the `global.db` batch that has its report, its audit entry and the emptied setting; the files of `shadow/` go after that, and a start removes those that no live key opens. The first copy of a later mode makes another DEK (story 4.15).
  - **Freshness (story 1.20).** Page sealing proves a page was written by Tabellarius, not that it is the latest. Each database records the others' progress (restore epoch, op log head, AD-5): `global.db` records `queue.db` and every account, `queue.db` records `global.db`, each account records both. A copy more than `FRESHNESS_RECORD_POSITIONS` positions behind a record is refused at open (`StaleCopy`). A legitimate restore goes through a new restore epoch. A rollback inside the window and a rollback of the whole data directory are documented residuals (`docs/security/threat-model.md`; owner decision 2026-12-21, no external counter planned).

### AD-10: One cryptographic provider and post-quantum posture [ADOPTED]

- **Binds:** NFR-18, FR-6, FR-41, FR-60; `crypto`, `tls`, `deny.toml`
- **Prevents:** a second TLS or cipher library slipping in through a feature flag; stored data a future quantum attacker can decrypt; algorithms frozen into formats; per-crate TLS settings.
- **Rule:**
  - **Provider.** aws-lc-rs provides all TLS, AEAD, MAC, KDF, signature and DNSSEC primitives; TOTP is computed in `crypto` on aws-lc-rs HMAC. The only other cryptographic code is password hashing (argon2id, verifiers for imported legacy hashes) and the WebAuthn verifier, restricted by `cargo deny` wrappers (owner reading of NFR-18). `ring`, `openssl` and `openssl-sys` are denied in `deny.toml`; a crate bundling its own cipher needs an owner decision and a crate-scoped exception.
  - **TLS configuration.** `tls` alone builds rustls server and client configs, from groups, suites and floor held as audited runtime settings. Construction elsewhere is a `clippy::disallowed_methods` error.
  - **Transport.** TLS 1.2 minimum, 1.3 preferred. X25519MLKEM768 is offered first on every listener and outbound, never post-quantum groups alone on SMTP. Outbound retries once with an explicit classical group list and remembers it 7 days per MX host (FR-41). An opportunistic destination that fails TLS gets one plaintext retry (owner, NFR-18; SM-C4 counts it as a counter-metric), never under DANE, MTA-STS `enforce` or a TLS requirement, recorded in Delivery history, and remembered like the classical fallback only when the peer refused the protocol version (decision of 2026-12-31). The order is one value (`smtp::outbound`, story 5.8): at most three connections to one address, as offered, classical, plaintext, each with its own attempt row, and the last one over TLS before plaintext with every default classical group and suite after those of the settings; whether plaintext is among them follows from the policy and the message alone, before the first one. A server that refuses `EHLO` or `MAIL` in plaintext after its TLS failed defers the mail and never bounces it. What a server has to prove is one choice for each MX host (`smtp::outbound::decide`, stories 5.6b and 5.7b): its TLSA records first, then the MTA-STS policy of the domain, then nothing; where the MX answer is not `Secure`, a policy in `enforce` has to name the host before its records count; inbound, the `Received` header the server adds records the transport, with the version and the cipher of a TLS session (story 2.11), and plaintext is recorded in Authentication-Results too (NFR-18).
  - **Port 25 below TLS 1.2 (owner).** TLS 1.0 and 1.1 are never offered or accepted on any port. On port 25 only, inbound and outbound, a peer that offers nothing above TLS 1.1 exchanges mail in plaintext unless MTA-STS `enforce` or DANE requires TLS for that destination, and the session is recorded as plaintext; submission, IMAP and HTTPS never fall back to plaintext.
  - **At rest.** Symmetric 256-bit keys only. No public-key envelope protects stored or backed-up data; the Recovery bundle is a 256-bit key or an argon2id-derived passphrase covering every KEK generation a retained backup still needs. Any asymmetric wrapping added later is hybrid ML-KEM plus X25519 (FR-60). Certificate and DKIM key types are settings, so DKIM2 signatures (watched, Deferred) fit without a format change. Audit checkpoints are signed with Ed25519 (AD-18); each checkpoint key generation records its algorithm, so a post-quantum signature replaces it without a format change.

### AD-11: Events are post-commit hints; durable consumers read the log

- **Binds:** FR-31, FR-53, FR-78, FR-90; `store`, `imap`, `jmap`, `dav`, `spam`, `notify`
- **Prevents:** a consumer acting on rolled-back state, missed events when a handle closes, learning gaps when a consumer lags.
- **Rule:** each account has an event channel held in an account registry entry that outlives the writer handle while a subscriber exists; it is published only after commit and carries the new `seq`. Sessions (IMAP IDLE, JMAP push, DAV) re-read the store by `seq`; a receiver that lags or sees the channel close resubscribes and resyncs from `changelog`. Durable consumers (spam learner, `notify`, later replication) read the op log behind watermarks (bookkeeping class). A consumer keeps one watermark per store it writes to, advanced in the same transaction as its effects in that store, and its effects are idempotent on the source `(store, seq)`; a crash between two target stores therefore replays only the missing half.

### AD-12: One authentication service

- **Binds:** FR-10, FR-11, FR-17 to FR-23, FR-25, FR-47, FR-78, FR-91, NFR-23; `auth`
- **Prevents:** a protocol accepting a credential another refuses, 2FA bypass through a forgotten protocol, authentication before TLS, timing differences that reveal accounts.
- **Rule:** every front-end authenticates through `auth::authenticate(credential, protocol, peer, transport)`, where `transport` is a proof type only a TLS-established connection can construct, so plaintext authentication does not compile. The proof type lives in `tls`, which makes it only from a connection whose handshake is over, and `auth` re-exports it, so a front-end that may not depend on `tls` passes on the one the binary gives it. The acceptance matrix is an allow-list per protocol with default deny: the account password is accepted on the web sign-in (with 2FA when on) and on other protocols only while 2FA is off; Administrator accounts are refused on IMAP, SMTP, DAV and JMAP; a new protocol starts with App passwords only. An App password is accepted on the protocols of its scopes alone, for an active User, with 2FA on or off, and never on the web; no account signs in to submission before epic 8, whatever the scopes; it has at least 128 bits of entropy, is stored only as a keyed hash under the closed HKDF label `app-password` with its key generation (AD-9), keyed for its account, and is looked up before any argon2id turn is asked for, while a miss costs what a wrong password does. A successful sign-in returns a grant the session holds: it ends, after the commit, when the credential it rests on is revoked or replaced, or its holder is stopped (an account suspended or closed, a Sending identity suspended, deleted or given other sources), and the session ends with it. `auth` is the only writer of credentials of every type. Activation links are a credential type issued by `auth`: at least 128 bits of entropy, stored only as a keyed hash under the closed HKDF label `activation-link` with its key generation (AD-9), bound to the principal type it was issued for, accepted only by the redemption route of that principal's surface (AD-31) and never by `authenticate`; the other surface answers as for an unknown link, and failed redemptions count in the rate limiter. The token travels in the URL fragment and is posted to the redemption route, so no request log or `Referer` carries it. Redemption deletes the record in the batch that sets the password, issuing a link deletes the account's previous one, and expired links are purged by an op with an explicit cutoff (FR-10, NFR-23). Redemption yields one of three outcomes decided by `auth`: an enrollment-only principal, accepted by the TOTP enrollment and sign-out routes only (an Administrator, or an account whose 2FA was reset and whose policy requires it); a full session where the acceptance matrix accepts the principal on that surface (a User with 2FA off); or no session (2FA on). A full session that a redemption opens, directly or at the end of the TOTP enrollment it requires, counts as a fresh re-authentication (AD-31). Password sign-in of an Administrator without enrolled TOTP yields the same enrollment-only principal. A credential of a Sending identity is accepted on submission alone, while the identity is active and from its sources; it is a keyed hash under the closed HKDF label `sending-credential`, keyed for its identity, and otherwise treated as an App password. Who signed in is a holder, an account or a Sending identity: the principal type is one of accounts, and each front-end but submission refuses the other holder. A login without `@` names an identity. `auth` asks for the name, the state and the sources of an identity through a trait that `identity` implements. `identity` requests creation and revocation through it, under the turn its own changes take, and puts the revocation of all credentials of an identity in the batch that deletes it; account creation and deletion are orchestrated by `admin`, `migrate` and the account destruction job in `admin`, which put `directory` and `auth` ops in one batch. One rate limiter of `auth`, keyed by the address typed and by IP prefix (/24, /64), serves every protocol and spares sources with a recent successful sign-in from the limit of the address (FR-20). It is code of its own and not `governor`, which cannot look at a limit without using it up, cannot give an attempt back, and keeps its keys without a bound. An attempt is charged before any hash, and given back when it succeeds or the server could not judge it; a wrong password that is repeated over one protocol is charged once; an App password is looked up first and no failure limits it. A sign-in that is limited is told so with the time to wait, the same for an address without an account. The state is ephemeral, in tables of a fixed size under keys drawn by the process; the known sources are read back from the journal at the start, and only security events and aggregates are persisted. The journal of `auth` holds the successes as a count per account, protocol and source network for each hour, within a bound of rows for each account, and failures as counts per account (or none), protocol and peer over each journal interval, in a bounded number of rows per interval and per hour, past which they join one row of the hour without account or peer. Unknown accounts cost the same time as known ones. Directory lookups go through a `directory` trait backed by an in-memory snapshot rebuilt after each directory op (LDAP plugs in behind it in P4).

### AD-13: Every outgoing message enters through `delivery`

- **Binds:** FR-10, FR-16, FR-29, FR-38 to FR-52, FR-57, FR-83, FR-90, NFR-22, CR-5; `delivery`, `queue`, `smtp`, `jmap`, `identity`, `admin`
- **Prevents:** a send path that skips limits, DKIM, TLS policy, SRS or Delivery history; forwards that escape account limits.
- **Rule:**

| Source | Entry point | Limits applied |
| --- | --- | --- |
| Submission (SMTP 465/587, JMAP, local `sendmail` at `MVP-A+`), Sieve redirect, vacation reply, User Forwarding | `delivery::submit` with an `origin` | account or identity limits, suspension, outbound spam check, server ceiling and warm-up cap |
| Alias with an external target | `delivery::submit` with origin `AliasForward` | server ceiling, warm-up cap and a per-Alias limit |
| DSN, DMARC and TLS-RPT reports, external notifications, Activation link mail (`admin`) | `delivery::send_system` | server ceiling |

`delivery::submit` (`delivery::Submissions::submit` in the code) records Collected recipients (`pim`) and splits local and external recipients on one snapshot of the directory: external ones are enqueued in `queue.db`; local ones get their copies through the `FanOut` flow of an inbound record of the same commit, even when there is one alone (story 5.2), so no crash makes a copy twice, and a Hosted domain is never queued for another server. `queue::Outbound` gives each due message to one attempt at a time, by recipient domain, and commits what the attempt gave for each recipient. A held or scheduled submission is enqueued whole and split at release. The outbound worker lives in `smtp` (`smtp::outbound::Delivery`): it claims due entries and delivers them to external recipients (MTA-STS policies through `fetch`, which `smtp` keeps in the journal table of `queue`, so that neither has an edge to the other). One function decides, from the message, the policy and the authorities of the system, whether the message may go to a server and what the connection has to be, before it is made, and a connection is reused only under the same decision. Under MTA-STS `enforce` a server that cannot be as the policy asks is left, a policy that cannot be told defers, and no policy makes a failure permanent (story 5.6b); one function makes the messages that leave from a claim. What a server said is committed before its connection does anything else, so a crash between the two sends the message again and never loses it (story 5.4b). The worker emits DSNs and delay notices through `delivery::send_system`; `queue` never calls `delivery`. Queue entries carry the state the scheduler needs (DSN parameters, identity, `hold_until`, TLS requirement and the last TLS outcome, retry and expiry), the inbound authentication results and a per-hop envelope chain for forwards; attempt telemetry and outbound limit counters are journal tables, so a restart does not reset limits. The counters are `queue::SendingCounts` (story 5.3): `submit` takes the places of a message with a count of a Sending identity, and a message that is not stored gives them back; a kill loses the counts of one group commit at most. The session of submission lives in `smtp` (`serve_submission`), on ports 465 and 587: it checks the envelope sender and `From` against the senders of the identity, and hands over a header that names neither the blind recipients nor where the client is. `queue.db` is the authority for held and scheduled messages: cancel, edit and release are `queue` ops issued through JMAP and the account API, whose effect on `account.db` follows as an intent; over IMAP the Scheduled Mailbox is read-only. Activation link mail leaves from the `postmaster` address of the account's Hosted domain (for Administrators, the oldest Hosted domain by creation; with none, the link is only shown). It is enqueued after the link commit and is not an intent, since the plaintext link is never stored: a crash in between leaves a pending link without mail, shown pending in the console for the Administrator to reissue. It is submitted with `NOTIFY=NEVER` and `RET=HDRS`, its queue body is deleted at delivery or expiry, and the link never enters a log, a Delivery record or the audit entry, which names the target address by pseudonym (AD-18). Aggregate reports (FR-44 `MVP-A+`) go to `mailto:` targets through `delivery::send_system` and to TLS-RPT `https` targets through `fetch`, carry no local recipient address, are declared in the egress registry (AD-14), belong to the NFR-22 closed list of outside contacts (owner) and can be switched off by a setting. Nothing leaves while the setting `outbound.sending` is `off`, its default and what any damaged value reads as: only the route that judges a Preflight report turns it on, with the names of the checks that were overridden. `dnscheck` holds those names, the decision and the watch of the reverse DNS of the IPv6 source, which is used only from the very address that passed. The worker gets the state and that address as live handles from the binary, so `smtp` has no edge to `dnscheck`. DKIM signing (and ARC sealing on forwards at `MVP-A+`) happens at release, at each attempt, as its last step: what the SMTP client sends is of a type that step alone makes, and nothing stores a signature (story 5.5b). `mime` canonicalises and holds the lists of the signed fields, `crypto` hashes and signs, `smtp` puts them together; the verifier of the fork stays a second opinion, without an edge from them. A `match` over the origin of the entry says whether the server vouches for its `From`, and what is passed on for others is not signed. A domain without a key that signs has its mail leave unsigned with one alert; one whose keys do not open has it wait. Delivery picks DANE, then MTA-STS `enforce`, then opportunistic TLS (AD-10). Forwards carry an SRS-rewritten envelope sender; identity mail a signed `b+<token>` return path at the domain of `From`, made for each recipient at each attempt, so each has a transaction of its own, while one signature holds for them all (story 5.9b). A copy of List mail has a `List-Unsubscribe` of its recipient, so its signatures are its own: the body and the common headers are hashed once, and one copy is made at a time, above the one body that is stored (story 5.12). At RCPT, bounce-token and SRS addresses are checked first, their MAC verified with versioned keys owned by `identity`. Mail to a bounce token never reaches `delivery`: `smtp::Bounces` reads the report in memory and commits the `bounced_async` state of the Delivery record in `queue.db`, or changes nothing. The same door takes mail to `u+<token>@`, the address of an unsubscribe: none of the message is looked at, and at its end `queue::Unsubscribes` puts the recipient on the Suppression list, in one commit with the event on the Delivery record. The link of a copy calls the same function.

### AD-14: One fetcher for externally supplied URLs [ADOPTED]

- **Binds:** NFR-19, NFR-22, FR-36, FR-41, FR-83, FR-84, FR-90; `fetch`
- **Prevents:** SSRF through a second HTTP client; outside contacts the Admin console cannot list.
- **Rule:** `fetch` is the only client for URLs that come from outside (MTA-STS policies, one-click unsubscribe, image proxy, webhooks, HTTP reputation services). It asks a named host over HTTPS on port 443 only, resolves it through `dns` once for each hop, checks every address and refuses the hop when one is refused, and dials only an address of the type the check makes. Refused are the NFR-19 ranges, the ranges that carry an IPv4 address (6to4, Teredo) and the metadata services on public addresses. Each request says whether redirects are refused, as RFC 8461 has it for a policy, or followed, each checked as the first URL. It caps the requests at once, the addresses dialed for a host, redirects, header, body, the bytes of a whole answer and the time of all hops together, and sends no cookie, no `Referer` and no version. The audited allow-list of private webhook addresses comes to it with webhooks: until then nothing lets a private address through. It also reads, applies and refreshes MTA-STS policies, and owns no table: the caller keeps them through a trait (`smtp`, in the journal table `mta_sts_policies` of `queue`), and a failed refresh never weakens one in force. A policy is refreshed at half of its time at the latest, and a fault of this server is told apart from a failure of the domain. The only other HTTP clients are `acme`'s CA client and DNS provider API clients, built from `tls` client configs, and the CLI's Unix-socket client. Direct client construction elsewhere is a `clippy::disallowed_methods` error. Every outside destination class (HTTP, DNSBL, fuzzy-hash service, outbound DMARC and TLS-RPT aggregate reports) is declared in one static egress registry in `types` with what it discloses; it is the NFR-22 closed list of outside contacts, and the Admin console reads it. Each reputation service is one entry of a catalog in that registry, with its terms by Install type, the date they were read, its codes and its test entries; a service outside of it is not asked, and alerts, errors, metrics and logs name it by its catalog name, never by the zone, which may hold a key.

### AD-15: Hostile input containment

- **Binds:** NFR-9, NFR-14, NFR-16, NFR-17, FR-25; every parser and front-end
- **Prevents:** one message or connection taking down the process; limits that differ by protocol; `unsafe` spreading.
- **Rule:** every crate sets `#![forbid(unsafe_code)]` except `vfs`, which uses `#![deny(unsafe_code)]` with reviewed, documented `allow`s and runs under Miri in CI; besides SQLite's, its one foreign call is `adjtimex`, by which the Preflight reads whether the clock is synchronized (story 2.14); any other FFI needs a spine change. `types::limits` defines every size, depth, count and cost limit with its default; live values come from `config` handles. Release builds keep overflow checks in parser crates and use `panic = "unwind"`. A panic in a connection or message task ends that task and is counted; a store writer catches unwind per op, rolls back, fails that op and keeps running (AD-30). Each listener has per-connection and global caps, and an in-flight byte budget spills to the spool. No STARTTLS listener (25, 587, 143) ever reads bytes buffered before the handshake as commands: ports 25 and 587 close the connection on them (stories 2.11 and 5.3); SMTP has one session code with one policy by listener, and port 25 has no state for a peer that signed in; it accepts only CRLF line ends, and a bare LF or CR gets a permanent reply and closes the connection; IMAP never offers PREAUTH.

### AD-16: HTTP origins and untrusted content

- **Binds:** FR-1, FR-4, FR-6, FR-8, FR-11, FR-56, FR-67, FR-69, FR-79, FR-84; `http`, `content`, `mime`, `tls`, `acme`, `dnscheck`
- **Prevents:** message HTML running with the session origin, spoofed client addresses, host lists that differ between certificates, routing and DNS checks.
- **Rule:**
  - **Origins.** The web host serves the portal, webmail, JMAP, DAV, autoconfig, MTA-STS policies and unsubscribe. The cookieless content origin (`content.<mail-host>` by default) serves message bodies, attachments and proxied images only. The admin listener binds to loopback by default. Until story 11.4 the server refuses it on any address but 127.0.0.1, and a TLS proxy of the host stands in front of it when it is to be reached otherwise. It has one configured origin (bootstrap key `admin_origin`, default `http://127.0.0.1:<port>`, plain HTTP on a loopback origin that browsers treat as a secure context), used to build links to it (Administrator Activation links) and as the guard's expected `Origin` (AD-31). Those links are returned with an `ssh -L` tunnel command that maps the same local port; when a setting exposes the listener, its origin is the configured one and no tunnel command is given (FR-11).
  - **Untrusted HTML.** `mime` parses message HTML with `html5ever`, sanitizes it with a filter and a CSS tokenizer of its own (story 4.6) and rewrites every URL through a rewriting trait supplied by its caller. `content` implements it with signed, short-lived URLs bound to a principal (an account or the Shadow sample) and an object, and owns the content-origin routes that `http` mounts. Message HTML renders only from the content origin, in a sandboxed iframe without `allow-scripts`, under its own CSP; app shells get a per-request CSP nonce. HTML the User authors and stores for reuse (signatures, vacation HTML) is sanitized by one `content` storage function that keeps or strips URLs by a fixed rule and never signs them, whichever surface saves it; signed URLs are issued only at render time.
  - **Host set.** One host set derived from `directory` (mail host, web host, content origin; `mta-sts.`, `autoconfig.` and the client host names an Administrator adds per domain) feeds SNI routing in `http`, certificate grouping in `acme` and expected records in `dnscheck`. `tls` answers `acme-tls/1` only outside reverse proxy mode. The MX certificate key is kept across renewals once TLSA is published (FR-6); `dnscheck` reads the expected TLSA set from `acme`. The addresses of the server are those its mail host resolves to, never those of its interfaces, which are private behind NAT (story 2.4).
  - **Renewal.** A certificate is renewed when a third of its own lifetime is left. A name that cannot be verified holds the renewal back for half of the time left at most, the mail host for three quarters; the certificate it was in then serves it until it expires, and no date alone deletes a certificate or its key (story 2.8).
  - **Challenges.** `acme` uses TLS-ALPN-01 or HTTP-01 whenever the host is reachable for them. At `MVP-A` DNS-01 is manual: `acme` shows the TXT value, waits until `dns` sees it on every authoritative server, and a renewal that needs DNS-01 raises an alert ahead of the FR-6 expiry warning; it is used for the names an Administrator lists and no other, and an order that waits for its record is stored and set aside, so it holds up no other order (story 2.8); DNS provider APIs automate it at `MVP-A+` (FR-4).
  - **Client address.** Every listener takes the client address from PROXY protocol, forwarding headers, XCLIENT or XFORWARD only when the peer is a configured trusted proxy or relay, through one `types` peer type passed to `auth`, `spam` and `audit`. That type keeps the address that connected apart from the client it speaks for: caps, logs and the trace header go by the first, sender checks by the second (story 2.13). The second is stored with the message, in its inbound record and in its row, as the address and the `HELO` name that are known; it is the peer itself when that is no trusted relay. Recipients guessed through a relay are counted for its client, never for the relay.
  - **First run.** The first-run page is served on loopback or behind a one-time token before certificates exist (FR-1).

### AD-17: Data lifecycle registry [ADOPTED]

- **Binds:** NFR-23, NFR-24, FR-61, FR-66
- **Prevents:** a table or file holding personal data with no retention or deletion path, a durable table that silently loses data after replay.
- **Rule:** every table, file kind and log stream registers its personal-data category, retention, deletion hook and class. A CI test fails on any unregistered table. The binary builds the lifecycle registry at start and refuses to start on a family table without an entry; an entry holding personal data must name a retention and at least one deletion hook (several allowed, for example blob collection and account destruction), retention may be staged (pseudonymize, then delete), and an op-logged table holding personal data states its residue (story 1.13).

| Class | Meaning |
| --- | --- |
| op-logged | changed only by ops (AD-5); rebuilt by replay |
| derived | rebuilt from op-logged state by a versioned builder; excluded from replay equality; rebuilt in the background when the builder version changes; never an op. A table of `global.db` may be made of the account databases: a job reads them one after the other, the table is empty until it ran, and an account that is gone is out of it at the next run (story 4.11) |
| journal | durable, batched with group commit at most every second, outside the op log and replay, pruned by retention, never referenced by op-logged rows |
| bookkeeping | durable and written in the same transaction as the ops it accompanies, never logged: op logs, intents, consumer watermarks, schema versions |
| ephemeral | may be lost at restart or replay |
| key file | `server.keys` only: durable, replaced atomically, outside the op log and replay, copied outside the seal into every backup set, changed only by setup, rotation and retirement |

Other file kinds register category, retention and deletion hook without a class: blobs follow the rows that reference them, the spool is ephemeral, `.lock` holds no data. Retention defaults are the NFR-23 values. Every retention prune of an op-logged table is an op with an absolute cutoff. Op log residue of a deleted entity (an Activation link's issuing op with its actor and keyed hash, a destroyed account's Collected recipients) is bounded by op log truncation at the next verified backup and by backup retention, and its registry row says so.

### AD-18: Audit log is its own service

- **Binds:** NFR-25, NFR-23, FR-2, FR-21, FR-43, FR-66, FR-70; `audit`, `crypto`
- **Prevents:** unaudited actions after a crash, entries whose MAC breaks on pseudonymization, each service inventing its own audit format, checkpoints nobody produces or can verify after a restore.
- **Rule:**
  - **Entries.** The `audit` crate is the only writer of audit entries. For an action that is a `global.db` op, the acting service adds `audit::entry(action, target)` to its own batch, so both commit together; the actor, reason, client and time of an entry are those of its batch. For any other action, the acting service calls `audit::record(...)`, which commits its own batch before the action takes effect or before audited content is served ("audit before act"). Audited reads are recorded by the crate that serves them: `admin` handlers (exports, and every search of the Delivery history and every Delivery record opened, those of Sending identities included: story 5.11), `content` (Administrator access to content, FR-70) and the binary for CLI socket actions. The chain link to the previous entry is computed in the writer's `prepare` step. Entries name accounts and any personal address (such as the external target of Activation link mail) only by a keyed pseudonym from the start; the mapping lives in a deletable table, whose rows for external addresses are linked to the account and deleted with it. An Alias belongs to no account: entries name it by a pseudonym of its id, never its address, whose row goes in the batch that deletes the Alias. Entries form a MAC chain under a versioned key derived from the server DEK. Every mutating service API takes an `Actor { principal, reason, client }`.
  - **Checkpoints.** `audit` alone produces them, as a background job at a cadence that is a setting (`audit.checkpoint.interval`, default 24 hours) and at each checkpoint key rotation. A checkpoint names the chain position and head MAC it covers, the MAC key generation, the destroyed-account tombstones since the previous checkpoint and its signing key generation. The job reads the committed chain head, signs it, then submits a `RecordCheckpoint` op carrying the signature, so `apply` stays deterministic (AD-5). Checkpoints leave the host as alert events through `notify` (NFR-25, AD-32).
  - **Signing key.** Ed25519 through aws-lc-rs, held only as a `crypto` signer handle (AD-9). It is random, not derived from a DEK, generated when `server.keys` is created, with generations sealed under the KEK in `server.keys`; the public key of every generation stays there for verification. Rotation is a root-only `tabellarius keys` action (AD-30); its first checkpoint is signed by the outgoing generation and names the new public key.
  - **Pruning.** Audit entries past their NFR-23 retention are pruned by an `audit` op with an absolute cutoff that stops at a checkpoint position, so the retained chain verifies from that checkpoint (NFR-25). Checkpoints carry entity ids and key generations only, and are kept while a retained audit entry or a retained backup predates them, for restore verification (AD-26).

### AD-19: Untrusted decoding and AI run only in the sandbox

- **Binds:** FR-30, FR-36, FR-37, FR-84, FR-97; `sandbox`, `tabellarius sandbox`
- **Prevents:** image, document or model code running with access to keys and stores; each feature spawning helpers its own way.
- **Rule:** the main process never fully decodes images, PDFs or office documents and never runs a model; in-process image checks read headers and magic bytes only, through one image header check in `mime` that `spam` and the `content` image proxy (FR-84) share, so `content` has no `sandbox` edge. Those roles run in `tabellarius sandbox --role <role>`: fork and exec of the same binary, a socketpair with length-prefixed frames, seccomp (`seccompiler`) as a list of the calls that are allowed, which has none that opens anything, any other of which kills the child, `RLIMIT_AS`, `RLIMIT_DATA`, `RLIMIT_CPU` and `NO_NEW_PRIVS` set by the child itself right after exec through `rustix` (no `unsafe` `pre_exec`). A child is started for the work of one message and ended after it; none is kept idle, and `types::limits` says how many run at once, how long, and with how much memory, which NFR-2 counts. The `sandbox` crate alone spawns and talks to children and owns the frame schema. A crash, timeout or limit hit yields `unknown`. The `image` role (perceptual hashes for image-heavy spam) exists from MVP-A; document extraction and the classifier come later. The classifier boundary is sanitized visible text in, a label from a fixed set out, no tools, no network.

### AD-20: Spam learning is derived from the op log

- **Binds:** FR-31 to FR-35, FR-74, SM-3, SM-4; `spam`
- **Prevents:** training twice or backwards, deletions counted as false positives, each protocol implementing "report spam" differently.
- **Rule:** only the `spam` learner trains, from account op logs behind its watermark (AD-11). A Junk-role membership added by an op with `origin = User` trains as spam. A Junk-role membership removed by a user action trains as not-spam only when the message then has a membership in a mailbox whose role is neither Trash nor Junk; removal into Trash, destruction and system moves never train. The classification is a pure function tested against IMAP MOVE, COPY plus EXPUNGE, STORE `\Deleted` plus EXPUNGE, and JMAP `mailboxIds` patches. Keyword-only `$Junk` and `$NotJunk` changes are recorded but do not train until §13 Q5 is answered. The only other training origin is an `ImportBootstrap` op emitted by `migrate` with an explicit labeled list (FR-74). Each training event records the client identification; per-message training state makes training idempotent and reversible. That state is an example: it holds the tokens of the message, so what an account learned can be counted again, or undone, once the message is gone. Each has its source, and the word of the User is the strongest: a weaker one never changes it. An account keeps so many examples of each label. The latest stay whatever their source, but for spam that only the filter judged, which never takes the place of a word of the User; of the others the old leave first, then those of the weaker source; its counts are always the sum of them. A training is refused when the examples changed since it was planned, and its caller plans it again (story 4.11). Server-wide reputation is computed from per-account vote rows, so deleting an account removes its votes. What other accounts said is an ordinary sign: it counts within the bound all signs of honest mail share, and never takes a message to Junk by adding to them (story 4.12). The verdict and explanation are computed before the delivery op and stored on the message.
- **Kept mail (owner, 2026-12-25):** the learner also trains as wanted what a User answered, flagged, filed by hand in a Mailbox of their own, or read and still has after some weeks: an exception to the one other training origin above. The reason: a good filter leaves few moves out of Junk, so an account that imported nothing would almost never have the wanted examples its statistics need. The learner looks at the message once it has some age, never at the act, and only at mail the filter put in the Inbox. The number is bounded for each day, account and author. A later move into Junk has the last word. Kept mail is no word of the User on the filter: it never counts in the Spam metric (stories 4.12, 4.13).
- **Obvious spam (owner, 2026-12-25):** the learner also trains as spam, with a source of its own, a message the filter filed in Junk with 10 points or more that is still there, and nowhere else, after 30 days. The points of the statistics and of the votes never count towards those 10, so what the filter learned cannot make it learn more. A message that was answered or flagged, or whose author the account knows, or wants and has proved, never trains so. It has a share of the examples, never the place of a word of the User, whose move out of Junk undoes it, and it counts in no vote, no text of spam and no metric. Whatever purges Junk goes no further than the date the learner has reached (story 4.12).

### AD-21: One query language for search

- **Binds:** FR-53, FR-62, FR-80; `query`, `search`, `imap`, `jmap`, `webmail`
- **Prevents:** IMAP SEARCH and webmail search returning different results for the same intent.
- **Rule:** IMAP SEARCH and JMAP filters both map into the `query` AST; Gmail-style operators are parsed in the webmail into JMAP filters (a private `filename` filter is allowed). `search` is the only code that turns the AST into SQL and FTS5. Index rows are derived (AD-17): `search` computes them from the parsed message before submission and the writer stores them in the same transaction as the message, so a delivered message is searchable at once; body text past 1 MB is not indexed (FR-62). The builder reads the messages from their blobs, newest first and in steps, and until it is done a search of a text is refused as unavailable, never answered in part. A text is matched so by every front end: folded (case, accents, `œ` as `oe`), as words in a row whose last one may be the start of a longer word from three letters on; in a header or a file name, a text of three characters or more is found inside words too. A text the index cannot look for, too long or with no letter where words are searched, is refused, never said to be nowhere: `NOT` of it would name every message. A header without a column in the index is read from the messages the other conditions leave, within a limit (story 3.9). Attachment-content indexing (FR-97) is a derived builder fed by the sandbox, filled asynchronously.

### AD-22: Expand-then-contract schema changes

- **Binds:** FR-63, FR-87; `store`
- **Prevents:** a migration that strands the previous minor, an account DB opened by a binary that misreads it.
- **Rule:** each store kind has numbered forward migrations and records its schema version and a `min_reader_version`. Within a minor, a migration only adds tables, columns or decodable op variants (AD-5), so the previous minor can still open the store (FR-87 `MVP-A+`); a binary refuses a store whose `min_reader_version` exceeds it. Drops, renames and changed meanings ship in a later minor, and an upgrade refuses to start a contracting minor while any store reports an older schema. Account DBs migrate on open plus a background sweep. The pre-upgrade snapshot is a backup in the backup target in the AD-26 format, covers lazily migrated stores, and an upgrade refuses to migrate when the target is unavailable.

### AD-23: Settings live in the store; one build for everyone

- **Binds:** FR-88, FR-89, CR-4, NFR-20, NFR-27; `config`
- **Prevents:** settings split between files and database, services reading stale or divergent values, a configuration that fails open, a capability gated by build or license.
- **Rule:** the bootstrap TOML holds only data directory, host name, listeners, log level and the credential name of the Master key. Every other setting is registered in `config` with its reason, safe default, bounds, whether a change needs a restart, whether it weakens security (such changes are audited and shown in the console), and whether it is public. Only public settings (accessibility statement URL, default language) are served to signed-out pages, by the presentation route (AD-31). Settings change only through `config` ops, validated before the op is built. A setting is never a secret: what the server must give back in clear, such as the key of a service, is a secret registered in `config`, in a table of its own, sealed under the server DEK and bound to its key; it is written and removed, never read back, and its audit entry holds no value. `config` alone reads settings tables and publishes typed, per-section handles updated after commit; services hold handles and never query settings. Settings are server-wide or per-domain policy keys only; attributes of an entity (quota, limits, type) belong to its owner (AD-4). A listener whose configuration is missing or invalid refuses service rather than opening. Settings are exported and imported as versioned TOML (CR-4). Cargo features exist only for tests and platform needs, never to enable a product capability.

### AD-24: Dependency, fork and reuse policy [ADOPTED]

- **Binds:** FR-17, NFR-31 to NFR-33; `deny.toml`, `third_party/`, `THIRD_PARTY.md`, `frontend/`
- **Prevents:** a copyleft or unvetted dependency in the binary, silent drift of forked or copied code, unreviewed npm code shipped inside the binary.
- **Rule:**
  - **Forks.** Forks live in `third_party/<name>-tab` with the upstream license, a provenance header and a `THIRD_PARTY.md` row: `smtp-proto-tab` (0.2.5), `mail-auth-tab` (0.17.3 with two later commits, whose resolver is a trait `dns` implements; its README says when it goes, story 4.2), `calcard-tab` (0.3.14), `jmap-tools-tab` (0.1.8), `mail-auth-reports-tab` (the `mail-auth` 0.13.3 report module, already RFC 9990 conformant, ported to the pinned `mail-auth` API since 0.14 removed the module and closed the types it used; the port is sized in the FR-44 story).
  - **Pins.** `html5ever`, `mail-parser`, `mail-builder`, `mail-auth` (a fork since story 4.2), `imap-codec`, `imap-types` and `postcard` (op log codec, AD-5) use exact `=` pins. No git dependencies; a fork is vendored.
  - **Cargo policy.** `cargo deny` allows permissive licenses. MPL-2.0 enters only as a crate-scoped exception for an unmodified dependency, and only if the owner accepts it at the `MVP-A+` passkey story (Deferred); the first `deny.toml` has no MPL-2.0 exception. It denies AGPL and GPL, `ring`, OpenSSL, unknown registries and more than one version of `aws-lc-sys`, which the crates that use `aws-lc-rs` have to agree on. Builds use `--locked`; CI actions are pinned by hash; `cargo audit` runs daily on `main`, with ignores documented in `.cargo/audit.toml`.
  - **Embedded data.** A data set compiled into the binary is vendored in the repository from a pinned source verified by digest, so no build step reaches the network; it has a license on the allow list or a recorded statement that its source sets no licensing terms, a `THIRD_PARTY.md` row and an SBOM entry. It is read in place from read-only data, never copied to the heap at startup, and has a `types::limits` row. The FR-17 breached password list is derived from Have I Been Pwned Pwned Passwords (SHA-1 corpus, no licensing or attribution terms, credited in `THIRD_PARTY.md` anyway); no plaintext breach data is distributed. A maintainer-run vendoring script, outside the normal build, downloads the corpus once per refresh, keeps the 1,000,000 most prevalent hashes, truncates each SHA-1 to 64 bits, sorts them and writes the vendored file with its source version and digest; the refresh is a release-checklist item `[ASSUMPTION: once per minor release]`. `auth` looks up the 64-bit SHA-1 prefix of the NFKC-normalized password by binary search, exact match only (password list: at most 1,000,000 entries and 8 MB, zero heap at rest).
  - **npm policy.** `pnpm install --frozen-lockfile`, `pnpm audit --prod`, a license check against the same allow list, frontend dependencies in the CycloneDX SBOM, Node and pnpm pinned (`packageManager`, `.nvmrc`), no install script, no version younger than a day, MPL-2.0 for named build tools alone, and a preference for zero runtime dependencies.
  - **Lorica.** Lorica code is copied, not shared, with a provenance header and a `THIRD_PARTY.md` row, then ported to aws-lc-rs. Only files under Lorica's sole copyright are copied (cert resolver, outbound client and its clippy gate, `lorica-acme`, dashboard embedding and CSP nonce, systemd unit, `dist/`, CI, fuzz layout). Files carrying Cloudflare's copyright are rewritten. The notify, worker, audit chain and migration code are taken as patterns only.

### AD-25: Frontend shape [ADOPTED]

- **Binds:** FR-67 to FR-71, FR-78 to FR-85, NFR-8, NFR-27 to NFR-29
- **Prevents:** three apps with three toolchains, private endpoints for one screen, translations that differ between server and browser.
- **Rule:** the admin console, account portal (MVP-A) and webmail (MVP-B, which absorbs the portal pages) are Svelte 5 + Vite + TypeScript SPAs in one pnpm workspace under `frontend/`, with a shared `ui` package. `build.rs` builds them unless `SKIP_FRONTEND_BUILD` is set, and writes a table of `include_bytes!` that embeds hashed, precompressed files served with `Cache-Control: immutable` (no crate does it since story 4.16). The console calls `/api/v1/admin`; the portal and the webmail settings call `/api/v1/account`; the webmail mail views call JMAP and the content origin (AD-31). No private JMAP capability duplicates the account API. Mail-view actions with no account API route, such as one-click unsubscribe (FR-83: `fetch` for `https`, `delivery::submit` for `mailto:`), are Tabellarius JMAP methods in `jmap`, so `admin` has no `fetch` edge. Text comes from one EN/FR catalog compiled into both the SPAs and the Rust crates: what both show is in `crates/types/catalog/`, whose message codes are a closed enum of `types` (since story 5.11), and what one app alone shows stays with it; the backend stores message codes and parameters, rendered in the recipient account's language.

### AD-26: Backups, restore and the restore epoch

- **Binds:** FR-53, FR-61, FR-63, FR-65, SM-2, FR-98
- **Prevents:** a restore mixing store states, rows without blobs, reused UIDs under an unchanged UIDVALIDITY, deleted accounts coming back, a backup set that cannot be opened, revoked sessions working again after a restore.
- **Rule:**
  - **Manifest.** A backup takes its manifest at a barrier: every writer pauses between transactions, the manifest records every store's `seq`, the open intents and the referenced blob set, then writers resume. Encrypted store snapshots and log tails are copied from those positions, and blobs are copied once by content address before the manifest is sealed. While a set is made, the body of a queue record that closes is not deleted at once (AD-8): its deletion is held or left to the collection, so a manifest never names a body that is gone. Account sets are sealed under keys derived from the account DEK, server sets under the server DEK. `server.keys` is copied into every set, full and incremental, as the KEK-sealed file it is, outside the server-DEK seal; the manifest lists it with its digest and the server DEK generations it holds, and is MACed under the server DEK. A server DEK rotation and a backup barrier are serialized.
  - **Restore.** Restore unwraps `server.keys` with the Recovery bundle, verifies its digest and the manifest MAC, applies each tail up to the manifest, re-applies the open intents and refuses a set whose `server.keys`, manifest or blob set does not verify.
  - **Epoch.** A full restore or a standby promotion starts a new server-wide restore epoch: every mailbox gets a new UIDVALIDITY and JMAP and DAV tokens change (AD-6), so clients resync, and every session and `reauthenticated_at` is invalidated. A per-account or per-Mailbox restore (FR-63 `MVP-A+`) creates new Mailboxes and changes nothing else.
  - **Deletions.** The Operator keeps the off-host audit checkpoints (AD-18); restore takes them as input, verifies their signatures against the checkpoint public keys in the restored `server.keys`, re-applies the destroyed-account tombstones newer than the manifest before opening listeners, and refuses to open listeners without them unless explicitly overridden. Entity ids are never reused.
  - **Destruction.** Account destruction (FR-61) completes only after a verified backup snapshot of `global.db` and `queue.db` taken after the purge; their op logs are then truncated below the older of that snapshot and every consumer watermark (AD-5). A stalled consumer raises an alert. Residue of the account in other accounts' op logs (Collected recipients) is bounded by their normal truncation at the next verified backup. The console shows the date the oldest retained backup containing the account expires.
  - **Check.** `tabellarius check` (FR-65) verifies blobs against rows, the index, quota counters and a decryption sample, and rebuilds derived tables.

### AD-27: Cross-store flows are registered intents

- **Binds:** FR-24, FR-45, FR-61, FR-72 to FR-75; `store`, `delivery`, `queue`, `migrate`, `directory` (account creation, story 2.5), `identity` (deletion of a Sending identity, story 5.10)
- **Prevents:** a crash between two store commits leaving half a flow; a new flow the startup sweep does not know.
- **Rule:** there are no cross-database transactions. A cross-store flow starts with a commit in `global.db` or `queue.db` that records its intent under a deterministic id; a flow that would start in an `account.db` is reordered so its first commit is there (AD-8 inbound record), and consumers that write several stores use per-store watermarks instead (AD-11). Each follow-up commit is idempotent on the intent id. Intent kinds are registered like op families: the owning crate implements an `IntentHandler`, the binary assembles the registry, and a CI test fails on an intent kind without a handler. At startup, before it is ready, the binary completes every open intent in `global.db` and `queue.db` but those of an owned flow (below), which go on in the background once it is ready; account databases are never scanned. Each entity whose state spans stores names one authoritative store (held messages: `queue.db`; accounts: `global.db`). The creation of an account is the first flow of production code (story 2.5): the batch of `global.db` holds the account, its wrapped keys, the audit entry and the intent, and the follow-up creates `account.db` with its Mailboxes; the id of that intent, which alerts and log lines show, is a MAC of the account id, so it names nobody. A flow a command starts is tried once in the command, then at each run of the maintenance and at each start. A kind can declare that its flows do not expire, when its follow-up changes nothing if it finds its work done, whatever became of the applied record: this one does. A flow whose follow-ups take more than ops made from its payload is run by the crate that owns its kind, which registers it as an `OwnedFlow` in place of a handler: the store keeps the intent, the applied records and their pruning, and the owner lists the open flows once the store is open, asks whether a step was applied before it looks at anything else, commits each follow-up with its applied record and completes the flow. One whose payload cannot be read is reported and hides no other. The store never expires such a flow. The fan-out of an inbound record (AD-8, story 2.12) is one, owned by `delivery`: its message was acknowledged, so it is tried for as long as it is open, however old. The consequence is that a server stopped between a copy and its outcome, and started again after the applied record of that copy is due for pruning (60 days), may put a second copy in that account; a flow that expired would lose the message instead. At the SMTP boundary delivery is at least once, as the protocol allows; intents prevent local double application only. The deletion of a Sending identity (story 5.10) is another owned flow, of `identity`: its batch of `global.db` starts the flow that removes its Suppression list from `queue.db` in bounded commits, after the command or from the maintenance, so a long list holds neither the writer nor a start. Each commit can be made twice, so it needs no applied record. The list counts for nothing once the identity is gone, and no entry is added after. Intents are dated by the store's clock and applied records are keyed on the intent's never-reused ordinal; a restart of the same id with another payload is refused; replay is refused while an open intent may reach the target. A flow whose handler fails stays open and is reported without blocking the open; one past its run window stays half done until an operator settles it, unless its kind does not expire (story 1.16). The run window and the pruning of applied records and completed intents are measured against a wall-clock high-water mark recorded in `global.db` before any deletion uses it; a raise is bounded by the monotonic time elapsed (a larger jump is reported as a clock anomaly and not recorded), and an operator can reset the mark (story 1.19).

### AD-28: One local delivery pipeline

- **Binds:** FR-12, FR-15, FR-24, FR-27 to FR-33, FR-59, FR-73, FR-90; `delivery`
- **Prevents:** local mail that skips Sieve or spam layers depending on where it came from; several builders of the delivery op.
- **Rule:** `delivery::deliver(message, recipients)` is the only builder of `DeliverMessage`. The message has its origin, given by its constructor with the trace headers that origin has: mail always has its `Return-Path`, a notification the null one, and an import is stored byte for byte as it was. It runs recipient resolution (`directory`), Sieve and vacation (`filters`), the per-recipient spam verdict (`spam`), quota admission and index rows (`search`), and puts the message op and its `pim` and `filters` side effects (vacation once-per-sender state) in one account batch. `smtp` (inbound, and the outbound worker for local recipients of released entries), `notify` (local Mailbox notifications, bypassing the queue, FR-90) and `migrate` call it; the origin selects which steps apply (an import skips Sieve, vacation and the spam verdict; a notification is delivered even over quota). One call delivers to one account, whole or not at all: it refuses several, and the caller makes one for each and keeps the message until all are done. A `DeliverMessage` with origin `Import` carries the caller's import mapping op (AD-4) in the same account batch, so a re-run after a kill neither duplicates nor misses a message. IMAP APPEND and JMAP `Email/import` are `store` ops, not deliveries: `delivery::append`, the only builder of `AppendMessage`, shares the reading, the memory bound and the blob retry of a delivery, and runs none of its steps. Known correspondent signals read `pim` address books; `spam` keeps no separate copy. A copy of the Shadow mode (FR-35) is no delivery: `smtp` hands it over as a type of its own, and `Delivery::judge_copy` gives the verdicts the mail would have had, by the same filter, turns and memory, without a batch. No origin stands for it, for that would leave one `match` between a copy and a Mailbox (story 4.15).

### AD-29: One DNS resolver

- **Binds:** FR-4 to FR-7, FR-26, FR-36, FR-41; `dns`
- **Prevents:** several caches against the memory budget, several DNSSEC policies, a blocklist refusal read as "listed".
- **Rule:** `dns` owns the only resolver (`hickory-resolver` with `dnssec-aws-lc-rs`), its cache cap and the validation state. Answers are typed `Secure`, `Insecure`, `Bogus` or `Unavailable`; an absence is an answer, itself `Secure` or `Insecure`, never `Unavailable`. A self-check, in the background at start and then periodically, resolves the root zone: until it gets a `Secure` answer validation is unavailable and nothing is `Secure`. DANE accepts only `Secure`, and when validation is unavailable DANE is disabled with an alert (FR-7). While validation works, a TLSA lookup that is `Bogus` or `Unavailable` leaves that MX host without a connection, and the mail is deferred when there is no other (story 5.7b). Validation runs in process over the nameservers of the host; there is no fallback to public resolvers. DNSBL lookups map undocumented codes to `Unavailable`. `mail-auth-tab` has no resolver of its own: it asks through a trait that `dns` implements over its lookups, so that the cache, the trust anchor and the states above hold for it too. Every other crate resolves through `dns`; constructing another resolver is a `clippy::disallowed_methods` error.

### AD-30: Process lifecycle and the command line

- **Binds:** FR-1, FR-3, FR-11, FR-57, FR-87, FR-89, NFR-7, NFR-14, NFR-21; `tabellarius`
- **Prevents:** a CLI process becoming a second writer, drains that differ by protocol, a dead writer behind a healthy-looking process.
- **Rule:**
  - **Lock.** `serve` holds an exclusive lock on the data directory. Every CLI command that touches a store while `serve` runs goes through the admin Unix socket. `setup`, `restore` and offline `check` run only when the lock is free.
  - **CLI principals.** CLI principals are `LocalPeer { uid }`; root-only actions (Administrator 2FA reset, Administrator password reset link, key rotation) require uid 0. The KEK credential is created and rotated by a root step (`tabellarius keys` or the package `postinst`) and takes effect at restart; the first-run page receives the Recovery bundle challenge from it. Its minimal form, `tabellarius keys init`, provisions the interim live host before setup exists and refuses to overwrite an existing credential; `tabellarius preflight` runs the FR-2 checks (Deployment and environments).
  - **Local submission.** At `MVP-A+`, the `sendmail` subcommand submits over a dedicated Unix socket that maps the peer UID to a configured Sending identity.
  - **Supervision.** The binary owns one cancellation tree. It signals `READY=1` only after stores open and listeners bind; `WATCHDOG=1` is fed by a probe that checks every writer task.
  - **Drain on stop.** Stop accepting, then each protocol's goodbye (`421`, `BYE`, HTTP close), then in-flight transactions reach their durable commit within a drain deadline (setting, default 1.5 s, so the FR-87 worst-case interruption is 4.5 s with the NFR-7 startup; a transfer cut at the deadline gets a temporary error and is resent by its client, owner), which is one moment for every listener, its sessions and their deliveries: shortly before it the messages no delivery has read are given up, so that their sessions can say so (story 2.11), the outbound worker claims nothing more and has until the reserve of the store to end its attempts, one cut then being closed without the end of its message and counted as no try (story 5.4b), writers flush, exit. A writer that dies makes the process exit so systemd restarts it.

### AD-31: Web sessions, request protection and API surfaces

- **Binds:** FR-1, FR-10, FR-11, FR-21 to FR-23, FR-52, FR-67 to FR-71, FR-78, FR-90, NFR-27; `auth`, `http`, `admin`
- **Prevents:** a session cookie reaching the content origin, each app writing its own CSRF guard or exemption, login CSRF on pre-session routes, admin endpoints on the web host, a portal that cannot reach its API, surfaces renewing sessions differently, a revoked session coming back.
- **Rule:**
  - **Sessions.** `auth` issues and revokes sessions, which carry `reauthenticated_at`, and owns the principal type and the only session extractor, so `http`, `jmap` and `dav` share them. Cookies are `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, never with a `Domain` attribute. Idle and absolute limits per principal type are settings (FR-22 defaults). Session creation and idle renewal are journal; every revocation (sign-out, password change, reset, disable, delete, re-sign-in ending the old session) is an op-logged `auth` op that deletes by session id or raises the per-account session epoch every session is checked against, durable before the reply (AD-4). The idle timer is renewed only by the activity route (accepted at most once a minute per session) and by guarded state-changing requests without the polling header; GET requests, push connections and their reconnects (EventSource, WebSocket upgrade, every frame on an open socket) and requests carrying the polling header never renew. Stay signed in renews the idle timer only; re-sign-in before the absolute limit issues a new session id with a new absolute limit and ends the old session.
  - **Guard.** `http` provides one state-change guard layer, which the binary applies to every router it mounts on the web host and the admin listener: every state-changing request, with or without a cookie, needs the custom header and an `Origin` equal to the serving origin (the web host, or the admin listener's configured origin, AD-16). Two exceptions only: a request authenticated by an `Authorization` header and carrying no session cookie (JMAP and DAV clients through AD-12, FR-23 tokens), never authenticated by a cookie; and the RFC 8058 one-click unsubscribe POST of List identities, authorized only by its signed token (FR-52): `/unsubscribe/{token}`, which `http` owns and answers through a trait of the binary. Its path alone is left out of the check of the header and of `Origin`, and only while each of its routes is `SignedUrl`; the host is checked as for every other. A request carrying both a session cookie and `Authorization` is refused. No CORS with credentials; push endpoints check `Origin`.
  - **Authenticator classes.** Every route declares exactly one class from a closed enum in `http`: `Session` (cookie through the `auth` extractor); `PreSession` (the credential or one-time token the request carries: sign-in and Activation link redemption on both surfaces, the first-run page token, the CLI-minted Shadow labeling link); `Authorization` (header); `SignedUrl` (content origin routes and the RFC 8058 POST); `Public` (read-only static or public data: app shells and hashed assets, autoconfig, MTA-STS policy, and `GET /api/v1/public/presentation` on each surface, outside both API surfaces, serving the public settings of AD-23); `LoopbackOps` (`/health/live` and `/health/ready` with component status only, and metrics behind their scoped token, on the admin listener only); `Port80` (ACME HTTP-01 and the HTTPS redirect, on port 80 only). The router test checks each route against its class: `Public`, `SignedUrl`, `LoopbackOps` and `Port80` routes answer GET or HEAD only, except the RFC 8058 POST; every state-changing route outside `Authorization` and the RFC 8058 POST carries the guard; `Session` routes use the extractor; a class appears only on its listener. On the admin listener, FR-69's authentication covers the console after sign-in and the admin API; its `PreSession`, `Public` and `LoopbackOps` routes are the only ones answering without a session. Until the portal activation page exists, `tabellarius account activate` redeems Activation links over the admin socket; it is removed when that page lands.
  - **API surfaces.** The versioned API has two surfaces over one service layer, with handlers in `admin`. `/api/v1/admin` is mounted only on the admin listener and the CLI socket, for Administrator sessions, FR-23 tokens and `LocalPeer` (AD-30). `/api/v1/account` is mounted on the web host for the signed-in User's own resources. A CI test asserts no admin route is reachable on the web host.
  - **Step-up.** Sensitive account routes (every FR-21 change made on the web: 2FA changes and recovery code regeneration, App password creation, password change, creating or changing User Forwarding, external redirect confirmation) and admin routes marked sensitive (password change included) require a recent `reauthenticated_at`, set by a step-up route on each surface. An Activation link redemption that also completed every required second factor counts as a fresh re-authentication: the full session it opens (AD-12) has `reauthenticated_at` set at that moment, so the first App password needs no separate step-up inside the window; a redemption that opens no session sets nothing. An external redirect target, from any channel including Sieve upload, JMAP and import, stays inactive in `filters` until confirmed through the account surface after step-up (FR-21).

### AD-32: Alerts and notifications

- **Binds:** FR-5 to FR-7, FR-10, FR-15, FR-21, FR-39, FR-64, FR-90, NFR-25; `alert`, `notify`
- **Prevents:** producers each inventing a notification channel, alerts lost when outbound mail is down, User notifications with no path, silent failure when the server store is unavailable.
- **Rule:** producers raise and clear alerts through `AlertSink`, which `alert` implements and which never blocks nor fails its caller; crates without an `alert` edge receive it injected. Events are a typed enum in `types::alert`, each with a deduplication key: one alert is open while its condition holds. They are recorded as `global.db` ops. An event targets the Administrator channels or, optionally, one User (FR-10, FR-15, FR-21). `notify` consumes alerts behind its watermark and dispatches: local Mailbox and User notifications through `delivery::deliver` with origin `Notification` (never the queue), webhook through `fetch`, external address through `delivery::send_system`. Audit checkpoints (AD-18) travel the same way. When the `global.db` writer is unavailable (disk hard floor), `notify` dispatches a fixed set of fatal alerts from memory to the webhook and the journal.

## Consistency Conventions

| Concern | Convention |
| --- | --- |
| Crate and module names | `tabellarius-<name>` in `crates/<name>`; forks `third_party/<name>-tab`. |
| Operations | Op variants are verb + noun in PascalCase (`DeliverMessage`, `SetKeywords`, `CreateAlias`), defined in the owning crate's `ops` module as an `OpFamily`. Each variant ships with a golden `postcard` byte fixture in the same change (AD-5). |
| Identifiers | Typed newtypes per entity, never raw integers across crate boundaries; allocated by the owning store's writer in `prepare`, never reused (`AUTOINCREMENT` or random 128-bit); external form is lowercase base32. |
| Time | One `types::Clock` trait, injected; `SystemTime::now` and `Instant::now` are `clippy::disallowed_methods` elsewhere. Wall time is stored as UTC Unix milliseconds (`i64`), RFC 3339 in JSON; durations (timeouts, idle closes, rate windows) use the trait's monotonic reading, never wall time (story 1.11). `ManualClock` moves both in tests. |
| Errors | `thiserror` enums per crate; no `anyhow` in library crates. Only front-ends map errors to protocol replies (SMTP codes, IMAP `NO`/`BAD`, JMAP error types, HTTP problem details). |
| Async and blocking | No blocking call on a runtime thread; store and file work goes through the store's blocking pool. |
| Logging | `tracing` to the journal. Root span per connection and per background job with `conn_id`, `protocol`, `peer`, `account`, `job`; `peer` and `account` are pseudonyms (HMAC under a daily-rotating `crypto` subkey). Never message content, subjects, secrets or full addresses at the default level (NFR-24). No request log records a pre-session token or a signed URL token at any level. |
| Metrics | One `prometheus-client` registry on the admin listener behind a scoped read-only token; names `tabellarius_<area>_<name>`, counters without a `_total` suffix in code; no per-account labels, so the Spam metric is exported as server-wide aggregates and per-account values stay in the portal and console (FR-34). |
| Health | `/health/live` and `/health/ready` on the admin listener, unauthenticated (AD-31 `LoopbackOps` class), component status only; ready means stores open, writers alive, listeners bound. |
| Memory budget | `types::limits` holds a per-component budget (SQLite caches, read pools, `moka` caches, channel depths, in-flight bytes, sandbox children, embedded data sets) with initial values refined by S4; each crate sizes caches only from it and exports its usage as a metric. |
| Settings | Dotted snake_case keys (`smtp.inbound.max_message_size`); registered as in AD-23; a new setting needs a stated reason a single default cannot serve (PRD §8). |
| Admin and account API | JSON under `/api/v1/admin` and `/api/v1/account`, problem-details errors, scoped tokens (FR-23). |
| Tests | Unit tests beside the code; integration tests in `crates/<name>/tests`; fuzz targets in `fuzz/` for every L1 crate and internet-facing parser; property tests for op determinism; end-to-end harness in Docker with pebble (Lorica pattern); frontend: `svelte-check`, unit tests, browser end-to-end and automated accessibility checks. |
| Test tiers | **PR:** fmt, clippy, rustdoc, unit and integration tests, a 30-second smoke of every fuzz target, replay property test, `layers.toml` check, cargo-deny on the workspace and the fuzz crate, typos, the text-hygiene test (no CR, em dash or emoji), workflow lint (zizmor, actionlint), DCO sign-off, frontend typecheck and unit tests. **Nightly:** forced-kill loop with disk full (NFR-11), memory, CPU, latency and startup gates (NFR-1 to NFR-4, NFR-6, NFR-7), CR-3 suites (imaptest, JMAP suite, CalDAVTester, SMTP smuggling and DMARC vectors, signed DNS zone), each fuzz target for 10 minutes with its corpus kept across nights and crashing inputs kept as artifacts, the cost of reading the largest messages against its bounds, line coverage per crate (cargo-llvm-cov, reported without a threshold), Miri on `vfs`; scheduled jobs run only in the project repository. **Release:** power-loss test (NFR-12), soak (NFR-13, `MVP-A+`), NFR-5 scale test, CR-2 client matrix, differential tests against Postfix and Dovecot, accessibility audit. |
| Language | Code, docs and commits in English; UI and server-generated text EN and FR from one catalog (AD-25). |
| Commits | Conventional Commits, DCO sign-off, scopes from `.claude/rules/tabellarius-git.md` mapped from crates as below. |

| Commit scope | Crates |
| --- | --- |
| `smtp` | `smtp`, `delivery`, `queue` |
| `imap`, `jmap`, `dav` | `imap`; `jmap`, `jmap-proto`; `dav`, `dav-proto`, `pim` |
| `store`, `search` | `store`, `vfs`, `types`; `search`, `query` |
| `mime`, `spam`, `sieve` | `mime`, `content`; `spam`; `sieve`, `filters` |
| `directory`, `identity`, `auth` | one crate each |
| `tls`, `acme` | `tls`, `dns`, `fetch`; `acme`, `dnscheck` |
| `config` | `config`, `alert`, `notify`, `tabellarius` |
| `security` | `crypto`, `audit`, `sandbox` |
| `admin`, `webmail`, `migrate` | `admin`, `http`, `frontend/admin`, `frontend/portal`; `webmail`, `frontend/webmail`, `frontend/ui`; `migrate` |
| `dist`, `ci`, `deps`, `planning` | `dist/`; workflows, `layers.toml`, `tests/e2e/` harness; lockfiles; `docs/` planning |

A fork under `third_party/` and a fuzz target take the scope of the crate that uses them.

## Stack

Verified current on 2026-12-06: `extract-versions.md`, plus the live registry checks in `reviews/review-versions.md`, `reviews/review-versions-update.md` (including `hyper-util`, `serde`, `serde_json` and `rustix`) and `.memlog.md`; tokio and aws-lc-rs moved on 2026-12-22. Floors set by security advisories: tokio 1.54.1, rustls 0.23.46, libsqlite3-sys 0.39.0, hickory-resolver 0.26.2, rustix 1.1.6 (RUSTSEC-2026-0486), serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

| Name | Version |
| --- | --- |
| Rust toolchain (pinned, edition 2024) | 1.100.1 |
| tokio | 1.55.0 |
| tokio-util (cancellation) | 0.7.20 |
| hyper | 1.13.1 |
| hyper-util (Tokio adapters; client behind `fetch`) | 0.1.22 |
| axum | 0.8.9 |
| serde | 1.0.230 (1.0.229 yanked, moved 2026-12-20) |
| serde_json | 1.0.157 |
| tower | 0.5.3 |
| rustls | 0.23.49 |
| tokio-rustls | 0.26.6 |
| aws-lc-rs (sole crypto provider) | 1.20.0 |
| instant-acme (`aws-lc-rs` feature) | 0.8.6 |
| rcgen (certificate requests and the TLS-ALPN-01 certificate, owner decision of 2026-12-22; `default-features = false`, `aws_lc_rs`) | 0.14.12 |
| hickory-resolver (`default-features = false`; `dnssec-aws-lc-rs`, `tokio`) | 0.26.4 |
| once_cell (`std`, in the graph of hickory-resolver, which links only with that feature on) | 1.21.4 |
| icu_normalizer (`default-features = false`, `compiled_data`; in the graph of idna already, owner decision of 2026-12-23) | 2.4 |
| icu_properties (named by `types` for the scripts of a letter, `default-features = false`, `compiled_data`; in the graph of idna already) | 2.4 |
| idna (named by `types` and `mime`, `default-features = false`; `alloc`, `compiled_data`; in the graph of hickory-resolver already) | 1.1.0 |
| rusqlite (bundled, FTS5) | 0.43.0 |
| libsqlite3-sys (SQLite 3.54.1) | 0.40.0 |
| postcard (op payload codec, exact pin `=1.2.0`; 2.0 re-checked against the golden fixtures at its final release) | 1.2.0 |
| mail-parser (exact pin, `default-features = false`, `full_encoding`) | 1.0.6 |
| encoding_rs (charsets of several bytes per character, through mail-parser alone, owner decision of 2026-12-23) | 0.8.44 |
| mail-builder (exact pin) | 2.0.1 |
| mail-auth (the fork `mail-auth-tab`, AD-24; it brings `encodify`, `hashify`, `rustls-pki-types` and `simdutf8`) | 0.17.3 |
| imap-codec (exact pin) | 2.0.0-alpha.10 |
| imap-types (exact pin) | 2.0.0-alpha.8 |
| smtp-proto (fork) | 0.2.5 |
| calcard (fork) | 0.3.14 |
| jmap-tools (fork) | 0.1.8 |
| html5ever (parser of message HTML, named by `mime` alone, exact pin, `default-features = false`; the filter is ours, owner decision of 2026-12-24 in place of `ammonia` and `lol_html`, whose CSS crates are under MPL-2.0) | 0.40.1 |
| argon2 | 0.6.0 |
| webauthn-rs (`MVP-A+`) | 0.6.2 |
| seccompiler (`default-features = false`, `json`: the calls by their names; upstream moved to the `rust-vmm/rust-vmm` monorepo; the archived repository is not abandonment) | 0.5.0 |
| image (sandbox role `image` alone, owner decision of 2026-12-24; `default-features = false`, `png`, `jpeg`, `gif`, `webp`) | 0.25.10 |
| tlsh2 (fuzzy hashes in `spam`, owner decision of 2026-12-24, its code read on 2026-12-25) | 1.1.0, exact pin, `default-features = false`, `diff` |
| rustix | 1.1.6 |
| qrcode (`default-features = false`, `std` and `svg`; TOTP enrollment and Activation links, rendered as server-side SVG) | 0.15.0 |
| zeroize | 1.9.2 |
| arc-swap | 1.9.5 |
| moka | 0.12.16 |
| clap (command line, owner decision of 2026-12-22; `derive`, `default-features = false`) | 4.6.10 |
| thiserror | 2.0.21 |
| toml | 1.2.3 |
| sd-notify | 0.5.0 |
| tracing | 0.1.45 |
| tracing-subscriber | 0.3.24 |
| prometheus-client | 0.26.0 |
| node | 26.15.1 |
| pnpm | 12.26.0 |
| svelte | 5.60.2 |
| @sveltejs/vite-plugin-svelte | 7.3.3 |
| svelte-check | 4.7.9 |
| vite | 8.4.1 |
| vitest | 5.1.2 |
| typescript (`svelte-check` and `typescript-eslint` accept up to 6.x; re-checked at the first frontend story) | 6.0.3 |
| cargo-deny | 0.22.3 |
| cargo-audit | 0.23.0 |
| cargo-auditable | 0.7.8 |
| cargo-cyclonedx | 0.5.10 |
| cargo-fuzz | 0.13.2 |
| cargo-llvm-cov | 0.9.4 |
| typos | 1.53.0 |
| cargo-deb | 3.8.0 |
| cargo-generate-rpm (`MVP-A+`) | 0.21.1 |

## Structural Seed

### Source tree

```text
Cargo.toml                workspace, release profile (lto = "fat", codegen-units = 1, panic = "unwind")
layers.toml               AD-2 allow-list, checked in CI
deny.toml                 license allow list, bans (ring, openssl), wrappers (rusqlite, RustCrypto)
THIRD_PARTY.md            forks and copied code with provenance
crates/
  types/ crypto/ sandbox/ vfs/ store/ config/ alert/ audit/
  dns/ tls/ fetch/ acme/ dnscheck/ notify/ content/ search/ spam/ pim/ filters/
  directory/ auth/ identity/ queue/ delivery/
  mime/ sieve/ query/ jmap-proto/ dav-proto/
  smtp/ imap/ jmap/ dav/ http/
  admin/ webmail/ migrate/
  tabellarius/            the binary: serve, setup, preflight, sandbox, import, backup, restore, check, admin, keys, sendmail
third_party/              smtp-proto-tab, mail-auth-tab, calcard-tab, jmap-tools-tab, mail-auth-reports-tab
frontend/                 pnpm workspace: ui/, admin/, portal/, webmail/
fuzz/                     cargo-fuzz targets
tests/e2e/                Docker harness (pebble, peer MTAs, client suites)
spikes/                   S1 to S6, removed once their result lands in this spine
dist/                     systemd unit, .deb and .rpm scripts, repository tooling
docs/                     brief, PRD, architecture, stories, operator docs
```

### Runtime view

```mermaid
flowchart LR
  subgraph Internet
    MTA[Remote MTAs]
    Clients[IMAP, SMTP, DAV, JMAP clients]
    Browser[Browser]
  end
  subgraph Host["Linux host, systemd"]
    subgraph P["tabellarius serve"]
      L25[":25 smtp inbound"] --> DLV[delivery]
      L587[":465 / :587 submission"] --> DLV
      L993[":993 / :143 imap"] --> SVC[domain services]
      L80[":80 HTTP-01, redirect"] --> SVC
      L443[":443 web host + content origin"] --> SVC
      ADM["127.0.0.1 admin listener + Unix socket"] --> SVC
      SVC --> DLV
      DLV --> Q[queue]
      DLV --> ST[(store)]
      SVC --> ST
      Q --> ST
      Q --> OUT[smtp outbound worker]
      OUT --> DLV
      EG["dns and fetch egress"]
    end
    SB["sandbox roles"]
    DATA[("/var/lib/tabellarius")]
    BK[("backup target")]
    KEK["systemd encrypted credential (Master key)"]
  end
  MTA --> L25
  Clients --> L587 & L993 & L443
  Browser --> L443
  OUT --> MTA
  EG --> Internet
  ST --> DATA
  ST --> BK
  KEK --> P
  P <--> SB
```

### Deployment and environments

- **Production:** one Linux x86_64 host (aarch64 after MVP-B), installed from the signed `.deb` (`.rpm` and repositories at `MVP-A+`). Unit hardened from Lorica's: `Type=notify`, `WatchdogSec=`, `LoadCredentialEncrypted` for the Master key, `CAP_NET_BIND_SERVICE`, `MemoryMax=`; never root after binding. Ports 25, 465, 587, 993, 143, 80, 443; admin on loopback and a Unix socket. Optional reverse proxy mode for 80 and 443 when Lorica or another proxy fronts the host (FR-8).
- **Interim live host (slices 1 and 2):** before setup (epic 7) and the package (epic 13) exist, the owner's host that receives the test-domain MX runs the same release binary, built in the Docker image, under the same systemd unit file from `dist/` (same hardening, `LoadCredentialEncrypted` for the Master key) and the same credential layout as the final install. The Master key is a systemd encrypted credential provisioned by the mechanism story 7.1 automates, created by the minimal root `tabellarius keys init` subcommand (AD-30), which needs systemd 251 or later. It binds the credential to the TPM2 when there is one, together with the secret of the host, and not to the state of Secure Boot, which an update of the firmware changes and no Recovery bundle exists to recover from. In both cases systemd holds that secret to `/etc/machine-id`, which must not change afterwards. The command produces no Recovery bundle, which a later story makes from the same key. `tabellarius preflight` (FR-2) runs before the first start and before outbound mail for Sending identities is enabled; a failed check keeps outbound off unless the owner overrides it, recorded in the audit log (FR-2). `tabellarius admin outbound enable` makes these checks in its own process, since the unit has `ProtectClock=yes` and the server never probes port 25, and the server judges the report (AD-13). This host becomes the Cutover host: the data directory (stores, `server.keys`), the credential and the bootstrap TOML carry over unchanged. Setup and the package adopt an existing credential and data directory instead of creating them, still require the FR-3 Recovery bundle proof, and never re-key or reinstall.
- **External dependencies at runtime:** DNS (validating resolver built in or local, FR-7), an ACME CA, optional DNSBL and fuzzy-hash services (FR-36), the notification webhook, the backup target. Nothing else.
- **Development:** Windows host, Docker for builds and every test; the e2e harness runs pebble, peer MTAs and client test suites in containers.
- **CI:** GitHub Actions running the test tiers (Conventions), SBOM and `cargo-auditable` on release builds.

### Core entities

```mermaid
erDiagram
  DOMAIN ||--o{ ACCOUNT : hosts
  DOMAIN ||--o{ ALIAS : hosts
  ACCOUNT |o--o{ CREDENTIAL : has
  SENDING_IDENTITY |o--o{ CREDENTIAL : has
  ACCOUNT ||--|{ DEK_GENERATION : "wrapped keys"
  ACCOUNT ||--o{ MAILBOX : owns
  MAILBOX ||--o{ MEMBERSHIP : contains
  MESSAGE ||--|{ MEMBERSHIP : "appears in"
  MESSAGE }o--|| THREAD : "belongs to"
  MESSAGE }o--|{ BLOB : "stored as"
  ACCOUNT ||--o{ ADDRESS_BOOK : owns
  ACCOUNT ||--o{ CALENDAR : owns
  SENDING_IDENTITY |o--o{ QUEUE_ENTRY : submits
  ACCOUNT |o--o{ QUEUE_ENTRY : submits
  QUEUE_ENTRY |o--o{ DELIVERY_RECORD : records
  INBOUND_RECORD |o--o{ DELIVERY_RECORD : records
```

### Spikes that can amend this spine

| Spike | Decides | Exit rule |
| --- | --- | --- |
| S1 storage bake-off | AD-3, AD-9, AD-21 engine: SQLite + FTS5 vs redb + tantivy behind one store API slice, with S2 on | SQLite stays unless it misses NFR-1, NFR-2 or NFR-6 (warm and cold) while redb + tantivy meets them; also measures NFR-11 (1,000 kills incl. disk full), NFR-12, NFR-15 replay, query-layer size. If neither engine meets the targets with encryption on, the result goes to the owner (FR-60) **Exited 2026-12-20: SQLite + FTS5 stays** (`spikes/s1-storage/VERDICT.md`); AD-3, AD-9 and AD-21 unchanged |
| S2 page encryption | AD-9 page cipher: Rust VFS through aws-lc-rs (nonce scheme, reserved bytes, WAL shared memory) vs SQLite3 Multiple Ciphers 2.7.1; byte format of `server.keys` | Rust VFS confirmed, or SQLite3MC with an owner decision on AD-10 and a crate-scoped `deny.toml` exception; a negative result for both goes to the owner (FR-60) **Exited 2026-12-20: Rust VFS confirmed** (`spikes/s2-pages/VERDICT.md`); no SQLite3MC, no AD-10 exception |
| S3 TLS build and post-quantum interop | AD-10 | aws-lc-sys builds in the Docker image; handshake matrix against major MX and Postfix versions green with the classical and plaintext fallbacks. **Exited 2026-12-20: AD-10 confirmed** (`spikes/s3-tls/VERDICT.md`); inbound from Gmail, Outlook.com and the owner's Modoboa measured on 2026-12-23 (story 2.14), all in TLS 1.3 |
| S4 idle memory skeleton | AD-1 sizes, memory budget table, allocator | All listeners, 150 TLS sessions, 50 accounts under 256 MB anonymous memory; budget table filled **Met 2026-12-20: 82 MiB idle, 116 MiB with every page cache full and 2 malloc arenas** (`spikes/s4-memory/VERDICT.md`); system allocator stays |
| S5 IMAP interop | AD-7, imap-codec pin, §13 Q4 and Q5 | Thunderbird, iOS Mail and the Gmail app accept shared-flags COPY semantics for a week; imaptest run; first upstream PR open **Automated part done 2026-12-20: AD-7 holds, pins kept** (result below; removed by story 3.10); client week and first upstream PR withdrawn (owner) |
| S6 mail-auth and mail-parser checks | DMARC layer, MIME guard, AD-29 resolver injection | RFC 9989 vectors and the cyclic `message/rfc822` case decide whether an own DMARC policy layer is needed; `mail-auth` resolves through `dns` **Exited 2026-12-20** (`spikes/s6-mailauth/VERDICT.md`): own DMARC layer needed, MIME guard fixed, `dns` owns the one `MessageAuthenticator`. **Revised by story 4.2 (2026-12-25):** no own DMARC layer, and `dns` gives the fork `mail-auth-tab` its lookups (result below) |

### Delivery slices

Vertical slices replace a layer-by-layer order so the PRD checkpoints can be met (§12).

| Checkpoint | Slice |
| --- | --- |
| Week 8 | S1 to S4 settled; thin `store` (account DB, blobs, op log, encryption), minimal `auth` (password, App password, rate limiter), inbound SMTP on 25 with durable commit through `delivery`, minimal IMAP read path; Thunderbird reads mail; the interim live host runs (`keys init`, `preflight`, final unit file) |
| Week 16 | Directory, spam layers and Shadow mode on live traffic, content origin with the sanitizer and the Shadow labeling view (so the SM-3 window starts), Modoboa importer dry run, queue and submission for Sending identities, all on the interim live host |
| Cutover | Remaining `MVP-A` gate: DAV, Sieve, admin console and portal core, backups and restore drill, `.deb`; setup and the package adopt the interim live host |
| Public release | `MVP-A+` gate |
| MVP-B | JMAP and webmail |

## Capability → Architecture Map

| Capability / Area | Lives in | Governed by |
| --- | --- | --- |
| FR-1 to FR-8 setup, preflight, Master key, DNS, certificates, resolver, reverse proxy | `tabellarius`, `dnscheck`, `dns`, `tls`, `acme`, `http`, `crypto`, `audit` | AD-9, AD-10, AD-16, AD-18, AD-23, AD-29, AD-30 |
| FR-9 to FR-16 domains, accounts, Activation links, Aliases, Masked aliases, quotas, Forwarding | `directory`, `auth`, `filters`, `delivery` | AD-4, AD-5, AD-9, AD-12, AD-13, AD-28, AD-31 |
| FR-17 to FR-23 authentication, 2FA, App passwords, sessions, API tokens, embedded password list | `auth`, `http`, `admin` | AD-12, AD-18, AD-24, AD-31 |
| FR-24 to FR-29 inbound pipeline, DMARC, Sieve | `smtp`, `delivery`, `filters`, `mime`, `sieve` | AD-8, AD-15, AD-27, AD-28 |
| FR-30 to FR-37 antispam, learning, Shadow mode, AI model | `spam`, `sandbox`, `delivery` | AD-19, AD-20, AD-28 |
| FR-38 to FR-46 outbound, limits, TLS policy, reports, undo and schedule | `delivery`, `queue`, `smtp`, `fetch` | AD-10, AD-13, AD-14, AD-27 |
| FR-47 to FR-52 Sending identities, bounces, unsubscribe, List identities | `identity`, `queue`, `http` | AD-12, AD-13, AD-14 |
| FR-53 to FR-57 IMAP, mail model, autoconfig, local injection | `imap`, `store`, `http`, `tabellarius` | AD-6, AD-7, AD-16, AD-21, AD-30 |
| FR-58, FR-59 CalDAV, CardDAV, Collected recipients | `dav`, `pim` | AD-6, AD-28 |
| FR-60 to FR-66 encryption, deletion, search, backup, disk, check, export | `store`, `vfs`, `crypto`, `search` | AD-4, AD-5, AD-8, AD-9, AD-17, AD-21, AD-26 |
| FR-67 to FR-71 admin console and account portal | `admin`, `http`, `content`, `frontend/` | AD-16, AD-18, AD-25, AD-31 |
| FR-72 to FR-77 Modoboa import and Cutover | `migrate`, `smtp`, `admin` | AD-12 (imported hashes), AD-20, AD-27, AD-28 |
| FR-78 to FR-85 JMAP and webmail, image proxy | `jmap`, `webmail`, `content`, `fetch`, `frontend/` | AD-6, AD-14, AD-16, AD-21, AD-25, AD-31 |
| FR-86 to FR-90 packages, upgrades, configuration, CLI, health and notifications | `dist/`, `tabellarius`, `config`, `alert`, `notify` | AD-22, AD-23, AD-30, AD-32 |
| FR-91, FR-92 EAS, ManageSieve (P2) | future `eas`, `managesieve` L3 crates | AD-2, AD-6, AD-12, AD-31 |
| FR-93 to FR-97 later phases | existing crates; sandbox for decoders and AI | AD-7, AD-19, AD-21 |
| FR-98 replication (MAT) | future replication consumer of op logs | AD-5, AD-11, AD-26 |
| NFR-1 to NFR-9 resources, performance, connection limits | whole binary | AD-1, AD-3, AD-15, memory budget, S1, S4 |
| NFR-10 P4 scale | mapped only | AD-1, AD-3 |
| NFR-11 to NFR-15 reliability | `store` | AD-5, AD-8, AD-15, AD-27, AD-30 |
| NFR-16 to NFR-22 security and privacy | all | AD-10, AD-12, AD-14, AD-15, AD-16, AD-19, AD-23, AD-31 |
| NFR-23 to NFR-26 retention, logs, audit | `store`, `audit` | AD-17, AD-18, conventions |
| NFR-27 to NFR-29 accessibility and languages, public presentation settings | `frontend/`, `config`, `http` | AD-23, AD-25, AD-31, test tiers |
| NFR-30 to NFR-33 platform, licensing, supply chain | `deny.toml`, CI, `dist/` | AD-24 |
| CR-1 protocol compatibility | per-protocol L3 crates | AD-2 |
| CR-2, CR-3 client matrix and conformance suites | `tests/e2e/`, CI | test tiers |
| CR-4 TOML export and import | `config` | AD-23 |
| CR-5 sending standards (DKIM keys, List headers) | `identity`, `queue` | AD-13 |

## Deferred

- **S1 result (2026-12-20, storage engine):** SQLite + FTS5 through the S2 VFS stays; AD-3, AD-9 and AD-21 hold as written. With encryption on, on 50 reference accounts: 24 MiB anonymous memory idle with nearly empty page caches (NFR-1; the configured ceiling, 50 x 4 MiB read cache, is 200 MiB of 256 MiB, so S4 sizes the caches), 13 MiB peak importing 100,000 messages and 10 GB (NFR-2), resync p99 2.1 ms warm and worst search p99 14 ms warm and 73 ms cold (NFR-6), 1,000 forced kills including 200 on a full volume without a lost acknowledged write (NFR-11), no acknowledged write lost over 100 LazyFS power cuts with a negative control that loses writes with `synchronous = OFF` (NFR-12), and op-log replay rebuilding an equal dump (NFR-15). redb + tantivy also met the targets but trailed on idle memory, append latency (a tantivy commit per acknowledgement), recovery time, full-disk recovery, code size and dependencies (109 crates against 13). Not covered by the spike: torn writes, ENOSPC at writeback (full volume on tmpfs), deletes in the index, index text rebuilt from parsed blobs; the nightly NFR-11 and NFR-12 gates on the real binary cover them. Evidence: `spikes/s1-storage/VERDICT.md`.
- **Rotation and maintenance (2026-12-21, story 1.19):** `Store::maintain` is the single maintenance entry point the `serve` tick calls; it runs in bounded steps (journal commits, op log retention, blob collection, intent pruning and retry, idle account close, rotation) and reports each failed step without stopping the others; overlapping calls are skipped. A page key reaching `PAGE_KEY_ROTATION_SEALS`, below its seal ceiling, triggers one new DEK generation (account DEK for an account database, server DEK for `global.db` and `queue.db`); the re-seal sweep runs in bounded ranges, and retirement counts pages on a read connection without holding the writer. An account DEK generation is retired only when no page and no account blob is sealed under it; account blobs are re-sealed in place under the same id, through the same fence as any blob publish. A waiting retirement is retried at most once per `RETIREMENT_RETRY_INTERVAL`.
- **S2 result (2026-12-20, page cipher and `server.keys`):** the `vfs` crate seals every 4 KiB page with AES-256-GCM-SIV and a fresh random 96-bit nonce (stateless, misuse resistant), one page key per database and DEK generation; 32 reserved bytes per page hold tag, nonce, format and a 24-bit DEK generation; associated data binds format, generation, file role and byte offset; page 1 is sealed too. Seals are counted per page key and a new DEK generation starts before 2^32 (checkpoint `TRUNCATE`, record the switch, then seal under the new generation). `store` runs WAL mode only; the VFS refuses rollback, statement and super-journals and temporary files (`SQLITE_TEMP_STORE=3`), keeps the wal-index in process memory under the AD-30 lock, masks WAL frame checksums with an HMAC, and applies the torn-tail rule (only a final unauthenticated or never-written frame ends the WAL; any other failure is an error that keeps the WAL). Open for the `vfs` and `store` stories: authenticating WAL frame headers in the page associated data (header tampering offline truncates the WAL at an earlier commit today), and freshness against per-page, whole-file and WAL-tail replay by someone with offline write access. `server.keys` format v1: magic, version, count, then entries (kind, KEK generation u32, key generation u24, algorithm, public key, nonce, sealed key) each sealed with AES-256-GCM-SIV under an HKDF-derived wrapping key with the header and the entry's index and clear fields as associated data; every key has a copy under every KEK generation in the file; replaced through a 0600 `O_EXCL` temporary file, fsync and rename. Measured: about +1 µs per page written and +0.6 µs per page read against unencrypted SQLite; SQLite3MC costs about three times as much and drops committed transactions silently after a damaged WAL frame. Evidence: `spikes/s2-pages/VERDICT.md`. Settled by story 1.9 (`crates/vfs`): each WAL frame header is authenticated in its page's associated data; the torn-tail rule ends the WAL at a failing frame unless an authenticated frame follows a later authenticated commit frame (only that proves a synced commit was damaged); connections refuse `file:` URIs, ATTACH and therefore `VACUUM INTO`, run with `SQLITE_DBCONFIG_DEFENSIVE` (lifted only for the re-seal sweep) and `synchronous = FULL`; `vfs` refuses to register on a SQLite built without `SQLITE_TEMP_STORE=3` and `SQLITE_ENABLE_DBPAGE_VTAB`; a generation switch applies when SQLite next starts the WAL. Freshness against offline replay and the persistence of seal counts stay with `store` (`docs/stories/deferred-work.md`). Story 1.10 (`crates/store`) replaces the spike's `server.keys` entry layout with entries carrying the story 1.7 wrapped-key form (kinds: server DEK, server lookup key; code 3 reserved for the checkpoint signer), refuses copies of one key that differ across KEK generations, reads each database's bookkeeping through a read-only inspection that never checkpoints before anything is written, persists seal counts with a reservation ahead, and opens every store entry with `O_NOFOLLOW` under owner and mode checks.
- **S4 result (2026-12-20, idle memory):** with every listener, 150 idle TLS sessions and the 50 encrypted reference accounts open, the skeleton holds 82 MiB RssAnon median (NFR-1: 256 MB, read as 256,000,000 bytes) at 0% idle CPU (NFR-3), 162 MiB with every page cache full, 116 MiB with `MALLOC_ARENA_MAX=2`. That cap was then compared under load (story 2.14, 2026-12-23): on 8 processors it costs 7.7% of the flat-out throughput with files in memory and none that shows on disk, where the median latency at the rate of NFR-4 is 2.6% longer (0.4 to 5.8), for 57% and 40% less memory at the peak; the owner accepted that cost, and `docs/testing.md` has the figures. Split: runtime and listeners 0.4 MiB, 27 KiB per idle TLS session, 0.6 MiB per read connection in use, up to 30 KiB of channels per account. The system allocator stays (jemalloc 25% less than glibc's default arenas once caches fill, 2 arenas 28% less, mimalloc 47% more). SQLite page cache 512 KiB per connection (4 MiB put the load at 628 MiB; warm NFR-6 reads on one connection unchanged from 4 MiB to 256 KiB), read pool of 2. The budget table is `types::limits::MEMORY_BUDGET` (241.8 MiB of 244.1, so a crate that needs more takes it from another line); `rssanon.sh` is the nightly NFR-1 method. Evidence: `spikes/s4-memory/VERDICT.md`.
- **S3 result (AD-10 confirmed, 2026-12-20):** the classical retry applies only to TLS failures a group list can cure, not to a protocol-version refusal or a STARTTLS refused with an SMTP reply, which go straight to the plaintext retry when the destination is opportunistic; an unexpected SMTP reply after the handshake is no TLS failure. Inbound, the server keeps advertising STARTTLS to a sender whose handshake failed and leaves the plaintext fallback to the sender (Postfix defers, then falls back after `minimal_backoff_time`). The live cells were measured on a rented host on 2026-12-23 (story 2.14): inbound from Gmail, Outlook.com and the owner's Modoboa, outbound to Orange and the Modoboa, all in TLS 1.3; Free refuses `EHLO`, and the owner has no account with the other senders. Evidence: `spikes/s3-tls/VERDICT.md`.
- **S5 result (2026-12-20, automated part):** a prototype on the AD-7 schema passes the six-row matrix (FR-54 Junk, shared flag through two Mailboxes with CONDSTORE over the wire, last membership to Trash, Trash expunge, MOVE, restart keeping UIDVALIDITY, UIDs, flags and HIGHESTMODSEQ) and the imaptest scripted suite (35 pass, 0 fail, 37 skipped for extensions not advertised); under concurrent stress every imaptest error is an owned-flag or owned-keyword change seen through the other Mailbox, the designed shared-flags divergence (FR-54 list, now of the server itself: `tests/e2e/imaptest/divergences.tsv`). `imap-codec =2.0.0-alpha.10` and `imap-types =2.0.0-alpha.8` stay pinned: SPECIAL-USE, LIST-EXTENDED and ESEARCH gaps have workarounds, and nothing goes upstream: the project takes no contribution written with an LLM. No chrono in the Stack: INTERNALDATE goes through the codec until `imap-types` offers non-chrono date constructors. The week with real clients and the upstream PR are withdrawn (owner, 2026-12-23): the CR-2 runs of the release tier look at them. Story 3.10 removed the spike, whose stress runs the nightly tier has; its verdict and its runbook for real clients are in the history, `git show b4a3fab:spikes/s5-imap/VERDICT.md`.
- **S6 result (2026-12-20):** `mail-auth` 0.17.0 diverges from RFC 9989 on record validity (several records at one name, `v=` case, invalid `p` or `np` with or without `rua`), so `filters` gets an own DMARC policy layer built on the spike's vectors and keeps `mail-auth` for SPF, DKIM and ARC; the four divergences go upstream as issues. `mime` builds its one `MessageParser` from `types::limits` (depth 32, 1,000 parts), reads a message past a limit up to it and names the limit in the result; the message is accepted and stored whole (owner, 2026-12-22, instead of 5.6.0 at DATA). It opens encoded messages itself, 3 one inside the other, since the parser would decode them before their bytes can be charged, and charges every decoded byte to a per-message budget of 2 times the message size, walking leaf parts only. It sets the limits of the parser on headers from `types::limits` too (65,536 fields, 1 MiB for one header, 262,144 parameters and unknown names, per source), which need `mail-parser` 1.0.6 (story 2.9). None of them bounds the text the parser copies over all the parts, so `mime` counts it in a pass before each parse and hides from the parser the fields that cost the most when they could pass 24 MiB together, and any one that could take more than 64 times its length: reading a 50 MB message takes at most 128 MiB on top of it. `mail-auth` cannot take an existing resolver, so `dns` builds the one `MessageAuthenticator` (DNSSEC through `ResolverOpts::validate`) and shares `authenticator.resolver().clone()` for every other lookup; `MessageAuthenticator`'s constructors join `clippy::disallowed_methods` outside `dns`. The server's hickory version follows `mail-auth`'s requirement. Evidence: `spikes/s6-mailauth/VERDICT.md`. **Revised by story 4.2 (2026-12-25):** two later upstream commits correct the four divergences, and every vector of the spike passes on them, so there is no own DMARC policy layer. They are in no release, and no constructor takes our trust anchor, so the crate is the fork `mail-auth-tab` (AD-24): its resolver is a trait, which `dns` implements over `Dns::lookup`. No resolver is shared, the cache budget and the validation state stay those of `dns`, and hickory follows `dns` alone. The layer is in `spam`.
- **Automatic junk keywords** (§13 Q5): keyword-only changes do not train until runs with real clients say which clients set them; AD-20 stands either way.
- **Gmail app behavior** (§13 Q2 "Report spam", Q3 autoconfiguration): S5 and the client-setup epic; AD-20 already trains only on Junk-membership moves.
- **Modoboa hash schemes:** imported hashes and their verifiers wait for story 15.26 (`MVP-A+`, owner 2026-12-23); AD-12 types them then.
- **Modoboa forwards, auto-replies and Rspamd settings** (§13 Q6): owner check before the importer epic; AD-28 and `filters` take forwards and replies.
- **AD-24 MPL-2.0** for `webauthn-rs` against NFR-31's permissive wording, or the permissive `passkey` crate if it fits as a relying party: owner call before the `MVP-A+` passkey story, which adds the crate-scoped exception only if MPL-2.0 is accepted.
- **Owner confirmations (PRD readings), before the stories they touch:**
  - AD-22 the previous minor opening a store migrated by the next one, which refines FR-87's "refuses a schema newer than the binary".
  - AD-26 UIDVALIDITY change at a full restore epoch, an exception to FR-53.
- **ARC and DKIM2 (watch):** `draft-ietf-dmarc-arc-to-historic` would move RFC 8617 to Historic and is not settled; ARC stays for interop, inbound only under the trusted-forwarder list (the reputation signal that draft asks for), and the ARC sealing story (FR-16) re-checks the IETF status before it starts. DKIM2 (`draft-ietf-dkim-dkim2-spec`, post-quantum signature capable, implemented in `mail-auth`) is watched with no commitment; DKIM key types are already settings (AD-10).
- **`deny.toml`:** the `ring` and OpenSSL bans, the single `aws-lc-sys` version and the `rusqlite` and RustCrypto wrappers land with the first `Cargo.toml` (story 1.2); that first `deny.toml` carries no MPL-2.0 exception (AD-24). The current file predates this spine.
- **Effort estimate per slice:** owned by the slice table of `docs/prd/epics.md`, which reconciles the research's 85 to 114 owner-weeks with the brief's 4 to 7 months; the §10.3 additions are re-sized there.
- **Frontend component library and rich-text editor:** chosen at the first frontend story after checking WCAG 2.2 AA support and maintenance; the JMAP sync engine and list virtualization are built in-house.
- **Shared Lorica crates:** revisited once Lorica moves from `ring` to aws-lc-rs.
- **EAS, ManageSieve, multi-tenancy, SSO, LDAP, replication:** mapped only; their own spines when their phase is planned. EAS waits on the patent review (§13 Q7).
- **Release pipeline details** (signing keys, repository hosting, attestations): follow Lorica's `dist/` at the packaging epic; no tag is cut before the release workflow exists.
- **Scope list visibility:** `.claude/` is not committed, so the scope list and the crate mapping above move into `CONTRIBUTING.md` with the first commit.
