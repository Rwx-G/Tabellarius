# Epic 3 Context: Read mail in Thunderbird

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

A User reads, flags, moves and searches their mail over IMAP from Thunderbird and K-9 Mail, with a password or an App password, through one authentication service and one rate limiter. This closes the week 8 checkpoint: mail received on port 25 is read in Thunderbird (3.11 is outside it).

## Stories

- Story 3.1: Sign in with a password stored as an argon2id hash
- Story 3.3: Create, scope and revoke App passwords
- Story 3.4: Rate-limit authentication with one limiter for every protocol
- Story 3.5: Connect over IMAP on ports 993 and 143 and sign in
- Story 3.6: Browse Mailboxes and read messages in Thunderbird
- Story 3.7: Flag, copy, move and delete messages across Mailboxes
- Story 3.8: Stay in sync with IDLE, CONDSTORE and QRESYNC
- Story 3.9: Search mail through the full-text index
- Story 3.10: Sort and thread messages, and pass the IMAP conformance gate
- Story 3.11: Refuse common and breached passwords from an embedded list

## Requirements & Constraints

- **Passwords:** NFKC, then 15 to 128 code points; no composition or expiry rules. Rules apply when a password is chosen, never at sign-in. No Administrator sets or sees one.
- **No account oracle:** unknown account and wrong password give the same answer and timing on every protocol.
- **Memory:** idle under 256 MB with 50 accounts and 150 IDLE sessions; under 1 GB at 1,000 sign-ins/s while signed-in sessions answer within 1 s. Little of the budget is left, as `memory_budget_total` adds it up: a new cache takes from another `types::limits` line.
- **Latency:** p99 on 50,000 messages: resync 50 ms; full-text search 200 ms in use, 500 ms after an idle hour.
- **IMAP limits:** connection caps per address and global, 20 sessions per account, 30-minute idle timeout, each hit counted. SEARCH, SORT, THREAD and LIST patterns have cost budgets and fail with a tagged `NO`; LIST matching never backtracks.
- **Retention:** change and deletion records 30 days; authentication events 6 months, addresses pseudonymized after 30.
- **Gates:** nightly imaptest with each shared-flags divergence listed with its reason; IMAP and `query` parsers fuzzed; kill loop covers expunges and index writes; runs with real clients wait for the public release.

## Technical Decisions

- **`auth`:** every front-end calls `auth::authenticate(credential, protocol, peer, transport)`; `transport` is a proof only a TLS connection can build. The acceptance matrix is default deny per protocol: account password on IMAP only while 2FA is off, Administrators never.
- **Hashes:** argon2id at 19 MiB, t=2, p=1 or above, on the blocking pool with 2 permits and a bounded queue; salt drawn before the op.
- **Keyed secrets:** App passwords and Activation links have at least 128 bits and are stored as a keyed hash with its key generation; lookups try every live generation. App passwords never take the argon2id permits. Links last 72 hours, work once, are bound to a principal type, are never a protocol credential, and travel in the URL fragment.
- **Limiter:** keyed by account and by /24 or /64; sources with a recent success and App passwords are spared account limits. Its state is ephemeral; last use and security events are journal.
- **Crate edges:** `imap` may use only `store`, `search`, `auth`, `directory`, `query`, `mime` and `types`; TLS and settings are injected by the binary.
- **Codec:** `imap-codec =2.0.0-alpha.10` and `imap-types =2.0.0-alpha.8`. Special-use attributes go through the generic extension variants, `INTERNALDATE` through the codec (no chrono). The codec refuses `LIST` selection and return options, `CREATE ... (USE)` and `SEARCH RETURN`, which 3.6 and 3.9 need; upstream takes no LLM-written contributions, so each needs a local solution. IMAP4rev2 needs ESEARCH.
- **Mail model:** messages are immutable; flags and keywords belong to the message, `\Deleted` to the membership. At most one membership per Mailbox and message: COPY or MOVE onto an existing one reports its UID and clears `\Deleted`.
- **Removal:** the last membership outside Trash moves to Trash with a new UID; from Trash it is destroyed. Destroyed directly: a draft superseded within 60 s of a `\Draft` addition to Drafts, and removals with origin `Import`. DELETE of a Mailbox follows the same lifecycle.
- **Sync:** UIDVALIDITY survives restarts and renames. MODSEQ is the account `seq`, per membership; a flag change bumps every membership. Pruning raises `vanished_floor`. QRESYNC below it or below `import_modseq` gets `VANISHED (EARLIER)` for every UID that is not there. Events are post-commit hints: sessions re-read by `seq`, and a lagging one resyncs from `changelog`. An idle session keeps only a read connection.
- **APPEND** is a `store` op with the delivery write order, not a delivery. Ops carry `origin` and the client `ID` for the epic 4 learner.
- **Search:** IMAP keys map to the pure `query` AST; only `search` turns it into SQL and FTS5. Index rows are derived, written with the message, rebuilt in the background, never ops. Body text stops at 1 MB.
- **Password list:** sorted 64-bit SHA-1 prefixes (8 MB at most), vendored with digest and provenance, read in place, exact match.

## Cross-Story Dependencies

- 3.1 precedes 3.3, 3.4 and 3.11; 3.1 and 3.3 to 3.5 precede 3.6, then 3.7 to 3.10. 3.9 adds index rows to the delivery step slot and to the 3.7 APPEND path.
- No virtual `\All` Mailbox ships, and no test by a person is planned: imaptest and scripted clients cover the epic.
- 3.8 moves the memory gate script out of `spikes/s4-memory`; 3.9 must confirm the 512 KiB page cache on a cold cache with concurrent readers.
- Left to later epics: import (6), imported Modoboa hashes (15), submission (8), 2FA, portal and web sessions (11), quota enforcement (12), metrics endpoint (13).
