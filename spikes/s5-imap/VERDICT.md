# Spike S5 verdict: IMAP interoperability on shared flags

Author: Romain G. Date: 2026-12-20. Story 1.17, decides AD-7, the
imap-codec pin, and PRD §13 Q4 and Q5 (Q2 rides on the same client week).

## Result

**AD-7 shared flags: holds against imaptest; the client week is withdrawn.
Pins: `imap-codec =2.0.0-alpha.10` and `imap-types =2.0.0-alpha.8`
confirmed. CONDSTORE: implemented, QRESYNC absent.** Every row of the
story's matrix passes over IMAP. Every imaptest scripted test that runs
passes; the stress runs report only the divergence shared flags cause by
design, each classified with its reason. The crates carry the whole
command set the target clients need; their gaps are extensions, written
up as upstream drafts, none opened.

Exit rule (spine, spike table): "Thunderbird, iOS Mail and the Gmail app
accept shared-flags COPY semantics for a week; imaptest run; first
upstream PR open".

| Criterion | Status | Evidence |
| --- | --- | --- |
| imaptest run, scripted and stress, against the prototype | met | `results/imaptest-scripted.*`, `results/imaptest-stress*`, `results/summary.json` |
| Every imaptest failure classified | met: none unclassified | `results/imaptest-scripted.jsonl`, `results/imaptest-stress.jsonl` (`class`, `reason`), `imaptest/classification.tsv` |
| Story matrix (FR-54, shared flag, last membership, Trash expunge, MOVE, restart) | met, every row | `results/matrix.jsonl` (verdict, detail and protocol transcript per row) |
| Thunderbird for a week | **withdrawn** (owner, 2026-12-23) | `RUNBOOK.md` |
| iOS Mail for a week | **withdrawn** (owner, 2026-12-23) | `RUNBOOK.md` |
| Gmail app for a week | **withdrawn** (owner, 2026-12-23) | `RUNBOOK.md` |
| First upstream PR open | **pending** (outward-facing, owner) | `upstream/01-special-use.md` and `.patch`, ready |
| No container, network, volume or image left | met | `results/teardown.jsonl` |

`sh spikes/s5-imap/run.sh` exits 0 only when every matrix row passes, the
unit tests pass, imaptest produced scripted results and no imaptest
failure lacks a classification; teardown then checks that nothing of the
`s5-imap` project is left. `sh scripts/check.sh` still exits 0: the spike
is not a workspace member.

## The prototype

`src/` is a throwaway IMAP4rev1 server on the pinned crates only (the
spine Stack rows: imap-codec, imap-types, tokio, rustls and tokio-rustls
on aws-lc-rs, rusqlite bundled; nothing else in `Cargo.lock` is a direct
dependency). Port 143 with STARTTLS and port 993 with implicit TLS, on a
self-signed throwaway end-entity certificate (extendedKeyUsage
serverAuth) made at first start. Before TLS the server advertises
LOGINDISABLED and refuses LOGIN and AUTHENTICATE with PRIVACYREQUIRED
before any continuation, so a client is never invited to send a password
in clear. TLS handshakes time out after 30 s, IDLE ends with BYE after 30
minutes (RFC 2177 has clients re-issue it within 29).

Commands: every command the story lists. The advertised capabilities are
built by `capabilities()` in `src/session.rs`; the LOGIN replies in the
`results/matrix.jsonl` transcripts show them as served after login.

Store (`src/store.rs`): AD-7 over one SQLite file per account. A message
row is immutable and carries the shared flags and keywords; a membership
row is `(mailbox_id, uid, message_id, modseq, deleted)`. A flag change
bumps the account sequence (AD-6) and writes it as the modseq of every
membership of the message, so every Mailbox holding it sees the change
and its HIGHESTMODSEQ moves. Expunging removes memberships; a message
left with none moves to Trash under a new UID, and one expunged from
Trash is destroyed. UIDVALIDITY is allocated once per Mailbox and stored.

Change propagation: every session of the account is woken on a change
(IDLE at once, the others at their next command) and diffs its view
against the store: EXPUNGE, EXISTS and RECENT, then FETCH with UID, FLAGS
and, under CONDSTORE, MODSEQ for every membership whose modseq moved.
A keyword is announced by an untagged FLAGS before the first FETCH that
carries it.

Command log (`src/log.rs`): one JSON line per command, with the server
process's run id and connection number (connection numbers restart with
the server), client (from ID), user, Mailbox, command and its arguments in
summary (STORE operation and flags, COPY and MOVE targets with their
roles, APPEND target and Message-ID, FETCH items, how many responses it
returned and whether they covered the whole Mailbox with content or flags
only, expunge fates), result and duration. Credentials never reach it,
whatever the spacing of the line (unit tests
`credentials_never_reach_the_log`, `odd_spacing_does_not_leak_credentials`). `s5-imap report` turns it
into the per-client summary `RUNBOOK.md` uses; `results/server-report.md`
is that summary for this run (imaptest sends no ID, so its connections
are grouped under "(no ID)").

## Matrix

From `results/matrix.jsonl`, driven over implicit TLS by
`s5-imap matrix` with the throwaway certificate as its only trust root:

| Row | Result | What the evidence shows |
| --- | --- | --- |
| FR-54 testable | pass | copy to Archive, `\Deleted` and EXPUNGE in INBOX: the Archive membership survives without `\Deleted`, the INBOX search is empty and nothing went to Trash |
| Shared flag | pass | `+FLAGS (\Seen)` through INBOX; a second session idling on Archive receives `* n FETCH (UID u FLAGS (\Seen ...))` and a later FETCH confirms it; a third session on `SELECT Archive (CONDSTORE)` gets the Archive UID back from `UID FETCH 1:* (FLAGS) (CHANGEDSINCE h)` with a MODSEQ above the HIGHESTMODSEQ `h` it saw at SELECT |
| Last membership | pass | the only membership expunged from INBOX; the message is found in Trash at a UID at or above Trash's UIDNEXT before, with `\Flagged` and without `\Deleted` |
| Trash expunge | pass | UID EXPUNGE in Trash; a Message-ID search over every Mailbox finds nothing |
| MOVE | pass | `UID MOVE` INBOX to Archive: untagged `OK [COPYUID ...]` before the EXPUNGE, one membership left, in Archive, at the COPYUID destination UID |
| Restart | pass | every Mailbox's UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ, UIDs and per-UID flags identical before and after `compose stop` / `up` of the server; a failed EXAMINE or a missing response code fails the row |

The same rows are unit tests of the store (`src/store.rs`, tests named
after each behaviour), run in the image build: `results/unit-tests.txt`.

## imaptest

Built from pinned sources in `imaptest/Dockerfile` (provenance in
`results/imaptest-provenance.txt`): Dovecot CE 2.4.5 (imaptest links
against its libraries), tarball SHA-256
`868c2686a61b5f8e00a3e4721789b1ab46e6528fd773a5fbed07a6ecba7731e6`, and
imaptest tag 2.4.5, commit `bc2301917a0d7d0acd2e6557dc191988a05e81ba`,
fetched by that commit with git and checked against it in the build
(a GitHub generated archive is not byte-stable, so its SHA-256 is no
pin). Dovecot publishes no checksum file for this release: the hash was
computed on 2026-12-20 from the download and is pinned from then on.

### Scripted tests

Every test file shipped with imaptest, one imaptest run each
(`imaptest/run-in-container.sh`). A test with any failed group or a
non-zero imaptest exit is a failure, whatever it skipped. Per test status in
`results/imaptest-scripted.jsonl`, counts in `results/summary.json`:
every test that runs passes, including `copy`, `move`, `expunge`,
`expunge2`, `store`, `uidplus` and `uidvalidity`. No scripted test checks
that a copy keeps its own flags after the original changes, so shared
flags cause no scripted failure.

The skipped tests need a capability the prototype does not advertise
(imaptest skips them rather than failing): CATENATE, MULTIAPPEND, BINARY,
ESEARCH, ESORT, SORT, THREAD, CONTEXT=SEARCH, LIST-EXTENDED, NOTIFY with
QRESYNC, URLAUTH. Two of them are crate gaps (ESEARCH, LIST-EXTENDED,
below); the rest are extensions outside the S5 command set.

### Stress runs

Raw outputs in `results/imaptest-stress-*.txt`, error kinds counted and
classified in `results/imaptest-stress.jsonl`:

- `inbox`: ten clients on one INBOX for 55 s with a checkpoint every
  10 s (state tracking and consistency checks between sessions). No
  error, no stall, exit 0 (`results/imaptest-stress.jsonl`, `stress-run`
  line; `run.sh` fails a run that stalls, is forced to stop or exits
  non-zero).
- `shared-inbox` and `shared-archive`, concurrently, on one account: five
  clients on INBOX copying into Archive (`copybox=Archive`), five on
  Archive, both with `own_flags` (each client owns some flags and checks
  that nobody else changes them). The only errors are "Owned flag
  changed" and "Owned keyword changed", classified **shared-flags**: a
  flag stored through the INBOX membership shows through the Archive
  membership of the same message, which `own_flags` reads as another
  client touching what it owns. This is the FR-54 divergence, the one
  AD-7 chooses; its reason is in `imaptest/classification.tsv`, the
  divergence list FR-54 asks for.

The classification is per run: the shared-flags rows exist only for the
two `shared-*` runs, so the same error in the single-mailbox `inbox` run
would be unclassified and fail `run.sh`.

The stall of the earlier 60 s `inbox` runs is imaptest's, not the
prototype's. Those runs ended on a checkpoint (60 s, every 10 s): every
client then sat "stalled ... in APPEND" or "in SELECT" until imaptest's
second stop timeout. Evidence, from a reproduction (40 s, checkpoint 10):
imaptest prints a state name rather than a command for a stalled client
only when the client has no command in flight (`print_stalled_imap_client`
in imaptest.c); the server's log shows a tagged OK for every command
those connections sent; a fresh connection to the same account at that
moment logged in, examined every Mailbox and listed its UIDs normally;
the same run without checkpoints, or ending 5 s after one (55 s,
checkpoint 10), has no stall. In imaptest 2.4.5 a checkpoint that starts
as the stop timer fires skips the disconnecting clients but is never
closed (`checkpoint.c`), and clients send nothing while a checkpoint is
open (`imap_client_cmd_reply_finish`). The run now ends between
checkpoints.

Prototype bugs imaptest found, all fixed in the spike before this run:
keywords sent in FETCH before an untagged FLAGS announced them; STORE
skipping the FETCH for a message another session had expunged; ENVELOPE
losing `addr-spec (comment)` display names and source routes; SEARCH
FROM/TO/CC/BCC missing an address with comments inside it. None is about
shared flags. Review found and fixed more, each with a unit test: a stray
`)` in an address header spun the tokenizer forever; a multipart cut at
the nesting limit made BODYSTRUCTURE panic (now shown as
application/octet-stream); RENAME matched inferiors case-insensitively
and DELETE and RENAME left subscriptions stale.

What imaptest does not see: an EXPUNGE of the last membership moves the
message to Trash instead of removing it (`results/server-report.md`,
expunge fates). imaptest never looks at Trash, so this passes silently;
with real clients it is the behaviour to watch (RUNBOOK day 3).

## AD-7 findings for the architecture

- **One membership per Mailbox and message.** COPY into a Mailbox that
  already holds the message adds no membership and answers with the
  existing UID in COPYUID; if that membership was marked `\Deleted`, the
  mark is cleared and its modseq bumped, or the user's fresh copy would
  vanish at the next EXPUNGE (unit test
  `copy_onto_a_deleted_membership_clears_deleted`). JMAP `mailboxIds` is a
  set, so two memberships of one message in one Mailbox have no JMAP
  form. Proposed precision for AD-7: "at most one membership per
  (Mailbox, message); COPY or MOVE onto an existing one reports it and
  clears its `\Deleted`". MOVE into the same Mailbox still gives a new
  UID (imaptest `move` expects it).
- **COPY carries `\Deleted`** to the new membership, as RFC 3501 COPY
  preserves flags; `\Deleted` then lives on each membership independently.
- **Superseded drafts.** The 60 s window of AD-7 is implemented as
  written and unchanged: imaptest cannot exercise it, the client week
  (RUNBOOK day 4) can.
- **DELETE of a Mailbox** applies the same lifecycle: a message whose
  only membership it held moves to Trash, one held elsewhere too just
  loses that membership (unit test
  `delete_moves_sole_copies_to_trash_and_keeps_shared_ones`).
- **`\Recent`** is claimed once per membership by the first session that
  sees it, atomically in the store; EXAMINE never claims it.

## Crate gaps and the pin decision

The pinned crates decode and encode the whole S5 command set, CONDSTORE
included (`src/gaps.rs`, `commands_the_codec_decodes`). Gaps, each pinned
by a test in `src/gaps.rs` that turns red when an upgrade closes it, and
each written up in `upstream/` (not opened):

| Gap | Effect on the prototype | Draft |
| --- | --- | --- |
| No SPECIAL-USE capability or RFC 6154 attribute variants | sent through the generic extension variants, same bytes | `upstream/01-special-use.md`, tested patch `01-special-use.patch` |
| `CommandBody::List` has no LIST-EXTENDED selection or return options; no LIST-STATUS; no CREATE USE | LIST-EXTENDED, LIST-STATUS and CREATE-SPECIAL-USE not advertised | `upstream/02-list-extended.md` |
| No ESEARCH | not advertised | `upstream/03-esearch.md` |
| `DateTime`/`NaiveDate` built only from chrono types, chrono not re-exported | INTERNALDATE built by decoding a formatted line, no chrono dependency | `upstream/04-datetime-constructors.md` |

QRESYNC is not a crate gap: the types are there (`Vanished`, the SELECT
parameter, the FETCH modifier). The prototype does not implement it.

**Pin decision: keep `imap-codec =2.0.0-alpha.10` and
`imap-types =2.0.0-alpha.8`.** Nothing the target clients need is
missing; every gap has a workaround in the prototype and an upstream path.
`01-special-use` is the recommended first PR for the exit rule: small,
tested, and about the roles AD-7 and FR-53 rest on. Open decision for the
architecture: chrono in the Stack, or wait for `04`.

## Dependency policy

`cargo deny --locked check` with the root `deny.toml` on the spike graph
(`results/deny.txt`): advisories, licenses and sources ok; `bans` fails on
one entry, `rusqlite`, which the root policy allows only under the store
and vfs crates (AD-3). The spike crate uses it directly for its scratch
store, so this is the layering rule doing its job, not a supply-chain
finding. No `chacha20` anywhere; `ring` is in `Cargo.lock` only as an
optional dependency of `rustls-webpki` that nothing enables (`cargo tree
-i ring` on the Linux x86_64 graph prints nothing).

## Client cells (not measured)

The owner withdrew the client week on 2026-12-23. The runs with real clients
before the public release fill these cells.

| Question | Thunderbird | iOS Mail | Gmail app |
| --- | --- | --- | --- |
| Duplicates (in a folder, or in Sent) | pending | pending | pending |
| Lost flags | pending | pending | pending |
| Resync loops | pending | pending | pending |
| Sets `$Junk`/`$NotJunk` without a human action (§13 Q5) | pending | pending | pending |
| Folder treated as All Mail (§13 Q4) | n/a | n/a | pending |
| "Report spam" moves to Junk (§13 Q2) | n/a | n/a | pending |
| Accepts shared-flags COPY for a week | pending | pending | pending |

`RUNBOOK.md` gives the setup, the daily actions and how the command log
answers each row.

## What remains of the spike

- The cells above and the §13 Q2 and Q5 answers, at the runs with real
  clients before the public release. Q4 is settled: no `\All` Mailbox.
- Opening `upstream/01-special-use` (exit rule) and, at the owner's
  choice, the three issues.
- Removing the spike once the spine records the result, keeping this
  verdict, `RUNBOOK.md`, `results/` and `upstream/`.

## Upstream contributions (2026-12-21)

The drafts in `upstream/` are not submitted. Since 2026-11-15 the imap-codec contribution guide states that the project does not accept contributions generated by LLMs, and these drafts were written in an agent workflow. They are not needed either: on imap-codec `main` (`b8a0654`), the RFC 6154 attributes parse and serialize through `FlagNameAttribute::Extension` (`\Sent`, `\Junk` and the others round-trip with their backslash) and `SPECIAL-USE` through `Capability::Other`, so the IMAP stories map them in Tabellarius without a fork. Upstream tracks native support in issue #198. The exit rule's "first upstream PR opened" item is withdrawn by the owner; the client week moved to story 3.10.
