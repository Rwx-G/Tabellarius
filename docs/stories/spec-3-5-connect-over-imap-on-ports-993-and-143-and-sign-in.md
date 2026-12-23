---
title: 'Story 3.5: Connect over IMAP on ports 993 and 143 and sign in'
type: 'feature'
created: '2026-12-23'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Mail is stored, but no client can reach it: the server speaks no IMAP.

**Approach:** A new crate `imap` runs the session up to sign-in; the binary opens the listeners and makes the handshakes. The criteria of story 3.5 in `docs/prd/epics.md` apply, unless a decision below differs.

## Boundaries & Constraints

**Always:**
- **Edges.** `imap` never names `tls`. It gives the plaintext stream back after `STARTTLS`; the binary makes the handshake for both ports and passes the stream with its `TlsProof`.
- **Codec.** Exact pins, no fork, `quirk` features off. What it refuses goes through a stage of `imap` before it (Design Notes).
- **Framing and credentials** are read by `imap` itself: the codec's `Fragmentizer` and `Secret` keep copies nobody can wipe, and the former whole literals. Only CRLF ends a line. Buffers are wiped; no command is logged.
- **`IMAP4rev2` is advertised from story 3.9**, not here: it promises ESEARCH and SEARCHRES. Until then `IMAP4rev1` alone.
- **Capabilities** come from one function of the session state and list only what is served.
- **Limits** in `types::limits`: 512 connections, 200 per address or network; of those not signed in, 128 and 20; 20 sessions per account; 3 minutes to sign in, 30 idle after; 5 minutes for a command begun; 8 KiB per command before sign-in, 64 KiB after, literals included; 10 commands in a row refused with `BAD`, or 5 failed sign-ins. The peak memory assertion counts them.

**Never:**
- Mailbox commands, IDLE, APPEND, the rate limiter: other stories. Their commands get a tagged `BAD`.
- `PREAUTH`, a continuation for a credential before TLS, mechanisms other than `PLAIN`.
- A dependency outside the spine Stack table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sign in | `LOGIN`, `AUTHENTICATE PLAIN` with or without initial response | tagged `OK` with the new capabilities | N/A |
| Any failure of `auth` | wrong, unknown, refused, queue full | one `NO [AUTHENTICATIONFAILED]` | counted |
| Before TLS | `LOGIN`, `AUTHENTICATE` | `NO [PRIVACYREQUIRED]`, no continuation | N/A |
| Injection | bytes after `STARTTLS` | `BYE`, closed | counted |
| Large `{n}` | past the limit | tagged `NO [TOOBIG]`, session goes on | counted |
| Large `{n+}` or line, bare CR or LF | any state | `BYE`, closed | counted |
| Connection cap | 143 / 993 | `BYE` / closed without a handshake | counted |
| 21st session | right password | tagged `NO [LIMIT]`, `BYE` | counted |
| `ID` | any state, 30 pairs at most | name and version kept, bounded; answers the server's name only | `BAD` |
| `ENABLE` | signed in, unknown names | `ENABLED` with those known, none yet | `BAD` before sign-in |
| `NAMESPACE` | signed in | personal `""`, delimiter `/`, others `NIL` | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/connection.rs` -- the model: deadlines, `start_tls`, `unless_panic`, `goodbye` then `cut`; no edge allows sharing it
- `crates/tabellarius/src/inbound.rs` `Smtp::run`, `admit` -- the model of the listener and its drain
- `crates/tabellarius/src/listeners.rs` `Protocol::ALL`, `Listeners::start`, `Admission`; `supervisor.rs` `start`; `metrics.rs` `event_name`
- `crates/tls/src/server.rs` `Serves` -- has no IMAP variant
- `crates/types/src/limits.rs` -- `TLS_SESSION_BYTES`, the peak assertion after `INBOUND_DELIVERIES_BYTES`

## Tasks & Acceptance

**Execution** (1 to 5 need nothing of `auth`; 6 waits for story 3.1):
- [x] 1. `crates/types/src/limits.rs` -- the limits above
- [x] 2. `crates/tls` -- `Serves::Imap`: the strict policy, ALPN `imap`, the mail host's certificate for a client that names no host, never an expired one
- [x] 3. `crates/imap` -- framing, token scanner, reading of credentials, session states and their commands, the count per account
- [x] 4. `fuzz` -- `imap_commands`: any cut of the stream gives the same commands, and what the codec gives on valid input; `imap_session` before TLS
- [x] 5. `crates/tabellarius` -- protocols `imaps` and `imap`, second `Admission` left at sign-in, events, drain; `dist/tabellarius.toml`
- [x] 6. `crates/imap` -- `LOGIN` and `AUTHENTICATE` through `auth::authenticate`, the only call; e2e smoke signs in on both ports
- [x] tests -- every row of the matrix; every event and capability iterated
- [x] `docs/prd/epics.md` -- `IMAP4rev2` moves from 3.5 to 3.9, with SEARCHRES; the caps on 993
- [x] `docs/operations`, `CHANGELOG.md` -- the listeners an installed host adds by hand

**Acceptance Criteria:**
- Given a panic in one command, when it occurs, then that session gets `BYE`, the others go on and the failure is counted
- Given a stop during a sign-in, when it ends within the drain deadline, then its answer precedes `BYE`; idle sessions get `BYE` at once
- Given the logs of the e2e run, when searched for the passwords used, then none is found

## Implementation Notes

- **The proof goes with the sign-in.** `serve` takes the `SignIn` of its connection, and `serve_plaintext` none. The binary makes one for each handshake, `StoredCredentials`, which holds the `TlsProof` and calls `auth::authenticate`. So `imap` needs neither `tls` nor `auth`, and its tests and fuzz targets need no handshake.
- **`Unavailable` is no failure.** It is answered `NO [UNAVAILABLE]`, has an event of its own, and does not count towards the five failed sign-ins, where the matrix has one answer for every failure of `auth`. A full queue stays a refusal. `SignInFailure` is where story 3.4 adds its wait.
- **A session outlives the credential it was opened with** until story 3.3 ends it.
- **`PASSWORD_HASHES_WAITING_MAX` went from 64 to 128**, as many as `IMAP_STRANGERS_MAX`, which the build checks: 128 clients that come back at once after a restart would otherwise fill the queue, and some would be told that their password is wrong. The last one waits a few seconds; what waits holds no memory for its hash.
- **A client that leaves during the hash** is not noticed until its answer: its attempt is judged and counted, and it holds its place meanwhile. Only a stop or the end of its time drops a sign-in, which `auth` then counts as failed.
- **Memory.** A session at its fullest took 94 KB when it was measured (2026-12-23), under the 96 KiB of `IMAP_SESSION_BYTES`; `crates/tabellarius/tests/imap_memory.rs` measures it at each run. Two things make 512 of them fit under NFR-2: `SMTP_SESSION_BYTES` went from 448 to 384 KiB, over the 375 KB measured, and only 32 commands longer than 8 KiB are held at once.
- **Long commands.** An account has 4 of the 32 places at most. A command waits up to five minutes for one, then has a minute to come, which the wait does not shorten: two accounts could otherwise keep everyone else waiting.
- **`ID` and `ENABLE` are counted before the codec reads them**: it makes a pair of each field, many times the bytes it came in.
- **A fault that keeps IMAP from making a TLS handshake is logged once an hour**, for each kind of fault, since any peer can run into it: `ServerTls::is_fault_to_log`, which SMTP uses too.
- **A literal is accepted for `ID` and, over TLS, `LOGIN` alone**; any other command that announces one with `{n}` is refused before it is sent.
- **`chrono` is a temporary exception**, accepted by the owner on 2026-12-23: `imap-codec` and `imap-types` need it, with no feature to leave it out, and RUSTSEC-2026-0543 says it is unmaintained. `.cargo/audit.toml` has the exposure and what ends the exception.
- **A tag longer than 128 bytes** gets an untagged `BAD`: every answer repeats it.

## Spec Change Log

- 2026-12-23: a sign-in the server cannot judge is answered `NO [UNAVAILABLE]`, where the matrix has one answer for every failure of `auth`. A client told that its password is wrong would ask its owner for another.

## Review Triage Log

Independent review of tasks 1 to 5, 2026-12-23. It found no way to inject a response nor to read a password. Task 6 was read apart.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A few accounts take every place of the long commands, and who waits loses its time to send | patch | Four places for each account; the time starts with the place |
| 2 | Answers ready before a wait are not sent until after it | patch | They are sent first |
| 3 | The codec makes a pair of each field of `ID` and `ENABLE`, many times what came in | patch | They are counted before it reads them |
| 4 | A client that names the mail host gets the fault of an unknown name when the certificate is missing, and nothing is logged | patch | It is the fault of the server, logged |
| 5 | That line is written at every handshake, which any peer can repeat | patch | Once an hour for each kind of fault; SMTP and HTTPS had the same defect, fixed apart |
| 6 | A credential is decoded where it is refused anyway | patch | The state of the session is looked at first |
| 7 | The handshake has no bound of the session and a panic in it is not counted | patch | `Visit::encrypt` |
| 8 | The test of the stuck session passes for another reason | patch | Rewritten |
| 9 | `chrono`, which the codec needs, is unmaintained | accepted | Exception of the owner, with what ends it |
| 10 | The memory of the sessions counts on the reference load being all IMAP | patch | Stated at the constant, for the change that adds another kind |
| 11 | 64 sign-ins may wait and 128 clients may ask | patch | 128 of each, checked by the build |
| 12 | A sign-in that cannot be judged is an error in the log each time | later in this epic | Story 3.4 bounds it with its limiter |

## Design Notes

**Stage or fork.** In `imap-codec` (`command.rs`, `search.rs`), `list` takes one pattern, `create` a mailbox, `search` only `CHARSET`, and `CommandBody` of `imap-types` has no field for more. A fork vendors both crates, 27,000 lines, to change about 800, again at each alpha, and amends AD-24.

The stage lifts the options off a framed command and hands the codec the plain one: `LIST (SPECIAL-USE) "" "*" RETURN (CHILDREN)` becomes `LIST "" "*"` plus two typed lists. It works on tokens, never by searching text, and after framing, so a mistake misreads one command and cannot start another. Estimate: 120 lines of scanner here, 180 in 3.6, 260 in 3.9, and 400 of tests.

IMAP4rev2 has two more gaps for 3.9: `$` in sequence sets, and UTF-8 in quoted strings, which the stage turns into literals. If `$` inside nested search keys does not fit, 3.9 reopens the choice.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
