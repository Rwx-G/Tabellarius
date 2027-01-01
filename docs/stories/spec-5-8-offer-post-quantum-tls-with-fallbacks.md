---
title: 'Story 5.8: Offer post-quantum TLS with a classical fallback and an opportunistic plaintext retry'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-7-authenticate-receivers-with-dane.md'
  - '{project-root}/docs/stories/spec-5-6b-enforce-mta-sts-in-the-outbound-worker.md'
  - '{project-root}/spikes/s3-tls/VERDICT.md'
  - '{project-root}/docs/stories/spec-5-4b-deliver-queued-mail-to-remote-servers.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The hybrid key exchange makes a first message that some old servers and middleboxes drop, and some servers know no TLS that is still safe. Mail to both waits until it expires.

**Approach:** After a failed handshake the worker tries once with classical groups, then once in plaintext where nothing forbids it, and remembers a way that will be needed again. The criteria of story 5.8 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **Offer.** The groups of the setting in its order, X25519MLKEM768 first by default, always with a classical one.
- **No check without a policy**, nor where no TLSA record is usable: as in 5.4b, neither the certificate nor the signature of the handshake is judged, so neither can cause a fallback.
- **Floor.** To a server on port 25, TLS 1.2 is accepted even when the setting says 1.3: refusing it would only send the mail in plaintext.
- **What a handshake is.** From the `220` to `STARTTLS` until the first `EHLO` over TLS is answered. An unexpected SMTP reply after that is no TLS failure.
- **Classical retry**: when the handshake failed by an alert, an error, a cut or the time limit, and the offer held a post-quantum group. Not after a refusal of the protocol version, a `STARTTLS` refused with a reply, or a certificate refused by a policy: no group cures those.
- **Plaintext retry**: when the handshake failed after the classical retry, or for a reason that skips it, and all of this holds: the choice gave no policy, that is neither DANE, unusable TLSA records included, nor `enforce`; the message has no TLS requirement. The one choice function says so, before the first connection.
- **Each once.** An attempt makes at most three connections to one address of an MX host: as offered, classical, plaintext. Each is a new connection with its own attempt row, and all count as one address and one server. A failure to connect is none of these cases.
- **No bounce by a retry.** When a server refuses `EHLO` or `MAIL` in plaintext, for good or not, the address is given up with the TLS failure as its cause, and the entry deferred if no other takes it, although 5.4b bounces a 5xx to `MAIL`.
- **Memory.** A journal table of `queue`, one row an MX host, by its name in the MX answer: classical or plaintext, and since when. It counts for 7 days from the failure; use does not extend it, so TLS as offered is tried again each week.
- **Written** when the fallback worked: classical once the handshake is over; plaintext once `MAIL` is accepted, and only if the server refused the protocol version, for it then has no TLS we may use. After any other failure, a cut or a silence that somebody on the way can cause, the next attempt begins with TLS again. What was written is read back at once.
- **Followed.** Classical: the first connection offers classical groups alone, under any policy. Plaintext: no TLS is tried, but only where the plaintext retry is allowed; elsewhere the row is ignored and the full order applies. A remembered way that fails is forgotten.
- A table that cannot be read is an empty one: the order above is safe without it.
- **History.** Each attempt says offered, classical or plaintext, and whether by a failure now, by memory, or because there was no `STARTTLS`. Every downgrade is counted by kind, without the host.

**Never:**
- TLS 1.0 or 1.1, a post-quantum group alone, two retries of a kind.
- A fallback chosen from what the receiver's domain says elsewhere; a setting that forces plaintext, or allows it under a policy.
- A change to the inbound side: there the sender falls back by itself (spike S3).

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Modern server | nothing remembered | hybrid group, one connection | N/A |
| Long first message dropped, or never answered | any policy | classical retry, delivered, remembered | N/A |
| TLS 1.1 alone | no policy | no classical retry; plaintext, remembered | N/A |
| Same | DANE, unusable TLSA, `enforce`, or a TLS requirement | one connection | deferred, nothing remembered |
| `STARTTLS` answered 454 | no policy | plaintext, not remembered | N/A |
| Both handshakes cut or silent | no policy | plaintext, not remembered; the next attempt offers TLS | under a policy: deferred |
| First cut, classical one refused for the version | no policy | plaintext, remembered | same |
| RSA key of 1024 bits | no policy | delivered over TLS, one connection | N/A |
| Certificate refused | DANE or `enforce` | no retry of any kind | next MX |
| `530` to `MAIL` in plaintext | after a TLS failure | not remembered | deferred, not bounced |
| Plaintext remembered | another domain on that host, under `enforce` | TLS, as offered first | N/A |
| Policy `testing` | TLS 1.1 alone | plaintext, failure recorded | N/A |
| Eighth day | row expired | as offered again | N/A |
| Setting without a hybrid group | handshake fails | no classical retry | plaintext if allowed |

</frozen-after-approval>

## Code Map

- `crates/smtp` -- the choice (5.6b, 5.7), the worker, where a TLS failure is classified (5.4b)
- `crates/tls/src/policy.rs` -- `for_smtp`, `is_classical`, `FLOORS`; `client.rs` `ConnectError`, which tells a refused certificate already (5.6a)
- rustls `Error`: the `ProtocolVersion` alert, and in `PeerIncompatible` `ServerDoesNotSupportTls12Or13`, `ServerTlsVersionIsDisabledByOurConfig`, `SupportedVersionsExtensionRequired`
- `crates/queue` -- journal tables (5.2, 5.6b); `crates/types/src/limits.rs` `TLS_HANDSHAKE_TIMEOUT`
- commit `a3ac7c26`, `spikes/s3-tls/{src,local}` -- the rules as measured, the peers and the middlebox
- `.github/workflows/release.yml` -- where the client matrix joins

## Tasks & Acceptance

**Execution:**
- [x] `crates/tls` -- groups of one connection, classical alone or as set; floor for SMTP; kinds of failure
- [x] `crates/queue`, `crates/types` -- the table, its lifecycle entry and pruning; the 7 days in `limits`
- [x] `crates/smtp` -- the order, the memory, attempt data, metric
- [x] tests -- each row against a scripted server that drops, stalls or sends the alert, on a `ManualClock`
- [x] tests of downgrades -- every policy crossed with every kind of failure and every remembered row: the server records what it receives, and `MAIL` comes in plaintext only where the choice allowed it
- [x] `tests/e2e`, nightly -- the peer with a middlebox that drops a first record above 1,000 bytes; Postfix with TLS 1.1 alone, without a policy and under `enforce`
- [x] `tests/e2e`, release tier, a job of `release.yml` -- the Postfix of two Debian releases, one with the hybrid group, one with TLS 1.2 alone, one without `STARTTLS`, each directly and, where it has TLS, behind the middlebox; version, group and way of each compared with a table in the repository
- [x] spine AD-10, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given any setting of groups the settings accept, when each kind of connection is made, then its first message holds a classical group, and a classical retry holds nothing else
- Given a changed setting of groups or suites, when the next connection is made, then it follows it without a restart

## Implementation Notes

- **One value has the order** (`crates/smtp/src/outbound/order.rs`): from what the server is remembered by, whether plaintext is allowed and whether the offer held a post-quantum group, it gives the first way and the one after each fault, each way once. `attempt.rs` runs it for each address.
- **What allows plaintext** is `Transport::allows_plaintext`, which `decide` sets from the policy and the requirement before the first connection, as corrected in the note of 5.7: `Basis` and `TlsRequirement` both.
- **A fault has three kinds**: the version, `STARTTLS` refused with a reply, and broken. A certificate refused by a policy and a fault of this server are none, so nothing follows them. A cut before the `220` to `STARTTLS` is none either, for the handshake did not begin. Text that comes before the handshake still closes the connection with no retry.
- **`EHLO` refused in plaintext** is not followed by `HELO`: the server offered `STARTTLS` a moment before, so it knows extensions.
- **The memory** is `tls_fallbacks` (`crates/queue/src/fallbacks.rs`). A change is held in memory until the database is seen to have it, so it is read back at once and written again after a commit that failed. At most `TLS_FALLBACKS_UNWRITTEN_MAX` wait; past it a change is not made, which costs the next message the order once more. A row from a time that did not come yet does not count.
- **A classical way that is remembered and breaks** is forgotten, and TLS as offered gets its turn before plaintext. One broken handshake is enough all the same where a middlebox drops the hybrid one, as it is for a server that was never had over TLS, and so is one forged refusal of `STARTTLS` for any: TLS without a policy is opportunistic, and DANE or MTA-STS are the remedy.
- **Memory of an attempt.** One address can have three rows now, each with a list of the recipients: 408,234 bytes were measured of 417,792. The rows that fail one after the other share their list, which brings it to about 387,000, with a transaction for each recipient (5.9b) and the longest return path. `outbound_memory.rs` has eight addresses fail before the two servers that answer.
- **In `delivery show`** (5.11) a connection made with less has a line `fallback`: a sentence of the catalog for each `TlsWay` and cause (`AttemptDetail::fallback`). The cause `TlsFailed` no longer means that the message was bound to TLS, for a server can refuse it in plaintext after its TLS failed, and the time can be over before that is tried: its sentence says each.
- **The peers of the release tier.** Postfix 3.10 does not offer the hybrid group by itself: its lists of groups are emptied, so that OpenSSL 3.5 chooses.

## Spec Change Log

- **5.4b, no plaintext on any server after a handshake that failed.** That rule of the attempt (`has_failed`) is gone. By the conditions above the same server gets plaintext, so it kept no message from anybody, and a second server without TLS would have been left for no reason.
- **The time of a handshake** is 60 s (`OUTBOUND_HANDSHAKE_TIMEOUT`) and was that of any reply, five minutes. Two silent handshakes would else hold a place for ten minutes at each address. It is not the 10 s of the inbound side: a slow server would lose its TLS.

- **TLS that works as offered forgets a remembered plaintext** (after the review). The approved text has such a row ignored where it may not be followed, and kept. One forged refusal would then keep the mail of everybody else in plaintext for a week, although mail under a policy was just seen to go over TLS.
- **Before plaintext every default is offered** (after the second review). The approved text has the groups of the setting alone. A setting with X25519 alone would send the mail of a server that knows only P-256 in plaintext. The last handshake before plaintext has the default classical groups and suites after those of the settings; the default suites of TLS 1.2 are always there. Where plaintext is not allowed the groups of the setting hold alone, and the mail waits.

## Review Triage Log

| Finding | Severity | Outcome |
|---------|----------|---------|
| A setting with suites of TLS 1.3 alone had no TLS 1.2 offered, whatever the floor: a server of TLS 1.2 refused the version, and had its mail in plaintext for a week | high | fixed: mail servers are offered the default suites of TLS 1.2 where the setting has none; a test goes over every suite and group the settings accept and looks for each version, another connects to a server of TLS 1.2. The listeners are as they were: a client of them falls back by itself |
| A server that was silent after the handshake held its place for five minutes more, each way | medium | fixed: one limit over the handshake and the first answer over TLS; `SilentAfter` is among the handshakes of every test that crosses them |
| That plaintext works was learned between the answer to the message and the commit of its delivery: a server killed there sent it again | medium | fixed: learned after the commit, which a test holds up |
| A remembered plaintext outlived TLS that was seen to work | medium | fixed: forgotten then (Spec Change Log) |
| A recipient whose message needs an extension the server lacks waited until it expired, for the handshake that had failed before | low | fixed: what the ways that failed gave counts only where none reaches the address |
| Two metrics counted up to three connections for one address, and said addresses | low | fixed: `outbound_attempts` and `outbound_fallbacks` say connections, and `outbound_tls_results` has the last one of each address |
| Found while rebasing on 5.9b: a sender refused in plaintext after another was taken in the same session waited as if the server wanted TLS | low | fixed: it counts as any refusal |
| Second review. One suite of TLS 1.2 in the setting had the others left out: a server with a certificate of RSA refused the handshake, and had its mail in plaintext; the same for the groups | medium | fixed: see the Spec Change Log. The suites of TLS 1.3 follow the same rule before plaintext |
| `outbound_attempts` and `outbound_fallbacks` counted each transaction of a connection | medium | fixed: counted where the row is made |
| That a server took no connection hid why TLS had failed, or that the policy was not met | low | fixed: it hides no reason, of the same address or of another |
| What a session in plaintext teaches came from its first transaction alone, and was held against a server that had taken a sender before | low | fixed: from each, until a sender was taken |
| `fallback` was said of a server without TLS, and of connections that were never made | low | fixed: not said of the first, and the words are true of both |
| The sentence of `TlsFailed` left out that plaintext could not be tried | low | fixed |
| The threat model made two broken handshakes the least it takes | low | fixed: it names the two cases where one is enough |
| A server that TLS failed with and that calls itself by our name in plaintext had its mail bounce | low | fixed: the failure before counts, and the mail waits |
| First run of the harness. The build context left out the table of `tls-ways`, which a test compiles in, so no image was built | high | fixed: it is let in, and a rule in `workspace_policy.rs` derives every such file |
| The service `tls-ways` did not say that it runs in the harness, and its test refused the binary | medium | fixed: it names a peer, as `mail` does |

## Design Notes

**Keyed by host**, since the fault is that of the host or of what stands before it: a provider with a thousand domains is learned once. The address would be learned again for each, and the recipient's domain would say more about who writes to whom.

**The price of remembering plaintext**: whoever forges one refusal of the version exposes a week of mail to a passive listener. A handshake that is only disturbed exposes one attempt (decision of 2026-12-31). The threat model says both, and the metric shows them.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh mail`, and the matrix of the release tier -- expected: exit 0
