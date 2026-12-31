---
title: 'Story 5.8: Offer post-quantum TLS with a classical fallback and an opportunistic plaintext retry'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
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
- [ ] `crates/tls` -- groups of one connection, classical alone or as set; floor for SMTP; kinds of failure
- [ ] `crates/queue`, `crates/types` -- the table, its lifecycle entry and pruning; the 7 days in `limits`
- [ ] `crates/smtp` -- the order, the memory, attempt data, metric
- [ ] tests -- each row against a scripted server that drops, stalls or sends the alert, on a `ManualClock`
- [ ] tests of downgrades -- every policy crossed with every kind of failure and every remembered row: the server records what it receives, and `MAIL` comes in plaintext only where the choice allowed it
- [ ] `tests/e2e`, nightly -- the peer with a middlebox that drops a first record above 1,000 bytes; Postfix with TLS 1.1 alone, without a policy and under `enforce`
- [ ] `tests/e2e`, release tier, a job of `release.yml` -- the Postfix of two Debian releases, one with the hybrid group, one with TLS 1.2 alone, one without `STARTTLS`, each directly and, where it has TLS, behind the middlebox; version, group and way of each compared with a table in the repository
- [ ] spine AD-10, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given any setting of groups the settings accept, when each kind of connection is made, then its first message holds a classical group, and a classical retry holds nothing else
- Given a changed setting of groups or suites, when the next connection is made, then it follows it without a restart

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**Keyed by host**, since the fault is that of the host or of what stands before it: a provider with a thousand domains is learned once. The address would be learned again for each, and the recipient's domain would say more about who writes to whom.

**The price of remembering plaintext**: whoever forges one refusal of the version exposes a week of mail to a passive listener. A handshake that is only disturbed exposes one attempt (decision of 2026-12-31). The threat model says both, and the metric shows them.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh mail`, and the matrix of the release tier -- expected: exit 0
