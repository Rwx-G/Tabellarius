---
title: 'Story 5.6b: Enforce MTA-STS in the outbound worker'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-6a-fetch-mta-sts-policies-through-the-one-fetcher.md'
  - '{project-root}/docs/stories/spec-5-4b-deliver-queued-mail-to-remote-servers.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The outbound worker takes any TLS or none, so whoever can change the traffic reads the mail for a domain that asked for better.

**Approach:** Before it connects, the worker asks `fetch` for the policy of the recipient's domain and holds each MX to it. What is chosen comes from one function, which stories 5.7b and 5.8 extend. The rest of the criteria of story 5.6 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **One choice.** The transport decision of 5.4b stays a pure function: from what is known of one MX host and the message, it gives the demands and the policy they come from, or leaves this MX with a reason. Nothing else decides about TLS or plaintext.
- **`enforce`.** An MX the policy does not name is left before any connection, and the next is tried. The others must offer `STARTTLS`, negotiate TLS 1.2 or later and show a certificate valid for the MX host name, from an authority of the system. Otherwise the connection ends before `MAIL`, and the next MX is tried.
- **When no MX is left**, the entry is deferred on its schedule. A policy never makes a permanent failure by itself: only expiry ends it. Every attempt looks at the record of the domain again, so the last one before the expiry does too, as RFC 8461, section 5.1 asks before a mail is given up.
- **`testing`** changes nothing in the delivery. The MX and the certificate are judged all the same, and the failure is recorded beside the outcome, which may be `delivered`.
- **Cannot tell.** A kept policy that cannot be read, or trust anchors that cannot, defer the entry: this is never "no policy". One that cannot be written is applied, logged without the domain and counted.
- **Connections** are reused only by a delivery whose demands they met when they were made: one opened without a check, or in plaintext, never serves a domain under `enforce`. No TLS session is resumed.
- **Kept policies** are a journal table of `queue`, one row a domain, replaced whole. What was written is read back at once, before the group commit too. A row goes when the policy expires, thus after `MTA_STS_MAX_AGE_MAX` at most. Its lifecycle entry says that the domain written to is personal data.
- **The seam.** `smtp` implements the trait of `fetch` over the API of `queue`: neither crate gets an edge to the other.
- **Attempt data**, in the versioned `detail` of the attempt (5.4b), for the reports of RFC 8460: kind of policy, its domain, id and mode, the MX host, both addresses, and the type of the failure as that RFC names it, with a reason of bounded length. An MX that was left has its row, without addresses, and counts neither as an address nor as a server tried. A failed fetch is recorded even where no policy applies.
- The recipient's domain is what the policy is asked for, never the MX host. An address literal has none.

**Never:**
- DANE (5.7b), a second try with other groups or in plaintext (5.8), the reports and the text of the policy in them (epic 15).
- A setting that turns the check off, for a domain or for all; an exemption of a test address in `fetch`.
- A full address or a recipient's domain in a log or a metric.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| All good | `enforce`, MX named, valid certificate | delivered, policy MTA-STS | N/A |
| MX not named | first of two | left; the second gets the mail | attempt recorded |
| No MX named | all | no connection | deferred, MTA-STS named |
| Bad certificate | wrong name, unknown authority, expired | nothing after the handshake | next MX, then deferred |
| No TLS | no `STARTTLS`, `HELO` alone, a 454, or TLS 1.1 alone | nothing in plaintext | same |
| `testing` | each failure above | delivered as without a policy | failure recorded |
| `none`, or no policy | any | opportunistic, policy none | failed fetch recorded |
| Policy relaxed | `enforce` kept, new id says `none` | next attempt delivers | N/A |
| Table unreadable | any domain | no connection | deferred |
| Shared MX | plaintext connection open, then a domain under `enforce` | a new connection, checked | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp` -- the worker, the transport decision and the reuse of connections by it (5.4b)
- `crates/fetch/src/` -- lookup of a policy, decision for an MX, the trait of kept policies, its failures
- `crates/tls/src/client.rs` -- how a certificate is checked is an argument (5.4b); `policy.rs` `for_smtp`, for every connection of the worker
- `crates/queue/src/ops.rs` -- `QueueFamily`; `crates/store/src/journal.rs` `JournalRows`, whose group commit comes up to one second later
- `crates/types/src/lifecycle.rs` -- `Retention::UntilUsedOrExpired`
- `tests/e2e/`: `compose.yaml`, `dns/`, `sut/certificates.sh`; `web` and `mail` show how a container trusts the harness authority

## Tasks & Acceptance

**Execution:**
- [ ] `crates/tls` -- a mode that accepts any certificate and says what the check would have said, for `testing`
- [ ] `crates/queue` -- the table, its API and pruning, lifecycle entry; type of failure in the attempts, our own causes in the events
- [ ] `crates/smtp` -- the choice, the adapter, the worker
- [ ] `crates/tabellarius` -- wiring; metric of attempts by policy and result
- [ ] tests -- each row of the matrix against a scripted server; the choice over every combination of its inputs, with the property that `enforce` never gives plaintext nor an unchecked certificate
- [ ] `tests/e2e` -- an internal network in a part of 2000::/3 that nobody was given (3000::/16), for the policy hosts alone, served by `openssl s_server -HTTP`; the MX hosts stay on the network of 5.4b; the harness authority in the bundle of the server; in `run.sh mail`, nightly cases `enforce`, `testing`, no policy, MX not named, wrong certificate, no `STARTTLS`, with the release binary
- [ ] spine data table, AD-10 and AD-14, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a policy in force and a peer that fails each demand in turn, when the traffic is captured, then no `MAIL` and no byte of the message is in it
- Given a server killed after a policy was kept, when it starts while the policy host is down, then the policy is enforced
- Given an entry deferred under `enforce`, when a new policy that would let it go is published, then its next attempt delivers it

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

A kill can lose the policies of the last second. They are fetched again: the exposure is that of a first contact, which RFC 8461 accepts.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
