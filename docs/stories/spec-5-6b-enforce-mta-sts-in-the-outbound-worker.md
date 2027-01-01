---
title: 'Story 5.6b: Enforce MTA-STS in the outbound worker'
type: 'feature'
created: '2026-12-31'
status: done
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
- [x] `crates/tls` -- a mode that accepts any certificate and says what the check would have said, for `testing`
- [x] `crates/queue` -- the table, its API and pruning, lifecycle entry; type of failure in the attempts, our own causes in the events
- [x] `crates/smtp` -- the choice, the adapter, the worker
- [x] `crates/tabellarius` -- wiring; metric of attempts by policy and result
- [x] tests -- each row of the matrix against a scripted server; the choice over every combination of its inputs, with the property that `enforce` never gives plaintext nor an unchecked certificate
- [x] `tests/e2e` -- an internal network in a part of 2000::/3 that nobody was given (3000::/16), for the policy hosts alone, served by `openssl s_server -HTTP`; the MX hosts stay on the network of 5.4b; the harness authority in the bundle of the server; in `run.sh mail`, nightly cases `enforce`, `testing`, no policy, MX not named, wrong certificate, no `STARTTLS`, with the release binary
- [x] spine data table, AD-10 and AD-14, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a policy in force and a peer that fails each demand in turn, when the traffic is captured, then no `MAIL` and no byte of the message is in it
- Given a server killed after a policy was kept, when it starts while the policy host is down, then the policy is enforced
- Given an entry deferred under `enforce`, when a new policy that would let it go is published, then its next attempt delivers it

## Implementation Notes

**Choices**

- `smtp::outbound::decide` takes what is known (`Known`: the message, whether a handshake failed in the attempt, what the policy asks of this server, the authorities of the system) and gives `Choice::Go` with the demands, or `Choice::Leave` with the reason. It is pure. `Asked::of` turns what `fetch` found into what it asks of one server; a `Decision` that cannot be for the mode of its policy reads as unknown. Story 5.7b puts its records into `Known`, before the policy; `Demands::mode` is `None` where no policy held, which is what story 5.8 asks before it falls back.
- The policy and the authorities come through the trait `Network`, as the DNS does: the tests have their own.
- The policy is asked for once an attempt, after the servers are known and before the first address is looked up, within the time of the attempt. It is let go of then, so that an attempt never holds it with a message.
- A `454` under `enforce`, or any other refusal of `STARTTLS`, gives our own cause (`OwnCause::MtaStsUnmet`): what the server says of it does not decide. A server that is not reached, or turns us away in its greeting, keeps its own answer.
- `OwnCause::MtaStsUnknown` is the cause where this server cannot tell.
- A server that is left takes no place among the 16 an attempt looks for, or else whoever adds names to the MX records would push the others out. Four of them are recorded at most (`OUTBOUND_SERVERS_LEFT_PER_TRY_MAX`): each row takes memory for every recipient. This server itself stays in the list even when it is left, since no server after it may be tried.
- The authorities are read once for the attempts that use them together, and again after five minutes at most (`tls::SharedAnchors`). Connections are the same only with the same reading, so a new one costs new connections.
- In the mode `testing` the handshake accepts any certificate and says what the check would have said (`CertificateCheck::Reported`), the signature included.
- The detail of the attempts has the version 2. Version 1 is still read.

- A policy in force whose record names another id, or that is a day old, is fetched again within `MTA_STS_REFRESH_PATIENCE`. After that the one in force is applied and the fetch goes on for the next message, among `MTA_STS_REFRESHES_AT_ONCE`. So a policy that is relaxed holds at the next attempt where its host answers in time.
- Bound by a policy, an attempt gives a permanent result only for what a server said as the policy asks: a refusal, or an extension it lacks when no other server of the domain was passed over for what the DNS says.

**Memory**

- The policies that wait for the journal take 192 KiB at most, and the authorities of the connections to mail servers 512 KiB, both with a line in the budget and taken from the share of the process. A policy that finds no room in five seconds is applied and not kept.
- `outbound_memory.rs` has a policy for every domain now, with the longest id and reasons: an attempt in the worst case holds 294 kB where it held 289 kB, of 369 kB reserved. Rows of servers that are left are not in the measure; four of them are some 20 kB.

**Limits**

- A kept policy that cannot be read stays so while the record of the domain is gone or no answer comes: nothing says then which policy to fetch, and the mail waits.
- The end-to-end cases are written and have never run. `openssl s_server -HTTP` sends a file as it is, so the policies of the harness carry the header of the answer; a test of `fetch` reads both files.
- A server of the policy that is an alias of this one by its address alone, and not among the four that are recorded, is not seen as this one.

## Spec Change Log

- 2027-01-01, `fetch` (5.6a): a policy with more than `MTA_STS_MX_MAX` hosts is refused as invalid. The size of the document bounded its text and not the memory its hosts take.
- 2027-01-01, `testing` without authorities: the spec has mail wait when they cannot be read, and has `testing` change nothing in the delivery. The mail goes, and a fault of this server is recorded.
- 2027-01-01, the acceptance criterion about the kill is held by a test that kills a process which kept a policy, then asks without DNS and host (`crates/smtp/tests/outbound_policies.rs`); no end-to-end case is needed for it.

## Review Triage Log

| Finding | Severity | Outcome |
|---------|----------|---------|
| Under `enforce`, or with a policy that cannot be told, forged answers of the DNS ended mail for good: no mail taken, no such domain, this server or an address of it as MX, an MX without an address of use | high | fixed: the policy is asked for before any of these is final, and then only what a server says over a connection the policy allows is; a test has each of these answers under every kind of policy |
| The harness gave a container the address of the gateway of its network | medium | fixed: two others, in the zone too; not run |
| A kept policy that cannot be read held the mail of its domain up until it expired | medium | fixed: another one is fetched and takes its place, and the mail waits only when that fails; the log names the row, and not the domain |
| Hosts of policies that take their time could hold every place for a delivery | high | fixed: a policy in force is applied after a second and the fetch goes on; of the attempts for domains without one, `OUTBOUND_POLICY_WAITS_MAX` wait, and the mail of the others goes back to the queue without a try |
| A certificate marked as one of an authority, and other faults of the chain, were recorded as `validation-failure` | low | fixed: `certificate-not-trusted`, with a case in the test of the faults |
| Servers of attempts that were given back were counted in the metric, once for each time | low | fixed: counted with the rows of the Delivery history |
| In the mode `testing`, a certificate that would have failed was not recorded when the session ended at the `EHLO` after the handshake | low | fixed |

## Design Notes

A kill can lose the policies of the last second. They are fetched again: the exposure is that of a first contact, which RFC 8461 accepts.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
