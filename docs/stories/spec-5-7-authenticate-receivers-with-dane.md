---
title: 'Story 5.7b: Authenticate receivers with DANE'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-7a-check-certificates-against-tlsa-records.md'
  - '{project-root}/docs/stories/spec-5-6b-enforce-mta-sts-in-the-outbound-worker.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** With MTA-STS alone, a forged certificate of any trusted authority passes, and a receiver that relies on DANE gets no more than opportunistic TLS.

**Approach:** The outbound worker asks for the TLSA records of each MX host (story 5.7a) and puts DANE first in the one choice of story 5.6b. The criteria of story 5.7 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **The choice, for each MX host**, first line that applies:

| TLSA records | Policy MTA-STS | Demands |
|---|---|---|
| cannot be told | any | this MX is left |
| usable, MX answer `Secure` | any, not asked for | DANE |
| usable, MX answer `Insecure` | `enforce` and MX not named | this MX is left, for MTA-STS |
| usable, MX answer `Insecure` | any other | DANE |
| none usable | `enforce` | MTA-STS |
| none usable | any other | TLS, without a check of the certificate |
| do not apply | any | as in story 5.6b |

- **DANE** demands `STARTTLS`, TLS 1.2 or later and a certificate that matches. Otherwise the connection ends before `MAIL` and the next MX is tried. Neither a valid certificate of a public authority nor an MTA-STS policy makes up for a mismatch (RFC 8461, section 2).
- **A lookup that fails defers.** While validation works, a `Bogus` or `Unavailable` TLSA answer leaves the MX without a connection; with no MX left, the entry is deferred on its schedule. Otherwise whoever blocks the answer turns DANE off.
- **Validation unavailable as a whole** disables DANE: no answer is `Secure`, delivery goes on with MTA-STS or without a policy, and the one alert is that of `dns`, for as long as it lasts. The worker raises none and never asks for the state itself.
- **At start** the first attempt waits for the first self-check of `dns` to end, well or not: a restart does not turn DANE off for the mail that waited.
- **Names for DANE-TA** (RFC 7672, section 3.2.2): the base domain of the records; when the MX answer is `Secure`, the recipient's domain too, and the end of its aliases. When it is not, the base domain alone.
- **Without MX records**, the domain is its own MX, and the proven absence counts as the MX answer. An address literal has no DANE.
- **Permanent failure**: none comes from DANE. Expiry alone ends the entry.
- **Connections** made under DANE serve another delivery only if it demands the same records at the same base domain.
- **Attempt data**, in the `detail` of the attempt: DANE as the policy used, the base domain, the records as text of bounded length, and the failure as RFC 8460 names it, `tlsa-invalid` where none is usable and `dnssec-invalid` where it cannot be told.

**Never:**
- A fall back from DANE to MTA-STS, to unchecked TLS or to plaintext after a failure.
- A setting that turns DANE off, for a domain or for all.
- A trust anchor of DNSSEC given to the release binary, for the tests or otherwise.
- A second try with other groups or in plaintext (5.8), TLSA records of this server, an alert for each receiver that fails.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Match | DANE-EE or DANE-TA | delivered, policy DANE | N/A |
| Mismatch | valid certificate of a public authority | nothing after the handshake | next MX, then deferred |
| No `STARTTLS` | usable records | nothing in plaintext | same |
| TLSA blocked | addresses `Secure`, TLSA times out | no connection to this MX | same |
| Second MX without DANE | first one left | as its own line of the table says | N/A |
| Unsigned domain, signed provider | MX `Insecure`, TLSA usable | DANE | N/A |
| Forged MX with TLSA of its own | domain under `enforce` | left | deferred, MTA-STS named |
| None usable | `1 1 1` alone, untrusted certificate | delivered over TLS | no TLS: deferred |
| Validation fails | receiver with DANE | delivered without DANE | one alert |
| Records changed | an open connection under the old ones | a new connection | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp` -- the choice and the worker (5.4b, 5.6b)
- `crates/dns/src/service.rs` -- `first_check`, `status`; `crates/types/src/alert.rs` `DnsValidationUnavailable`
- `crates/tls/src/client.rs` -- the connection under DANE (5.7a)
- `crates/queue` -- attempt data and types of failure (5.6b)
- `tests/e2e/sut/Dockerfile` -- target `signed-zone`; `compose.yaml` `signed-zone`; `dns/start.sh`; `sut/certificates.sh`

**From 5.4b:** the route keeps whether the MX answer was `Secure`; what the transport decision is given grows by the facts looked up for one MX.

## Tasks & Acceptance

**Execution:**
- [ ] `crates/smtp` -- the table above in the choice; TLSA lookup for each MX before it is dialed; the policy of MTA-STS asked for only when a line needs it; the wait at start
- [ ] `crates/queue` -- attempt data
- [ ] tests -- each line and each row; the choice over every combination of its inputs, with the property that usable records, or a lookup that failed, never lead to an unchecked certificate or plaintext
- [ ] `crates/smtp/tests/signed_zone.rs`, in the target `signed-zone` -- the worker in the test process, with the anchor of `test.`, against Postfix on the network of 5.4b: DANE-EE, DANE-TA, mismatch, `bogus.test`, blocked TLSA, both DANE and MTA-STS
- [ ] `tests/e2e` -- certificates made before the zones, so that `certificates.sh` writes the TLSA records Knot serves; with the release binary, which cannot validate `test.`: mail goes out and one alert is open
- [ ] spine AD-10 and AD-29, `docs/security/threat-model.md` (who can break validation as a whole turns DANE off, and an alert says so), `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given usable records and a peer that fails each demand in turn, when the traffic is captured, then no `MAIL` and no byte of the message is in it
- Given a receiver with DANE and mail queued, when the server restarts, then no attempt is made before the first self-check ended

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**DANE without a signed MX answer** protects the way to the host, not the choice of it. RFC 7672 allows it. It must not weaken MTA-STS, which names the hosts: hence the third line, without which an attacker who forges the MX answer brings TLSA records of their own.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit` -- expected: exit 0
- `sh tests/e2e/run.sh dns` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
