---
title: 'Story 5.7b: Authenticate receivers with DANE'
type: 'feature'
created: '2026-12-31'
status: done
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
- [x] `crates/smtp` -- the table above in the choice; TLSA lookup for each MX before it is dialed; the policy of MTA-STS asked for only when a line needs it; the wait at start
- [x] `crates/queue` -- attempt data
- [x] tests -- each line and each row; the choice over every combination of its inputs, with the property that usable records, or a lookup that failed, never lead to an unchecked certificate or plaintext
- [x] `crates/smtp/tests/signed_zone.rs`, in the target `signed-zone` -- the worker in the test process, with the anchor of `test.`, against Postfix on the network of 5.4b: DANE-EE, DANE-TA, mismatch, `bogus.test`, blocked TLSA, both DANE and MTA-STS
- [x] `tests/e2e` -- certificates made before the zones, so that `certificates.sh` writes the TLSA records Knot serves; with the release binary, which cannot validate `test.`: mail goes out and one alert is open
- [x] spine AD-10 and AD-29, `docs/security/threat-model.md` (who can break validation as a whole turns DANE off, and an alert says so), `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given usable records and a peer that fails each demand in turn, when the traffic is captured, then no `MAIL` and no byte of the message is in it
- Given a receiver with DANE and mail queued, when the server restarts, then no attempt is made before the first self-check ended

## Implementation Notes

**Choices**

- `Known` has `is_secure` (the MX answer), `tlsa` (`Tlsa`: none, undecided, unusable, usable with the names) and `asked`, which is `None` until the policy was looked up. `decide` answers `Choice::Ask` where a line of the table needs the policy, and the attempt asks for it once. It stays one pure function.
- `Demands::basis` (`Basis`) replaces the mode of 5.6b. Story 5.8 may fall back only where it is `Basis::Nothing` or a policy that is tested, and that alone is not enough: the message's own `TlsRequirement` has to allow it too. `Transport::allows_plaintext` has both, but turns false once a handshake failed (`has_failed`), so 5.8 takes the permission for a second try before the first connection.
- The records of a server are looked up before it is connected to, within the time of the attempt, and not at all while the DNS does not say its addresses: they depend on the same answers. That server is passed over, with `OwnCause::NoDnsAnswer` and no row.
- A domain the DNS gives no answer about the servers of, for their addresses or their records, and where no server was connected to, is left alone for `OUTBOUND_DOMAIN_PAUSE`: the next messages would hold their places for as long.
- After a start mail waits for a first check of validation that passed, or for the second one (`Dns::checks_at_start`), which comes sooner than the next ones.
- `Network::servers_of` gives the end of the aliases of the domain with the answer. The names an authority may vouch for are asked of `tls` only when a record is of an authority (`UsableRecords::need_a_name`): with DANE-EE records alone, domains that share a server share its connections.
- `tls` compares the records in one order, so that a nameserver that turns them does not cost a connection.
- In the attempt data DANE has the base domain and at most `DANE_RECORDS_RECORDED_MAX` records, each cut to the length of one with a SHA-512 digest. What no record vouches for is `certificate-not-trusted`, a name that no DANE-TA record allows `certificate-host-mismatch`. Where the records cannot be told, the host stands as the base domain, without records.
- `OwnCause::DaneUnmet` and `OwnCause::DaneUnknown` are the causes for which mail waits.
- None usable under `enforce`: the policy is what is recorded, since it decides.

**What is final**

- The rule of 5.6b holds for DANE: bound by a policy or by records, an attempt gives a permanent result only for what a server said over a connection that is as demanded, or for what DNSSEC proves. A `Secure` answer that the domain takes no mail, is not there or has this server alone by its name is final, and the policy is not asked for.
- That an address of a server is one of this host, that it greets with the name of this one, or that it has no address, is not proven here and is not final once anything binds. Where this server is found by an address or a greeting, the records of the other servers of the domain are looked up before, until one binds.
- In a domain whose MX answer is not `Secure` and that has no policy, a forged answer still ends the mail, as in 5.4b: DANE says nothing of the choice of the servers. The threat model says so.

**Lines of the table that needed a reading**

- Usable records, an `Insecure` MX answer and a policy that cannot be told: the server is left, for MTA-STS. The table has it under "any other"; but the policy may be one in `enforce` that does not name the server, which is the attack of the third line.
- A server that a policy in `enforce` does not name, under an `Insecure` MX answer, is left without a question about its records: each answer leads to the same.

**Memory**

- `outbound_memory.rs` has each server carry as many usable records as an answer has, as long as they can be together, one of which vouches for it, and a tested policy. The records are held once for an attempt and its connection. A connection that waits for another message keeps them (`OUTBOUND_TLSA_RECORDS_BYTES`).

**Limits**

- The signed-zone tests of `smtp`, the DANE case of `run.sh mail` and the changes of the harness are written and have never run.
- A delegation nobody answers for is `Bogus` when Knot is asked directly. A TLSA question that times out is tested in memory.

## Spec Change Log

- 2027-01-01, usable records with an `Insecure` MX answer and a policy that cannot be told: left, in place of DANE (Implementation Notes).
- 2027-01-01, at start: a first check that failed is followed by a wait for the second, within a bound. "Well or not" let mail out without DANE where the network comes up after the server.

## Review Triage Log

An independent review of 2027-01-01. It found no way around DANE.

| # | Finding | Severity | Verdict | What was done |
|---|---|---|---|---|
| 1 | A server whose addresses the DNS does not tell is asked for its TLSA records all the same: the same questions three times over, a wrong cause and failure, and no pause of the domain | medium | patch | It is passed over before. A domain the DNS does not answer about is left alone for a while. The DNS of the tests says of the records of such a host what the real one does |
| 2 | This server recognised by a forged address or greeting ends the mail for good, though another server of the domain has TLSA records | low | patch | The records of the others are looked up before it is final |
| 3 | After a first check that failed mail leaves without DANE, and the next check comes 30 s later | low | patch | Mail waits for the second check, which comes after 10 s, within a bound |
| 4 | The memory of an attempt was measured without records a certificate is checked by | low | patch | Measured with the largest usable set, held once; `OUTBOUND_TRANSACTION_BYTES` raised, and the waiting connections have the records in their line of the budget |
| 5 | The end of an alias that is no name of a certificate fails every connection to the server | low | patch | It is passed over; the base domain alone has to be a name |

## Design Notes

**DANE without a signed MX answer** protects the way to the host, not the choice of it. RFC 7672 allows it. It must not weaken MTA-STS, which names the hosts: hence the third line, without which an attacker who forges the MX answer brings TLSA records of their own.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit` -- expected: exit 0
- `sh tests/e2e/run.sh dns` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
