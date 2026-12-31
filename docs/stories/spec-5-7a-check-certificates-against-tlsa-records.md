---
title: 'Story 5.7a: Look up TLSA records and check certificates against them'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-2-3-resolve-dns-through-one-dnssec-validating-resolver.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A receiver that publishes TLSA records says which certificate its server shows. The server can neither find these records safely nor check a certificate against them.

**Approach:** `dns` finds the records of a host and says whether DANE applies to it; `tls` gets a verifier for them. Neither needs the outbound worker: story 5.7 makes it use both.

## Boundaries & Constraints

**Always:**
- **Three answers** for a host and port: DANE does not apply; these records apply, at this base domain; it cannot be told. The last is an error with its cause (`Bogus` or `Unavailable`), never a kind of absence.
- **Signed hosts only.** TLSA records are asked for when an address answer of the host is `Secure`, or when the host is an alias that is itself `Secure`. Otherwise DANE does not apply and nothing more is asked: many nameservers of unsigned zones fail on such questions (RFC 7672, section 2.2.2).
- **Aliases.** When every step from the host is `Secure`, the end of the chain is asked first, then the host itself if there is nothing `Secure` there. When a step is not, the host alone. Names in between never count. A failed lookup of the first ends the search.
- **Records** count from a `Secure` answer alone, aliases of the TLSA name included. An absence and an `Insecure` answer both mean that there are none.
- **Usable** (RFC 7672, section 3.1): usages DANE-TA(2) and DANE-EE(3), selectors 0 and 1, matching types 0, 1 and 2, data of the length its type has. The rest is unusable, PKIX-TA and PKIX-EE too. Records of which none is usable are an answer of their own, neither "none" nor an error.
- **Strongest digest.** Among the records of one usage and selector, SHA-256 ones are not looked at when there is a SHA-512 one (RFC 7671, section 9).
- **DANE-EE** compares the certificate of the server and nothing else: not its names, dates or issuer.
- **DANE-TA** compares each certificate shown above that of the server. The matches, and the certificates that `2 0 0` records hold whole, shown or not, become the only trust anchors: the chain must lead to one of them, be in its dates on the clock of the server, and carry one of the names given. The authorities of the system do not count.
- **One match is enough.** The verifier always checks the signature of the handshake: the certificate alone is public.
- **Connection.** The base domain is the name sent (SNI). TLS 1.2 or later, groups and suites of the settings with a classical group, no session resumed.
- A refusal says that the certificate matches no record, or what else is wrong with it, and is told apart from any other failed handshake.

**Never:**
- The worker, the choice between policies, the names for DANE-TA, attempt data (5.7).
- The state of validation read here: while it is unavailable no answer is `Secure`, so DANE does not apply.
- A parser of certificates or a new dependency: rustls exposes what is needed.
- The records this server publishes for itself.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Unsigned host | addresses `Insecure`, no alias | does not apply, TLSA not asked | N/A |
| Signed, no TLSA | `Secure` absence | does not apply | N/A |
| Signed alias to an unsigned zone | records at the host | they apply, base is the host | N/A |
| Signed alias, no address at its unsigned end | records at the host | they apply, base is the host | N/A |
| Signed alias to a signed zone | records at both | those of the end | N/A |
| Lookup fails | timeout, SERVFAIL, broken signature | cannot be told | the cause |
| `3 1 1` | expired, self-signed, other name | accepted | N/A |
| `2 0 1` | authority shown, name matches | accepted | wrong name or expired: refused |
| `2 1 1` | the authority is not shown | refused | no match |
| `2 0 0` | the authority is not shown | accepted | another authority: refused |
| `2 x x` equal to the server certificate | nothing above it | refused | no match |
| Old and new `3 1 1` | the certificate is the new one | accepted | N/A |
| `3 1 1` good, `3 1 2` wrong | same selector | refused | no match |
| `1 1 1`, `3 9 1`, a short digest | alone | none usable | N/A |
| Right certificate, wrong key | signature does not hold | refused | bad signature |

</frozen-after-approval>

## Code Map

- `crates/dns/src/inquiry.rs` -- `Inquiry::answer` follows the aliases and forgets where they led; `answer.rs` `positive` follows those inside one answer; both must tell
- `crates/dns/src/{lib,service}.rs` -- `Dns::lookup`, `rdata::TLSA`
- `crates/dns/tests/{answers,signed_zone}.rs`, `tests/support/` -- the scripted nameserver, the zones of the harness
- `crates/tls/src/client.rs` -- the only place that builds a client; `policy.rs` `for_smtp`; `server.rs` `ClockTime`
- rustls 0.23: `client::verify_server_cert_signed_by_trust_anchor`, `verify_server_name`, `server::ParsedCertificate::subject_public_key_info`
- `crates/crypto` -- the digests; it has SHA-256 only
- `tests/e2e/dns/{knot.conf,start.sh,test.zone,bogus.test.zone}`

## Tasks & Acceptance

**Execution:**
- [x] `crates/dns` -- the end of the chain and the security of its steps; the lookup of TLSA records with its three answers, in a type of its own
- [x] `crates/crypto` -- SHA-512
- [x] `crates/tls` -- usable records, the verifier, its connection; edge to `dns`, allowed already
- [x] tests in `crates/dns` -- each row about lookups, on the scripted nameserver, with the questions it was asked; validation unavailable
- [x] tests in `crates/tls` -- each row about certificates; every usage, selector and matching type; TLS 1.2 and 1.3
- [x] `tests/e2e` -- in `test.`: TLSA records behind a good alias, one into `bogus.test` and one below a delegation nobody answers for; read by `signed_zone.rs`
- [x] `docs/security/threat-model.md`, `docs/testing.md`, module docs

**Acceptance Criteria:**
- Given random TLSA data and random chains, when they are checked, then a certificate is accepted only if a plain comparison, written apart in the tests, finds a match
- Given `Cargo.lock`, when compared with the baseline, then no package was added

## Implementation Notes

**Choices**

- `Dns::dane(host, port)` gives `Dane::DoesNotApply`, `Dane::Applies(TlsaRecords)` or the error `Undecided`. It asks for the addresses itself, A then AAAA; the first `Secure` answer settles that the host is signed. The caches spare the worker a second question.
- A lookup of one family that fails does not count when the other gives a `Secure` answer or unsigned addresses. It does beside an `Insecure` absence, which a signed zone has too, with NSEC3 opt-out.
- The unsigned address at the end is a step too: a signed alias to an unsigned host leads to the host alone, and the end is not asked. Whether the first alias is signed is asked with a CNAME question of its own, for aliases with an `Insecure` address or absence only (RFC 7672, section 2.2.2).
- A base domain with no room for `_25._tcp` has no records. That is an absence, not an error.
- `UsableRecords::of` gives `None` when no record is usable. `ClientTls::connect_with_dane` takes the names for DANE-TA and ignores the floor of the settings, as story 5.8 decides for port 25.
- `ConnectError::Certificate` is the variant of story 5.6a, with the same text and the same `refusal`. A mismatch puts `MatchesNoRecord` in it, for the caller to find with `io::Error::get_ref`.
- The records of a wildcard count only with a positive proof: a signed NSEC or NSEC3 record of the same zone that covers the next closer name (RFC 4035, section 5.3.4; RFC 5155, section 8.8). `hickory-resolver` checks less in one place, where a closer name exists, and more in another: it refuses a wildcard whose own NSEC record covers the name. Every zone has to send this proof, so the stricter rule loses no good answer. It holds for every record type.
- An opt-out NSEC3 record as that proof makes the answer `Insecure` (RFC 5155, section 9.2), so DANE does not apply through a wildcard of such a zone.
- The resolver drops the response it refuses, and the signatures along a chain of aliases that it follows with several questions. A lookup about to end as `Bogus` then asks once more, through the same validator without the resolver around it (`Inquiry::settle`). What it accepts is remembered for the shorter of its time to live and `DNS_BOGUS_REMEMBERED`.

**Checked against the RFC texts**

- RFC 7672, sections 2.1.2, 2.2, 2.2.2, 2.2.3, 3.1.1, 3.1.3, 3.2.2 and 8.1, and RFC 7671, section 9, agree with the rules above. RFC 7672 says nothing of A and AAAA that differ, nor of the dates of the anchor.
- RFC 7671, section 5.2.2: an authority that is only in a `2 0 0` record counts too (Spec Change Log).

**Limits**

- Those of the certificates are in the `# Limits` of `crates/tls/src/dane.rs`. The common name does not count, which RFC 7672, section 3.2.3 allows in a certificate without other names.
- In an NSEC zone, a wildcard alias one label up whose target is unsigned or absent still reads as `Bogus`: the delivery waits.
- A referral in the place of an answer reads as `Bogus`, not `Unavailable`. A resolver sends none; the harness, which asks Knot directly, does.

**Not run here**: the end-to-end tier, so the new zone records and `signed_zone.rs` compile but were not tried against Knot. The referral was tried on the scripted nameserver.

## Spec Change Log

- 2026-12-31, after review, approved: DANE-TA takes the authority from a `2 0 0` record when it is not shown (RFC 7671, section 5.2.2); a row for it, and one for a signed alias whose unsigned end has no address.

## Review Triage Log

| Finding | Severity | Outcome |
|---------|----------|---------|
| Each copy of a matching authority bought a chain check with a budget of its own | high | fixed: one check, distinct anchors; the signatures are counted in a test |
| An authority held whole by a `2 0 0` record and not shown was refused | high | fixed, frozen part changed |
| A forged absence at the unsigned end of a signed alias turned DANE off | high | fixed: the alias is asked about; a row and a test |
| A wildcard TLSA in an NSEC zone read as `Bogus` | medium | confirmed by a test, fixed: accepted with the proof that the name does not exist (Choices) |
| A wildcard was `Secure` below a closer name that exists | high | fixed: the next closer name has to be covered |
| A name asked with a leading `*`, and a label count of 255, were miscounted | medium | fixed: labels are compared, not added |
| An accepted wildcard was asked and validated again at each lookup | medium | fixed: remembered |
| No test held the guard on a proof that is bogus | low | fixed: a stub nameserver behind the validator |
| A `x 0 0` record whose data is no certificate refused every certificate | medium | fixed: unusable (RFC 6698, section 4.1); with selector 1 a limit |
| The test of resumption could not fail | medium | fixed: one configuration connects twice |
| Limits of the anchor, of DANE-EE and of `CA:TRUE` not said | low | written in `# Limits` |
| Questions counted over all rows proved nothing for some | low | fixed: a nameserver for each row |
| Independence claimed for SHA-512 | low | claim corrected; `crypto` has the vector of the standard |

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `sh tests/e2e/run.sh dns` -- expected: exit 0
