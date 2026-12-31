---
title: 'Story 5.7a: Look up TLSA records and check certificates against them'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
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
- **DANE-TA** compares each certificate shown above that of the server. A match becomes the only trust anchor: the chain must lead to it, be in its dates on the clock of the server, and carry one of the names given. The authorities of the system do not count.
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
| Signed alias to a signed zone | records at both | those of the end | N/A |
| Lookup fails | timeout, SERVFAIL, broken signature | cannot be told | the cause |
| `3 1 1` | expired, self-signed, other name | accepted | N/A |
| `2 0 1` | authority shown, name matches | accepted | wrong name or expired: refused |
| `2 1 1` | the authority is not shown | refused | no match |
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
- [ ] `crates/dns` -- the end of the chain and the security of its steps; the lookup of TLSA records with its three answers, in a type of its own
- [ ] `crates/crypto` -- SHA-512
- [ ] `crates/tls` -- usable records, the verifier, its connection; edge to `dns`, allowed already
- [ ] tests in `crates/dns` -- each row about lookups, on the scripted nameserver, with the questions it was asked; validation unavailable
- [ ] tests in `crates/tls` -- each row about certificates; every usage, selector and matching type; TLS 1.2 and 1.3
- [ ] `tests/e2e` -- in `test.`: TLSA records behind a good alias, one into `bogus.test` and one below a delegation nobody answers for; read by `signed_zone.rs`
- [ ] `docs/security/threat-model.md`, `docs/testing.md`, module docs

**Acceptance Criteria:**
- Given random TLSA data and random chains, when they are checked, then a certificate is accepted only if a plain comparison, written apart in the tests, finds a match
- Given `Cargo.lock`, when compared with the baseline, then no package was added

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `sh tests/e2e/run.sh dns` -- expected: exit 0
