---
title: 'Story 5.5b: Sign outgoing mail at release'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-5a-manage-the-dkim-keys-of-a-domain.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The outbound worker of 5.4 sends mail without a signature, so receivers cannot authenticate it and DMARC rests on SPF alone.

**Approach:** The worker signs each message as it releases it, with the Ed25519 and the RSA key of 5.5a. The signer is our own: `mime` canonicalises, `crypto` hashes and signs, `smtp` puts them together. The verifier of the fork, and one that shares no code with either, check it. The criteria of story 5.5 in `docs/prd/epics.md` on release and on a domain without keys apply.

## Boundaries & Constraints

**Always:**
- **When.** At each attempt, over the bytes that attempt sends; no signature is stored. A message that waited is signed with the keys of the day.
- **Order,** in the release function of 5.4b: return path (5.9b), List headers (5.12), then the signatures, last, above the `Received` lines. Nothing changes a byte afterwards but dot-stuffing, and the types say so: what the client sends is made by the signing step alone, signed or not.
- **Which domain.** `d=` is the domain of the one mailbox of `From`, in DNS form, when it is hosted. Never a parent, nor the domain of the envelope: they would align less, or not at all. No `i=`.
- **Which mail.** Only mail whose `From` the server vouches for: a `match` without a default arm over the origin of the entry decides, so a new origin has to. What is passed on for others (redirect, Forwarding, Alias) is never signed here: a stranger could write a Hosted domain in `From` and have it proved. It raises no alert.
- **Form.** `v=1; a=; c=relaxed/relaxed; d=; s=; t=; h=; bh=; b=`, with `rsa-sha256` or `ed25519-sha256`. No `l=`, `x=` or `z=`. Lines of 78 characters at most. `t=` is the time the caller gives.
- **Two signatures**, each a header of its own on top of the message, the RSA one first; neither covers the other.
- **What is signed.** Two constants of `mime`, and nothing else lists them:
  - *sealed*, signed as often as present and once more, so that none can be added: `From`, `To`, `Cc`, `Subject`, `Date`, `Reply-To`, `Message-ID`, `MIME-Version`, `Content-Type`, `Content-Transfer-Encoding`;
  - *covered*, signed as often as present: `Sender`, `In-Reply-To`, `References`, `Auto-Submitted`, `Feedback-ID`, the `Resent-` fields, and the `List-` fields, those of RFC 8058 among them. A mailing list may add its own, which must not break the signature.
  - Never: `Return-Path`, `Received`, `Bcc`, `Authentication-Results`, `DKIM-Signature`.
- **Cost.** The body is hashed by pieces as the release reads it, off the async threads, once for both keys and for all copies of a release, whose headers alone differ.
- **No key that signs.** The message goes unsigned, and the alert `DomainUnsigned` is raised: its key is the domain, so there is one however many messages leave, and the sink is called once, not for each message. It names the command to run: `create`, or `confirm` when keys wait. It is cleared when a key of the domain signs, or the domain is removed.
- **Keys that cannot be used.** With one of the two, the message leaves with the other signature. With none, the attempt is a temporary failure before any connection, the entry stays on its schedule, and the alert says that mail waits: unsigned, a strict DMARC policy could have it refused for good.
- **Too large to sign.** The fields to sign are bounded by `SIGNED_HEADER_BYTES_MAX`, as for the verifier. The header limit of 5.3 stays under it, with room for what the release adds. One that comes to release too large all the same goes unsigned, and is counted.
- **Metrics.** Messages by outcome (both, one, none), without the domain.

**Never:**
- An edge from `smtp` or `mime` to the fork, or the signers of the fork; a second list of the signed fields.
- An ARC seal, DKIM2, a signature for the domain of the server beside that of the author, `r=y`.
- A lookup of our own record at release: `confirm` checked it.
- A signature on the copies of local accounts, which never leave; a change of the message to make it signable.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Release | both keys sign | two signatures, both verify | N/A |
| Imported RSA key alone | no Ed25519 key | one signature, no alert | N/A |
| Rotation not confirmed | old keys sign, new ones wait | selectors of the old ones | N/A |
| Confirmed between two attempts | entry deferred before | the second attempt has the new selectors | N/A |
| No key | 100 messages | 100 unsigned, one alert | cleared by `confirm` |
| No key opens | sealed form damaged | no connection, entry deferred | alert |
| `From` in capitals or Unicode | `user01@EXAMPLE.ORG`, a U-label | `d=` in DNS form, lowercase | N/A |
| Domain removed while mail waits | `From` not hosted any more | unsigned, no alert | N/A |
| Forwarded mail | `From` of a Hosted domain, origin `AliasForward` | no signature of ours, bytes unchanged | N/A |
| Second `From` or `Subject` added on the way | sealed field | both signatures fail | N/A |
| `List-Id` added by a mailing list | covered field, absent before | both signatures hold | N/A |
| Empty body; blank lines at its end; no last CRLF | relaxed body | `bh=` of RFC 6376, section 3.4.4 | N/A |
| Folded and repeated fields, tabs, spaces before the colon, 8-bit text | relaxed header | verifies | N/A |
| List identity, 3 recipients | 3 copies | 6 signatures, body hashed once | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/` the worker and its release step from 5.4, the one place that calls the signer
- `crates/identity` the signing keys of a domain, from 5.5a; `crates/crypto` `DkimKey`; `file_digest.rs` a SHA-256 by pieces, whose empty content has no digest: the body needs a hasher of its own
- `crates/mime/src/headers.rs`, `scan.rs` the fields of a header as bytes; `addresses.rs` the mailboxes of `From`
- `crates/delivery/src/outgoing.rs` `OutgoingOrigin`; `origin` of `outbound_messages`, from 5.2
- `crates/types/src/alert.rs` `Alert`, `AlertKey`, `text_follows`; `limits.rs` `SIGNED_HEADER_BYTES_MAX`
- `third_party/mail-auth-tab/src/dkim/verify.rs` the verifier; `fuzz/` already depends on it and on `smtp`; `fuzz/src/sent.rs` its resolver
- `tests/e2e/peer-mta/Dockerfile`, `tests/e2e/dns/`, `tests/e2e/sut/publish.pl`; `crates/tabellarius/src/process_tests/inbound/relayed.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/mime` -- relaxed canonicalisation of a header and, by pieces, of a body; the two lists; which fields `h=` names, bottom up
- [x] `crates/crypto` -- the digest of a body and of a header, by pieces
- [x] `crates/smtp` -- the signer and its place in the release, the choice by origin, the deferral, the counters
- [x] `crates/types`, `crates/alert` -- `DomainUnsigned` with its reason
- [x] `crates/tabellarius` -- the sink, clearing after `confirm` and after a removal
- [x] `fuzz/` -- a target that signs any message with both keys and has the fork verify it, its seeds the rows of the matrix, which the PR tier runs
- [x] tests -- each row of the matrix; every entry of both lists removed, changed or added again after signing; pieces cut at each byte; the `bh=` of RFC 6376 and RFC 8463
- [x] e2e -- keys published in the zone of the harness, a message through the peer MTA, both signatures verified there by a verifier of another project (`python3-dkim` with `python3-nacl`, in the image alone)
- [x] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-13

**Acceptance Criteria:**
- Given any message `submit` accepts, when it is signed and the fork verifies it, then both signatures pass
- Given a message in the e2e harness, when the peer MTA received it, then the other verifier passes each signature by itself, and `d=` is the domain of `From`
- Given the largest message the server takes, when it is released, then the memory of the signer stays under the limit of a header and a few chunks
- A worker holds the keys it signs with until the message is signed, even when they have left the open keys meanwhile: its budget line counts, for each message signed at once, the keys of one domain (`DkimKeyType::ALL.len()` times `DKIM_OPEN_KEY_BYTES`).
- Given a type of outgoing mail added later, when it names no rule for signing, then the build fails

## Implementation Notes

- **The types.** `release` builds an `Unsigned`, whose fields anybody may fill; the client sends an `Outgoing`, whose one field is private to `outbound::signing`. `Signer::finish` is the last call of `release`: it reads the text whole, as 5.4b did to look at its line ends, and takes what a signature covers in the same pass. 5.9b and 5.12 fill `Unsigned` before it. For several copies of one text, `Signer::sign` takes what was read once (`Covered`) and the head of each copy; a test signs three.
- **`mime::dkim`** reads the fields by pieces and keeps those of the two lists alone, in their relaxed form. `signatures_of` is the same signer without a store or a queue, for the fuzz target and the tests.
- **`DkimKeys::signing`** tells a domain that is not hosted from one without a key and from one whose keys do not open, and says whether keys wait. A row this build refuses counts as a key that does not open, so the other key goes on signing.
- **The alert** is raised and cleared through a map of what was last told of each domain, bounded by `DKIM_TOLD_DOMAINS_MAX`, so the sink is not called for each message. The job that keeps the DKIM keys looks again at the open alerts at the start, after each change of a key or of the Hosted domains, and at each interval.
- **The deferral** is `OwnCause::DkimKeysUnusable`, code 16: story 5.6b takes 14 and 15.
- **Memory.** `OUTBOUND_SIGNINGS_MAX` messages are read at once to be signed, and the others wait. `OUTBOUND_TRANSACTIONS_BYTES` counts them, the keys of one domain for each, and the signatures each attempt holds. The peak of the budget still holds by its own assertion; `tests/signing_memory.rs` measures the signer.
- **The metric** is `tabellarius_outbound_signatures_total{outcome}`, for the mail the server vouches for. It counts at each attempt. A deferral for want of a key is counted with the other deferrals, under `dkim_keys_unusable`.
- **Where the verifier is.** `smtp` may not depend on the fork, in its tests either (`layers.toml`), so what has a verifier is in `fuzz/`: the target `dkim_signed`, and `fuzz/tests/signed.rs`, which takes each field of both lists away, changes it and adds it again.

## Spec Change Log

- **Each signature covers half of `SIGNED_HEADER_BYTES_MAX` at most** (`SIGNED_FIELDS_BYTES_MAX`), where the spec has the whole. The verifier adds up what all the signatures of a message cover, so two that cover more than half each would not be checked. The header limit of 5.3 has to stay under this one.
- **A signature longer than `DKIM_SIGNATURE_MAX_BYTES` is not made.** The fields of the two lists may be there thousands of times, and `h=` names each. Such a message leaves unsigned and is counted, as one that is too large.
- **Two faults of the fork were fixed**, which the spec did not foresee: a field with blanks before its colon was taken for absent, which fails what we sign and lets a second `From` written so pass beside a signed one; and a form feed counted as a blank. Both are in the README of the fork.
- **A header with a line that is no field** is signed as it is, and readers disagree on where such a header ends. The target passes over it; 5.3 refuses such a message.

## Review Triage Log

## Design Notes

- **Why a signer of our own.** That of the fork reads the clock, hashes the body for each key and cannot seal a field that is present. Above all, the fork would check its own canonicalisation. Ours is small, needs no new edge, and leaves the fork as a real second opinion.
- **Why seal so few fields.** Sealing `List-` fields or `Sender` breaks each message a mailing list passes on without touching its text.
- **With 5.4b:** it converts nothing for a server that lacks `8BITMIME`, so one signed form serves every server of an attempt. A deferral for want of a key goes through `finish` with a cause of our own, and has no attempt row.
- **For 5.9b and 5.12:** they fill their steps before the signature. The two headers of RFC 8058 are in the lists already; 5.12 tests that both signatures cover them.
- **For epic 9:** the ARC seal reuses the canonicalisation and the handle.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
