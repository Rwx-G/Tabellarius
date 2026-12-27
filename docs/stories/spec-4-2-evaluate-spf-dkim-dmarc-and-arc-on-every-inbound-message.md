---
title: 'Story 4.2: Evaluate SPF, DKIM, DMARC and ARC on every inbound message'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-3-keep-known-correspondents-and-protect-their-mail.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nothing checks who sent a message. A forged sender reaches the Inbox.

**Approach:** The first server layer of `spam` evaluates SPF, DKIM, DMARC and ARC with a vendored `mail-auth` that asks every question through `dns`. DMARC `reject` is a hard signal, `quarantine` is "file to Junk", the rest is a few points. `delivery` writes `Authentication-Results`. Every criterion of story 4.2 in `docs/prd/epics.md` applies, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **Fork `third_party/mail-auth-tab`:** the archive of 0.17.3, plus the upstream commits `4af31e2` and `a71e8be`, plus one change of ours: a resolver trait in the place of the hickory backend. Its dependencies on hickory, TLS and the system configuration go. Upstream tests that need no network stay.
- **One resolver.** `dns` implements the trait over `Dns::lookup`, so the cache budget, the replacement of a full resolver, the DNSSEC states and the trust anchor stay its own. Bogus and Unavailable are resolver errors, so `temperror`, never `pass`. An absence is NXDOMAIN or no record, as `dns` says.
- **SPF** starts in the background at the first accepted recipient. No reply waits for it, and it ends with the transaction. 10 terms, 2 void lookups, 20 s from its start. The names of the client's address have 1 s of it, all together: past it the check is a `temperror` unless something else passes, since nobody knows whether they match. A null sender is checked by its HELO name.
- **At the end of `DATA`** DKIM, the DMARC record and ARC run at once, each with its own share of queries: a message with many signatures on slow nameservers cannot starve DMARC. The keys of domains that may align with an author have a queue for each author, the closest first, so that they cannot starve the key of the author either. The layer has an inner deadline of 4 s, under the 5 s of a layer; neither runs while its work waits for a turn. What has no answer by then is `temperror`; what is known is kept.
- **Bytes.** The message is evaluated as received, without our trace headers and before any header is removed. Hashing goes through `compute` in chunks, with a `step` for each. The bytes of the header the signatures cover are summed, 512 KiB at most, and again those the ARC chain covers: what needs more is not checked, and is a `temperror`.
- **A layer that ends without a report** has the message deferred with `451 4.7.1`, where 4.1 judges it without the layer: whoever sends a flood could otherwise have a forged message accepted. The layer says so by a constant of `ServerLayer`, `MUST_JUDGE`, false unless a layer sets it, so the filter knows no name. It defers a message it is `Held` for as well, and one its code fails on: since 2026-12-27, by the audit of the epic. Such a message fails at each try and is given up by its sender after some days, which is right for one nobody could judge; the alert `spam-layer-panics` tells of a layer that fails again. It is `Held` only once work nobody waits for went on for `SPAM_HELD_AFTER`, and only when as many threads are lost as may be (`SPAM_THREADS_LOST_MAX`): until then another thread takes the place of the lost one, with an alert. A program the message names is refused even then, for that takes no thread. (Decided on 2026-12-26 after the security audit of the epic. Before, a `Held` layer deferred nothing, so that a thread that never ends did not put off all mail until a restart. One page then had every program accepted for ever.)
- **What a deferral of a missing layer passes over.** It is made whoever the author is, a proved correspondent too: the layer might have refused the message all the same (story 4.8). Only mail whose refusals are withheld is taken.
- **The way out of `Held`** is a restart. When a layer that defers is `Held`, the server stops by itself: a clean drain, then the status of a failure, for its service manager to start it again. Five conditions: it does so once in `SPAM_RESTART_INTERVAL` at most, for a stranger can cause it; the store keeps the time of the last one, by its bounded clock, and past the bound the server stays up, defers and has the alert open; the drain is that of any stop; without a service manager (`NOTIFY_SOCKET` is not set) there is no such stop; the alert `spam-restart` outlives the start by `SPAM_RESTART_TOLD_FOR`. What remains is in the threat model: mail is late for as long as somebody goes on sending such messages.
- **Client.** From a Trusted relay: the original address and HELO, never those of the relay. When the relay does not name them, SPF is `none` and a DMARC failure only scores. A message with no client, a notification of our own, is not evaluated and gets no header.
- **Author domains.** Every mailbox of every `From` counts, groups included. DMARC runs for each distinct domain, 4 at most, and the strictest policy wins. Junk, beside what the policies ask for, when no domain can be read, when something with an `@` in it (quoted, encoded or in a comment) has no readable domain, when the header is too long to be read to its end, when there are more than 4 domains, and when there is more than one `From`.
- **DMARC failure:** `reject` raises `HardSignal::DmarcReject`, `quarantine` files to Junk, `none` scores. `np`, `sp`, `t` and the tree walk are those of RFC 9989; `pct` is ignored. A `temperror` on the record applies no policy, since none is known. When another name of the tree walk has a record, that one applies, as undetermined: `sp=reject` defers and `sp=quarantine` files to Junk, unless the author domain itself passed. One on an aligned identifier, when no other one passes, has the message deferred with `451 4.7.1` under `reject`, and filed in Junk under `quarantine`. (Corrected on 2026-12-25 by the review: it applied no policy either, and a stranger could have any key end late, so that `reject` was the choice of whoever forged the sender.)
- **Author proof,** for 4.3: one `ServerReport::author_proof` for each message, about the domain of `spam::author`.
  - *Aligned* `{spf, dkim}`: one passed and aligns. An identity equal to the `From` domain aligns whatever the DMARC lookups gave; with no DMARC record, only that one does.
  - *Undetermined:* nothing passed and aligns, and an identity that would align had a temporary error or no answer in time, or a lookup that alignment needs failed, or a Trusted relay did not name the client.
  - *Not aligned:* the rest: no author, a trusted chain and the list exception included.
- **What a signature covers.** A DKIM signature, or an ARC chain, counts for DMARC, the proof and both exceptions only when it covers every `From` there is: what was signed can be sent again below another one.
- **`l=`.** A DKIM signature with `l=` counts, for DMARC and the proof, only when its body hash is that of the whole body.
- **Trusted forwarder.** All of these hold, else the chain is ignored and recorded as ignored: the chain verifies; its last message signature covers `From`; every sealer from the last down to one instance is on the list; the only `ARC-Authentication-Results` of that instance says `dmarc=pass` for our author domain. Then `reject` and `quarantine` only score. When all of them hold but for keys of forwarders on the list that could not be had, `reject` defers.
- **List exception.** The message has one `List-Id` and a DKIM signature that passes, covers `List-Id` and `From`, and whose domain is that of the `List-Id` or a parent with two labels or more. Then `reject` becomes Junk, and so does its deferral: the key of the author may never answer. It becomes a score only when that domain is on the trusted-forwarder list, and a deferral when it is and its key could not be had.
- **Setting** `spam.trusted_forwarders`: domains, live, audited, marked as weakening security, 16 at most, which the longest text of a setting holds. The shipped list is empty.
- **Header.** One `Authentication-Results`, above `Received`, below `Return-Path`: mail host as authserv-id, `spf`, `dkim`, `dmarc`, `arc`, and the TLS version or `plaintext`. Closed vocabulary, domains as A-labels, every value from the message through one strict character set, no comment, 2 KiB at most. Aligned and passing signatures are written first.
- **Forged headers.** Every `Authentication-Results` that names our mail host is removed before the message is stored, whatever its case, folding, comments, quoting, or U-label form; so is one whose authserv-id cannot be read. The body is never touched.
- **One text.** The header is made once, at the judgement. Its text and the authserv-id go in the findings record, and copies made later use them, even if the mail host changed. The size stored is that of the bytes stored.
- **Records.** The results are fields of the verdict and of the findings, added to format 1 in place, as 4.3 does.
- Every limit is in `types::limits`; the fork takes them as parameters.

**Never:**
- A lookup outside of `dns`; a second DMARC implementation; a DMARC report, `ruf` or `rua`; the SPF `exp` text; an ARC seal of ours; DKIM2; text of the message in a log or an SMTP reply.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Forged sender | `p=reject`, nothing aligned | `550 5.7.1`, one row, nothing stored or sent | N/A |
| The same to `abuse@` | reserved class | Junk, reason kept as withheld | N/A |
| Forged sender | `p=quarantine`, score 0 | Junk | N/A |
| Absent subdomain | `np=reject`, `sp=none` | refused | N/A |
| Two `From`, one forged | `p=reject` on one | refused | N/A |
| Spammer with a `List-Id` of its own | author domain `p=reject` | Junk, never the Inbox | N/A |
| Seal of an unknown sealer | valid chain, `p=reject` | refused, chain recorded as ignored | N/A |
| Second AAR of the same instance | trusted sealer | chain ignored | N/A |
| SPF record in a Bogus zone | signed zone | `spf=temperror` | N/A |
| 16 signatures, nameservers of 4 s | author domain `p=reject`, fast | refused in time | keys `temperror` |
| 15 of them, and one of the author's domain | `p=reject`, no such key | refused | N/A |
| Key of the author's domain silent | `p=reject`, nothing else passes | `451 4.7.1`, nothing stored | counted as deferred |
| The same | `p=quarantine` | Junk | N/A |
| Key of a trusted forwarder silent | `p=reject`, chain or list signature | `451 4.7.1` | N/A |
| `ptr` in SPF, reverse zone silent | `p=reject`, nothing aligned | `451 4.7.1` | `spf=temperror` |
| Author at a subdomain whose nameserver is dead | `sp=reject` above it | `451 4.7.1` | `dmarc=temperror` |
| Untrusted list, key of the author silent | `p=reject` | Junk | N/A |
| Hundreds of the costliest messages at once | a forged one among them, `p=reject` | refused or `451 4.7.1`, never accepted | layer late, counted |
| One mailbox unreadable beside another | any | Junk, or what a readable domain asks for | N/A |
| `Smith, John <j@example.com>`, a name nobody quoted | any | judged by `example.com` alone | N/A |
| Second `From` above a signed message | `p=reject` | refused | N/A |
| Findings lost before the copies are made | several accounts | filed by the rest, each copy says it, counted | every `Authentication-Results` removed |
| Nameservers of the author domain silent | end of `DATA` | accepted within 5 s, `dmarc=temperror`, no points | N/A |
| Third void SPF lookup | any | `permerror` | N/A |
| `ip6:::/0`, IPv4 client | SPF record | no match | N/A |
| No DMARC record, DKIM of `From` domain passes | any | proof aligned by DKIM | N/A |
| Text added after an `l=` signature | `p=reject` | refused, not aligned | N/A |
| Forged header `(x) MAIL.Example.Com ; dmarc=pass` | mail host `mail.example.com` | removed, only ours stays | N/A |
| Killed after the record | several accounts | each copy has the same header | N/A |

</frozen-after-approval>

## Code Map

- `crates/dns/src/service.rs` `Dns::lookup`; `resolver.rs` the one place a resolver is built
- `spam::author`, `AuthorProof`, `ServerReport::author_proof`: built by 4.3, on this branch before any code
- `crates/spam/src/layer.rs` `ServerLayer`; `mail.rs` `Mail`, `Envelope`; `record.rs` formats; `compute.rs` `Budget`
- `crates/smtp/src/session.rs` `mail`, `rcpt`, `deliver`; `trace.rs` `received`, which knows the TLS version
- `crates/tabellarius/src/spam.rs` `server_layers`, empty today and held so by a test; `inbound.rs` `received`; `settings.rs`
- `crates/delivery/src/pipeline.rs`, `reception.rs`, `fan_out.rs`, `trace.rs`: trace, size and copies
- `crates/delivery/tests/throughput.rs` test layers `EveryByte` and `Lookup`
- Vectors of spike S6: `git show a3ac7c2:spikes/s6-mailauth/src/vectors.rs`

## Tasks & Acceptance

**Execution:**
- [x] `third_party/mail-auth-tab` -- the 34 S6 vectors first, on the fork; then the resolver trait, limits as parameters, void lookups; rows of `layers.toml`, `THIRD_PARTY.md`, `deny.toml`
- [x] `crates/dns` -- the trait over `Dns::lookup`, tested on the signed zone
- [x] `crates/mime` -- a reader of `Authentication-Results` (RFC 8601), for the forged ones and for ARC; the removal
- [x] `crates/spam` -- the layer, the exceptions, the points, the proof, the header, both records with their fixtures
- [x] `crates/smtp`, `crates/tabellarius` -- SPF at the first recipient, TLS version to the envelope, the setting, the layer in service
- [x] `crates/delivery` -- header and removal on both paths, memory counted; `throughput` with this layer and a local DNS server that answers after 20 ms
- [x] `fuzz` -- SPF, DKIM, DMARC, ARC and `Authentication-Results`, each with a smoke run
- [x] `scripts/check.sh`, nightly -- RFC 9989 vectors
- [x] `tests/e2e` -- zones with `reject` and `quarantine`; a refusal and a Junk filing; the forged sender gets no connection
- [x] `docs/operations`, `docs/testing.md`, spine (Stack row, AD-24, AD-29, S6), `CHANGELOG.md`

**Acceptance Criteria:**
- Given the 34 vectors, when they run on the fork, then all pass; if one does not, work stops and it is reported
- Given a full resolver that is replaced during an SPF check, then the check ends and the cache budget holds
- Given a session that only says `MAIL` and `RSET`, or whose recipients are all refused, then no DNS query is made
- Given a message of 50 MB with 16 signatures, when it is judged, then the memory tier holds, and its time is measured and written in `docs/testing.md`
- Given any bytes in a header, when ours is written, then it is one header, which our own reader reads back to the same results
- Given a stored message, when a client verifies a DKIM signature that does not cover a removed header, then it passes
- Given a domain of `spam::author` that is not the author domain the fork reads, then the proof is not aligned

## Design Notes

**Why a fork.** 0.17.3 alone does not serve. An `ip6` term with a short prefix matches IPv4 clients, which gives a wrong `pass`; four DMARC vectors fail; its resolver is private and takes no trust anchor of ours; its `aws-lc-rs` feature enables rustls inside hickory, which `deny.toml` bans. 0.17.0, in the Stack table, needs an `aws-lc-sys` the workspace cannot have. A DMARC layer of our own is not needed if the vectors pass. The way back, written in the README of the fork: a release with both commits and a constructor that takes a resolver, which we propose upstream.

**Why not `dns` building the authenticator.** Then `mail-auth` would ask hickory behind the back of `dns`: queries not counted, no replacement, and false `temperror` for signed absences behind an alias, which breaks `np`.

**Points,** initial, tuned by 4.7: `spf-fail` 1.5, `spf-softfail` 0.5, `unauthenticated` (no DMARC record, no SPF or DKIM pass) 1, `dmarc-fail` 1.5. Nothing when DMARC passes, nothing for a `temperror`. Their sum stays under the Junk threshold.

**Memory (2026-12-25, with story 4.5).** What the lookups hold was neither measured nor counted. SPF begins with the first recipient, before any message: a zone of ten nested records of 64 KB full of terms of two bytes had one session hold 21 MB, and all of them 5 GB. Now:
- An answer over TCP has 16 KiB, 128 records and as many strings, and one over UDP 1,232 bytes; a longer one is unavailable. The others on the same connection go on.
- The records of one check have 64 KiB together once read, room for some 500 networks. More is a `permerror`, as too many lookups are.
- 32 checks run at once, each of 175 KB at most as measured, for which 256 KiB are reserved (`SENDER_CHECKS_BYTES`, 8 MiB). The others wait for a turn. A check keeps its own for a second while others wait, and one that waits ends one.
- The keys and the policies of a message are asked for once it is there. Eight lookups are counted for each message in the memory of the deliveries, and the layer borrows it for the others. Without it they are a `temperror`.
- The 8 MiB come from `MIME_READ_MEMORY_MAX_BYTES`, 120 MiB instead of 128: the worst message known takes 116 MB.

**Criteria read otherwise than written:**
- *`dns` builds the `MessageAuthenticator`.* `dns` gives it its lookups instead.
- *SPF at `MAIL FROM`.* At the first accepted recipient: strangers cannot make us query for nothing.
- *List-Id accepted and scored.* As written, any spammer with a domain passes the `reject` of a bank. Hence Junk.
- *Shipped forwarders.* None. A forward that changes nothing keeps its DKIM signature and passes DMARC without ARC. In December 2026 Microsoft 365 was shown to seal forged results, and no large receiver found publishes a default list.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `memory`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
