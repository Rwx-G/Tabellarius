---
title: 'Story 5.12: Add one-click unsubscribe for List identities'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/docs/stories/spec-5-5b-sign-outgoing-mail-at-release.md'
  - '{project-root}/docs/stories/spec-5-9-attribute-every-bounce.md'
  - '{project-root}/docs/stories/spec-5-10-classify-bounces-and-suppress.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Large receivers want one-click unsubscribe on list mail (RFC 8058), honored at once. A List identity differs from a Transactional one in name only.

**Approach:** Each copy of List mail leaves with a link and an address of its own recipient. A POST to the link, or mail to the address, puts the recipient on the Suppression list of the identity. The criteria of story 5.12 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **Headers.** At each attempt, the copy of an external recipient gets one `List-Unsubscribe`, with `<https://<Web host>/unsubscribe/<token>>` then `<mailto:u+<token>@<domain>>`, and one `List-Unsubscribe-Post: List-Unsubscribe=One-Click`. Both are under each DKIM signature. The domain is that of the return path of 5.9b, whose limit of length leaves room for this address.
- **Already there.** Every `List-Unsubscribe` and `List-Unsubscribe-Post` of the application is taken out: receivers want one link, and it has to stop the mail here. Other `List-` fields stay. The documentation says so, and that the application learns of it by the refusal at `RCPT`.
- **One copy for each recipient,** with its token, return path and signatures. The submission stays one message, one body and one commit, answered as fast as before. The body is hashed once for a release (5.5b); only headers are made again.
- **Known recipients.** A table of `identity` in `queue.db`, op-logged: id, identity, recipient, its `AddressKey`, last submission. One row for each identity and recipient, written in the commit of the submission, external recipients of List mail alone; the date moves once a day at most. It is pruned 180 days after the last submission, by an absolute cutoff.
- **Token.** 35 bytes: format (1), version of the key (2), id of that row (8), `DeliveryId` (8), the first 16 of the MAC. Written as `u+` and 56 characters in the base32 of 5.9a, 58 of the 64 bytes of a local part, and read in any case. The row gives the recipient when the Delivery record is long gone; the `DeliveryId` makes the token one of a message. No address is in it.
- **Keys.** A ring of their own, in `identity`: no token opens the door of a bounce, nor the reverse. The maintenance makes a new key every 90 days; an old one verifies for 180 days after its successor came, so a link works for 180 days at least. Both numbers are in `types::limits`. Each key is random, sealed under the server DEK and sealed again when that rotates: derived from it as the bounce key is, it would hold a DEK generation back for half a year.
- **Unsubscribe.** One function, for both ways in, makes one batch under the turn of `identity`: the entry with the cause "unsubscribed" and the event on the Delivery record, if that is still there; the status of the record stays. The answer comes after the commit.
- **No expiry** (FR-50, FR-52, NFR-23). A dead address may come back to life, a refusal does not wear off: the application has to ask the person anew. Such an entry stays until an Administrator, told of that new consent, removes it, or the identity is deleted.
- **Again.** With such an entry there, nothing is written and the answer is the same. An entry for a bounce becomes "unsubscribed", never the reverse. After an Administrator removed it, the link works again.
- **At once.** The look before each attempt (5.10) stops what is still queued. A transaction already under way goes on.
- **Identity.** A suspended one changes nothing. A deletion takes the known recipients with the list, so its links are answered as one without a row.
- **Route.** `/unsubscribe/{token}` on the Web host alone, class `SignedUrl`. `http` gets a trait from the binary, for it has no edge to `queue`. The guard still checks the host; the POST needs neither the header nor `Origin`. It is the one POST a `SignedUrl` route may have: a test on the declared routes says so.
- **Request.** Cookies and `Authorization` are not looked at, and the answer sets none. The body, 4 KiB at most, is read and not interpreted: providers send it as a form or in parts, and the token alone decides.
- **GET and HEAD** check the MAC and change nothing, so a scanner that opens links unsubscribes nobody. The page has one button, which posts to the same address.
- **Page.** HTML from the catalog of 5.11, no script, nothing loaded. The headers of the guard, with `form-action 'self'` and a hash for its one style; `X-Robots-Tag: noindex`. It names neither recipient nor identity, nor whether they unsubscribed before.
- **Answers.** Never a redirect (RFC 8058). A token altered, too old, or without a row: the same 404 page, and nothing changes.
- **Rate.** 20 bad tokens a minute from a `source_network`, then 429 for its bad ones. A right token always passes: a large provider posts for thousands from one address. 8 commits at once; past them, 503 with `Retry-After`.
- **Mail.** The door of 5.9 at `RCPT`: same place, order and counts, alone in its transaction, without blocklist, greylisting or score. Any other local part resolves as before, that of an account `u` with a tag too. A bad MAC or no row is refused as an unknown recipient. The message is read, dropped, and acted on at its end: `RCPT` alone changes nothing. Sender and content do not matter. Nothing is sent back.
- **Traces.** The event has the way in, not the client's address. Logs and metrics have counts; no token, path or address.

**Never:**
- A header on Transactional mail; a header on the copies of local recipients, who get the text as submitted.
- A choice of lists, a reason asked, a way to subscribe again, a webhook to the application.
- An audit entry: nobody signed in acted. A new dependency; a new edge in `layers.toml`.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| List mail | 3 recipients, 2 in one domain | 3 copies, 3 tokens, each verifies under both keys | N/A |
| Identity deleted | link of its last message | nothing | 404 |
| Header there | two `List-Unsubscribe`, folded | ours alone | N/A |
| Retry | deferred, sent again | the same recipient, a token that works | N/A |
| POST | right token, form or parts, other `Origin`, a cookie | 200, on the list | N/A |
| POST twice | also at the same moment | 200 both, one entry, one event | N/A |
| POST | altered; a bounce token | nothing | 404 |
| POST | body over 4 KiB | nothing | 413 |
| POST | record pruned, row there | on the list, no event | N/A |
| POST | store fails or stops | nothing | 503 |
| GET, HEAD, other method | right token | page, headers, 405 | N/A |
| Other host | Content origin, `mta-sts`, admin listener | no such route | 404, 421 |
| Mail | right token, null sender, empty body | on the list, no reply | store fails: 4xx |
| Mail | connection lost before the end | nothing | N/A |
| Mail | with a second recipient | that one deferred | N/A |
| Case changed | `U+TOKEN@` | works | N/A |

</frozen-after-approval>

## Code Map

- `crates/http/src/`: `guard.rs` `RouteClass`, `GuardedRoutes`, `private`; `web.rs` `SecureWeb`, which has no guarded route yet; `mta_sts.rs` the model of what the binary injects; `tests/guard.rs`
- `crates/content/src/token.rs` the model of a token; `crates/crypto/src/handle.rs` `MacKey`, which verifies whole tags alone
- `crates/smtp/src/session.rs` `rcpt`, `rcpt_of_a_copy`; `guesses.rs` the model of a bounded count; the release function of 5.4b
- `crates/identity` ring and door of 5.9, Suppression list of 5.10; `crates/acme/src/stored.rs` `reseal_accounts`; `crates/queue` submission op, `delivery_events`
- `crates/types/src/`: `limits.rs`, `lifecycle.rs`, `peer.rs` `source_network`, catalog of 5.11

## Tasks & Acceptance

**Execution:**
- [ ] `crates/types`, `crates/crypto` -- limits, lifecycle event, message codes, a random MAC key that can be sealed
- [ ] `crates/identity` -- table of known recipients, ring, token, cause without expiry, prune
- [ ] `crates/queue`, `crates/delivery` -- the row in the submission; the batch; event
- [ ] `crates/smtp` -- headers in the release, before the signatures; the address at `RCPT`
- [ ] `crates/http`, `crates/tabellarius` -- class, route, page, wiring, metrics
- [ ] tests -- each row of the matrix; every bit of a token altered; every declared route against its class; races of two requests, of one with a release and with a prune; replay, op fixtures; memory of 100 copies of the longest message
- [ ] `fuzz` -- the token reader, with that of 5.9 if they share it
- [ ] `tests/e2e` -- `mail`: a list message, signatures verified at the peer, POST, then `RCPT` refused
- [ ] `docs/operations/list-identities.md` -- what the server does; that an unsubscribe stays until new consent; complaint rates and links in the body are the application's part (CR-5)
- [ ] `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4, AD-13 and AD-31

**Acceptance Criteria:**
- Given a message of the largest size to 100 recipients of a List identity, when it is released, then its body is stored once and hashed once for each release
- Given a kill at any moment, when a request had its 200, then the recipient is on the list after the restart
- Given the logs of the e2e run, when searched for its tokens and recipients, then none is found

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**Why a table.** The local part has no room for an address, and an address in a link ends in the logs of proxies. Reading the Delivery record would end the link after 30 days, or 7 with the shortest setting.

**Assumed of the others:**
- 5.2: `queue` adds the op of `identity` to the commit of a submission by itself.
- 5.9a and 5.9b: the base32 codec, the check of 16 bytes of a MAC and the door at `RCPT` serve a second prefix.
- 5.10: the cause of an entry can be replaced, and only that of a bounce expires.

**For epic 7:** links name the Web host of the day they left. After a change of it, the old name has to serve this route for 180 days. **For epics 8 and 18:** mail submitted here to such an address must take the same path.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0
