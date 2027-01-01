---
title: 'Story 5.12: Add one-click unsubscribe for List identities'
type: 'feature'
created: '2026-12-31'
status: done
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
- [x] `crates/types`, `crates/crypto` -- limits, lifecycle event, message codes, a random MAC key that can be sealed
- [x] `crates/identity` -- table of known recipients, ring, token, cause without expiry, prune
- [x] `crates/queue`, `crates/delivery` -- the row in the submission; the batch; event
- [x] `crates/smtp` -- headers in the release, before the signatures; the address at `RCPT`
- [x] `crates/http`, `crates/tabellarius` -- class, route, page, wiring, metrics
- [x] tests -- each row of the matrix; every bit of a token altered; every declared route against its class; races of two requests, of one with a release and with a prune; replay, op fixtures; memory of 100 copies of the longest message
- [x] `fuzz` -- the token reader, with that of 5.9 if they share it
- [x] `tests/e2e` -- `mail`: a list message, signatures verified at the peer, POST, then `RCPT` refused
- [x] `docs/operations/list-identities.md` -- what the server does; that an unsubscribe stays until new consent; complaint rates and links in the body are the application's part (CR-5)
- [x] `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4, AD-13 and AD-31

**Acceptance Criteria:**
- Given a message of the largest size to 100 recipients of a List identity, when it is released, then its body is stored once and hashed once for each release
- Given a kill at any moment, when a request had its 200, then the recipient is on the list after the restart
- Given the logs of the e2e run, when searched for its tokens and recipients, then none is found

## Implementation Notes

- **Where it is.** `types::unsubscribe` has the token, its path and the outcomes of both ways in. `identity` has the ring (`UnsubscribeKeys`), the table `sending_recipients` and the entry without an end; its ops are 19 to 25. `queue::Unsubscribes` is the one function of the spec: it makes the batch of the entry and of the event (op 12, `RecordUnsubscribe`), and gives the tokens of the copies. `smtp::MailedUnsubscribes` and `http::UnsubscribeLinks` call it.
- **The commit of a submission.** `OutboundMessage.kind` says what the identity sends, and `submit` adds the op of `identity` by itself, for the external recipients of List mail.
- **A copy for each recipient.** The body is read without the two fields of the application (`mime::WithoutFields`) and hashed once; the digest of the common fields is kept as it stands, and the fields of a copy go on from there, so `List-Unsubscribe` and `List-Unsubscribe-Post` are the last of `COVERED_FIELDS`. A copy is made when its transaction begins and dropped after it: an attempt holds one at most. `outbound_memory.rs` measures it with the longest recipients, domain and both signatures.
- **Copies and the ways of TLS (5.8).** A copy is made for a session that is open, so a handshake that fails costs no signature, and the one for the next server is the same, to the time under its signatures. Before every connection but the first the recipients that are left are looked up once more, as before each transaction: a handshake may take a minute to fail. Whoever unsubscribed meanwhile has no other connection, neither its rows nor its reasons, and none is made when nobody is left.
- **The keys of a copy.** They are read for each copy, as the link is: a rotation in the middle of a message is followed.
- **What a recipient without a row gets.** No commit of this version leaves one so. List mail that a build of epic 5 before this story queued has none and never leaves: it waits until its time is over. Nothing was released, so nothing reads it. Their message waits, as for any fault of the server: a copy without its link would be worse than a late one.
- **`RecordUnsubscribe` and a status.** `DeliveryStatus::Unsubscribed` is an event and never the status. Its number is 10 and the version of its row 4: 9 and 3 are of 5.10.
- **The Web host.** It is the mail host until epic 7, `HostSet::web_host` being the one place that says so. The whole host goes through the guard now, which has one route.
- **`http` and its hash.** The crate has no edge to `crypto`, so the hash of the style is a constant, and a test of the binary computes it.
- **The feature `matched-path` of `axum`** is on, to tell which route a request is for before its handler. No crate came with it.
- **Sentences.** Those of the page and of the Delivery history are in the catalog of 5.11. A title and a button are labels there, by the end of their code, and the one kind of entry without a period.
- **The token.** Its MAC is over its first bytes, then the identity and the `AddressKey` of the recipient, which are not in it. `queue::Unsubscribes::find` is the one check: it reads who has the id now, and computes the MAC over that, or over a stand-in when nobody does. A bounce token is checked before anything is read, and this one costs one row by its key; a token under a key version that is not there costs none. The `GET` reads the row too.
- **At once, in detail.** The commit of an unsubscribe ends what waits for that recipient of that identity, `UNSUBSCRIBE_ENDS_MAX` deliveries, with the op of 5.10. Other commits of as many follow until none is left, also for one who asks again, which finishes what a stop left. No claim begins while one of them is made. A copy of List mail is looked up again just before its transaction. What was under way keeps its real result: a delivery that ended as suppressed takes one final result of the server, and a temporary one changes nothing.
- **Who tells that a copy was not sent.** The unsubscribe does for each that its commit ended and no claim had, once the commit is there. One in hand is left to its claim: the look before its turn tells of it, and one in `DATA` is told as what the server made of it. A copy in hand whose attempt ends with no other look, since no server answered for instance, is in the history alone.
- **To its end.** An unsubscribe runs in a task of its own, with its count, its line in the log and the bodies it deletes: a client or a session that goes away cuts nothing of it, and its place among those of the web is free when it is over. The server waits for these tasks before it closes the store.
- **With the list of 5.10.** Nothing of it is made again: the refusal at `RCPT` and the look before each attempt ask for the one entry of a recipient, whatever its cause, and their answer names no end for this one. The application learns of an unsubscribe there.
- **The count of refusals for a policy** read the last event of a record, and an unsubscribe comes after the refusal. It reads the event of the status now.
- **A domain that is hosted here later.** An entry for a dead address does not count for it, by the rule of 5.10; an unsubscribe does, at `RCPT` and before each attempt, since what a person asked for does not go stale (decided 2027-01-01). `SuppressionCause::counts_where_hosted` is the one place that says so.

## Spec Change Log

## Review Triage Log

Independent review, 2027-01-01: no forgery, no oracle, seven points, and two from the runs.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | The list is read once for a claim: who unsubscribes while the earlier copies leave still gets theirs | patch, medium | Each recipient of List mail is looked up again just before their transaction and ends as suppressed; an entry that cannot be read keeps them for the next attempt |
| 2 | The MAC covers ids alone: after a rollback an old link unsubscribes whoever has the id then | patch, medium | It covers the identity and the `AddressKey` too, and the row of the id is read before it is computed. An id nobody has takes the same work and is a guess. No longer token, no schema. The event goes to a Delivery record of the same identity and recipient alone. What a rollback of everything still does is in the threat model, the id marks are criteria of stories 12.6 and 13.6 |
| 2b | The same for the bounce token | reject | A report is believed only when it names the recipient the Delivery record has, which is what the MAC would add. To bind it would cost a read of the disk for each made-up address on port 25, which 5.9 avoids on purpose |
| 3 | List mail queued before this commit never leaves | spec | Said in the notes. Nothing was released, so there is no code for it |
| 4 | The keys of a copy are held without a turn: 32 pairs in place of `OUTBOUND_SIGNINGS_MAX`, in no budget | patch, low | A copy takes a turn from before its keys are read until it is signed. A test has many more domains than stay open ask for their keys at once and measures the process |
| 5 | A clock that is behind dates a known recipient back, and the maintenance prunes them | patch, low | The submission passes the time the store deletes by, which never goes back. A date in the future of it is set to it |
| 6 | The Web host is compared as bytes: another case, or `:443`, is refused | patch, low | `WebOrigin::is_named_by`, for every origin the guard knows. `Origin` stays exact, as browsers write it |
| 7 | Deleting the identity releases a deferred copy to one who had unsubscribed | patch, low | The commit of the unsubscribe ends the deliveries that wait, `UNSUBSCRIBE_ENDS_MAX` at most |
| 8 | `key_memory.rs` failed once without a reason | patch | The test says the status or the signal and all the child wrote. The cause is not known: 30 runs passed since, six and eight at once, under load. The next failure will name it |
| 9 | The e2e case finds the DKIM records another test left | patch | `publish.pl` replaces what is at the name, in one update, with TTL 0 so that no resolver keeps the old one |
| 10 | Found while fixing 7: whoever unsubscribes during an attempt would be counted twice as suppressed, by the request and by the look before their turn | patch | `LookedUp` tells those that had ended before from those it ends |
| 11 | Found in the merge with 5.8: a connection would be made with less TLS for recipients who had all unsubscribed while the one before failed | patch | They are looked up before every connection but the first |
| 12 | With the addresses that fail first (5.8) an attempt came to 400,042 bytes of 417,792, where the test allows 404,736: chance could fail it | patch | 12 runs of the three cases gave 398,805 at most, for List mail. `OUTBOUND_TRANSACTION_BYTES` is 448 KiB, and the peak of the budget keeps its assertion |

Second review, 2027-01-02: nothing serious, six small points, and one found with them.

| # | Finding | Verdict | What is done |
|---|---------|---------|--------------|
| 13 | With nobody left, a connection that had no mail is kept, and counts as new when it is used: closed by its server meanwhile, it puts off a message that has nothing to do with it | patch, low | `Connections::keep` gives it back to be ended |
| 14 | What is counted and logged as not sent is read before the commit, and has the copy in `DATA` | patch, low | It is what the commit ended and no claim had. Claims wait from the read to the commit, and a copy in hand is told of by its claim |
| 15 | List mail refused in long words is not measured, and may hold the most | patch, low | `outbound_memory.rs` measures it: 359,381 bytes at most in 12 runs, where List mail that is taken held 393,344 at most. So it is not the heaviest, and the reserves stay |
| 16 | Past `UNSUBSCRIBE_ENDS_MAX` copies the others may leave once the identity is deleted | patch, low | Commits of as many follow until none waits, also when the recipient asks again |
| 17 | A recipient dated by a clock that was ahead is kept for as much longer | patch, low | `PruneKnownRecipients` dates them by the wall time of the store, as `PruneSuppressions` does |
| 18 | A client that goes away during the commit cuts the count, the log and the deletion of the bodies | patch, low | All of it runs in a task of its own, which a stop waits for |
| 19 | Found while fixing 14: since the merge with 5.8 the server loaded the identities twice. The links and the delivery did not know an identity made or deleted since the start, so the List mail of a new one left without a link | patch, high | They are loaded once. The process test has an identity made while the server runs |
| 20 | Found in the runs: a test of 5.8 read what a server is remembered by before the attempt had written it, and failed on a busy machine | patch | It waits for the rows of the attempt, which come last |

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
