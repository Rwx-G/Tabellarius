---
title: 'Story 4.5: Score connection and envelope, greylisting only suspicious senders'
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

**Problem:** Nothing judges the client: a listed host is treated as any mail server.

**Approach:** The checks of the client start at the first recipient. A high-confidence listing refuses there. The layer `connection` gives points for the rest, and the layer `greylist`, in the next round, has a suspicious sender come back once. Every criterion of story 4.5 in `docs/prd/epics.md` applies, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **Client.** Whom to judge comes from `types::peer::Peer` alone. One that is unknown or not public has no check, no point of its address and no greylisting.
- **Start.** The first recipient of a transaction that leads to a mailbox starts two things at once, in the background: the lists about the address, and its reverse DNS. They serve every message of that client in the session. The check of the sender (4.2) starts later, once a recipient is taken: a refused client has none.
- **At `RCPT`, a direct peer only:**
  - The reply to that recipient waits until every list with a code of the class `High` that is in use has answered, 2 s at most, once for each client of a session. With no such list in use nothing waits.
  - Listed: `550 5.7.1`, with the name of the list and the address of its removal page, for this recipient and the next ones. It takes no place in the class of the transaction.
  - No answer in time: the recipient is taken. An answer that comes later raises `HardSignal::HighConfidenceListing` at the end of `DATA`, with the same reply.
  - `postmaster` and `abuse` are never refused and never wait. A listing sends their mail to Junk, as every withheld hard signal does.
  - No account is asked: hard signals pass over the protection of 4.3.
- **Behind a Trusted relay** nothing is refused at `RCPT`: the end of `DATA` decides, as for the other hard signals.
- **Log.** One row for each transaction with such refusals, written when it ends, however it ends, with all its refused recipients. They count towards `SMTP_RECIPIENTS_REFUSED_MAX`, and the row towards the hourly budgets of 4.1. The session does not wait for the row; a stop of the server does.
- **Reverse DNS:** confirmed when one of the first 4 names has the address of the client among its own, absent, unconfirmed, or unavailable. 3 s in all. `Bogus` and silence are unavailable, never absent.
- **Domains.** At the end of `DATA` one call asks about the domain of the sender and that of `spam::author`, while the answers about the address are waited for. The layer has an inner deadline of 4 s and keeps what it has by then.
- **Only `Opinion::against`** gives points.
- **Waiting never fills the server.**
  - Once half of the places of port 25 are taken, neither the greeting nor `RCPT` waits. What was not waited for is judged at the end of `DATA`, as a late answer is. Each wait left out is counted.
  - A list that left 3 questions in a row without an answer for 2 s is not waited for, until it answers one within that time. It is asked about each client all the same, and that is what brings it back: no timer does.
- **Early talk.** The greeting of a direct peer whose address is public waits 1 s: nothing is judged of another one. Bytes that come before it are kept, answered after it in order, and noted. Nobody is refused for it.
- **Suspicious** is a client with no reverse name, an unconfirmed or a dynamic one, a low-confidence listing, or early talk. An unavailable name is suspicious only when the author is known not to be aligned: then the DNS works, and the silence is that of the client.
- **Greylisting** defers a suspicious client (`451 4.7.1`), unless:
  - its reverse name is confirmed and the author is aligned, whatever else is known and whatever the message says;
  - an account protects the message, or its class refuses nothing (4.1);
  - it came through a Trusted relay, which comes back whoever wrote the message;
  - the client is patient, or one recipient of the message has waited: at least 4 minutes since its first attempt.
- **Key of an attempt:** client, sender, recipient. The client is its network (`source_network`), or, when its name is confirmed and not dynamic, that name without its first label, if two or more are left. A message notes 8 recipients at most. A new attempt never restarts the wait.
- **Patient.** A client whose message is stored after a wait is not asked to wait again for 30 days after its last message. It is known by its address (`link`), or by the same name as above.
- **Table `spam_greylist`** (journal, `global.db`, owner `spam`): a key of 16 bytes, a key of the network, times. Keys are HMACs under a `MacLabel` of their own: no address is in it, and nothing searches it by one. After a rotation of the server DEK a sender may wait once more.
- **Bounds.** 50,000 attempts and 50,000 patient clients, each kind with its own room, in 256 equal parts by the first byte of the key: a write counts one part, and a flood does not have each count the table. An attempt is kept 2 days. A network (/24, or /48 for IPv6) has 100 attempts. Past that share, once the oldest of them is 4 minutes old, or when its part is full, a new message is not deferred, and a metric counts it: an attempt that waits never makes room for another. The patient client of a part seen longest ago leaves first. The daily prune works in slices.
- **Judging changes nothing.** The layer only reads the table. Whoever answers the sender writes: attempts with a deferral, patience with a stored message.
- A table that cannot be read defers nobody.
- Every limit is in `types::limits`. No address, name or domain in a log, a metric or a `Debug` form.

**Never:**
- A lookup outside of `dns`; a refusal for a missing name, for early talk or for a low-confidence listing; a list of providers; a public suffix list; a new dependency; a setting nobody needs.

## Points

| Signal | Points | Reason |
|---|---|---|
| `no-reverse-name` | 2 | large receivers refuse such clients; small hosts forget it |
| `reverse-name-unconfirmed` | 1.5 | often a mistake of the provider |
| `dynamic-name` | 1 | a guess, and the default name of many rented hosts; adds to the one above |
| `talks-early` | 2 | no server does it, some old devices do |
| `address-listed` | 1.5, +0.75 for each other list, 3 at most | shared senders are listed often |
| `domain-listed` | 3, +0.75 for each other list, 4.5 at most | few mistakes, but hacked domains are listed too |
| `many-recipients` | 0.5 from 10, 1 from 30 | a club writes to 15 people |

Three tests: an honest small server with an unconfirmed default name, no SPF, DKIM or DMARC, and one listing stays under the Junk threshold; all of these together stay under the refusal one; a table of the default names large hosting providers give, on documentation addresses, shows what each gets in all.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Client on ZEN | `RCPT` of 3 users | 3 times `550 5.7.1` naming it, one row | N/A |
| The same, 1,000 recipients | one session | closed at the limit of refused recipients, one row | N/A |
| The same, then `abuse@` | one transaction | `550`, then `250`; Junk | N/A |
| Organization without a key | listed by SpamCop alone | no wait at `RCPT`, 1.5 points | N/A |
| ZEN answers after 3 s | listed | `250` at `RCPT`, `550` after `DATA` | N/A |
| ZEN silent, 200 sessions one after another | any | the first 3 wait 2 s at `RCPT`, no later one | counted |
| ZEN answers again | the next client | the one after it waits for ZEN, and is refused if listed | N/A |
| Half of the places taken | listed client that talks early | greeted at once, no wait at `RCPT`; `550` after `DATA` at the latest | counted |
| Sign-up code, first contact | confirmed name, aligned, on SpamCop | Inbox at once | N/A |
| Unconfirmed name, aligned | first attempt | `451`; taken after 4 minutes | N/A |
| Retry from another network, confirmed name | not aligned, listed | taken: same name above the host | N/A |
| DNS of this host dead | any | no point, no deferral, no refusal | layers say it |
| Client whose reverse zone is silent | author not aligned | `451` | N/A |
| Room of the table, or share of the network with an attempt of 4 minutes, is full | new suspicious sender | judged, not deferred | counted |
| Shadow source (4.15) | suspicious, new | points; a fact says it would have waited | N/A |

</frozen-after-approval>

## Spec Change Log

After an independent review of 2026-12-25:

- **Attempts of a network.** The approved text let the oldest attempt of a network go past its share. That one is the closest to being taken: a queue of 101 messages tried again in the same order never got one through, and a neighbour that sends 13 messages for 8 recipients between two tries starved an honest sender for ever. Now nothing that waits is forgotten for another one, and a new message past the share does not wait. A network that fills its share is judged by the other layers alone, for 2 days at most after its last attempt.
- **Checks of one client.** They ended with the transaction, so a session of 49 messages made as many rounds of lookups. They now serve the session, for an hour at most.

After a second one, the same day:

- **The clock of the prune.** The prune went by the mark of the store, and the rows by the clock. After a clock that jumped by more than an hour, as that of a host that was suspended does, the mark stayed behind until a restart, and each new attempt was deleted as one from the future: its sender waited for ever. Rows are old by the earlier of both now, and ahead by the later. Every other table is pruned by the earlier too: after a mark that ran ahead, alerts, inbound records, refusals and changes went before their time. The mark follows a clock that kept its new time for an hour, by a day each hour: nothing old was deleted before the restart. The daily pass over the accounts goes by the monotonic clock.
- **The share lets nobody through at once.** A thousand messages of one address had nine hundred taken without a wait. Past the share a message is taken only once the oldest attempt of the network could be: an honest queue still goes through at its second try.
- **What had no answer** is asked again at the next message of the session, the rest is not. A silence about the entry no list may hold is remembered for a second, not ten: it freed a listed client for the whole session.
- **Turns.** The clients of one network have 4 of the 32 turns for names, and IPv4 and IPv6 share the 32 of each list, which had 32 each.
- **An alert that came and went** 360 times an hour, for a list that passes its test and then holds what none may hold. When that comes again within the hour, the list is out of use until its next regular test.

## Code Map

- `crates/smtp/src/session.rs:495` `rcpt`, which cannot wait; `connection.rs:236` `converse`: the greeting, and `has_to_wait`; `server.rs` `Site`, `Outcome::Rejected`; `reply.rs:87` texts
- `crates/spam/src/authentication/sender.rs` `SenderChecks`, the model for a check that starts at `RCPT`; `mail.rs` `Session`
- `crates/spam/src/reputation.rs` `ask`, which answers when all services did
- `crates/tabellarius/src/inbound.rs` `Deliveries::store`, `UnderWay`; `spam.rs` `server_layers`, `RejectionLog`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types`, `crates/crypto`, `crates/store` -- limits, label, key
- [x] `crates/spam` -- the check of a client, with the `High` answers told as soon as they are known; dynamic names; both layers; the table, its bounds, prune and lifecycle entry
- [x] `crates/smtp` -- early talk, the wait at `RCPT`, the refusal, its end of transaction
- [x] `crates/delivery`, `crates/tabellarius` -- what a deferral and a stored message note; row at `RCPT`; layers in service; metrics of the greylist and of the refused recipients
- [x] tests over real sockets with a nameserver of the test: each row of the matrix, and each lookup found in `reputation_answers`
- [x] `tests/e2e` -- a peer in an isolated IPv6 range that `is_public` takes: sign-up code at once, deferral, refusal
- [x] `scripts/check.sh` `throughput`, `burst` -- see Measurements
- [x] `docs/operations` (points, greylisting, no refusal without a Spamhaus key), `docs/testing.md`, spine AD-4, epics 4.7 and 4.15, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a name of the test table, when it is read, then no name of a mail provider there is dynamic and every access-line name is
- Given a transaction that ends by `QUIT`, `RSET`, a lost peer or a stop, when a recipient was refused for a list, then its row is there
- Given 200,000 new attempts from 5,000 networks, then the table keeps its bounds, and a sender that waited before is taken
- Given the bytes of `global.db` after a deferral, then no address, domain or client of it is there

## Measurements

- `throughput`: answers after 20 ms, then a nameserver that never answers. 10 messages a second without queue growth in both.
- `burst`: once more with a silent nameserver, under the ceiling of NFR-2.
- Decision time and disk size with a full table.

## Design Notes

**The rule in the place of "a verification code".** Guessing from the text would fail in some language and give spam a password. Well-run senders have a confirmed name and an aligned author for every message. Spammers with a proper server pass too: they retry, so greylisting never stopped them.

**Large senders** retry from other networks. The rule above exempts them; the rest (forwarded mail, a listed address) is known by its name.

**4 minutes, not 5.** Postfix first retries after 5 minutes: with the same wait, a second of difference costs a whole round.

**Full table.** Forgetting attempts under a flood would defer honest mail for ever. Taking it costs the weakest layer while the flood lasts, and up to 2 days after.

**A clock that was ahead** leaves dates later than now. A row counts only when it is not more than 4 minutes ahead, the time messages judged together may differ by. The prune takes the others, when they are ahead of the mark of the store too.

**A list that lists everything** is found every hour by its test, and a refusal is for good. So an address is refused only when the list says at the same time, 10 s at most before (1 s for a silence), that it does not hold the entry no list may hold (RFC 5782). One that holds it is out of use at once, with its alert.

**Many clients at once.** 32 clients are asked about at once in each list, and one that finds no turn waits for it as long as its session lasts: an answer that is late for `RCPT` is there at the end of `DATA`. The names of a client have turns of their own, 4 at most for one network, whose reverse zone may be silent on purpose.

**Memory.** The lookups about one client hold some 200 KB while they are under way, which the reserve of a session has no room for. The turns bound them: `CLIENT_CHECKS_BYTES` has 7 MiB for all, taken from `INBOUND_RECORDINGS_BYTES` (6 MiB), which kept more than its test measures, and from the share of caches that do not exist yet. One that waits for its turns is counted in the session.

**Several reverse names.** The first in the alphabet that leads back stands for the client, so that its next try is known. Those before it have half a second once another one leads back.

**Dynamic names.** The name has, before its last two labels, a word of access lines (`dyn`, `dhcp`, `dsl`, `pool` and the like, one constant), or three octets of the address in a row, either way round, or all of it in hexadecimal. A word such as `static`, `mail` or `smtp` there cancels it. A wrong yes costs an honest server 1 point, and one wait if its author is not aligned; a wrong no costs a spammer nothing.

**Early talk** is not seen today: the greeting is written before the first read. Postfix postscreen waits 6 s, 2 s under stress, and remembers for a day who passed. Programs that never wait talk at once, so 1 s finds those without a table. Each connection pays 1 s and holds a place.

**Criteria read otherwise than written:**
- *One call.* The address is asked about at `RCPT`, the domains once the author is read. The calls never add up: the first is over, or runs beside the second.
- *Triplet by /24 and /64.* A confirmed name stands in the place of the network, and a passed triplet becomes a patient client: asking again would only delay (RFC 6647).
- *5 minutes; 30 days.* 4 minutes. 30 days for patient clients; 2 days for an attempt nobody came back for.
- *Suspicious.* Early talk joins the signs of FR-30.
- *Trusted relay.* Points use the original client. No wait: the relay retries for a spammer too.
- *Log entry.* One for each transaction.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `memory`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
