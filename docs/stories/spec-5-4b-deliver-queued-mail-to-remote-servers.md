---
title: 'Story 5.4b: Deliver queued mail to remote servers with retries'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/docs/stories/spec-5-4a-keep-outbound-off-until-the-preflight-passed.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Mail waits durably in the queue (5.2) and nothing takes it to its recipients.

**Approach:** `smtp` gets a client and the outbound worker. The criteria of story 5.4 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Claim.** The unit is that of 5.2: one message with its due recipients of one domain, one transaction as a rule. Nothing is claimed while the gate of 5.4a is off; entries expire all the same.
- **Concurrency**, in `types::limits`: 32 transactions, 4 for a domain, 8 connections to an MX host. A claim that finds its host full is dropped, no try counted. A domain where no address took a connection is skipped for 5 minutes. A slow domain never holds the others up.
- **Where to.** MX by preference, equal ones shuffled; without MX, the addresses of the domain. IPv6 first when 5.4a allows it, bound to its address. At most 10 addresses and 2 servers that took a session in one attempt; an MX host left without a connection counts as neither. Addresses that `reach::unreachable` names are never dialed. The route keeps whether the MX answer, or the proven absence of one, was `Secure`.
- **Ourselves.** An MX is this server when it has the mail host's name, leads to an address of this host, or greets with our name. It and those of equal or worse preference are dropped (RFC 5321, 5.1). But when the domain is hosted since the submission, this server is dialed as any other: its port 25 takes the mail, and that is no loop.
- **Session.** `EHLO` with the mail host. A 5xx gets one `HELO`: no extension, no TLS. `STARTTLS` whenever offered, any certificate accepted, and the signature of the handshake not checked either: rustls refuses an RSA key of 1024 bits, which would push the mail to plaintext and protect nobody. Bytes received before the handshake close the connection; then `EHLO` again. `PIPELINING` for `MAIL` and `RCPT`, never `DATA`. `SIZE` and the DSN parameters go to who offers them. No `BDAT`.
- **Transport.** One function decides, before dialing, what one MX requires: whether plaintext is allowed, how the certificate is checked. A message with a TLS requirement never goes in plaintext.
- **Replies.** Before `MAIL`: any failure or refusal, 5xx included, is temporary, and the next address is tried. `MAIL`, `DATA`, end of message: the reply counts for all recipients left. `RCPT`: for its recipient. 4xx: the next server, then deferred. 5xx: `bounced_sync`, final. 452 or 552 to a `RCPT` after an accepted one: the rest in another transaction at once. 421, a malformed reply, a lost connection: temporary, connection closed.
- **Lost answer.** After the end of the message was sent, no other server is tried in that attempt.
- **Extensions missing.** 8-bit content without `8BITMIME` or an address or header that needs `SMTPUTF8`: the next server; if none offers it, permanent (5.6.3, 5.6.7). A Unicode domain goes in ASCII form. Nothing is converted.
- **Commit first.** The results of a transaction are one call of `finish`, thus one commit, made before the connection does anything else; the other recipients of the claim stay claimed. If it fails, the result is kept and written again; the message is not sent again by this process.
- **Reuse.** A connection is reused for the same MX host, address and transport decision, up to 100 messages, idle for 10 seconds at most.
- **Release.** One function reads the body, checks it whole, and makes the outgoing messages of a claim, each with its return path, recipients and bytes: here one, the `Received` lines of the envelope above the text. Long ones wait in a file of the spool, in a share that leaves inbound its own.
- **Time.** 30 s to connect; then the minimums of RFC 5321, 4.5.3.2; 1 hour for a transaction.
- **Stop.** No claim, idle connections `QUIT`, transactions go on until the reserve of the store. One cut then is closed without its end of message and counts no try.
- **Failures.** A panic ends its transaction alone, is counted, and defers it.
- **Attempts.** A new journal table of `queue`, one row for each `DeliveryId`, try, and number within the try, since a try may go to several addresses. It has the time and a `detail` that begins with its version: here what the story asks for; 5.6b, 5.7b and 5.8 extend it. It is written after the results, and a kill may lose it. It lives as long as its record: the maintenance prunes the rows whose record is gone.
- **Events.** The event of a result names its try and has the basic code, the enhanced one, the command they answer and the text, cut and cleaned; or a cause of our own, from a closed enum of `queue` (no MX, only ourselves, message too large, extension missing), which later stories extend.
- **Logs.** A line has the entry, the outcome and the code; no address, recipient domain or reply.

**Never:**
- Signatures (5.5), policies (5.6b, 5.7), group lists, plaintext after a failed handshake or the 7-day memory (5.8), tokens (5.9), reports to senders (8). No empty trait, variant or column for them.
- A smart host, `AUTH`, another port, a setting for a number above.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Three recipients | 250, 450, 550 to `RCPT` | delivered, deferred, bounced; body sent once | N/A |
| Null MX | `MX 0 .` | nothing dialed | permanent, 5.1.10 |
| Domain absent | NXDOMAIN, or neither MX nor address | nothing dialed | permanent, 5.1.2 |
| DNS | `Bogus` or `Unavailable` | nothing dialed | deferred |
| MX all private | `127.0.0.1`, `10.0.0.5` | nothing dialed | permanent, 5.4.4 |
| Only ourselves left | domain not hosted here | nothing sent | permanent, 5.4.6 |
| 502 to `EHLO` | 7-bit message | sent after `HELO`, downgrade recorded | N/A |
| TLS 1.0 only | `STARTTLS` offered | no plaintext | TLS failure, with the versions we offered; deferred |
| Greeting 554 | second MX answers | delivered there, two rows of one try | N/A |
| Message above `SIZE` | | not sent | permanent, 5.3.4 |
| Connection lost | in the body, or before the last reply | deferred | counted |
| Kill | after the peer's 250, before the commit | sent again: at least once | N/A |
| Expiry | temporary answers for 5 days | `expired`; the event before has the last answer | N/A |

</frozen-after-approval>

## Code Map

- `third_party/smtp-proto-tab/src/response/parser.rs` `ResponseReceiver`, `EhloResponse`; `fuzz/fuzz_targets/smtp_replies.rs`, the model of a target cut into reads
- `crates/smtp/src/` the server; `tests/memory.rs`, `tests/support`
- `crates/tls/src/client.rs` `ClientTls::connect`, used by `acme`; `verifier.rs`
- `crates/dns/src/{service,answer}.rs`; `crates/types/src/{reach,egress,limits}.rs`
- `crates/store/src/spool.rs` `keep_in_a_file`; `crates/queue/src/inbound.rs` `read_body`: an error may come after the first bytes
- `crates/delivery/src/{tasks,gauge,tries}.rs` patterns of tasks that outlive `job`, gauge and pauses
- `crates/tabellarius/src/supervisor.rs` `drain`: a `job` is dropped at a stop, so the worker ends through a `finish` of its own; `metrics.rs`; `process_tests/{clock,inbound/relayed}.rs`
- `tests/e2e/{compose.yaml,peer-mta/Dockerfile,dns/test.zone}`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits; `MEMORY_BUDGET` line for idle connections and the pauses of domains, a measured bound for transactions under way; `Egress` entry `mail-delivery`
- [x] `crates/queue` -- the journal table of attempts, its lifecycle entry and its pruning; our own causes; counts for the gauges, waiting and due, without reading every row
- [x] `crates/tls` -- how the certificate is checked becomes an argument: by authorities, or not at all, signature of the handshake included; version and group of a session
- [x] `crates/smtp` -- client session over any stream; route; transport decision; release; worker
- [x] `crates/tabellarius` -- wiring, drain, metrics: queue sizes, recipients by outcome, attempts by transport, failures by kind, open connections
- [x] tests -- each row of the matrix against scripted peers; each command answered by 4xx, 5xx, 421, garbage, silence and a close; fairness; reuse never across transport decisions; panic; failed commit after 250; memory
- [x] `fuzz` -- target `smtp_client`: any bytes of a peer, cut anywhere
- [x] `tests/e2e` -- a network of documentation addresses with the peer MTA; `run.sh mail`: TLS and plaintext delivery, a refused and a deferred recipient, a kill during deliveries
- [x] spine AD-13 and AD-30, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a kill at any point of deliveries, when the server restarts, then each recipient reaches a final state, and one whose result was committed is not sent to again
- Given 1,000 entries for a domain that never answers, when a message for another is queued, then it leaves at once
- Given the logs and metrics of the e2e run, when searched for the recipients, then none is found

## Implementation Notes

**Choices**

- `smtp::outbound` has a file for each part: `route` (the servers and their addresses), `transport` (the one decision), `session` (the dialogue over any stream), `release` (what leaves of a claim), `connections` (places, idle connections, domains that wait for a place), `attempt` (one claim) and `mod` (the worker). The network is a trait, so the tests have a DNS and servers of their own; `Internet` is the real one.
- A domain that found a server full waits until a place of that server is given back, and only as many domains are called as there are places. Thousands of domains behind one provider would otherwise claim their mail to find it full again.
- Commands go in parts of 16 KiB, each followed by its replies. All at once, a server that cannot get rid of its replies and this one wait for each other.
- A connection that ended while it waited is no try: the message goes over a new one, to the same address first.
- A name in a greeting or an `EHLO` reply ends a message only when the message may go in plaintext: otherwise whoever stands between could end it. Our name or an address of this host in the DNS still does.
- An attempt that dialed nothing says nothing of the servers: a DNS that does not answer leaves no domain alone for a while, and each message has its own retry.
- A message is refused for good only when each server of the domain is known, and was asked or cannot be. A server asked over one address family counts as asked.
- A text with a CR or an LF alone is refused for good (`OwnCause::LineEnds`).
- The server is its own host when an address of the MX can be bound here. Where the host lets any address be bound, only the name and the greeting tell.
- The results of a transaction are committed before the next one on the same connection, `RSET` included. A commit that fails ends the connection and is made again, at growing pauses.
- The rows of the attempts go to the journal of the store, which commits them within a second or so. `AttemptSweep` deletes those whose record is gone, a part of the table at each round of the maintenance.
- Our own causes are more than the four of the spec, since the matrix needs them apart: `OwnCause` has them.
- One attempt looks at the addresses of 16 servers of a domain at most, those of the best preference first: who has the domain chooses how many it names.

**Memory**

- An attempt in the worst case holds 289 kB, its commit included: 100 recipients with the longest addresses and `ORCPT`, put off by one server with replies of the longest length, then each refused by another one in its own words. When the second server takes them all it is 224 kB. All the attempts wait for the same commit in the measure. `OUTBOUND_TRANSACTION_BYTES` reserves 360 KiB, a quarter more, and each has 32 KiB of the spool.
- A reply is held once, however many recipients it is for (`Arc<Reply>` in `queue`, stored as before), and the message borrows its envelope from the claim.
- The rows of the attempts take 512 KiB at most while they wait for the journal (`OUTBOUND_ATTEMPT_ROWS_BYTES`). An attempt that finds no room has the journal written and keeps its place, for a minute at most; its rows are then given up, with an error in the log.
- The largest value of `smtp.inbound.max_message_size` goes from 140 to 128 MB, decided for this story and 5.3 together. The default stays 50 MB.

**Limits**

- Nothing queues mail for another server before submission (5.3), so the tests put it in the queue themselves, the end-to-end one included.
- Anybody between the two servers can take the offer of TLS away or show a certificate of their own, until 5.6b and 5.7b.
- A switch that is turned off stops the next claims: an attempt under way ends.

## Spec Change Log

## Review Triage Log

2027-01-01, two independent reviews (R: reliability, S: security). All are fixed, each with a test. E is what the first end-to-end run showed.

| # | Finding | What is done |
|---|---|---|
| R1 | A refusal of `MAIL` was forgotten when the connection ended after it | The refusal holds for every recipient, the connection is broken |
| R2 | A recipient put off at `RCPT` had no other server once another one was accepted | It goes to the next server; only what fails after `RCPT` ends the attempt for it |
| R3 | Many domains that wait for one server stopped all the others | Past the limit a domain is left alone for a while, and nothing stops |
| R4, S1 | The id of a reply was not bounded, and the measure missed the commit | Cut where it is read, asserted by the fuzz target; replies are shared, rows have a room of their own, and the measure holds the commit up |
| R5 | A server with an underscore in its name had no mail, and records that cannot be read ended the message | `DomainName::parse_exchanger`; unreadable records defer |
| R6 | The kill loop did not see a second copy made after the commit | After each kill it reads what is delivered, and none of that may come again |
| R7 | The end of an attempt was final with servers that were not asked, or addresses not known | See the choices. The DNS says which addresses it has and whether it said all of them (`HostAddresses`) |
| R8 | An expiry was counted and logged as a delay, or not at all | Counted and logged as `expired`, those the maintenance ends included |
| R9 | A session over a connection that was there was not counted | Counted at the first transaction of each connection |
| R10 | An attempt that dialed nothing ended the pause of its domain | It leaves the pause as it is |
| R11 | No test had a stop wait for a last reply | One has: one try, delivered |
| S2 | After a failed handshake another server could have the message in plaintext | None can, for the rest of the attempt |
| S3 | `unreachable` let ranges through that `is_public` refuses | One list; `is_public` adds the documentation ranges alone |
| S4 | A quoted local part could end early | A quote that is not escaped, or a last backslash alone, is refused |
| S5 | A text with a CR or an LF alone left | See the choices |
| S6 | A name in a greeting ended a message that requires TLS | See the choices |
| E1 | End-to-end run: after a restart the mail of each domain stood still for five minutes. The worker asked the DNS before the resolver had read its nameservers, which put the messages off and the domain with them | The worker claims nothing before the first check of the DNS ended (`Network::ready`), as the reputation services do |
| S7 | No test had a good certificate of an authority, nor one for another name | Both are there, for TLS 1.2 and 1.3 |

## Design Notes

**Of 5.2** it uses `claim` with its `skip`, `finish`, `next_due`, `queued` and `read_outbound_body`; expiry runs in the maintenance. It relies on this: `finish` takes the results of some recipients of a claim; a dropped claim counts no try; the same results given again change nothing; the envelope has the DSN parameters, the TLS requirement, `SMTPUTF8` and whether the text has 8-bit bytes. 100 recipients write 100 rows for each address: from 5.9b on each has a transaction of its own anyway, and one key serves every reader.

**Seams.** The release function gets the return path and one message for each recipient from 5.9b, the List headers from 5.12, and the signatures of 5.5b, always last. 5.6b and 5.7b add results to the transport decision and ways to check a certificate, and record the policy used. 5.8 acts where a TLS failure is classified, and reads whether plaintext is allowed; its retries count as the same address and the same server.

**At least once.** SMTP cannot close the window between the peer's 250 and our commit (RFC 1047). The commit comes first to keep it short; the `Message-ID` is the same on both copies.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh mail`, `smoke` -- expected: exit 0
