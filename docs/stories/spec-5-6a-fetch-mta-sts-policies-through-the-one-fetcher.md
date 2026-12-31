---
title: 'Story 5.6a: Fetch MTA-STS policies through the one fetcher'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** To honor the MTA-STS policy of a receiver, the server has to fetch a URL that a stranger's DNS chooses, and nothing in it can do that safely.

**Approach:** `crates/fetch` brings the one client of URLs from outside (AD-14, NFR-19) and, on top, finds, reads, keeps and applies policies (RFC 8461). Story 5.6b makes the outbound worker enforce them.

## Boundaries & Constraints

**Always:**
- **Where to.** `https`, port 443, a host that `DomainName` accepts, no user.
- **Addresses.** Resolved by `dns` once for each hop. Every address is checked, and one refused refuses the hop. Refused: what `reach::is_public` does not accept, IPv4-mapped, the ranges that carry an IPv4 address (6to4, and 2001::/23 with Teredo), and metadata services on public addresses (168.63.129.16). Only the check makes the type that the connection takes, so no name is resolved again.
- **Redirects.** Each request says whether they are refused or followed. Followed: a bounded number, each hop checked as the first; `Location` is an absolute URL or a path starting with one `/`. For a policy RFC 8461 forbids them: any 3xx is a failure.
- **Limits**, in `types::limits`: 60 s from the first lookup to the last byte, all hops together; 64 KiB of body, 16 KiB of header, 5 s to connect to one address.
- **Request.** GET, no cookie, no `Referer`, no proxy of the environment, `User-Agent: Tabellarius` without a version. TLS through `ClientTls`, with the trust anchors of the system.
- **Record.** `_mta-sts.<domain>`, never of the parent. Records that do not begin with `v=STSv1;` are dropped; exactly one valid one must be left.
- **Policy.** Status 200 and `text/plain`; CRLF or LF; unknown fields ignored; the first of a repeated field counts, except `mx`; at least one `mx` unless the mode is `none`. A `max_age` above the maximum is the maximum. One invalid `mx` makes the policy invalid.
- **Match.** `*.` stands for exactly one leftmost label. The decision for an MX is one of: no policy in force; it matches; it does not, and is refused (`enforce`); it does not, and is only reported (`testing`).
- **Kept policies.** `fetch` owns no table: it reads and writes through a trait of its own. A kept policy has its id, its parts and the time of its fetch, and is in force for `max_age` from then, and 5 minutes at least. On use, it is fetched again when the id of the record changed, when it expired, and when it is a day old.
- **A failed refresh never weakens.** No record, `Bogus`, `Unavailable`, a failed fetch or an invalid policy leave a policy in force until it expires. Only a policy fetched and valid replaces it, `none` included. An expired one is never applied.
- **Failures.** The same domain and id are not asked again for 5 minutes (in memory, bounded). The answer has the failure beside the policy, told apart as TLS-RPT does: fetch, certificate, invalid policy.
- A kept policy that cannot be read is an error, never "no policy"; one that cannot be written is applied, and the failure told.
- Lookups of one domain at the same time make one fetch.

**Never:**
- The worker, the table, the attempt data, the e2e zone, an alert: story 5.6b.
- A new external dependency; a second reader of the format.
- A feature, setting or variable that lets a private address through; the allow-list of webhooks comes with them.
- A fetch in the background for a domain nobody writes to: it would disclose more.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First use | valid record and policy | fetched, kept, applied | N/A |
| Same id | in force, fetched today | no fetch | N/A |
| New id | in force | fetched, replaces | a failure keeps the old one |
| Nothing kept | no record, or the fetch fails | no policy | failure told if there was a record |
| Expired | the fetch fails | no policy | failure told |
| `max_age` 0 | same id, within 5 minutes | applied, no second fetch | N/A |
| Clock went back | fetched in the future | in force, due for a refresh | N/A |
| Rebinding | public at the first lookup, private at the next | the checked address is dialed, without another lookup | a redirect to the same host is refused |
| Mixed answer | one public and one private address | nothing is dialed | refused address |
| Redirect | to a metadata name, an IP literal, `http`, another port, `//host` | refused | names the reason |
| Too much | body or header too long, too slow, too many redirects | cut at the limit | names the limit |
| MX `a.b.example.org` | `mx: *.example.org` | does not match | N/A |

</frozen-after-approval>

## Code Map

- `crates/acme/src/client.rs` -- the model: `addresses_of`, `connect`, `exchange`, `collect`; `settings.rs` `host_of`; `tests/ca.rs` a local TLS server
- `crates/tls/src/client.rs` -- `ClientTls::connect`, `TrustAnchors`
- `crates/dns/src/{answer,service}.rs` -- `Answer`, `Dns::lookup`
- `crates/types/src/{reach,egress,limits}.rs` -- `is_public`, whose meaning `spam` relies on: leave it; `Egress::OTHERS`; `MTA_STS_MAX_AGE_MAX`
- `crates/directory/src/mta_sts.rs`, `crates/http/src/mta_sts.rs` -- the mode, and the policy the server publishes
- `crates/tabellarius/tests/workspace_policy.rs` -- `every_crate_that_contacts_the_outside_is_in_the_egress_registry`; `clippy.toml` bans the HTTP clients already
- `fuzz/tests/seeds.rs` `derived_seeds`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- `MtaStsMode` and the names of the record and the path move here, used by `directory`, `http`, `admin` and `fetch`; limits; `Egress` entry `mta-sts-policy`: the web host `mta-sts.` of a domain mail goes to learns that this server has mail for it
- [x] `crates/tls` -- `ConnectError` tells a refused certificate from another failed handshake
- [x] `crates/dns`, `crates/acme` -- `addresses_of` and `LookupError` move to `dns`, for both clients
- [x] `crates/fetch` -- the crate, along its row of `layers.toml`: address check, client, record and policy, decision, kept policies
- [x] `Cargo.toml` -- member dependency, `overflow-checks` for `tabellarius-fetch`
- [x] tests in `crates/fetch` -- each row of the matrix, on a `ManualClock`, with kept policies in memory
- [x] `crates/tabellarius` tests -- the document `http` serves, for each mode, is read by `fetch` as the policy it was made from
- [x] `fuzz` -- target `mta_sts`: record and policy; what is read, written and read again is the same; seeds derived from the code; row in `docs/testing.md`
- [x] spine AD-14, `docs/security/threat-model.md`, `CHANGELOG.md` -- the rules above; the reason of the `expect` in `acme`, no longer the only HTTP client

**Acceptance Criteria:**
- Given each kind of refused address, when a name leads there directly or by a redirect, then no connection is attempted
- Given a policy in force, when each kind of failure hits its refresh in turn, then it is applied until the second it expires and not after
- Given `Cargo.lock`, when compared with the baseline, then `tabellarius-fetch` is the only package added

## Implementation Notes

**Choices**
- `Policies::of` gives `Found`: the policy in force, the failure, and why a policy just fetched is not kept. `KeptPolicy` is what 5.6b stores: the id, the policy, whose text form is a document that reads back to it, and the time of the fetch.
- A failure is told only when the record names a policy. `Bogus`, `Unavailable` and no record leave what is in force and tell nothing.
- A redirect, any status but 200, a limit, a refused address and a failed connection are of the kind `Fetch`; a refused certificate is `Certificate`; another media type and a document that cannot be read are `InvalidPolicy`. The reason quotes what a stranger chose, so it is one line, cut at `MTA_STS_FAILURE_MAX_CHARS`.
- The addresses of a host are dialed from both families in turn, so a server that has only one reaches a host with many addresses of the other.
- A fault of this server is not remembered: repaired, it is over at once for every domain.
- The failures of 5 minutes are remembered on the monotonic clock, `MTA_STS_FAILURES_MAX` at most; past it the oldest goes.
- Two records that begin with `v=STSv1;` are none, even when one of them has no valid id.
- A line of a policy without a colon makes it invalid; an empty line is let pass. A final dot in an `mx` is accepted, as `DomainName` does. The number of `mx` has no limit but the 64 KiB of the body.

**Surprises**
- The memory budget was full: the remembered failures did not fit under the ceiling of NFR-2. They are 128 of 200 characters, and their share is taken from `MOKA_CACHES_BYTES`, as others were before. That of the requests under way is taken from `PROCESS_BASELINE_BYTES`: story 2.1 measured 2.0 MiB of its 8, and nobody since.
- hyper says that a header is too long only with its feature `server`, so `fetch` has it. It adds no package.
- What waits for its turn spends none of its 60 s: that others are slow says nothing of the domain, and it would be remembered as its failure for 5 minutes. Turns come in the order of the requests.
- The client has a third private seam beside the lookup and the dial: the file of trust anchors, which the tests set to their own authority.
- `layers.toml` counts dev-dependencies, and `fetch` may not depend on `crypto`: the feature `test-verifier` of `tls` gives its tests the keys of their servers.
- `http` needed `directory` only for the mode, and no longer depends on it.

**Limits**
- The trust anchors are read again once no request has them.
- A policy that cannot be written is fetched again by the next caller.
- A public address that leads inside by the routes of the host, or a NAT64 prefix of its own network, is not recognized (threat model).
- The first lookup of a domain whose record is hidden finds no policy, and nothing tells.

## Spec Change Log

Changes of the frozen part, approved after the review of 2026-12-31; its text above is left as it was.

- **Kept policies.** A policy is fetched again on use at the age of the smaller of `MTA_STS_REFRESH_INTERVAL` and half of its `max_age`, 5 minutes at least, and no longer when it is a day old or expired: with a `max_age` of a day both came at the same second.
- **Clock went back.** A policy fetched later than now is kept again as fetched now, record or not. It is still due at that lookup; should the fetch fail, the next one comes at the age above.
- **Failures.** A fourth kind, `Local`: this server has no certification authority to trust or no valid TLS policy. It is never reported to the domain, and without a policy in force the decision is `Unknown`, not `NoPolicy`. It is not remembered for 5 minutes.
- **Limits.** `FETCHES_AT_ONCE` requests, whose 60 s begin with their turn; `FETCH_ADDRESSES_MAX` addresses dialed for a host, of both families in turn, once all were checked; `FETCH_ANSWER_MAX_BYTES` for all the bytes of an answer.

## Review Triage Log

Independent review of 2026-12-31. All fixed.

| # | Finding | Fix | Test |
|---|---------|-----|------|
| 1 | High: a `max_age` of a day is due and expired at the same second, so one failed fetch ends the policy | refresh at half of its time at the latest | `a_policy_is_fetched_again_long_before_it_expires` |
| 2 | Requests at once had no bound and no line in the budget, and each read the trust anchors | turns, a budget line, anchors shared | `a_request_waits_for_its_turn_and_has_all_of_its_time_then`, `requests_under_way_share_the_trust_anchors` |
| 3 | A policy fetched while the clock was ahead lives until the clock is there again, and longer | kept again as fetched now | `a_policy_fetched_later_than_now_has_its_time_from_now_on` |
| 4 | A fault of this server was told as a failure of the domain | `FailureKind::Local`, `Decision::Unknown`; not remembered | `a_fault_of_this_server_is_not_one_of_the_domain` |
| 5 | Every address of a host was dialed | the first `FETCH_ADDRESSES_MAX`, of both families in turn | `only_the_first_addresses_of_a_host_are_dialed_and_all_are_checked`, `the_addresses_of_both_families_are_dialed_in_turn` |
| 6 | The reason of `HeaderTooLong` left out too many fields | reworded | `an_answer_is_cut_at_its_limits` |
| 7 | Heads of 1xx could repeat for the whole time | `FETCH_ANSWER_MAX_BYTES` on the stream | `an_answer_is_bounded_with_all_that_frames_it` |
| 8 | `MTA_STS_FAILURES_BYTES` counted too little for an entry | 256 bytes | none, an estimate |
| 9 | Two comments were wrong | corrected | none |
| 10 | A media type with parameters had no test | none needed | `the_media_type_may_have_parameters` |

## Design Notes

**Testing against a local server.** The lookup and the dial are two private fields of the client. The public constructor sets them to `dns` and `TcpSocket`; one under `#[cfg(test)]` sets them to a table of answers and to a dial that records the checked address and connects to a listener on loopback. The check stands between the two, the same in both: a test names a public address and never turns it off.

**No production caller yet.** Until 5.6b, tests and the fuzz target alone call the crate. Following redirects waits for a later use; story 5.6 asks for its vectors.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz` -- expected: exit 0
