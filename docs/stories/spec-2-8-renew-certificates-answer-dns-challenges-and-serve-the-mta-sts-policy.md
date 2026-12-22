---
title: 'Story 2.8: Renew certificates, answer DNS challenges and serve the MTA-STS policy'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: '429507b'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Certificates run out, since nothing reads their expiry. A name the CA cannot reach on port 443 or 80 gets none. No sending server can learn the MTA-STS policy of a Hosted domain.

**Approach:** `acme` renews ahead of expiry and raises alerts, answers DNS-01 with a record the Operator publishes, and `http` serves the policy of each Hosted domain on its `mta-sts.` name.

## Boundaries & Constraints

**Always:**
- **Renewal:** due when a third of the lifetime of the certificate remains, read from its own dates. It goes through the issuance job of 2.7: same backoff, one order at a time, no name lost, the next handshake uses it. A new name still goes before a renewal, and a renewal with little time left before another. A certificate that has expired counts as missing, and the listing says so.
- **One bad name never lets the others expire:** 2.7 holds a new certificate back rather than lose a name the CA refuses or the DNS does not answer about. For a renewal that ends when half of the time between its start and expiry is over: the certificate is then renewed without that name, which is logged and shown, and the old one keeps serving it until it expires. The mail host follows the same rule for the others' sake, last of all.
- **Dates:** taken from the certificate, never from the time of the order. A certificate received already expired, or not valid yet beyond a small clock difference, is refused.
- **Clock:** a host whose clock jumps forward does not order every certificate at once: the attempts committed by 2.7 and the backoff hold.
- **Expiry alert:** one alert per certificate that expires within 14 days without a successful renewal, naming it, its names and the last error. It clears at the renewal, and when the group is no more. A restart neither loses it nor raises it twice.
- **DNS-01 is a choice of the Operator, per name:** a setting lists the names; DNS-01 is used for those alone, never tried for another. The other names of the group keep their challenge, in the same order.
- **DNS-01 is manual:** `tabellarius admin certificates list` shows the TXT record to publish, whole, ready to paste. `acme` asks every authoritative server of the zone, each by itself and without the cache, and tells the CA only once all of them give the value. It waits for the person as long as the authorization of the CA lives; then a new value is asked, and the listing says that the record changed. A restart in between keeps the same order and the same value, so nobody publishes twice.
- **While a person is awaited, nothing else waits:** the other groups are ordered and renewed.
- **DNS-01 alert:** a renewal that needs the Operator raises its alert 30 days ahead of expiry, naming the record; one alert, cleared when the certificate is renewed.
- **MTA-STS policy:** `https://mta-sts.<domain>/.well-known/mta-sts.txt` answers RFC 8461 text: `version: STSv1`, `mode`, one `mx` line with the mail host, `max_age`. Lines end with CRLF. The mode is per Hosted domain, `testing` unless set, one of `none`, `testing`, `enforce`; `max_age` is a setting, one week by default, within the bounds of the RFC. The answer reads the values in use, without a restart; each change is audited.
- **Routing:** by the name of the TLS handshake, and the `Host` must agree with it (421 otherwise). Any other path of an `mta-sts.` name is a 404, and so is the policy path on a name that is not one. A domain that is removed answers no more.

**Never:** no provider API for DNS (`MVP-A+`), no TXT id record `_mta-sts` published or checked here (story 7), no TLSA, no redirect on the policy path, no secret in an alert (the TXT value is public, the key authorization is not), no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Renewal | a third of the lifetime remains | ordered, served at the next handshake, connections open go on | N/A |
| Renewal fails | CA down until 14 days are left | certificate in use stays; one alert with the last error | backoff |
| Renewal after the alert | success | alert cleared | N/A |
| Short-lived certificate | 6 days | renewed at 2 days left; the 14-day alert does not fire while renewals succeed | N/A |
| One name refused for good | a client host that moved away, the CA refuses it at each attempt | held back at first, then renewed without it before expiry; the name is shown with its reason | logged once |
| Expired | server stopped for months | ordered at once, listing says expired | N/A |
| DNS-01, first time | name in the setting | record shown; waits; completes once every authoritative server has it | N/A |
| DNS-01, one server late | one of two servers has the old zone | still waits, listing names the server | N/A |
| DNS-01, wrong value or two values | operator pasted the last one, or both | waits and says what it found; both values present is enough | N/A |
| DNS-01, authoritative server silent | no answer | not verified; retried; listing says so | bounded |
| DNS-01, CNAME delegation | `_acme-challenge` is an alias | followed, as RFC 8555 allows | N/A |
| DNS-01, authorization expired | nobody published for a week | new value shown, new alert text, no failed validation counted | N/A |
| Restart while waiting | kill | same value | N/A |
| Policy | GET, HEAD, other method, other path, query, other `Host` | 200; 200; 405; 404; 200; 421 | N/A |
| Mode changed | `testing` to `enforce` | next answer; audited, marked for `none` as weakening | N/A |

</frozen-after-approval>

## Code Map

- `crates/acme/src/{job,order,groups,retry,stored,ops}.rs` -- the issuance job of 2.7 and its committed attempts.
- `crates/tls/src/certificates.rs` -- `Certificate::from_chain`, where the dates can be read.
- `crates/dns` -- `Dns`; a question to one given authoritative server is new and belongs here (AD-29: the one resolver), with its bounds.
- `crates/alert`, `crates/types/src/alert.rs` -- `AlertKind`, `AlertKey`, `AlertSink`, raising and clearing.
- `crates/directory` -- Hosted domains, their rows and ops (2.4); the per-domain mode is a column of its own op, audited in the batch.
- `crates/http/src/web.rs`, `crates/tabellarius/src/listeners.rs` -- routing, the name of the handshake.
- `crates/admin/src/{certificates,domains}.rs`, `crates/tabellarius/src/{command_line,admin_client}.rs` -- listing, `admin domain set-mta-sts <domain> <mode>`.
- `tests/e2e/` -- `acme` command, `dns` zones (Knot, two authoritative servers can be run).

## Tasks & Acceptance

**Execution:**
- [x] `crates/tls`, `crates/acme` -- dates, renewal, expired certificates, listing.
- [x] `crates/types`, `crates/alert` -- the two alert kinds.
- [x] `crates/dns` -- the question to each authoritative server of a zone.
- [x] `crates/acme` -- DNS-01, its stored state, its setting.
- [x] `crates/directory`, `crates/admin`, CLI -- the MTA-STS mode of a domain.
- [x] `crates/http`, `crates/tabellarius` -- the policy, routing by the name of the handshake.
- [x] Tests -- one per matrix row; e2e `acme`: a renewal with a short lifetime from pebble, DNS-01 with a record the script publishes late on one server, the policy fetched and the mode changed.
- [x] `CHANGELOG.md`, `docs/testing.md`, `docs/security/`, the spine if it differs, the egress registry (the authoritative servers contacted).

**Acceptance Criteria:**
- Given a server left alone with a CA that works, when a year passes on the injected clock, then no name is ever served an expired certificate and no alert is raised.
- Given a renewal that waits for a person, when another certificate is due, then it is renewed.
- Given `sh scripts/check.sh`, `sh scripts/check.sh startup` and `sh tests/e2e/run.sh acme`, when they run, then they exit 0.

## Implementation Notes

**Renewal** (`crates/acme/src/renewal.rs`, `job.rs`)
- `Renewal::of` derives every moment from the dates of the certificate: due with a third of the lifetime left, without the names that keep it from succeeding at half of the time from then to the expiry, without the mail host at three quarters, the alert at 14 days or when it is due, whichever is later. A moment of the calendar tries a group once whatever its backoff, but not before a `Retry-After` is over.
- **Which name is refused** (`order.rs`, `names_of`): the names of the subproblems, else those of the order that stand as whole names in the text of the problem, which is all Boulder gives for a single one. When the text holds none, the attempt goes on with half of the names it may go without, then half of those left, for `ACME_SEARCH_ORDERS_MAX` orders at most, and the names left out are tried again later, each with that reason. The mail host is among them only once it may be given up. A verification that is too slow blames the names still pending, unless none was verified.
- A pass takes in turn an order whose records are published, a name without a certificate, then the renewal that expires first. One order at a time, as in 2.7.
- **A certificate that lost a name stays** in a table of its own, `acme_kept_certificates`, written in the batch that stores the new one. It serves the names the new one lacks until it expires. It is deleted with its key once another certificate has them or the server has them no more, never by its date alone. The listing shows the name as left out, with the moment it stops being served.
- **An expired certificate is not served**: `tls` holds the certificates of a name in the order of preference and looks at their dates at each handshake, so nothing depends on the job being idle. The group has none then, so its names are missing.
- **Clock.** A certificate that is due already when it comes says that the clock is ahead: it is renewed halfway to its expiry, not at once. One issued more than `CERTIFICATE_BACKDATED_MAX` ago by the clock is logged as a clock that may be ahead, and the other groups that look due or expired wait `ACME_RETRY_MIN` after it, one after the other. A start reads the same from the certificates stored. `Expired` counts for every group, since it is about the clock and not about a name.
- **A certificate that begins later** than the tolerance is stored, shown as such, and used from then on without another order; the one before it serves until then.

**DNS-01** (`dns01.rs`, `job/waiting.rs`, `crates/dns/src/authoritative.rs`)
- An order that waits is stored in `acme_orders` with its URL, its names and the values before the records are shown, and set aside. The nameservers are asked in tasks beside the job, at most `ACME_RECORD_CHECKS_MAX` at a time, every `ACME_RECORD_CHECK_INTERVAL` at first and every `ACME_RECORD_CHECK_INTERVAL_MAX` in the end, by the age of the order. The authority is asked every `ACME_ORDER_CHECK_INTERVAL` whether the order is still open; when it does not answer for one, it is not asked about the others before the wait it asks for, or `ACME_RETRY_MIN`, is over.
- An order whose certificate was requested, and did not come in time, still waits: it is taken up again with the key it was requested with, and its record stays the one shown. That key is in memory alone, so a stop at that moment needs another order, hence another record when the authority does not use its authorizations again. So does a name added to the group meanwhile.
- A name of the group that is not ready, when the renewal of a DNS-01 name begins, holds the order back for half of the 30 days: the person who publishes has the other 15.
- When it ends before its records are seen, another one follows, not sooner than `ACME_RETRY_MIN` after the one before, and the listing says that the records took the place of others. No attempt is counted as failed.
- `Dns::published_text` finds the nameservers of the zone through the nameservers of the host with caches of its own, then asks each address of each of them. An alias is followed once all of them have it. An empty answer counts from a server that answers for the zone with authority alone, which its SOA record says since `hickory-resolver` does not show the AA bit of an empty answer; a referral does not count. The value looked for is compared before the list is cut.
- A name of `acme.dns_names` needs neither an address nor a listener.
- The renewal begins 30 days ahead, or a third of the lifetime if that is longer, and at most two thirds of it, so that a short-lived certificate is not always due.

**Alerts** (`job/shown.rs`). At each pass the open alerts of the two kinds are compared with those that should be, so one that outlives a restart is neither lost nor doubled, and one about a group that is no more is cleared. The key of the expiry alert holds the expiry, that of the record alert the time of the order.
- The expiry alert is about the names a certificate alone serves, kept ones included. It opens once an attempt failed, or when none can be made, and stays open past the expiry until another certificate has them.
- The record alert lasts until the name is certified or removed. Once the order is over it says so, without the record.
- The text of an open alert follows, through the `RewordAlert` of story 2.5, and nothing is committed when it is the same.

**MTA-STS** (`crates/directory/src/mta_sts.rs`, `crates/http/src/{mta_sts,web}.rs`)
- `SecureWeb::after_handshake` gives each connection its router, bound to the name of its handshake. The host set, the mode and `max_age` are read at each request, so a change is in the next answer of an open connection, and a domain that is removed answers 421 there.
- To set the mode in force changes nothing and is not audited. The command says when the servers that hold an earlier policy look at the new one: nothing here publishes the TXT record `_mta-sts` whose `id` tells them.
- The order of the refusals: 400 without exactly one `Host`, 421 for another host, 404 for another name or path, 405 for another method.

**Asked by the orchestrator meanwhile.** `Issuance::run` meant to look every name up again when the host set changes, but `hosts.changed()` marks the value as seen, so a change that woke the job was not noticed. The branch now remembers it. The receiver of the settings has no such mistake: `follow` compares their values. Test: `in_use::a_change_of_the_hosts_looks_every_name_up_again`.

**Bounds** are in `crates/types/src/limits.rs`, among them what is told of a nameserver, so that a page of the listing always fits in what a command reads.

**Guards broken once**, each in a copy, to see a test fail: the third of the lifetime, the end of the hold-back, the later end for the mail host, a certificate due when it comes, the two refusals of dates, an expired certificate counted as missing, raising and clearing the alerts, the second seal of a kept certificate, every nameserver, the choice of DNS-01 and its lead, the names that do not wait for a record, the renewal that goes on without it, the wake-up by a change of the hosts, the alias every nameserver has; for the policy, the `Host`, the role and the method, and a name that is not of the server; for the mode, its mark in the audit log and the host set told only of its own changes. Two of them broke no test at first, the expired certificate and the name that is not of the server: their tests were completed. The corrections of the review were broken the same way, one by one, each by the change the finding names.

**After the review.** The test authority answers as Boulder does, which made the search for a refused name necessary, and a check that something does not happen waits for the job to say that it made a whole pass (`Site::settled`) instead of 100 ms.

**End-to-end.** The harness has a second instance of pebble whose certificates last two minutes, and a second Knot for the zone `late.test`. The record is published by a dynamic update sent from the script (`sut/publish.pl`, with the perl every Debian has), so nothing was added to an image.

## Spec Change Log

Nothing in the frozen block was changed. Where it left a choice, or could not be taken literally:

| Point | What was done, and why |
| --- | --- |
| "The mail host follows the same rule for the others' sake, last of all" | It is given up at three quarters of the time between the start of the renewal and the expiry, the others at half. |
| "The other names of the group keep their challenge, in the same order" | The order that waits holds all of them, each with its own challenge. The names that have no certificate yet do not wait with it: another order gets them one at once without the DNS-01 name, so one unpublished record does not leave the whole group without a certificate. A renewal waits until half of the time left, since the certificate in use serves meanwhile. |
| "a renewal that needs the Operator raises its alert 30 days ahead" | A third of the lifetime ahead when that is longer, and at most two thirds, for certificates shorter than 45 days. |
| Expiry alert while a record is awaited | It opens at half of the time left, when the renewal goes on without the name; before that the alert about the record says it all. |
| "the per-domain mode is a column of its own op" (Code Map) | A table of its own, `domain_mta_sts`: the schema of `domains` stays the one stores already have. A stored mode this build does not know stops the start, as any other row of the directory. |
| "A certificate received [...] not valid yet beyond a small clock difference, is refused" | It is kept, and used once it begins (review, E5). Refused, it was ordered again at each attempt, because of a clock that is late. No client is shown it before. |
| "the old one keeps serving it until it expires" | So it does, and it stays stored after that until its names have another one, since a clock that is ahead for a moment would delete a good one (review, B4). |
| "It clears at the renewal" (expiry alert) | At the renewal that has the names. One without them leaves the alert open for those (review, B2). |
| "each change is audited", "marked for `none` as weakening" | The mark is on a change from `enforce` to another mode: `testing` protects no more than `none` (review, B7). Every change of `mta_sts.max_age` has it, since a setting has one mark. |
| `mta-sts` name of a removed domain | 421 on a connection that is still open; no handshake otherwise. |
| Host set | `Directory::hosts()` now tells of a change only when the set is another one, so a change of a mode orders and looks up nothing. |

## Review Triage Log

Loop 1 (2026-12-22): Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). Everything is patched but the last four rows.

| Finding | Decision |
| --- | --- |
| B1, E1: a refusal of one name that the CA does not point out keeps the whole certificate from being renewed | patch |
| B2, E2: no alert for a name, the mail host included, that only a kept certificate still serves | patch: an expiry alert lasts until each name is covered again |
| B3, E6, E9: the alert on a DNS record closes when the name goes dark, or names a value that is of no use | patch |
| B4, E4: a clock ahead for a moment deletes certificates that are good | patch: no date alone deletes one |
| B5, E3, V12: expired certificates are ordered one after the other without a pause on a clock ahead | patch |
| E5: a certificate not valid yet is thrown away and another is ordered | patch: it is kept, and used when it begins |
| B6, V8: waits that outlive the settings they come from | patch |
| B7: from `enforce` to `testing` is not marked as weakening | patch: the two modes are compared |
| B8, E7, E8: an alert before any attempt, with a text that never changes | patch, with the change of text of story 2.5 |
| B9, B10: orders that wait are asked about, and looked for, without restraint | patch |
| B11, E14 to E18: an answer cut or taken for another, a host too long, a change that changes nothing, a policy that senders keep | patch |
| V1 to V11, V13, V14: guards without a test, an e2e check that cannot fail | patch |
| E10: a name of the same group that is not ready takes half of the time of the person who publishes | reject: 15 days are left, and an order without that name would lose it; documented |
| E11, E12: a stop during the request for the certificate, or a name added meanwhile, may ask for another record | reject: the authorization is valid by then, and a CA that reuses it asks for nothing; the text says so |
| E13: an authorization used again shortens the life of an order | reject: another order follows, and the list shows its record |
| E9, second half: that an order is over is not stored | reject: the CA is asked at the first pass after a start |

## Design Notes

- **One order open for days:** DNS-01 breaks the rule "one order at a time" of 2.7. The order that waits is stored (its URL, the names, the value), set aside, and taken up when the record is seen or expires. The others keep the rule.
- **Per-domain mode:** not in the `config` registry, whose keys are static; it is a property of the Hosted domain, like the postmaster account of 2.5.
- **Working rules:** English, author "Romain G.", no U+2014, no emoji, LF. No git write, no `rm`. Docker only, with `TABELLARIUS_TARGET_VOLUME` as named in the brief. Nothing is deferred. Scratch files in a private subfolder. Break each new guard once.

## Verification

- `sh scripts/check.sh`, `sh scripts/check.sh audit`, `sh tests/e2e/run.sh acme`, `sh tests/e2e/run.sh dns`, `sh scripts/check.sh startup` -- exit 0
