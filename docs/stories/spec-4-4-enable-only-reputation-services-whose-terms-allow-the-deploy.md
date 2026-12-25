---
title: 'Story 4.4: Enable only reputation services whose terms allow the deployment'
type: 'feature'
created: '2026-12-24'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** `dns` can ask a blocklist, but nothing says which lists exist, who may ask them, what their codes mean, or whether they answer this host at all.

**Approach:** A catalog in `types::egress` holds the facts of each service. `config` learns to hold secrets. `dns` gets the self-test. `spam` keeps which services are in use and asks them. No score and no refusal here: stories 4.5, 4.7 and 4.8 read the answers. Every criterion of story 4.4 in `docs/prd/epics.md` applies, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **One registry.** Each catalog entry holds its own `Egress`. `Egress::all()` chains the classes that exist and those of the catalog; the policy test and later the console read that. The blocklist part of `Egress::DNS.discloses` moves to the entries.
- **An entry** has: name; what it is asked about (IPv4, IPv6, domain, file digest); public zone, keyed zone, or both; provider of the key; for each Install type `Free`, `WithKey`, `PaidKey` or `No`; terms in one or two sentences, their URL, the date they were read; codes; test entries by kind of question, each marked as documented by the operator, RFC 5782, or ours; confidence with its reason; where a listing is removed.
- **A code** has a meaning and a class: `High`, `Low`, `Note` (says nothing bad) or `Refused` (no answer for this host). Codes are exact addresses or bits of the last octet. The class of a list is the highest of its codes, computed.
- **High** means that the operator recommends refusing on it, or, for a digest, that it analyzed the file as malware. A domain list is never high.
- **`Unavailable`** for any code that is not listed, any unknown bit, any `Refused` code, any answer outside 127.0.0.0/8, `Bogus`, no answer. One bad code spoils the whole answer. Undocumented and refusal codes raise the alert, whose text says which of the two it is.
- **In use** = switched on, allowed, and its last self-test passed. Until the first test ends the service is not asked, and the start does not wait for it.
- **Switch:** `reputation.<name>` is `auto` (default), `on` or `off`. `auto` follows the terms for the Install type: `Free` is on, `WithKey` is on once the key is there, `PaidKey` and `No` are off. `on` is the choice of the Operator against the catalog, audited; without a key a service that has no public zone still cannot be asked, and the list says so.
- **`server.install_type`:** `personal` (default) or `organization`, live.
- **Self-test:** `Dns::self_test`, one function, used by the server, by the CLI and by `dnscheck` in place of its own test. For each kind of question: the listed entry must give exactly its documented answer, the clean one must be absent. Results: passed, refused (with the code), does not list its test entry, lists everything, no answer. IPv4 and IPv6 pass or fail apart.
- **When:** at the start, hourly, on demand, and at once after a change of switch, key or Install type. A failed service is out of use until a later test passes; the setting is not touched. "No answer" raises the alert only at the second test in a row.
- **Alerts:** a new one for a failed self-test, by service. When a service is switched off, or is off at the start, both of its alerts are cleared, after the lookups under way have ended.
- **Secrets:** `config` gets `SecretSetting`, sealed under the server DEK through the store, bound to its key name, sealed again when the DEK rotates. A secret is a type without `Debug` or `Display`, wiped on drop. Audit says set or removed, never a value. The CLI reads it from standard input, silently on a terminal, never from an argument.
- **A key stands in the name that is asked.** So the public name of the service, never the zone, goes in alerts, errors, metrics and logs, and the log scrubber replaces every live key, at every level, in the events of the resolver library too. A key is one DNS label of letters and digits.
- **Digests only.** A hash service takes a `FileDigest`, made by hashing. No function takes content or a file name. Empty content is never asked about.
- **IPv6** is asked only of a list whose operator documents it.

**Never:**
- A fuzzy-hash client, an HTTP client, a list the Operator adds by zone, a fallback to a public resolver, a query for a service that is off, a new dependency; a key, address or domain in a metric.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Fresh Personal server | no setting changed | the 9 entries marked `Free` for Personal are on | N/A |
| Install type becomes Organization | `auto` | the entries for non-commercial use go off at once, their alerts cleared | N/A |
| Refused resolver, code | test gives `127.255.255.254` | out of use, "refuses the resolver of this host" | alert |
| Refused resolver, silence | listed entry is absent | out of use, "does not list its test entry" | alert |
| Refused for some lookups only | test passes, a lookup gives `127.0.0.1` | that lookup `Unavailable` | alert |
| Closed list answers everything | clean entry listed | out of use | alert |
| Listing with an unknown bit | `127.0.0.66` | `Unavailable` | alert |
| Key set | Spamhaus | zen and dbl use the keyed zone, tested first; hbl too once switched on | failed test: out of use, no return to the public zone |
| Key removed | Organization | those entries go off | N/A |
| Key damaged on disk | start | service off, error logged without the value | server starts |

</frozen-after-approval>

## Catalog

The date each entry was read is in the catalog.

| Name | Asked | Personal | Organization | Class |
|---|---|---|---|---|
| `spamhaus-zen` | IPv4, IPv6 | Free | WithKey | High |
| `spamcop` | IPv4 | Free | Free | Low |
| `psbl` | IPv4 | Free | Free | Low |
| `sem-black` | IPv4 | Free | Free | Low |
| `abusix-combined` | IPv4, IPv6 | WithKey | WithKey | Low |
| `spamhaus-dbl` | domain | Free | WithKey | Low |
| `surbl` | domain | Free | Free under 1,000 users | Low |
| `uribl` | domain | Free | WithKey | Low |
| `sem-uri` | domain | Free | Free | Low |
| `abusix-domain` | domain | WithKey | WithKey | Low |
| `cymru-mhr` | file digest | Free | No | Low |
| `spamhaus-hbl` | file digest | PaidKey | PaidKey | High |

## Code Map

- `crates/types/src/egress.rs` the registry; `alert.rs:114` the alert on codes, whose key is the zone
- `crates/dns/src/blocklist.rs` lookup, codes, alert; `service.rs:306` `lookup`
- `crates/dnscheck/src/preflight.rs:606` `ask_blocklist`, whose test entries move to `dns`
- `crates/config/src/{registry,family,settings}.rs`: "Settings hold no secret" today
- `crates/store/src/keyed.rs:48` `SealedSigningKey`, the model for a sealed secret; `crates/acme/src/ops.rs:337` the column that holds back the retirement of a DEK, `stored.rs:516` sealing again
- `crates/tabellarius/src/logging.rs:206` `Scrubber`; `prompt.rs` silent input; `settings.rs` the registry of the binary
- `crates/tabellarius/tests/workspace_policy.rs:1980` owners in the egress registry: the entries are owned by `dns`, which makes the contact

## Tasks & Acceptance

**Execution:** in two passes, since the crate `spam` comes with story 4.1.

Pass A, all that needs no `spam`:
- [x] `crates/types` -- catalog, codes, Install type, alert of the self-test, alert on codes by service name
- [x] `crates/dns` -- `Codes` with bits, `Refused`, `self_test`; the public name apart from the zone asked; `examples/ask_catalog.rs`, the live check
- [x] `crates/crypto` -- `FileDigest`, made by hashing alone
- [x] `crates/dnscheck` -- uses `self_test`; `--blocklist` as before
- [x] `crates/store` -- `seal_secret`, `open_secret`
- [x] `crates/config` -- `SecretSetting`, ops `StoreSecret` and `RemoveSecret`, table `secrets`, reseal; crate docs
- [x] `crates/audit` -- an action for a secret set, one for a secret removed
- [x] `crates/admin`, `crates/tabellarius` -- `admin reputation key set PROVIDER`, `key remove PROVIDER`; settings registered from the catalog; scrubber; job that seals the secrets again
- [x] `tests/e2e` -- the fixture resolver serves catalog zones: one that passes, one that refuses, one that is silent
- [x] `docs/operations/reputation-services.md` (tables checked against the catalog by a test), threat model (key in the name asked), spine AD-14 and AD-23, `CHANGELOG.md`

Pass B, once 4.1 is merged:
- [x] `crates/types` -- limits: interval of the self-tests, lookups at once
- [x] `crates/spam` -- module `reputation`: state, lookups by address, domain and digest, self-test task, alerts
- [x] `crates/admin`, `crates/tabellarius` -- `admin reputation list`, `test [NAME]`; metric `reputation_answers{service,answer}`; `tests/e2e` runs the server against the fixture zones

**Acceptance Criteria:**
- Given each Install type, when nothing was set, then the services on are exactly those the catalog marks `Free` for it
- Given a key set at log level `trace`, when a lookup is answered, refused and times out, then the key is in no log line, alert, audit entry, metric, CLI answer or clear byte of the data directory
- Given a rotation of the server DEK, when it ends, then the old generation retires and the key still opens
- Given a file, when its digest is asked, then the packets captured by the fixture nameserver hold the digest under the zone, and nothing else of the message
- Given a lookup under way, when its service is switched off, then no alert about it is open afterwards
- Given the catalog, then each entry has terms, a URL, a date, a listed and a clean entry for each kind it is asked, and a reason for its class

## Design Notes

**What a host with a public resolver gets.** Measured on 2026-12-24 with the documented test entries:
- Spamhaus: through Cloudflare the code `127.255.255.254`, for listed and clean alike. Through Google nothing is listed: every spammer would look clean, and only the listed test entry shows it.
- URIBL: through Google the address entry `2.0.0.127` passes while every domain gives `127.0.0.1`. So the entry of a domain list is a domain.
- SURBL: no answer through Cloudflare, normal through Google.
- An ordinary home router answered ZEN for IPv4 and refused it for IPv6 and for DBL. So each list and each address family has its own test.

The remedy shown: a recursive resolver on the host, or the free Spamhaus key, which Spamhaus documents for use behind a public resolver.

**The key is not always paid.** Spamhaus and Abusix give free keys. The server cannot tell a free key from a paid one, so `spamhaus-hbl`, which a free key does not cover, waits for its switch.

**Why no fuzzy-hash service.** Rspamd's asks projects to make contact before embedding it, is for non-commercial use under 5,000 queries a day, and takes 32 shingles in its own encrypted protocol. DCC adds each message asked about to its counts, and its license is free only to those who take part in its network. No terms were found for the public Pyzor server, and only those of 2006 for Razor. None takes TLSH. The criterion on hash services thus reads for `cymru-mhr` and `spamhaus-hbl`.

**Why `cymru-mhr` is low.** It lists the digest of the empty file (37% of the antivirus products). A refusal on it would refuse a harmless attachment. Its clean entry is ours, since none is documented.

**Criteria read otherwise than written:**
- *Exactly those whose terms allow.* A service that needs a key is on once it has one. A list whose terms allow the use but which is not good enough is not in the catalog.
- *Disabled* by the self-test is a state, not a change of the setting: a list that answers again is used again.
- *Known-malicious hash* (story 4.8): only `spamhaus-hbl`, which is paid, can refuse. By default a known-bad digest adds a score.
- *High-confidence refusal* (story 4.5): by default on a Personal server only; an Organization needs a Spamhaus key.

**What this means for story 4.5.** An Organization without a Spamhaus key has no list of the class `High`: nothing is refused for its address by default, and the other lists only add to a score. The defaults and the tests of 4.5 hold both cases.

**What this means for story 4.8.** Only `spamhaus-hbl` may refuse on a digest. It needs a paid key and its switch, so by default no attachment is refused for its digest: `cymru-mhr` adds to a score, on a Personal server.

**Where the key can go.** The name asked reaches the caches of the resolver, in memory alone; its errors, whose reason `BlocklistAnswer` drops; its events at `debug` and below, which the scrubber cleans; and the message of a panic, which the log never holds. A test at the level `trace` holds the log, the alerts and the answers.

**What the review of pass A changed in the constraints above.**
- *A list by bits* passes its test with the bits its operator documents, and may give more. SURBL documents 127.0.0.126, and 254 once a list has the last bit; 254 is what was measured. Every other list still gives exactly its documented answer.
- *A key* has a minimum length, `Provider::KEY_MIN_CHARS`. No provider documents a length. A shorter text would stand in ordinary words of the log.
- *The log* hides a replaced key for the time `REPLACED_SECRET_HIDDEN_FOR`, not until the restart. A key is written only while a lookup asks and reads its answer, which its deadline bounds.
- *The self-test* has one more result: codes nobody documents about the clean entry, which are named.
- *A name too long* to be asked is a case of its own, and pass B does not count it against the service.

**What pass B settled.**
- *Turns.* Each service has turns of its own for each kind of thing it is asked about, so neither a slow service nor the domains and files of messages take those of the question about the client. One message has a few of them, and a bound on what is asked about it. An answer says *not asked*, and why, apart from *unavailable* and *not listed*.
- *Time.* A lookup has less time than a spam layer: one slow service costs a layer its own answer and no other.
- *Silence* is tested again after `REPUTATION_TEST_RETRY_INTERVAL` and not after an hour, so a host whose network comes up late has its services soon.
- *An entry the operator does not document.* When such an entry is not listed, the alert and the list say that the test may be what is wrong. The IPv6 entry of `spamhaus-zen` is one: were it wrong, ZEN would be out of use for IPv6 clients alone, and refuse nobody.
- *Between two tests* a service that begins to list everything is believed, for an hour at most. Story 4.5 has the one that refuses asked about its clean entry before.
- *What a test rests on.* Each self-test begins with empty caches and has the time a lookup has, twice. A request during a test has one after it, with the others that came.
- *The interface.* One call takes all there is to ask of a message and fits the time of a layer. It leaves out addresses that are not public and the Hosted domains, asks once about what comes twice, says how many things were left out, and writes a domain in the form the service holds it. A listing that is no bad sign is `Noted`, apart from `Listed`.
- *The form of a domain.* Spamhaus DBL, SURBL and Abusix list the names below a domain with it. URIBL holds domains without the names of hosts, and Spam Eating Monkey does not say: both are asked about the last two labels and the last three, which needs no list of public suffixes.
- *Caches.* The lists have a cache apart from that of the resolver, and what a list does not hold is remembered for the time of its zone, ten minutes at most. Its memory is a share of that of the caches that do not exist yet.
- *No test asks a real service.* A server tests its services as soon as it starts, so the process tests and the tiers build it with a `resolv.conf` that is not there.

**Why `uribl` needs a key for an Organization.** Its free use covers non-profits and schools, and not companies. The Install type does not tell them apart, so the server does not presume it. A non-profit sets the switch to `on`.

## Review Triage Log

Pass A, independent review of 2026-12-25.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| M1 | A key that begins or holds another left its end in the log | patch | All keys are looked for in the same text, and what they cover together is replaced at once |
| M2 | A short key ruined the log and uncovered account ids | patch | A minimum length, told in the error and the guide; ids and addresses are hidden before the keys |
| M3 | Nothing held that the running server hides the keys | patch | One constructor of the scrubber, for the server and the tests |
| M4 | SURBL documents 126 for its test entry, the catalog had 254 | patch | A list by bits passes with the documented bits at least; the entry states both values |
| L1 | A code nobody documents beside the right one passed | patch | The answer carries all its codes |
| L2 | A refusal about one entry could be told as something else | patch | A refusal about either entry comes first |
| L3 | Messages that misled | patch | The codes about the clean entry are named; with a key in use, a silence may mean that the key is wrong |
| L4 | The reseal dropped a damaged row and left the key in use | patch | It goes out of use at once |
| L5 | The replaced keys were kept without a bound | patch | Kept for a fixed time, and once each |
| L6 | A lowercase copy of each key was made at each line of the log, and not wiped | patch | One copy, wiped, in the handle |
| L7 | A name too long read as a silence of the service | patch | A case of its own, without a query or an alert |
| F1 | Facts of the catalog: clean entry of DBL, a code and the terms of Abusix, the pages of SEM | patch | Read again at the source and corrected |
| F2 | The certificate of `uribl.com` had expired; its free use names non-profits | patch | Both are in the guide; Organization stays with a key |
| T | Mutants that no test killed | patch | Tests of the self-test, the turns, the reseal, the standing by provider and the error at the start; the zones and codes are in the guide, which a test compares with the catalog, and their policies have tests |

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
- No test and no tier asks a real service: they ask nameservers of their own, and the fixture resolver of the harness.
- `cargo run -p tabellarius-dns --example ask_catalog` does, by hand, when a maintainer reads the terms again (`docs/operations/reputation-services.md`). It is to run once on a host with a resolver of its own before pass B: the IPv6 test entry of `spamhaus-zen` is that of RFC 5782, and no answer has confirmed it yet.
