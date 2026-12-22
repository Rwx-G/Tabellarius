---
title: 'Story 2.7: Obtain certificates for the host set with ACME'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'd559ee1'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** No listener can offer TLS: nothing builds a rustls configuration, holds a certificate or asks a CA for one.

**Approach:** Add the crate `tls`, sole builder of rustls configurations and owner of the certificates in use, and the crate `acme`, which keeps one certificate per group of the host set, answering TLS-ALPN-01 on port 443 or HTTP-01 on port 80.

## Boundaries & Constraints

**Always:**
- **TLS policy:** the protocol floor (1.2 or 1.3), the groups and the cipher suites are audited runtime settings read at each new handshake. X25519MLKEM768 comes first by default. A floor below 1.2 cannot be set, and neither can a list no handshake could use. The SMTP configuration always offers a classical group too, whatever the setting says. Building a rustls or tokio-rustls configuration outside `tls` fails clippy, proven by the fixture of the policy test.
- **Certificate choice:** by SNI, exact name, from a snapshot replaced whole. An unknown name or no SNI is refused on HTTPS. The next handshake after an issuance uses the new certificate, without a restart. `acme-tls/1` is answered only for a challenge in progress, and a connection that negotiated it carries nothing else.
- **Keys:** `crypto` makes, seals and signs with them. An account or certificate key is stored only sealed under the server DEK, bound to its row, lives in memory behind an opaque handle without `Debug`, and leaves it only toward the library that signs with it, in a buffer wiped after use. Neither a key nor a challenge response is logged.
- **ACME account:** nothing contacts a CA before the Operator sets `acme.contact`; the reason shown with that setting says that setting it accepts the CA's terms of service. The account is created once per CA directory. The directory URL is a setting, Let's Encrypt by default, marked as weakening security, HTTPS only.
- **Personal settings:** a registration can say that a value is about a person. Its audit entry then says that it changed, without the old or the new value, no log holds it, and the lifecycle registry gives the settings table that category. `acme.contact` is the first.
- **Outside contacts:** `types` gets the static egress registry of AD-14: each class of destination with what it discloses. The CA is declared there, and so is every contact the build already makes (`dns`). The CA client connects to addresses resolved through `dns`, is built from a `tls` client configuration, trusts the CA certificates of the operating system, and caps the size, time and redirects of a reply.
- **Groups:** one certificate for the names of the server, one per Hosted domain, split when a group has more names than `types::limits` allows. A name `dns` does not resolve is left out, logged once, and tried again later, so it never blocks the others; the certificate is replaced when a name is ready. The mail host is never held back by another name.
- **Issuance job:** one order at a time, driven by the host set (a `tokio::sync::watch::Receiver<Arc<HostSet>>`), the settings and what is stored. An order cut by a stop or a kill is started again, not resumed. Failures are retried with a bounded exponential backoff kept through the job, per group, so that one failing group does not delay another and no loop reaches the rate limits of a CA. Certificate, chain and sealed key are committed together, in one op, before use.
- **Challenge choice:** TLS-ALPN-01 when an `https` listener is open, otherwise HTTP-01 when an `http` one is; when both are open, the second is tried after the first failed. With neither, nothing is ordered and the state says why.
- **Port 80:** only `/.well-known/acme-challenge/<token>` of a challenge in progress is answered (404 for another token); any other request is redirected to HTTPS when its `Host` is in the host set, and refused otherwise.
- **Listeners:** `https` and `http` join the served protocols of the bootstrap file, opened before `READY=1`, with per-address and global connection caps, header and handshake deadlines and a counted refusal, from `types::limits`. HTTPS answers 404 to everything in this story. A caller of `serve` that cannot bind a listener ends the start with the reason.
- **Operator output:** `tabellarius admin certificates list` shows each group: names, names left out and why, key type, state, time of the last attempt and its error.

**Never:** no renewal, expiry reading, alert, DNS-01 or MTA-STS policy (2.8), no STARTTLS (2.11), no self-signed certificate served to a client, no plaintext key in a file, a log or an error, no second HTTP client library, no dependency beyond the approved ones.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First issuance | contact set, `https` listener | account, order, certificate stored, served at the next handshake | N/A |
| No contact | default settings | no contact with a CA, state says so | N/A |
| Port 443 closed, or 80 closed | one listener | the other challenge alone completes | N/A |
| Name without address | `content.` absent from the DNS | certificate for the others; name listed as left out | asked again later |
| Host set changes | new client host name | certificate with the name, no restart | N/A |
| CA refuses, is down or rate limits | HTTP error, problem document, `Retry-After` | previous certificate stays in use | backoff, honoring `Retry-After` |
| Wrong answer of a CA | key mismatch, chain without the names, oversized, not PEM | nothing stored | counted as a failure |
| Kill during an order | restart | ordered again, no half-written row | N/A |
| Key type changed | `acme.key_type` | the next issuance uses it, the certificate in use stays | N/A |
| Handshake | unknown SNI; no SNI; TLS 1.1; classical client; hybrid client | refused; refused; refused; X25519; X25519MLKEM768 | counted |
| `acme-tls/1` without a challenge | any peer | handshake refused | counted |
| Port 80 | challenge path; other token; other path; foreign `Host` | body; 404; 308 to HTTPS; 421 | N/A |
| Stored key unreadable | row altered | that group is ordered again, the others are served | logged without content |

</frozen-after-approval>

## Code Map

- `crates/types/src/host.rs` -- `DomainName`, `HostSet`, `HostRole`: the contract shared with story 2.4, which runs in parallel. Do not change it; report what is missing.
- `crates/crypto/src/{handle,blob,master_key}.rs` -- the pattern of opaque handles and of `seal_item`; `crates/store/src/server_keys.rs` -- the server DEK.
- `crates/config/src/{registry,settings}.rs` -- registrations, `Handle`; `crates/audit` -- `entry` in the batch.
- `crates/dns` -- `Dns::lookup`, typed answers; its clippy bans and `tests/fixtures/clock-gate` show how a ban is proven.
- `crates/http/src/{connection,stall}.rs` -- the connection loop of the admin socket, to reuse on TCP and TLS.
- `crates/tabellarius/src/{listeners,supervisor,registry,settings,command_line,admin_client,replay_tests}.rs` -- wiring, first network listeners.
- `layers.toml` -- `tls` may use `dns` and `crypto`; `acme` may use `tls`, `dns`, `alert`, `store`, `crypto`; `http` may use `tls` and `acme`.
- `spikes/s3-tls/` -- measured TLS behavior; `../Lorica` is read-only and outside this task.
- `tests/e2e/` -- pebble (`-strict`) and the resolver are there and unused; `pebble-config.json` validates on ports 80 and 443.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- egress registry, op family 7 for `acme`, limits, lifecycle category.
- [x] `crates/config`, `crates/audit` -- personal settings.
- [x] `crates/crypto` -- signing key handle: P-256 and P-384 [ASSUMPTION: no RSA], sealed form.
- [x] `crates/tls` -- settings, server and client configurations, certificate snapshot, `acme-tls/1`, system trust anchors.
- [x] `crates/acme` -- ops, tables, CA client, groups, job, state.
- [x] `crates/http`, `crates/tabellarius`, `crates/admin` -- listeners, port 80, wiring, `admin certificates list`.
- [x] `clippy.toml`, `tests/fixtures/clock-gate`, `deny.toml` -- the ban on configurations built elsewhere.
- [x] Tests -- one per matrix row, replay, golden fixtures, a fuzz target for what the CA sends that we parse, a scan of the data directory and of the logs for key bytes, and the e2e command `acme` against pebble: once with port 443 only, once with port 80 only.
- [x] Spine if it differs, `CHANGELOG.md`, `docs/testing.md`, `docs/security/`.

**Acceptance Criteria:**
- Given handshakes running while a certificate is replaced, when each completes, then it used the old or the new certificate with its own key.
- Given a change of the groups or suites, when the next handshake starts, then it follows the change, without a restart, and the audit log holds it.
- Given `sh scripts/check.sh`, `sh scripts/check.sh startup` and `sh tests/e2e/run.sh acme`, when they run, then they exit 0.

## Implementation Notes

**Decisions**
- **Backoff.** The waits double in memory. An attempt is also committed before it is made, then with its outcome (`acme_attempts`): after a start, a group whose last one did not end well waits `ACME_RETRY_MIN` from it, and the doubling starts over. A change of the contact or of the directory tries at once, also in the middle of an attempt, which it abandons. A failure of the trust anchors, the account, its key or the rate limit counts for every group, any other for its own; it neither shortens nor doubles the wait of a group that was not due. `Retry-After` is read on every reply and bounded; the next attempt starts without it.
- **Names the CA refuses.** A name whose challenge failed is tried with the other one the listeners allow; a name refused at newOrder or finalize is refused for the attempt. It is then left out with a backoff of its own, and the order is made again without it, so it never holds the mail host back. A problem that is `rateLimited`, or a status 429, refuses no name; a subproblem of that type does refuse the name it is about, since the frozen rule on the mail host goes first.
- **When a certificate is replaced.** To add a name, or because `acme.directory` names another CA than the one of its row. A replacement that would lose a name the server still has is held back, unless it brings the mail host. Only a name proven absent by the DNS, other than the mail host, may go, and only once the certificate is `ACME_NAME_LOSS_INTERVAL` old. A name in use that the CA refuses is therefore never given up: its group gets no new name and does not move to another CA until the refusal ends, and `certificates list` shows why.
- **Issued, then stored.** A certificate is in use as soon as it is issued; the op that stores it is tried again alone. An order whose certificate was requested is kept in memory with its key and asked again, for `ACME_FINALIZED_ORDER_KEPT` or until the process ends.
- **Account.** Its key is sealed and committed before the account is made with it, and the account is found again by its key, so a kill in between leaves no second one. One the CA has closed is replaced, once per attempt. The contact is told by an update of the account; a refusal of it shows only the type of the problem, since its text may repeat the address.
- **What the library does not see.** `instant-acme` panics on a long `Retry-After` and on a directory whose URLs are none, so the client removes the header from every reply and checks the directory first. What else could panic is caught at the poll and becomes a failed attempt. The attempt stays in the task of the job rather than in one of its own: the drain closes the store as its last holder, which a task that outlives the job would prevent.
- **Bounds.** Each request, each step and the whole attempt have a deadline, and the rounds of an attempt are counted by names and challenges.
- **Rows that do not open.** They are deleted with an error in the log, accounts included, so their generation can retire.
- **What a CA says** is shown without the contact, the challenge answers and control characters, and cut.
- **Server DEK rotation.** The rows name the generation that seals their key, so a retirement waits for them, and the job seals them again under the newest one. The op checks that the generation it carries is still live.
- **CA client.** One connection per request, IPv4 first, no redirect at all, so the cap on redirects is zero.
- **Web listeners.** `https` and `http` share one count of connections, with a share for one address and one for an IPv6 /48; the share of an address holds every verification of one certificate, by assertion. A connection has a longest life. At a stop they get `WEB_DRAIN_PATIENCE`, so a slow peer does not hold the drain. An IPv6 listener is IPv6 only, so both families can be listed. The redirect names no port, and a request target with a host goes before the header `Host`, which HTTP/1.1 must have once.
- **TLS preferences.** The order of `tls.suites` is that of the server. rustls takes the first group the client sent that the setting has, so the order of `tls.groups` only counts for the connections the server makes; the settings say so.
- **Test-only client.** The verification of TLS-ALPN-01 by the tests of `acme` is in `tls` behind the feature `test-verifier`, since only `tls` may build a client configuration. A server built with it refuses to start, as with the test features of the store.
- **SMTP without SNI** is refused like the rest for now; story 2.11 decides with STARTTLS.

**For the other stories**
- **2.4** is connected: `supervisor.rs` gives `Issuance::load` and `plain_web` the receiver of `Directory::hosts()`, and loads the directory first, since what the store holds for a name that is not in the set is deleted. A name the mail host takes from a Hosted domain is served by the certificate of the domain until the server has its own, even once the domain is removed. The list of certificates is sent one page at a time, as the Hosted domains are, since it grows with them past what a command reads. Nothing was missing in `crates/types/src/host.rs`.
- **2.8** reads the certificates of `acme_certificates`; nothing reads an expiry yet, so a certificate runs out unless a name is added.
- **2.14** must grant `CAP_NET_BIND_SERVICE` in the systemd unit: the server does not run as root and opens ports 443 and 80.

**Bans.** The rustls and hyper-util entries of `clippy.toml` lost their `allow-invalid`, and `tests/fixtures/clock-gate` calls each. `deny.toml` also names the only crates that may depend on `rustls`, `tokio-rustls` and `instant-acme`, shown by `tests/fixtures/deny-rustls`. A policy test compares the crates that open connections with the egress registry.

**Lock file.** `Cargo.lock` gained optional dependencies of `instant-acme` (its own HTTP client) that no build of this workspace compiles.

**End-to-end.** Pebble now serves its directory with a certificate the harness makes, under the name `pebble.test`, since the server refuses a name without a dot and checks the certificate; `smoke` verifies it too instead of passing `-k`. The command `acme` is in `nightly.yml`.

## Spec Change Log

## Review Triage Log

Loop 1 (2026-12-22): orchestrator (O), Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). Everything is patched but the last three rows.

| Finding | Decision |
| --- | --- |
| B4, E1, E2: a reply of the CA makes the library panic, which stops the server | patch: replies made safe before the library reads them, and an attempt runs in a task of its own |
| B2, E3, E25, V4: a replacement may lose the mail host after one failed lookup | patch: never without it when the certificate in use has it; no answer is not an absence |
| V18, E4, E26: a CA that blames an excluded name is asked again without end | patch |
| B3, E5: a certificate issued and not stored is ordered again, up to the limit of the CA | patch: used at once, only the commit is retried; an order finalized is resumed in the same process |
| O1: the waits are lost at a restart, so a server that crashes in a loop reaches the limits of the CA | patch: the attempt is committed before it is made |
| B1, E15: a certificate of another CA stays in use after `acme.directory` changed | patch: the row names its CA, and another one is ordered |
| B5, E12: a rate limit that names hosts is taken for a refusal of them | patch |
| E6, E8, E11, E27, E28: `Retry-After` lost, shortened, or applied to the wrong attempt | patch |
| B6, E7: an account closed at the CA blocks for good | patch: another account is made |
| B11, E17, V20: a row that does not open blocks the retirement of a DEK generation | patch: deleted |
| E9, E10: a certificate is deleted while a name still needs it, or before the domains are known | patch, and the set published at the start is whole once 2.4 is in |
| E13, E14, E18, E19, E22, B7, B12: age with a clock corrected, settings changed during an order, stale lookups, identifiers compared as text, a stale reason, no bound on an attempt | patch |
| B8: "the preferred first" is not what the listeners do | patch: the order of the server for suites, the text corrected for groups |
| B13, B14: the web caps against a CA, and the places one peer can hold | patch |
| B15, E20, V19: characters of a contact, and its masking | patch |
| E16, E23, E24, E21, E29, V21: listeners on both families, ports a CA does not use, errors of accept, `Host`, tokens that are not text, a long host name | patch |
| V1 to V17: guards without a test | patch |
| B9: expiry is neither shown nor acted on | story 2.8, the next one of this lane, whose subject it is |
| B10: SMTP without SNI is refused | acceptance criterion of story 2.11, which opens the first such listener |
| V17 asked to defer the single warning of a name left out | patched instead: nothing is deferred |

## Design Notes

- **Dependencies:** `rustls`, `tokio-rustls`, `instant-acme` (default features off, `aws-lc-rs`), `hyper-util` and `arc-swap` are in the Stack table of the spine; `rcgen` (default features off, `aws_lc_rs`) was approved by the owner on 2026-12-22, for certificate requests and the certificate of TLS-ALPN-01. Add it to the Stack table. Anything else needs the owner: stop and report.
- **Trust anchors:** read from the CA bundle of the system (the paths of Debian and of the RHEL family), so the OS updates them and a test host adds its own CA. A missing or empty bundle is a failure of the issuance that names the file, not of the start.
- **Two lanes:** story 2.4 runs in another work tree and will feed the watch channel from the directory. Here the binary publishes `HostSet::new(mail host)`. Keep the edits of shared files (`registry.rs`, `supervisor.rs`, `command_line.rs`, `limits.rs`) small and local.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `sh tests/e2e/run.sh acme` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
