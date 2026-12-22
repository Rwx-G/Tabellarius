---
title: 'Story 2.4: Add, verify and remove Hosted domains from the CLI'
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

**Problem:** The server does not know which domains it receives mail for, nor which host names need certificates and DNS records.

**Approach:** Add the crate `directory`, owner of the Hosted domains, with an in-memory snapshot and the one host set derived from it, and the crate `dnscheck`, which verifies a domain through `dns`. Both are driven by `tabellarius admin domain`.

## Boundaries & Constraints

**Always:**
- **Commit:** each change is one `global.db` batch holding the `directory` op and its `audit::entry`. Duplicates and uses are decided in the writer, so two commands at once cannot both win. The snapshot and the host set are published after the commit, in commit order, before the command is answered, and also when its caller went away (the pattern of `config::Settings`).
- **Domain names:** the type `DomainName` of `types::host`, short enough for every name derived from it to exist (`HostSet::add_domain` decides). One trailing dot is accepted and dropped. An internationalized name is converted to its A-labels with the crate `idna` (UTS 46, strict), and an A-label that does not decode is refused. Commands print the A-label form, with the Unicode form beside it when they differ.
- **Host names of clients:** added and removed per domain, each a name strictly inside that domain, not one the host set derives already, bounded in number by `limits`. They go with their domain.
- **Resolution:** `directory` resolves an address against the snapshot. In this story it answers `NotLocal`, `Unknown`, or the reserved `postmaster` and `abuse` of a Hosted domain, case-insensitively, marked exempt from content refusal, with their target account or none yet. No target means a temporary refusal for SMTP (2.10).
- **Removal:** refused with the list of what still uses the domain; nothing is committed. Users of a domain outside `directory` declare a usage hook that the binary injects.
- **Host set:** the type `HostSet` of `types::host`, published through a `tokio::sync::watch` channel of `Arc<HostSet>`, so crates without an edge to `directory` can hold a receiver and wait for a change. The mail host of the bootstrap file is a `DomainName` too, and a name the set cannot be built from stops the start, naming the key.
- **Verify:** `admin domain verify` asks `dns`: the best MX of the domain is the mail host; the mail host and every host-set name of the domain resolve. "The server's addresses" are those the mail host resolves to: a name passes when all its addresses are among them. Each check is reported as passed, failed with what was found and what to publish, or not known when DNS did not answer, with its DNSSEC state. It says that SPF, DKIM, DMARC, MTA-STS, TLS-RPT and CAA are verified from epic 7 on. A failed or unknown check gives a non-zero exit status.

**Never:** no account, Alias or Catch-all, no certificate, no DNS record written, no `--postmaster-account` option (no account can exist before 2.5), no DNS lookup while a write is held, no table read by another crate.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Add | valid new name, any case, trailing dot | one op, one entry, listed in A-label form | N/A |
| Add an internationalized name | Unicode or `xn--` form | the same A-label domain | an invalid A-label is refused |
| Add twice, or two at once | same name | one domain | second refused, nothing committed |
| Invalid name | IP address, one label, empty label, underscore, too long | nothing committed | refused, naming the rule |
| Reserved address | `Postmaster@`, `abuse@` a Hosted domain | reserved, exempt, no target | N/A |
| Other address | unknown local part; domain not hosted | `Unknown`; `NotLocal` | N/A |
| Remove | unused domain | gone with its host names, host set shrinks | N/A |
| Remove a used domain | a hook reports uses | nothing committed | refused with the list |
| Client host name | inside the domain; outside; duplicate; over the limit | added; others refused | names the rule |
| Caller leaves during a change | connection cut | committed and published, or neither | N/A |
| Restart | domains stored | same snapshot and host set before any listener opens | a row this build refuses stops the start, naming it |
| Verify | MX right; another MX better; no MX; null MX | pass; fail; fail; fail | exit status |
| Verify with DNS down | `Unavailable`, `Bogus` | not known; failed as bogus | exit status |

</frozen-after-approval>

## Code Map

- `crates/types/src/host.rs` -- `DomainName`, `HostSet`, `HostRole`: the contract shared with story 2.7, which runs in parallel. The conversion of internationalized names is added beside `DomainName::parse`; the rest does not change without a report.
- `crates/config`, `crates/audit` -- the pattern of a family with audited changes, publication after commit and process tests (story 2.2). `audit::{Action, Target}` get the domain actions.
- `crates/dns` -- typed answers, MX and address lookups if missing (story 2.3).
- `crates/types/src/{id,family,limits}.rs` -- `DomainId`, family code 6 for `directory`, limits.
- `crates/store/src/tx.rs` -- `Prepare::allocate` and what a `prepare` may read of other families.
- `layers.toml` -- `directory` may use `audit` and `store`; `dnscheck` may use `directory` and `dns`; `admin` may use both.
- `crates/tabellarius/src/{registry,supervisor,command_line,admin_client,replay_tests}.rs`, `crates/admin` -- wiring, routes, commands, replay generators.
- `crates/tabellarius/src/listeners.rs`, `bootstrap.rs` -- the mail host name comes from the bootstrap file.
- `tests/e2e/` -- command `dns` against the signed zone; add the records one Hosted domain needs.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- internationalized names, ids, limits.
- [x] `crates/directory` -- ops (create, remove, add and remove host name), tables, snapshot, resolution, usage hooks -- AD-4, AD-12.
- [x] `crates/dnscheck` -- domain verification -- FR-9.
- [x] `crates/admin`, `crates/tabellarius` -- `admin domain add|list|remove|verify`, `admin domain host-name add|remove`.
- [x] Tests -- one per matrix row, replay, golden fixtures, a fuzz target for the domain name parser, a removal against a concurrent use, a verification in the e2e harness.
- [x] Spine if it differs, `CHANGELOG.md`, `docs/testing.md`.

**Acceptance Criteria:**
- Given resolutions running while domains change, when each reads the snapshot, then it sees it wholly before or wholly after a change.
- Given a host-set handle, when a change is refused, then its holder sees nothing.
- Given `sh scripts/check.sh` and `sh tests/e2e/run.sh dns`, when they run, then they exit 0.

## Implementation Notes

- `types::host` gained `DomainName::parse_typed`, `DomainName::to_unicode`, `DomainName::MAX_LEN`, `HostSet::derived` and the variant `InvalidDomainName::Internationalized`. The rest of the contract with story 2.7 is as it was.
- `Bootstrap.hosts`, a `HostSet`, replaces `Bootstrap.host_name`. The `host_name` key now takes a trailing dot and an internationalized name too.
- A client host name belongs to one domain in the whole server, and a domain is refused when a name derived from it is a client host name of another: one name would otherwise have two owners in the host set. The same goes for a derived name that is one of the server itself. When a later `host_name` of the bootstrap file brings that about, the start goes on and logs one warning per name.
- A best MX shared at equal preference with another host fails the verification: senders pick either.
- A failed or unknown check gives exit status 4 (`DOMAIN_NOT_VERIFIED`), apart from the status of a refused command. The results are answered, not stored.
- The list of usage hooks is empty in this story: nothing outside `directory` uses a domain yet. The tests inject some. A hook returns `Uses`, a count and at most `DOMAIN_USES_LISTED_MAX` texts; reading no more rows than that is up to its SQL.
- **Change in `crates/dns` (story 2.3).** `hickory-resolver` answers from its cache without the alias that led there when a nameserver sends an alias alone and the target is already held. `lookup` answered `Unavailable` for such a name. The verification always looks up the mail host first, so a client host name that is a CNAME to it, which is what a failed check advises, met this on the first run against Knot. The alias is now looked at by itself, as for an absence behind an alias, and its authentication counts.
- The verification through the real binary is tested against a stub of the admin API and without a nameserver only, since the binary trusts the root keys. `tests/e2e/run.sh dns` checks the crate `dnscheck` against the signed zones.
- A typed name may have hyphens in the third and fourth place of a label. An A-label that decodes to another `xn--` label is refused all the same, as UTS 46 asks: the option of `idna` lets it through, and the fuzz target `domain_name` found that its Unicode form did not read back.
- A verification asks through `dns::OwnCaches`: caches of its own, empty at its start and dropped with it, of at most `DNS_OWN_CACHES_BYTES`. They have no line in the memory budget, which is at its ceiling and is about the idle server; `ADMIN_CONNECTIONS_MAX` bounds how many there are at once. What the nameservers of the host cache is out of reach: a record they hold is seen corrected once its TTL ends.
- The mail host fails for any IPv4-mapped address, the public ones too: on the wire such an address is IPv4, and belongs in an A record.
- `GET /domains` answers a `DomainPage` of at most `DOMAINS_PER_PAGE_MAX` domains after the name of its query, and the CLI asks for all of them. The query is read by hand: the `query` feature of `axum` would bring a crate that is not in the lock file.

## Spec Change Log

## Review Triage Log

Loop 1 (2026-12-22): orchestrator (O), Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). Every finding is patched.

| Finding | Decision |
| --- | --- |
| O1, E10, V3: a long list of domains exceeds what the CLI reads | patch: the list is answered in pages, the CLI asks for all of them |
| O2: a line of the supervisor's doc is not wrapped | patch |
| B1: a verification answers from the caches, so a corrected record still fails | patch: it asks through caches of its own |
| B2, E4: the mail host passes with an address nobody outside reaches | patch: it fails, naming the address; the help and the changelog say what is compared |
| B3, E5: a mail host that is an alias passes, though an MX must not name one | patch: it fails |
| B4, V2: a wrong address is "not known" when the other family did not answer | patch: compared family by family |
| B5, E3: the mail host passes on half an answer | patch: not known, with what was found |
| E6: the advice names the wrong zone when the mail host's is the broken one | patch |
| E7, B11: the records to publish are cut after a few | patch: only what was found is cut |
| B6: the race test may see one order only | patch: each order is forced |
| E8, B7: a name is refused for the hyphens of its other label | patch: hyphens are checked at the ends of a label only |
| E9: a decomposed name is measured before its conversion | patch: a wider bound on the work, the real length after |
| E1, E2, B9: a derived or client name that is one of the server itself is dropped silently | patch: refused when added, said in the log at the start |
| E11: a usage hook may build a list without end | patch: it gives a few uses and a count |
| B8: the records not verified are said to be all of them, and are not | patch: reverse DNS and TLSA added, the promise of `domain add` reworded |
| B10: the changelog announces reserved addresses no protocol serves | patch: removed until 2.10 |
| B12: the removal of a domain does not say which host names went with it | patch: the entry holds them |
| B13, B14: two texts are inexact | patch |
| V1: no test sees the reason of a domain command in the audit log | patch |

## Design Notes

- **Addresses of the server.** Interface addresses are wrong behind NAT, so the mail host is the reference: one name to get right, and every other name must agree with it.
- **`idna` is approved** (owner, 2026-12-22) as a direct dependency, at the version hickory already brings into the lock file, so no second copy is built. A pure crate, it may be used where the domain name type lives.
- **Two lanes:** story 2.7 (`tls`, `acme`) and the crate `mime` are built in other work trees. Keep the edits of shared files (`registry.rs`, `supervisor.rs`, `command_line.rs`, `limits.rs`) small and local.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh tests/e2e/run.sh dns` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
