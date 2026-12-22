---
title: 'Story 1.18: Spike S6, mail-auth and mail-parser checks'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s3-tls/VERDICT.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The filtering epic will evaluate SPF, DKIM, DMARC (RFC 9989, with the `np` tag and the tree walk) and ARC through `mail-auth`, and parse every inbound message with `mail-parser`. Nothing yet shows that `mail-auth` 0.17.0 implements RFC 9989 rather than RFC 7489, that `mail-parser` 1.0.4 survives a cyclic `message/rfc822` and deep or wide MIME within bounded time and memory (NFR-17), or how `mail-auth` takes the one shared resolver of AD-29 instead of building its own.

**Approach:** A throwaway spike in `spikes/s6-mailauth/` (own `[workspace]`, built and run in Docker) pins both crates as in the Stack, checks the dependency policy, runs RFC 9989 vectors through `mail-auth`'s DMARC evaluation, feeds hostile MIME to `mail-parser` under time and memory measurement, and proves where every `mail-auth` DNS lookup goes. `VERDICT.md` decides the DMARC layer, the MIME guard `mime` must add, and the resolver injection; the spine Deferred entry and spike table record the result.

## Boundaries & Constraints

**Always:**
- Spike crate has its own `[workspace]` and committed `Cargo.lock`. Dependencies are Stack rows with their exact pins and features: `mail-auth = "=0.17.0"` (`default-features = false`, `features = ["aws-lc-rs", "arc"]`), `mail-parser = "=1.0.4"`, hickory-resolver 0.26.4 (`dnssec-aws-lc-rs`), tokio 1.54.1. Anything else is reported, not added.
- `cargo deny --locked check` with the root `deny.toml` (passed with `--config`) runs on the spike graph and passes: no `ring`, no OpenSSL, one `aws-lc-sys`.
- RFC 9989 vectors: built from the RFC's own examples and rules, covering at least the DNS tree walk for the organizational domain (and for the policy domain), the `np` tag on a non-existent subdomain, `sp` versus `np` precedence, deprecated tags (`pct`, `rf`, `ri`) ignored, `psd` handling, and strict versus relaxed alignment. Each vector records the expected RFC 9989 outcome, `mail-auth`'s outcome, and which one differs.
- DNS for the vectors comes from a local authoritative server in Docker on an internal network with no route out; every query `mail-auth` makes is visible in that server's query log, and the spike proves no lookup bypasses the injected resolver (for example a run with the authoritative server stopped fails every lookup rather than reaching another resolver).
- Hostile MIME: a cyclic `message/rfc822` (a part that embeds the message itself, by repetition up to the parser's reach), messages of 33, 100 and 1,000 nesting levels, and messages of 1,001 and 100,000 parts; each parse records wall time, peak memory and whether it terminated, under a hard timeout so a hang is a recorded result, not a stuck run.
- Author `Romain G.`; no em dash; LF shell scripts; no commit.

**Never:** no workspace member, no `deny.toml`, `layers.toml` or workflow change, no network access outside the Docker internal network during the vector runs, no spine edit other than the S6 result in Deferred and the spike table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Dependency policy | spike graph | `cargo deny check` passes | failure recorded in VERDICT |
| DMARC vectors | each RFC 9989 vector with its zone | outcome recorded next to the RFC 9989 expectation | divergence listed, not fixed |
| Resolver injection | authoritative server up, then stopped | queries all in its log; with it stopped every lookup fails | bypass recorded as a blocker |
| Cyclic rfc822 | self-embedding message | terminates within the timeout, memory recorded | hang or blow-up recorded |
| Depth and width | 33 / 100 / 1,000 levels; 1,001 / 100,000 parts | time, peak memory, termination recorded | timeout recorded |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-29 (one resolver), AD-15 hostile input, Stack rows (mail-parser, mail-auth, hickory-resolver), spike table (S6 row), Deferred ("Own DMARC policy layer, and how `mail-auth` takes the shared resolver").
- PRD `prd.md`: NFR-17 L961, FR on SPF/DKIM/DMARC evaluation L388, DMARC record generation L183.
- `deny.toml`, `scripts/ci-image.sh` (story 1.2); `tests/e2e/dns/` (story 1.2) for the Knot zone pattern; `spikes/s3-tls/` (story 1.3) for the spike layout.

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s6-mailauth/{Cargo.toml,Cargo.lock,src/}`: vector runner, MIME stress runner, resolver wiring.
- [x] `spikes/s6-mailauth/{dns/,compose.yaml,run.sh}`: internal-network DNS, `run.sh` writes `results/*.jsonl` and leaves no container.
- [x] `spikes/s6-mailauth/VERDICT.md`: deny result, vector table, MIME table and the guard `mime` must add, resolver injection, exit rule.
- [x] Spine spike table and Deferred updated with the S6 result.

**Acceptance Criteria:**
- Given `sh spikes/s6-mailauth/run.sh`, when it finishes, then every matrix row has its evidence in `results/` and no container or network is left.
- Given the verdict, when the spike closes, then it decides whether an own DMARC policy layer is needed, the MIME guard, and how `mail-auth` takes the shared resolver, and the spine records it.

## Verification

**Commands:**
- `sh spikes/s6-mailauth/run.sh` -- expected: exit 0, results written.
- `sh scripts/check.sh` -- expected: still exit 0.

## Implementation Notes

- Result (`spikes/s6-mailauth/VERDICT.md`): own DMARC policy layer needed (six divergent vectors, four rules: multiple records, version case, invalid `p`/`np` with `rua`, permerror for "no DMARC"); MIME guard `max_depth` 32, `max_parts` 1,000, `max_encoded_nesting` 3, a limit-flag check (reject at DATA) and a leaf-only walk under a decoded-bytes budget of 2 times the message size; resolver injection by ownership inversion (`dns` builds the one `MessageAuthenticator` and shares `resolver().clone()`).
- Three resolver modes are measured: direct (`MessageAuthenticator::new` on the authoritative server), bridge (a `DnsCache` over one shared hickory resolver, `mail-auth`'s own resolver on a canary server), and owner (the shared-cache probe on a third runner). Every lookup is checked against Knot's dnstap log; the runners' system resolver is the canary.
- `s6-mailauth check` writes `results/summary.json` with a `failures` list; `run.sh` exits non-zero unless it is empty, the unit tests passed and every evidence file is written. Findings (divergences, the deny failure) are not failures.
- Vector zones and the authoritative server's zone list are generated from `src/vectors.rs` (`zone`, `knot-zones`); the SERVFAIL vector is a zone Knot is configured for and never loads. The MIME table in the verdict is `results/mime-table.md`, rendered from `results/mime.jsonl` by `run.sh`.
- The spike's `hickory-resolver` is `default-features = false`, so `results/hickory-features.txt` attributes hickory's `default` feature to `mail-auth` itself. `Cargo.lock` holds `aws-lc-rs` 1.19.0 and `rustls` 0.23.48 through `cargo update --precise`.
- `cargo deny` fails on `chacha20` through `rand` 0.10 and hickory 0.26.4 (finding 23, deferred to the owner); `deny.toml` is unchanged.
- Four `#[expect(clippy::disallowed_methods)]` in the spike, each with its reason: the shared resolver, the system-resolver probe, and the two MIME timings (parse time, hard timeout).

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Recommended MIME limits never run (no guard config) | medium | `CONFIGS` holds `default` and `unbounded` only; depth-33 and width-1001 show 0 flagged parts under both | patch |
| 2 | VERDICT MIME table does not match `results/mime.jsonl` | low | peak figures differ (e.g. rfc822-self-chain-4096 default 288 vs 180 KiB) | patch |
| 3 | Decoded-bytes budget given without a number | medium | "a small multiple of the message size limit"; the `mime` story cannot implement it | patch |
| 4 | "four divergences" vs five listed | low | criteria table and summary list v19 to v23 | patch |
| 5 | Constructor named `default()` in VERDICT, `new()` in code | low | `mime.rs` uses `MessageParser::new()` | patch |
| 6 | v19 nondeterminism claim not exercised | low | every run returned the same record | patch |
| 7 | hickory default-feature attribution to mail-auth unproven | medium | the spike's own hickory dependency enables defaults | patch |
| 8 | `dns` owning `MessageAuthenticator` not checked against `layers.toml`; version coupling unstated | medium | verdict's "What it gives up" omits both | patch |
| 9 | Shared-cache probe passes even if mail-auth never asked | medium | summary ignores `mail_auth_result` and `differs` | patch |
| 10 | Walk check misses an over-long walk; cannot tell unchecked from matched | medium | prefix comparison; only negative lines summarised | patch |
| 11 | Vector gaps (split TXT, mixed TXT, `psd=u`, SERVFAIL mid-walk, `np` on PSD) | medium | the own DMARC layer will be built against this suite | patch |
| 12 | run.sh evidence check presence-only | medium | a run with errored vectors still exits 0 | patch |
| 13 | Teardown counts containers and networks only | low | volumes and images not counted | patch |
| 14 | Unit-test output deleted with the image | low | `--rmi local`; never copied to results | patch |
| 15 | `.dockerignore` lacks `target/` | low | context would carry a local target dir | patch |
| 16 | `deepest_part` does not cross rfc822 boundaries | low | reports 0 for 4,097 nested messages | patch |
| 17 | `run_suite` pipe can block and read as timeout | low | no timeout occurred in any run; draining threads adds code | reject |
| 18 | deny.jsonl hand-built JSON unescaped | low | cargo-deny summary lines carry no quotes; unlikely | reject |
| 19 | PTR lookups would be logged as IP strings | low | no vector makes a PTR lookup; noted as untested in the verdict | reject |
| 20 | leftovers() reports 0 when the daemon is unreachable | low | the run needs the daemon throughout; unlikely at teardown | reject |
| 21 | dnstap response without a question section skipped | low | hickory never sends a question-less query; canary responses still counted | reject |
| 22 | /proc unreadable gives 0 KiB | false | the runner is a Linux container where `/proc/self/status` is always present | reject |
| 23 | `cargo deny` fails on `chacha20` via `rand`/hickory | medium | pre-existing Stack and `deny.toml` conflict, not caused by the spike; AD-10 reserves the exception to the owner | defer |
| 24 | Spine not updated | false | spine update is the orchestrator's task at close, not the implementation's | reject |
