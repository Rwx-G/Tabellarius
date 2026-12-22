---
title: 'Story 1.1: Scaffold the Cargo workspace with an enforced layer allow-list'
type: 'feature'
created: '2026-12-06'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** There is no code yet, and every later story must land inside guard rails that fail the build on a forbidden dependency edge, an `unsafe` block, or a raw clock, TLS, HTTP-client or DNS-resolver constructor (AD-2, AD-15, AD-10, AD-14, AD-29, conventions).

**Approach:** Create the Cargo workspace with `tabellarius-types` (L0, `Clock`) and the `tabellarius` binary, a `layers.toml` that is the authoritative crate allow-list, a workspace policy test that checks `cargo metadata` and crate roots against it, a `clippy.toml` gate with a live fixture proving it fails, and a Docker script that runs every check on Linux x86_64.

## Boundaries & Constraints

**Always:** `layers.toml` holds every AD-2 row (38 crates: the 37 of the spine table plus `types` at L0), each crate's layer and allowed edges, the four forks with the rows allowed to use them, and the `migrate` table-owner mark; the `types` edge is implicit for all. Policy test derives every expectation from `layers.toml` and `cargo metadata`, never from a second list. Only Stack crates: `serde`, `serde_json`, `toml` as dev-dependencies of the binary; `thiserror` only where an error type exists. Build image is Linux x86_64 with toolchain 1.100.1 from `rust-toolchain.toml`. `--locked` everywhere, `Cargo.lock` created. Edition 2024, `resolver = "3"`. Author `Romain G.`; no em dash (U+2014).

**Never:** no CI workflow file (story 1.2 owns the tiers and hash-pinned actions); no edit to `deny.toml` (story 1.2); no crate other than `types` and `tabellarius`; no `xtask`, no Python, no new dependency; no commit.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Clean workspace | real workspace metadata + `layers.toml` | policy test passes | N/A |
| Unlisted edge | fixture `imap -> smtp` | fails, message names `imap -> smtp` and the `imap` row | test asserts message |
| Upward edge | fixture `types -> store` | fails, names edge and layers | idem |
| Rejected spine edges | fixtures `content -> sandbox`, `imap -> queue`, `admin -> fetch` | each fails | idem |
| L3 to L3 | fixture `jmap -> smtp` with the row edited to list it | fails as L3-to-L3 even when listed | idem |
| Cycle | fixture `a -> b -> a` | fails naming the cycle | idem |
| Missing row | workspace crate absent from `layers.toml` | fails naming the crate | idem |
| Fork misuse | fork used by a row not listing it | fails naming fork and crate | idem |
| L1 impurity | L1 crate reaching `tokio`, `rand` or `getrandom` transitively | fails naming the path | idem |
| Unsafe policy | crate root without `#![forbid(unsafe_code)]`, or a crate other than `vfs` with `deny` | fails naming the crate | idem |
| Clock gate | fixture crate calling `SystemTime::now` | `cargo clippy -D warnings` on it fails | test asserts non-zero exit and the lint name |

</frozen-after-approval>

## Code Map

- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md:61-100` -- AD-2 rule, table, fork rule; L1 purity; `types` implicit. Line 98 pairs `jmap-proto` with `jmap-tools-tab` and `dav-proto` with `calcard-tab`; line 69 gives `smtp-proto-tab` and `mail-auth-reports-tab` to `smtp`.
- Same file `:106` -- AD-3 `migrate` is the one L4 table owner; `:265` AD-15; `:416-420` names, Time, Errors; `:429` PR tier; `:516-536` source tree (`crates/`, `third_party/`, `spikes/`, `tests/e2e/`); `:460,461,490,491` Stack pins serde 1.0.229, serde_json 1.0.156, thiserror 2.0.21, toml 1.2.3.
- `rust-toolchain.toml` -- pin 1.100.1, keep. `.gitignore:2` already ignores `/target/`. `.gitattributes:2` keeps `*.sh` LF. `.editorconfig` toml 2-space.
- Lorica (read-only, `../Lorica`): `clippy.toml:10-20` entry form `{ path, reason }` with `allow-invalid = true` (`:15-18`); one-site allow `#[allow(clippy::disallowed_methods, reason = "...")]` in `lorica-tls/src/http_client.rs:74-77`; Docker run pattern `spikes/12.16-live-transfer/run-all.sh:13-22` (`MSYS_NO_PATHCONV=1`, named volumes for target and registry, `CARGO_TARGET_DIR`). Use Tabellarius-own volume names, never Lorica's.

## Tasks & Acceptance

**Execution:**
- [x] `Cargo.toml` -- workspace (members `crates/*`, exclude `spikes`, `tests/fixtures`), `[workspace.package]` (edition 2024, license Apache-2.0, authors, repository), `[workspace.dependencies]` with Stack pins, release profile `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"` -- AC 1.
- [x] `layers.toml` -- all rows per Always, schema documented in a header comment (keys and semantics, not contents) -- single source for the check.
- [x] `crates/types/{Cargo.toml,src/lib.rs,src/clock.rs}` -- `#![forbid(unsafe_code)]`; `Clock` trait returning UTC Unix ms `i64`; `SystemClock` (the one allowed `SystemTime::now`, with reason); `ManualClock` (set, advance) for tests; unit tests -- conventions Time.
- [x] `crates/tabellarius/{Cargo.toml,src/main.rs}` -- prints `tabellarius <version>`; `#![forbid(unsafe_code)]`.
- [x] `crates/tabellarius/tests/workspace_policy.rs` (+ `tests/policy/` fixtures as metadata JSON and `layers.toml` snippets) -- checker functions over parsed metadata and layers; runs the real workspace and every matrix fixture; runs clippy on the clock fixture -- matrix rows.
- [x] `tests/fixtures/clock-gate/{Cargo.toml,src/lib.rs}` -- standalone crate (own `[workspace]`) calling `SystemTime::now` -- proves the gate is live.
- [x] `clippy.toml` -- `disallowed-methods`: `SystemTime::now`, `Instant::now` (Time convention), rustls `ServerConfig::builder*` and `ClientConfig::builder*` (AD-10), hyper-util legacy client builder (AD-14), hickory-resolver constructors (AD-29); each with a reason citing its AD; `allow-invalid = true` only on entries whose crate is absent.
- [x] `scripts/check.sh` -- LF, `docker run` of a `rust:1.100.1-bookworm` image (fall back to `rust:1-bookworm` plus the toolchain file if that tag does not exist) with named volumes `tabellarius-target` and `tabellarius-cargo-registry`; runs build, fmt check, clippy, tests, all `--locked`.
- [x] `Cargo.lock` -- generated in the container.

**Acceptance Criteria:**
- Given the scaffold, when `scripts/check.sh` runs, then `cargo build --locked`, `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` all pass on Linux x86_64.
- Given the built binary, when it runs, then it prints its version and exits 0.
- Given `layers.toml`, when the policy test parses the AD-2 table out of the spine and compares, then every row, layer, edge and fork match (the `types` row excepted, being implicit), so an edge added on one side only turns the test red; the amended rows (`migrate` lists `audit` and `alert`, `dnscheck` lists `acme`) are present.

## Design Notes

`layers.toml` is the constant; the spine table becomes its documentation and changes in the same commit as any edge (AD-2 "adding an edge is a spine change"). The policy test only ever iterates `layers.toml` and `cargo metadata`. Clippy entries for crates not yet in the graph are unverifiable until the crate lands: the story that adds `rustls`, `hyper-util` or `hickory-resolver` removes `allow-invalid` from its entry and adds a fixture call proving it fires. No `types` error type exists in 1.1 (no fallible operation), so `thiserror` is not added yet.

## Verification

**Commands:**
- `bash scripts/check.sh` -- expected: all four cargo steps succeed.
- `docker run ... target/debug/tabellarius` -- expected: `tabellarius 0.1.0`, exit 0.
- `grep -rP '\x{2014}' Cargo.toml layers.toml clippy.toml crates scripts tests` -- expected: no match.

## Implementation Notes

- The layer rules (implicit `types`, no L3-to-L3, pure L1, impure packages `tokio`, `rand`, `getrandom`) live in `layers.toml` `[rules]`, so the test hard-codes no list. Forks carry `layer = 1` (from the spine diagram; the AD-2 table gives no fork layer, so this value is not cross-checked).
- Every dependency kind (normal, build, dev) is an edge for the allow-list and cycle checks; L1 purity follows normal dependencies only. The unsafe check reads crate-root text line by line. `table_owner` on `migrate` is stored, not yet checked (story 1.11 consumes it).
- `SystemClock` uses `#[expect(clippy::disallowed_methods, reason)]`, so it fails if the clippy entry stops matching. All 15 `clippy.toml` paths were resolved against rustls 0.23.48, hyper-util 0.1.21 and hickory-resolver 0.26.4 in a throwaway container; the 13 entries for absent crates keep `allow-invalid = true`.
- `[workspace.package] repository` is `https://github.com/Rwx-G/Tabellarius`, inferred from Lorica's organisation; the GitHub repository does not exist yet.
- `scripts/check.sh` re-downloads the clippy and rustfmt components in each fresh container (network needed); a rustup volume would avoid it.
- Outside the task list: `CONTRIBUTING.md` gains a Build and Test section, `README.md` points to it, `CHANGELOG.md` `[Unreleased]` lists the scaffold.
- Verified: `sh scripts/check.sh` exit 0 (18 policy tests, 4 unit tests, 1 doc test, clippy `-D warnings`, fmt); the binary prints `tabellarius 0.1.0` and exits 0; no U+2014 in new files.

## Spec Change Log

## Review Triage Log

Pass 1 (blind-hunter BH, edge-case-hunter ECH, verification-gap VG).

| Finding | Verdict | Route | Evidence |
| --- | --- | --- | --- |
| BH1/ECH1 clock ban misses `SystemTime::elapsed`, `Instant::elapsed`, `tokio::time::Instant::now` | medium | patch | `UNIX_EPOCH.elapsed()` reads the wall clock and no `clippy.toml` entry covers it. |
| BH2 `Clock` has no monotonic reading while `Instant::now` is banned | medium | defer | Real for the first timeout code; changing `Clock` is a spine Time amendment, outside 1.1. |
| BH3 resolver bypass via `ToSocketAddrs::to_socket_addrs`, `tokio::net::lookup_host`; other HTTP clients | medium | patch | System resolution is unbanned (AD-29). `reqwest`/`ureq` part rejected: not in the Stack, any new dependency needs owner approval. |
| BH4/VG1 clock fixture exercises `SystemTime::now` only | medium | patch | Deleting the `Instant::now` entry leaves every test green. |
| BH5 nothing notices an `allow-invalid` entry whose crate landed | medium | patch | A typo or forgotten flag keeps the ban inert silently once rustls/hickory arrive. |
| BH6/VG CHANGELOG and CONTRIBUTING overclaim TLS/HTTP/DNS bans | low | patch | All those entries are `allow-invalid` today; wording corrected. |
| BH7 spine parser may read a later table | low | patch | `skip_while` crosses headings; failure would be loud but misattributed; stopping at the next heading is a direct fix. |
| BH8/VG2 drift on layer, every-crate, rows, fork users and `check_layers`/parser failures untested | medium | patch | Removing the layer comparison or row-membership loop leaves every test green. |
| BH9 crate naming (prefix, directory) unchecked | medium | patch | Story covers the crate-name convention; an unprefixed `store` package maps to row `store` and passes. |
| BH10 `table_owner` unused | low | reject | Stored for story 1.11, which consumes it; no harm today. |
| BH11/ECH2 unsafe check is a text match (block comment, combined attribute) | low | reject | Contrived inputs; a combined attribute fails loudly; a real parser adds complexity. vfs `SAFETY:` lint deferred to story 1.9. |
| BH12/ECH4/ECH9 L1 purity enforced by three package names only | low | patch | Story assumption chose the proxy; extending `impure_packages` is a direct edit. Source-level std::fs checks rejected as beyond the agreed proxy. |
| BH13 `check.sh` skips `cargo deny` | low | reject | Story 1.2 owns cargo-deny, the rewritten `deny.toml` and CI tiers. |
| BH14/VG no CI workflow | low | reject | Story 1.2 creates the CI tiers with hash-pinned actions. |
| BH15 image tag duplicates the toolchain pin; rustup not cached | low | patch | Components re-downloaded each run (observed); derive tag and add a rustup volume. |
| BH16 `ManualClock` public in release builds | low | reject | Unlikely misuse; a feature flag adds surface for no demonstrated harm. |
| BH17 `exclude = ["spikes"]` names a missing directory | false | reject | Cargo ignores a missing excluded path; `spikes/` arrives with story 1.3. |
| BH18 diff labels hide the target of doc hunks | false | reject | Artifact of the review diff; the section is in `CONTRIBUTING.md`. |
| ECH3 fork from registry or git escapes fork rules | low | patch | `source.is_none()` filter skips it; matching by fork name is a direct fix. |
| ECH5 fork-to-fork edge always red | low | reject | No such edge in the spine; a loud failure on an unplanned edge is the intended behaviour. |
| ECH6 layer above 5 accepted | low | reject | Unlikely; would need a hand edit against the documented schema. |
| ECH7/ECH10 fork only in `layers.toml` unreported against spine | low | patch | `check_spine` iterates spine rows only; a fork with no user passes. Fork layer not in the spine table, accepted. |
| ECH8 `ManualClock::advance` wraps on overflow | low | patch | `fetch_add` wraps; saturating is a direct fix. |
| ECH11 `check.sh` lacks the image fallback | false | reject | The `rust:1.100.1-bookworm` tag exists and ran; the fallback was conditional on its absence. |
