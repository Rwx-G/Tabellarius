---
title: 'Story 1.2: Gate dependencies, licenses and CI tiers with recorded provenance'
type: 'feature'
created: '2026-12-07'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-1-scaffold-the-cargo-workspace-with-an-enforced-layer-allow-list.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** `deny.toml` predates the spine (allows MPL-2.0, bans nothing), no CI exists, no e2e harness exists, and nothing records or checks copied code, forks or embedded data, so a copyleft license, a second crypto provider, an unvetted source or an unrecorded copy can land unnoticed (NFR-31, NFR-32, AD-3, AD-10, AD-24, CR-3).

**Approach:** Rewrite `deny.toml` with failing fixtures; add exact-pin, action-pin, provenance and scope-table checks to the workspace policy test; add one CI Docker image used by the PR, nightly, release and daily-audit workflows and by `scripts/check.sh`; add the `tests/e2e/` Compose harness with a nightly smoke test; add `THIRD_PARTY.md` and the scope list in `CONTRIBUTING.md`. Whole story 1.2 in one spec (owner chose not to split).

## Boundaries & Constraints

**Always:**
- Every check derives from one source: `deny.toml`, `[workspace.metadata.tabellarius] exact-pins` in `Cargo.toml`, `THIRD_PARTY.md` tables, the spine tables. New checks live in `crates/tabellarius/tests/workspace_policy.rs` (or a sibling test file of the same crate) beside story 1.1's, with fixtures.
- Tool versions from the spine Stack: cargo-deny 0.22.3, cargo-audit 0.23.0. Tools are binaries in the CI image, never crate dependencies. Digest checks shell out to `sha256sum` (Linux only), so no new crate.
- Every `uses:` pinned to a 40-hex commit SHA with a `# vX.Y.Z` comment; every container image in workflows and Compose pinned by tag and digest.
- Copied Lorica files carry a provenance header (repository `github.com/Rwx-G/Lorica`, path, commit `79da8e635ba2158754f5a50fcee103d7f0818bc3`, `Copyright 2026 Romain G.`, Apache-2.0) and a `THIRD_PARTY.md` row; only files with no third-party copyright are copied.
- Shell scripts LF; author `Romain G.`; no em dash (U+2014); no commit, no push, no GitHub repository creation.

**Never:** no MPL-2.0 in `allow` and no `exceptions` entry; no empty placeholder job (a job whose subject does not exist yet is added by the story that creates it); no fuzz layout or fuzz smoke job yet (no fuzz target exists; the story that adds the first L1 crate copies Lorica's layout); no reqwest-based outbound gate (Tabellarius uses hyper-util, already gated by story 1.1); no edits to the spine or PRD.

## Decisions

- RustCrypto: AEAD and block-cipher crates denied outright (`aes-gcm`, `aes-gcm-siv`, `aes-siv`, `ccm`, `chacha20poly1305`, `chacha20`, `aes-kw`, `aes`, `des`). Password-hash crates denied with `wrappers = ["tabellarius-auth"]`: `argon2`, `password-hash`, `sha-crypt`, `md-5`, `bcrypt`; `blowfish` wrapped to `bcrypt`. Hash and MAC crates (`sha1`, `sha2`, `hmac`) stay unrestricted (ubiquitous transitively). Provisional until PRD Q1 fixes the Modoboa schemes before story 3.2.
- `aws-lc-sys`: `deny-multiple-versions = true`.
- e2e server-under-test container: built from the CI image with the release binary; it runs `tabellarius` (version check) then stays up idle until a later story gives the binary a serve mode.
- Release tier: manual `workflow_dispatch` running the PR gates plus `cargo build --release --locked`; its suites arrive with their subjects.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Clean workspace | real workspace | `cargo deny check` and every policy test pass | N/A |
| MPL-2.0 dependency | fixture crate depending on `option-ext` | `cargo deny --manifest-path ... check licenses` fails | test asserts non-zero exit and license named |
| Crypto ban | fixture depending on `ring` | `cargo deny check bans` fails naming `ring` | idem |
| Wrapper ban | fixture crate (not `tabellarius-store`) depending on `rusqlite` | fails naming `rusqlite` | idem |
| Loose pin | metadata fixture with `mail-parser = "1.0.4"` | policy test fails naming crate and requirement | test asserts message |
| Pin rule idle | exact-pin crate absent from graph | no problem | N/A |
| Tag-only action | fixture workflow `uses: actions/checkout@v7` | fails naming file and line | idem |
| Unrecorded fork | `third_party/x` without `THIRD_PARTY.md` row or license file | fails naming the directory | idem |
| Embedded data | row with wrong digest, missing file, or license neither allowed nor stated | fails naming the row | idem |
| Copied file | provenance row whose file lacks the header | fails naming the file | idem |
| Scope drift | `CONTRIBUTING.md` scope table differs from the spine table, or a `layers.toml` crate has no scope | fails naming the crate | idem |
| e2e smoke | `tests/e2e/run.sh smoke` | pebble directory answers, peer MTA answers `EHLO`, resolver returns secure/insecure/bogus for the three names, then nothing left behind | non-zero exit and `down -v` always runs |

</frozen-after-approval>

## Code Map

- `deny.toml` -- rewrite; current file is Lorica's (allows MPL-2.0, `multiple-versions = "warn"`, no `deny`). cargo-deny 0.22.3 v2 keys: `[bans] deny = [{ crate, wrappers, reason }]`, `deny-multiple-versions` (not combinable with `wrappers`), `[sources] unknown-registry/unknown-git = "deny"`, `[licenses] allow`, `private = { ignore = true }`, `[graph] targets`, `[advisories] ignore = [{ id, reason }]`. A fixture with its own `[workspace]` run via `--manifest-path` walks up and finds the root `deny.toml`.
- `.cargo/audit.toml` -- new; `[advisories] ignore = []`; no reason field exists, so rationale goes in comments (header states the rule).
- Spine `ARCHITECTURE-SPINE.md`: AD-3 L102-106, AD-10 L218-223, AD-24 L336-346 (forks L341, pins L342, cargo policy L343, embedded data L344, Lorica L346), Test tiers L429, scope table L433-446, Stack L470-475 (exact-pin crates), tools L506-510, Deferred L680/L686.
- `CONTRIBUTING.md:51-56` -- scope list lacks `mime`, `directory`, `dist`, `planning`; masked aliases wrongly under `spam` (belong to `directory`); add the crate-to-scope table.
- `scripts/check.sh` -- story 1.1; switch to the CI image and add `cargo deny check`, keep the three volumes.
- Lorica (read-only): `.github/workflows/ci.yml` (job shape; GitHub actions are tag-only there, re-pin), `.cargo/audit.toml` (rationale style), `tests-e2e-docker/docker-compose.yml` (pebble service, healthchecks, `run.sh` teardown).
- Current SHAs: actions/checkout v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1`, actions/cache v6.1.0 `55cc8345863c7cc4c66a329aec7e433d2d1c52a9`. Images: `rust:1.100.1-bookworm`, `ghcr.io/letsencrypt/pebble:2.10.3`, `cznic/knot:3.5` (`dnssec-signing: on`), `klutchell/unbound:1.26.2` (distroless, config in `/etc/unbound/custom.conf.d`), Postfix built on `debian:bookworm-slim`. Bogus name: parent publishes a DS that does not match the child key; insecure: unsigned child without DS; Knot writes `keymgr test. ds` to a shared volume for Unbound's `trust-anchor-file`.
- Docker Desktop must be running for every verification.

## Tasks & Acceptance

**Execution:**
- [x] `deny.toml` -- rewrite per Decisions; header comment explains each section's rule with its AD.
- [x] `tests/fixtures/deny-{mpl,ring,rusqlite}/` -- standalone crates (own `[workspace]`, `publish = false`, committed `Cargo.lock`).
- [x] `Cargo.toml` -- `[workspace.metadata.tabellarius] exact-pins` holding the six crate names.
- [x] `crates/tabellarius/tests/` -- checks and fixtures: deny fixtures fail (runs `cargo deny`), exact pins, action pins over `.github/workflows`, `third_party/` and embedded-data rows in `THIRD_PARTY.md`, provenance headers of copied files, `CONTRIBUTING.md` scope table against the spine table and `layers.toml`.
- [x] `docker/ci.Dockerfile` -- `rust:1.100.1-bookworm` by digest, clippy and rustfmt, cargo-deny and cargo-audit release binaries verified by sha256.
- [x] `scripts/check.sh` -- builds or reuses the CI image, runs the PR tier including `cargo deny check`.
- [x] `.github/workflows/{pr.yml,nightly.yml,release.yml,audit.yml}` -- PR tier on `pull_request`/`push`; nightly schedule with the e2e smoke job; release manual; audit daily on `main`; all through the CI image, `--locked`, hash-pinned, minimal `permissions`.
- [x] `tests/e2e/{compose.yaml,run.sh,peer-mta/,dns/,resolver/,pebble/}` -- harness and `smoke` command per matrix; isolated network; teardown on every exit.
- [x] `THIRD_PARTY.md` -- sections Forks (four AD-24 forks marked pending), Copied code (copied Lorica files), Embedded data (empty table with its columns and the rule).
- [x] `CONTRIBUTING.md`, `CHANGELOG.md` -- scope list and table; CI and harness entries.

**Acceptance Criteria:**
- Given the scaffold, when `sh scripts/check.sh` runs, then build, fmt, clippy, tests and `cargo deny check` pass on Linux x86_64 with `--locked`.
- Given the workflows, when `zizmor --offline` (pinned image) and `actionlint` run on `.github/`, then neither reports an error.
- Given `tests/e2e/run.sh smoke`, when it finishes, then `docker ps -a` and `docker volume ls` show nothing from the harness.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.
- `sh tests/e2e/run.sh smoke` -- expected: exit 0, no leftover containers or volumes.
- `grep -rlP '\x{2014}'` over every new or changed file -- expected: no match.

## Implementation Notes

- `cargo deny` takes `--config <cwd>/deny.toml` by default (0.22.3 `--help`); it does not walk up from `--manifest-path`, so the fixture tests pass `--config` explicitly.
- The real workspace failed `cargo deny check advisories`: `serde_json` 1.0.156 (the spine Stack pin) has RUSTSEC-2026-0649 and RUSTSEC-2026-0650, both issued 2026-12-06 and fixed in 1.0.157. The workspace dependency and `Cargo.lock` moved to 1.0.157 rather than adding ignores; the spine Stack row and its advisory floors still say 1.0.156 and need the owner's edit (no spine edits in this story).
- `deny.toml` follows the Decisions literally. `argon2` depends on `password-hash` by default, so the story that adds `argon2` to `auth` must add `argon2` to the `password-hash` wrappers (and check `sha-crypt` the same way). Until `store`, `vfs` and `auth` exist, `cargo deny` prints `unused-wrapper` warnings; they do not fail the check.
- Checks live in `crates/tabellarius/tests/supply_chain.rs` (deny fixtures, exact pins against `[workspace.metadata.tabellarius]` and the AD-24 Pins bullet, action and image pins over every workflow, Compose file and Dockerfile found by walking the tree, the CI image base tag against `rust-toolchain.toml` and its `ARG <TOOL>_VERSION` against the spine Stack table, advisory ignores of `deny.toml` against `.cargo/audit.toml`, and the three `THIRD_PARTY.md` tables). The scope table check is in `workspace_policy.rs`, beside the `layers.toml` parser it uses. Shared helpers moved to `tests/common/mod.rs`.
- `THIRD_PARTY.md` forks: rows are cross-checked with the `layers.toml` forks and with the version AD-24 gives in the parenthesis after each fork name. Copied code: the provenance header is one line per column (`Copied from:`, `Path:`, `Commit:`, the `Copyright 2026 Romain G.` line, `License:`), and any file whose first 30 lines carry a `Copied from:` line must have a row. Copied Lorica files recorded: `.editorconfig` and the three `.github` templates, all Lorica-only copyright at the pinned commit. `rust-toolchain.toml` was a verbatim Lorica copy whose comment described Lorica's CI; its comment is rewritten for Tabellarius, so it is no longer a copy.
- `scripts/check.sh [pr|release|audit]` is the single definition of each tier; every workflow calls it, and `scripts/ci-image.sh` builds the image for it and for the e2e harness. The PR tier also runs zizmor 1.33.1 `--offline` and actionlint 1.7.12 from digest-pinned images. `cargo audit` runs with `--deny warnings`.
- e2e harness: network `10.253.53.0/24`, internal. Knot serves `test.` (signed), `bogus.test.` (signed, parent DS with a zero digest) and `insecure.test.` (unsigned, no DS); `start.sh` writes `keymgr test. ds` to the `anchors` volume; Unbound lifts its RFC 6761 default for `test.` and uses that file as `trust-anchor-file`. The runner classifies bogus as SERVFAIL that `+cd` turns into an answer. The SUT is a two-stage build `FROM ${CI_IMAGE}` (no default; `run.sh` passes the local CI image tag), running as uid 10001.
- Verified: `sh scripts/check.sh` exit 0 (42 workspace policy tests, 24 supply-chain tests, unit and doc tests, clippy `-D warnings`, fmt, `cargo deny check`, zizmor and actionlint clean); `sh scripts/check.sh release` and `sh scripts/check.sh audit` exit 0; `sh tests/e2e/run.sh smoke` exit 0, then `docker ps -a` and `docker volume ls` show nothing from the harness; a deliberately failing smoke run exits 1 and also leaves nothing; no U+2014 and no CR in new or changed files.
- Not verified: the workflows on GitHub (no repository yet).

## Spec Change Log

## Review Triage Log

Pass 1 (blind-hunter BH, edge-case-hunter ECH, verification-gap VG).

| Finding | Verdict | Route | Evidence |
| --- | --- | --- | --- |
| VG1/BH2/ECH5 images in shell scripts (`ZIZMOR`, `ACTIONLINT`) never pin-checked | medium | patch | `pinned_kind` returns `None` for `.sh`; an unpinned tag there passes the "every image pinned" test. |
| VG2/BH4 no fixture for `wildcards`, auth wrappers, or an accepted wrapper | medium | patch | Weakening those `deny.toml` entries leaves every test green. |
| VG2 no fixture for `unknown-git` and two `aws-lc-sys` versions | medium | defer | Real gap; fixtures need a git fetch or two large crates, reachable once `aws-lc-rs` and `mail-auth` land. |
| VG other/ECH1 fork version matched as a substring of AD-24 text | medium | patch | `mail-auth-reports-tab` with `0.14` passes because the spine text says "since 0.14". |
| VG other spine Stack still lists `serde_json` 1.0.156 | low | owner | Spec forbids spine edits; the owner decides the Stack row update. |
| VG other/BH1 comments name the workspace policy test for supply-chain checks | low | patch | The checks live in `supply_chain.rs`. |
| VG other/BH3/ECH14 `tabellarius-rustup` volume masks the CI image toolchain | medium | patch | Named volume pre-filled from story 1.1's image hides the image's pinned toolchain locally, not in CI. |
| BH5 bans cover only the crates already chosen (other SQLite bindings, other providers, signature and stream crates) | medium | patch | AD-10 "sole provider" and AD-3 are bypassable by `boring`, `mbedtls`, `rsa`, `salsa20`, `libsql`. |
| ECH13 `chacha20` ban would refuse `rand` 0.10's StdRng | low | reject | A loud refusal at the time `rand` enters is the intended owner checkpoint under AD-10. |
| BH6 scope check one-way; `eas` in the list but in no table row | false | reject | `eas` has no crate yet; a list scope without a table row is legitimate. |
| BH6/ECH11 unbackticked scope-table words never compared | low | patch | Drift in `workflows`, `lockfiles`, `harness` passes; comparing normalized raw cells is direct. |
| BH7 provenance header matched by prefix and suffix; `Changed for Tabellarius` unchecked | low | patch | `Path: elsewhere/.editorconfig` satisfies `.editorconfig`; exact line match is direct. |
| BH7/ECH claim copies without a header are invisible (`CODE_OF_CONDUCT.md`) | medium | defer | Pre-existing file; the Contributor Covenant text is third-party CC BY 4.0 and needs an owner decision. Other root files are rewritten Lorica text by the same author. |
| ECH4 a vendored fork's provenance header trips the orphan copied-file walk | medium | patch | The first vendored fork would fail as an unrecorded copy; skip `third_party/`. |
| BH8 dead assertion; `FROM --platform` misread | low | patch | Direct corrections. |
| BH9 `FROM ${CI_IMAGE}` exemption unverified | low | reject | The argument is the image `scripts/ci-image.sh` builds in the same run from a digest-pinned Dockerfile. |
| BH10/ECH15/ECH16 fixed project names; a killed run leaves state and a stale DS | low | patch | Pre-run `down --volumes` and clearing the DS file are direct; concurrent runs on one host rejected as unlikely. |
| BH11 THIRD_PARTY failure tests read real forks and AD-24 text | low | patch | Vendoring a fork would break a test meant only to show failures. |
| BH12 no notification on scheduled failures | low | reject | GitHub mails scheduled-run failures to the maintainer; one maintainer today. |
| BH13 advisory DB recloned each run; tests need network | low | patch | Volume for the advisory DB and a header note are direct. |
| BH14 provenance comments prefilled in issue and PR bodies | low | reject | HTML comments do not render; no reader harm. |
| ECH2 dead `split_once` error branch | low | patch | Direct correction. |
| ECH3 soft-wrapped spine bullets | low | reject | The spine keeps one line per bullet; unlikely. |
| ECH6 `FROM` with the image on a continuation line | low | reject | Unlikely; would need an unusual Dockerfile layout. |
| ECH7 `ARG <TOOL>_VERSION` without default | low | reject | Unlikely; the CI image declares defaults. |
| ECH8 advisory ignore with blank `reason` | low | patch | One-condition fix. |
| ECH9 duplicate THIRD_PARTY rows accepted | low | patch | Direct check. |
| ECH10 `walk()` follows symlinks | low | patch | `file_type()` instead of `is_dir()` is direct. |
| ECH12 scope drift helper picks a "one crate each" row | low | reject | Would fail loudly, not silently; depends on table order changing. |
| ECH17 `/dev/tcp` connect can block past the deadline | low | patch | `timeout 5` is direct. |
