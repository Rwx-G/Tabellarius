---
title: 'Story 1.21: Harden CI with fuzzing, coverage, hygiene and dependency updates'
type: 'chore'
created: '2026-12-21'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-2-gate-dependencies-licenses-and-ci-tiers-with-recorded-provenance.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** the CI tiers of story 1.2 leave gaps that Lorica closes or that our own rules promise:
- **Fuzzing:** there is no fuzzing. The spine's PR tier names a fuzz smoke, and `CONTRIBUTING.md` says every parser has a target.
- **Coverage:** no coverage figure exists.
- **Dependency updates:** nothing proposes them.
- **Caching:** each hosted job compiles cold, because the cargo and target volumes die with the runner.
- **Hygiene:** nothing refuses an em dash, an emoji or CRLF in tracked text. `.gitattributes` does not force LF on the golden `.hex` and `.txt` fixtures, and `core.autocrlf=true` on the development machine.
- **Contribution rules:** the DCO rule is honor-only, and there is no CODEOWNERS file.
- **Forks:** the long nightly jobs would run on forks.
- **Policy fixtures:** `unknown-git = "deny"` has no fixture.
- **Owner decisions of 2026-12-21 to record:**
  - the `chacha20` ban gets `wrappers = ["rand"]`, because `hickory-proto` with `std` forces `rand/thread_rng` and there is no feature to avoid it;
  - `CODE_OF_CONDUCT.md`, the Contributor Covenant under CC BY 4.0, is recorded in `THIRD_PARTY.md` as third-party documentation.

**Approach:**
- **New tooling (approved by the owner on 2026-12-21):** `cargo-fuzz` with the `libfuzzer-sys` and `arbitrary` crates, and `cargo-llvm-cov` and `typos` in the CI image. Each is SHA-verified like the existing tools and enforced by `supply_chain.rs`.
- **New tiers:** `sh scripts/check.sh fuzz` and `sh scripts/check.sh cov`, plus `typos` and a hygiene test in the PR tier.
- **Repository files:** Dependabot, CODEOWNERS, a DCO job, fork guards, `rust-version`, the deny fixture, the CoC row, and workflow caching.

## Boundaries & Constraints

**Always:**
- **Fuzz:**
  - **Crate:** a `fuzz/` crate outside the workspace members, with its own lock file, reviewed by `cargo deny` like the rest. It has one target per parser that reads untrusted or on-disk bytes today:
    - sealed blob and item header and open (`crypto`);
    - wrapped key decode;
    - `server.keys` decode;
    - the postcard op envelope and payload decode;
    - the `types` id parsers;
    - `vfs` page and WAL frame open.
  - **Seeds:** each target has a small committed seed corpus.
  - **Tiers:** the PR tier runs each target for about 30 s in total time, as the spine's fuzz smoke. The nightly job runs each for 10 min and keeps crashes as artifacts.
  - **Toolchain:** the nightly toolchain is the pinned one the `miri` tier already installs.
  - **Unreachable parsers:** a parser that is not reachable through a public API is listed in the final report with the exposure it needs. Do not edit `crates/*/src`: another agent is changing `store` and `vfs` at the same time.
- **Coverage:**
  - `sh scripts/check.sh cov` runs `cargo-llvm-cov` on the workspace.
  - It writes an lcov file and a summary. The nightly job puts the summary in `$GITHUB_STEP_SUMMARY` and uploads the lcov as an artifact.
  - No threshold yet. The final report gives the measured figure per crate.
- **typos:** it runs in the PR tier. A `_typos.toml` excludes fixtures, `.hex`, KAT vectors and planning docs only where they produce real false positives; each exclusion carries a reason.
- **Hygiene test:**
  - A test in `crates/tabellarius/tests/workspace_policy.rs` (no new dependency) walks the tracked text files and refuses U+2014, emoji and CR.
  - Since there is no git history, it uses the files git would track (`git ls-files --others --cached --exclude-standard`, or an equivalent walk honoring `.gitignore`), skipping `-text` and binary files.
  - It has a live fixture proving that it fires.
  - `.gitattributes` gets `* text=auto eol=lf` at the top, with the existing byte-exact rules kept after it.
- **Dependabot:** `.github/dependabot.yml` covers:
  - `github-actions`;
  - `cargo` (root and `fuzz/`), with a cooldown, and `ignore` for the exact-pinned Stack crates that move only with the spine;
  - `docker` for `docker/` and `tests/e2e/`, with `rust` ignored because it moves with `rust-toolchain.toml`.

  All are weekly and grouped. The commit prefix follows `.claude/rules/tabellarius-git.md`: `chore(deps)`, and `ci` for actions.
- **Caching:** `scripts/check.sh` lets an environment variable replace each named volume with a bind mount. The workflows cache those directories with `actions/cache`, pinned by SHA, keyed on `Cargo.lock`, `rust-toolchain.toml` and `docker/ci.Dockerfile`. Locally nothing changes.
- **DCO and owners:**
  - a PR job checks `Signed-off-by:` on every commit of the PR and exempts `dependabot[bot]`, with no third-party action unless pinned by SHA;
  - `.github/CODEOWNERS` assigns `* @Rwx-G/maintainers` or the owner account. Use the GitHub owner login `Romain-Grosos` if no team exists, and check with `gh api` read-only.
- **Fork guard:** `if: github.event.repository.fork == false` on the nightly and audit jobs.
- **`rust-version`:** set in `[workspace.package]`, equal to the pinned toolchain's version.
- **deny:**
  - an `unknown-git` fixture under `tests/fixtures/`, built from a local git repository the test creates, with no network;
  - the `chacha20` wrapper. If `cargo deny` warns about an unused wrapper while `hickory` is absent, record the decision as a comment in `deny.toml` and report it instead.
- **THIRD_PARTY:**
  - add the CoC row;
  - widen the table rule in `THIRD_PARTY.md` and in its `supply_chain.rs` check to admit third-party documentation under CC BY 4.0, for documentation only;
  - close the deferred entry by reporting it (do not edit `deferred-work.md`).
- **Workflow lint:** every workflow change passes zizmor and actionlint (already in the PR tier). Permissions stay least-privilege per job, and `persist-credentials: false` is kept.
- **Repo state:** the GitHub repository `Rwx-G/Tabellarius` exists (private), with nothing pushed. Do not push, do not create branches, and do not change GitHub settings. Branch protection and private vulnerability reporting are set by the orchestrator after the first push.
- **Finish:** `sh scripts/check.sh` passes; author `Romain G.`; no em dash; no commit; do not edit `CHANGELOG.md`, `README.md`, `CONTRIBUTING.md` or `docs/` (a documentation agent owns them; give the new commands and tier names in the final report).

**Never:**
- no unpinned tool or action;
- no `cargo install` without `--locked` and a pinned version;
- no secret in workflows;
- no edit to `crates/*/src`, except `crates/tabellarius` test-support files if strictly needed.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Fuzz smoke | `check.sh pr` | every target runs briefly; no crash | crash fails the tier with the input saved |
| Hygiene | a file with U+2014, an emoji or CRLF | PR tier fails naming the file and line | N/A |
| typos | a misspelling in code or docs | PR tier fails | N/A |
| unknown-git | dependency from a git source | `cargo deny` fails | N/A |
| DCO | PR commit without sign-off | job fails | dependabot exempt |
| Fork | nightly scheduled on a fork | job skipped | N/A |
| Cache | second hosted run | cargo and target restored | cold build if key misses |

</frozen-after-approval>

## Code Map

- `scripts/check.sh`, `scripts/ci-image.sh`, `docker/ci.Dockerfile`, `.github/workflows/*.yml`, `.github/dependabot.yml`, `.github/CODEOWNERS`, `deny.toml`, `tests/fixtures/`, `crates/tabellarius/tests/{supply_chain.rs,workspace_policy.rs}`, `THIRD_PARTY.md`, `.gitattributes`, root `Cargo.toml`, new `fuzz/`, new `_typos.toml`.
- Spine: Test tiers and Stack rows (read-only for the agent; report wording the spine should gain).

## Tasks & Acceptance

**Execution:**
- [x] Image tools (cargo-fuzz, cargo-llvm-cov, typos) SHA-verified; `supply_chain.rs` updated.
- [x] `fuzz/` with targets and seeds; `fuzz` tier and nightly job.
- [x] `cov` tier and nightly job.
- [x] typos and hygiene test with fixtures; `.gitattributes`.
- [x] Dependabot, CODEOWNERS, DCO job, fork guards, caching, `rust-version`.
- [x] deny fixture and chacha20 decision; CoC row and rule.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then it exits 0 including fuzz smoke, typos and the hygiene test.
- Given `sh scripts/check.sh fuzz` and `sh scripts/check.sh cov`, when they run, then they exit 0 and coverage figures are reported.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.
- `sh scripts/check.sh fuzz` -- expected: exit 0.
- `sh scripts/check.sh cov` -- expected: exit 0 with a summary.

## Implementation Notes

- **Image tools** (`docker/ci.Dockerfile`): cargo-fuzz 0.13.2, cargo-llvm-cov 0.9.4 and typos 1.53.0 (the `x86_64-unknown-linux-musl` release assets, static) each come from a pinned `ARG <TOOL>_VERSION` and `ARG <TOOL>_SHA256`, checked with `sha256sum -c` before extraction; the digests are the GitHub release assets' `digest` field, cross-checked by a local download. `llvm-tools` joins clippy and rustfmt as a stable component. `supply_chain.rs` `check_ci_image` reads every `ARG` line (a second `ARG <TOOL>_VERSION` with another value fails, `a_ci_image_tool_declared_twice_fails`) and requires the `_SHA256` argument and a `sha256sum -c` line using it (`a_ci_image_tool_without_a_checked_digest_fails`). cargo-llvm-cov and typos sit in `STACK_ROWS_PENDING` until the spine gains their Stack rows; `pending_stack_rows_are_still_missing_from_the_spine` turns red then.
- **Fuzz crate** (`fuzz/`): `tabellarius-fuzz`, its own `[workspace]`, `Cargo.lock` and `deny.toml`; `arbitrary =1.5.0`, `libfuzzer-sys =0.4.13`, `rusqlite =0.43.0` (for `vfs_pages`), path dependencies on `crypto`, `store` (feature `fuzzing`), `types` and `vfs`. Targets: `blob_open` (`BlobHeader::parse` and the three openers on arbitrary bytes), `blob_seal` (a blob, item or queue blob sealed from a fuzzer-chosen plaintext plus up to `MAX_EXTRA_CHUNKS` whole chunks, opened again and compared), `wrapped_key`, `master_key_credential`, `server_keys` and `op_envelope` (through `tabellarius_store::fuzzing`, see below), `op_payload` (decode and re-encode round trip), `ids`, `vfs_database` and `vfs_wal` (arbitrary database file or WAL, read through the VFS with `PRAGMA integrity_check`), `vfs_pages` (a fuzzer-chosen plaintext page written over a page of a fixed `notes` database through `sqlite_dbpage`, so the VFS seals it with the fixture key into the database file or the WAL, then opened and read again: SQLite's page parsing sees arbitrary content after decryption).
- **Store entry points** (`crates/store/src/fuzzing.rs`, feature `fuzzing`): `decode_server_keys(bytes, master_keys)` (the decoder `Store::open` uses, returns the newest server DEK generation) and `decode_envelope(bytes)` (returns the canonical re-encoding; the target checks it decodes to itself). The slow targets went from about 150 and 1,200 runs a second (through `Store::open` and `Store::replay`) to direct calls. `the_binary_graph_enables_no_test_only_feature` (`workspace_policy.rs`) runs `cargo tree -p tabellarius -e normal,build --target all` and refuses every feature of `TEST_ONLY_FEATURES` in it, each of which must be declared by a workspace crate (`a_test_only_feature_in_the_binary_graph_fails` proves the parser).
- **Seeds** (`fuzz/seeds/<target>`, `fuzz/fixtures/`): sealed with fixed keys under `fuzz/fixtures` and a fixed two-generation master credential in `fuzz/src/lib.rs`. `fuzz/tests/seeds.rs` checks that the `[[bin]]` names, the `fuzz_targets/` stems and the `seeds/` directories are one set and every target has seeds; derives the op, ids, wrapped-key, credential and `blob_seal` seeds and refuses a stale file (each structured seed round-trips through `arbitrary`); checks that every golden envelope decodes and is canonical, every `server_keys` seed decodes through `decode_server_keys` (a specific success, so no earlier refusal can empty the target), sealed seeds open, the vfs seeds hold their rows, and each `vfs_pages` seed is written through `sqlite_dbpage` and reads back the `notes` rows. `TABELLARIUS_WRITE_SEEDS=derived` rewrites the derived seeds (after a new op variant or golden envelope), `=all` also the fixture keys and sealed seeds (after a format change).
- **Tiers** (`scripts/check.sh`): `fuzz` runs every `cargo fuzz list` target (an empty or failing list fails) for `TABELLARIUS_FUZZ_SECONDS` (600 unless set) on `MIRI_TOOLCHAIN`, `--target x86_64-unknown-linux-gnu`, `--target-dir /target/fuzz`, with `-timeout=$FUZZ_INPUT_TIMEOUT` (10 seconds: libFuzzer's default of 1200 would let one slow input eat the job; the slowest targets take milliseconds an input); a crash or timeout fails the tier once every target ran and leaves the input in `fuzz/artifacts/<target>`. `TABELLARIUS_FUZZ_SECONDS` and `PR_FUZZ_SECONDS` must be whole numbers above zero (`require_seconds`). The PR tier adds fmt, clippy, tests and `cargo deny --config fuzz/deny.toml` on the fuzz crate, `typos`, and the fuzz smoke (`PR_FUZZ_SECONDS`, 30). `audit` adds `fuzz/Cargo.lock`. `cov` runs `cargo llvm-cov --workspace --locked --lcov` and writes a per-crate table to `target/coverage/summary.md`, whose total counts every source file of the report; a report without a crate row or without a counted line fails the tier. On a Linux host the outputs left in the work tree (`fuzz/corpus`, `fuzz/artifacts`, `target/coverage`) are handed back to the caller's uid and gid by an exit trap in the container (`TABELLARIUS_HOST_OWNER`); the host's `CI` is passed into the container.
- **Hygiene** (`workspace_policy.rs`): every file of `git ls-files --cached --others --exclude-standard` that is not `-text` is scanned for a carriage return, U+2014 and emoji, each finding naming file and line. Files with a text extension or name (`TEXT_EXTENSIONS`, `TEXT_FILE_NAMES`) are always scanned and a NUL in one fails; other files are skipped when git would call them binary. An unreadable file fails; symbolic links and files gone from the work tree are skipped; non-UTF-8 paths are read byte for byte. Outside a git work tree the test skips with a message, except with `CI=true`, where it fails (`outside_a_work_tree_the_hygiene_check_skips_except_in_ci`). Emoji are characters with `Emoji_Presentation`, `Extended_Pictographic` characters followed by U+FE0F, keycaps (U+20E3), the zero width joiner and tag characters, from tables generated from Unicode 17.0 `emoji-data.txt` (`tests/common/emoji_data.rs`, source and SHA-256 recorded); `emoji_are_told_from_text_symbols` covers positives and text-presentation negatives (U+2713, (c), (R), U+26A0 without VS16). The live fixture is a scratch git repository with the real `.gitattributes` and `.gitignore`, fuzzing output, a NUL in a `.rs`, a non-UTF-8 name and an index entry turned into a directory.
- **typos** (`_typos.toml`): `ignore-hidden = false`, so `.github`, `.cargo` and hidden planning folders are read; exclusions are spike results, the generated sprint status and the binary fuzz inputs; each ignore pattern or word names the false positive it covers (protocol words, RFC test vectors, crate names, a mockup's pane class, "Nd left", the Latin `Capitalis`).
- **Dependabot** (`.github/dependabot.yml`): weekly, one group and a 7-day cooldown per ecosystem; github-actions with `chore(ci)`; cargo on `/` and `/fuzz` ignoring the exact pins; docker on `/docker`, `/tests/e2e/peer-mta`, `/tests/e2e/runner` ignoring `rust`; docker-compose on `/tests/e2e`; `chore(deps)` otherwise. The policy derives each set from the tree; an ignored `dependency-name` counts only under `ignore:` and only when no `versions:` or `update-types:` narrows it (`only_an_unqualified_ignore_counts`).
- **Shared crates** (`crates_shared_with_the_fuzz_crate_have_the_same_versions`): a registry crate both lock files hold resolves to the same versions in each.
- **DCO** (`scripts/dco.sh`, job `dco` of `pr.yml`, on pull requests and pushes to main): every commit of `base..head`, merges included, needs a `Signed-off-by:` trailer equal to its author; a base of zeros (a new branch) checks every commit the head reaches; a range git cannot resolve or that holds no commit fails. Dependabot's commits are exempt only when the workflow vouches through the environment (`DCO_PR_AUTHOR` is `dependabot[bot]` and `DCO_HEAD_REPOSITORY` equals `DCO_REPOSITORY`, or `DCO_EVENT` is `push`), and then only commits whose author is Dependabot's identity. Tests: `a_commit_without_its_authors_sign_off_fails_the_dco_check`, `dependabot_is_exempt_only_when_the_workflow_vouches_for_it`, `a_merge_commit_is_checked_like_any_other`, `a_range_without_commits_fails_the_dco_check`, `a_new_branch_checks_every_commit_it_reaches`.
- **Fork guard**: every job of a scheduled workflow carries exactly `if: github.repository == '<owner/name>'`, the name derived from `[workspace.package] repository`; a condition that only contains it fails (`a_scheduled_job_without_the_exact_guard_fails`). A schedule is found in block or flow style, quoted or not, with trailing comments, and not in comments or string values (`a_schedule_is_found_in_every_yaml_style`).
- **Caching**: `TABELLARIUS_CACHE_DIR` bind-mounts `target`, `cargo-registry` and `advisory-db` under it instead of the named volumes, with `CARGO_INCREMENTAL=0`. Three caches, documented in `pr.yml`: the registry (with the advisory database), shared by every job and keyed on both lock files; one build output cache, keyed on the stable toolchain and CI image, the nightly of `scripts/check.sh` (read by a step from `MIRI_TOOLCHAIN`) and both lock files, with a restore key on the toolchains; and the nightly fuzzing corpus, a rolling key per run restored from the newest. The PR gates save the registry and build caches only on a push to main (`actions/cache/restore` and `actions/cache/save` v6.1.0, `55cc8345863c7cc4c66a329aec7e433d2d1c52a9`); pull requests and nightly jobs only restore them; the corpus is saved from main or the schedule. Failing fuzz inputs are uploaded with `if: failure() || cancelled()` from the PR gates and the nightly fuzz job, the lcov report from the coverage job (`actions/upload-artifact` v7.0.2, `cf430e030ddbb5b0abf93d22962f4752f3646cd9`). zizmor and actionlint pass.
- **Ownership and MSRV**: `.github/CODEOWNERS` assigns `* @Romain-Grosos`. `rust-version = "1.100.1"` in `[workspace.package]`, inherited by every crate and compared with `rust-toolchain.toml`.
- **deny**: `tests/fixtures/deny-unknown-git` is committed to a scratch git repository at test time and depended on by `git = "file://..."`; `a_git_dependency_fails_the_source_check` expects `cargo deny check sources` to fail naming it, without network. `chacha20` gets `wrappers = ["rand"]` (owner decision); cargo deny reports it as an unused wrapper until hickory-resolver lands, a warning that does not fail. The root `deny.toml` has no license exception (`the_root_policy_refuses_ncsa` runs it on the fuzz crate and expects NCSA refused); `fuzz/deny.toml` is the root policy plus the `libfuzzer-sys` NCSA exception and `tabellarius-fuzz` as a `rusqlite` wrapper, and `the_fuzz_deny_policy_is_the_root_policy_plus_fuzz_only_exceptions` refuses any other difference and any exception for a crate the root lock holds.
- **Contributor Covenant**: `THIRD_PARTY.md` admits third-party documentation under `CC-BY-4.0` into a Markdown file only, and gains the `CODE_OF_CONDUCT.md` row (EthicalSource/contributor_covenant, tag 2.1, `8a3be1350b07f38b53bbc7073f765a48c4c53ce1`); the file carries the matching provenance header. `supply_chain.rs` `DOCUMENTATION_LICENSES` implements the rule; the policy fixture gains `guide.md` (passes) and `code-cc.txt` (fails).
- **Scratch directories**: the policy tests' scratch directories (`tests/common` `scratch_dir`) carry the process id and a random suffix and are removed on drop, so runs sharing a target directory never meet.
- **Runs** (2026-12-21, after the review patches): `sh scripts/check.sh` exit 0 (fuzz smoke 30 s on every target, typos over hidden files, hygiene, zizmor and actionlint clean). `TABELLARIUS_FUZZ_SECONDS=60 sh scripts/check.sh fuzz` exit 0 on every target `cargo fuzz list` gives; `vfs_pages` is the slowest, at about 130 runs a second. `sh scripts/check.sh cov` exit 0: line coverage crypto 99.3%, store 93.2%, tabellarius 80.4%, types 94.4%, vfs 90.0%, total 93.2%.
- **Derived fuzz lock (2026-12-22)**: `fuzz/Cargo.lock` is no longer committed. The first Dependabot pull requests updated `/` and `/fuzz` in one group, but Dependabot resolves each lock file on its own: tokio went to 1.55.0 in `Cargo.lock` and to 1.54.2 in `fuzz/Cargo.lock`, and `crates_shared_with_the_fuzz_crate_have_the_same_versions` failed, which would recur every week. `scripts/check.sh` now defines `derive_fuzz_lock` in every container script (copy `Cargo.lock` to `fuzz/Cargo.lock`, then `cargo update --manifest-path fuzz/Cargo.toml --workspace`, which keeps every root entry the fuzz graph uses at its version, adds the fuzz-only crates and drops the rest); the PR tier calls it before the workspace tests (they read the fuzz lock and run `cargo deny` on the fuzz crate), and the fuzz, audit and cov tiers call it before their cargo steps, which stay `--locked`. On the lock committed until then, the derivation is byte-identical to it. `.gitignore` lists `fuzz/Cargo.lock`; Dependabot's cargo updates cover `/` only; the policy test no longer requires a Dependabot entry for the derived lock (`dependabot_drifting_from_the_tree_fails` checks that naming `/fuzz` again fails), reads it through `read_fuzz_lock`, which names `scripts/check.sh` when it is missing, and keeps the shared-version check as the guard of the derivation. The workflow caches key on `Cargo.lock` and `fuzz/Cargo.toml`. Fuzz-only crates (`arbitrary`, `derive_arbitrary`, `libfuzzer-sys`) are resolved at derivation time; the two the manifest names are exact pins.

## Review triage (2026-12-21)

Three reviewers ran on the diff: Blind Hunter (BH), Edge Case Hunter (ECH) and Verification Gap (VG). Every finding below is patched in this cycle. The only exceptions are the items marked "verify on first hosted run": they cannot be proven locally and are checked on the first GitHub run.

| # | Finding | Source | Decision |
|---|---------|--------|----------|
| Q1 | The Dependabot DCO exemption trusts the commit author string, which anyone can forge. | BH, ECH | patch: exempt only when the PR author login is `dependabot[bot]` and the head repository is this repository, passed through `env`. |
| Q2 | `--no-merges` leaves merge commits unchecked, so an evil merge can carry unsigned changes. | BH, ECH | patch: check every commit. |
| Q3 | `dco.sh` passes when `git rev-list` fails or finds no commit. | BH, ECH, VG | patch, with a test using an unknown SHA. |
| Q4 | The fuzz tier passes when `cargo fuzz list` fails or is empty. A target missing from `[[bin]]` is never fuzzed. | BH, ECH, VG | patch: the script fails on an empty or failed list; `seeds.rs` checks that `[[bin]]`, `fuzz_targets/` and `seeds/` match. |
| Q5 | The nightly corpus is thrown away every night, so 10-minute runs never build on each other. | BH, VG | patch: cache `fuzz/corpus` across nights with a rolling key, saved from `main` only, and fix the comment. |
| Q6 | The AEAD targets stop at the tag check, so nothing reaches the parsing that follows decryption. | BH | patch: seal-then-open targets with plaintext chosen by the fuzzer. |
| Q7 | The fork guard may be null-coerced on schedule, and the policy test only matches a substring. | BH, ECH, VG | patch: `github.repository == 'Rwx-G/Tabellarius'`, and the test requires an exact match. |
| Q8 | Crash inputs are lost on timeout or cancel. There is no libFuzzer `-timeout`, and the PR gates job uploads no artifact. | BH, ECH | patch. |
| Q9 | `TABELLARIUS_FUZZ_SECONDS` is not validated: 0 means unlimited, and other values are shell-interpreted. | BH | patch. |
| Q10 | The `server_keys` seed check accepts any error. | BH | patch: assert the specific expected failure. |
| Q11 | Cache design: five multi-GB exact keys, no restore-keys, toolchain missing from the key, pressure on the 10 GB quota. | BH, ECH, VG | patch, then verify the restore on the first hosted runs. |
| Q12 | The Dependabot ignore parser counts any `dependency-name` and drops qualifiers. | BH | patch. |
| Q13 | `fuzz/Cargo.lock` can drift from the root lock on shared packages. | BH | patch: a policy test requires the shared packages to have equal versions. |
| Q14 | Hygiene scan: unreadable files are skipped, and a single NUL hides a text file. | BH, ECH | patch: an unreadable file fails; known text extensions are always scanned. |
| Q15 | The emoji detection is incomplete and refuses non-emoji symbols. | BH, ECH | patch: Emoji_Presentation, or Extended_Pictographic followed by VS16, plus keycap, ZWJ and tag sequences; table pinned to a Unicode version. |
| Q16 | The NCSA exception applies to the root graph too. | BH | patch: a separate `fuzz/deny.toml` carries it, and the root `deny.toml` does not. |
| Q17 | Commits pushed to `main` without a PR are not DCO-checked. | BH | patch: run DCO on push over before..after. |
| Q18 | The coverage summary can be empty or partial and still exit 0. | BH, VG | patch: fail when the total row is missing; the total covers every source. |
| Q19 | `typos` skips hidden files. | ECH | patch: `ignore-hidden = false`. |
| Q20 | Outputs written into the bind-mounted tree are owned by root on Linux hosts. | ECH | patch. |
| Q21 | The hygiene test panics outside a git checkout or on a non-UTF-8 file name. | ECH | patch. |
| Q22 | Duplicate `ARG` lines in the Dockerfile are not all checked. | ECH | patch. |
| Q23 | A `schedule` written in flow style is not detected. | ECH | patch. |
| Q24 | The `supply_chain.rs` scratch directories under the shared `/target/tmp` flake. | implementer | patch: unique per-process directories. |
| Q25 | `server.keys` and the op envelope are reachable only through slow paths (about 1,100 runs/s). | implementer | patch: a `fuzzing` feature in `crates/store` exposes the decoders, absent from the production graph. |
| V1 | PR job timeout, cache restore and fork skip are unmeasured. | VG | verify on first hosted run |
| V2 | The DCO script runs from the PR's own tree. | VG | accepted: CODEOWNERS covers `scripts/`. |
