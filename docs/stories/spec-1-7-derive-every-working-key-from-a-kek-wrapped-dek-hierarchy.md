---
title: 'Story 1.7: Derive every working key from a KEK-wrapped DEK hierarchy'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s2-pages/VERDICT.md'
  - '{project-root}/docs/stories/spec-1-1-scaffold-the-cargo-workspace-with-an-enforced-layer-allow-list.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** FR-60 and AD-9 put every stored byte under 256-bit keys that the Master key (KEK) wraps, with working keys derived from DEKs and handed out only as opaque handles. No `crypto` crate exists yet, so nothing loads the KEK, wraps a DEK or derives a working key, and every later store, VFS and blob story depends on it.

**Approach:** Create the `crypto` crate (L2, depends only on `types`, aws-lc-rs as its only cipher provider): load KEK generations from the systemd credential, create and wrap DEKs and the blob-id key, re-wrap on KEK rotation, derive working keys with HKDF-SHA-256 from a closed label list, and hand out opaque, non-`Debug`, zeroizing seal and MAC handles. The prerequisite "S1 verdict recorded" is relaxed (owner autonomy grant 2026-12-20): nothing here persists state or depends on the storage engine.

## Boundaries & Constraints

**Always:**
- New crate `crates/crypto`, package `tabellarius-crypto`, `#![forbid(unsafe_code)]`, workspace metadata like `crates/types`. Dependencies: `tabellarius-types`, aws-lc-rs 1.19.0, zeroize 1.9.2, thiserror 2.0.21 (all Stack rows, added to `[workspace.dependencies]`); the workspace policy tests (layers, supply chain, unsafe roots, naming) keep passing, updated only where they enumerate landed crates.
- Credential: the KEK set comes only from `$CREDENTIALS_DIRECTORY/tabellarius-master-key`. Format (this story fixes the spine's `[ASSUMPTION]`): UTF-8 text, one KEK generation per line, `<generation u32 decimal> <64 lowercase hex>`, LF line ends, generations strictly increasing, at least one line; the current KEK is the highest generation. Missing directory, missing or unreadable file, or any malformed line fails with an error naming the credential and the line number, never with a fallback key and never echoing key material.
- KEK bytes never leave `crypto`: no API returns them, nothing logs them, no type holding them implements `Debug`, `Display`, `Clone` or serde traits, and they are zeroized on drop.
- DEKs (server DEK, per-account DEK generations, the `shadow/` DEK) and the per-account blob-id key are 256 bits from the aws-lc-rs RNG and leave `crypto` only wrapped. The wrapped form records format version, algorithm (AES-256-GCM-SIV), KEK generation id, key kind, key generation (24-bit, the S2 page-format width) and nonce, and is sealed under a wrapping key derived from the KEK by HKDF-SHA-256 with a fixed wrapping label; the header fields and a caller-supplied context (so `server.keys` can bind its file header and entry index, S2 format v1) are the associated data. Unwrapping with another KEK generation, another context, or after any bit flip fails with a typed error.
- KEK rotation re-wraps a wrapped key under another loaded KEK generation without exposing it; the key generation and every derived working key stay the same.
- Working keys: HKDF-SHA-256 from a DEK and a label from a closed enum in `crypto` (page encryption, WAL frame mask, blob sealing, audit MAC, server token key, server URL key, daily log pseudonym); no API derives anything else from the KEK. Derivation is deterministic per (DEK, label) and distinct across labels.
- Callers outside `crypto` get opaque handles (an AEAD seal handle and a MAC handle at least) that expose no bytes, implement neither `Debug` nor `Clone`, and zeroize on drop. Compile-fail tests (rustdoc `compile_fail` doctests, no new dependency) show `Debug` formatting and byte access do not compile.
- Crate docs state that `crypto` offers no asymmetric key-wrapping API and that any asymmetric wrapping added later must be hybrid ML-KEM plus X25519 (FR-60, AD-10).
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]` gets an entry; author `Romain G.`; no em dash; no commit.

**Never:** no new dependency outside those named, no `unsafe`, no key material in error messages, logs or test snapshots, no persistence (no file written by `crypto`), no other crate added to the workspace.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Load | credential with generations 1 and 2 | both loaded, current is 2 | N/A |
| No credential | `$CREDENTIALS_DIRECTORY` unset, or file missing | startup error naming `tabellarius-master-key` | no fallback |
| Malformed | short hex, uppercase hex, duplicate or decreasing generation, trailing garbage, empty file | error naming the credential and line | no key bytes echoed |
| Wrap / unwrap | new account DEK | round trip under its KEK generation | N/A |
| Wrong KEK / context / flip | unwrap under generation 1 what generation 2 wrapped; other context; one bit flipped anywhere | typed error, no key | N/A |
| Rotation | re-wrap a DEK from KEK 1 to KEK 2 | same working keys; data sealed before still opens | N/A |
| Labels | one DEK, every label | deterministic per label, all distinct | N/A |
| Handles | `format!("{:?}", handle)`, byte access | does not compile | compile_fail doctest |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-9 (L205-216: Hierarchy, Handles, Keyed lookups), AD-10 (L218-227: provider, At rest), AD-2 layer table (`crypto` L2, depends only on `types`), Stack rows aws-lc-rs, zeroize, thiserror.
- `layers.toml` `[crates.crypto]`; `crates/types/` and `crates/tabellarius/tests/workspace_policy.rs`, `supply_chain.rs` (stories 1.1, 1.2): the checks a new crate must pass.
- `spikes/s2-pages/src/keys.rs`, `page.rs` (story 1.4): the `server.keys` v1 entry layout, 24-bit generation, GCM-SIV wrapping to stay compatible with.

## Tasks & Acceptance

**Execution:**
- [x] `Cargo.toml` workspace dependencies; `crates/crypto/{Cargo.toml,src/}`: credential loader, key kinds and wrapped form, rotation, label enum and HKDF, handles, crate docs.
- [x] Unit tests and `compile_fail` doctests for every matrix row; workspace policy tests updated only where they list landed crates.
- [x] `CHANGELOG.md` `[Unreleased]` entry.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (including the matrix rows) and `cargo deny` pass.
- Given the crate's public API, when it is read, then no function returns KEK, DEK or working-key bytes, and every handle type is non-`Debug`, non-`Clone` and zeroizing.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- **No `tabellarius-types` edge.** Nothing in `types` is used yet, and cargo 1.100 warns on an unused dependency (`cargo::unused_dependencies`), so the crate depends only on aws-lc-rs, zeroize and thiserror. The implicit `types` edge stays allowed for the first story that needs it.
- **KEK bytes are never stored.** Each KEK line is decoded into a zeroizing buffer and turned at once into its wrapping key (HKDF-SHA-256, salt `tabellarius kek`, info `tabellarius key wrapping v1`, AES-256-GCM-SIV); `MasterKeys` keeps only those wrapping keys, keyed by generation.
- **Wrapped form, version 1**, 70 bytes: `version || algorithm || kind || kek_generation u32 || key_generation u24 || nonce 12 || ciphertext 32 || tag 16`; associated data is the 10-byte header then the caller context. Kind codes: server DEK 1 (its `server.keys` v1 code), 2 and 3 left to the lookup and signing keys of `server.keys`, account DEK 4, shadow DEK 5, blob-id key 6 (generation always 0: `create_key` refuses another).
- **Deliberate divergence from the S2 `server.keys` v1 entry.** The wrapped form leads with version and algorithm, uses the HKDF info `tabellarius key wrapping v1` (S2: `server.keys-v1`) and has a fixed length; it is the production format and supersedes the spike's. `crypto` cannot yet build every `server.keys` entry: the lookup key (code 2) and the Ed25519 checkpoint signer (code 3, with its signer handle) have no `KeyKind`; `deferred-work.md` names stories 1.10 and 12.8.
- **Rotation.** `rewrap(wrapped, context, target_context)` re-wraps only under the current KEK generation, so a rotation cannot move a key back to an older one; it takes the old and the new context, because a `server.keys` entry's index and the file's count change during a rotation.
- **Labels are two closed enums**, `SealLabel` and `MacLabel`, so a label cannot be asked for the wrong handle type. Each entry carries its HKDF info, the DEKs it is derived from (any DEK: page encryption, blob sealing, WAL frame mask; server DEK only: audit MAC, server token, server URL, daily log pseudonym) and whether a scope is required (page, blob, WAL mask: the database or the blob; daily log pseudonym: the day). Other combinations fail with `LabelNotForKind` or `ScopeRequired`. Both and `KeyKind` come from one `closed_enum!` entry list that also generates `ALL`; the tests pin every table as known answers.
- **Scope in the derivation** (HKDF info = label `\0` scope): S2 requires one page key and one WAL mask key per database and DEK generation, and the server DEK serves both `global.db` and `queue.db`. Blob sealing needs the scope because AES-256-GCM with random 96-bit nonces is bounded to about 2^32 seals per key (NIST SP 800-38D 8.3): one key per blob. Derivation is deterministic per (DEK, label, scope).
- **Zeroization.** The DEK lives in a heap box of `Zeroizing`; derivation, unwrapping and the credential parser write into caller-owned zeroizing buffers; the credential is read into one pre-sized allocation; the wrap buffer is zeroizing too. `SealKey` and `MacKey` hold only aws-lc key objects, cleansed by aws-lc on free (checked on aws-lc-sys 0.47.0; CONTRIBUTING asks to re-check on each aws-lc-sys bump). The crate docs say what is not covered: compiler copies in registers or spilled stack slots.
- **Credential loading and parsing**: the file must be a regular file (a FIFO or directory is refused before it is opened) of at most 64 KiB (`MAX_CREDENTIAL_LEN`). A missing final LF is accepted; CR, empty lines, more than one space before the key, leading zeros and signs in the generation, non-hex or non-ASCII key characters, an all-zero key and a key repeated across generations (compared in constant time) are refused. An empty or relative `$CREDENTIALS_DIRECTORY` is refused.
- **Known answers** were computed outside the crate (Python standard library HKDF and HMAC, pyca/cryptography AES-GCM and AES-GCM-SIV on OpenSSL): HKDF output per label, one seal per algorithm, one HMAC, and the checked-in fixture `crates/crypto/tests/fixtures/wrapped-account-dek-v1.hex` (an account DEK wrapped under a fixed test KEK, generation 7), which must keep unwrapping to the DEK of the HKDF answers.
- **aws-lc-rs features**: `default-features = false, features = ["aws-lc-sys"]`, which drops `untrusted` from the lock. aws-lc-rs held at 1.19.0 and aws-lc-sys at 0.47.0 with `cargo update --precise`.
- **Supply chain**: the two-version `aws-lc-sys` fixture (`tests/fixtures/deny-aws-lc-sys-versions`) proves the single-version rule; the git-source fixture stays deferred (it needs a fetched repository).
- **Compile-fail doctests** (15) cover `Debug`, `as_ref`, indexing and `clone` on `MasterKeys`, `Dek`, `SealKey` and `MacKey`, each beside a positive doctest. Each snippet was also compiled on its own outside the repository: every one fails with the intended error (E0277 no `Debug`, E0599 no `as_ref`, E0608 no indexing, E0308 for `clone` on a non-`Clone` type).
- Verified: `sh scripts/check.sh` exit 0.

## Spec Change Log

## Review Triage Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Server-only labels derivable from account and shadow DEKs | high | `seal_key`/`mac_key` accept any label on any kind | patch |
| 2 | BlobIdKey accepts a non-zero generation | medium | AD-9: the blob-id key never rotates | patch |
| 3 | `rewrap` can target an older KEK generation | high | target unchecked against current | patch |
| 4 | Zero or duplicate KEKs accepted; FIFO or huge credential read unbounded; double space misreported | medium | `parse_line`, `fs::read` | patch |
| 5 | GCM random-nonce bound for BlobSealing undocumented and unenforced; docs steer to one key per DEK | high | NIST SP 800-38D, empty scope in the example | patch |
| 6 | Short input to `open` reported as authentication failure | low | no length check before the tag split | patch |
| 7 | Plaintext key in a plain buffer in `wrap`; stack copies in `Dek::new` | medium | `sealed` array, `Zeroizing::new(*key)` | patch |
| 8 | aws-lc cleansing claim tied to 0.47.0 under a caret requirement | low | `aws-lc-rs = "1.19.0"` | patch (doc and review note; exact-pins mirrors AD-24) |
| 9 | aws-lc-rs default features pull unused ring compatibility | low | `untrusted` in the lock | patch |
| 10 | No known-answer tests for algorithm mapping, wrapped header, kind codes, HKDF output, stored fixture; header errors asserted only as `is_err`; weak Debug test | high | round trips only | patch |
| 11 | Unreachable `GenerationTooLarge` and `NoGeneration` paths | low | 24-bit read; earlier empty-body return | patch |
| 12 | Deferred aws-lc-sys single-version fixture due at this story | medium | `deferred-work.md` item from spec 1.2 | patch |
| 13 | `server.keys` kinds 2 and 3 and the signer handle missing; layout differs from S2 | medium | AD-9 Handles, `spikes/s2-pages/src/keys.rs` | patch (record divergence, defer the kinds) |
| 14 | No caller-supplied nonce for the S2 nonce pool | low | `SealKey::seal` draws per call | defer (story 1.9 owns the consumer) |
