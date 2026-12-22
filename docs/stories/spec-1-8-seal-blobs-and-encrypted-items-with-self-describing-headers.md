---
title: 'Story 1.8: Seal blobs and encrypted items with self-describing headers'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-7-derive-every-working-key-from-a-kek-wrapped-dek-hierarchy.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** FR-60 and AD-9 (Items) require every message body and attachment to be sealed under the account's keys, each item recording its format version, algorithm and key generation, with identifiers that reveal nothing about the content. Story 1.7 gives DEKs and opaque working-key handles, but nothing yet seals a stream, binds chunks to their blob, or computes a blob id.

**Approach:** Extend `crypto` with a streaming blob format (a self-describing header, then 64 KiB AES-256-GCM chunks), a keyring of DEK generations that opening consults, an in-memory item form for small values, and the blob id (HMAC-SHA-256 of the plaintext under the blob-id key, lowercase base32). Each blob gets a random per-blob salt in its header; the blob-sealing key is derived from the DEK with that salt as the 1.7 scope, so a chunk spliced from another blob opens under the wrong key and fails, and nonces can be the chunk counter without any random-nonce bound.

## Boundaries & Constraints

**Always:**
- Code lives in `crates/crypto` (no new crate, no new dependency, `#![forbid(unsafe_code)]` kept). Base32 is written in the crate (RFC 4648 alphabet, lowercase, no padding).
- **Header, version 1:** `format version u8 || algorithm u8 (AES-256-GCM) || DEK kind u8 || DEK generation u24 || blob salt 32 bytes (random, aws-lc-rs RNG)`, then the chunks. The sealing key is `Dek::seal_key(SealLabel::BlobSealing, salt)`. A chunk is `ciphertext || 16-byte tag`; every chunk but the last carries exactly 64 KiB of plaintext; the last carries 0 to 64 KiB (an empty plaintext is one empty final chunk). Chunk `i` uses the 96-bit big-endian nonce `i` and associated data `header || i u64 big-endian || final flag u8`. The header is authenticated by every chunk.
- **Integrity:** a removed, truncated, reordered, duplicated or extra chunk, a moved final flag, a damaged header, or a chunk taken from another blob (even under the same DEK and at the same index) fails with a typed integrity error. The streaming opener hands out a chunk's plaintext only after that chunk authenticates; a damaged chunk yields no plaintext of its own, and the error at the end of the stream (missing final chunk, data after it) tells the caller the whole blob is invalid. The in-memory item opener returns no plaintext at all unless every chunk authenticates.
- **Streaming bound:** sealing and opening work over `std::io::Read` / `std::io::Write` and hold one chunk buffer (64 KiB plus tag) beyond the caller's buffers whatever the blob size; a 50 MB blob is a test case.
- **Keyring:** a keyring holds the DEK generations of one kind and one owner (one account, or the server); sealing uses the newest; opening selects the DEK by the header's kind and generation. An unknown format version, an unknown algorithm, a kind that does not match the keyring, or a generation the keyring does not hold fails with a typed error that names the version, algorithm, kind or generation, never a panic. A generation is retired only by the caller dropping it from the keyring.
- **Re-seal:** re-sealing a blob under a newer generation is open-then-seal through the same streaming bound; the blob id stays the same because it depends only on plaintext and the blob-id key.
- **Blob id:** HMAC-SHA-256 of the plaintext under the account's blob-id key (`MasterKeys::unwrap_blob_id_key`), rendered as 52 lowercase base32 characters; computed while sealing (one pass) and also on its own over a reader. The same plaintext under two blob-id keys yields unrelated ids. A `BlobId` type parses and renders that form and refuses anything else; it exposes no plaintext information beyond the MAC.
- Error messages and `Debug` output carry no key material and no plaintext.
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]` entry; author `Romain G.`; no em dash; no commit.

**Never:** no new dependency, no file I/O of its own (callers supply readers and writers; temp file, fsync and rename belong to story 1.15), no random-nonce GCM chunks, no API that returns a working key's bytes, no change to the 1.7 wrapped-key format.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sizes | 0 B, 1 B, 64 KiB - 1, 64 KiB, 64 KiB + 1, 3 x 64 KiB, 50 MB | round trip, same bytes | N/A |
| Streaming bound | 50 MB through a reader yielding odd-sized pieces | buffers stay one chunk throughout | N/A |
| Tamper | chunk removed, truncated, reordered, duplicated, appended; final flag moved; header byte flipped; any bit flipped | typed integrity error; no plaintext from the damaged chunk on | N/A |
| Splice | chunk `i` of blob A placed at index `i` of blob B, same DEK | integrity error | N/A |
| Header | unknown version, unknown algorithm, wrong kind, generation absent from the keyring | typed error naming it | never a panic |
| Rotation | sealed under generation 1, keyring now 1 and 2 | still opens; new seals use 2; re-seal moves it to 2 with the same blob id | N/A |
| Blob id | same plaintext, two accounts; same plaintext, re-sealed | two unrelated ids; same id | malformed id text refused |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-9 (L205-216, Items), AD-10 (L218-227), AD-8 (write ordering, for what stays out of scope), AD-4 (`blobs/ab/cd/<blob-id>` uses the rendered id).
- `crates/crypto/src/` (story 1.7): `working.rs` (`Dek::seal_key`, `SealLabel::BlobSealing` requires a scope), `handle.rs` (`SealKey`, crate-internal `seal_with_nonce`, `MacKey`), `wrapped.rs` (`KeyKind`, `KeyGeneration`), `error.rs`, `tests.rs`, crate docs in `lib.rs`.

## Tasks & Acceptance

**Execution:**
- [x] `crates/crypto/src/`: keyring, blob header, streaming sealer and opener, in-memory item seal and open, incremental MAC on `MacKey`, `BlobId` with base32, typed errors; crate docs describe the blob format version 1 byte by byte.
- [x] Tests for every matrix row, plus known-answer tests: a fixed DEK, salt and plaintext give fixed header and chunk bytes (computed outside the crate), a fixed blob-id key and plaintext give a fixed id, and a checked-in sealed fixture keeps opening.
- [x] `CHANGELOG.md` `[Unreleased]` entry.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (including every matrix row and the known answers) and `cargo deny` pass.
- Given the 50 MB case, when it seals and opens, then a test asserts the sealer's and opener's buffers never exceed one chunk plus tag.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- **Modules.** `blob.rs` (header, chunk key, streaming sealer and opener, re-seal, items), `blob_id.rs` (`BlobId`, base32), `keyring.rs`; `IncrementalMac` (`MacKey::incremental`) in `handle.rs`; `BlobError` (with `SealerPoisoned`), `IntegrityError`, `BlobIdError` and five keyring variants of `CryptoError` (with `RetiringNewestGeneration`) in `error.rs`. Public surface: `Keyring`, `BlobHeader`, `BlobSealer` (a `Write` adapter with `read_from` and `finish`), `seal_blob`, `open_blob(keyring, expected_id, ..)`, `reseal_blob(keyring, blob_id, ..)`, `seal_item(keyring, context, ..)`, `open_item(keyring, context, ..)`, `BlobId`, `BLOB_HEADER_LEN`, `BLOB_SALT_LEN`, `CHUNK_LEN`, `BLOB_ID_LEN`.
- **Header v1, 38 bytes:** `version 1 || algorithm 2 || kind code || generation u24 || salt 32`. The algorithm byte is a `SealAlgorithm` code shared by every stored format (`SealAlgorithm` is now a `closed_enum`: GCM-SIV 1, GCM 2), so code 1 always means GCM-SIV; the wrapped-key format keeps its bytes (it already wrote 1 for GCM-SIV; its known answer and fixture still pass). A blob header with code 1 is refused as `UnknownAlgorithm(1)`. `KeyGeneration` gained crate-internal 24-bit codecs used by both headers.
- **Chunk key and nonce:** `Dek::seal_key(BlobSealing, salt)`, nonce `0u32 || index u64` big-endian, associated data `header || index u64 || final u8`. The `BlobSealing` and `NONCE_LEN` docs no longer describe blob keys as random-nonce keys.
- **Final-chunk binding (review fix).** The final chunk's associated data appends `binding type u8 || binding`: type 1 and the 32-byte blob id MAC for a blob, type 2 and the caller's context for an item. The blob id is known at `finish`, so streaming is unchanged; `open_blob` and `reseal_blob` take the expected id, so a whole blob stored under another blob's id fails at its final chunk (`IntegrityError::Chunk`, indistinguishable from damage there), its inner chunks having been handed out as for any late failure. `seal_item` / `open_item` take a context (table, row, field), so a value moved to another record fails. The binding type keeps the two forms apart: a blob never opens as an item, even with the id's bytes as context. `open_item` therefore no longer opens blobs held in memory. Nothing was persisted yet, so the version stays 1 and the known answers and fixture were regenerated.
- **Sealer poisoning (review fix).** After a failed output write the chunk buffer holds ciphertext with the index not advanced, so a retried call would seal that ciphertext again under the same key and nonce, which in GCM gives the plaintext out with a valid tag. `BlobSealer` now refuses every call (`write`, `flush`, `read_from`, `finish`) after the first error of any kind with `BlobError::SealerPoisoned` and writes nothing more; tests use a writer that fails once then succeeds, on the write path, the reader path and a `BufWriter` that retries its buffer on flush, and an input that fails partway.
- **Canonical chunking.** The sealers seal a full chunk only once more plaintext arrives (the `Write` path) or after a one-byte lookahead (the `Read` path), so the final chunk is empty only for an empty plaintext. The openers also accept a full non-final chunk followed by an empty final one, which the spec's format allows; the stream and item sealers write identical bytes (tested for every size).
- **Opening.** A full sealed chunk followed by more bytes is opened as non-final, anything that ends the stream as final, so truncation, removal, extra data and a moved flag all surface as `IntegrityError::Chunk { index }`; a stream ending inside the header is `TruncatedHeader`, right after it `NoChunk`. aws-lc may leave unauthenticated bytes in the buffer on failure; they are never handed out and the buffer is zeroizing. There is no finer diagnosis (such as "data after the final chunk"): telling them apart would need a second copy of the chunk, against the one-buffer bound.
- **Header damage** to the version, algorithm, kind or generation is reported as what the damaged byte now names (`UnknownVersion`, `UnknownAlgorithm`, `UnknownKind`, `KeyringKind`, `GenerationNotInKeyring`), because the key must be selected before any chunk can authenticate the header; any other header damage (the salt, or a generation the keyring also holds) is an integrity error. The crate docs say so.
- **Streaming bound.** Sealer and opener each own one zeroizing buffer of exactly `CHUNK_LEN + TAG_LEN` bytes, never resized, plus a one-byte lookahead; `reseal_blob` opens and re-seals each chunk in place in the opener's buffer, so it holds one buffer too. The 50 MiB test asserts the buffer capacity after every piece and every chunk on both sides; it does not count process allocations (a counting global allocator needs `unsafe`, which the crate forbids).
- **Keyring.** `Keyring::new(kind)` refuses a non-DEK kind; `insert` refuses another kind and a repeated generation; `retire` drops a generation but refuses the newest (`RetiringNewestGeneration`, review fix: sealing would otherwise fall back to an older generation and undo a rotation) and one it does not hold; `newest_generation` and `generations` let a sweep decide what to re-seal. The owner cannot be checked (a DEK does not record it); a blob opened under another owner's keyring fails at chunk 0 (tested).
- **Blob id.** 52 characters (`BLOB_ID_LEN`, derived from the MAC length); parsing refuses wrong length, any byte outside `a-z2-7` (with its position) and non-zero padding bits, so each id has one text form (only `a` and `q` are valid last characters, tested by iterating the alphabet). `Debug` shows the id; it carries the MAC only. The blob-id key stays a `MacKey`, as `MasterKeys::unwrap_blob_id_key` returns it.
- **What stays visible** (stated in the crate docs, the `BlobId` doc and the CHANGELOG): equal ids within an account mean equal plaintexts, and the sealed length gives the exact plaintext length.
- **Interrupted and failing inputs.** Tests run `read_from`, `open_blob`, `reseal_blob` and `BlobId::compute` over a reader that returns `Interrupted` before every real read (same bytes and same id) and over one that fails after N bytes (`BlobError::Io`, or `io::Error` for `compute`; the opener hands out only whole authenticated chunks).
- **Known answers.** The generators are checked in under `crates/crypto/tests/kat/`: `kat.py` (story 1.7: HKDF per label, one seal per algorithm, one HMAC, the wrapped-key fixture) and `blob_kat.py` (this story, written from the format description; Python 3 and pyca/cryptography; it prints the answers and rewrites the fixture). The tests' headers point at them. Answers: the short and empty blob and a short item in full, a two-chunk blob by SHA-256, length and tail, one blob id, and the fixture `crates/crypto/tests/fixtures/sealed-blob-v1.hex` (a two-chunk blob of 65,636 pattern bytes under the 1.7 known-answer DEK, account DEK generation 3), opened under its blob id. The Rust implementation matched every answer on the first run, before and after the binding change. The crate docs now give the algorithm and kind codes, the HKDF salt, info and how label and scope combine, the nonce layout and the binding; a new test pins the algorithm codes beside the 1.7 kind-code test.
- **Compile-fail doctests** added for `Keyring` (`Debug`, `clone`), `IncrementalMac` (`Debug`, `clone`) and `BlobSealer` (`Debug`, `clone`); each snippet was also built outside the repository against the crate and fails with E0277 (no `Debug`) or E0308 (`clone` on a non-`Clone` type).
- **Open point for story 1.15:** `BlobSealer` always computes an account blob id, so it needs a blob-id key; queue blobs under the server DEK have none, and AD-8 makes queue and account blob ids distinct types. Recorded in `deferred-work.md`.
- Verified before the review fixes: `sh scripts/check.sh` exit 0. After them: `cargo fmt`, `cargo clippy -p tabellarius-crypto --all-targets -D warnings` and `cargo test -p tabellarius-crypto` clean (67 unit tests, 27 doctests); the full check is the coordinator's.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | A retried write after a failed chunk write re-seals ciphertext under the same nonce, writing plaintext with a valid tag | high | `seal_buffered` encrypts in place, state unchanged on error, sealer not poisoned | patch |
| 2 | `Write::write` can absorb part of the input then return Err; blob id drifts; `read_one_byte` can lose a byte | medium | `absorb` before `blob_id.update` | patch (poison on first error) |
| 3 | Whole-blob substitution within an account opens cleanly | high | blob id not bound to the sealed bytes, opener takes no expected id | patch (id in the final chunk's associated data) |
| 4 | Sealed items carry no caller context | medium | `seal_item(keyring, plaintext)` | patch |
| 5 | `retire` of the newest generation silently reverses a rotation | medium | `newest()` is the highest key left | patch |
| 6 | No test for `Interrupted` or failing readers and writers | medium | test readers never return Err | patch |
| 7 | Known answers and the 131 KB fixture cannot be regenerated | medium | generators only in the scratchpad | patch (check them in) |
| 8 | Format docs miss codes, HKDF parameters and nonce layout | low | crate root table | patch |
| 9 | Docs overstate what ids and sealed lengths hide | low | equal ids, exact length | patch |
| 10 | No `clone` compile_fail doctest for `BlobSealer` | low | only `Debug` covered | patch |
| 11 | 50 MB test measures buffer capacity, not allocations | low | counting allocator needs `unsafe` | reject (structural bound, recorded in Implementation Notes) |
