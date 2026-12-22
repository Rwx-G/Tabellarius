# Review: stack versions and library capability claims

- Date: 2026-12-06
- Author: Romain G.
- Subject: `ARCHITECTURE-SPINE.md` (Stack table and the ADs that depend on library capabilities)
- Baseline: `extract-versions.md` (same date)

## Verdict

Every version in the Stack table is the current latest release and matches `extract-versions.md` or a live registry check made for this review; no version mismatch was found. Four claims need a change to the spine before they bind stories: TypeScript 7.0.2 does not fit the Svelte tooling, `totp-rs` brings a second MAC implementation that AD-10 forbids, `mail-auth` with `default-features = false` has no crypto backend unless a feature is re-enabled, and `#![forbid(unsafe_code)]` cannot carry a module-level `store::vfs` exception. The SQLite page-encryption VFS is feasible but no maintained permissive Rust crate provides a VFS shim over the OS VFS; it is hand-written `unsafe` FFI either way, which S2 must size.

## Method

All values were fetched on 2026-12-06:

- crates.io API `https://crates.io/api/v1/crates/<name>` (latest stable, max version, license, MSRV, release date), `/<version>` (features) and `/<version>/dependencies`.
- npm registry `https://registry.npmjs.org/<name>/latest` and the full document for release dates and dist-tags.
- OSV batch API `https://api.osv.dev/v1/querybatch` with the exact pinned version of every Stack row (crates.io and npm).
- Rust channel manifest `https://static.rust-lang.org/dist/channel-rust-stable.toml` and `channel-rust-1.101.0.toml`.
- Crate sources downloaded from `https://static.crates.io/crates/<name>/<name>-<version>.crate` and read: `aws-lc-rs` 1.19.0, `rustls` 0.23.48, `rust-embed` / `rust-embed-impl` / `rust-embed-utils` 8.14.0, `prometheus-client` 0.26.0, `libsqlite3-sys` 0.40.0, `rusqlite` 0.43.0, `sqlite-plugin` 0.11.0, `sqlite-vfs` 0.2.0, `rsqlite-vfs` 0.2.0.
- Web pages: sqlite.org (WAL, file format, checksum VFS shim and its source), SQLite3 Multiple Ciphers architecture docs, rustc lint levels.

Nothing was compiled or run. Statements about runtime behaviour are marked as such.

## 1. Stack table

"Extract" means the row is covered by `extract-versions.md`; "live" means re-checked against the registry for this review. All rows were re-checked live, including the covered ones.

| Row | Spine | Extract | Live latest (date) | License (live) | OSV on pinned version | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Rust toolchain | 1.100.1 | 1.100.1 | 1.100.1 (rustc 2026-11-25); 1.101.0 manifest 404 | n/a | n/a | OK |
| tokio | 1.54.1 | 1.54.1 | 1.54.1 (2026-10-21) | MIT | none | OK |
| hyper | 1.13.0 | 1.13.0 | 1.13.0 (2026-11-23) | MIT | none | OK |
| axum | 0.8.9 | 0.8.9 | 0.8.9 (2026-04-14) | MIT | none | OK |
| tower | 0.5.3 | 0.5.3 | 0.5.3 (2026-01-12) | MIT | none | OK |
| rustls | 0.23.48 | 0.23.48 | 0.23.48 (2026-12-03); 0.24.0-dev.3 pre-release (2026-11-12) | Apache-2.0 OR ISC OR MIT | none | OK, see section 3 |
| tokio-rustls | 0.26.6 | 0.26.6 | 0.26.6 (2026-09-28) | MIT OR Apache-2.0 | none | OK |
| aws-lc-rs | 1.19.0 | 1.19.0 | 1.19.0 (2026-10-28); aws-lc-sys 0.47.0 | ISC AND (Apache-2.0 OR ISC) | none (aws-lc-sys 0.47.0: none) | OK |
| instant-acme | 0.8.6 | 0.8.6 | 0.8.6 (2026-12-03) | Apache-2.0 | none | OK |
| hickory-resolver | 0.26.4 | 0.26.4 | 0.26.4 (2026-11-24) | MIT OR Apache-2.0 | none (hickory-proto 0.26.4: none) | OK |
| rusqlite | 0.43.0 | 0.43.0 | 0.43.0 (2026-11-15) | MIT | none | OK |
| libsqlite3-sys (SQLite 3.54.1) | 0.40.0 | 0.40.0, SQLite 3.54.1 | 0.40.0 (2026-11-11); `sqlite3/sqlite3.h` says 3.54.1 | MIT | none | OK |
| mail-parser | 1.0.4 | 1.0.4 | 1.0.4 (2026-12-03) | Apache-2.0 OR MIT | none | OK |
| mail-builder | 2.0.1 | 2.0.1 | 2.0.1 (2026-11-02) | Apache-2.0 OR MIT | none | OK |
| mail-auth | 0.17.0 | 0.17.0 | 0.17.0 (2026-12-03) | Apache-2.0 OR MIT | none | Version OK; feature set incomplete, see 2.8 |
| imap-codec | 2.0.0-alpha.10 | alpha.10 | stable 1.0.0; max 2.0.0-alpha.10 (2026-11-02) | MIT OR Apache-2.0 | none | OK (alpha) |
| imap-types | 2.0.0-alpha.8 | alpha.8 | stable 1.0.0; max 2.0.0-alpha.8 (2026-11-02) | MIT OR Apache-2.0 | none | OK (alpha) |
| smtp-proto (fork) | 0.2.5 | 0.2.5 | 0.2.5 (2026-10-01) | Apache-2.0 OR MIT | none | OK |
| calcard (fork) | 0.3.14 | 0.3.14 | 0.3.14 (2026-09-15) | Apache-2.0 OR MIT | none | OK |
| jmap-tools (fork) | 0.1.8 | 0.1.8 | 0.1.8 (2026-08-20) | Apache-2.0 OR MIT | none | OK |
| ammonia | 4.2.6 | 4.2.6 | 4.2.6 (2026-12-05) | MIT OR Apache-2.0 | none | OK |
| lol_html | 3.0.3 | 3.0.3 | 3.0.3 (2026-10-28) | BSD-3-Clause | none | OK |
| argon2 | 0.6.0 | 0.6.0 | 0.6.0 (2026-08-27) | MIT OR Apache-2.0 | none | OK |
| totp-rs | 6.0.0 | 6.0.0 | 6.0.0 (2026-08-06) | MIT | none | Version OK; conflicts with AD-10, see 2.7 |
| webauthn-rs | 0.6.2 | 0.6.2 | 0.6.2 (2026-10-31) | MPL-2.0 | none (webauthn-rs-core 0.6.2: none) | OK (MPL, as AD-24 allows) |
| moka | 0.12.16 | **not covered** | 0.12.16 (2026-08-09); repo moka-rs/moka not archived, last push 2026-08-09 | (MIT OR Apache-2.0) AND Apache-2.0 | none (no RUSTSEC at all) | OK. Already a dependency of hickory-resolver 0.26.4 (`moka ^0.12`), so it adds no new crate |
| governor | 0.10.4 | **not covered** | 0.10.4 (2025-12-16); repo boinkor-net/governor not archived, last push 2026-08-24 | MIT | none (no RUSTSEC at all) | OK. Last release almost a year old. Default features (`std, dashmap, jitter, quanta`) pull `rand` 0.9 and `getrandom` 0.3 while other stack crates use `rand` 0.10; disable `jitter` if unused to avoid duplicate versions |
| tracing | 0.1.44 | 0.1.44 | 0.1.44 (2025-12-18) | MIT | none | OK |
| tracing-subscriber | 0.3.23 | 0.3.23 | 0.3.23 (2026-03-13) | MIT | none | OK |
| prometheus-client | 0.26.0 | 0.26.0 | 0.26.0 (2026-11-11) | Apache-2.0 OR MIT | none | OK, see 2.5 |
| rust-embed | 8.14.0 | 8.14.0 | 8.14.0 (2026-11-11); impl and utils 8.14.0 | MIT | none (RUSTSEC-2021-0126 on old versions only) | OK, see 2.4 |
| svelte | 5.60.2 | 5.60.2 | 5.60.2 | MIT | none | OK |
| @sveltejs/vite-plugin-svelte | 7.3.3 | 7.3.3 | 7.3.3; peers `vite ^8`, `svelte ^5.46.4` | MIT | none | OK, consistent with vite 8.4.1 and svelte 5.60.2 |
| vite | 8.4.1 | 8.4.1 | 8.4.1 | MIT | none | OK |
| typescript | 7.0.2 | 7.0.2 | 7.0.2 (2026-07-08), native port shipped as per-platform binaries; 6.x line ends at 6.0.3 (2026-04-16) | Apache-2.0 | none | **Version correct, choice WRONG**, see 2.6 |
| cargo-deny | 0.22.3 | 0.22.3 | 0.22.3 (2026-12-03) | MIT OR Apache-2.0 | n/a (build tool) | OK |
| cargo-audit | 0.23.0 | 0.23.0 | 0.23.0 (2026-11-10) | Apache-2.0 OR MIT | n/a | OK |
| cargo-auditable | 0.7.8 | 0.7.8 | 0.7.8 (2026-11-25) | MIT OR Apache-2.0 | n/a | OK |
| cargo-cyclonedx | 0.5.10 | 0.5.10 | 0.5.10 (2026-11-06) | Apache-2.0 | n/a | OK |
| cargo-fuzz | 0.13.2 | 0.13.2 | 0.13.2 (2026-06-09) | MIT OR Apache-2.0 | n/a | OK |
| cargo-deb | 3.8.0 | 3.8.0 | 3.8.0 (2026-09-01) | MIT | n/a | OK |
| cargo-generate-rpm | 0.21.1 | 0.21.1 | 0.21.1 (2026-10-17) | MIT | n/a | OK |

The advisory floors in the spine (tokio 1.54.1, rustls 0.23.46, ammonia 4.2.5, libsqlite3-sys 0.39.0, hickory-resolver 0.26.2) match note 2 of the extract, and every pinned version satisfies them.

## 2. Capability claims in the ADs

### 2.1 (a) SQLite page encryption through a Rust VFS (AD-9, AD-3, S2)

| Claim | Status | Evidence |
| --- | --- | --- |
| A custom VFS can be registered from Rust with rusqlite 0.43 / libsqlite3-sys 0.40 | VERIFIED | rusqlite 0.43.0 has no safe VFS API; it re-exports `libsqlite3-sys` as `rusqlite::ffi`. The bundled bindings of libsqlite3-sys 0.40.0 expose `sqlite3_vfs`, `sqlite3_io_methods`, `sqlite3_vfs_find`, `sqlite3_vfs_register`, `SQLITE_OPEN_WAL`, `SQLITE_OPEN_MAIN_DB` and `SQLITE_FCNTL_RESERVE_BYTES` (read in `sqlite3/bindgen_bundled_version.rs`). Source: https://static.crates.io/crates/libsqlite3-sys/libsqlite3-sys-0.40.0.crate |
| A maintained, permissive crate exists for this | PARTLY: no maintained shim crate | `sqlite-plugin` 0.11.0 (2026-07-21, MIT OR Apache-2.0, orbitinghail, repo active, 25 stars): maintained, has xShm* hooks since 0.9.0 and links statically against whatever SQLite the binary carries (`static` feature, so it works with libsqlite3-sys bundled). But its `Vfs` trait is a full VFS, not a shim: open, read, write, lock, unlock, shm_map and shm_lock must all be implemented by the user (default `shm_map` returns `SQLITE_READONLY_CANTINIT`); it does not delegate to the OS "unix" VFS. It also needs `bindgen` (libclang) at build time. `sqlite-vfs` 0.2.0 (rkusa) last released 2022-07-08: stale. `rsqlite-vfs` 0.2.0 (MIT) is a wasm-oriented helper from sqlite-wasm-rs. Sources: https://crates.io/api/v1/crates/sqlite-plugin , https://github.com/orbitinghail/sqlite-plugin , https://crates.io/api/v1/crates/sqlite-vfs |
| `unsafe` FFI is required | VERIFIED | Both routes are `unsafe`: `sqlite-plugin` exposes raw pointers in `shm_map`/`fetch`, and a hand-written shim over the default VFS (the pattern of SQLite's own `cksumvfs.c`: wrap `sqlite3_vfs_find(NULL)` and forward every method) is raw FFI throughout. The spine already lists `store::vfs` as an `unsafe` exception (but see 2.9). Source: https://sqlite.org/cksumvfs.html , https://sqlite.org/src/raw?name=ext/misc/cksumvfs.c&ci=trunk |
| WAL works with a custom VFS | VERIFIED, with a condition | WAL with several connections needs the VFS to provide xShmMap/xShmLock/xShmBarrier/xShmUnmap. Without them WAL only works in `locking_mode=EXCLUSIVE`, which allows a single connection and would break the AD-3 read pool. A shim forwards shm calls to the unix VFS (cksumvfs does exactly this); a full VFS may implement the wal-index on the heap because all connections live in one process (sqlite.org: "the wal-index can be implemented using heap memory instead of true shared memory"). Source: https://sqlite.org/wal.html |
| WAL frames can be encrypted inside the VFS | VERIFIED (by precedent) | The VFS sees the WAL file (`SQLITE_OPEN_WAL`) and receives the 24-byte frame header and the page content as separate writes; on read, frame header and page content are not accessed in a fixed order, so an extra header read is needed to recover the page number (for AAD binding). SQLite3 Multiple Ciphers encrypted WAL frames inside its VFS up to 1.2.5, with SQLite's WAL checksums over plaintext; from 1.3.0 it patches the amalgamation only for compatibility with legacy encrypted WAL files, which Tabellarius does not need. Source: https://utelle.github.io/SQLite3MultipleCiphers/docs/architecture/arch_vfs/ , https://utelle.github.io/SQLite3MultipleCiphers/docs/architecture/arch_patch/ |
| Per-page reserved bytes for nonce and tag | VERIFIED | Header byte 20 sets reserved bytes per page; usable size must stay at least 480 (so a 512-byte page allows at most 32; a 4096-byte page easily holds a 12-byte nonce plus 16-byte tag). Set with `sqlite3_file_control(db, 0, SQLITE_FCNTL_RESERVE_BYTES, &n)` before the first write, otherwise followed by `VACUUM`; the value can be increased but never decreased. Sources: https://sqlite.org/fileformat2.html , https://sqlite.org/cksumvfs.html |
| Conditions S2 must cover | from the sources above | (1) memory-mapped I/O off (`mmap_size = 0`, no xFetch), since mapped pages bypass decryption (SQLite3MC disables USEFETCH for the same reason); (2) page 1 is read partially (first 100 bytes) before the page size is known, so the VFS must read and authenticate the whole page and return the slice; (3) the encryption must work on a copy, never on SQLite's page-cache buffer; (4) `sqlite3_backup` and `VACUUM INTO` write through whatever VFS the target uses, so AD-26 snapshots must go through the encrypting VFS or be sealed afterwards; (5) the `-shm` wal-index stays plaintext (page numbers and salts only). |
| "SQLite temporary storage stays in memory" | VERIFIED feasible, not automatic | The libsqlite3-sys 0.40.0 bundled build sets `SQLITE_TEMP_STORE=3` only on Android and with SQLCipher; on Linux the default is 1 (temp files unless `PRAGMA temp_store = MEMORY`). Either set the pragma on every connection or build with `LIBSQLITE3_FLAGS="-DSQLITE_TEMP_STORE=3"` (supported by its `build.rs`). The bundled build also sets `SQLITE_ENABLE_LOAD_EXTENSION=1`; consider disabling extension loading per connection. Source: libsqlite3-sys-0.40.0 `build.rs` lines 170-192, 275-280, 340-351 |

### 2.2 (b) aws-lc-rs 1.19.0 primitives (AD-9, AD-10)

Read in the 1.19.0 crate source (https://static.crates.io/crates/aws-lc-rs/aws-lc-rs-1.19.0.crate, rendered docs at https://docs.rs/aws-lc-rs/1.19.0/aws_lc_rs/).

| Primitive | Status | Where |
| --- | --- | --- |
| AES-256-GCM | VERIFIED | `aead::AES_256_GCM` (`src/aead/aes_gcm.rs`), 96-bit nonce, 128-bit tag |
| AES key wrap | VERIFIED | `key_wrap::AesKek` with `AES_128` / `AES_256`, traits `KeyWrap` (RFC 3394 KW) and `KeyWrapPadded` (RFC 5649 KWP), backed by `AES_wrap_key` / `AES_wrap_key_padded` |
| HKDF-SHA-256 | VERIFIED | `hkdf::HKDF_SHA256` |
| HMAC-SHA-256 | VERIFIED | `hmac::HMAC_SHA256` (also `HMAC_SHA1_FOR_LEGACY_USE_ONLY`, relevant to 2.7) |
| AES-256-GCM-SIV | VERIFIED, available | `aead::AES_256_GCM_SIV` ("nonce reuse resistance, 128-bit tags and 96 bit nonces"), also accepted by `aead::RandomizedNonceKey` |
| XChaCha20-Poly1305 | NOT OFFERED | Only `aead::CHACHA20_POLY1305` (96-bit nonce) and the OpenSSH variant; no XChaCha in the source |

Consequence for the page nonce scheme (S2): with AES-256-GCM and random 96-bit nonces, NIST SP 800-38D caps one key at 2^32 encryptions. Pages are rewritten on every change and again at checkpoint, so a busy `queue.db` or `global.db` could approach that bound within the life of one key (at 100 page writes per second, about 1.4 years; this rate is an assumption, not a measurement). Counter nonces are unsafe because a crash or rollback can reuse a counter. Inside the single provider allowed by AD-10, the options are AES-256-GCM-SIV (nonce-misuse resistant, available) or periodic subkey rotation through HKDF with an epoch label; XChaCha20-Poly1305 would require a second crypto crate and is therefore out. GCM-SIV costs a second pass per page; its throughput on the target hardware is UNVERIFIED and belongs in S1/S2 measurements.

### 2.3 (c) rustls 0.23.48 classical retry on the client (AD-10, FR-41)

| Claim | Status | Evidence |
| --- | --- | --- |
| Key-exchange groups can be restricted or reordered for one outbound connection | VERIFIED, through a second config | Groups are a property of `CryptoProvider::kx_groups` (first element is the group whose key share is sent). `ClientConfig::builder_with_provider(Arc<CryptoProvider>)` builds a config with any group list, and `ClientConnection::new(Arc<ClientConfig>, ServerName)` (and `tokio_rustls::TlsConnector::from(Arc<ClientConfig>)`) take the config per connection. There is no API to mutate groups on an existing config, so the retry uses a second prebuilt `ClientConfig` with classical groups only. Source: rustls-0.23.48 `src/crypto/mod.rs` (kx_groups doc), `src/client/client_conn.rs` lines 354, 747, 923; https://docs.rs/rustls/0.23.48/rustls/crypto/struct.CryptoProvider.html |
| Default order | VERIFIED | aws-lc-rs provider `DEFAULT_KX_GROUPS` = X25519MLKEM768, SECP384R1, X25519, SECP256R1. ML-KEM alone (MLKEM768, MLKEM1024) is only in `ALL_KX_GROUPS`, so the default already satisfies "never post-quantum groups alone". The classical retry config should list its groups explicitly (for example X25519, SECP256R1, SECP384R1); removing only the hybrid from the default would put P-384 first. Source: rustls-0.23.48 `src/crypto/aws_lc_rs/mod.rs` lines 254-270 |
| Why the retry is needed | context | With a hybrid first group, rustls also sends the X25519 component share "for free" in the first ClientHello (`src/client/hs.rs` lines 289-314), so a server without ML-KEM support completes without HelloRetryRequest. The retry therefore addresses peers or middleboxes that fail on the larger ClientHello, not group negotiation itself. The per-destination 7-day memory is application state; rustls' own `ClientSessionStore::kx_hint` only remembers the last negotiated group per server name. |

### 2.4 (d) rust-embed 8.14.0 with `build.rs`-built assets (AD-25)

| Claim | Status | Evidence |
| --- | --- | --- |
| Embeds a directory produced by the build | VERIFIED, with features | The `folder` path is resolved at macro expansion. To point at `$OUT_DIR` (where a `build.rs` should write), enable the `interpolate-folder-path` feature (uses `shellexpand::full`); otherwise write to a fixed path relative to `CARGO_MANIFEST_DIR`. Source: rust-embed-impl-8.14.0 `src/lib.rs` lines 449-461 |
| Works with `SKIP_FRONTEND_BUILD` | VERIFIED, needs `allow_missing` | A missing folder is a compile error ("folder ... does not exist") unless `#[allow_missing = true]` is set. Source: same file, lines 439, 482-484 |
| Release embeds, debug reads from disk | VERIFIED | Without the `debug-embed` feature, debug builds read files from the folder at run time; release builds embed them. Source: same file, lines 50-55 |
| Hashed, precompressed files | VERIFIED, as plain files | The `compression` feature compresses with `include-flate` and decompresses at run time; it does not serve precompressed variants. Embed the `.br`/`.gz` files Vite produces as ordinary files and pick them by `Accept-Encoding`. `EmbeddedFile::metadata().sha256_hash()` is available for ETags. Source: rust-embed-utils-8.14.0 `src/lib.rs` line 121 |
| Maintenance | note | Repository moved to a self-hosted forge (extract); single maintainer. |

### 2.5 (e) prometheus-client 0.26.0 (Conventions, Metrics)

| Claim | Status | Evidence |
| --- | --- | --- |
| Suitable as the single metrics registry | VERIFIED | Official Prometheus org crate; no default features; runtime deps only `dtoa`, `itoa`, `parking_lot`, `prometheus-client-derive-encode`. Provides `Registry`, `Counter`, `Gauge`, `Histogram`, `Info`, `Family` (labelled metrics), OpenMetrics text encoding, and since 0.26.0 `encoding::prometheus_text::encode` (text format 0.0.4). Source: https://crates.io/api/v1/crates/prometheus-client/0.26.0/dependencies , crate `CHANGELOG.md` |
| Naming convention `tabellarius_<area>_<name>` | note | 0.26.0 panics in debug builds when a `Counter` is registered with a name ending in `_total` (the encoder adds the suffix). Register counters without `_total`. |
| Stability | note | Pre-1.0: each minor (0.25 to 0.26) can break the API; wrap it behind the metrics module so an upgrade touches one place. |

### 2.6 TypeScript 7.0.2 with the Svelte toolchain (AD-25) - WRONG

TypeScript 7.0.2 is the latest npm release, but the Svelte type-checking and linting tools do not accept it:

- `svelte-check` 4.7.9 (latest, 2026-11-30): peer `typescript ^5.0.0 || ^6.0.0`.
- `svelte-preprocess` 6.0.6: peer `typescript ^5.0.0 || ^6.0.0`.
- `typescript-eslint` / `@typescript-eslint/parser` 8.74.0: peer `typescript >=4.8.4 <6.1.0`.

Vite and the Svelte compiler strip TypeScript without the `typescript` package, so a build may work, but `svelte-check` (the only type checker for `.svelte` files) cannot run against 7.x. Recommendation: pin TypeScript 6.0.3 (2026-04-16) until `svelte-check` declares 7.x support. Sources: https://registry.npmjs.org/svelte-check/latest , https://registry.npmjs.org/typescript-eslint/latest , https://registry.npmjs.org/svelte-preprocess/latest , https://registry.npmjs.org/typescript

### 2.7 totp-rs 6.0.0 against AD-10 - conflict

AD-10 says aws-lc-rs provides all MAC primitives and lists only password hashing and the WebAuthn verifier as other allowed cryptographic code. `totp-rs` 6.0.0 depends unconditionally on RustCrypto `hmac` 0.13, `sha1` 0.11 and `sha2` 0.11 (no feature removes them). Either add TOTP to the AD-10 exception list, or drop `totp-rs` and implement RFC 6238 on `aws_lc_rs::hmac` (`HMAC_SHA1_FOR_LEGACY_USE_ONLY` for authenticator-app compatibility, `HMAC_SHA256`), which is a few dozen lines. The second keeps AD-10 intact and is the recommended fix. Source: https://crates.io/api/v1/crates/totp-rs/6.0.0/dependencies

### 2.8 mail-auth 0.17.0 with `default-features = false` - incomplete

Default features are `aws-lc-rs, dns-hickory, rustls-platform-verifier`. With `default-features = false` there is no crypto backend at all, so DKIM signing and verification are unavailable. The spine must state the re-enabled features: `features = ["aws-lc-rs"]` (which also enables `dns-hickory`, `hickory-resolver/tls-aws-lc-rs` and `hickory-resolver/dnssec-aws-lc-rs`), plus `arc` if ARC is wanted. The alternative `rust-crypto` feature brings RustCrypto `rsa`, `ed25519-dalek`, `sha1`, `sha2`, `ml-dsa` and would break AD-10. Status: UNVERIFIED that the intended configuration was `aws-lc-rs`; the spine is silent. Source: https://crates.io/api/v1/crates/mail-auth/0.17.0

### 2.9 `#![forbid(unsafe_code)]` with a `store::vfs` exception (AD-15) - WRONG as written

`forbid` cannot be lowered by an inner `#[allow(unsafe_code)]`. If `tabellarius-store` sets `#![forbid(unsafe_code)]`, a `vfs` module inside it cannot contain `unsafe`. Either the `store` crate uses `#![deny(unsafe_code)]` with `#[allow(unsafe_code)]` on `vfs`, or the VFS moves to its own crate (for example `crates/store-vfs`) that is the only one without `forbid`. The second keeps the "crate-level forbid everywhere else" rule simple and makes the reviewed surface one crate. Source: https://doc.rust-lang.org/rustc/lints/levels.html (forbid "can not be overridden to be anything lower than an error")

### 2.10 Other library-dependent claims checked

| Claim | Status | Evidence |
| --- | --- | --- |
| hickory-resolver DNSSEC through aws-lc-rs (AD-10) | VERIFIED | Feature `dnssec-aws-lc-rs` exists in 0.26.4 (defaults are `system-config, tokio`). Source: https://crates.io/api/v1/crates/hickory-resolver/0.26.4 |
| instant-acme on aws-lc-rs (AD-10) | VERIFIED | Default features `aws-lc-rs, hyper-rustls`; a `ring` feature exists and must stay off. Source: https://crates.io/api/v1/crates/instant-acme/0.8.6 |
| tokio-rustls on aws-lc-rs | VERIFIED | Default features `logging, tls12, aws_lc_rs`. Source: https://crates.io/api/v1/crates/tokio-rustls/0.26.6 |
| argon2 within the AD-10 password-hashing exception | VERIFIED | 0.6.0 pulls RustCrypto `blake2` (inside Argon2 itself), covered by the exception. |
| `ring` and OpenSSL banned in `deny.toml` (AD-10, AD-24) | NOT YET TRUE in the repository | `deny.toml` has no `[bans]` entry for `ring` or `openssl`/`openssl-sys`, and its license allow-list includes `OpenSSL`. The spine describes the target state; the ban entries must land with the first `Cargo.toml`. |

## 3. Items that could be out of date

- **rustls 0.24** is in development (`0.24.0-dev.3`, 2026-11-12). The `CryptoProvider` and config builder API may change; the classical-retry code and the provider selection should sit in the `tls` crate only.
- **imap-codec / imap-types 2.0** remain alpha with no release date (extract note 7); exact pins are right, upgrades are manual.
- **TypeScript**: the 7.x line is ahead of the Svelte tooling (2.6). Re-check `svelte-check` peer ranges at the first frontend story.
- **governor** 0.10.4 (2025-12-16) and **tracing** 0.1.44 (2025-12-18) are almost a year old; both are still the latest and have no advisory, but they are the oldest releases in the Stack.
- **axum** 0.8.9 (2026-04-14): eight months without a release; still the latest.
- **prometheus-client**: pre-1.0, breaking minors (2.5).
- **SQLite 3.54.1** is the latest upstream and matches the bundled version; a SQLite security release would require a libsqlite3-sys bump, and the lag is not negligible (0.40.0 shipped 26 days after SQLite 3.54.1; one data point, not a cadence). `LIBSQLITE3_FLAGS` cannot swap the amalgamation, so an urgent SQLite fix would need a patched or vendored libsqlite3-sys.
- **sqlite-plugin** (if chosen for S2) had breaking changes in 0.7, 0.8, 0.9 and 0.10 within 2026; treat it as a moving dependency or vendor it.
- The Stack header "Verified current on 2026-12-06" holds: the live re-check on the same day found no newer version for any row and no OSV advisory affecting any pinned version (crates.io and npm).

## Sources

- https://crates.io/api/v1/crates/{name} , /{version} , /{version}/dependencies for every Rust row, plus sqlite-plugin, sqlite-vfs, rsqlite-vfs, aws-lc-sys, rust-embed-impl, rust-embed-utils
- https://registry.npmjs.org/{svelte,@sveltejs/vite-plugin-svelte,vite,typescript,svelte-check,svelte-preprocess,typescript-eslint,@typescript-eslint/parser}
- https://api.osv.dev/v1/querybatch (all pinned versions), https://api.osv.dev/v1/query (moka, governor, prometheus-client, rust-embed)
- https://static.rust-lang.org/dist/channel-rust-stable.toml , https://static.rust-lang.org/dist/channel-rust-1.101.0.toml (404)
- https://static.crates.io/crates/{aws-lc-rs-1.19.0, rustls-0.23.48, rust-embed-8.14.0, rust-embed-impl-8.14.0, rust-embed-utils-8.14.0, prometheus-client-0.26.0, libsqlite3-sys-0.40.0, rusqlite-0.43.0, sqlite-plugin-0.11.0, sqlite-vfs-0.2.0, rsqlite-vfs-0.2.0}.crate
- https://api.github.com/repos/orbitinghail/sqlite-plugin , https://api.github.com/repos/rkusa/sqlite-vfs , https://api.github.com/repos/boinkor-net/governor , https://api.github.com/repos/moka-rs/moka
- https://sqlite.org/wal.html , https://sqlite.org/fileformat2.html , https://sqlite.org/cksumvfs.html , https://sqlite.org/src/raw?name=ext/misc/cksumvfs.c&ci=trunk
- https://utelle.github.io/SQLite3MultipleCiphers/docs/architecture/arch_vfs/ , https://utelle.github.io/SQLite3MultipleCiphers/docs/architecture/arch_patch/
- https://doc.rust-lang.org/rustc/lints/levels.html
