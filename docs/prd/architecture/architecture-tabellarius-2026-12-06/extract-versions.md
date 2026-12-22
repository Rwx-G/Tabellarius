# Stack version extract

- Date: 2026-12-06
- Author: Romain G.
- Purpose: web-verified versions, licenses and maintenance signals for the architecture document.
- Compared against: `docs/briefs/brief-tabellarius-2026-12-06/research/crates.md` (same date).

## Method

Every value below was fetched on 2026-12-06, not taken from memory:

- crates.io API (`/api/v1/crates/<name>`, `/<version>`, `/<version>/dependencies`, `/reverse_dependencies`, search): latest stable version, release date, license of that version (and of every version where relicensing matters), MSRV, default features.
- npm registry (`registry.npmjs.org/<pkg>`) for frontend packages: `latest` dist-tag, its publish date, license.
- RustSec: OSV API (`api.osv.dev/v1/query`, ecosystem `crates.io`) queried with the exact latest version ("affecting" list) and without a version (all RUSTSEC ids for the crate). Recent ids resolved through `api.osv.dev/v1/vulns/<id>` for summary and fixed version.
- GitHub API (`gh api`) for repository archived flag, last push, latest release, and the Stalwart monorepo `crates/*/Cargo.toml`.
- Rust toolchain: `static.rust-lang.org/dist/channel-rust-stable.toml` and `channel-rust-<version>.toml`.
- Crate sources downloaded from `static.crates.io` and inspected for `libsqlite3-sys` 0.40.0 (bundled SQLite version, compile flags, SQLCipher crypto selection) and `sqlite3mc-src` 207.1.0.
- Web pages: rustls release v/0.23.48 notes, docs.rs (rustls kx groups, hickory-resolver features and `ResolverOpts`), sqlite.org changes, SQLite3 Multiple Ciphers README, releases and docs site, SQLCipher README, SvelteKit adapter-static docs.

"0 RUSTSEC" means OSV lists no RustSec advisory for the crate at all. "none on latest" means advisories exist for older versions but none affects the latest version.

## Rust toolchain

| Item | Value | Verified |
|---|---|---|
| Pin in `rust-toolchain.toml` | `channel = "1.100.1"`, components clippy + rustfmt, profile minimal | read from the repo |
| Current stable | 1.100.1 (rustc build 20ddd0171, 2026-11-25; channel manifest dated 2026-11-27) | `channel-rust-stable.toml` |
| 1.101.0 | not published (`channel-rust-1.101.0.toml` returns 404) | yes |

The pin is the current stable release. The highest MSRV among the crates below is `mail-parser` 1.0.4 (1.98) and `cargo-deny` 0.22.3 (1.95), both under the pin.

## Results

### Runtime, web, TLS, DNS, ACME

| Item | Latest (date) | License | Maintenance and RustSec | Research value | Fit |
|---|---|---|---|---|---|
| tokio | 1.54.1 (2026-10-21) | MIT | 1.3 G downloads. 7 RUSTSEC total, none on latest. RUSTSEC-2026-0384 (Interval race, only on 1.54.0) fixed in 1.54.1: require `>=1.54.1` | not listed | DEPEND |
| hyper | 1.13.0 (2026-11-23) | MIT | 7 RUSTSEC total (all 2021-2022), none on latest | 1.13.0, same | DEPEND |
| axum | 0.8.9 (2026-04-14) | MIT | 0 RUSTSEC. Last release 8 months ago, still 193 M recent downloads | 0.8.9, same | DEPEND (admin API, JMAP HTTP) |
| tower | 0.5.3 (2026-01-12) | MIT | 0 RUSTSEC | not listed | DEPEND (transitive via axum) |
| rustls | 0.23.48 (2026-12-03) | Apache-2.0 OR ISC OR MIT | Releases 0.23.46 (Oct 14), 0.23.47 (Dec 2), 0.23.48 (Dec 3). 7 RUSTSEC total, none on latest; three 2026 advisories (0347 ECH data leak, 0348 Brotli cert decompression 1 GiB pre-auth allocation, 0349 ServerHello downgrade to classical kx) fixed in 0.23.46: require `>=0.23.46` | 0.23.48, same | DEPEND. Default features `aws_lc_rs, logging, prefer-post-quantum, std, tls12` |
| rustls PQ hybrid X25519MLKEM768 | in rustls 0.23.48 aws-lc-rs provider | n/a | 0.23.48 notes: "The aws-lc-rs provider now prefers `X25519MLKEM768` key exchange regardless of crate features"; `prefer-post-quantum` "now has no effect beyond enabling `aws_lc_rs`"; P-384 now preferred over X25519 and P-256 in default groups; `rustls::crypto::ring::default_provider()` deprecated because ring has no PQ | not covered | ON BY DEFAULT and first preference with aws-lc-rs. The separate `rustls-post-quantum` crate (0.2.4, 2025-09-23; 0.3.0-dev.2 pre-release) is no longer needed |
| aws-lc-rs | 1.19.0 (2026-10-28) | ISC AND (Apache-2.0 OR ISC) | 0 RUSTSEC on aws-lc-rs; `aws-lc-sys` 0.47.0 (2026-10-28) has 5 RUSTSEC total, none on 0.47.0 | 1.19.0, same | DEPEND as the single crypto provider. `aws-lc-sys` license expression: ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0): all within `deny.toml` |
| tokio-rustls | 0.26.6 (2026-09-28) | MIT OR Apache-2.0 | 1 RUSTSEC (2020), none on latest | not listed | DEPEND. Default features `logging, tls12, aws_lc_rs` |
| hickory-resolver | 0.26.4 (2026-11-24) | MIT OR Apache-2.0 | `hickory-resolver` 4 RUSTSEC, `hickory-proto` 18 RUSTSEC, none on 0.26.4. A batch published 2026-09-03 concerned DNSSEC validation (0514: `lookup`/`lookup_ip` returned records that failed validation, fixed 0.26.2; 0549, 0551: NSEC3 and class-mismatch records accepted as secure, fixed 0.26.0-beta.1) | 0.26.4, same | DEPEND. DNSSEC validation exists: `ResolverOpts::validate` ("Use DNSSEC to validate the request") and `trust_anchor` (setting it enables `validate`), gated on the `dnssec-aws-lc-rs` (or `dnssec-ring`) feature; defaults are `system-config, tokio` only. MSRV 1.88. The 2026 advisory history means DANE must have its own negative tests |
| instant-acme | 0.8.6 (2026-12-03) | Apache-2.0 | 0 RUSTSEC | 0.8.6, same | DEPEND or reuse Lorica. Default features `aws-lc-rs, hyper-rustls`; a `ring` feature exists, keep it off |

### Mail

| Item | Latest (date) | License | Maintenance and RustSec | Research value | Fit |
|---|---|---|---|---|---|
| imap-codec | stable 1.0.0 (2023-08-22); pre-release 2.0.0-alpha.10 (2026-11-02) | MIT OR Apache-2.0 (all versions) | 0 RUSTSEC. Repo not archived, last push 2026-12-05, 59 open issues. GitHub release tags stop at alpha.9 (2026-07-19); crates.io has alpha.10. Open milestone "Release low- to high-level IMAP stack": 5 open, 7 closed, no due date. Issue "add Capability::Imap4Rev2 variant for RFC 9051" still open | 2.0.0-alpha.10, same | DEPEND with exact alpha pin; 2.0 stable has no announced date |
| imap-types | stable 1.0.0; pre-release 2.0.0-alpha.8 (2026-11-02) | MIT OR Apache-2.0 | 0 RUSTSEC | alpha.8, same | DEPEND (with imap-codec) |
| mail-parser | 1.0.4 (2026-12-03) | Apache-2.0 OR MIT | 0 RUSTSEC. Repo active (push 2026-12-03). MSRV 1.98 | 1.0.4, same | DEPEND, exact pin, fork-ready |
| mail-builder | 2.0.1 (2026-11-02) | Apache-2.0 OR MIT | 0 RUSTSEC | 2.0.1, same | DEPEND |
| mail-auth | 0.17.0 (2026-12-03) | Apache-2.0 OR MIT (all 48 published versions, latest included) | 0 RUSTSEC. Repo active. `report` module present in 0.13.3 docs, absent (404) in 0.14.0 and 0.17.0 | 0.17.0, same | DEPEND with `default-features = false` (defaults: `aws-lc-rs, dns-hickory, rustls-platform-verifier`). Never relicensed; 0.13.3 (2026-09-18) is the last version with the report code |
| smtp-proto | crates.io 0.2.5 (2026-10-01) | crates.io: AGPL-3.0-only for 0.1.0-0.1.2, Apache-2.0 OR MIT for 0.1.3-0.2.5. Monorepo `crates/smtp-proto` 1.2.3: AGPL-3.0-only OR LicenseRef-SEL, `publish = false` | 0 RUSTSEC. Standalone repo not archived, last push 2026-10-01 | 0.2.5, same | FORK at 0.2.5 (last permissive) |
| calcard | crates.io 0.3.14 (2026-09-15) | crates.io: Apache-2.0 OR MIT (all 20 versions). Monorepo 1.2.3: AGPL-3.0-only OR LicenseRef-SEL, `publish = false` | 0 RUSTSEC. Repo archived | 0.3.14, same | FORK at 0.3.14 |
| jmap-tools | crates.io 0.1.8 (2026-08-20) | crates.io: Apache-2.0 OR MIT (all 9 versions). Monorepo 1.2.3: AGPL-3.0-only OR LicenseRef-SEL, `publish = false` | 0 RUSTSEC. Repo archived | 0.1.8, same | FORK if needed |
| sieve-rs | crates.io 0.7.3 (2026-08-18); 0.8.0-1.0.2 yanked | AGPL-3.0-only for all 19 versions. Monorepo 1.2.3: AGPL-3.0-only OR LicenseRef-SEL, `publish = false` | Repo archived | 0.7.3, same | OUT (license). BUILD the Sieve interpreter |
| Stalwart server | v1.2.3 (2026-12-03) | AGPL-3.0-only OR LicenseRef-SEL (monorepo; `smtp-report` crate too) | active | v1.2.3, same | Design reference only |

### Storage and search

| Item | Latest (date) | License | Maintenance and RustSec | Research value | Fit |
|---|---|---|---|---|---|
| rusqlite | 0.43.0 (2026-11-15) | MIT | 2 RUSTSEC (2020, 2021), none on latest. MSRV 1.89 | 0.43.0, same | Only if SQL is chosen; research primary is redb |
| libsqlite3-sys | 0.40.0 (2026-11-11) | MIT | 2 RUSTSEC, none on latest. RUSTSEC-2026-0459 (C SQLite CVE-2026-119375) fixed in 0.39.0 | not listed | Bundled SQLite **3.54.1** (`SQLITE_SOURCE_ID` 2026-10-16, read from the crate's `sqlite3/sqlite3.h`). `bundled` build passes `-DSQLITE_ENABLE_FTS5` and FTS3 (read in `build.rs`). Default feature only `min_sqlite_version_3_45_3`; enable `bundled` |
| SQLite | 3.54.1 (2026-10-16); previous 3.54.0 (2026-10-09), 3.53.4 (2026-07-24) | Public domain | sqlite.org changes page | not listed | Bundled version equals latest upstream |
| redb | 5.0.1 (2026-12-02) | MIT OR Apache-2.0 | 0 RUSTSEC. MSRV 1.90 | 5.0.1, same | DEPEND (research primary). No built-in encryption |
| tantivy | 0.27.0 (2026-10-17) | MIT | 0 RUSTSEC. MSRV 1.88 | 0.27.0, same | DEPEND |
| turso_core | 0.8.4 stable (2026-11-20); 0.9.0-pre.8 (2026-12-02) | MIT | | 0.8.4, same | Watch |
| SQLCipher (via `libsqlite3-sys` `bundled-sqlcipher`) | `sqlcipher-src` 421.0.0 = SQLCipher 4.21.0 on SQLite 3.54.1 (2026-12-01); `libsqlite3-sys` 0.40.0 pins `=420.0.0` (SQLCipher 4.20.0) | SQLCipher Community Edition: BSD-style (Zetetic). `sqlcipher-src` crate: MIT AND BSD-3-Clause AND blessing AND WTFPL | `sqlcipher-src`: 1 RUSTSEC (2026-0502, same SQLite CVE), fixed in 420.0.0 | not covered | Needs OpenSSL on Linux: `build.rs` links `crypto` (system libcrypto) unless `bundled-sqlcipher-vendored-openssl` (vendored OpenSSL via `openssl-sys`); CommonCrypto only on Apple. Its libtomcrypt provider is not selected by `libsqlite3-sys` native builds. REJECT for the no-OpenSSL requirement |
| SQLite3 Multiple Ciphers (sqlite3mc) | 2.7.1 (2026-11-15) on SQLite 3.54.1; 2.7.0 (2026-11-13) was a security release; `sqlite3mc-src` crate 207.1.0 (2026-11-19) | sqlite3mc: MIT. `sqlite3mc-src` crate: MIT AND CC0-1.0 AND Unlicense AND (CC0-1.0 OR Apache-2.0) | 0 RUSTSEC. `sqlite3mc-src`: 43 k downloads, 2 reverse deps, single maintainer. 2.6.0-2.6.1 had a ChaCha20 hardware-acceleration bug that could silently mis-decrypt part of a page (fixed 2.7.0) | not covered | Crypto bundled in the amalgamation; no `#include` of OpenSSL in `sqlite3mc_amalgamation.c` (only comments). Ciphers: ChaCha20-Poly1305 (sqleet, default), SQLCipher AES-256-CBC + HMAC, AES-128/256-CBC (wxSQLite3), RC4, Ascon-128, AEGIS, AES-256-GCM. No `libsqlite3-sys` feature for it: needs a custom build. See verdict below |

### Security

| Item | Latest (date) | License | Maintenance and RustSec | Research value | Fit |
|---|---|---|---|---|---|
| argon2 (RustCrypto) | 0.6.0 (2026-08-27) | MIT OR Apache-2.0 | 0 RUSTSEC. MSRV 1.85 | "2026", no version | DEPEND |
| webauthn-rs | 0.6.2 (2026-10-31) | **MPL-2.0** (every version since 0.1.0; also `webauthn-rs-core` 0.6.2 and its crypto backend `crypto-glue` 0.2.3) | 0 RUSTSEC. Repo kanidm/webauthn-rs not archived, last push 2026-12-05, 730 stars, 10.8 M downloads. 0.6 uses `crypto-glue` (RustCrypto: p256, p384, rsa 0.10, x509-cert...), no OpenSSL dependency. `rsa` 0.10.0 is not affected by RUSTSEC-2023-0071 per OSV | UNVERIFIED in research | DEPEND acceptable: MPL-2.0 is file-level copyleft, allowed in `deny.toml`, fine as an unmodified dependency; modified files must stay MPL. Permissive alternative `passkey` / `passkey-types` 0.6.0 (1Password, MIT OR Apache-2.0, 2026-10-01): relying-party server fit UNVERIFIED (not inspected) |
| totp-rs | 6.0.0 (2026-08-06) | MIT | 1 RUSTSEC (2022), none on latest. MSRV 1.88 | not listed | DEPEND. `totp-lite` 2.0.1 last released 2023-10-30: avoid |
| ammonia | 4.2.6 (2026-12-05) | MIT OR Apache-2.0 | 10 RUSTSEC total, none on 4.2.6. Recent: 2026-0533 (mutation XSS via embedded SVG and MathML, fixed 4.2.5), 2026-0373 (case-insensitive CSS `url()`, fixed 4.2.4): require `>=4.2.5` | 4.2.6, same | DEPEND, plus sandboxed iframe and CSP (the advisory history confirms sanitising alone is not enough) |
| lol_html | 3.0.3 (2026-10-28) | BSD-3-Clause | 0 RUSTSEC | 3.0.3, same | DEPEND |

### Observability

| Item | Latest (date) | License | Maintenance and RustSec | Fit |
|---|---|---|---|---|
| tracing | 0.1.44 (2025-12-18) | MIT | 1 RUSTSEC (2023), none on latest | DEPEND |
| tracing-subscriber | 0.3.23 (2026-03-13) | MIT | 1 RUSTSEC (2025-0055), none on latest | DEPEND |
| prometheus (tikv) | 0.14.0 (2025-03-27) | Apache-2.0 | 0 RUSTSEC; repo last push 2025-12-31, no release in 2026 | Avoid (stale) |
| prometheus-client | 0.26.0 (2026-11-11) | Apache-2.0 OR MIT | 0 RUSTSEC; official Prometheus org crate | Candidate |
| metrics + metrics-exporter-prometheus | 0.25.1 (2026-12-01) + 0.19.0 (2026-11-30) | MIT + MIT AND Apache-2.0 | 0 RUSTSEC | Candidate (facade, decoupled from exporter) |

### Fuzzing and supply chain (cargo tools)

| Tool | Latest (date) | License | Maintenance |
|---|---|---|---|
| cargo-fuzz | 0.13.2 (2026-06-09) | MIT OR Apache-2.0 | repo push 2026-07-20 |
| cargo-deny | 0.22.3 (2026-12-03) | MIT OR Apache-2.0 | repo push 2026-12-03, MSRV 1.95 |
| cargo-audit | 0.23.0 (2026-11-10) | Apache-2.0 OR MIT | rustsec org |
| cargo-auditable | 0.7.8 (2026-11-25) | MIT OR Apache-2.0 | repo push 2026-11-25 |
| cargo-cyclonedx | 0.5.10 (2026-11-06) | Apache-2.0 | repo push 2026-12-04 |
| cargo-vet | 0.10.3 (2026-10-22) | Apache-2.0/MIT | repo push 2026-11-18 |

All are build-time tools, not linked into the binary.

### Frontend (npm `latest` tags)

| Package | Latest (date) | License | Static output embeddable |
|---|---|---|---|
| svelte | 5.60.2 (2026-12-04) | MIT | yes, through SvelteKit adapter-static or plain Vite |
| @sveltejs/kit | 3.5.0 (2026-12-04); 2.x line at 2.70.4 | MIT | SvelteKit is now on major 3 |
| @sveltejs/adapter-static | 4.0.1 (2026-10-29) | MIT | Prerenders to static files; SPA mode through `fallback` (docs suggest `200.html`, avoid `index.html`), `strict` requires a fallback or full prerender |
| @sveltejs/vite-plugin-svelte | 7.3.3 (2026-12-03) | MIT | |
| solid-js | 2.0.5 (2026-12-06); 1.x at 1.9.20 | MIT | yes, Vite SPA build via `vite-plugin-solid` 2.11.17 (2026-11-18); `@solidjs/router` 2.0.1 |
| @solidjs/start | 2.2.4 (2026-11-30) | npm metadata has no license field; GitHub repo solidjs/solid-start is MIT | not needed for an embedded SPA |
| react / react-dom | 19.3.1 (2026-10-14) | MIT | yes, Vite SPA build; `react-router` 8.5.3 (2026-11-24) |
| vite | 8.4.1 (2026-12-02) | MIT | produces `dist/` static assets |
| @vitejs/plugin-react | 6.3.1 (2026-12-02) | MIT | |
| typescript | 7.0.2 (2026-07-08) | Apache-2.0 | |
| rust-embed (Rust side) | 8.14.0 (2026-11-11) | MIT | 1 RUSTSEC (2021), none on latest. Repository URL now `pyrossh.dev/repos/rust-embed` (self-hosted forge). Embeds a `dist/` directory into the binary at compile time |

All three frameworks build to plain static assets that `rust-embed` can embed; none requires a Node runtime at serve time when used as an SPA.

### Packaging

| Tool | Latest (date) | License | Maintenance |
|---|---|---|---|
| cargo-deb | 3.8.0 (2026-09-01) | MIT | repo push 2026-09-01 |
| cargo-generate-rpm | 0.21.1 (2026-10-17) | MIT | repo push 2026-10-17 |
| nfpm (goreleaser) | v2.49.0 (2026-11-12) | MIT | active (Go binary, build-time only) |

## Notes

1. **No version differs from `research/crates.md`.** Every crate the research dated 2026-12-06 has the same latest version today: mail-parser 1.0.4, mail-builder 2.0.1, mail-auth 0.17.0, smtp-proto 0.2.5, calcard 0.3.14, jmap-tools 0.1.8, sieve-rs 0.7.3, imap-codec 2.0.0-alpha.10, imap-types 2.0.0-alpha.8, hickory-resolver 0.26.4, rustls 0.23.48, aws-lc-rs 1.19.0, ring 0.17.14, instant-acme 0.8.6, hyper 1.13.0, axum 0.8.9, redb 5.0.1, rusqlite 0.43.0, tantivy 0.27.0, turso_core 0.8.4, ammonia 4.2.6, lol_html 3.0.3. One precision: the research marks only `smtp-proto` as `publish = false` in the Stalwart monorepo; `calcard`, `jmap-tools`, `sieve-rs` and `smtp-report` are `publish = false` there too (all at 1.2.3, AGPL-3.0-only OR LicenseRef-SEL).
2. **Minimum versions driven by advisories**: tokio `>=1.54.1`, rustls `>=0.23.46`, ammonia `>=4.2.5`, libsqlite3-sys `>=0.39.0`, hickory-resolver `>=0.26.2`. The latest versions satisfy all of them.
3. **Post-quantum TLS needs no extra crate.** With rustls 0.23.48 and the aws-lc-rs provider, X25519MLKEM768 is the first key exchange preference whatever the features. This also settles the ring ban technically: rustls deprecated its ring default provider for lack of PQ.
4. **ring is not enforced in `deny.toml`.** The file has no `[bans] deny = [{ name = "ring" }]` entry, and ring's license (Apache-2.0 AND ISC) passes the license gate. instant-acme, tokio-rustls, hyper-rustls and hickory (`dnssec-ring`, `tls-ring`) all expose ring features; only a ban entry catches an accidental activation.
5. **License gate observations against `deny.toml`**:
   - `webauthn-rs`, `webauthn-rs-core`, `crypto-glue`: MPL-2.0. Allowed by the current `deny.toml`. Not permissive in the strict sense; acceptable as unmodified dependencies.
   - `sieve-rs` (all versions) and every Stalwart monorepo crate: AGPL-3.0-only (OR LicenseRef-SEL). Rejected, as the research says.
   - `sqlcipher-src` declares `blessing` and `WTFPL`, and `sqlite3mc-src` declares `Unlicense`: none of these is in the `deny.toml` allow list. Adopting either crate needs an explicit allow-list change (`Unlicense` is a public-domain dedication; `blessing` is SQLite's).
   - `@solidjs/start` publishes no license field on npm (repo is MIT); not needed for the chosen SPA shape.
6. **hickory DNSSEC is usable but young.** Validation is available (`validate`, `trust_anchor`, `dnssec-aws-lc-rs`), and three 2026 advisories were validation bypasses. DANE on top of it needs negative tests (bogus, insecure, class-mismatch, NSEC3 apex cases).
7. **imap-codec 2.0** remains alpha with no due date on its release milestone and the IMAP4rev2 capability still an open issue.

## SQLite page encryption verdict

- **SQLCipher** through `libsqlite3-sys` `bundled-sqlcipher`: permissive (BSD-style), maintained (4.21.0, 2026-12-01), but on Linux it links OpenSSL `libcrypto` (system or vendored). Fails the no-OpenSSL requirement and would add a second C crypto library next to aws-lc. Whether SQLCipher can be built against aws-lc's libcrypto-compatible API is UNVERIFIED (not tested).
- **SQLite3 Multiple Ciphers**: MIT, crypto bundled in the amalgamation (no OpenSSL), on the same SQLite 3.54.1 as rusqlite's bundled build, includes ChaCha20-Poly1305 (default) and AES-256-GCM schemes, actively released (2.7.1, 2026-11-15). The only option found that meets both constraints. Costs: no `libsqlite3-sys` feature, so it needs a custom build (compile the `sqlite3mc-src` amalgamation and link `libsqlite3-sys` in non-bundled mode, or a small in-tree `-sys` crate); the Rust packaging crate is single-maintainer with 2 reverse dependencies; a silent mis-decryption bug in 2.6.x shows the cipher layer still moves; `deny.toml` must allow `Unlicense`.
- **Verdict**: if SQLite is chosen and page encryption is required, SQLite3 Multiple Ciphers 2.7.1 is the only permissively licensed, OpenSSL-free option, at the price of owning its build integration. No mainstream, maintained, permissive, OpenSSL-free path exists through rusqlite's own features. With the research's primary choice (redb, no built-in encryption) the question does not arise at the page level; encryption at rest would then be application-level or filesystem-level.

## Not verified

- Whether `passkey` (1Password) covers the relying-party server side needed to replace webauthn-rs: not inspected.
- SQLCipher linked against aws-lc's libcrypto: not tested.
- Exact SQLCipher on-disk compatibility of sqlite3mc's SQLCipher scheme: the docs list the scheme but do not state byte-level compatibility.
- Runtime behaviour of any combination above (nothing was compiled).

## Sources

- https://static.rust-lang.org/dist/channel-rust-stable.toml , https://static.rust-lang.org/dist/channel-rust-1.100.1.toml
- https://crates.io/api/v1/crates/{name} (and `/{version}`, `/{version}/dependencies`, `/reverse_dependencies`) for every crate above
- https://static.crates.io/crates/libsqlite3-sys/libsqlite3-sys-0.40.0.crate , https://static.crates.io/crates/sqlite3mc-src/sqlite3mc-src-207.1.0+sqlite3mc-2.7.1-sqlite-3.54.1.crate
- https://api.osv.dev/v1/query , https://api.osv.dev/v1/vulns/{id}
- https://github.com/rustls/rustls/releases/tag/v%2F0.23.48 , https://docs.rs/rustls/0.23.48/rustls/crypto/aws_lc_rs/kx_group/index.html
- https://docs.rs/crate/hickory-resolver/0.26.4/features , https://docs.rs/hickory-resolver/0.26.4/hickory_resolver/config/struct.ResolverOpts.html
- https://github.com/duesee/imap-codec (releases, milestones, issue #702)
- https://github.com/stalwartlabs/stalwart (crates/{smtp-proto,calcard,jmap-tools,sieve,smtp-report}/Cargo.toml, release v1.2.3)
- https://docs.rs/mail-auth/0.13.3/mail_auth/report/index.html (200), same path for 0.14.0 and 0.17.0 (404)
- https://sqlite.org/changes.html , https://github.com/rusqlite/rusqlite/releases
- https://github.com/utelle/SQLite3MultipleCiphers (README, releases), https://utelle.github.io/SQLite3MultipleCiphers/
- https://github.com/sqlcipher/sqlcipher
- https://github.com/kanidm/webauthn-rs
- https://registry.npmjs.org/{package} for every npm package above, https://svelte.dev/docs/kit/adapter-static
- https://github.com/goreleaser/nfpm (latest release), GitHub repository metadata for cargo-deb, cargo-generate-rpm, cargo-fuzz, cargo-deny, cargo-auditable, cyclonedx-rust-cargo, cargo-vet, solid-start, rust-prometheus
