# Rust crate landscape for Tabellarius

- Date: 2026-12-06
- Author: Romain G.
- Scope: crates and projects Tabellarius can depend on, fork, or use as design reference, per protocol area.
- Hard gate: license must allow distribution inside an Apache-2.0 binary. AGPL, GPL, SSPL, EUPL are design reference only.

## Method

Every number in this report was pulled on 2026-12-06 from primary sources, not from memory:

- crates.io API (`/api/v1/crates/<name>`, `/versions`, `/owners`, `/reverse_dependencies`): latest stable version and date, license of every published version (including yanked), owners, downloads (all-time and 90-day "recent"), reverse dependency count.
- GitHub API via `gh`: repository license, archived flag, last commit date, number of commits since 2026-01-01, contributor count, owner type.
- Crate sources downloaded from `static.crates.io` and inspected: `Cargo.toml` features and dependencies, `unsafe` sites (non-test), lines of code, `#![forbid(unsafe_code)]`, memory defaults.
- Stalwart monorepo inspected directly (`crates/*/Cargo.toml`, `CHANGELOG.md`) and the Stalwart blog post of 2026-10-16.

Anything not verified this way is marked **UNVERIFIED**.

"Bus factor 1" below means one crates.io owner and one dominant committer.

## Headline findings

1. **Stalwart's relicensing drift already happened, in October 2026.** With Stalwart v1.0.0 (2026-10-26), `smtp-proto`, `calcard`, `jmap-tools` and `sieve-rs` were moved into the Stalwart monorepo under `AGPL-3.0-only OR LicenseRef-SEL`, version 1.2.3, `publish = false` for `smtp-proto`. Two days earlier, `mail-auth` 0.14.0 (2026-10-24) removed its `report` module (DMARC aggregate, ARF and TLS-RPT parsing and generation), and the same functionality now lives in the monorepo crate `smtp-report`, also AGPL OR SEL. The last permissive versions on crates.io stay usable forever: `smtp-proto` 0.2.5, `calcard` 0.3.14, `jmap-tools` 0.1.8, `mail-auth` 0.13.3 (for the report code). Separately, the 2026-10-16 blog post moved Stalwart's test suites and new feature development to private repositories, citing AI "clean-room" rewrites; the AGPL server source is still published at release.
2. **The still-permissive Stalwart crates are healthy but single-owner.** `mail-parser` 1.0.4, `mail-auth` 0.17.0, `mail-builder` 2.0.1, `mail-send` 0.7.0, `dns-update`, `hashify`, `encodify` are all `Apache-2.0 OR MIT` across every published version, actively maintained (commits in December 2026), and owned on crates.io by a single account (`mdecimus`). The Stalwart monorepo still depends on them from crates.io, which is the main reason they stay published. Depending on them is reasonable; a fork plan must be ready.
3. **There is no reusable Rust mail server under a permissive license.** Server-side SMTP, IMAP, JMAP, CalDAV/CardDAV, Sieve and EAS logic must be built. Protocol codecs exist (imap-codec, smtp-proto 0.2.5) and are worth reusing.
4. **2026 brought a wave of single-author, high-churn mail crates** (the `mailrs-*` family: 5,355 commits in 2026 by one contributor; MarkAtwood's `jmap-*` kit: 116 crates, 2,727 commits; `pkix-*` with MTA-STS, DANE, TLS-RPT). Licenses are permissive, adoption is near zero (tens to hundreds of downloads). Treat them as reading material, not dependencies.

## 1. SMTP, MIME, mail authentication, DNS

### Crates checked

| Crate | Latest (date) | License | Maintainer / bus factor | 2026 activity | Notes | Verdict |
|---|---|---|---|---|---|---|
| `mail-parser` | 1.0.4 (2026-12-03) | Apache-2.0 OR MIT (all 45 versions) | Stalwart Labs, crates.io owner `mdecimus` only | 54 commits, 24 contributors | 7.35 M downloads, 189 revdeps. 108 `unsafe` sites, all in SIMD scanners (`scan/x86.rs`, `neon.rs`, `simd.rs`) plus 2 in `store/str.rs`. MSRV 1.98, edition 2024. Deps: memchr, simdutf8, encodify, hashify, optional encoding_rs. 1.0 was a breaking API redesign (2026-10-24). | DEPEND, exact pin, fork-ready |
| `mail-builder` | 2.0.1 (2026-11-02) | Apache-2.0 OR MIT | Stalwart, `mdecimus` | 13 commits | `forbid(unsafe_code)`, 5.7 k LOC. | DEPEND |
| `mail-auth` | 0.17.0 (2026-12-03) | Apache-2.0 OR MIT (all 48 versions) | Stalwart, `mdecimus` | 78 commits, 17 contributors | DKIM1, DKIM2 (draft), ARC, SPF, DMARC, iprev, TLS-RPT record parsing, MTA-STS record parsing. 0.17 fixed several DKIM issues reported by UCSB PLSE. Default crypto is `aws-lc-rs` + direct `aws-lc-sys` (C); a pure-Rust `rust-crypto` backend exists. Default DNS is hickory-resolver. Report module removed in 0.14.0 (moved to AGPL `smtp-report`). 12 `unsafe` sites, all in the aws-lc ML-DSA FFI. | DEPEND (verification and signing), BUILD reports |
| `mail-send` | 0.7.0 (2026-11-01) | Apache-2.0 OR MIT | Stalwart, `mdecimus` | 10 commits | SMTP client for submission, 2.3 k LOC. No MX logic, queue, MTA-STS or DANE. Default TLS provider aws-lc-rs. | BUILD outbound (read it as reference) |
| `smtp-proto` | 0.2.5 (2026-10-01) | AGPL-3.0-only for 0.1.0-0.1.2, then Apache-2.0 OR MIT for 0.1.3-0.2.5 | Stalwart | Upstream moved into AGPL monorepo 2026-10-26, `publish = false` | SMTP command/response parser and EHLO capabilities, 6.1 k LOC, no `unsafe`, deps memchr (+ optional rkyv, serde). | FORK at 0.2.5 |
| `lettre` | 0.11.25 (2026-12-02) | MIT | Org `lettre`, 112 contributors | 98 commits | Client-side mail sending library. Not an MTA. | Not needed (maybe tests) |
| `mailparse` | 0.19.0 (2026-11-21) | 0BSD | Single maintainer (staktrace), 31 contributors | 30 commits | 17.6 M downloads. Simpler MIME parser; fallback if mail-parser must be abandoned. | Fallback |
| `samotop` | 0.13.2 (2022-01-30) | MIT OR Apache-2.0 | Abandoned | none | async-std based SMTP server. | Avoid |
| `mailin`, `mailin-embedded` | 0.6.5 / 0.8.3 (2024-08-31) | MIT OR Apache-2.0 | Single maintainer, self-hosted forge | none since 2024 | Minimal SMTP server state machine. | Reference only |
| `smtp-codec` (duesee) | 0.2.0 (2022) | MIT OR Apache-2.0 | duesee | none since 2023 | Abandoned. | Avoid |
| `viaspf` | 0.6.0 (2023) | GPL-3.0-or-later | | | | Out (license) |
| `cfdkim`, `dmarc` (Cloudflare) | 0.3.0 / 0.1.8 (2023-09) | MIT | Cloudflare, inactive | none since 2024-10 | Superseded by mail-auth. | Avoid |
| `email-auth` | 0.1.3 (2026-10-12) | MIT OR Apache-2.0 | Single author, 1 star | 103 commits | SPF/DKIM/DMARC/ARC/BIMI, 834 downloads. | Reference only |
| `mailrs-*` (`mailrs-smtp-proto`, `-inbound`, `-outbound-queue`, `-spf`, `-arc`, `-mime`, `-mta-sts`, `-tls-rpt`, `-shield`, `-dnsbl` ...) | various, 2026-10-22 | Apache-2.0 OR MIT | goliajp, 1 contributor, 8 stars | 5,355 commits in 2026 | Whole mail server split into ~57 crates, hundreds of downloads each, major versions up to 6.0 in 9 months. Multi-process architecture using an external "Kevy" store or PostgreSQL. | Reference only |
| `pkix-mta-sts`, `pkix-dane`, `pkix-tlsrpt` | 0.1.2 / 0.4.1 / 0.4.0 (2026-12-05) | Apache-2.0 OR MIT | MarkAtwood, 1 contributor | 1,222 commits | Created 2026-05, 10 to 113 downloads. Parsing and matching logic only. | Reference only |
| `hickory-resolver` / `-proto` | 0.26.4 (2026-11-24) | MIT OR Apache-2.0 | Org, 303 contributors | 1,045 commits | 111 M downloads. DNSSEC via `dnssec-ring` or `dnssec-aws-lc-rs` features, TLSA lookups (`tlsa_lookup`), DoT. 5 `unsafe` sites. | DEPEND |
| `domain` (NLnet Labs) | 0.13.1 (2026-11-27) | BSD-3-Clause | NLnet Labs org, 50 contributors | 198 commits | Alternative DNS library with strong DNSSEC focus. | Alternative if hickory DNSSEC validation falls short |
| `rustls` | 0.23.48 (2026-12-03) | Apache-2.0 OR ISC OR MIT | rustls org | very active | No native DANE: needs a custom `ServerCertVerifier`. | DEPEND (Lorica stack) |
| `aws-lc-rs` | 1.19.0 (2026-10-28) | ISC AND (Apache-2.0 OR ISC) | AWS | active | C/assembly via aws-lc-sys (needs a C toolchain, CMake on some targets). | Choose provider once, project-wide |
| `ring` | 0.17.14 (2025-03-11) | Apache-2.0 AND ISC | Single owner (briansmith) | no release in 2026 | Pure-ish (assembly) alternative provider. | Possible provider |
| `instant-acme` | 0.8.6 (2026-12-03) | Apache-2.0 | djc (+ cpu) | 114 commits | Used widely; Lorica's ACME code is the other option. | DEPEND or reuse Lorica |

### KumoMTA (Apache-2.0, company backed)

KumoMTA (github.com/KumoCorp/kumomta, Apache-2.0, KumoCorp, 56 contributors, 554 commits in 2026) is the only production-grade permissive Rust MTA. Its internal crates are not published on crates.io but are forkable: `rfc5321` (SMTP client/server protocol), `mailparsing`, `kumo-dkim`, `kumo-spf`, `kumo-dmarc`, `mta-sts`, `dns-resolver`, `spool`, `bounce-classify`, `throttle`, `timeq`, `maildir`.

It is not a direct dependency candidate: it pulls a patched OpenSSL fork (`KumoCorp/rust-openssl`, branch `dane-openssl-v0.10.80`, used for DANE), RocksDB (C++), `libunbound` (C) and `mlua` (Lua). Use it as **FORK source per file** for outbound delivery: queue scheduling, retry and backoff, bounce classification, MTA-STS policy fetching and caching, connection shaping. Its DANE approach depends on OpenSSL; Tabellarius needs a rustls verifier instead.

### Recommendation for area 1

- MIME: DEPEND `mail-parser` and `mail-builder`, pin exact versions, mirror the sources, fuzz them in Tabellarius CI. Fork on the first sign of a license change or of functionality moving out (as happened to mail-auth reports).
- Authentication: DEPEND `mail-auth` with `default-features = false` and the provider chosen for the whole binary (see risk 4). BUILD DMARC aggregate and TLS-RPT report generation (phase 4); `mail-auth` 0.13.3's `report` module (Apache-2.0 OR MIT, 2026-09-18) is a legal fork source.
- SMTP protocol: FORK `smtp-proto` 0.2.5 into the tree. BUILD the SMTP server session, inbound pipeline, queue and outbound delivery, using KumoMTA as the reference and code source.
- MTA-STS: BUILD (small), with `mail-auth`'s record parser and KumoMTA's `mta-sts` crate as starting points.
- DANE: BUILD a rustls `ServerCertVerifier` fed by hickory TLSA lookups with DNSSEC validation enabled.
- BIMI: BUILD later; no maintained permissive crate.
- DNS: DEPEND `hickory-resolver`.

## 2. IMAP

| Crate | Latest (date) | License | Maintainer | Activity | Notes | Verdict |
|---|---|---|---|---|---|---|
| `imap-codec` / `imap-types` | stable 1.0.0 (2023-08-22); current 2.0.0-alpha.10 / alpha.8 (2026-11-02) | MIT OR Apache-2.0 (all versions) | duesee (Damian Poddebniak), sole crates.io owner, 17 contributors | 48 commits in 2026, last 2026-12-05 | Client and server codecs (`CommandCodec` decodes client commands, responses encodable). `forbid(unsafe_code)`, fuzzed, streaming, zero-copy, `Fragmentizer` for robust two-stage parsing. Always-on extensions: LITERAL+, MOVE, UNSELECT, SASL-IR, COMPRESS, ENABLE, IDLE, QUOTA, UIDPLUS, BINARY, SORT/THREAD. Feature-gated and marked "Unfinished": CONDSTORE/QRESYNC, ID, LIST-EXTENDED, METADATA, referrals. IMAP4rev2 capability not present (open issue #702). 595 k recent downloads. | DEPEND, pin alpha, contribute upstream; FORK if it stalls |
| `imap-next` | 0.3.4 (2026-02-18) | MIT OR Apache-2.0 | duesee, 4 contributors | 6 commits in 2026 | Thin client/server flow layer (literal handling, IDLE, AUTHENTICATE) over imap-codec 2.0.0-alpha.7. 3.2 k LOC, no `unsafe`. | Optional DEPEND, or read and BUILD own |
| `imap-proto` (djc) | 0.17.0 (2026-09-28) | MIT OR Apache-2.0 | djc, 47 contributors | 44 commits | Client-side response parser only. | Not for a server |
| `imap`, `async-imap` | 2.4.1 (2021) / 0.12.0 (2026-09-30) | Apache-2.0 OR MIT | | | Clients. Useful for integration tests. | Tests only |
| `mailrs-imap-format`, `mailsis-imap`, `kiss-mail`, `IMAPServer` | 2019-2026 | mixed (GPL-3.0 for IMAPServer) | single authors | | Toy or unproven. | Avoid |

There is no permissive IMAP server framework. Aerogramme (EUPL-1.2) built its server on imap-codec/imap-next, which validates the codec for server use.

Recommendation: DEPEND `imap-codec`/`imap-types` (pin exact alpha), BUILD the server (session state, mailbox selection, UID/MODSEQ store, IDLE notifications, QRESYNC). Budget time to finish CONDSTORE/QRESYNC and IMAP4rev2 types upstream. Duesee has accepted contributions from 17 people; contributing upstream beats a private fork.

## 3. JMAP

| Crate | Latest (date) | License | Maintainer | Notes | Verdict |
|---|---|---|---|---|---|
| Stalwart `jmap`, `jmap-proto` (monorepo) | 1.2.3 | AGPL-3.0-only OR LicenseRef-SEL | Stalwart | Unpublished. | Out (license) |
| `jmap-client` | 0.4.5 (2026-11-29) | Apache-2.0 OR MIT (repo license Apache-2.0) | Stalwart, `mdecimus` | Client library, 5 contributors. | DEPEND as dev-dependency (conformance tests) |
| `jmap-tools` | 0.1.8 (2026-08-20), last permissive | Apache-2.0 OR MIT | Stalwart, repo archived; continues as AGPL 1.2.3 in monorepo | JSON Pointer query and patch over JMAP objects, 3.5 k LOC, `forbid(unsafe_code)`. | FORK only if needed (small) |
| MarkAtwood `jmap-server`, `jmap-types`, `jmap-mail-server`, `jmap-mail-types`, `jmap-calendars-*`, `jmap-contacts-*` ... | 0.6.2 (2026-11-22) | MIT OR Apache-2.0 | 1 contributor, repo created 2026-05-02, 2 stars, 116 workspace crates | Backend-agnostic JMAP protocol kit (RFC 8620, 8621, 8887, 9670, 9007, 9661, JSCalendar, JSContact, drafts). `forbid(unsafe_code)`. Repo carries `CLAUDE.md`, `AGENTS.md`, `.beads`: heavily AI-assisted. No LICENSE file at repo root or in the published crate (only SPDX in Cargo.toml). `jmap-server` 1.7 k downloads total. | Reference; possible FORK of `jmap-mail-types` |
| `jmap-codec` (meli) | 0.0.0 (2023) | EUPL-1.2 | | Placeholder. | Out |
| `jmap` (robn) | 0.0.5 (2016) | MIT | | Dead. | Avoid |

Recommendation: BUILD the JMAP server. The RFC 8620 core (request envelope, back-references, `/get`, `/changes`, `/set`, `/query`, `/queryChanges`, state strings, push) is small; the hard part is the storage-coupled semantics (state tracking, query caching, threads), which no library can give. Use MarkAtwood's types crates as a checklist and possible fork source for the RFC 8621 data types, after an independent review.

## 4. CalDAV, CardDAV, WebDAV, iCalendar, vCard

| Crate | Latest (date) | License | Maintainer | Notes | Verdict |
|---|---|---|---|---|---|
| `calcard` | 0.3.14 (2026-09-15), last permissive | Apache-2.0 OR MIT (all 20 versions) | Stalwart; repo archived 2026; continues as AGPL 1.2.3 in monorepo | iCalendar, vCard, JSCalendar, JSContact parse/generate/convert, RRULE expansion with timezones. 38.9 k LOC, `forbid(unsafe_code)`, 76 k recent downloads, 12 revdeps (including `dav-server`). Deps: chrono, chrono-tz, mail-parser, mail-builder, jmap-tools, rkyv. | FORK at 0.3.14 |
| `icalendar` (hoodie) | 0.17.17 (2026-10-26) | MIT/Apache-2.0 | Single owner, 34 contributors, 116 commits in 2026 | iCalendar builder and parser; no vCard, no JSCalendar. | Fallback |
| `ical` (Peltoche) | 0.11.0 (2024-03) | "non-standard" on crates.io, Apache-2.0 on GitHub | Repo archived | | Avoid |
| `rrule` | 0.14.0 (2025-04-20) | MIT OR Apache-2.0 | Inactive since 2025-04 | | Avoid (calcard covers RRULE) |
| `vcard4` | 0.7.3 (2026-02-07) | MIT OR Apache-2.0 | 4 contributors | Small. | Avoid |
| `dav-server` (messense) | 0.12.0 (2026-11-09) | Apache-2.0 | Single owner, 32 contributors, 42 commits in 2026 | WebDAV handler oriented to file systems (`localfs`, `memfs`), with `caldav` (icalendar) and `carddav` (calcard 0.3) features; actix and warp adapters. 5 `unsafe` sites, uses libc. Depth of CalDAV/CardDAV support **UNVERIFIED**. | Reference; optional DEPEND for plain WebDAV |
| `libdav` | 0.11.2 (2026-10-30) | ISC (EUPL-1.2 before 0.9.0) | WhyNotHugo | CalDAV/CardDAV client. | DEPEND as dev-dependency (tests) |
| `io-webdav` (pimalaya) | 0.14.0 (2026-11-24) | MIT OR Apache-2.0 | 1 contributor, created 2026-06 | Client and server library. | Reference |
| `mailrs-dav` | 2.0.0 (2026-10-22) | Apache-2.0 OR MIT | goliajp | | Reference only |

Recommendation: FORK `calcard` 0.3.14 into the tree (best-in-class, permissive, now frozen upstream for permissive users). BUILD the CalDAV/CardDAV server on top of the storage layer (sync-collection, ctag/etag, scheduling later). `dav-server` is useful reading for WebDAV XML handling.

## 5. Sieve and ManageSieve

| Crate | Latest (date) | License | Notes | Verdict |
|---|---|---|---|---|
| `sieve-rs` | 0.7.3 (2026-08-18); 0.8.x and 1.0.x yanked | AGPL-3.0-only for all 19 versions | Never permissive. Repo archived; continues as AGPL OR SEL in monorepo. | Out |
| `xtuc-sieve-rs` | 0.4.2 (2024) | AGPL-3.0-only | Fork of the above. | Out |
| `sieve-parser` | 0.1.2 (2023) | AGPL-3.0-or-later | | Out |
| `libsieve` (umanwizard) | 0.1.2 (2023-01-30) | Apache-2.0 | "Experimental", abandoned, 4 recent downloads. | Avoid |
| robn/sieve-rs (GitHub only) | last push 2020-06 | MIT | Abandoned. | Reference |
| `mailrs-sieve-core` | 0.3.0 (2026-08-04) | Apache-2.0 OR MIT | goliajp single author, 288 downloads. | Reference |
| `sieve-form` | 0.2.1 (2026-06-18) | MIT | MarkAtwood, 70 downloads. | Reference |
| `sieve-kit` | 0.2.2 (2026-10-24) | MIT OR Apache-2.0 | Not RFC 5228 Sieve (generic rule engine). | Not applicable |
| `managesieve` | 0.1.1 (2022-01-04) | MIT OR Apache-2.0 | Protocol parser, no repository listed. | Avoid |
| `io-managesieve` (pimalaya) | 0.6.0 (2026-11-21) | MIT OR Apache-2.0 | Client. | Dev-dependency for tests |
| `sieve` (lovesegfault, BSD-3) | 0.1.0 (2018) | | Unrelated (prime sieve). | n/a |

Recommendation: BUILD the Sieve interpreter (the brief already says so) and the ManageSieve server (small). Test corpus: Pigeonhole's test suite is a candidate, but its license and reuse terms are **UNVERIFIED**; Stalwart's tests are now private.

## 6. Storage and full-text search

### Embedded key-value engines

| Crate | Latest (date) | License | Maintainer | Activity | Design and memory | C deps | Verdict |
|---|---|---|---|---|---|---|---|
| `redb` | 5.0.1 (2026-12-02) | MIT OR Apache-2.0 | cberner (sole owner), 47 contributors | 575 commits in 2026 | Copy-on-write B-tree, ACID, MVCC readers, single writer. Deps: only `log` (optional) and `uuid`. Default page cache **1 GiB** (`Builder::set_cache_size`), must be lowered for the 256 MB target. 38 `unsafe` sites. 18.4 M downloads, 626 revdeps. | none | DEPEND (primary choice) |
| `fjall` (+ `lsm-tree`) | 3.1.13 (2026-10-25) | MIT OR Apache-2.0 | marvin-j97 (sole owner), 27 contributors | 162 commits | LSM tree, keyspaces, cross-keyspace transactions, lz4. Default block cache 32 MiB, journal up to 512 MiB on disk. `lsm-tree` has 33 `unsafe` sites. | none | Strong alternative |
| `sled` | 0.34.7 (2021-09-12) | MIT/Apache-2.0 | spacejam | 4 commits in 2026, 1.0 alphas never shipped | | none | Avoid |
| `heed` (LMDB) | 0.23.1 (2026-10-26) | MIT | Meilisearch org | 56 commits | LMDB bindings. | C (LMDB) | Avoid (C) |
| `rocksdb` / `rust-rocksdb` | 0.25.0 / 0.55.0 | Apache-2.0 | | active | | C++ build | Avoid |
| `rusqlite` | 0.43.0 (2026-11-15) | MIT | | very active | Embedded SQLite, bundled C. | C | Avoid unless SQL is wanted |
| `turso_core` | 0.8.4 (2026-11-20) | MIT | Turso | | Pure-Rust SQLite rewrite, pre-1.0. | none | Watch |
| `surrealkv` | 1.4.0 (2026-11-11) | Apache-2.0 | SurrealDB | | Versioned LSM KV. | none | Watch |
| `persy` | 1.8.1 | MPL-2.0 | | | | | Avoid (weak copyleft, small) |
| `canopydb`, `nebari`, `jammdb`, `native_db` | 2023-2025 | MIT / MIT OR Apache-2.0 | single maintainers | low | | | Avoid |
| `openraft` | 0.10.2 (2026-11-30) | MIT OR Apache-2.0 | Databend Labs | active, 2.7 M downloads | For later replication. | none | Later, DEPEND |
| `opendal`, `object_store` | 0.59.5 / 0.14.2 | Apache-2.0 / MIT OR Apache-2.0 | Apache Software Foundation | active | S3 and other blob backends, if ever needed. | none | Later |

Recommendation: DEPEND `redb` behind a thin storage trait for metadata, indexes and state; keep message blobs as content-addressed files on disk (BUILD, trivial) so that the KV stays small and backups stay simple. Why redb over fjall: more mature and widely used (5.0, 626 revdeps), smallest dependency tree, read-optimised B-tree fits a read-heavy IMAP/JMAP workload. What it gives up: write throughput under heavy ingest and built-in compression, where fjall's LSM is better. Replication later: log shipping of a Tabellarius-level change log (needed anyway for JMAP `/changes` and IMAP MODSEQ), with `openraft` if consensus is wanted.

### Full-text search

| Crate | Latest (date) | License | Notes | Verdict |
|---|---|---|---|---|
| `tantivy` | 0.27.0 (2026-10-17) | MIT | quickwit-oss (Quickwit acquired by Datadog in 2025-01), 212 contributors, 464 commits in 2026. `IndexWriter` minimum memory budget 15 MB per indexing thread (`MEMORY_BUDGET_NUM_BYTES_MIN`), mmap readers (memory mostly OS page cache). 18 `unsafe` sites, 128 k LOC. A 2026 interview with its creator reports less time for PR review since the acquisition. | DEPEND (MVP) |
| `seekstorm` | 5.3.0 (2026-11-28) | Apache-2.0 | 12 contributors, 2.6 k recent downloads. | Alternative |
| `bm25`, `probly-search` | 2025 / 2024 | MIT | In-memory toys. | Avoid |
| `sonic-server` | 1.10.2 | MPL-2.0 | Separate daemon. | Avoid |

Recommendation: DEPEND `tantivy` for the MVP with one shared index (mailbox and account as indexed fields), one writer thread and a 15 to 32 MB budget. The index is derived data: rebuildable from the store, so it needs no replication. The alternative, a custom inverted index inside the KV (Stalwart's approach), keeps one storage engine and transactional consistency but costs months for ranking, phrase queries and tokenisation. Revisit after measuring idle RSS (not measured here, **UNVERIFIED** for the 50-mailbox target).

## 7. Antispam

| Need | Crate | Latest (date) | License | Notes | Verdict |
|---|---|---|---|---|---|
| Bayesian / statistical classifier | `bayespam` | 1.2.0 (2025-10-02) | MIT | Simple naive Bayes, 1.5 k recent downloads. | Avoid |
| | `ikigai-bayes` | 0.6.0 (2026-12-02) | MIT OR Apache-2.0 | SpamBayes-style (Robinson) scoring, created 2026-10, 0 stars. | Reference |
| | `linfa-bayes` | 0.9.0 (2026-11-23) | MIT OR Apache-2.0 | Generic Gaussian/multinomial NB. | Not a fit |
| | Rspamd (C/Lua, github.com/rspamd/rspamd) | active, 1,962 commits in 2026 | Apache-2.0 (LICENSE.md) | OSB tokeniser, Bayes, fuzzy shingles, rule set, neural module. Legal to port with attribution (bundled third-party code under `contrib/` may differ, **UNVERIFIED** per file). | Design and code source |
| | SpamAssassin rules | active | Apache-2.0 | Heuristic rules corpus. | Design source |
| Fuzzy hashing | `tlsh2` | 1.1.0 (2025-10-12) | Apache-2.0 OR BSD-3-Clause | vthib, 4 contributors, no commits in 2026, 134 k recent downloads. | DEPEND or vendor (small) |
| | `ssdeep` | 0.7.0 (2026-01-04) | GPL-3.0+ | Bindings to libfuzzy (C). | Out |
| | `fuzzyhash` | 0.2.2 (2023) | MIT | ssdeep port; provenance versus GPL-2 ssdeep **UNVERIFIED**. | Avoid |
| | `lzjd` | 0.2.0 (2019) | GPL-3.0 | | Out |
| Pyzor-style shared hashes | `ruzor` | 0.1.2 (2026-05-29) | GPL-3.0-only | Pyzor client/server port. | Out (license); BUILD own Pyzor client |
| DNSBL | `dnsbl`, `mailrs-dnsbl` | 2021 / 2026 | | Trivial over hickory. | BUILD |
| Image analysis | `image` | 0.25.10 (2026-03-10) | MIT OR Apache-2.0 | Pure-Rust decoders, image-rs org. | DEPEND (behind resource limits) |
| | `imagesize` | 0.15.0 (2026-07-09) | MIT | Header-only dimensions, cheap first pass. | DEPEND |
| | `infer` | 0.22.0 (2026-07-15) | MIT | Magic-byte type detection. | DEPEND |
| Domains and URLs | `psl` | 2.1.273 (2026-12-06) | MIT/Apache-2.0 | Public suffix list compiled in, updated daily. | DEPEND |
| | `linkify`, `url`, `idna` | 2025-2026 | MIT OR Apache-2.0 | URL extraction and normalisation. | DEPEND |
| Language detection | `whatlang` / `whichlang` / `lingua` | 2025-2026 | MIT / MIT / Apache-2.0 | `lingua` is large (models); `whichlang` (Quickwit) is tiny. | DEPEND one (whichlang or whatlang) |
| Local ML (optional, phase 4) | `tract-onnx` | 0.23.11 (2026-11-27) | MIT OR Apache-2.0 | Sonos, pure Rust ONNX/NNEF inference, 3,111 commits in 2026. | DEPEND behind a feature |
| | `candle-core` | 0.11.1 (2026-10-31) | MIT OR Apache-2.0 | Hugging Face, pure Rust, better for transformer models. | Alternative |
| | `ort` | 2.0.0-rc.15 (2026-10-19) | MIT OR Apache-2.0 | Needs the ONNX Runtime C++ library (download or dynamic load). Breaks the one-binary promise. | Avoid |
| | `burn` | 0.22.1 | MIT OR Apache-2.0 | Training framework, heavy. | Avoid |

Other recent projects seen: `tamis` (AGPL-3.0, spam filter for remote mailboxes), `spamlite` (0.0.0, no license). Neither usable.

Recommendation: BUILD the classifier (OSB tokens plus Robinson-Fisher combining, per-mailbox token counts in the KV; a few hundred lines) and the layered pipeline, porting ideas and, where useful, code from Rspamd (Apache-2.0). DEPEND on `tlsh2`, `image`/`imagesize`/`infer`, `psl`, `linkify`. Use `tract` for the optional local model.

## 8. Exchange ActiveSync

- crates.io search for `wbxml` and `activesync`: 0 results. No WBXML codec crate exists.
- Stalwart monorepo `exchange-proto` ("EWS, Autodiscover, Exchange ActiveSync and MAPI over HTTP protocol codecs", modules `eas`, `ews`, `mapi`, `autodiscover`): AGPL-3.0-only OR LicenseRef-SEL, `publish = false`. Out.
- Recent Rust EAS projects found on GitHub: `RBogie/tolk-jmap` (AGPL-3.0, EAS gateway in front of JMAP servers, created 2026-10-31), `nunolu/rustsync` (AGPL-3.0, Z-Push inspired), `co-box/stalwart-activesync` (AGPL-3.0), `ifedan-ed/hearth-mail` (AGPL-3.0). All out by license. `arumes31/rmail` (MIT, created 2026-11-14, single author, 723 commits) claims ActiveSync and is the only permissive reference; quality **UNVERIFIED**.
- Z-Push (PHP) is AGPL: design reference only.

Recommendation: BUILD a WBXML codec (MS-ASWBXML code pages, a small, well-specified format) on top of `quick-xml` (MIT) for the XML side, and BUILD the EAS command layer. Gated on the patent check already in the brief.

## 9. Webmail: rendering hostile mail safely

| Crate | Latest (date) | License | Notes | Verdict |
|---|---|---|---|---|
| `ammonia` | 4.2.6 (2026-12-05) | MIT OR Apache-2.0 | rust-ammonia org, 34 contributors, `forbid(unsafe_code)`, html5ever-based whitelist sanitiser. Has `filter_style_properties` (CSS property allowlist for `style=`), `attribute_filter`, `url_schemes`, `url_relative`, `clean_content_tags`. Does not sanitise `<style>` element content. | DEPEND |
| `html5ever` | 0.40.1 (2026-09-14) | MIT OR Apache-2.0 | Servo org. Spec-compliant parser under ammonia. | DEPEND (transitive) |
| `lol_html` | 3.0.3 (2026-10-28) | BSD-3-Clause | Cloudflare, streaming rewriter. Good for rewriting `src` to an image proxy, `cid:` links, adding `rel=noopener`. | DEPEND |
| `cssparser` | 0.38.0 (2026-09-07) | MPL-2.0 | Servo. File-level copyleft: fine as an unmodified dependency of an Apache-2.0 binary, modifications to its files must stay MPL. | Optional, for `<style>` sanitising |
| `lightningcss` | 1.0.0-alpha.72 | MPL-2.0 | Heavy. | Avoid |
| `html2text` | 0.17.4 (2026-10-18) | MIT | Text rendering for previews, search indexing and spam features. | DEPEND |
| `css-inline` | 0.25.0 | MIT | Inlines `<style>` into `style=`, then `filter_style_properties` can apply. | Option |
| `sanitize-html` | 0.10.0 (2025) | MIT | Small, single maintainer. | Avoid |
| `encoding_rs` | 0.8.44 (2026-10-30) | (Apache-2.0 OR MIT) AND BSD-3-Clause | Charset decoding, used by mail-parser `full_encoding`. | DEPEND |

Recommendation: DEPEND ammonia + lol_html + html2text. Defence in depth is the real control: render message HTML in a sandboxed iframe (no `allow-scripts`, no `allow-same-origin`) served with a strict CSP from a separate origin, proxy remote images (tracking protection), and treat CSS either by inlining then filtering properties or by dropping `<style>` blocks.

## 10. Stalwart Labs crates and other mail servers

### Stalwart Labs: license status on 2026-12-06

| Crate | crates.io latest | crates.io license (all versions) | GitHub repo | Monorepo status | Verdict |
|---|---|---|---|---|---|
| `mail-parser` | 1.0.4 (2026-12-03) | Apache-2.0 OR MIT | active | consumed from crates.io | DEPEND, fork-ready |
| `mail-builder` | 2.0.1 (2026-11-02) | Apache-2.0 OR MIT | active | consumed from crates.io | DEPEND, fork-ready |
| `mail-auth` | 0.17.0 (2026-12-03) | Apache-2.0 OR MIT | active | consumed from crates.io; its former `report` module now lives in AGPL `smtp-report` | DEPEND, fork-ready |
| `mail-send` | 0.7.0 (2026-11-01) | Apache-2.0 OR MIT | active | | Reference |
| `smtp-proto` | 0.2.5 (2026-10-01) | AGPL 0.1.0-0.1.2, then Apache-2.0 OR MIT 0.1.3-0.2.5 | not archived, no commit since 2026-10-01 | moved in, AGPL OR SEL, `publish = false` | FORK at 0.2.5 |
| `calcard` | 0.3.14 (2026-09-15) | Apache-2.0 OR MIT | archived ("0.3.14 is the last version published from here") | moved in, AGPL OR SEL 1.2.3 | FORK at 0.3.14 |
| `jmap-tools` | 0.1.8 (2026-08-20) | Apache-2.0 OR MIT | archived | moved in, AGPL OR SEL 1.2.3 | FORK if needed |
| `sieve-rs` | 0.7.3 (2026-08-18), 0.8-1.0.2 yanked | AGPL-3.0-only always | archived | moved in, AGPL OR SEL | Out |
| `jmap-client` | 0.4.5 (2026-11-29) | Apache-2.0 OR MIT | active | | Dev-dependency |
| `dns-update` | 0.6.5 (2026-12-03) | Apache-2.0 OR MIT | active, 36 contributors | consumed from crates.io | Optional (DNS provider APIs for ACME DNS-01 and DKIM record publishing) |
| `hashify`, `encodify` | 0.3.2 / 1.0.3 | Apache-2.0 OR MIT | active | consumed from crates.io | Transitive |
| `keep-proto`, `keep-client` | 1.0.0 (2026-11-09) | Apache-2.0 OR MIT | new repo 2026-10-17 | | Not relevant |
| Stalwart server (`stalwartlabs/stalwart`, formerly `mail-server`) | v1.2.3 (2026-12-03) | AGPL-3.0-only OR LicenseRef-SEL | 642 commits in 2026, 58 contributors | | Design reference only |
| Older `jmap-server`, `imap-server`, `smtp-server` repos | archived 2024 | AGPL-3.0 | | | Out |

Was the now-AGPL server code ever permissive? No. `stalwartlabs/jmap-server` had no LICENSE file until 2022-08-24 (a file containing "TODO"), then AGPL from 2022-08-27; before that the code was all-rights-reserved. `imap-server` and `smtp-server` were AGPL from their initial commit. `sieve-rs` was AGPL in all 19 published versions. The only permissive-to-AGPL transitions are the four libraries listed above, all forkable at their last permissive release.

Relicensing risk of the remaining permissive crates: a published version can never be revoked, so the risk is losing future fixes, not losing the code. The October 2026 pattern (functionality moved out of a permissive crate into AGPL; crates folded into the monorepo; tests made private) shows the mechanism is real and recent. The counterweight is that Stalwart itself still consumes mail-parser, mail-builder and mail-auth from crates.io, and a large external user base depends on them (mail-parser: 189 revdeps). Mitigation: exact pins, vendored mirror, Tabellarius' own fuzz and conformance tests on these crates (Stalwart's are now private), and a predefined fork trigger.

### Other projects (design reference)

| Project | Language | License | Status (2026) | Use |
|---|---|---|---|---|
| mox (github.com/mjl-/mox) | Go | MIT | 82 commits in 2026, last 2026-10-27, 29 contributors | Closest philosophy; single binary, embedded storage (bbolt), its own queue, MTA-STS, DANE, TLS-RPT, DMARC reports, Bayes junk filter. MIT: code can be ported with attribution. Primary design reference. |
| Aerogramme (github.com/deuxfleurs-org/aerogramme mirror) | Rust | EUPL-1.2 | 300 commits in 2026, last 2026-11-26, 10 contributors (activity verified on the GitHub mirror only; primary forge git.deuxfleurs.fr not checked) | IMAP server on imap-codec/imap-next, CalDAV. Design reference only. |
| KumoMTA | Rust | Apache-2.0 | 554 commits in 2026 | Outbound MTA code source (see area 1). |
| Rspamd | C/Lua | Apache-2.0 | very active | Antispam code source. |
| inbuxa/inbuxa-server | Rust | AGPL-3.0 | created 2026-09-20, 72 stars, 1,568 commits | "Complete mail server in one Rust binary". Reference only. |
| themadorg/madmail | Rust | AGPL-3.0 | created 2026-01-14, 226 stars | PGP-only single-binary server. Reference only. |
| goliajp/mailrs | Rust | Apache-2.0 | created 2026-03-02, 1 contributor | Multi-process, PostgreSQL or Kevy. Permissive code, unproven. |
| arumes31/rmail | Rust | MIT | created 2026-11-14, 1 contributor | PostgreSQL + Maildir + rspamd + ClamAV; claims EAS, CONDSTORE/QRESYNC. Permissive reference. |
| vSMTP (`vsmtp-server`) | Rust | GPL-3.0-only | last release 2023-03, repo gone | Out. |
| kannader | Rust | AGPL-3.0 | inactive since 2022 | Out. |
| mailcrab, mailtutan | Rust | Apache-2.0 OR MIT / MIT | active | Dev test SMTP servers, useful in CI. |

## Cross-cutting crates

| Need | Crate | Latest | License | Verdict |
|---|---|---|---|---|
| SASL | `rsasl` | 2.3.1 (2026-04-23) | Apache-2.0 OR MIT (was LGPL-2.1 for 2.0.0 previews 1-7, permissive since preview8 in 2022) | DEPEND or BUILD (PLAIN, LOGIN, OAUTHBEARER, SCRAM are small) |
| Password hashes (Modoboa import) | `sha-crypt`, `argon2`, `bcrypt` | 2026 | MIT OR Apache-2.0 / MIT | DEPEND (Modoboa's exact default scheme **UNVERIFIED**) |
| HTTP | `hyper`, `axum` | 1.13.0 / 0.8.9 | MIT | DEPEND (or Lorica's stack) |
| Caches, rate limits | `moka`, `governor` | 0.12.16 / 0.10.4 | (MIT OR Apache-2.0) AND Apache-2.0 / MIT | DEPEND |
| Stemming | `rust-stemmers` | 1.2.0 (2019) | MIT/BSD-3-Clause | DEPEND via tantivy |
| Attachment text extraction | `pdf-extract` | 0.12.1 (2026-09-16) | MIT | Later |

## Summary of verdicts

| Area | Crate | License | Verdict | Reason |
|---|---|---|---|---|
| MIME parse | mail-parser 1.0.4 | Apache-2.0 OR MIT | DEPEND (pin, fork-ready) | Best parser, active, but Stalwart single owner |
| MIME build | mail-builder 2.0.1 | Apache-2.0 OR MIT | DEPEND (pin, fork-ready) | Small, no unsafe |
| DKIM/SPF/DMARC/ARC | mail-auth 0.17.0 | Apache-2.0 OR MIT | DEPEND (pin, fork-ready) | Active security fixes; reports already stripped to AGPL |
| DMARC/TLS-RPT reports | (mail-auth 0.13.3 report module) | Apache-2.0 OR MIT | BUILD (fork source available) | Upstream moved it to AGPL |
| SMTP protocol | smtp-proto 0.2.5 | Apache-2.0 OR MIT | FORK | Upstream now AGPL, unpublished |
| SMTP server, queue, outbound | KumoMTA (code source), mail-send (reference) | Apache-2.0 | BUILD | No permissive server; KumoMTA has heavy C deps |
| MTA-STS, DANE, BIMI | none mature | n/a | BUILD | Only single-author 2026 crates exist |
| DNS | hickory-resolver 0.26.4 | MIT OR Apache-2.0 | DEPEND | Large team, DNSSEC, TLSA |
| TLS, ACME | rustls, instant-acme | permissive | DEPEND / reuse Lorica | Lorica stack |
| IMAP codec | imap-codec/imap-types 2.0.0-alpha.10 | MIT OR Apache-2.0 | DEPEND + contribute | No unsafe, fuzzed; rev2 and QRESYNC unfinished |
| IMAP server | none | n/a | BUILD | No framework exists |
| JMAP server | none usable (Stalwart AGPL; MarkAtwood kit unproven) | n/a | BUILD | Core is small, semantics are storage-bound |
| iCal/vCard | calcard 0.3.14 | Apache-2.0 OR MIT | FORK | Best in class, upstream now AGPL |
| CalDAV/CardDAV | dav-server (reference) | Apache-2.0 | BUILD | Must sit on Tabellarius storage |
| Sieve, ManageSieve | none | n/a | BUILD | Only AGPL or toy crates |
| KV store | redb 5.0.1 | MIT OR Apache-2.0 | DEPEND | Pure Rust, mature, tiny deps |
| Full-text search | tantivy 0.27.0 | MIT | DEPEND | Mature; index is rebuildable derived data |
| Bayes, pipeline | Rspamd (code source) | Apache-2.0 | BUILD | Crates are toys; Rspamd is portable |
| Fuzzy hash | tlsh2 1.1.0 | Apache-2.0 OR BSD-3-Clause | DEPEND/vendor | Only permissive TLSH |
| Image heuristics | image, imagesize, infer | permissive | DEPEND | Pure Rust |
| Local model | tract-onnx 0.23.11 | MIT OR Apache-2.0 | DEPEND (feature) | Pure Rust, no ONNX Runtime |
| EAS / WBXML | none | n/a | BUILD | No crate; all Rust EAS code is AGPL |
| HTML sanitising | ammonia 4.2.6 + lol_html 3.0.3 | MIT OR Apache-2.0 / BSD-3 | DEPEND | Mature; plus sandboxed iframe and CSP |

## Top risks

1. **Stalwart drift continues.** mail-parser, mail-builder and mail-auth are single-owner and the October 2026 moves prove features can migrate to AGPL. Mitigation: exact pins, vendored mirror, own fuzzing, fork trigger.
2. **imap-codec 2.0 is still alpha** after two and a half years; IMAP4rev2 and CONDSTORE/QRESYNC are unfinished; one maintainer. Tabellarius will spend real effort there, upstream or in a fork.
3. **Single-author AI-heavy crate families (mailrs, MarkAtwood's jmap and pkix kits) look complete** but have near-zero adoption and extreme churn (major versions every few weeks). Supply chain and correctness risk if adopted.
4. **C dependencies enter through defaults.** mail-auth and mail-send default to aws-lc-rs/aws-lc-sys; ort, rocksdb, heed, KumoMTA's OpenSSL and libunbound are all C/C++. Decide one crypto provider (aligned with Lorica) and enforce `default-features = false` plus `cargo deny`.
5. **Memory defaults exceed the 256 MB idle target.** redb's cache defaults to 1 GiB, tantivy needs at least 15 MB per writer thread, fjall's journal may grow to 512 MiB on disk. Budgets must be set explicitly and measured.

## Not verified

- Real idle RSS of redb + tantivy + the rest for 50 mailboxes (no benchmark was run).
- Code quality, fuzzing and test depth of any crate beyond the `unsafe` counts and `forbid` attributes reported here.
- Depth of CalDAV/CardDAV support in `dav-server`.
- Quality of `arumes31/rmail`'s EAS implementation and of the mailrs and MarkAtwood crates.
- License and reuse terms of the Pigeonhole Sieve test suite.
- Provenance of `fuzzyhash` (MIT) relative to GPL ssdeep.
- License of every file under Rspamd's `contrib/` directory.
- Aerogramme activity on its primary forge (only the GitHub mirror was checked).
- KumoMTA contribution terms (no CONTRIBUTING file found; CLA status not checked).
- Pyzor public server terms of use.
- Modoboa's default password hash scheme.
- Exchange ActiveSync patent position (out of scope here, open in the brief).

## Sources

- crates.io API: https://crates.io/api/v1/crates/{name} and /versions, /owners, /reverse_dependencies for every crate named above (queried 2026-12-06).
- Crate sources: https://static.crates.io/crates/{name}/{name}-{version}.crate
- Stalwart monorepo: https://github.com/stalwartlabs/stalwart (crates/*/Cargo.toml, CHANGELOG.md v1.0.0 entry of 2026-10-26)
- Stalwart blog, "Protecting Stalwart" (2026-10-16, updated 2026-12-05): https://stalw.art/blog/protecting-stalwart/
- Archived repos: https://github.com/stalwartlabs/calcard , https://github.com/stalwartlabs/jmap-tools , https://github.com/stalwartlabs/sieve
- mail-auth changelog: https://github.com/stalwartlabs/mail-auth/blob/main/CHANGELOG.md
- mail-parser, mail-builder changelogs: https://github.com/stalwartlabs/mail-parser , https://github.com/stalwartlabs/mail-builder
- Older Stalwart servers: https://github.com/stalwartlabs/jmap-server , https://github.com/stalwartlabs/imap-server , https://github.com/stalwartlabs/smtp-server
- imap-codec: https://github.com/duesee/imap-codec (imap-types/src/lib.rs extension table, issue #702), https://docs.rs/imap-codec/2.0.0-alpha.10/imap_codec/
- imap-next: https://github.com/duesee/imap-next
- KumoMTA: https://github.com/KumoCorp/kumomta (crates/, Cargo.toml)
- hickory-dns: https://github.com/hickory-dns/hickory-dns
- domain: https://github.com/NLnetLabs/domain
- redb: https://github.com/cberner/redb ; fjall: https://github.com/fjall-rs/fjall ; sled: https://github.com/spacejam/sled
- tantivy: https://github.com/quickwit-oss/tantivy ; Datadog acquisition: https://www.datadoghq.com/blog/datadog-acquires-quickwit/ ; interview: https://paradedb.com/blog/tantivy-interview ; https://news.ycombinator.com/item?id=42648043
- SeekStorm: https://github.com/SeekStorm/SeekStorm
- MarkAtwood kits: https://github.com/MarkAtwood/crate-jmap , https://github.com/MarkAtwood/crate-pkix , https://github.com/MarkAtwood/crate-sieve-form
- mailrs: https://github.com/goliajp/mailrs
- calcard / icalendar / dav-server / libdav: https://github.com/stalwartlabs/calcard , https://github.com/hoodie/icalendar , https://github.com/messense/dav-server-rs , https://git.sr.ht/~whynothugo/libdav
- Rspamd: https://github.com/rspamd/rspamd (LICENSE.md) ; SpamAssassin: https://github.com/apache/spamassassin
- tlsh2: https://github.com/vthib/tlsh ; ruzor: https://github.com/bonjourservices/ruzor
- tract: https://github.com/sonos/tract ; candle: https://github.com/huggingface/candle ; ort: https://github.com/pykeio/ort
- ammonia: https://github.com/rust-ammonia/ammonia ; lol-html: https://github.com/cloudflare/lol-html ; html5ever: https://github.com/servo/html5ever
- mox: https://github.com/mjl-/mox ; Aerogramme mirror: https://github.com/deuxfleurs-org/aerogramme
- Recent Rust mail and EAS projects: https://github.com/inbuxa/inbuxa-server , https://github.com/themadorg/madmail , https://github.com/arumes31/rmail , https://github.com/RBogie/tolk-jmap
