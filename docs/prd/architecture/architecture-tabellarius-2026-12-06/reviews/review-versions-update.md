# Review: versions and technology currency after the 2026-12-06 update

- Date: 2026-12-06
- Author: Romain G.
- Subject: `ARCHITECTURE-SPINE.md` (Stack table, named crates, standards and tools), with `.memlog.md` entries 48, 59 and 67 to 86 (today's update)
- Baseline: `extract-versions.md` and `reviews/review-versions.md` (both earlier today)
- Lens: every committed decision web-checked or reality-checked rather than asserted; current versions; each named technology still exists and fits.

## Verdict

**Pass with fixes. 0 critical, 1 high, 4 medium, 4 low.**

The Stack table is current: every row matched the live registry today, no pinned version has an OSV advisory, and the Rust, Node, pnpm, SQLite and RFC references all check out. The fixes are about fit and about checks that were never recorded. The `mail-auth` feature set leaves out ARC, which mail-auth 0.17.0 made opt-in. ARC's standing has shifted upstream without the spine noting it. Four Stack rows have no verification record, and one of them (`serde_json`) was superseded today. `postcard` 2.0 release candidates appeared before the spine tied the op log to `postcard` 1.x, and nobody recorded them. The `mail-auth` report fork needs a port across a reorganized API. The rows checked live here need no change apart from `serde_json` and the `mail-auth` features.

## Method

Everything was fetched on 2026-12-06. Nothing was compiled.

- crates.io API (`/api/v1/crates/<name>`, `/versions`, `/<version>`, `/<version>/dependencies`) for each of the 44 Rust rows and for `aws-lc-sys`, `hickory-proto`, `totp-rs`, `passkey`, `sqlite3mc-src`, `sqlite-plugin`, `redb` and `tantivy`.
- OSV `querybatch` with the exact pinned version of each crates.io and npm row; OSV `query` for all advisories of the rows that lack a verification record.
- npm registry for `svelte`, `vite`, `@sveltejs/vite-plugin-svelte`, `svelte-check`, `typescript`, `pnpm`, `svelte-preprocess`, `typescript-eslint` and `@sveltejs/kit`. `nodejs.org/dist/index.json` for Node.
- Rust channel manifests (`channel-rust-stable.toml`, `channel-rust-1.101.0.toml`).
- rfc-editor.org JSON for RFC 9979, 9989, 9990, 9991, 8058, 8460, 9051 and 6238. Datatracker for `draft-ietf-dmarc-arc-to-historic`.
- GitHub API and raw files: `stalwartlabs/mail-auth` (README, CHANGELOG), `rust-vmm/seccompiler` and `rust-vmm/rust-vmm`, `jamesmunns/postcard` releases, `serde-rs/json` releases, `utelle/SQLite3MultipleCiphers`, `letsencrypt/pebble`, `kennytm/qrcode-rust`, `lnicola/sd-notify` and `boinkor-net/governor`.
- sqlite.org (download and changes), docs.rs `postcard` 2.0.0-rc.2, w3.org WCAG 3.0 status, and a web search on the postcard 2.0 wire format.

## Findings

### High

**H1. The `mail-auth` Stack row has no ARC support.**
- Where: Stack row `mail-auth (exact pin, default-features = false, aws-lc-rs)`. AD-13 ("ARC sealing on forwards at `MVP-A+`"). The PRD evaluates ARC chains inbound and lets a trusted ARC chain override a DMARC `reject` (PRD lines 388 to 391, MVP-A), and requires ARC sealing (FR-16, MVP-A+).
- Evidence: the mail-auth 0.17.0 features on crates.io are `default = [aws-lc-rs, dns-hickory, rustls-platform-verifier]`, with a separate `arc = []` feature. The README says ARC "remains available, but is opt-in behind the `arc` feature and is no longer enabled by default". With the row as written, `verify_arc` and `ArcSealer` are not compiled in, so the MVP-A inbound DMARC story cannot meet the PRD. The earlier fix in `review-versions.md` 2.8 asserted the feature list rather than checking it against the 0.17.0 feature table.
- Fix: write the row as `default-features = false, features = ["aws-lc-rs", "arc"]` and add a `.memlog.md` version entry. Also note that with `default-features = false` no root store is enabled. That is harmless as long as `mail-auth` only resolves through `dns` (AD-29, S6). If S6 ends up using a mail-auth TLS resolver, it must add `webpki-roots` or `rustls-platform-verifier` (mail-auth 0.16.0 changelog).

### Medium

**M1. ARC's standing has changed upstream and the spine does not record it.**
- Where: AD-13, the inbound DMARC path (AD-29 and the PRD trusted-forwarder rule), and the Deferred list.
- Evidence: `draft-ietf-dmarc-arc-to-historic-01` (2026-10-21) asks for RFC 8617 to be reclassified as Historic and says receivers "should not base delivery decisions on ARC chain validity without robust reputation signals". Datatracker (updated 2026-12-03) lists it as "Dead WG Document" with no RFC number, so the reclassification is not settled. The chosen crate already labels ARC historic and points to DKIM2 (`draft-ietf-dkim-dkim2-spec-09`, implemented in mail-auth 0.16.0 with Ed25519, RSA and ML-DSA-44 signatures). Neither the spine nor the research records any of this. The spine's post-quantum posture ("signature algorithms kept agile") never mentions DKIM2, even though DKIM2 is where post-quantum mail signatures are going.
- Fix: add to Deferred an owner note that ARC is kept for interop under the trusted-forwarder list (which is the reputation signal the draft asks for), and that the ARC sealing story (FR-16) re-checks the IETF status before it starts. Add DKIM2 as a watched standard under AD-10 "At rest" and "Certificate and DKIM key types are settings", with no commitment yet.

**M2. Four Stack rows have no verification record, and one changed today.**
- Where: Stack rows `hyper-util` 0.1.21, `serde` 1.0.229, `serde_json` 1.0.154 and `rustix` 1.1.6. They were added after `review-verify.md` (line 353 asked for them), but they appear in neither `extract-versions.md`, `review-versions.md` nor any `.memlog.md` version entry. The Stack header still says "Verified current on 2026-12-06" for every row.
- Evidence (live today):
  - `hyper-util` 0.1.21 (2026-09-24, MIT) is current.
  - `serde` 1.0.229 (2026-07-18, MIT OR Apache-2.0) is current.
  - `rustix` 1.1.6 (2026-10-27, Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT) is current.
  - `serde_json` is now **1.0.156**. 1.0.155 and 1.0.156 were both published today: "Preserve arbitrary precision during deserialization of Number from Value" and "Fix invalid UTF-8 in error message when deserializing bool in a map key". No advisory exists. Whether the second fix touches soundness is UNVERIFIED (the code was not read). JMAP and the admin API parse untrusted JSON.
  - None of the four has an OSV advisory on its pinned version.
- Fix: set `serde_json` to 1.0.156. Add one `.memlog.md` version entry for the four rows with date, license and source.

**M3. The op log codec is pinned to `postcard` 1.x, and nobody recorded the 2.0 release candidates.**
- Where: AD-5 mechanism ("payloads use `postcard`"), memlog entry 33 ("payload codec postcard 1.x") and entry 48 (1.2.0). AD-22 keeps op variants decodable for as long as any retained backup holds them, so the codec's byte format is effectively permanent.
- Evidence:
  - crates.io lists `postcard` 2.0.0-rc.0, rc.1 (2026-11-27) and rc.2 (2026-11-29) after 1.2.0 (2026-11-21).
  - docs.rs for 2.0.0-rc.2 says 2.0 implements "Postcard Wire Specification 1.1".
  - The 1.x stability policy says that breaking the wire format requires a major version.
  - The maintainer's postcard 2.0 RFC (issue #128) intended 2.0 to stay wire-compatible with 1.x. The RC itself does not confirm byte equality, so compatibility is UNVERIFIED.
- Fix: pin `=1.2.0`. Add a spine rule that the store's tests hold golden byte fixtures for every op variant, and that a codec major upgrade must reproduce them byte for byte. Re-check at 2.0 final.

**M4. The `mail-auth-reports-tab` fork needs a port, not a copy.**
- Where: AD-24 forks (`mail-auth-reports-tab`, the `mail-auth` 0.13.3 report module), with AD-2 listing it under `smtp`. It serves FR-44 and FR-28 at MVP-A+.
- Evidence: the mail-auth 0.14.0 changelog removed the `report` module (DMARC aggregate, ARF and TLS-RPT parsing and generation) in the same release that reorganized the public API. It renamed record types (`DmarcRecord`, `Error::Parse`), removed the public constructors of `DkimOutput`, `ArcOutput` and `DmarcOutput`, and made the fields of `AuthenticatedMessage` private. A module copied from 0.13.3 will therefore not compile against the pinned 0.17.0 without adaptation. The fork choice itself holds: 0.13.3 already writes aggregate reports to RFC 9990 (version `1.0`, a single `spf` element), per its changelog.
- Fix: state in AD-24 that the fork is ported to the 0.17.0 API, and size that work in the FR-44 story. Record RFC 9990 conformance of 0.13.3 as verified.

### Low

**L1. The `seccompiler` upstream has moved.**
- Evidence: `rust-vmm/seccompiler` is archived ("The code now lives in the mono-repo: rust-vmm/rust-vmm"). The monorepo is active (last push 2026-11-30) and its `seccompiler/Cargo.toml` is still at 0.5.0. The crates.io `repository` field still points at the archived repository. 0.5.0 (2025-03-07) is 21 months old but still the latest release, with 16.7 M recent downloads and no RustSec advisory.
- Fix: record the monorepo as the upstream in `extract-versions.md` and in the future `THIRD_PARTY.md` and SBOM metadata, so a maintenance check does not read the archive flag as abandonment.

**L2. The `rustix` advisory floor is missing.**
- Evidence: RUSTSEC-2026-0486 (xattr functions mark unwritten bytes as initialized, affects 1.0.0 up to 1.1.6, fixed in 1.1.6; OSV modified 2026-11-11). The pin is safe, but the Stack header's list of advisory floors leaves it out.
- Fix: add `rustix 1.1.6` to the floors.

**L3. `mail-auth` is coupled to the `aws-lc-sys` version.**
- Evidence: mail-auth 0.17.0 depends on `aws-lc-sys ^0.47` directly (for ML-DSA-44), alongside `aws-lc-rs ^1.18.2`. Its README warns that if `aws-lc-rs` moves to a newer `aws-lc-sys` first, "both copies of AWS-LC are built and linked". That does not add a second provider, but it duplicates the C library and the binary size, and it can hide two versions under one name.
- Fix: in `deny.toml`, deny multiple versions of `aws-lc-sys`, and gate `aws-lc-rs` upgrades on `mail-auth` following.

**L4. The TypeScript 6 line is quiet.**
- Evidence: `typescript` 6.0.3 (2026-04-16) is still the last 6.x release. `latest` is 7.0.2, with 7.1.1-rc and 7.2 nightlies out. Live today, `svelte-check` 4.7.9 and `svelte-preprocess` 6.0.6 still peer on `^5 || ^6`, and `typescript-eslint` 8.74.0 on `<6.1.0`, so the pin is right. `@sveltejs/kit` 3.5.0 already accepts `^7.1`, which suggests the Svelte tooling will move.
- Fix: keep 6.0.3, and turn the existing re-check into a dated trigger in the first frontend story.

## Verified current (no change needed)

| Item | Live value (2026-12-06) | Source |
| --- | --- | --- |
| Rust | 1.100.1 stable (rustc 2026-11-25, manifest 2026-11-27); `channel-rust-1.101.0.toml` 404 | static.rust-lang.org |
| Rust rows checked live, besides those discussed above | each equals its spine version: `tokio`, `tokio-util`, `hyper`, `axum`, `tower`, `rustls` (0.24.0-dev.3 is a pre-release), `tokio-rustls`, `aws-lc-rs`, `instant-acme`, `hickory-resolver`, `rusqlite`, `libsqlite3-sys`, `postcard` stable, `mail-parser`, `mail-builder`, `mail-auth`, `imap-codec`/`imap-types` alphas, `smtp-proto`, `calcard`, `jmap-tools`, `ammonia`, `lol_html`, `argon2`, `webauthn-rs`, `seccompiler`, `qrcode`, `zeroize`, `arc-swap`, `moka`, `governor`, `thiserror`, `toml` (1.2.3+spec-1.1.0), `sd-notify`, `tracing`, `tracing-subscriber`, `prometheus-client`, `rust-embed`, every cargo tool | crates.io API |
| OSV | no advisory on any pinned version (44 crates.io rows, 6 npm rows) | api.osv.dev querybatch |
| `qrcode` 0.15.0 features | `default = [std, image, svg, pic, eps]`, so `default-features = false` with `std` and `svg` keeps `image` out, as memlog entry 59 says; repo active (push 2026-11-19) | crates.io, GitHub |
| `seccompiler` license | Apache-2.0 OR BSD-3-Clause, both on the `deny.toml` allow list | crates.io, `deny.toml` |
| Node.js | 26.14.0 (2026-11-30), LTS "Lithium" | nodejs.org/dist/index.json |
| pnpm | `latest` 12.26.0 (2026-12-02); 12.27.0 is on `next-12` only | npm |
| svelte, vite, vite-plugin-svelte, svelte-check | 5.60.2, 8.4.1, 7.3.3 (peers `vite ^8`, `svelte ^5.46.4`), 4.7.9 | npm |
| SQLite | 3.54.1 (2026-10-16) is the latest; equals the bundled version | sqlite.org |
| SQLite3 Multiple Ciphers (S2 fallback) | v2.7.1 (2026-11-15) latest, repo active | GitHub |
| pebble (test harness) | v2.10.3 (2026-11-11), not archived | GitHub |
| RFC 9979 | "Registration of Further IMAP/JMAP Keywords and Mailbox Name Attributes", May 2026, Informational | rfc-editor.org |
| RFC 9989 / 9990 / 9991 | DMARC / aggregate / failure reporting, May 2026, Proposed Standard, obsolete RFC 7489 | rfc-editor.org |
| RFC 8058, RFC 8460 | one-click unsubscribe; SMTP TLS reporting. Both current, not obsoleted | rfc-editor.org |
| mail-auth DMARC | conforms to RFC 9989 and 9990 (README "Conformed RFCs") | GitHub README |
| WCAG 2.2 AA (frontend gate) | still the target; WCAG 3.0 is a Working Draft (2026-09-10) | w3.org |

Not checked: the embedded password list (its source awaits the owner under PRD §13 Q11, so there is nothing to verify), and runtime behaviour of any combination above.

## Sources

- https://crates.io/api/v1/crates/{name} , /versions , /{version} , /{version}/dependencies
- https://api.osv.dev/v1/querybatch , https://api.osv.dev/v1/query , https://api.osv.dev/v1/vulns/RUSTSEC-2026-0486
- https://registry.npmjs.org/{svelte,vite,@sveltejs/vite-plugin-svelte,svelte-check,typescript,pnpm,svelte-preprocess,typescript-eslint,@sveltejs/kit}
- https://nodejs.org/dist/index.json
- https://static.rust-lang.org/dist/channel-rust-stable.toml , https://static.rust-lang.org/dist/channel-rust-1.101.0.toml
- https://www.rfc-editor.org/rfc/rfc{9979,9989,9990,9991,8058,8460,9051,6238}.json
- https://datatracker.ietf.org/doc/draft-ietf-dmarc-arc-to-historic/
- https://github.com/stalwartlabs/mail-auth (README.md, CHANGELOG.md)
- https://github.com/rust-vmm/seccompiler , https://github.com/rust-vmm/rust-vmm (seccompiler/Cargo.toml)
- https://github.com/jamesmunns/postcard/releases , https://docs.rs/crate/postcard/2.0.0-rc.2 , https://github.com/jamesmunns/postcard/issues/128 , https://docs.rs/crate/postcard/1.0.8/source/spec/src/wire-format.md
- https://github.com/serde-rs/json/releases
- https://sqlite.org/download.html , https://sqlite.org/changes.html
- https://github.com/utelle/SQLite3MultipleCiphers/releases , https://github.com/letsencrypt/pebble/releases
- https://www.w3.org/TR/wcag-3.0/
