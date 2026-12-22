# Lorica extraction scan for Tabellarius

Author: Romain G.
Date: 2026-12-06
Source: `../Lorica` at `79da8e63` (2026-12-04), latest tag `v1.11.0`, 779 commits. Read-only scan; line counts are `wc -l` of `src/**/*.rs` (tests included where they live inline).

## Headline findings

1. **Lorica is ring-first; Tabellarius bans ring.** Every rustls, tokio-rustls, instant-acme and hyper-rustls entry pins `features = ["ring"]` under an audit rule ("audit M-6", `lorica-tls/Cargo.toml`). The lockfile still carries `aws-lc-rs` through `jsonwebtoken` (`aws_lc_rs` feature, `lorica-api`), `rcgen` in `lorica-adcs` and the optional AWS SDK. Any reused code must invert the provider. The change is mechanical (`rustls::crypto::ring::*` to `rustls::crypto::aws_lc_rs::*`, `ring::digest`/`ring::aead`/`ring::rand` to the `aws_lc_rs` equivalents, which mirror ring's API), but it touches every file copied.
2. **No post-quantum key exchange in Lorica.** The ring provider has no ML-KEM; nothing in the tree mentions `X25519MLKEM768`. Tabellarius gets hybrid PQ by moving to the aws-lc-rs provider, where rustls 0.23 offers `X25519MLKEM768` in its default groups (I am fairly sure of the default ordering; verify against the pinned rustls version).
3. **No TLS-ALPN-01, no ARI, no persisted ACME account.** `lorica-acme/src/driver.rs:143-163` creates a fresh account per issuance (`only_return_existing: false`, credentials discarded). Renewal is a "days remaining <= threshold" rule (`lorica-api/src/acme/renewal.rs:148-175`); ARI appears only in a comment. Tabellarius needs all three.
4. **No 2FA in the admin plane.** No TOTP or WebAuthn code anywhere in `lorica-api`. CSRF defence is SameSite=Strict plus loopback bind plus no CORS layer, not a token.
5. **`cargo deny` is configured but never run.** `deny.toml` exists; no workflow and not `ci-check.Dockerfile` invokes it (grep verified). Only `cargo audit` runs.

## 1. Workspace layout

Root `Cargo.toml`: resolver 2, 36 members, `exclude = ["fuzz", "spikes"]`, a small `[workspace.dependencies]` table (tokio, http, h2, bytes, reqwest 0.13 with `rustls-no-provider`). Every crate is `edition = "2021"`, `license = "Apache-2.0"`. Toolchain: `rust-toolchain.toml` pins `channel = "1.100.1"` with clippy and rustfmt (Tabellarius already carries the same pin).

**Lints.** No `[workspace.lints]`. Lint policy is per-crate attributes and inconsistent: `#![deny(unsafe_code)]` in lorica-acme, -adcs, -api, -automation-policy, -bench, -cluster, -config; `#![deny(clippy::all)]` in some, `#![warn(clippy::all)]` in others; `lorica-proxy` alone has a `[lints.rust]` table. No `forbid(unsafe_code)` anywhere. CI runs `cargo clippy --workspace --all-targets -- -D warnings`. `clippy.toml` uses `disallowed-methods` to force every reqwest client and every `rustls::ClientConfig::builder` through `lorica_tls::http_client`: a policy enforced by the linter rather than by convention. That pattern is worth copying verbatim.

**Crates (Rust lines, internal deps):**

| Group | Crate | Lines | Depends on |
|---|---|---|---|
| Pingora fork | lorica-core | 40,671 | error, http, pool, runtime, timeout, tls |
| | lorica-proxy | 10,736 | cache, core, error, http |
| | lorica-cache | 8,791 | core, error, header-serde, http, lru, timeout |
| | lorica-lb, -pool, -http, -error, -timeout, -runtime, -limits, -ketama, -lru, -memory-cache, -header-serde, tinyufo | 383 to 2,264 each | small internal graph |
| | lorica-tls | 3,213 | error (half Cloudflare, half Lorica-owned) |
| Lorica-owned | lorica (binary) | 68,460 | 26 workspace crates |
| | lorica-api | 123,710 | acme, adcs, cache, cluster, config, dashboard, fleet, mcp, metrics, notify, stream, tls, waf, bench, automation-policy |
| | lorica-config | 53,206 | automation-policy |
| | lorica-stream | 17,235 | config, core, shmem, tls, worker |
| | lorica-cluster | 17,151 | command |
| | lorica-mcp | 8,836 | automation-policy, tls |
| | lorica-adcs | 6,778 | tls |
| | lorica-waf | 5,381 | none |
| | lorica-shmem | 4,903 | none |
| | lorica-bench | 4,699 | config, metrics, notify, tls |
| | lorica-fleet | 4,452 | cluster, config |
| | lorica-worker | 3,993 | none |
| | lorica-command | 3,616 | none (prost 0.14) |
| | lorica-acme | 3,383 | tls |
| | lorica-notify | 2,840 | metrics, tls (lettre 0.11) |
| | lorica-challenge | 2,658 | none |
| | lorica-automation-policy | 2,097 | none |
| | lorica-geoip | 1,142 | tls |
| | lorica-metrics | 945 | none |
| | lorica-dashboard | 480 (+ ~67k lines Svelte/TS) | none |

`lorica-api` is the hub and the tangle: ACME scheduling, certificate store glue, audit, auth, sessions and every REST handler live there. Leaf crates (acme, tls, metrics, worker, command, dashboard, automation-policy) have clean boundaries.

## 2. TLS stack

- rustls `0.23.12` with `default-features = false, features = ["ring", "logging", "std", "tls12"]`; tokio-rustls 0.26 (ring); rustls-pki-types `PemObject` for PEM (rustls-pemfile removed, RUSTSEC-2025-0134); x509-parser 0.18; webpki-roots 1; rustls-native-certs 0.8; arc-swap 1.
- **SNI resolver**: `lorica-tls/src/cert_resolver.rs`, 1,665 lines, Lorica copyright. `CertResolver` implements `ResolvesServerCert` with exact and wildcard lookup, several certificates per name sorted by expiry, atomic hot swap through `ArcSwap` (`reload(Vec<CertData>) -> ReloadStats`), a no-SNI path that picks the cert by the local IP's `iPAddress` SAN (`ResolvesServerCertByLocalIp`, `LocalIpResolver`), and OCSP staple refresh keyed by `LeafFingerprint` (SHA-256 of the leaf DER). `ocsp.rs` (395 lines) fetches staples.
- **Outbound policy**: `http_client.rs` (604 lines) builds every reqwest/rustls client with explicit roots and provider; paired with the clippy gate above.
- **Coupling**: the resolver depends only on `lorica-error` (746 lines, Pingora), rustls, x509-parser and arc-swap. `lib.rs` (422 lines) is Cloudflare-copyright Pingora glue (PEM loaders, CRL loading). The resolver is not tangled with proxy code; its listener wiring lives in `lorica-core/src/listeners/tls/rustls/mod.rs` and `lorica/src/proxy_wiring*`, which Tabellarius would not take.
- Reusable as a crate after: swapping `lorica_error` for a local error type, swapping `rustls::crypto::ring::sign::any_supported_type` and `ring::digest` to aws-lc-rs, and adding per-listener ALPN selection for TLS-ALPN-01 (`acme-tls/1`), which Lorica lacks.

## 3. ACME

- `lorica-acme` (3,383 lines, 1,235 of them tests): "pure protocol core", no DB, no axum. instant-acme 0.8 (ring + hyper-rustls, default features off), rcgen 0.14 for CSRs, a custom hyper connector built from `lorica_tls::http_client`.
- Entry points (`lib.rs`): `issue_http01` (via the `Http01ChallengeSolver` trait, `driver.rs:64`), `issue_dns01`, `begin_manual_dns01` / `finalize_manual_dns01` (two-step manual DNS-01).
- DNS providers behind the `DnsChallenger` trait: Cloudflare (188 lines), OVH (295), Aliyun/Alidns with RPC signature (420), Route53 (158, behind feature `route53`, AWS SDK with default features off to avoid rustls 0.21). Exactly the four providers in the Tabellarius brief. Tested with wiremock.
- Gaps: no TLS-ALPN-01; account created per order (`driver.rs:143-163`); no ARI; `DnsChallengeConfig` is stringly typed (`provider: String`, overloaded `api_token`/`api_secret`).
- Storage and scheduling live in `lorica-api/src/acme/` (3,806 lines): `store.rs` keeps pending HTTP-01 tokens in SQLite with a 30-minute TTL so forked workers can serve them; `renewal.rs` (956 lines) is the background renewal task plus a 48-hour minimum interval for automation-token-triggered renewals; `fleet.rs` and `dns01_manual.rs` are Lorica-specific. Certificate private keys are encrypted at rest with AES-256-GCM via ring (`lorica-config/src/crypto.rs`, 226 lines; `store/certs.rs`).

## 4. Dashboard and admin API

- **Frontend**: Svelte `^5.59.2`, Vite `^8.4.1`, TypeScript `~6.0.3`, vitest 5, eslint 10 with eslint-plugin-svelte, svelte-check. Zero runtime dependencies in `package.json` (devDependencies only). 252 source files, about 67,000 lines. pnpm 10 in CI with `pnpm audit --prod`; `build.rs` runs `npm install` / `npm run build`, skippable with `SKIP_FRONTEND_BUILD`.
- **Embedding**: `rust-embed` 8 serves `frontend/dist`; `mime_guess` for types. `lorica-dashboard/src/csp.rs` builds a CSP with a per-request CSP3 `style-src` nonce from `getrandom`.
- **API**: axum 0.8, REST + JSON, tower-http (catch-panic), hyper-util server over TLS (`management_tls.rs`, 631 lines). Bound to `127.0.0.1` only (`server.rs:1810`). Global 1 MiB body limit with per-route overrides. No CORS layer by design (`server.rs:1771-1778`).
- **Auth**: Argon2id with `Params::new(19456, 2, 1)` (OWASP minimum, `auth.rs:23-27`); cookie `lorica_session` with `HttpOnly; Secure; SameSite=Strict; Path=/api`, 30-minute sliding timeout, sessions persisted in SQLite (migration 019) and invalidated on role change; RBAC roles; forced password change on first run; login rate limit 5 attempts / 60 s per IP (`middleware/rate_limit.rs`); constant-time compare via `subtle`. The separate automation plane uses bearer tokens and OIDC (JWT via jsonwebtoken), no cookies.
- **CSRF**: no token. The 403 variant exists in `error.rs` but the defence is SameSite=Strict + same-origin SPA + loopback + absent CORS. Acceptable for a loopback-only console; Tabellarius's webmail, which is internet-facing, cannot rely on it.
- **2FA**: none.

## 5. Storage, config, audit

- SQLite through rusqlite 0.43 `bundled`, `journal_mode=WAL`, `synchronous=NORMAL` (`lorica-config/src/store/mod.rs`, 3,937 lines; 30 store modules).
- Migrations: a `const MIGRATIONS: &[(i64, fn(&Connection))]` array of 81 entries; the first 18 load SQL via `include_str!`, later ones are Rust functions. Forward-only, version-numbered.
- Config export/import as TOML (`export.rs` 187 lines, `import.rs` 884, `diff.rs` 660 for a preview diff).
- Audit log (`lorica-api/src/audit.rs`, 1,215 lines): linear SHA-256 hash chain over every field, with a "retention seal" so truncation stays verifiable. Explicitly documented as tamper-evident, not tamper-proof (unkeyed hash, in-band seal). Also emitted on the `lorica::audit` tracing target.
- Tabellarius stores mail, so SQLite-for-config is a decision for the architecture, not a default; the audit chain and migration array are independent of that choice.

## 6. Process model and hardening

- `lorica-worker` (3,993 lines): supervisor forks N workers (`--workers auto`), passes listening sockets with `SCM_RIGHTS` (`fd_passing.rs`, 928 lines), hot binary upgrade by fork+execv with an Ed25519-verified binary (`lorica-api/src/upgrade.rs`) and `sd_notify READY=1 / MAINPID` handover, drain with `EXTEND_TIMEOUT_USEC`.
- `lorica-command` (3,616 lines): protobuf (prost 0.14) command channel supervisor to worker with RPC and coalescing. `lorica-shmem`: memfd shared memory with about 21 `unsafe` sites.
- No in-process seccomp, landlock or `prctl` (grep verified). Sandboxing is fully delegated to systemd.
- `dist/lorica.service`: `Type=notify`, `NotifyAccess=all`, dedicated user, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/lorica`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `CapabilityBoundingSet=AmbientCapabilities=CAP_NET_BIND_SERVICE`, `ProtectKernel{Tunables,Modules,Logs}`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`, `RestrictSUIDSGID`, `RestrictNamespaces`, `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged @resources`, `~@chown:EPERM` (fail soft), `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`, `RemoveIPC`, `KeyringMode=private`, `UMask=0077`, `KillMode=mixed`, `LimitNOFILE=65536`. Every line carries its rationale.

## 7. Packaging, CI, release

- `dist/build-deb.sh` (406 lines): hand-built tree, `dpkg-deb --root-owner-group`. `dist/build-rpm.sh` (52) + `dist/rpm/lorica.spec` via `rpmbuild`. No cargo-deb, no nfpm.
- `dist/build-package-repo.sh` (115): `apt-ftparchive` + `createrepo_c`; GPG clearsigned `InRelease`, `Release.gpg`, `repomd.xml.asc`; client `.repo` with `gpgcheck=1` and `repo_gpgcheck=1`. RPMs signed with `rpmsign --addsign --rpmv4`; `.deb` files get detached armored signatures. Published to GitHub Pages (`actions/upload-pages-artifact`, `deploy-pages`). Public key committed at `docs/lorica-signing-key.asc`. `dist/tests/` holds deb/rpm upgrade and persistence scripts.
- SBOM: `cargo-cyclonedx 0.5.9`, CycloneDX 1.5 JSON, asserted non-empty in CI.
- `.github/workflows/ci.yml` (1,388 lines) jobs: lint (fmt, clippy `-D warnings`, frontend check/lint, `pnpm audit --prod`, `cargo audit`), semgrep, test, coverage, e2e-docker, e2e-l4, e2e-report, e2e-perf, adcs-harness, build-binaries, run-on-oldest (glibc floor), package, test-deb-install, test-deb-upgrade, test-rpm-install, test-rpm-upgrade, test-package-repo, verify-tag (GPG), release (`gh release create`). `tag-release.yml` (128) cuts signed tags. `fuzz.yml` (41): weekly cargo-fuzz on nightly, 5 targets, 600 s each, crashes uploaded.
- `deny.toml`: x86_64 Linux graph, permissive license allowlist (includes MPL-2.0 and OpenSSL), `unknown-registry`/`unknown-git = deny`, `multiple-versions = warn`. Not executed in CI (see headline 5). `.cargo/audit.toml` documents each ignored advisory with path, exposure and revisit trigger.
- `ci-check.Dockerfile` replays the workflow's `cargo fmt|clippy|test` lines locally.

## 8. Observability

- `tracing` 0.1 + `tracing-subscriber` 0.3 (`json`, `env-filter`); JSON is the default log format (`lorica/src/cli.rs:91-92`), text optional; `tracing-appender` daily rolling file with a non-blocking guard (`cli.rs:980-1027`). Pingora crates still use `log`.
- Metrics: `prometheus` 0.14 in `lorica-metrics` (945 lines), one process-global registry plus cross-worker counter delta aggregation to the supervisor. Grafana dashboards in `dist/grafana/`.
- OpenTelemetry 0.33 (OTLP/HTTP traces and logs) behind feature `otel`.

## 9. Testing

- Unit tests inline, `tests.rs` per module; integration tests per crate (`lorica/tests/*`).
- `tests-e2e-docker/`: compose files (`docker-compose.yml`, `.l4.yml`, `.perf.yml`), about 18 entrypoint scripts per scenario (acme, workers, cluster, hot-upgrade, otel, mcp, streams), a `test-runner/`, and real Let's Encrypt test servers: `pebble:2.8.0` with `-strict` and `pebble-challtestsrv:2.8.0` as mock DNS. This is directly reusable for Tabellarius ACME tests.
- `fuzz/` is a separate cargo-fuzz crate (excluded from the workspace) with `fuzz_targets/*.rs` (waf, api input, OCSP response, PROXY protocol, ClientHello).

## 10. License and provenance

- Lorica is Apache-2.0 (`LICENSE`), same as Tabellarius; reuse is permitted with NOTICE preservation.
- `NOTICE` and `FORK.md`: Lorica is a fork of Cloudflare Pingora (Apache-2.0, `0.8.0` baseline, forked 2026-03-29). Files carrying `Copyright Cloudflare, Inc.` (all of lorica-core/-proxy/-http/-error/-pool/-timeout/-cache/-lb/etc., and `lorica-tls/src/lib.rs`) must keep that header and require Tabellarius's NOTICE to credit Pingora if copied. Lorica-owned files (`cert_resolver.rs`, `ocsp.rs`, `http_client.rs`, `no_debug.rs`, all of lorica-acme, -api, -config, -dashboard, -worker, -metrics) carry only `Copyright 2026 Rwx-G (Lorica)`; same author, so no third-party attribution beyond Lorica itself.
- Sozu patterns (AGPL-3.0) are "reimplemented from scratch, no code copied". `lorica-worker` and `lorica-command` follow those patterns; reusing them is fine legally, but any Tabellarius doc should repeat that no Sozu code is involved.
- NOTICE also carries DB-IP CC-BY-4.0 attribution for GeoIP data; irrelevant unless Tabellarius reuses `lorica-geoip`.

## Recommendation

| Component | Reuse mode | Reason |
|---|---|---|
| `lorica-tls::cert_resolver` (SNI, wildcard, ArcSwap hot reload, IP SAN, OCSP staple refresh) | Copy as crate, adapt | Lorica-owned, depends only on lorica-error + rustls + x509-parser + arc-swap; must flip ring to aws-lc-rs, drop lorica-error, add ALPN-aware path for `acme-tls/1` |
| `lorica-tls::http_client` + `clippy.toml` disallowed-methods gate | Copy, adapt | One outbound TLS policy enforced by clippy; provider flip only |
| `lorica-tls::lib.rs` (Pingora PEM/CRL helpers) | Pattern only | Cloudflare-copyright glue, small, easier to rewrite on rustls-pki-types than to carry the attribution |
| `lorica-acme` (instant-acme driver, CSR, 4 DNS challengers, wiremock tests) | Copy as crate, adapt | Clean DB-free boundary and exactly the brief's providers; must add TLS-ALPN-01, persisted account credentials, ARI, typed provider config, aws-lc-rs features |
| ACME scheduler/store (`lorica-api/src/acme/`) | Pattern only | Tied to axum handlers, Lorica SQLite schema, audit and fleet; take the TTL challenge store and threshold logic as design |
| `lorica-dashboard` (rust-embed + CSP nonce + build.rs) | Copy, adapt | 480 Rust lines, generic; rename and reuse for the admin console |
| Svelte 5 / Vite 8 / TS 6 frontend toolchain and lint config | Adapt | Same stack for admin console; zero runtime deps is the bar to keep; pages themselves are proxy-specific |
| Admin auth (Argon2id params, session cookie flags, SQLite sessions, login rate limit, RBAC) | Adapt | Sound baseline, but lives inside the 123k-line lorica-api; extract into a small auth module and add TOTP/WebAuthn, which Lorica lacks |
| CSRF approach (SameSite=Strict, loopback, no CORS) | Pattern only, admin console only | Valid for loopback admin; the internet-facing webmail needs explicit CSRF tokens or Origin checks |
| `lorica-api` as a whole | Do not reuse | Proxy-specific hub, 123,710 lines, depends on 15 workspace crates |
| SQLite config store + migration array (`lorica-config`) | Pattern only | Migration-array and WAL settings are good patterns; the schema is proxy-specific and Tabellarius's store choice is open |
| TOML export/import/diff | Pattern only | Model-bound; keep the export, import, preview-diff flow |
| Hash-chained audit log | Adapt | Self-contained design with retention seal; consider keying the hash (HMAC) to move toward tamper-proof |
| At-rest key encryption (`lorica-config/src/crypto.rs`) | Adapt | 226 lines of AEAD on ring; port to aws-lc-rs |
| `lorica-worker` + `lorica-command` (fork, SCM_RIGHTS, hot upgrade, protobuf channel) | Pattern only | Proxy-shaped process model; a mail server with long-lived IMAP sessions needs its own decision; the sd_notify MAINPID handover and drain extension are worth copying as technique |
| `lorica-shmem` | Do not reuse | memfd + unsafe shared tables built for per-request proxy counters |
| systemd unit (`dist/lorica.service`) | Copy, adapt | Commented hardening set; adjust capabilities (ports 25/465/587/993/443), paths, address families, keep the fail-soft syscall pattern |
| `dist/` deb/rpm scripts, spec, package repo builder, Pages publish, signed tags | Copy, adapt | Proven signed APT/DNF pipeline; rename and adjust file list, keep the install/upgrade test scripts |
| CI workflow (lint, semgrep, coverage, package tests, run-on-oldest, verify-tag, release) | Adapt | Mature pipeline; trim proxy-specific jobs and add `cargo deny check`, which Lorica never runs |
| SBOM (cargo-cyclonedx 0.5.9, non-empty assert) | Copy | Drop-in step |
| `deny.toml`, `.cargo/audit.toml` discipline | Copy, adapt | Tabellarius already has a deny.toml; keep the documented-ignore convention and add a `[bans]` deny on `ring` |
| `lorica-metrics` (Prometheus registry, cross-worker aggregation) | Adapt | Small and generic; the cross-worker part only matters if Tabellarius forks workers |
| Logging (tracing JSON default, rolling appender, OTLP feature) | Pattern only | A few dozen lines in `cli.rs`; rewrite to taste |
| e2e Docker harness with pebble + challtestsrv | Adapt | Directly reusable for ACME e2e; scenario scripts are proxy-specific |
| Fuzz layout (separate cargo-fuzz crate, weekly workflow) | Copy layout | Structure and workflow reusable; targets become SMTP/IMAP/MIME parsers |
| Pingora fork crates (core, proxy, cache, lb, pool, http, etc.) | Do not reuse | HTTP proxy engine, not relevant to a mail server; would import Cloudflare attribution for nothing |
| `lorica-notify` (lettre SMTP client) | Do not reuse | Tabellarius is the SMTP server; outbound delivery is core code, not a notifier |
| `lorica-waf`, `-challenge`, `-geoip`, `-cluster`, `-fleet`, `-mcp`, `-adcs`, `-bench`, `-stream` | Do not reuse | Proxy or fleet features outside the brief |
