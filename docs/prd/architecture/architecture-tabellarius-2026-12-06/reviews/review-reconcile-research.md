---
title: "Review: spine reconciled against research, security baseline and Lorica reuse map"
created: 2026-12-06
author: Romain G.
target: ../ARCHITECTURE-SPINE.md
inputs:
  - ../.memlog.md
  - ../extract-lorica.md
  - ../extract-architecture.md
  - ../extract-versions.md
  - ../../../../briefs/brief-tabellarius-2026-12-06/research/architecture.md (AR, ADR 1..32)
  - ../../../../briefs/brief-tabellarius-2026-12-06/research/security.md (SEC)
  - ../../../../briefs/brief-tabellarius-2026-12-06/brief.md (BR) and addendum.md (BA)
  - ../../prd-tabellarius-2026-12-06/prd.md (PRD, consulted only where it settles a research conflict)
---

# Review: research reconciliation of the architecture spine

## Verdict

The spine carries the research's core (process model, store, op log, `seq`, mail model, envelope encryption, one auth service, queue, fetcher, origins, lifecycle, sandbox, forks) faithfully, and every memlog owner decision lands. The gaps are at the seams: several research and security-baseline decisions that bind two or more independently built crates (DNS resolution, TLS config construction, session and CSRF contract, key generations and rotation, forward return paths, persistence controls, restart drain) are absent, and three spine rules contradict each other or the memlog mechanism (Op dispatch versus dependency direction, L2-to-L2 edges versus "down only", portal on the web host versus admin API on loopback).

Count: 5 high, 9 medium, 12 low. No critical finding: nothing in the spine forces a wrong build, but the high findings would let two agents build incompatible halves.

Scope notes:
- Owner decisions in the memlog that override research (queue as L2, Rust VFS page cipher, audit crate, expand-then-contract, server-wide op logs, op log retained to last snapshot, intents, ephemeral tables, prometheus-client, vertical slices) are treated as settled and not flagged.
- PRD positions that override research (POP3 dropped, greylisting narrowed, Shadow mode sample, passkeys `MVP-A+`, App passwords on keyed hash, backup target off the data filesystem) are treated as settled.
- Below-altitude items owned by one crate (Bayes internals, retry schedule, provider-code decoding, OCSP, ACME ARI and account persistence inside `acme`, outbound CRLF normalisation inside `smtp`) are ignored.

## Memlog coverage

| Memlog entry | Lands in spine | Note |
| --- | --- | --- |
| Lorica reuse by copy, provenance, aws-lc-rs port; shared crates later | AD-24, Deferred | See F-18, F-19 for unrecorded reuse divergences |
| Commit scopes | Conventions (Commits) | `tabellarius-git.md` already updated |
| Storage route SQLite + FTS5 + Rust VFS, SQLite3MC fallback, redb only on miss | AD-9, S1, S2, Deferred | AD-9 lacks the `[ADOPTED]` tag (F-24) |
| PQ posture (hybrid on every listener and outbound, symmetric-only at rest, agile signatures) | AD-10 | AD-10 lacks the `[ADOPTED]` tag (F-24) |
| Frontend Svelte 5 + Vite, in-house sync engine and virtualization | AD-25, Deferred | OK |
| Version floors | Stack | OK |
| Server-wide op logs, snapshot plus tail | AD-5, AD-26 | Snapshot location open (F-20) |
| Expand-then-contract | AD-22 | OK |
| Audit as own L2 crate | AD-18 | Writer edges missing from the AD-2 graph (F-7); MAC key versus KEK rotation (F-3) |
| Vertical slices | Delivery slices | OK |
| prometheus-client | Conventions (Metrics) | OK |
| deny.toml ring ban; sqlite3mc exception only on fallback | AD-24, S2 | OK |
| Queue as L2, removes jmap to smtp exception | AD-2, AD-13 | OK |
| Store owns connections; domain crates own Op variants | AD-3, Conventions (Operations) | Mechanism contradicts AD-2 (F-2) |
| Ephemeral table class | AD-5, AD-17 | OK |
| Cross-store intents | AD-27 | OK |
| NFR-18 one-provider assumption | AD-10 `[ASSUMPTION]` | Exception list incomplete (F-11) |
| Backup manifest with per-store `seq` vector | AD-26 | Key for global and queue snapshots open (F-3) |

## Findings

### F-1 (high): No single owner for DNS resolution

- **Source:** AR §1.5 (one hickory DNSSEC cache counted once, 2 to 6 MB), AR §12.1 (`hickory-resolver` with `dnssec-aws-lc-rs`), SEC §3.1 (DANE needs a DNSSEC-validating resolver), PRD FR-7 (unvalidated answer never treated as authenticated; blocklist answer outside documented codes is "unavailable", never "listed").
- **What is missing:** the spine names hickory in the Stack and FR-7 in the capability map, but no crate owns the resolver. `smtp` (MX, SPF, DKIM, DMARC tree walk through `mail-auth`), `tls` (DANE TLSA), `spam` (DNSBL, URIBL), `queue` (MX, MTA-STS TXT), `dnscheck` and `setup` all need DNS. Built independently, each will instantiate its own resolver, giving several caches against the NFR-1 budget and, worse, several DNSSEC policies: one crate may treat an unvalidated TLSA answer as authenticated, another may read a DNSBL refusal code as "listed". `mail-auth` brings its own resolver wiring that must be fed the shared one.
- **Suggested fix:** add an AD "One DNS resolver": one validating resolver instance created in the binary and passed down as a handle (owned by a named L2 crate, for example a `dns` module in `tls` or a new `dns` crate), exposing answers typed with their validation state (`Secure`, `Insecure`, `Bogus`, `Unavailable`). DANE accepts only `Secure`; DNSBL lookups map undocumented codes to `Unavailable`. Ban direct `hickory_resolver::Resolver` construction through the same `clippy::disallowed_methods` gate as AD-14. State how `mail-auth` is given this resolver.

### F-2 (high): Op dispatch mechanism contradicts the dependency direction

- **Source:** memlog "Store owns every connection and writer task; domain crates own table semantics and their Op variants and write only through the store apply path"; AR §3.6 (one `apply(&mut Tx, &Op)`); spine AD-2, AD-3, AD-5, Conventions (Operations: "each owning crate defines its variants in an `ops` module").
- **What is contradicted:** AD-5 speaks of one typed, versioned `Op` enum applied by `apply`, and replay is a `store` concern. But variants are defined in `directory`, `auth`, `queue`, `spam`, `identity`, `audit`, `config`, which all depend on `store` (AD-2 graph). A Rust enum lives in one crate; `store` cannot name types of crates above it, and a top-level enum in the binary would make replay, the CI determinism test and `tabellarius check` impossible to run from `store` alone. In AR, `store` owned all mail tables, so the problem did not arise; the memlog move to domain-owned ops created it and the spine does not resolve it. Two agents will pick two different mechanisms (trait objects, a registry, a giant enum in `types`, serialized blobs).
- **Suggested fix:** state the mechanism in AD-5. One workable shape: `store` defines `trait OpFamily { const TAG: u16; fn apply(&self, tx: &mut Tx) -> Result<()>; }` plus a versioned envelope `(family_tag, variant_version, payload)`; each domain crate registers its family; the binary assembles the registry and hands it to `store` for replay; the CI replay test runs from a test crate that links every family. Whatever the choice, fix where the top-level type lives, how unknown tags behave on an older binary (ties to AD-22 previous-minor rule), and that `apply` of one family never writes another family's tables (AD-3).

### F-3 (high): Key hierarchy for server-wide stores and key generations under rotation are undefined

- **Source:** AR §3.10 and ADR 26 (KEK rotation re-wraps DEKs "in seconds"; DEK rotation and algorithm migration as throttled background jobs; global and queue snapshots sealed with a KEK-derived backup key), SEC §2.7 item 3 and §10 item 1 ("re-encryption and rehash as a background job designed in, not bolted on"), PRD FR-3 ("the bundle covers every key generation still needed to decrypt retained backups"), PRD FR-60 ("keys rotate and algorithms migrate in the background without downtime").
- **What is missing or contradicted:**
  1. AD-9 derives purpose subkeys from "the account's" DEK, but `global.db`, `queue.db`, the spool and global/queue snapshots also need page and backup keys. If those keys are derived from the KEK directly, a KEK rotation must re-encrypt `global.db` and `queue.db` page by page, which contradicts the research's re-wrap-only rotation and FR-3's background rotation.
  2. AD-18 keys the audit chain with a "KEK-derived MAC key". After a KEK rotation, either the chain breaks or old segments become unverifiable unless the MAC key is versioned and its old generations kept.
  3. AD-9 says "each account has a random 256-bit DEK" (singular). DEK rotation needs several live key ids per account in the keyring during re-encryption, and blobs and pages that name their `kid`.
  4. No rule says what a "key generation" is, so the Recovery bundle format (FR-3), `tabellarius keys`, backup restore and the VFS will each invent one.
- **Suggested fix:** extend AD-9 with the hierarchy: KEK (generations, each with an id) wraps a server DEK for `global.db`/`queue.db`/spool/global backups and one DEK per account; every derived key (pages, blobs, blob-id MAC, backups, audit MAC, bounce tokens, session signing, content-origin URL signing) is derived from a DEK, never from the KEK, so KEK rotation is re-wrap only. The keyring holds several DEK generations per owner, readers resolve by `kid`, and a rotation job is complete when no item names the old `kid`. The Recovery bundle carries every KEK generation still referenced by a retained backup. The audit MAC key is versioned and each checkpoint names its key generation.

### F-4 (high): Session cookie and CSRF contract is bound but not stated

- **Source:** SEC §4.3 and §6.4 (`__Host-` cookies, SameSite=Strict, custom header plus `Origin` check, bearer tokens for API clients, CORS denied by default, push endpoints check `Origin`), SEC §9.1 ("Bearer-token JMAP API, SameSite cookies, Origin checks on push"), AR §6.5 (web sessions), extract-lorica §4 and its recommendation table ("CSRF approach: pattern only, admin console only; the internet-facing webmail needs explicit CSRF tokens or Origin checks"), BA Security baseline (the content subdomain is same-site with the webmail, so isolation rests on cookie scope, sandbox and CSP), PRD FR-22.
- **What is missing:** AD-16 lists FR-22 under Binds but its rule says nothing about cookies or request protection. The cookieless content origin of AD-16 is only cookieless if every session cookie is host-only: a single `Domain=` attribute set by one crate would send the webmail session to `content.<mail-host>`. Lorica's admin pattern (SameSite only, no token) is exactly what the Lorica extract warns must not be copied to the internet-facing hosts. `http`, `jmap`, `admin`, `dav` and the three frontends will each implement a part.
- **Suggested fix:** add to AD-16: session cookies are `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Strict`, set and checked only by `http` middleware; every state-changing request on the web host and admin listener requires the custom header and an `Origin` equal to the serving host, enforced in that middleware for all routes (JMAP, DAV over cookies, portal, admin); third-party JMAP and DAV clients use `Authorization` with App passwords through AD-12; no CORS layer with credentials; EventSource and WebSocket endpoints check `Origin`. Lorica's SameSite-only approach is reused for nothing.

### F-5 (high): Account portal on the web host versus one admin API on the loopback listener

- **Source:** AR ADR 16 (admin on localhost) and §2.2 (`tabellarius-admin` holds both the admin API and the account self-service SPA), spine AD-16 (web host serves the portal; admin listener on loopback; prevents "admin endpoints reachable from the web host"), AD-23 ("Console, portal, CLI and API tokens all use the same versioned admin API (`/api/v1`)"), AD-25 ("Admin console and portal call only the admin API"), PRD FR-23 (admin API accepts only per-Administrator tokens), FR-69.
- **What is contradicted:** the portal is internet-facing and used by Users, not Administrators. If it calls "the admin API", either that API is mounted on the web host (contradicting AD-16's prevention and FR-23's Administrator-only tokens) or the portal cannot work for remote users. The research never resolved this either; the spine inherits it and states both sides as rules.
- **Suggested fix:** split the surface explicitly in AD-23: one versioned API under `/api/v1` with two scopes, `account` (the signed-in User's own resources, mounted on the web host under FR-22 sessions) and `admin` (mounted only on the admin listener and the CLI socket, Administrator sessions or FR-23 tokens). Handlers live in `admin`; `http` mounts each scope on its listener; a CI test asserts no `admin`-scope route is reachable on the web host. AD-25 then reads "portal calls the account scope; console calls the admin scope".

### F-6 (medium): No single owner for TLS configuration objects

- **Source:** extract-lorica §1 and recommendation table (`clippy.toml` forces every reqwest client and every `rustls::ClientConfig::builder` through `lorica_tls::http_client`; "copy verbatim"), AR §7.3 ("every outbound client is handed a preconfigured TLS config, so no dependency picks a provider of its own"; "one config module holds groups and suites"; TLS 1.2 minimum), SEC §2.7 item 2 (no hard-coded groups or suites outside one config module), SEC §9.1 (TLS 1.2+ only), PRD FR-41 (never below TLS 1.2 when policy requires TLS).
- **What is missing:** AD-10 states the group order and AD-14 gates HTTP clients, but nothing says that only `tls` builds `rustls::ServerConfig` and `ClientConfig`. `smtp` (inbound STARTTLS, outbound client with the classical retry), `imap`, `http`, `fetch`, `acme` (instant-acme connector) and the DNS resolver each need one. Built separately, they will diverge on group order, the classical retry, the TLS floor and the provider. The protocol floor is in no AD.
- **Suggested fix:** extend AD-10: `tls` is the only crate that builds rustls configs (server, client, outbound SMTP with retry variant), reading groups, suites and the floor (TLS 1.2 minimum, 1.3 preferred) from settings; `rustls::ServerConfig::builder` and `ClientConfig::builder` join the `clippy::disallowed_methods` list outside `tls`, copied from Lorica's `clippy.toml`.

### F-7 (medium): "Down only" versus L2-to-L2 edges, and missing writer edges

- **Source:** AR §2.1 ("dependencies point down only; protocol crates never depend on each other"), memlog (audit written by every service; queue as L2), spine AD-2 and its graph.
- **What is contradicted:** AD-2's rule says "dependencies point down the layers only", yet the graph has many L2-to-L2 edges (`queue -> identity`, `auth -> directory`, `config -> store`, `acme -> tls`, `notify -> queue`). Read literally, an agent refuses them; read loosely, there is no rule against L2 cycles. AD-18 says every service writes through `audit::record` and AD-23 says every setting is read from `config`, but the graph shows no service depending on `audit` or `config` other than `admin`. `audit -> store` and `config -> store` plus `store`'s own use of settings (cache sizes, retention) risk a cycle.
- **Suggested fix:** restate AD-2: L3 crates never depend on each other; within L2, dependencies form a DAG fixed by the graph, and a new L2 edge is a spine change. Add the `audit` and `config` edges for every writer, and say how `store` gets its own settings without depending on `config` (for example, `config` values injected at construction by the binary).

### F-8 (medium): Forward return path (SRS, ARC seal) and inbound recognition of rewritten addresses

- **Source:** AR §4.1 and §4.4, ADR 14 and ADR 29 (SRS mandatory on forwards; ARC seal on forwards only; `b+<token>` HMAC-checked at RCPT; keys rotate with a 7-day acceptance window), SEC §9.1, BA Security baseline ("SRS on forwards"), PRD FR-16 (SRS, ARC seal `MVP-A+`), FR-12 (resolution order).
- **What is missing:** AD-13 fixes the `b+<token>` return path for identities but the spine never mentions SRS or ARC sealing. Two crates must agree: whoever rewrites the envelope on forward (`queue` at enqueue or `smtp` at release) and whoever recognises `SRS0=`/`SRS1=` and `b+` addresses at RCPT (`smtp` with `directory`, before the FR-12 resolution order). The SRS secret is one more KEK-protected key (F-3).
- **Suggested fix:** add to AD-13: forwards and alias-to-external deliveries enter through `queue::enqueue_system` with an SRS-rewritten envelope sender (and, `MVP-A+`, an ARC seal added at release next to DKIM); RCPT resolution checks bounce-token and SRS addresses first, verifies their MAC with versioned keys, and routes them to the bounce handler of the owning crate; key ring ownership named.

### F-9 (medium): Persistence controls across channels have no architectural home

- **Source:** SEC §4.3 and §9.1 (forwarding rules, Sieve redirects, App passwords and sessions visible and revocable in one place, step-up auth, notifications), AR §6.1 and §6.5, BA Security baseline, PRD FR-21 (redirect created from any channel stays inactive until confirmed on the web with re-authentication; notifications on new forwarding, App password, new device).
- **What is missing:** the spine has no rule for step-up re-authentication (a session property `auth` must expose and `admin` handlers must check) or for the "inactive until confirmed" state of a redirect, which `sieve` (L1), `jmap` (Sieve upload, MVP-B), `migrate` (imported Sieve) and later `managesieve` must all respect. Notification triggers are split across stores: forwarding lives in `global.db`, Sieve scripts in `account.db`, but AD-11 has server-wide consumers read only the `global.db` and `queue.db` op logs.
- **Suggested fix:** add an AD "Persistence controls": `auth` sessions carry a `reauthenticated_at` and the admin API's sensitive routes require it within a window; an external redirect target is stored with a `confirmed` flag that only the account-scope API can set after step-up, whatever crate parsed the script; the `notify` consumer also reads account op logs for the FR-21 events (or those ops emit a `global.db` op through AD-27 intents).

### F-10 (medium): Ownership of contested tables is not assigned

- **Source:** AR §1.4 and §2.2 (`identity` owned suppression, bounce tokens and delivery-history queries; `Queue` owned `queue.db`; `Spam` owned global reputation, greylist and DNSBL cache), memlog (queue becomes the L2 owner of `queue.db` semantics), spine AD-3 ("each table has exactly one owning crate"), AD-4 (queue.db holds delivery history, suppression lists, bounce key ring).
- **What is missing:** AD-3 states the rule but the spine assigns no owner where research and memlog now disagree or where two crates have a claim: suppression lists, delivery history and the bounce key ring (`queue` or `identity`), keyring (`crypto` or `store`), certificates and ACME account (`tls` or `acme`), sessions (`auth` or `http`), correspondents and collected recipients (`spam`, `dav` or the submission path), DNS check results (`dnscheck`). The spam global state (sender reputation) is neither listed as ephemeral nor as op-logged, yet it is written on every delivery through the `global.db` single writer and log.
- **Suggested fix:** add a table-ownership list to AD-4 (one line per table group, owner crate, op-logged or ephemeral). Decide explicitly whether sender reputation and greylist state are ephemeral (rebuilt from verdicts) or logged.

### F-11 (medium): Crypto exceptions in AD-10 do not cover the stack

- **Source:** AR §2.2 (`tabellarius-crypto` provides TOTP over the aws-lc-rs facade), SEC §2.7 item 5 ("RustCrypto or aws-lc-rs only"), spine AD-10 (only argon2id, legacy verifiers and the WebAuthn verifier allowed besides aws-lc-rs), Stack (`totp-rs` 6.0.0), extract-versions (`webauthn-rs` 0.6 uses `crypto-glue` on RustCrypto, no OpenSSL).
- **What is contradicted:** `totp-rs` computes HMAC-SHA-1/SHA-256 with its own RustCrypto `hmac`/`sha1`/`sha2` dependencies (I am fairly sure of this; not re-verified against 6.0.0), which AD-10 does not allow. `crypto-glue` for WebAuthn is covered by the assumption. A `cargo deny` ban list derived from AD-10 would reject the stack as written.
- **Suggested fix:** either compute TOTP in `crypto` with aws-lc-rs HMAC and drop `totp-rs` (research design), or add "TOTP" to the AD-10 exception list and the owner confirmation. Record the RustCrypto crates the exceptions pull in (`hmac`, `sha1`, `sha2`, `blake2`, `p256`, `rsa`) so the `deny.toml` bans stay precise.

### F-12 (medium): Host names and certificate set are not fixed

- **Source:** AR §6.5, §6.6 and §7.3 (certificate set: MX host, web host, content host, `mta-sts.` and `autoconfig.` per domain; MTA-STS policy hosted on `mta-sts.<domain>`; TLS-ALPN-01 for hosts without port 80; DANE-safe rotation reusing the MX key), SEC §3.1 (publish MTA-STS and host `mta-sts.` via ACME automatically), extract-lorica headline 3 and §2 (ALPN-aware resolver path for `acme-tls/1` missing in Lorica), PRD FR-4, FR-6.
- **What is missing:** AD-16 defines three origins but not the per-domain hosts the web listener must serve (`mta-sts.<domain>`, `autoconfig.<domain>`, kept client host names), nor that `acme`, `dnscheck`, `http` and `tls` derive their host lists from one function of the directory. TLS-ALPN-01 needs the `tls` resolver to answer `acme-tls/1` on 443, which interacts with reverse-proxy mode (FR-8). DANE key reuse (`MVP-A+`) is a contract between `acme` (keep the key on renewal) and `dnscheck` (publish current and next TLSA); Lorica's driver generates a new key per order.
- **Suggested fix:** add to AD-16 (or a new AD): one `directory`-derived "served host set" feeds SNI routing in `http`, SAN grouping in `acme` and expected records in `dnscheck`; `tls` answers `acme-tls/1` only when not in reverse-proxy mode; the MX certificate key is retained across renewals once TLSA is published, and rotation follows FR-6.

### F-13 (medium): Restart drain is in no AD

- **Source:** AR ADR 21 (restart-based upgrades), extract-lorica §6 and recommendation table (sd_notify `MAINPID` handover and `EXTEND_TIMEOUT_USEC` drain "worth copying as technique"), PRD FR-87 (IMAP `BYE`, new SMTP connections `421`, submissions in progress complete, interruption under 5 seconds).
- **What is missing:** AD-22 binds FR-87 only for schema steps. Graceful drain is a cross-cutting contract every listener, the queue workers and the sandbox supervisor must implement the same way, with one shutdown signal and one deadline.
- **Suggested fix:** add to AD-1: the binary owns one shutdown token; on stop it sends `STOPPING=1` and extends the timeout as Lorica does, every L3 front-end stops accepting, answers its protocol's goodbye (`421`, `BYE`, HTTP connection close), lets in-flight transactions reach their durable commit (AD-8) within a fixed deadline, then exits; queue workers stop between attempts.

### F-14 (medium): Lorica ACME reuse collides with AD-23 and AD-14

- **Source:** extract-lorica §3 (Route53 challenger behind Cargo feature `route53` with the AWS SDK; DNS challengers use `lorica_tls::http_client`), AR §7.2 step 5 (DNS provider APIs offered at setup), spine AD-23 ("Cargo features exist only for tests and platform needs, never to enable a product capability"), AD-14 ("the ACME client is the only other HTTP client").
- **What is contradicted:** copying `lorica-acme` as is brings a product-capability feature flag that AD-23 forbids, and the AWS SDK's own HTTP and TLS stack, which must be checked against the `ring` ban. DNS provider API clients (ACME DNS-01 and the FR-4 record apply at setup) are HTTP clients to fixed endpoints that AD-14 does not name, so an agent may route them through `fetch` (wrong: they target configured provider APIs) or build a fresh client (forbidden).
- **Suggested fix:** in AD-24 or AD-14: DNS provider API clients are part of `acme`, built from `tls`'s outbound client config, always compiled; Route53 is either always compiled with an SDK configuration proven ring-free, or reimplemented on the shared client (SigV4 signing) like the other three providers.

### F-15 (low): "No AUTH before TLS" is stated for IMAP PREAUTH only

- **Source:** AR §4.1 ("No PREAUTH, no plaintext AUTH before TLS, on any protocol"), SEC §3.2 NO STARTTLS row and §9.1.
- **What is missing:** AD-15 covers PREAUTH and STARTTLS buffer discard; plaintext authentication before TLS on 143, 587 and later 4190 is not ruled out.
- **Suggested fix:** let `auth::authenticate` take the transport security of the peer and refuse every credential on a non-TLS transport, so no front-end can forget it.

### F-16 (low): Queue metadata lacks the hop chain and relayed authentication results

- **Source:** AR §3.5 and ADR 30 (inbound auth results for relayed and forwarded mail; DKIM2 hop chain stored from day one), SEC §10 item 8.
- **What is missing:** AD-13's entry fields omit both. Expand-then-contract (AD-22) makes a later column cheap, but queue op variants are append-only (AD-5), so adding the data later means new variants for every enqueue path.
- **Suggested fix:** add "authentication results of the inbound message (for forwards) and a per-hop envelope chain" to AD-13's entry list, or record in Deferred that DKIM2 readiness is accepted as a later op variant.

### F-17 (low): Directory trait and snapshot not recorded

- **Source:** AR ADR 20 (built-in directory behind a trait for LDAP and OIDC), AR §1.4 (immutable `ArcSwap` snapshot; the RCPT path never touches disk), PRD FR-94 (`P4`).
- **What is missing:** neither the trait boundary nor the in-memory snapshot appears; LDAP is absent from Deferred.
- **Suggested fix:** one line in AD-3 or Deferred: consumers call `directory` through a trait; recipient resolution reads an in-memory snapshot rebuilt after each directory op; LDAP plugs in behind the trait in P4.

### F-18 (low): Lorica reuse divergences from research are unrecorded

- **Source:** AR ADR 18 and §2.2 (`tabellarius-notify` = vendored `lorica-notify`; `lorica-worker` socketpair and fork/exec primitives reused for the sandbox), BA "Reused from Lorica", extract-lorica recommendation table (`lorica-notify`: do not reuse; worker: pattern only).
- **What is contradicted:** the spine follows extract-lorica (notify goes through `queue`, AD-13; sandbox has no stated source) without a memlog line, so the brief addendum and the spine disagree on what is copied.
- **Suggested fix:** add a memlog line and one sentence in AD-24 listing the copied Lorica components (cert resolver, outbound client and clippy gate, `lorica-acme`, dashboard embedding and CSP nonce, systemd unit, `dist/`, CI, fuzz layout) and the ones taken as pattern only (notify, worker, audit chain, migrations array).

### F-19 (low): Attribution rule for Pingora-derived and Sozu-inspired code

- **Source:** extract-lorica §10 (files carrying `Copyright Cloudflare, Inc.`, including `lorica-tls/src/lib.rs`, require a Pingora credit in NOTICE; worker patterns are Sozu-inspired, no Sozu code; recommendation "pattern only" for the Pingora glue).
- **What is missing:** AD-24 says Lorica code is copied with a provenance header but not that only Lorica-owned files are copied, so an agent may pull a Cloudflare-copyright file and trigger a NOTICE change.
- **Suggested fix:** add to AD-24: only files with the Lorica copyright alone are copied; Pingora-copyright files are rewritten; any doc touching the sandbox states that no Sozu code is involved.

### F-20 (low): Pre-migration snapshot location and op-log retention without a backup

- **Source:** AR §3.2 (`backups/` under the data directory for pre-upgrade and scheduled snapshots), memlog (op log retained back to the last snapshot), spine AD-4 ("nothing else is written there"; backups go to a separate target), AD-5, AD-22, PRD FR-63.
- **What is missing:** AR's `backups/` was removed (consistent with FR-63's off-filesystem rule) but the spine does not say where the AD-22 pre-migration snapshot goes, nor whether "latest verified snapshot" in AD-5 means the latest backup. If backups are failing, the op log grows without bound and disk protection (FR-64) is affected.
- **Suggested fix:** state in AD-5 or AD-26 that snapshots are backups in the backup target, that the pre-migration snapshot is one of them, and that op-log growth past a threshold without a verified snapshot raises an FR-90 notification.

### F-21 (low): Sanitizer URL rewriting crosses the L1 purity line

- **Source:** AR §6.3 and SEC §6.1 and §6.2 (one URL-rewriting function shared by sanitizer and image proxy, fuzzed), PRD FR-67 (one rewriting function; signed URLs bound to account and object).
- **What is missing:** AD-16 puts sanitizing in `mime` (L1, pure, no keys), but rewritten URLs for inline parts and, in MVP-B, proxied images must be signed by `http` with a key. The contract between them is unstated.
- **Suggested fix:** state that `mime`'s sanitizer takes a rewriting trait supplied by its caller and emits only URLs that trait returns; `http` implements it with signed content-origin and proxy URLs; the fuzz target uses a deterministic stub.

### F-22 (low): Domain quotas are a cross-store aggregate

- **Source:** AR §3.8 (account and domain quotas, transactional), PRD FR-15 (`MVP-A+` domain quotas).
- **What is missing:** domain quota usage sums counters held in many `account.db` files, enforced at RCPT; no AD says where the aggregate lives or how it stays consistent.
- **Suggested fix:** note in Deferred or AD-27 that the domain aggregate is a derived `global.db` counter updated through intents, tolerated to lag, with `tabellarius check` recounting it.

### F-23 (low): Supply-chain and test baseline items missing from CI conventions

- **Source:** SEC §7 and §9.1 (committed `Cargo.lock`, `--locked` builds, pinned actions, least-privilege tokens, `cargo audit` daily on `main`, differential tests against Postfix and Dovecot, Miri for reviewed `unsafe`), AR §7.5 and ADR 32, extract-lorica §7 (`.cargo/audit.toml` documented-ignore convention).
- **What is missing:** the Deployment CI line and Tests convention omit them; Deferred postpones only release details, while these bind from the first workflow.
- **Suggested fix:** add to Conventions (Tests or a new Supply chain row): `--locked` everywhere, pinned actions, daily audit, documented ignores in `.cargo/audit.toml`, Miri on the `store::vfs` exception, differential SMTP and MIME tests in the e2e harness.

### F-24 (low): `[ADOPTED]` tags do not match the memlog

- **Source:** memlog (`[ADOPTED]` on Lorica reuse, scopes, storage route, PQ posture, frontend).
- **What is contradicted:** AD-9 (storage route and page cipher) and AD-10 (PQ posture) carry owner-adopted decisions but no tag, while AD-1, AD-2, AD-3, AD-6, AD-7, AD-14 and AD-17 carry the tag without a memlog `[ADOPTED]` entry. The tag's meaning is unclear to a reader.
- **Suggested fix:** define the tag once (for example "owner-confirmed, change needs the owner") and align it with the memlog, or drop it.

### F-25 (low): Trusted relay and PROXY protocol on SMTP

- **Source:** AR §4.1 (PROXY protocol opt-in at connect), BA Antispam notes (Shadow mode recovers client IP, HELO and envelope from a trusted Received header or XCLIENT), PRD FR-8, FR-35.
- **What is missing:** AD-16's trusted-proxy rule covers HTTP forwarding headers only. SMTP's peer address feeds the AD-12 rate limiter, spam layer L1 and the audit log; accepting PROXY or XCLIENT from untrusted peers would spoof all three.
- **Suggested fix:** generalise the AD-16 sentence: every listener derives the client address from PROXY protocol, forwarding headers or XCLIENT only when the peer is in the configured trusted list, through one `types` peer type passed to `auth` and `spam`.

### F-26 (low): Fork directory naming is inconsistent

- **Source:** AR §2.2 (`third_party/<name>-tab`), spine AD-2 and AD-24 (same rule), Structural seed (`third_party/ ... mail-auth-reports`).
- **What is contradicted:** the reports fork does not follow the `-tab` suffix rule stated two sections earlier.
- **Suggested fix:** rename to `mail-auth-reports-tab` or state the exception.

## Research items checked and found covered

ADR 1 (AD-1), 2 (AD-19), 3 and 5 (AD-3, AD-21, S1), 4 (AD-8, AD-9), 6 (AD-6), 7 (AD-5), 8 and 9 (AD-7), 10 partly (AD-20; layer internals below altitude), 11 (below altitude, `smtp`), 12 (AD-21), 13 (AD-13), 14 (AD-13; inbound side F-8), 15 (AD-12, AD-1 semaphore), 16 (AD-16; gaps F-4, F-5, F-12), 17 (AD-25), 18 (AD-24; gaps F-18, F-19), 19 (AD-23), 20 (F-17), 21 (AD-22 as changed by memlog; drain F-13), 22 (F-12), 23 (Delivery slices), 24 (AD-10; gap F-6), 25 (AD-24; fork triggers and the imap-codec time box are policy below altitude), 26 (AD-9; gap F-3), 27 (AD-17), 28 (AD-15; gap F-15), 29 (S6; gap F-8), 30 (AD-13; gap F-16), 31 (AD-14), 32 (Deferred; gap F-23).

Security baseline §9.1 rows are covered by AD-10, AD-12, AD-13, AD-14, AD-15, AD-16, AD-17, AD-19, AD-24 and the deployment section, except the items in F-4, F-6, F-9, F-15 and F-23. Security §10 early decisions 1 to 10 are covered except the rotation half of item 1 (F-3) and the hop-chain half of item 8 (F-16).
