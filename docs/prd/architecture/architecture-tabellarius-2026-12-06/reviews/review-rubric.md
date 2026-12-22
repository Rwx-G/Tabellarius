# Rubric review: ARCHITECTURE-SPINE.md (Tabellarius, 2026-12-06)

- Reviewed: `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md` (473 lines, status draft)
- Cross-checked against: `extract-versions.md`, `extract-architecture.md`, `extract-lorica.md`, `.memlog.md` (same folder), `docs/prd/prd-tabellarius-2026-12-06/prd.md`, repository `deny.toml`, `rust-toolchain.toml`, `.gitignore`, `.claude/rules/tabellarius-git.md`
- Author: Romain G.
- Method: read-only. Line numbers refer to the spine unless another file is named. Mermaid syntax was checked by reading, not by rendering.

## Verdict

The spine picks the right invariants: one process, single writer, deterministic op log, one change counter, one fetcher, three origins, lifecycle registry, spikes with exit rules. It is terse and mostly decision-only. It is not yet a safe build substrate for independent epics. The central persistence mechanism (one `Op` enum applied by `store`, variants owned by crates that depend on `store`) contradicts the dependency rule and has no table-ownership map. Several cross-cutting owners are missing: DNS resolution, the local delivery pipeline, web sessions, settings propagation, shutdown. Four ADs contradict each other or themselves: AD-16 against AD-23/AD-25, AD-11 against AD-18, AD-22 internally, and AD-2 against its own diagram. Most fixes are decisions to write down, not redesigns.

## Rubric scorecard

| # | Criterion | Result | Main findings |
|---|---|---|---|
| 1 | Fixes the real divergence points, misses none | Partial | C-1, H-2, H-3, M-2, M-3, M-4, M-10 |
| 2 | Every Rule enforceable and covers its Prevents | Partial | H-1, M-6, M-7, M-8, M-12, M-14 |
| 3 | Nothing Deferred lets two units diverge | Mostly | L-1, L-11 (storage flip contained only if C-1 is fixed) |
| 4 | Named tech verified-current | Mostly | M-9 (moka, governor unverified), L-8 |
| 5 | Covers the PRD capabilities | Mostly | Every FR range is mapped; M-18 (NFR-9, NFR-10, CR-1 to CR-5 unmapped) |
| 6 | Every owned dimension decided, deferred or open | Partial | M-3 (operations), M-11 (observability), M-13 (testing), M-15 (JS supply chain), H-8 (key hierarchy) |
| 7 | Decisions not rationale, terse, valid mermaid consistent with rules | Mostly | All four diagrams parse. Content problems: H-1 (AD-2 diagram vs rule), M-16 (runtime view), L-2 (ER cardinalities) |
| 8 | Internal consistency | Fail | H-4, H-5, H-6, H-1, L-3, L-5, L-6 |

## Critical

### C-1. The `Op`/`apply` mechanism contradicts the dependency direction, and no crate is named as the owner of each table

- **Location:** AD-3 (line 98), AD-5 (line 123), Consistency Conventions "Operations" (line 262), AD-2 diagram (lines 76 to 82)
- **Problem:** AD-5 calls for "a typed, versioned `Op` enum, applied by `apply(&mut Tx, &Op)`" in the store's writer task. The conventions say "each owning crate defines its variants in an `ops` module". AD-3 says each table has one owning crate. A single Rust enum cannot take its variants from `directory`, `queue`, `auth`, `spam` and the others, because all of those depend on `store`. `store` cannot name them without a cycle. Replay also needs one place that can decode every variant. The spine never says which crate owns which table. Several table families have no plausible owner under the stated rules:
  - Mail model, threads, quotas, changelog: probably `store`, but this is not stated.
  - DAV collections: `dav` is L3 and AD-3 forbids it to write SQL, and no L2 crate exists for them.
  - Sieve scripts and vacation state: `sieve` is L1 and pure.
  - Collected recipients and Known correspondents.
  - DKIM keys, certificates and ACME state, sessions, App passwords.

  The spine also leaves open whether owning crates write raw SQL inside `apply`. If they do, every crate is tied to SQLite, and an S1 flip to redb (Deferred, line 462) means rewriting all of them, not only `store`.

  The first two persistence epics (thin store, inbound SMTP) will each settle these questions on their own. Every later crate inherits the result or diverges from it, and replay compatibility depends on it.
- **Fix:**
  1. Write the mechanism into AD-5. `store` defines an `OpFamily` trait (`const FAMILY: u16`, versioned encode and decode, `apply(&self, &mut store::Tx)`) and an envelope `{family, version, origin, actor, client_id, at, payload}`. Each owning crate implements the trait for its own enum. The binary registers the families in one registry, which both the writer and replay use. An unknown family or version is a hard error on replay.
  2. `apply` works through a typed table API that `store` provides. Only `store` (and `search` for FTS) depend on `rusqlite`. Enforce this with a cargo-deny `wrappers` entry on `rusqlite` and `libsqlite3-sys`.
  3. Add an ownership table to AD-4 (table family -> owning crate). Assign:
     - mail model, threads, quotas and changelog to `store`, or to a new L2 `mail` crate;
     - calendars and contacts to a new L2 `pim` crate, which `dav` and `migrate` call;
     - Sieve scripts and vacation state to `directory`, or to a new L2 `filters` crate;
     - correspondents and Bayes state to `spam`;
     - sessions, App passwords and TOTP seeds to `auth`;
     - DKIM keys to `identity`;
     - certificates and ACME state to `acme`.

  Add any new crate to the layer list, the source tree and the git scopes.
- **Confidence:** verified (the contradiction is in the text) | **Effort:** medium (a decision, but every persistence story depends on it)

## High

### H-1. AD-2's rule has no enforcement and contradicts its own diagram

- **Location:** AD-2 rule (line 58), diagram (lines 60 to 92)
- **Problem:** The rule says "dependencies point down the layers only" and "code shared by two crates of one layer moves down a layer". The diagram has about 20 L2 to L2 edges: `queue --> identity & spam & store & directory`, `auth --> directory`, `notify --> queue`, `acme --> tls`, `config --> store`, and others. Read literally, the rule forbids them. Only the L3 to L3 ban is explicit. No mechanism is named for direction, for L1 purity ("no I/O, no Tokio, no clock, no randomness"), or for whether the diagram is the exhaustive list of allowed edges.
- **Fix:**
  - State that L2 is an ordered DAG with named sublayers, for example: `crypto`, `tls` < `store` < `directory`, `audit`, `config` < `auth`, `identity`, `spam`, `search`, `fetch`, `acme`, `dnscheck` < `queue`, `notify`. Same-sublayer edges are forbidden.
  - Declare the diagram exhaustive: a new edge needs a spine amendment.
  - Add a CI test that reads `cargo metadata` against a committed `layers.toml` (crate -> layer and sublayer) and fails on upward edges, same-layer L3 edges and unlisted edges.
  - For L1, add a cargo-deny `wrappers` rule or a metadata check that keeps `tokio`, `rand`, `getrandom` and `socket2` out of the L1 dependency closure. Add a per-crate `clippy.toml` with `disallowed_methods` for `std::fs`, `std::net`, `SystemTime::now`.
- **Confidence:** verified | **Effort:** low

### H-2. No owner for DNS resolution, although five crates need validated DNS

- **Location:** AD-2 layer list (line 40), AD-10 (line 153), Capability map FR-1 to FR-8 (line 436); PRD FR-7
- **Problem:** FR-7 requires one DNSSEC-validating resolver. DANE must be disabled when validation is unavailable, and an unvalidated answer must never count as authenticated. Several crates need DNS:
  - `smtp`: SPF, DKIM, DMARC, MX, TLSA;
  - `spam`: DNSBL with "query refused" handling;
  - `dnscheck`, `fetch` (resolve and pin) and `acme` (DNS challenge).

  No crate owns the resolver. `mail-auth` is pinned with `default-features = false` (line 295), which also removes its `dns-hickory` resolver, and nothing says what replaces it. Each epic will build its own `hickory` resolver with its own cache and validation settings. Correctness then diverges (Secure, Insecure and Bogus handling; the 2026 hickory validation-bypass history noted in `extract-versions.md` note 6), and so does the memory budget.
- **Fix:** Add an L2 `dns` crate, low in L2, that owns the single resolver instance and cache. It exposes `lookup(name, type) -> Answer { records, security: Secure | Insecure | Bogus | Unavailable }` and a DNSBL helper that maps out-of-spec codes to `Unavailable` (FR-7). It also implements `mail-auth`'s resolver trait, so the auth checks share it. Ban direct construction of a `hickory_resolver` resolver elsewhere with `clippy::disallowed_methods`, the same mechanism AD-14 uses for HTTP. Add the `dns` scope.
- **Confidence:** verified (absence) | **Effort:** low

### H-3. The local delivery pipeline has no single owner

- **Location:** AD-13 (line 171), AD-2 diagram (lines 66, 70, 75), Runtime view (line 357)
- **Problem:** The local delivery path is recipient resolution, then Sieve, then the spam verdict, then building the delivery op (UID, thread, blob, FTS), then quota and disk-reserve checks. Its callers are:
  - inbound SMTP;
  - queue release for local recipients of local senders;
  - Sieve redirects and forwards to local addresses (AD-13 routes them through the queue);
  - local notifications (AD-13: "a local delivery op");
  - IMAP APPEND, JMAP import and drafts, and `migrate`.

  The pipeline lives in `smtp` (L3, which has the `sieve` and `spam` edges). `queue` (L2) cannot call into `smtp`, and `notify` has no `sieve` edge. Each caller will rebuild part of the pipeline. A local recipient's Sieve rules will run for mail from outside but not for mail from a local sender. Quota and FR-64 checks will differ by path.
- **Fix:** Add an L2 `delivery` service, above `store`, `directory`, `spam`, `sieve` and `search`. It owns `deliver_local(message, recipients, origin)` and is the only code that builds delivery ops. `smtp` inbound calls it. The L3 outbound worker hands local recipients to it, and `queue` never delivers locally. `notify`, `imap`, `jmap` and `migrate` call it with an `origin` that selects which stages run: notifications skip Sieve and spam, and imports skip training. Sieve's redirect and vacation actions return intents that `delivery` turns into `queue` submissions, which avoids a `queue` <-> `delivery` cycle.
- **Confidence:** likely | **Effort:** medium

### H-4. AD-16 contradicts AD-23 and AD-25 on where the admin API is served

- **Location:** AD-16 (line 189), AD-23 (line 231), AD-25 (line 243), Conventions "Admin API" (line 270)
- **Problem:** AD-16 puts the Account portal on the web host and the admin listener on loopback. Its stated Prevents is "admin endpoints reachable from the web host". AD-25 says the portal "call[s] only the admin API". AD-23 says console, portal, CLI and tokens use "the same versioned admin API (`/api/v1`)". A remote User's browser cannot reach a loopback listener. One of two things follows: the portal does not work remotely, or `/api/v1` gets mounted on the web host and AD-16's Prevents is void. The admin and portal epics will resolve this differently.
- **Fix:** Split `/api/v1` by scope. Account-scope routes (User sessions, FR-21, FR-71) are served on the web host. Admin-scope routes (FR-23 tokens, FR-68) are served only on the admin listener. Both share one schema, one versioning and one handler crate (`admin`). Tag every route with its scope in code. Add a CI test that fails if an admin-scope route is mounted on the web-host router. AD-23 then reads "same versioned API, two scopes".
- **Confidence:** verified | **Effort:** low

### H-5. AD-22 contradicts itself: the previous minor cannot run on a store it refuses to open

- **Location:** AD-22 (line 225)
- **Problem:** "The previous minor runs on the migrated store (FR-87 `MVP-A+`)" and "the binary refuses to open a store with a newer schema" cannot both hold. After an upgrade to N+1, rolling back to N finds a newer schema version and refuses to start. Separately, "a migration only adds ... op variants": after rollback, the N binary meets N+1 op variants in the op log, and its consumers (spam learner, audit, notify, changelog readers) cannot decode them.
- **Fix:**
  - Record two numbers per store: `schema_version` and `min_compatible_version`. A binary refuses to open a store only when `min_compatible_version` is greater than the binary's own version. Expand migrations leave `min_compatible_version` unchanged, and contract migrations raise it.
  - For op variants, either gate new variants behind an operator-confirmed "upgrade finalized" flag, so N+1 writes only N-known variants until then, or require consumers to skip unknown families and versions while replay rejects them.
  - Pick one. The flag is safer for FR-98 replicas.
- **Confidence:** verified | **Effort:** low (a decision) to medium (implementation)

### H-6. AD-11 and AD-18 describe two incompatible audit mechanisms

- **Location:** AD-11 (line 159), AD-18 (line 201), AD-2 diagram (line 63)
- **Problem:** AD-11 names "audit" as a server-wide consumer that "read[s] the `global.db` and `queue.db` op logs". AD-18 says "every service writes through `audit::record`". The diagram shows only `admin --> audit`. If audit is a consumer, account-store events (Forwarding or Sieve redirect changes in `account.db`, FR-21) and non-mutating events (sign-in from a new device, Administrator content access, FR-70) are not covered. If it is a direct call, the spine does not say whether the entry commits with the audited change. A crash between the two loses the audit entry for a committed Administrator action, which weakens NFR-25.
- **Fix:**
  - Keep `audit::record` as the only path and remove audit from AD-11's consumer list.
  - For changes in `global.db`, the audit entry is written in the same transaction, as an op of the `audit` family.
  - For changes in an account store, the audit entry in `global.db` is the AD-27 intent, committed first, and the account change refers to its id.
  - For non-mutating security events, `audit::record` is its own `global.db` op.
  - Add the `auth`, `directory`, `config`, `identity`, `queue` and `migrate` to `audit` edges to the diagram, and place `audit` in an L2 sublayer below them (see H-1).
- **Confidence:** verified | **Effort:** low

### H-7. The CLI process model is undefined and can break single-writer (AD-1, AD-3)

- **Location:** AD-1 (line 52), AD-3 (line 98), AD-23 (line 231), Source tree `tabellarius/` (line 336)
- **Problem:** The binary has `setup`, `import`, `backup`, `restore`, `check`, `admin`, `keys`. AD-23 says "the CLI reaches [the admin API] over a Unix socket". That only works while `serve` runs. `restore` onto a fresh host, `check` with repair (FR-65), the root-only Administrator 2FA reset meant for lock-out (FR-11), and `keys` rotation may each need to run while the server is down. If any of them opens the stores while `serve` runs, two processes write one SQLite file, which AD-3 forbids. `import` runs for hours while the server keeps serving (NFR-3). Either it is a second writer process, or it must run inside `serve`, and AD-1's "only long-lived process" does not say which.
- **Fix:** Add a rule to AD-1. Every CLI command is one of two kinds:
  1. An API client. It needs a running `serve` and goes over the Unix socket, authenticated by `SO_PEERCRED` (service user or root). This covers `admin`, `import`, `backup`, and `keys` while serving.
  2. An offline maintenance command: `setup`, `restore`, `check --repair`, and `admin reset-2fa --offline`. It takes an exclusive `flock` on the data directory, which `serve` also holds. It refuses to run while `serve` runs, and it writes only through the same `store` writer code.

  `import` runs inside `serve`, as a background job started through the API.
- **Confidence:** likely | **Effort:** low

### H-8. Key hierarchy and blob location for server-scoped data are undefined

- **Location:** AD-4 tree (lines 106 to 115), AD-9 (line 147)
- **Problem:** AD-9 defines per-account DEKs and says the pages of `global.db` and `queue.db` are encrypted, but not under which key. The KEK directly, which makes KEK rotation a full re-encryption? A server DEK? Several kinds of data belong to no account:
  - outbound message bodies of Sending identities (no Mailbox, no DEK);
  - DSNs and reports;
  - held messages for undo and scheduled send (FR-45);
  - the encrypted Shadow-mode sample (FR-35, up to 5,000 messages).

  These all need blob storage, and AD-4 has a blob directory only under `accounts/<id>/`. AD-4 also says "nothing else is written there", so the `queue` and Shadow-mode epics have nowhere compliant to put bodies.
- **Fix:**
  - Add a server DEK, wrapped under the KEK and held in the keyring. Derive the `global.db` and `queue.db` page keys and the server blob keys from it with HKDF, so KEK rotation only re-wraps.
  - Add `server/blobs/` for queue bodies and the Shadow sample, sealed as in AD-9.
  - State that a queue entry for a local account's submission refers to that account's blob, and every other entry refers to a server blob.
  - Register both in AD-17.
- **Confidence:** verified (absence) | **Effort:** low

## Medium

### M-1. The AD-2 diagram lacks edges that other ADs and the capability map require

- **Location:** AD-2 diagram (lines 62 to 91), Capability map (lines 436 to 449)
- **Problem:**
  - `notify` and `dnscheck` have no incoming edge: not even `bin` depends on them, so they are never wired.
  - `http` has edges only to `auth`, `tls`, `acme` and `fetch`. Yet it serves the unsubscribe endpoint (FR-52, which needs `identity`), autoconfig (FR-56, which needs `directory`) and the content origin (AD-16, which needs `store` and `mime` for signed-URL body delivery).
  - `admin` lacks `identity`, `spam`, `dnscheck` and `acme`, which FR-68's views need.
  - `jmap` lacks `directory` (Identity objects, masked email) and `sieve` (JMAP Sieve validation).
  - No crate depends on `audit` except `admin` (see H-6).
- **Fix:** Complete the diagram once H-1 makes it the exhaustive allow-list. Also state in one line which crate mounts what on the web host. The binary composes the `http` stack with the `jmap`, `dav`, `admin` (account scope) and `webmail` routers. The `http` crate owns only shared middleware: hosts, CSP, sessions guard, signed URLs.
- **Confidence:** verified | **Effort:** low

### M-2. No mechanism propagates setting changes at runtime

- **Location:** AD-23 (line 231)
- **Problem:** Settings live in `global.db` and change through ops. The spine does not say how a running service sees a change: TLS groups (NFR-18 "audited runtime settings"), limits, thresholds, retention. Some epics will read settings once at startup and others will query the database on every request. An interop fix that should need "no release" may need a restart, or may not apply on some paths.
- **Fix:** `config` is the only reader of the settings tables. It exposes typed `watch::Receiver<Arc<SettingsSection>>` handles (or `ArcSwap`), updated after commit (AD-11). Services hold the handle and never query settings tables. State which settings need a restart (listeners, data directory) and mark them so in the registry.
- **Confidence:** verified (absence) | **Effort:** low

### M-3. Operations are not decided: graceful drain, readiness, task supervision, writer failure

- **Location:** AD-1 (line 52), AD-15 (line 183), Deployment (line 383); PRD FR-87, NFR-7
- **Problem:** FR-87 requires a drain: IMAP `BYE`, `421` to new SMTP connections, submissions complete, under 5 seconds of interruption. The spine says only `Type=notify`. There is no shutdown order, cancellation tree, drain deadline or readiness point. AD-15 contains panics per connection task. It does not cover a panic in one store's single writer task. For `global.db`, that stops every write server-wide (auth, settings, audit) while the process looks healthy.
- **Fix:** Add an operations AD:
  - one `CancellationToken` tree owned by the binary;
  - order on stop: stop accepting, per-protocol goodbye, drain deadline (setting, default 4 s), flush writers, exit;
  - `READY=1` only after stores open and listeners bind; `WATCHDOG=1` fed by a liveness probe that also checks every writer task;
  - each writer wraps `apply` in `catch_unwind`, rolls back, fails that op and keeps running, with a metric;
  - a writer that dies is restarted, or the process exits so systemd restarts it.
- **Confidence:** verified (absence) | **Effort:** low

### M-4. AD-5 has two state classes; a third, derived, is needed

- **Location:** AD-5 (line 123), AD-20 (line 213), AD-21 (line 219)
- **Problem:** AD-21 says FTS rows are written "by `apply` in the same transaction", so `apply` must extract text from the message. Either it parses MIME from the blob inside the single writer, which is I/O and CPU on the critical path (NFR-4), or the extracted text (up to 1 MB) rides in the op, which bloats the log that AD-5 keeps and FR-98 ships. The same question comes up for Bayes tokens (training needs the message content), sender reputation, the Spam metric and quota counters. AD-5 only has "op-logged" and "ephemeral". The epics will each choose to compute inside `apply`, to emit a second op from a consumer, or to rebuild, and the replay-equality test will fail on whichever choice is not replayed.
- **Fix:** Add a **derived** class to the lifecycle registry: state rebuilt from logged state by a consumer with a stored watermark, excluded from replay comparison and rebuilt after replay. Place FTS and Bayes in it (this also prepares the S1 redb + tantivy path, line 462), or keep FTS in `apply` and say explicitly that `apply` may read immutable blobs of the same account by id. Pick one per table in the ownership table from C-1.
- **Confidence:** likely | **Effort:** medium

### M-5. AD-20's "origin = User only" rule excludes the FR-74 import bootstrap

- **Location:** AD-20 (line 213), Capability map FR-72 to FR-77 (line 447)
- **Problem:** FR-31 and FR-74 require the import bootstrap to train, from Junk (spam) and from recent Inbox and Archive (not spam). That is neither `origin = User` nor a Junk-membership change. As written, the `migrate` epic must break AD-20 or write Bayes state directly.
- **Fix:** Add to AD-20: an `ImportBootstrap` op of the `spam` family, emitted only by `migrate`, trains from an explicit list of message ids with labels. No other non-User origin trains. Add AD-20 to the FR-72 to FR-77 row.
- **Confidence:** verified | **Effort:** low

### M-6. AD-13 does not say which path redirects and forwards take, so they may bypass account limits

- **Location:** AD-13 (line 171)
- **Problem:** "Sieve redirects, forwards, DSNs, reports and external notifications all enter ... through `queue::submit` or `queue::enqueue_system`." Only `submit` enforces account limits and suspension. A compromised account that sets a forwarding target or a Sieve redirect (FR-21's threat model) can turn inbound volume into outbound volume. If those paths use `enqueue_system`, nothing limits them.
- **Fix:** State the mapping. User-configured redirects and forwards go through `submit` with `origin = Forward`, counted against the account's limits and the server ceiling. Only server-generated DSNs, reports and notifications use `enqueue_system`, which still counts against the server-wide ceiling (FR-39).
- **Confidence:** verified | **Effort:** low

### M-7. AD-9's "only `store::vfs` and `crypto` touch key material" is contradicted by required features

- **Location:** AD-9 (line 147)
- **Problem:** Several crates must use private keys:
  - DKIM signing (FR-40) in `queue` or `smtp`;
  - TLS private keys in `tls`;
  - the ACME account key in `acme`;
  - bounce and unsubscribe token keys in `identity` and `queue`;
  - signed-URL keys in `http`;
  - the App-password keyed hash in `auth`.

  The rule as written is either broken on day one or ignored.
- **Fix:** Rephrase: key bytes are decrypted only inside `crypto`, which returns opaque handles (`Signer`, `Mac`, `Aead`, and a rustls `SigningKey` built for `tls`) that do not expose bytes, do not implement `Debug`, and zeroize on drop. Other crates hold handles only. Enforce with a `pub(crate)` constructor and a review rule on any `as_bytes` method.
- **Confidence:** verified | **Effort:** low

### M-8. The crypto-provider and license rules have no mechanism, and the Stack breaks the crypto rule

- **Location:** AD-10 (line 153), AD-24 (line 237), Stack `totp-rs` (line 304); repository `deny.toml`
- **Problem:**
  1. AD-10 and AD-24 say `ring` and OpenSSL "are banned in `deny.toml`". The current `deny.toml` has no `[bans] deny` entry, as `extract-versions.md` note 4 and `.memlog.md` also record.
  2. AD-10 allows other crypto code only for password hashing and the WebAuthn verifier. `totp-rs` brings RustCrypto `hmac`, `sha1` and `sha2`, which is not on the list (likely; not inspected in this review). The research had put TOTP in `crypto` on aws-lc-rs.
  3. AD-24 allows MPL-2.0 "for unmodified dependencies only", but `deny.toml` allows MPL-2.0 globally, and cargo-deny cannot express "unmodified".
- **Fix:**
  - Add `[bans] deny = [{ name = "ring" }, { name = "openssl" }, { name = "openssl-sys" }]`.
  - Add `wrappers` entries that allow RustCrypto primitives only under `argon2`, the legacy-hash verifiers and `webauthn-rs-core`.
  - Drop `totp-rs` and implement RFC 6238 on aws-lc-rs HMAC in `crypto` (about 40 lines).
  - Move MPL-2.0 from `allow` to `[[licenses.exceptions]]` for `webauthn-rs`, `webauthn-rs-core` and `crypto-glue`.
  - Record that an S2 fallback to SQLite3MC needs `Unlicense` as a crate-scoped exception.
- **Confidence:** verified for 1 and 3, likely for 2 | **Effort:** low

### M-9. The Stack claims verification that `extract-versions.md` does not support for two crates

- **Location:** Stack header (line 277), rows `moka` 0.12.16 (line 306) and `governor` 0.10.4 (line 307)
- **Problem:** The table says "Verified current on 2026-12-06 (`extract-versions.md`)". `moka` and `governor` do not appear in `extract-versions.md`. Their versions come from the research via `extract-architecture.md` line 228, with no license or RustSec check. Every other row matches `extract-versions.md` exactly: the toolchain, the 26 crates, the frontend and the cargo tools were spot-checked, including the advisory floors.
- **Fix:** Verify `moka` and `governor` with the same method (crates.io, OSV, license) and add them to `extract-versions.md`, or mark both rows "from research, unverified".
- **Confidence:** verified | **Effort:** low

### M-10. Web session issuance and the FR-22 request guard have no owner

- **Location:** AD-12 (line 165), AD-16 (line 189), Capability map FR-17 to FR-23 (line 438)
- **Problem:** FR-22 requires the same protection on the Admin console, the portal, the Webmail and push endpoints:
  - `__Host-` cookies;
  - idle and absolute timeouts;
  - a custom header plus a matching `Origin` on every state-changing request;
  - refusal of credentialed requests from the content origin.

  No AD assigns who issues sessions and who enforces the guard. The `admin` and `jmap` epics will each write their own.
- **Fix:** Add to AD-16: `auth` issues and revokes sessions (they are ephemeral state, AD-5). `http` provides the only session extractor and a `StateChangeGuard` tower layer. Every web-host and admin-listener router applies both, and a router test asserts that every non-GET route carries the guard.
- **Confidence:** verified (absence) | **Effort:** low

### M-11. Observability stops at "tracing to the journal" and "one registry"

- **Location:** Conventions "Logging" and "Metrics" (lines 267 to 268); PRD FR-90, NFR-24, NFR-26, FR-69
- **Problem:**
  - No mandatory span fields, so connection, protocol and account correlation will differ by crate.
  - No pseudonymization key or rotation for client identifiers (NFR-24).
  - No health endpoint contract (liveness vs readiness, what it checks).
  - No decision on whether metrics and health on the admin listener need a token, although FR-69 requires authenticating every request.
- **Fix:**
  - Fix a root span per connection and per background job with `conn_id`, `protocol`, `peer` (pseudonymized), `account` (pseudonymized) and `job`.
  - Pseudonyms are an HMAC under a `crypto` subkey that rotates daily.
  - `/health/live` and `/health/ready`: ready means stores open, writers alive, listeners bound.
  - Metrics use a scoped read-only token, which keeps FR-69 consistent.
- **Confidence:** verified (absence) | **Effort:** low

### M-12. No per-component memory budget for NFR-1

- **Location:** AD-1 (line 52), AD-3 (line 98), Deferred (line 464)
- **Problem:** NFR-1 is 256 MB anonymous memory. Independently built crates each pick their own sizes: SQLite `cache_size` per read and write connection, the read-pool size ("small"), `moka` capacities, broadcast channel depth, the in-flight byte budget, `temp_store = MEMORY` (AD-9). The CI memory gate catches the total late, without saying which crate overspent.
- **Fix:** Add a budget table in `types::limits` with initial values per component, which S4 refines, and a debug metric per component. Each crate sizes its caches only from that table.
- **Confidence:** likely | **Effort:** low

### M-13. The test strategy does not tier slow gates or cover the frontend

- **Location:** Conventions "Tests" (line 271), Deployment "CI" (line 386); PRD NFR-5, NFR-11, NFR-12, NFR-13, NFR-17, NFR-27, CR-2, CR-3
- **Problem:** The PRD requires several slow gates:
  - 1,000 forced kills including a full disk (NFR-11);
  - power-loss tests on a VM or fault-injecting block device (NFR-12);
  - a 7-day soak (NFR-13);
  - the 500-account synthetic test (NFR-5);
  - imaptest, the JMAP suite, CalDAVTester and the DANE zone (CR-3);
  - differential tests against Postfix and Dovecot (NFR-17);
  - the real-client matrix (CR-2).

  The spine does not say which of them gate a PR, which run nightly and which run before release. The frontend has no testing convention: unit tests, `svelte-check`, browser e2e, automated accessibility checks for NFR-27.
- **Fix:** Add a tier table to Conventions:
  - **PR:** fmt, clippy, unit and integration tests, fuzz smoke, replay property test, cargo-deny, frontend typecheck and unit tests.
  - **Nightly:** kill loop, memory gate, CR-3 suites, longer fuzzing.
  - **Release:** power loss, soak (MVP-A+), NFR-5 scale, CR-2 matrix, accessibility audit.
- **Confidence:** verified (absence) | **Effort:** low

### M-14. AD-15 covers only half of FR-25

- **Location:** AD-15 (line 183), AD-12 (line 165)
- **Problem:** FR-25 requires discarding input buffered before STARTTLS on every STARTTLS listener (25, 587 and 143) and no authentication before TLS on any listener. AD-15 states the discard only for SMTP and does not mention authentication before TLS. The IMAP epic reading AD-15 can miss both.
- **Fix:** Generalize the STARTTLS sentence to every listener. In AD-12, make `auth::authenticate` take a transport-security proof type that only a TLS-established connection can construct, so plaintext authentication fails to compile.
- **Confidence:** verified | **Effort:** low

### M-15. The JavaScript supply chain has no gate

- **Location:** AD-24 (line 237), AD-25 (line 243), Deployment "CI" (line 386); PRD NFR-31, NFR-32
- **Problem:** The SPAs are embedded in the binary, so their npm dependencies ship to users. AD-24 and the CI list cover only Cargo: no lockfile policy, no audit, no license allow list, no SBOM coverage for npm. Lorica runs `pnpm audit --prod` with zero runtime dependencies (`extract-lorica.md` line 71).
- **Fix:** Add to AD-24:
  - `pnpm install --frozen-lockfile`;
  - `pnpm audit --prod` in CI;
  - an npm license check against the same allow list as `deny.toml`;
  - frontend dependencies included in the CycloneDX SBOM;
  - pinned Node and pnpm versions (`packageManager` field and `.nvmrc`);
  - a stated preference for zero runtime dependencies.
- **Confidence:** verified (absence) | **Effort:** low

### M-16. The runtime view routes inbound port 25 through the outbound queue

- **Location:** Runtime view (lines 357, 359 to 361)
- **Problem:** `L25[":25 smtp"] --> Q[queue]` shows inbound mail entering the queue. AD-8 (spool, blob, account commit, then `250`) and AD-13 (the queue is for outgoing mail) say otherwise, and the `smtp` epic may follow the diagram. The `:993`, `:443` and admin nodes have no edges, and port 80 (HTTP-01, redirects) is missing although the Deployment section lists it.
- **Fix:** Draw `L25 --> DLV[local delivery] --> ST`, keep `L587 --> Q`, connect `L993`, `L443` and `ADM` to `SVC`, and add `:80`. Mermaid syntax is otherwise valid.
- **Confidence:** verified | **Effort:** low

### M-17. The delivery slices put the Shadow-mode labeling UI after the window that SM-3 needs

- **Location:** Delivery slices (lines 426 to 428)
- **Problem:** SM-3 needs at least two weeks of Shadow mode and 300 labeled messages before Cutover. Labeling happens in the Admin console through FR-67's content origin (FR-35). Both are in the "Cutover" slice, so the labeled-sample clock cannot start at week 16. Separately, the week-8 slice ("Thunderbird reads mail") needs IMAP authentication, but `auth` arrives at week 16.
- **Fix:** Move a minimal `auth` (password and App password, rate limiter) into week 8. Move the content origin, the sanitizer and the Shadow-mode report and labeling view into week 16.
- **Confidence:** likely | **Effort:** low

### M-18. The capability map omits requirements that the frontmatter binds

- **Location:** frontmatter `binds` (line 12), Capability map (lines 453 to 458)
- **Problem:** `binds` lists `NFR-1..NFR-33` and `CR-1..CR-5`. The map has no row for NFR-9 (connection limits, AD-15 in practice) or NFR-10 (P4 scale), and none for CR-1 to CR-5. CR-3 and CR-2 are release gates. CR-5 drives DKIM key sizes and the List-identity headers. CR-4 drives the TOML export.
- **Fix:** Add rows: NFR-9 -> AD-15. NFR-10 -> mapped only. CR-1 -> per-protocol crates. CR-2 and CR-3 -> the test tiers (M-13). CR-4 -> AD-23. CR-5 -> `identity`, `queue`, AD-13.
- **Confidence:** verified | **Effort:** low

### M-19. Notifications cannot come from op logs alone, and `notify` has no callers

- **Location:** AD-11 (line 159), AD-2 diagram (line 66)
- **Problem:** AD-11 makes notifications an op-log consumer. Most FR-90 events are not mutations: certificate renewal failure, disk thresholds, clock drift, a blocklisted server address, a blocklist answering "query refused", backup failure. Nothing depends on `notify` in the diagram. Each producer will invent its own path.
- **Fix:** `notify::raise(Event)` is the single API, called directly by producers, with a typed event enum and deduplication. Op-log consumption stays only for events that are mutations, such as suspended submission. Place `notify` low in L2 and add the producer edges.
- **Confidence:** verified | **Effort:** low

### M-20. AD-26 does not cover blobs

- **Location:** AD-26 (line 249)
- **Problem:** "An encrypted snapshot of each store plus its op-log tail" covers the databases. Message bodies are files under `blobs/` (AD-4). The rule says neither that blobs are part of the backup nor in which order they are copied. A manifest taken before its blobs are copied restores rows without their blobs, which AD-8 forbids on the live store.
- **Fix:** Add: the backup copies, incrementally by content address, every blob referenced up to the manifest `seq` before it writes the manifest. Restore verifies that every referenced blob is present before it accepts the set (the FR-65 check).
- **Confidence:** verified | **Effort:** low

### M-21. AD-27 claims more than it prevents, and intents have no registry

- **Location:** AD-27 (line 255)
- **Problem:** The Prevents says "delivered to some recipients twice". SMTP-level retries (an inbound sender retrying after a crash before `250`, or an outbound attempt lost after the remote `250`) are at-least-once by protocol, and local intents cannot prevent them. "Each flow documents its commit order in its crate" gives the startup sweep nothing to check that it handles every flow.
- **Fix:** Narrow the Prevents to local double application. State the accepted at-least-once semantics at the SMTP boundary. Define `store::Intent` as one enum with a variant per cross-store flow and an exhaustive `complete()` match in the sweep, so a new flow cannot skip the sweep.
- **Confidence:** verified | **Effort:** low

## Low

### L-1. AD-1 fixes values that the Deferred section gives to S4

- **Location:** AD-1 (line 52), Deferred (line 464)
- **Problem:** AD-1 fixes 16 blocking threads and `min(cores, 4)` workers. Deferred says "blocking-pool sizing: S4".
- **Fix:** Mark the AD-1 numbers as initial values that S4 amends.

### L-2. ER cardinalities contradict the Rules

- **Location:** Core entities (lines 395, 398, 400)
- **Problem:**
  - `MESSAGE ||--o{ MEMBERSHIP` allows a message with zero memberships, but AD-7 says "one or more".
  - `MESSAGE ||--|{ BLOB` says each blob belongs to one message, but blob ids are content-addressed per account (AD-9) and collected by reference count (AD-8), so blobs are shared.
  - `ACCOUNT ||--|| DEK` excludes DEK generations during rotation (FR-60).
- **Fix:** Use `MESSAGE ||--|{ MEMBERSHIP`, `MESSAGE }o--|| BLOB` (or a join entity if attachments get their own blobs), and `ACCOUNT ||--|{ DEK`. The syntax is valid.

### L-3. Some FR citations look wrong

- **Location:** AD-14 Binds (line 175), AD-7 Binds (line 133), AD-13 Binds (line 169)
- **Problem:**
  - AD-14 cites FR-40 (DKIM signing). It should cite FR-41 (MTA-STS policy fetch) and FR-83 (one-click unsubscribe through the fetcher).
  - AD-7 cites FR-24 (SMTP reception) and FR-80 (search operators), neither of which is about the mail data model.
  - AD-13 cites FR-45 twice (inside FR-38 to FR-52 and again on its own).
- **Fix:** Correct the citations.

### L-4. AD-14 misses other outbound clients and non-HTTP egress

- **Location:** AD-14 (line 177)
- **Problem:** DNS provider APIs (FR-4, `MVP-A+`) and OCSP fetching (the research's `tls` scope) are HTTP clients to configured or certificate-supplied URLs. They are not ACME. DNSBL and fuzzy-hash queries (FR-36) are non-HTTP outside contacts that NFR-22 requires listing in the Admin console. No egress registry exists.
- **Fix:** Name the DNS-provider client as a second allowed client, or route it through `fetch` with an allowlist. Drop OCSP or route it through `fetch`. Add an egress registry (service, protocol, what it discloses) that the Admin console reads.

### L-5. Fork naming does not match AD-24's rule

- **Location:** Source tree (line 337), AD-24 (line 237)
- **Problem:** The tree lists `mail-auth-reports`, but AD-24 requires `third_party/<name>-tab`. `THIRD_PARTY.md` is required but not in the source tree.
- **Fix:** Rename it to `mail-auth-reports-tab` (or state the exception). Add `THIRD_PARTY.md` to the tree.

### L-6. Status markers are inconsistent and their meaning is not stated

- **Location:** AD-5, AD-8 to AD-10, AD-12, AD-13, AD-15, AD-16, AD-18 to AD-23, AD-26, AD-27
- **Problem:** Some ADs carry `[ADOPTED]` and others do not. AD-10 embeds an `[ASSUMPTION ... owner to confirm]` that does not appear in Deferred or as an open question. Agents cannot tell which rules bind.
- **Fix:** Add one line under "Invariants & Rules" defining the markers. Mark every AD. List AD-10's NFR-18 reading as an open question for the owner.

### L-7. New crates have no commit scope, and the scope list is not visible to contributors

- **Location:** Conventions "Commits" (line 273); `.claude/rules/tabellarius-git.md` line 16; `.gitignore` and project rules (`.claude/` is not committed)
- **Problem:** The spine creates `queue`, `audit`, `fetch`, `notify`, `dnscheck`, `crypto`, `http`, `query` and `types`, plus `dns`, `delivery` and `pim` if the fixes above are taken. None has a scope. `tabellarius-git.md` requires the list to be updated in the same change. That file also lives under `.claude/`, which is kept out of git, so a DCO contributor cannot read the scope list the spine points to.
- **Fix:** Add a crate -> scope table to `CONTRIBUTING.md` and point the spine there. Update the rule file in the same change.

### L-8. The Stack omits crates that the ADs depend on

- **Location:** Stack (lines 279 to 322)
- **Problem:** Missing from the Stack:
  - the op encoding (serde plus a stable binary format, see C-1);
  - `thiserror` (Conventions "Errors");
  - a TOML crate (AD-23, CR-4);
  - a seccomp crate (AD-19; Lorica has none per `extract-lorica.md` line 90, and the `libseccomp` crate wraps LGPL code that `deny.toml` refuses);
  - `sd-notify`, `arc-swap`, `zeroize`;
  - the HTTP client crate behind `fetch`;
  - Node and pnpm pins.
- **Fix:** Add them with versions verified as in `extract-versions.md`, or list them under Deferred with the story that picks them. Pick `seccompiler` (Apache-2.0), or an equivalent that is not LGPL.

### L-9. The location of the pre-migration snapshot is undefined

- **Location:** AD-22 (line 225), AD-4 (line 104)
- **Problem:** AD-22 says "a snapshot precedes every migration", and AD-4 says nothing else is written in the data directory. The spine names no location for the snapshot.
- **Fix:** State that migration snapshots go to the backup target, using the AD-26 format, and that an upgrade refuses to migrate when the target is unavailable.

### L-10. `types::limits` cannot hold settings

- **Location:** AD-15 (line 183)
- **Problem:** "All size, depth, count and cost limits are constants or settings in `types::limits`." `types` is L0 and cannot read settings, which live in `config` at L2.
- **Fix:** `types::limits` defines the keys, types and defaults. `config` supplies live values through the M-2 handles.

### L-11. The Deferred storage flip is only contained if C-1 is fixed

- **Location:** Deferred (line 462), Delivery slices week 8 (line 426)
- **Problem:** S1 and the thin store, inbound SMTP and IMAP are built in the same 8 weeks. If owning crates write SQL, the flip described in Deferred is not local to `store`.
- **Fix:** Covered by C-1's typed table API. Otherwise, state that no crate other than `store` persists state until S1 exits.

### L-12. The FR-57 entry path is undecided

- **Location:** AD-1 (line 52), Capability map FR-53 to FR-57 (line 443)
- **Problem:** The `sendmail`-compatible command is run by arbitrary host users. Its path into `serve` is not decided: a Unix submission socket, or SMTP to loopback. Neither is its authentication.
- **Fix:** Decide before the `MVP-A+` story: a `sendmail` subcommand of the binary that submits over a dedicated Unix socket. The socket maps the peer UID to the configured local Sending identity, and the mail passes `queue::submit`.

## Mermaid check

| Diagram | Syntax | Consistency with the Rules |
|---|---|---|
| Layer overview (lines 35 to 44) | Valid (`A --> B --> C` chain) | Matches the layer list |
| AD-2 dependencies (lines 60 to 92) | Valid: `&` chains, inline `jmapproto[jmap-proto]` and `davproto[dav-proto]` definitions, no reserved ids | No L3 to L3 edge and no upward edge: verified. Intra-L2 edges contradict the literal rule (H-1). Edges are missing (M-1, H-6). Acyclic: verified |
| Runtime view (lines 348 to 379) | Valid: quoted subgraph titles, edges to a subgraph id, `<-->`, cylinder nodes | Inbound `:25 --> queue` is wrong, and some nodes are dangling (M-16) |
| Core entities (lines 390 to 405) | Valid relationship syntax and quoted labels | Cardinalities (L-2) |

## Architecture summary

### Top 3 leverage points

1. **Write down the `Op` mechanism, the table ownership map and the typed table API (C-1).** This fixes the dependency contradiction. It contains the S1 flip, settles where DAV, Sieve and mail state live, and gives AD-17, AD-20, AD-22 and AD-27 a concrete place to attach.
2. **Add the three missing L2 owners: `dns` (H-2), `delivery` (H-3), and `config` watch handles (M-2).** Each turns a cross-cutting concern that several epics would reimplement into a single API. The `clippy::disallowed_methods` pattern already used by AD-14 enforces them cheaply.
3. **Make AD-2 mechanical (H-1).** With a committed `layers.toml`, a `cargo metadata` CI check and cargo-deny `wrappers` for `rusqlite` and the RustCrypto primitives, AD-2, AD-3, AD-10 and part of AD-9 enforce themselves. Missing diagram edges turn into review-time amendments instead of silent drift.

### Top 3 strengths to preserve

1. **One ordered history:** per-store deterministic op logs (AD-5), one change counter for every sync protocol (AD-6), and post-commit events as hints (AD-11). This removes the most common source of IMAP, JMAP and DAV disagreement and keeps FR-98 open without a redesign.
2. **Boundary controls that come with a mechanism:** one fetcher enforced by `clippy::disallowed_methods` (AD-14), the three-origin web model with server-side sanitizing and a script-less sandboxed iframe (AD-16), the lifecycle registry with a CI test (AD-17), and the sandbox for decoders and AI (AD-19).
3. **Risk handled through spikes with exit rules:** S1 to S6 (lines 409 to 418) each name the AD they can amend and a measurable exit condition. Together with a Stack that matches `extract-versions.md` row for row (except M-9) and the advisory floors, unknowns stay contained instead of spreading into the ADs.
