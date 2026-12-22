---
title: "Architecture extract: Tabellarius"
created: 2026-12-06
author: Romain G.
status: input to the architecture workflow
sources: research/architecture.md (AR, revision 2), research/crates.md (CR), brief addendum (BA), final PRD (PRD), PRD addendum (PA)
---

# Architecture extract: Tabellarius

Compact extract of the pre-PRD architecture proposal and its inputs, reconciled with the final PRD. Where the research and the PRD or brief disagree, the PRD/brief position wins and the conflict is flagged **[PRD WINS]**. Citations: `[AR §x]` research/architecture.md, `[CR §x]` research/crates.md, `[BA <section>]` brief addendum, `[PRD FR-n]`, `[PA <section>]` PRD addendum.

## 1. Process and runtime model

- **One process, one Tokio multi-thread runtime**, task per connection. Worker threads default to `min(cores, 4)`. No Lorica-style N identical workers: per-account single-writer storage, IDLE/push fan-out and one cross-protocol rate limiter would each become a distributed-state problem [AR §1.1, §1.2, ADR 1]. PRD confirms "one process without Lorica's worker model (a single writer per store)" [PA Comparison with Lorica].
- **Listeners inside the process:** 25 SMTP, 465 implicit TLS / 587 submission, 993 / 143 IMAP, 80/443 HTTP (web host and content host), admin listener on `127.0.0.1` (AR proposes `:9443`). Later: 4190 ManageSieve, EAS over 443. AR also lists POP3 for phase 2; **[PRD WINS]** POP3 is a non-goal [PRD §9, PA conflicts].
- **Domain services, in-process and `Arc`-shared:** Directory, Auth (+ RateLimiter), MailStore (AccountManager), BlobStore, Keyring, Queue, Spam, Sieve, Identity, Search, EventBus, Tls, Acme, DnsCheck, Fetch, Metrics. Background tasks (queue scheduler, spam learner, blob GC, compaction, retention sweeper, re-encryption, ACME renewal, DNS checks, idle closer, backups) run on the same runtime [AR §1.1].
- **Bounded blocking pool (16 threads):** SQLite, fsync, blob I/O; argon2 behind its own semaphore (2 concurrent hashes, about 40 MB transient) [AR §1.2, §1.5].
- **Per-account handles:** `AccountManager` holds, per open account, one writer connection behind an async mutex plus a small read pool. Handles open lazily and close after 5 idle minutes; an IDLE session keeps only the read connection. Different accounts write in parallel [AR §1.4].
- **Single writer per store:** every account DB, `global.db` and `queue.db` has one writer. Front-ends never issue SQL; they call typed operations [AR §1.4].
- **Isolation inside the process:** `#![forbid(unsafe_code)]` in project crates (reviewed exceptions only), `overflow-checks` on parser crates, hard limits on every input, `panic = "unwind"` with a panic counter, connection and session caps, in-flight byte budget with disk spooling [AR §1.2; PRD NFR-9, NFR-14, NFR-16, NFR-17].
- **Sandboxed subprocess (designed now, used phase 2+):** `tabellarius sandbox --role <role>`, fork+exec of the same binary, socketpair with length-prefixed frames, seccomp (no `socket`, no `open` after init), `RLIMIT_AS`/`RLIMIT_CPU`, `NO_NEW_PRIVS`; crash or OOM means "unknown". Roles: document text extraction, image decoding, local classifier. Reuses `lorica-worker` primitives [AR §1.3]. MVP image-spam heuristics read headers only, matching FR-30 "without decoding images in the main process". **[PRD WINS]** attachment indexing moves from phase 2 to `Later` [FR-97].
- **AI boundary:** pure classifier, sanitized visible text in, label from a fixed set out, no tools, no network (seccomp-enforced) [AR §1.3, ADR 2; PRD FR-37, P4].
- **Privilege:** never root after start, `CAP_NET_BIND_SERVICE`, no option that executes commands, hardened unit from `dist/lorica.service` [AR §1.2; PRD NFR-21].
- **Memory:** AR estimates 85 to 150 MB idle on the reference load [AR §1.5]; PRD NFR-1 under 256 MB anonymous memory as a CI gate; **[PRD WINS]** peak under 1 GB, not "under 2 GB" [NFR-2].

## 2. Workspace and crate map

### 2.1 Layers and dependency direction [AR §2.1]

```
L5 binary        tabellarius (CLI, wiring, listeners, signals, sd_notify)
L4 applications  admin (admin + account self-service), webmail, migrate
L3 front-ends    smtp, imap, jmap, dav, http (later eas, managesieve)
L2 services      store, search, spam, identity, auth, directory, tls, acme,
                 fetch, dnscheck, notify, config, crypto
L1 pure codecs   mime, sieve, query, jmap-proto, dav-proto
                 third_party: smtp-proto-tab, calcard-tab, jmap-tools-tab, mail-auth-reports
                 deps: imap-codec/imap-types, mail-parser, mail-builder, mail-auth
L0 foundations   types
```

Rules: dependencies point down only; **protocol crates (L3) never depend on each other** (one stated exception in the table: `jmap` depends on `smtp` for submission); L1 crates are pure (no I/O, no Tokio) so every parser is directly fuzzable. Crates live in `crates/<name>` as `tabellarius-<name>`; forks in `third_party/<name>-tab` with upstream license, provenance header and a row in `THIRD_PARTY.md` [AR §2.2].

### 2.2 Crates [AR §2.2]

| Crate | Responsibility | Depends on |
|---|---|---|
| `types` | ids, address normalisation, shared error, limits, clock | none |
| `crypto` | aws-lc-rs facade: versioned AEAD envelope, key wrap, HMAC, argon2id PHC, legacy verifiers, TOTP | aws-lc-rs, argon2 |
| `mime` | limits and cycle-safe traversal over `mail-parser`, text/preview, sanitiser entry, attachment inventory, hidden-text detection | types, mail-parser, mail-builder |
| `sieve` | own parser and interpreter with step limits over an `Environment` trait | types |
| `query` | search AST; IMAP SEARCH and JMAP filter mappings | types |
| `jmap-proto` / `dav-proto` | JMAP types and dispatch / DAV XML, iCal and vCard | types, jmap-tools fork / calcard fork |
| `store` | all DBs, migrations, encrypted blobs, op log and `seq`, threads, quotas, event bus, lifecycle registry, backup/restore/check | types, mime, crypto |
| `search` | AST to SQL + FTS5, indexing, snippets | store, query, mime |
| `directory` | domains, accounts, aliases, masked aliases, recipient resolution | store |
| `auth` | typed credentials, SASL, sessions, WebAuthn, TOTP, rate limiter, 2FA policy | directory, store, crypto |
| `identity` | sending identities, suppression, bounce tokens, unsubscribe, delivery history | directory, store |
| `spam` | layers, Bayes, reputation, relationship, learning, metric | store, mime |
| `tls` / `acme` | ported Lorica TLS (SNI resolver, OCSP), DANE verifier, MTA-STS model / ported Lorica ACME, TLS-ALPN-01 | types, crypto / tls |
| `fetch` | sole client for untrusted URLs (SSRF guard) | tls |
| `dnscheck`, `notify`, `config` | DNS record checks; vendored `lorica-notify`; bootstrap TOML and settings | directory, tls; none; store |
| `smtp` | inbound, submission, outbound, queue, DKIM, SRS, ARC seal, DSN, TLS-RPT | spam, sieve, identity, auth, directory, store, tls, fetch |
| `imap` | IMAP4rev1 + rev2 on imap-codec | store, search, auth |
| `jmap` | endpoints, methods, push | jmap-proto, store, search, smtp, auth, fetch |
| `dav` | WebDAV, CalDAV, CardDAV, sync-collection | dav-proto, store, auth |
| `http` | shared axum stack: hosts, sessions, CSP, signed URLs, autoconfig, MTA-STS, HTTP-01, unsubscribe | auth, tls, acme |
| `webmail`, `admin` | embedded webmail SPA; admin API, console and portal SPA, audit log, Unix-socket CLI | http; L2 services |
| `migrate` | Modoboa importer | store, directory, auth, sieve, dav, spam |
| `tabellarius` | binary: `serve`, `setup`, `sandbox`, `import`, `backup`, `restore`, `check`, `admin`, `keys rotate` | all |
| later | `eas` (+ own WBXML codec), `managesieve`, `replication` | |

Note: `migrate` depending on `dav` (L4 on L3) is allowed by the downward rule. `admin` living in L4 but owning the audit log is a placement to revisit (NFR-25 makes the audit log a cross-cutting hash-chained store).

### 2.3 Forked in-tree versus depended on [AR §2.2, CR §10, ADR 25]

- **In-tree forks** (`third_party/`): `smtp-proto` 0.2.5 (6.1k LOC, audited for smuggling), `calcard` 0.3.14 (38.9k LOC, adds RRULE expansion caps, trimmed), `jmap-tools` 0.1.8 (3.5k LOC), `mail-auth` 0.13.3 `report` module re-based on current `mail-auth` types. About 50k lines to own [BA Building blocks].
- **Pinned dependencies, fork-ready:** `mail-parser` 1.0.4, `mail-builder` 2.0.1, `mail-auth` 0.17.0 (`default-features = false`, aws-lc-rs backend), exact `=` pins, `cargo vendor` mirror outside the repo, own fuzz targets. Fork triggers: license change, feature moved to AGPL, security fix unreleased after 14 days, 6 months without activity.
- **`imap-codec`/`imap-types` 2.0.0-alpha:** exact pin; contribute CONDSTORE/QRESYNC, IMAP4rev2 types (issue #702), ID, LIST-EXTENDED upstream; in-tree fork `third_party/imap-codec-tab` if PRs are not reviewed within about 6 weeks. `cargo deny` refuses unknown git sources, so a fork must be vendored.
- **Vendored from Lorica with provenance:** `lorica-acme`, Lorica-owned `lorica-tls` modules, `lorica-notify`, `lorica-worker` primitives, dashboard patterns, `dist/`, CI, fuzz and release workflows, `deny.toml`; not `lorica-api`, `lorica-config` or Pingora [BA Reused from Lorica, ADR 18].
- **Code sources, not dependencies:** KumoMTA (queue, retry, bounce classification, MTA-STS), mox (design), Rspamd (OSB tokenizer, Bayes) [CR §1, §7].
- **Proposed git scope additions** `directory`, `mime`, `dist` (owner decision, not yet in `tabellarius-git.md`) [AR §2.3].

## 3. Data ownership and state mutation

### 3.1 Files on disk [AR §3.2]

```
/var/lib/tabellarius/
  global.db       directory, credentials, keyring (wrapped DEKs), DKIM keys (encrypted), settings,
                  certs, admin, audit, spam global state, DNS check results
  queue.db        outbound queue, delivery history, suppression lists, bounce key ring
  accounts/<id>/account.db   mail, DAV, Sieve, Bayes tokens, FTS5, op log, change log
  accounts/<id>/blobs/ab/cd/<blob-id>   immutable encrypted blobs
  spool/          incoming DATA, encrypted with an ephemeral spool key
  backups/        encrypted snapshots
master key: never in the data directory (systemd LoadCredentialEncrypted, TPM-bound when available)
```

Per-account files follow the mox model: isolation, per-account export and deletion, parallel writes, natural sharding. Cost: file handles (lazy open, idle close) and per-file migrations (lazy on open plus background sweep).

### 3.2 Ownership [AR §1.4]

| State | Owner | Access path |
|---|---|---|
| Directory | `Directory` over `global.db` | immutable `ArcSwap` snapshot rebuilt on write; RCPT path never touches disk |
| Credentials, sessions, rate-limit state | `Auth` | one `authenticate(credential, protocol, peer)`; one limiter keyed by account, IP, /24 or /64 |
| Account mail, DAV, Sieve, per-account spam model | `AccountManager` | typed ops (`deliver`, `set_keywords`, `move`, `query`...) |
| Data keys | `Keyring` | wrapped DEKs in `global.db`, KEK in memory; `NoDebug` wrapper |
| Blobs | `BlobStore` | written before the referencing row; streamed decryption |
| Queue, delivery history, suppression | `Queue` over `queue.db` | submission, Sieve redirect and forwards enqueue; scheduler owns the rest |
| Change notifications | `EventBus` (per-account `tokio::sync::broadcast`) | IMAP IDLE, JMAP push, DAV, spam learner; published after commit |
| Spam global state | `Spam` over `global.db` + LRU | pipeline reads, learner writes |
| TLS certs | `CertResolver` (arc-swap hot swap) | every TLS listener |

### 3.3 Op log and change counter [AR §3.4, §3.6, ADR 6, 7]

- **One `seq` per account**, incremented per write transaction. Every mutation is a typed, versioned `Op` applied through `apply(&mut Tx, &Op)` and logged in the same transaction. All non-determinism (ids, UIDs, `seq`, timestamps, thread choice, spam verdict, blob ids) is resolved before the op is built. Property test: random op sequences on two empty DBs give identical dumps.
- Tables: `oplog(seq, op, blob_refs, origin, at)` for replication and consumers; `changelog(seq, type, object_id, kind)` for `/changes` and DAV sync.
- **Derivations:** JMAP state string = account `seq`; `Foo/changes` reads `changelog`. IMAP: a keyword change bumps `modseq` of every membership of that message; `HIGHESTMODSEQ = max(membership.modseq, vanished.modseq)` per mailbox; `vanished` tombstones for QRESYNC are pruned after the horizon, older clients full-resync. WebDAV sync-token and DAV etag = `seq`; later EAS SyncKey basis.
- **Consumers:** spam learner, spam metric, audit, webhooks, optional tantivy indexer, later replication (op log plus blobs shipped to a follower, bootstrapped from an encrypted snapshot).
- **[PRD WINS] scope widened:** NFR-15 requires the ordered deterministic log to cover server-wide state too (domains, Sending identities, settings, the outbound queue) and to rebuild the server on an empty store, verified by replay. AR defines the op log per account only, so `global.db` and `queue.db` need their own op logs.
- **Retention tension:** AR keeps op log 7 days, changelog and tombstones 30 days [AR §3.10]. PRD: change log and deletion records 30 days (NFR-23), IMAP incremental resync window 30 days (FR-53). "Replay onto an empty store" (NFR-15) implies snapshot plus log tail, or full log; the architecture must state which.

### 3.4 Membership and mail model [AR §3.4, ADR 8, 9]

- Messages are immutable; one message, many mailbox memberships; every membership has its own UID (`membership(mailbox_id, uid, message_id, modseq)`, primary key `(mailbox_id, uid)`); keywords belong to the message. JMAP `maxMailboxesPerEmail = null`.
- UIDVALIDITY per mailbox, stable forever; sequence numbers in session memory; COPY adds a membership with shared flags, MOVE changes it, EXPUNGE removes one. PRD adds: `\Deleted` is per membership; expunging the last membership outside Trash moves the message to Trash, expunging from Trash destroys it [PRD FR-54].
- Threads assigned at insert by references plus normalised subject, never merged [AR §3.4; PRD Glossary "Conversation"].
- RFC 9979 keyword and attribute names [PRD FR-55]; `\All` virtual mailbox undecided [PRD §13 Q4]. Account DB also holds denormalised message fields (spam score and explanation, auth results, verified unsubscribe target), FTS5, DAV objects incl. the "Collected recipients" book, Sieve scripts, Bayes tokens, correspondents.

### 3.5 Blob layout [AR §3.3, ADR 4]

- Blob id = HMAC-SHA-256(account blob key, plaintext), sharded by prefix, so a file name never confirms content [PRD FR-60 "stored identifiers do not reveal whether a given content exists"].
- Format: header `fmt=1, alg=AES-256-GCM, kid, base nonce`, then 64 KiB chunks each sealed with a derived nonce and its index as AAD (streaming, random access for IMAP partial FETCH). Optional zstd before encryption, decided in a spike.
- Write path: spool, encrypt into `blobs/` (tmp + fsync + rename), fsync directory, then commit rows. Crash leaves an orphan blob, never a dangling row. `250` only after every recipient's commit is durable [PRD FR-24, NFR-12].
- No cross-recipient dedupe (each account's key differs). Deferred deletion: GC unlinks after 24 h grace.

### 3.6 Encryption envelope [AR §3.10, ADR 26]

- **KEK (master key):** 256-bit, systemd `LoadCredentialEncrypted`, TPM2-bound when present.
- **Per-account DEK:** random 256-bit, wrapped (AES-256-KW or GCM), stored in the `global.db` keyring with `kid`, algorithm, date. Derived subkeys for blobs, blob-id HMAC, backups and (if S2 confirms) the account DB page cipher.
- **Secrets under the KEK:** DKIM keys, TOTP seeds, ACME keys, bounce-token and session-signing keys, webhook secrets.
- **Item header:** every encrypted item carries `fmt`, `alg`, `kid`, nonce; password hashes are PHC strings. Background jobs: KEK rotation (re-wrap), DEK rotation and algorithm migration (re-encrypt blobs, throttled), rehash-on-login.
- **Live DB:** page-level cipher via SQLite3 Multiple Ciphers if S2 confirms, else full-disk encryption. **[PRD WINS]** FR-60 requires metadata and the search index encrypted per account; FDE fallback is an explicit author decision, not the architect's default [PRD FR-60, §12, PA conflicts]. PA adds the criterion "without an external cryptographic library". Inference (not in sources): a SQLite3MC page cipher brings its own C cipher code, which sits awkwardly with ADR 24 and NFR-18 "one cryptographic provider serves the whole binary"; the spike should state whether that counts.
- **Crypto-shredding:** deleting an account destroys its DEK. **[PRD WINS]** FR-61 adds a 7-day grace period (account closed at once, refuses inbound with a permanent answer, deletion cancellable), then destruction; the Admin console states when deletion completes in backups.
- **Recovery bundle:** AR has setup require confirmation that the bundle is stored. **[PRD WINS]** FR-3 requires setup to decrypt a test object with the bundle the operator provides back; rotation incomplete until a new bundle is verified; TPM binding is `MVP-A+`.

### 3.7 Global and queue stores [AR §3.5, ADR 30]

- `global.db` holds principals of two kinds (`mailbox`, `sender`), typed credentials, WebAuthn and encrypted TOTP material, sessions, keyring, settings, ACME material, audit log, spam global state.
- `queue.db`: DSN parameters, per-recipient status, `next_attempt`, `hold_until`, `identity_id`, TLS requirement (`none` to `requiretls`) and per-attempt TLS outcome, relayed auth results, DKIM2 hop chain, delivery events, suppression lists, bounce key ring. Undo and scheduled send are `hold_until` entries [AR §4.5; PRD FR-45].
- Data lifecycle registry in `store`: every table and file kind declares personal-data category, retention and deletion hook; CI fails on an unregistered table [AR §3.10, ADR 27; PRD NFR-23].
- **[PRD WINS] audit log:** NFR-25 requires an append-only, hash-chained audit log with signed checkpoints sent off-host; AR only places "audit" in `global.db`.

## 4. Protocol front-ends and shared services

- **Front-ends reach the store through typed domain services, never SQL** [AR §1.4]. Search goes through `query` AST to `search` (SQL + FTS5); one AST serves IMAP SEARCH and JMAP filters; Gmail operators are parsed in the webmail into JMAP filters, with a private `filename` filter and `list:` mapped to the `header` filter [AR §3.7, ADR 12]. PRD FR-80 lists a wider operator set (`deliveredto:`, `rfc822msgid:`, `header:`, `size:`...).
- **Learning as a store concern:** an op with `origin = User` that adds or removes a Junk-role membership is a training and metric event, whatever the protocol [AR §5.2]. **[PRD WINS]** keyword-only `$Junk`/`$NotJunk` changes are recorded but do not train until interop shows which clients set them automatically; each training event records the client identification [PRD FR-31, §13 Q5].
- **Auth service** [AR §6.5, ADR 15]: typed credentials (password, legacy hash, scoped app password, TOTP, passkey, identity credential), argon2id at OWASP baseline under a semaphore, dummy-hash for unknown users, account password refused on IMAP/SMTP/DAV once 2FA is on. PRD changes: App passwords on a fast keyed hash with 128-bit entropy [FR-19]; passkeys `MVP-A+` [FR-18]; 2FA offered, not default for Users, mandatory for Administrators [FR-18]; Administrator accounts barred from IMAP/SMTP/DAV/JMAP [FR-11]; scoped admin API tokens [FR-23].
- **Rate limiter:** one limiter for every protocol, keyed by account and IP prefix [AR §1.4]. PRD: account-keyed limits spare sources with a recent successful sign-in, unknown-account timing indistinguishable [FR-20]; outbound limits count recipients per account, per identity and server-wide, with warm-up cap and submission suspension [FR-39, FR-48], wider than AR's identity-only limits.
- **Outbound fetcher (`fetch`)** [AR §2.2, ADR 31]: the only client for externally supplied URLs (MTA-STS policy, one-click unsubscribe, image proxy). **[PRD WINS]** NFR-19 makes it stricter: resolve and pin the address, refuse loopback, private, link-local, unique-local, IPv4-mapped, NAT64 and metadata ranges on every redirect, and route webhooks through it (private targets only if explicitly listed and audited). The image proxy moves from phase 3 to MVP-B [PRD FR-84].
- **DNS resolver:** `hickory-resolver` with `dnssec-aws-lc-rs`, TLSA lookups, capped cache; `domain` (NLnet Labs) as fallback [AR §12.1, CR §1]. PRD FR-7: validating resolver built in or local to the host and checked by Preflight; no validation means DANE disabled with a warning; a blocklist answer outside documented codes counts as "unavailable" and alerts.
- **Inbound pipeline** [AR §4.1]: connection checks, STARTTLS buffer discard, SPF at MAIL, RCPT resolution (exact > alias > plus > masked alias > catch-all; bounce tokens to the bounce handler), strict DATA/BDAT framing, encrypted spool, DKIM/ARC/DMARC, cycle-safe MIME (depth 32, 1000 parts), content layers, global reject, then per recipient Bayes + relationship + Sieve, durable commit, `250`. PRD qualifications: DMARC `reject` exceptions for trusted ARC and List-Id DKIM [FR-26]; greylisting only for connections already suspicious **[PRD WINS]** [FR-30]; Sieve `reject` refuses at SMTP time only for single-recipient transactions [FR-29]; Trusted relay data and reverse-proxy client addresses accepted only from configured hosts [FR-8, FR-24, FR-35].
- **Shadow mode:** **[PRD WINS]** classify without delivering and keep an encrypted sample (up to 5,000 messages) for labeling, deleted when Shadow mode ends (AR delivered to a test mailbox) [PRD FR-35].
- **Outbound** [AR §4.2]: timer heap on `next_attempt`, bounded workers globally and per destination, connection reuse; DANE > MTA-STS enforce > opportunistic; PQ X25519MLKEM768 with one classical retry, never plaintext when policy requires TLS (PRD: remembered 7 days per destination [FR-41]); retries 5 min, 15 min, 30 min, 1 h, then 2 h, expiry 5 days. Signed return path `b+<token>@domain` [AR §4.4, PRD FR-49]. Local notifications to a Mailbox bypass the outbound queue [PRD FR-90].
- **HTTP hosts** [AR §6.5, ADR 16]: web host (portal, JMAP, DAV, autoconfig, unsubscribe endpoint), cookieless content host (`content.<mail-host>` default; separate registrable domain optional) with short-lived signed URLs, admin on loopback. PRD keeps it; content origin needed from MVP-A because the Admin console, portal and Shadow labeling render messages [PRD FR-67]; every admin request authenticated even from loopback [FR-69]; reverse proxy mode with trusted proxies [FR-8].

## 5. ADRs [AR §10] and PRD status

| # | Decision (one line) | PRD status |
|---|---|---|
| 1 | One process, one Tokio runtime, task per connection, no N workers | Kept [PA Comparison; NFR-14] |
| 2 | Sandboxed same-binary helper for decoders and local model; pure-classifier AI boundary | Kept [FR-37 P4]; attachment indexing moved to `Later` [FR-97] |
| 3 | SQLite WAL (bundled rusqlite), one DB per account + global + queue, confirmed by S1 | Open; PRD neutral on engine but fixes S1 targets [PA Targets; NFR-1, 2, 6, 11, 12, 15; FR-60] |
| 4 | Immutable per-account encrypted blobs, keyed HMAC ids, deferred deletion | Kept [FR-60] |
| 5 | FTS5 in the account DB, same transaction | Open via S1; index must be encrypted per account [FR-60, FR-62] |
| 6 | One `seq` per account for JMAP, IMAP, DAV, EAS | Kept [FR-53 30-day resync] |
| 7 | Deterministic versioned op log in the write transaction | Kept and widened to server-wide state [NFR-15] |
| 8 | Multi-mailbox membership, UID per membership, Gmail IMAP semantics, RFC 9979 names | Kept and specified [FR-54, FR-55]; `\All` open [§13 Q4] |
| 9 | Threads assigned at insert, never merged | Kept [Glossary] |
| 10 | Explainable layers, relationship/lookalike layer, per-mailbox Bayes, op-log learning | Kept with changes: greylisting narrowed [FR-30]; server-wide prior on for all install types, 2-account agreement on Organization [FR-31]; shared fuzzy-hash services allowed (digest only) [FR-36] |
| 11 | SMTP-time reject on global high-confidence signals only | Kept [FR-27]; plus single-recipient Sieve reject [FR-29] and a searchable rejection log |
| 12 | Gmail operators parsed client-side to JMAP filters, private `filename` filter | Kept [FR-80], operator list widened |
| 13 | Undo and scheduled send as `hold_until` queue entries, DKIM at release | Kept [FR-45] |
| 14 | Signed `b+<token>` return path for bounce attribution | Kept [FR-49, FR-50] |
| 15 | One auth service, typed credentials, one limiter, TOTP + passkeys + app passwords in MVP-A | Changed: passkeys `MVP-A+`, 2FA not default for Users, App passwords on a fast keyed hash, limiter spares known devices [FR-18, FR-19, FR-20] |
| 16 | Web host, cookieless content host with signed URLs, admin on localhost | Kept [FR-67, FR-69]; subdomain default by brief decision [BA Security baseline]; reverse proxy mode added [FR-8] |
| 17 | Svelte 5 + Vite SPAs embedded, CSP nonce | Not addressed by PRD; constrained by NFR-8 (80 MB), NFR-27 (WCAG 2.2 AA), NFR-28, NFR-29 (EN/FR) |
| 18 | Vendor Lorica pieces with provenance, ported to aws-lc-rs | Kept [BA Reused from Lorica] |
| 19 | Minimal TOML bootstrap, rest in `global.db`, TOML export/import | Kept [FR-88, CR-4 `MVP-A+`] |
| 20 | Built-in directory behind a trait for LDAP/OIDC | Kept [FR-94 P4] |
| 21 | Restart-based upgrades, pre-migration snapshots, forward-only | Changed: drain rules and interruption under 5 s [FR-87]; `MVP-A+` previous minor must still run on the migrated store, which forbids purely forward-only schema steps within a minor |
| 22 | DANE with ACME: reuse MX key, pre-publish TLSA | Kept as `MVP-A+` bullet [FR-6] |
| 23 | MVP-A (cutover) before MVP-B (webmail) | Kept and refined: MVP-A split into `MVP-A` cutover gate and `MVP-A+` public-release gate [PRD §10.1, PA Two gates] |
| 24 | rustls + aws-lc-rs whole binary, X25519MLKEM768 default, classical retry, ring banned | Kept [NFR-18, FR-41] |
| 25 | In-tree forks, pinned fork-ready deps, imap-codec upstream with 6-week fork box | Kept [NFR-32] |
| 26 | Envelope encryption, per-account DEK under systemd-credential KEK; live DB cipher if S2 else FDE | Changed: metadata and index encryption required, fallback is author decision [FR-60]; recovery bundle proof [FR-3]; deletion grace [FR-61]; TPM `MVP-A+` |
| 27 | Data inventory registry with retention and deletion hooks, CI-enforced | Kept [NFR-23], different defaults (delivery history 30 days configurable to 90 [FR-51]) |
| 28 | CRLF-only DATA end, bare LF/CR rejected, STARTTLS discard, no PREAUTH | Kept [FR-25], extended to 143 |
| 29 | DMARC RFC 9989, ARC weak verify and seal on forwards, SRS mandatory | Kept; ARC seal `MVP-A+` [FR-16]; ARC counted only for listed forwarders [FR-26] |
| 30 | Queue metadata (TLS requirement and outcome, DSN, auth results, hop chain) from day one | Kept [FR-41] |
| 31 | One SSRF-safe fetcher; unsubscribe POST server-side | Kept and hardened [NFR-19]; image proxy MVP-B [FR-84]; webhooks included |
| 32 | CRA-shaped release pipeline from first public release | Kept [NFR-32, NFR-33]; `.deb` with SBOM at MVP-A, `.rpm` and repositories `MVP-A+` [FR-86] |

## 6. Candidate stack

**Language and toolchain.** Rust, workspace pinned by `rust-toolchain.toml` to 1.100.1 (same pin as Lorica). `mail-parser` 1.0.4 needs MSRV 1.98, edition 2024 [CR §1]. Release profile `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"`, overflow checks on parser crates [AR §1.2, §1.5]. aws-lc-sys needs CMake and a C toolchain in the Docker build image [AR §7.3]. Linux x86_64 only, aarch64 after MVP-B [PRD NFR-30].

**Key crates** (versions as reported on 2026-12-06 [CR]):

| Area | Crate and version | Role |
|---|---|---|
| TLS | `rustls` 0.23.48, `aws-lc-rs` 1.19.0 | one provider, PQ default; `ring` 0.17.14 banned |
| ACME | `instant-acme` 0.8.6 (aws-lc feature) + vendored `lorica-acme` | certificates |
| DNS | `hickory-resolver` 0.26.4 (`dnssec-aws-lc-rs`); fallback `domain` 0.13.1 | DNSSEC, TLSA |
| MIME | `mail-parser` 1.0.4, `mail-builder` 2.0.1 (exact pins) | parse/build |
| Mail auth | `mail-auth` 0.17.0 (`default-features = false`); reports fork from 0.13.3 | DKIM, SPF, DMARC, ARC |
| SMTP | fork of `smtp-proto` 0.2.5; `mail-send` 0.7.0 as reading only | protocol codec |
| IMAP | `imap-codec` 2.0.0-alpha.10 / `imap-types` 2.0.0-alpha.8; `imap-next` 0.3.4 optional | codec |
| iCal/vCard | fork of `calcard` 0.3.14 + `jmap-tools` 0.1.8; `quick-xml` | DAV |
| Storage | bundled `rusqlite` 0.43.0 + FTS5 (AR) versus `redb` 5.0.1 + `tantivy` 0.27.0 (CR) | decided by S1; `fjall` 3.1.13 alternative, `turso_core` 0.8.4 watch |
| HTTP | `hyper` 1.13.0, `axum` 0.8.9 | web stack |
| Sanitising | `ammonia` 4.2.6, `lol_html` 3.0.3, `html2text` 0.17.4, `css-inline` 0.25.0, `encoding_rs` 0.8.44; `cssparser` 0.38.0 (MPL) optional | hostile HTML |
| Antispam | `tlsh2` 1.1.0, `psl` 2.1.273, `imagesize` 0.15.0, `infer` 0.22.0, `linkify`, `url`, `idna`, `whichlang` | signals; Bayes built in-house |
| Auth | `argon2`, `sha-crypt`, `bcrypt` (RustCrypto); `rsasl` 2.3.1 or own SASL; `webauthn-rs` (license unverified) | credentials |
| Caches, limits | `moka` 0.12.16, `governor` 0.10.4, `arc-swap` | |
| Sieve regex | `regex` (linear time) | |
| Later | `image` 0.25.10, `tract-onnx` 0.23.11, `pdf-extract` 0.12.1 (sandbox only); `openraft` 0.10.2 (HA); `dns-update` 0.6.5 (DNS provider APIs, optional) | |
| Dev only | `jmap-client` 0.4.5, `libdav` 0.11.2, `async-imap` 0.12.0, `io-managesieve` 0.6.0, `mailcrab` | conformance |

Rejected: `ort` (needs ONNX Runtime C++ library), `sled`, `heed`, `rocksdb`, `sieve-rs` (AGPL), every AGPL Stalwart crate, single-author 2026 kits (`mailrs-*`, MarkAtwood `jmap-*`/`pkix-*`) as dependencies [CR §6, §7, headline 4].

**Frontend** [AR §6.1, §6.6, ADR 17]: Svelte 5 + Vite SPAs in TypeScript, one pnpm workspace with a shared `ui` package and three apps: account portal (MVP-A), admin console (MVP-A), webmail (MVP-B, absorbs the portal pages). Built from `build.rs` with `SKIP_FRONTEND_BUILD`, embedded with `rust-embed` (Lorica `lorica-dashboard` pattern). Hashed Vite filenames, Brotli and gzip precompressed, `Cache-Control: immutable`, per-request CSP nonce. Message frame: sandboxed iframe without `allow-scripts`, separate CSP. pdf.js previews in a sandboxed frame (PRD moves PDF preview to P3 [FR-79]).

**Packaging and systemd** [AR §7.5]: Lorica's `dist/` scripts, `.deb`/`.rpm`, APT/DNF repositories on GitHub Pages, gated `tag-release.yml`. Unit from `lorica.service` hardening plus `Type=notify`, `LoadCredentialEncrypted` master key, mail ports, `MemoryMax=`. Pipeline: CycloneDX SBOM, `cargo-auditable`, attestations, Scorecard, `cargo deny` (AGPL/GPL, unknown git and `ring` denied), `cargo audit`, `--locked`. PRD: `.deb` with SBOM at MVP-A; `.rpm` and signed repositories (Debian 12/13, Ubuntu 24.04, RHEL 9/10) `MVP-A+` [FR-86]; `sendmail`-compatible injection `MVP-A+` [FR-57], absent from AR.

## 7. Spike plan [AR §11]

| Spike | Decides | Cost | Exit rule |
|---|---|---|---|
| S1 storage bake-off | ADR 3 and 5: SQLite + FTS5 versus redb + tantivy behind one store API slice (deliver, set keywords, move, query, `changes`, FTS) | 2 to 2.5 weeks, M0 | SQLite stays unless it misses the memory budget or the p99 targets while redb + tantivy meets them; pure-Rust preference alone does not flip it. If flipped, tantivy becomes an op-log consumer with a watermark and M1 grows 6 to 8 weeks [AR §3.1] |
| S2 SQLite page encryption | ADR 26 live-DB part: `libsqlite3-sys` with SQLite3 Multiple Ciphers in the Docker image, overhead, license | 2 to 3 days | Confirmed or FDE. **[PRD WINS]** a negative result escalates to the author [FR-60] |
| S3 aws-lc-rs build and PQ interop | ADR 24: build friction, binary size, PQ ClientHello against major MX and Postfix versions, classical retry | 2 to 3 days | Handshake matrix green with retry |
| S4 idle memory skeleton | budget and allocator: all listeners, 150 TLS sessions, 50 accounts | 3 days | Under 256 MB, allocator chosen |
| S5 IMAP interop | ADR 8 and the imap part of ADR 25: minimal IMAP over the S1 store with Thunderbird, iOS Mail, Gmail app for a week; imaptest; first upstream PR | 2 weeks | Shared-flags COPY semantics accepted by clients |
| S6 `mail-auth` and `mail-parser` checks | DMARC layer scope, MIME guard: RFC 9989 vectors, cyclic `message/rfc822` | hours to 1 day | Own DMARC policy layer needed or not |

**[PRD WINS] S1 targets** [PA Targets]: anonymous memory (NFR-1; NFR-2 under import, burst and sign-in flood); p99 latency warm **and cold** (after 1 h idle) **with metadata and index encryption on** (NFR-6: IMAP resync 50 ms, IMAP SEARCH 200/500 ms, webmail query 100/500 ms; AR had 100 ms `Email/query`, 50 ms CHANGEDSINCE, warm only); 1,000 kills incl. disk-full (NFR-11); power loss (NFR-12); log replay onto an empty store (NFR-15); FR-60 without an external crypto library; query-layer code size. S1 and S2 are coupled: S1 runs with the S2 cipher on.

AR risks 7 to 16 carry smaller checks: imap-codec 6-week box, calcard trimming, port 25/PTR check before M5, XSS/CSS corpus at M13 start, master-key loss drill, EAS IP review, Pigeonhole and `webauthn-rs` licenses in M0.

## 8. Milestones and PRD gates

AR milestones in owner-weeks [AR §9.3]: M0 foundations, forks, supply chain, spikes (6-8); M1 store core incl. keyring, encrypted blobs, lifecycle, backup (10-14); M2 directory, auth, inbound SMTP (6-8); M3 TLS/ACME ported, setup, DNS, autoconfig (4-5); M4a imap-codec upstream (3-5); M4 IMAP server (12-16); M5 submission, queue, outbound, identities (8-10); M6 antispam (8-10); M7 Sieve (6-8); M8 CalDAV/CardDAV (8-10); M9 admin console + account portal (6-9); M10 Modoboa importer (4-5); M11 hardening, release pipeline, cutover (4-6). MVP-A 85-114. M12 JMAP (8-10), M13 webmail core (14-18), M14 webmail table stakes (4-6): MVP-B 26-34. Critical path M0, M1, M2, M4a, M4, M6, M10, M11.

| AR milestone | PRD gate mapping |
|---|---|
| M0, M1 | `MVP-A` (FR-60 to FR-66, NFR-11, NFR-12, NFR-15) |
| M2 | `MVP-A`; masked aliases part is `MVP-A+` [FR-14] |
| M3 | `MVP-A` for certificates, setup, DNS, preflight [FR-1 to FR-7]; autoconfig, SRV, mobileconfig, Autodiscover are `MVP-A+` [FR-56]; TPM binding `MVP-A+` [FR-3]; DANE rollover `MVP-A+` [FR-6] |
| M4a, M4 | `MVP-A` [FR-53 to FR-55] |
| M5 | `MVP-A` [FR-38 to FR-43, FR-47 to FR-52, incl. List identities]; ARC seal, TLS-RPT and DMARC aggregate sending `MVP-A+` [FR-16, FR-44] (AR had TLS-RPT in M5 and DMARC reports in phase 4) |
| M6 | `MVP-A` [FR-30 to FR-36]; Prometheus spam metric `MVP-A+` |
| M7 | `MVP-A` [FR-29]; rule editor `MVP-A+` |
| M8 | `MVP-A` [FR-58, FR-59]; AR's "DAV after cutover" lever rejected by the author, kept as pace lever only [BA Rejected alternatives, PRD §10.2] |
| M9 | `MVP-A` admin and portal core [FR-68, FR-69, FR-71]; passkeys, masked aliases, profile, delivery history, TOML, WCAG/French `MVP-A+` |
| M10 | `MVP-A` [FR-72 to FR-77] |
| M11 | `MVP-A` cutover; public-release items (repos, `.rpm`, NFR-13 soak, NFR-5 scale test, rest of NFR-17 fuzzing) `MVP-A+` |
| M12 to M14 | `MVP-B` [FR-45, FR-78 to FR-85]; image proxy added [FR-84] |

**[PRD WINS] effort and checkpoints:** the plan uses the Lorica-calibrated estimate (4 to 7 months active work to cutover, 1.5 to 2 more for the webmail), not AR's 85-114 owner-weeks [BA Delivery estimate]. Checkpoint 1 at 8 weeks of active work: inbound SMTP stores mail durably and Thunderbird reads it over IMAP. Checkpoint 2 at 16 weeks: Shadow mode on live traffic and a dry-run import complete [PRD §12]. AR's sequential critical path (M4 alone is 12-16 weeks, M6 and M10 come late) cannot meet either checkpoint; the architecture needs vertical slices (thin store + SMTP inbound + minimal IMAP by week 8; spam layers + shadow mode + directory/mail importer by week 16). Pace lever: CalDAV/CardDAV and List identities leave MVP-A [PRD §10.2].

## 9. Open UNVERIFIED items that bind architecture

- **SQLite page encryption route** via `libsqlite3-sys` without OpenSSL, its cost on cold queries, and its fit with the one-provider rule (S2) [AR §12.2; PRD FR-60].
- **Idle RSS of redb + tantivy** for 50 mailboxes never measured; the AR budget is an estimate too [CR Not verified; AR §1.5].
- **`mail-auth` 0.17 RFC 9989 support** (tree walk, `np`); if absent, own policy layer in M2 [AR §12.2].
- **`mail-parser` 1.0.4 on the CVE-2026-26312 cyclic shape**; guard applies regardless [AR §12.2].
- **`mail-auth` 0.13.3 report module conformance to RFC 9990** aggregate format, needed for FR-44 and not sized [PA conflicts].
- **rustls control over key-share order** for the SMTP client, aws-lc-sys build friction (S3) [AR §12.2].
- **`webauthn-rs` license and maintenance** (passkeys, `MVP-A+`) and **Pigeonhole test-suite license** (Sieve conformance) [AR §12.2; CR §5].
- **`imap-codec` 2.0 maturity**: CONDSTORE/QRESYNC "Unfinished", IMAP4rev2 absent (#702), single maintainer [CR §2].
- **Gmail app behavior:** whether it reads autoconfig, SRV or Autodiscover; what "Report spam" does on IMAP; which mailbox it treats as All Mail; EAS 16.1 support [AR §12.2; PRD §13 Q2 to Q4, Q8]. Q2 decides whether the phone can train the filter; Q4 decides the `\All` virtual mailbox.
- **Client junk keywords:** which clients set `$Junk`/`$NotJunk` automatically [PRD §13 Q5].
- **Modoboa password schemes and export format** (M10); exact Sieve extension list [AR §12.2; PRD §13 Q1, FR-29].
- **DNSBL, URIBL, hash-list and Pyzor-style service terms** and what each query discloses; defaults depend on them [AR §12.2; CR Not verified; PRD FR-36].
- **Gmail 5.7.26/5.7.27 meanings** for the provider-code decoder (M5) [AR §4.2].
- **Rspamd `contrib/` per-file licenses** and **KumoMTA contribution terms** before porting code [CR Not verified].
- Lower stakes: Lorica ring-to-aws-lc port size ("about a dozen" call sites) [AR §7.3]; EAS patents gate P2 [PRD §13 Q7]; CRA treatment [PRD §13 Q9].
