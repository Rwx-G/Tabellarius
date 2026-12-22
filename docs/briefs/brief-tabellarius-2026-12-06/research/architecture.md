---
title: "Tabellarius - implementation proposal (pre-PRD architecture sketch)"
created: 2026-12-06
updated: 2026-12-06
revision: 2 (after crates, Gmail and security research)
author: Romain G.
status: proposal for owner review
inputs: brief.md, addendum.md, .memlog.md (2026-12-06), Lorica workspace at 1.11.0, research/crates.md, research/gmail.md, research/security.md
---

# Tabellarius - how to build it

This is a proposal to react to, not the architecture document. It picks a recommendation everywhere a choice exists and says what each choice gives up. Revision 2 folds in the three research reports (crates, Gmail, security) and settles the conflicts between them and revision 1. What is still open is listed in [section 12](#12-what-research-settled-and-what-stays-open).

Reading guide: section 0 is the design in one page, section 0.1 the changes since revision 1, sections 1 to 8 the design, section 9 the delivery plan, section 10 the ADR list, section 11 risks and spikes, section 12 research resolutions and open owner decisions.

---

## 0. The design in one page

- **One process, one Tokio runtime, many tasks.** Every protocol (SMTP in, submission, IMAP, JMAP, CalDAV/CardDAV, webmail, admin) is a listener inside the same process, using the same in-process services. No Lorica-style N identical workers: Tabellarius is stateful with single-writer embedded storage. Lorica's process primitives are reused for a sandboxed helper process that runs risky or heavy analysis (attachment extraction, image decoding, later the local AI classifier).
- **Storage: SQLite (WAL) per account plus a global and a queue database, with immutable encrypted message blobs on disk.** Kept against the crates report's redb + tantivy recommendation, on the merits argued in section 3.1, behind a spike gate with a written decision rule.
- **Encryption at rest is envelope encryption with a server-readable store:** per-account data keys wrapped by a master key held by systemd credentials. It keeps search, spam learning, Sieve and webmail working, and it lets an account be crypto-shredded, including inside backups. Every encrypted item and hash carries algorithm, version and key id.
- **One monotonic change sequence per account** drives JMAP states, IMAP MODSEQ, WebDAV sync tokens, later EAS SyncKeys, the spam learner, the search indexer (if it ever leaves SQLite) and later replication. Every write is a deterministic, versioned operation appended to the account's op log in the same transaction.
- **One crypto provider for the whole binary: rustls + aws-lc-rs**, with hybrid X25519MLKEM768 on by default. `ring` is banned with `cargo deny`. The vendored Lorica TLS and ACME code is ported from ring to aws-lc-rs (about a dozen call sites, mostly API-compatible).
- **Mail flow:** strict SMTP input handling (CRLF-only end of data, no bare LF/CR, STARTTLS buffer discard). Connection, envelope, authentication (DMARC per RFC 9989) and content layers run, then SMTP-time rejection on global high-confidence verdicts only, per-recipient Bayes, relationship signals and Sieve, and a durable commit before `250`. Outbound mail goes through one persistent queue (undo send and scheduled send are entries with `hold_until`). It does DKIM signing, MTA-STS and DANE, SRS + ARC sealing on forwards, signed per-message return paths for bounce attribution, list-type identities with RFC 8058 unsubscribe, and a per-recipient delivery history that decodes provider codes.
- **Learning is a store concern:** a user-originated op that moves a message into or out of the Junk role (IMAP, JMAP, later EAS) is both a training event and a metric event.
- **One auth service** with typed credentials (password, legacy hash, scoped app password, TOTP, passkey, identity credential), one cross-protocol rate limiter, and the rule "2FA on means app passwords only on IMAP, SMTP and DAV". All of it is in MVP-A, because the Gmail Android app adds a self-hosted account as plain IMAP.
- **Frontends:** Svelte 5 + Vite SPAs (webmail, admin and account self-service), embedded in the binary as Lorica's dashboard is. Untrusted message content is served from a **separate origin** (`content.<webmail-host>` by default) through short-lived signed URLs.
- **Forks we own** (in-tree under `third_party/`, provenance recorded): `smtp-proto` 0.2.5, `calcard` 0.3.14, `jmap-tools` 0.1.8, and the `report` module of `mail-auth` 0.13.3. `mail-parser`, `mail-builder` and `mail-auth` stay dependencies, exactly pinned, mirrored and fork-ready. `imap-codec` 2.0 alpha is a dependency; we finish CONDSTORE/QRESYNC and IMAP4rev2 upstream, with a time-boxed fork fallback.
- **Release:** two releases. MVP-A (server and cutover) comes before MVP-B (JMAP and webmail). The honest effort is now about 85-114 owner-weeks to MVP-A and 26-34 more to MVP-B (section 9).

### 0.1 What changed since revision 1

| Area | Revision 1 | Revision 2 | Driver |
|---|---|---|---|
| Storage engine | SQLite + FTS5, decided | SQLite + FTS5 kept, now behind an explicit bake-off spike against redb + tantivy with a decision rule | crates report recommends redb + tantivy |
| Crypto provider | pending | aws-lc-rs for the whole binary, ring banned; vendored Lorica code ported | security (PQ default), crates (`mail-auth` default) |
| Third-party code | "verify licenses" | four in-tree forks, three pinned fork-ready deps, imap-codec upstream work | Stalwart relicensing of 2026-10-26 |
| Encryption at rest | pending | envelope encryption, per-account keys, crypto agility, encrypted backups, crypto-shredding | security |
| Blob dedupe | hardlinks across recipients | dropped: each account's blobs are encrypted under its own key | consequence of the above |
| Auth | scoped credentials, TOTP for admin | TOTP + passkeys + scoped app passwords in MVP-A, one rate limiter, argon2 concurrency cap, self-service portal | security, Gmail (Gmail app is plain IMAP) |
| Webmail origin | single origin, sandboxed iframe | separate content origin with signed URLs, in DNS/ACME from M3 | security |
| SMTP input | parser limits | smuggling defenses, STARTTLS buffer discard, implicit TLS preferred, no PREAUTH | security |
| DMARC/ARC | DMARC, ARC verify + seal | DMARC per RFC 9989 (own policy layer if `mail-auth` lags); ARC is a weak verify signal and is sealed on forwards only | security, Gmail |
| MIME traversal | depth limits | cycle-safe traversal (CVE-2026-26312: cyclic structure produced by `mail-parser`, Stalwart looped) | security + OSV check |
| Queue | basic fields | metadata ready for REQUIRETLS, DSN parameters, DKIM2 hop chain, TLS outcome | security |
| Gmail MVP-B scope | threads, operators, undo send | plus scheduled send, core shortcuts, server-side one-click unsubscribe, table stakes (signatures, send-as, vacation, autocomplete, drafts, image blocking) | Gmail report |
| Keywords | ad hoc | RFC 9979 names (`$canunsubscribe`, `$unsubscribed`, `$muted`, `$maskedemail`, `$hasattachment`...) and `Snoozed`/`Scheduled` attributes | Gmail report |
| Identities | transactional only | adds "list" type with List-Unsubscribe(-Post), suppression, provider-code decoding | Gmail report |
| AI | classifier slot | pure classifier, no tools, no network, score only, hidden text stripped | security |
| Release pipeline | Lorica's | plus CycloneDX SBOM, cargo-auditable, attestations, Scorecard, private reporting, stated support period (CRA-shaped) | security |
| Effort | 65-90 weeks to MVP-A, mislabelled as "9-12 months" | 85-114 owner-weeks to MVP-A, about 2 to 2.5 years full time; revision 1's calendar conversion was wrong | all three + correction |

---

## 1. Process model

### 1.1 Shape

```
                         systemd (Type=notify, hardened unit, CAP_NET_BIND_SERVICE,
                                  LoadCredentialEncrypted=master.key)
                                              |
                                  tabellarius serve (one process, never root)
  +------------------------------------------------------------------------------------+
  |  Tokio multi-thread runtime (worker threads = min(cores, 4) by default)             |
  |                                                                                    |
  |  Listeners (one acceptor task each, one task per connection)                       |
  |   :25 SMTP  :465 (implicit TLS) / :587 submission  :993 (implicit) / :143 IMAP     |
  |   :80/:443 HTTP (webmail host + content host)   :admin (127.0.0.1 by default)      |
  |   (phase 2: :4190 ManageSieve, :995/:110 POP3, EAS over :443)                      |
  |                                                                                    |
  |  Protocol front-ends  smtp | imap | jmap | dav | webmail | admin                   |
  |            \_____________________|____________________/                            |
  |                                  v                                                 |
  |  Domain services (in-process, Arc-shared)                                          |
  |   Directory  Auth(+RateLimiter)  MailStore(AccountManager)  BlobStore  Keyring      |
  |   Queue  Spam  Sieve  Identity  Search  EventBus  Tls(CertResolver)  Acme          |
  |   DnsCheck  Fetch(SSRF-safe HTTP client)  Metrics                                  |
  |                                  |                                                 |
  |  Background: queue scheduler + delivery workers, spam learner (op-log consumer),  |
  |   blob GC, change-log compaction, retention sweeper, re-encryption/rehash jobs,    |
  |   ACME renewal, DNS health checks, account DB idle closer, backups, TLS-RPT sender |
  |                                                                                    |
  |  Blocking pool (bounded): SQLite calls, fsync, blob I/O, argon2 (own semaphore)    |
  +------------------------------------------------------------------------------------+
         |  socketpair, length-prefixed frames (phase 2+)
  tabellarius sandbox --role <role> (fork+exec of the same binary, seccomp, no network,
         rlimits): attachment text extraction, image decoding, later the local classifier
```

### 1.2 Why not Lorica's worker model

Lorica forks N identical workers that share listening sockets (`SO_REUSEPORT`, FDs passed with `SCM_RIGHTS`), and a supervisor owns the SQLite config store. That works because a proxy worker is stateless on the data plane. Even so, Lorica's `docs/architecture/worker-shared-state.md` records about two weeks of dedicated work (an RPC layer in `lorica-command`, shared memory in `lorica-shmem`) to make rate limits, bans and breakers behave the same across workers.

For a mail server the store is the data plane. N workers would need concurrent writers on the same embedded databases. A cross-process bus would be needed for IDLE and push notifications. Per-account write serialisation would become a distributed problem, and the one cross-protocol rate limiter that the security baseline asks for would need shared memory. The isolation gain does not pay for that on a 2 GB VPS.

What protects the single process instead:

- **Memory safety and bounded parsers:** `#![forbid(unsafe_code)]` in every Tabellarius crate (reviewed exceptions only, listed, with `// SAFETY:` comments and Miri tests), `overflow-checks = true` in release for parser crates, and hard limits on every input: line length, literal size, MIME depth and part count, header count and size, message size, RRULE expansion count and window, and Sieve step count. There are complexity budgets for IMAP SEARCH, THREAD and LIST patterns (LIST wildcards matched without backtracking: Dovecot CVE-2026-33607), plus per-connection timeouts.
- **Cycle-safe traversal of parsed MIME** (section 4.1): CVE-2026-26312 came from a cyclic part structure produced by `mail-parser` that Stalwart then walked forever.
- **Panic containment:** `panic = "unwind"`, one task per connection, no lock held across parsing code, and a panic counter as a metric.
- **Resource fences:** per-IP and global connection caps, per-account session caps, a bounded blocking pool, a semaphore on argon2 (2 concurrent hashes by default, so a login flood costs at most about 40 MB transient), bounded queues between stages, and a byte budget for in-flight bodies (large bodies are spooled to disk).
- **Privilege design:** never root after start (systemd user and `CAP_NET_BIND_SERVICE`), no configuration option that executes anything as root (Stalwart CVE-2024-35179/35187), and the master key passed through systemd credentials, not readable from the data directory.
- **systemd hardening** copied from `dist/lorica.service` (`ProtectSystem=strict`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `ProtectProc=invisible`...), plus `MemoryMax=` as a backstop.

### 1.3 The sandbox helper (phase 2+, designed now)

PDF and Office text extraction, full image decoding and the optional local classifier run in a helper started as `tabellarius sandbox --role <role>` (fork+exec of the same binary). It talks over a socketpair with length-prefixed frames and runs under seccomp (no `socket`, no `open` after init), `RLIMIT_AS`, `RLIMIT_CPU` and `PR_SET_NO_NEW_PRIVS`. A crash or OOM kills the helper, and the core treats the analysis as "unknown". Its memory sits outside the core budget.

Reuse: `lorica-worker`'s socketpair, `fd_passing` and fork/exec code (depends only on `nix`, `socket2`, `thiserror`), and the framing idea from `lorica-command`. The MVP does not need the helper: image-spam heuristics use image headers only (`imagesize`, `infer`).

**AI boundary (decided now):** the helper's classifier role is a pure function. A message's visible text and structural features go in (hidden text stripped by the same sanitiser the webmail uses, and its presence reported as a separate signal), and a bounded score from a fixed label set comes out. The model has no tools, no network (enforced by seccomp, not configuration), no access to other mailboxes, and its output is never rendered as authoritative text. This is the prompt-injection lesson of EchoLeak and the Gemini summary attacks.

### 1.4 How the parts share or isolate state

| State | Owner | How others reach it |
|---|---|---|
| Directory (domains, accounts, aliases, masked aliases, identities) | `Directory` over `global.db` | Immutable in-memory snapshot (`ArcSwap`) rebuilt on every directory write; the RCPT path never touches disk |
| Credentials, sessions, rate-limit state | `Auth` | Every protocol calls one `authenticate(credential, protocol, peer)`; one limiter keyed by account, IP and /24 or /64 |
| Account mail, DAV objects, Sieve scripts, per-mailbox spam model | `AccountManager`: per open account one writer connection behind an async mutex plus a small read pool | Typed operations (`deliver`, `set_keywords`, `move`, `query`...), never SQL from front-ends; different accounts write in parallel |
| Data keys | `Keyring` (wrapped DEKs in `global.db`, master KEK in memory from systemd credentials) | `BlobStore` and backup code ask for an account's DEK; keys never logged (`NoDebug` wrapper from `lorica-tls`) |
| Blobs | `BlobStore` (encrypted files) | Written before the row that references them; streamed decryption on read |
| Outbound queue, delivery history, suppression lists | `Queue` over `queue.db` | Submission, Sieve redirect and forwards enqueue; scheduler and delivery workers own the rest |
| Change notifications | `EventBus` (per-account `tokio::sync::broadcast`) | IMAP IDLE, JMAP push, DAV, spam learner; published after commit |
| Spam global state (reputation, greylist, DNSBL cache) | `Spam` over `global.db` with in-memory LRU | Inbound pipeline reads; learner writes |
| TLS certificates | `CertResolver` (from `lorica-tls`), hot-swapped with `arc-swap` | Every TLS listener |

Account handles open lazily and close after 5 idle minutes. A mailbox with an IDLE session keeps only its read connection open.

### 1.5 Resource budget: 256 MB idle, 50 mailboxes, 2 GB VPS

Scenario: 50 accounts, 10k to 50k messages each, 150 long-lived connections (3 devices per mailbox), no local model. These are estimates; the bake-off spike and the memory spike replace them with measurements.

| Consumer | Idle estimate | Control |
|---|---|---|
| Binary code paged in (Rust, SQLite, aws-lc; embedded frontends stay on disk until served) | 18 to 30 MB | `lto = "fat"`, `codegen-units = 1`; aws-lc adds a few MB of code compared with ring |
| Tokio runtime, workers, idle blocking threads | 3 to 6 MB | Bounded blocking pool (16), thread idle timeout |
| `global.db` page cache | 8 MB | `PRAGMA cache_size` |
| `queue.db` page cache | 4 MB | Same |
| Open account DBs (only those with a live session), about 1 to 2 MB each | 10 to 25 MB for 10 to 15 active | Per-account cache capped at 1 MB, idle closer |
| 150 idle TLS connections | 8 to 15 MB | Buffers shrink to 4 KB when idle; IMAP UID vector only for the selected mailbox |
| Directory snapshot, keyring | under 1 MB | |
| DNS resolver cache (hickory, DNSSEC) | 2 to 6 MB | Capped entries |
| Spam: reputation/greylist LRU, compiled-in public suffix list (`psl`), DNSBL/URIBL cache, UTS #39 confusables table | 12 to 22 MB | Per-account Bayes tokens stay on disk; hot tokens cached |
| Allocator overhead | 15 to 30 MB | Allocator chosen by the memory spike |
| **Total idle** | **about 85 to 150 MB** | Headroom under 256 MB |
| *Transient peaks (not idle)* | argon2 at 2 x 19 MiB; one 50 MB message parse from an `mmap` of the decrypted spool; FTS indexing of 1 MB capped text | Semaphores and caps; peaks stay under 2 GB with wide margin |

If the bake-off picks redb + tantivy instead (section 3.1), add: redb caches set explicitly (1 to 2 MB per open account instead of the 1 GiB default), and a tantivy writer of at least 15 MB per indexing thread. The writer is held only during indexing bursts, with mmapped segments in page cache: plus 15 to 40 MB while indexing.

The budget is a CI gate (section 8.6).

---

## 2. Workspace and crate layout

### 2.1 Layers and dependency direction

```
L5  binary          tabellarius  (CLI, wiring, listeners, signals, sd_notify)
                        |
L4  applications    admin (admin + account self-service)   webmail   migrate
                        |
L3  front-ends      smtp   imap   jmap   dav   http   (eas, managesieve, pop3 later)
                        |
L2  services        store   search   spam   identity   auth   directory
                    tls   acme   fetch   dnscheck   notify   config   crypto
                        |
L1  pure codecs     mime   sieve   query   jmap-proto   dav-proto
                    third_party: smtp-proto, calcard, jmap-tools, mail-auth-reports
                    deps: imap-codec/imap-types, mail-parser, mail-builder, mail-auth
                        |
L0  foundations     types
```

Dependencies point down only. Protocol crates never depend on each other. Pure crates (no I/O, no Tokio) are where parsers live, so every one is directly fuzzable.

### 2.2 Crates

Directory `crates/<name>`, package `tabellarius-<name>`. Forks live in `third_party/<name>` with their upstream name suffixed (`smtp-proto-tab`), the upstream license file, a provenance header, and a row in `THIRD_PARTY.md` (the `FORK.md` equivalent).

| Crate | Scope | Responsibility | Depends on |
|---|---|---|---|
| `tabellarius-types` | (any) | Ids, email address parsing and normalisation (IDN, plus-addressing), shared error type, limits struct, clock abstraction | none |
| `tabellarius-crypto` | `security` | One facade over aws-lc-rs: AEAD with versioned envelope header (`fmt`, `alg`, `kid`, `nonce`), key wrapping, HMAC, random, PHC-string password hashing (argon2id via RustCrypto `argon2`), legacy verifiers (`sha-crypt`, `bcrypt`), TOTP | aws-lc-rs, argon2 |
| `tabellarius-mime` | `mime` (new) | Wrapper over `mail-parser` with limits and cycle-safe traversal; text, preview and HTML-to-text (`html2text`); sanitiser entry point (`ammonia` + `lol_html` + CSS property allowlist); attachment inventory; image header sniffing; hidden-text detection | types, mail-parser, mail-builder |
| `tabellarius-sieve` | `sieve` | Own Sieve lexer, parser, validator, interpreter with step limits over an `Environment` trait | types |
| `tabellarius-query` | `search` | Internal search AST; IMAP SEARCH and JMAP filter mappings; Gmail-operator reference grammar for tests | types |
| `tabellarius-jmap-proto` | `jmap` | JMAP types and dispatch (Core, Mail, Submission, Quota, Sieve, Contacts, MaskedEmail, private unsubscribe method) | types, jmap-tools (fork) |
| `tabellarius-dav-proto` | `dav` | WebDAV/CalDAV/CardDAV XML (`quick-xml`), iCalendar/vCard via the `calcard` fork | types, calcard (fork) |
| `tabellarius-store` | `store` | Global, queue and account DBs; migrations; encrypted blob store; op log and `seq`; threads; quotas; event bus; retention and deletion registry; backup, restore, check | types, mime, crypto |
| `tabellarius-search` | `search` | Query AST to SQL + FTS5; indexing; snippets | store, query, mime |
| `tabellarius-directory` | `directory` (new) | Domains, accounts, aliases, catch-all, masked aliases, recipient resolution, snapshot | store |
| `tabellarius-auth` | `auth` | Typed credentials, SASL, web sessions, WebAuthn (crate license to confirm), TOTP, the cross-protocol rate limiter, policy "2FA => app passwords for legacy protocols" | directory, store, crypto |
| `tabellarius-identity` | `identity` | Sending identities (transactional and list), allowed senders, rate limits, suppression, bounce tokens, List-Unsubscribe endpoint, delivery-history queries, provider-code decoding | directory, store |
| `tabellarius-spam` | `spam` | Layers, scoring, Bayes, reputation, relationship signals, UTS #39 lookalikes, greylisting, DNSBL/URIBL, TLSH, learning, metric, `$canunsubscribe` marking | store, mime |
| `tabellarius-tls` | `tls` | Vendored Lorica-owned `lorica-tls` modules ported to aws-lc-rs (SNI resolver with hot swap, OCSP, outbound client policy), DANE `ServerCertVerifier` over hickory TLSA with DNSSEC, MTA-STS policy model, PQ group configuration | types, crypto |
| `tabellarius-acme` | `acme` | Vendored `lorica-acme` ported to aws-lc-rs, plus TLS-ALPN-01 and a generic DNS record upsert for setup | tls |
| `tabellarius-fetch` | `security` | The only outbound HTTP client for untrusted URLs: SSRF guard (deny private, loopback, link-local and metadata ranges after resolution), size, time and redirect limits, no cookies. Used by MTA-STS policy fetch, one-click unsubscribe and the phase-3 image proxy | tls |
| `tabellarius-dnscheck` | `config` | Expected records (MX, SPF, DKIM, DMARC per RFC 9989, MTA-STS, TLS-RPT, autoconfig, SRV per RFC 6186, CAA, TLSA, PTR/FCrDNS, content-origin host), live checks, port 25 egress, own-IP DNSBL | directory, tls |
| `tabellarius-notify` | `admin` | Vendored `lorica-notify` | |
| `tabellarius-config` | `config` | Bootstrap TOML, runtime settings in `global.db`, export/import | store |
| `tabellarius-smtp` | `smtp` | Inbound and submission servers on the `smtp-proto` fork, outbound client (MX, MTA-STS, DANE, PQ fallback), queue and scheduler, DKIM signing, SRS, ARC sealing on forwards, DSN, TLS-RPT sending (via the reports fork) | spam, sieve, identity, auth, directory, store, tls, fetch |
| `tabellarius-imap` | `imap` | IMAP4rev1 + rev2 server on `imap-codec` | store, search, auth |
| `tabellarius-jmap` | `jmap` | JMAP HTTP endpoints, methods, push (EventSource, WebSocket) | jmap-proto, store, search, smtp (submission), auth, fetch |
| `tabellarius-dav` | `dav` | WebDAV core, CalDAV, CardDAV, sync-collection, collected-recipients address book | dav-proto, store, auth |
| `tabellarius-http` | `webmail` | Shared axum stack: hosts (webmail, content, admin), sessions, CSP, signed URLs, autoconfig/mobileconfig, MTA-STS policy hosting, ACME HTTP-01, List-Unsubscribe endpoint | auth, tls, acme |
| `tabellarius-webmail` | `webmail` | Embedded webmail SPA | http |
| `tabellarius-admin` | `admin` | Admin REST API, embedded admin console and account self-service SPA, audit log, CLI over a Unix socket | L2 services |
| `tabellarius-migrate` | `migrate` | Modoboa importer | store, directory, auth, sieve, dav, spam |
| `tabellarius` | per feature | Binary: `serve`, `setup`, `sandbox`, `import`, `backup`, `restore`, `check`, `admin ...`, `keys rotate` | all |
| `third_party/smtp-proto-tab` | `smtp` | Fork of `smtp-proto` 0.2.5 (Apache-2.0 OR MIT, 6.1k LOC, no unsafe), audited for smuggling cases | memchr |
| `third_party/calcard-tab` | `dav` | Fork of `calcard` 0.3.14 (38.9k LOC): iCalendar, vCard, JSCalendar, JSContact, RRULE with timezones; adds expansion caps (Stalwart CVE-2025-59045 lesson); trimmed of unused paths | jmap-tools fork, mail-parser, mail-builder, chrono-tz |
| `third_party/jmap-tools-tab` | `jmap` | Fork of `jmap-tools` 0.1.8 (3.5k LOC), required by calcard and useful for JMAP patch semantics | |
| `third_party/mail-auth-reports` | `smtp` | `report` module of `mail-auth` 0.13.3 (DMARC aggregate, ARF, TLS-RPT parse and generate), re-based on current `mail-auth` types | mail-auth |
| later: `tabellarius-eas` (+ own WBXML codec), `tabellarius-managesieve`, `tabellarius-pop3`, `tabellarius-replication` | | | |

**Dependencies kept, not forked:** `mail-parser` 1.0.4, `mail-builder` 2.0.1 and `mail-auth` 0.17.0 (`default-features = false`, aws-lc-rs backend), all with exact `=` pins. Their sources are mirrored (`cargo vendor` snapshot kept outside the repo), they get Tabellarius' own fuzz targets in CI (Stalwart's tests are now private), and a predefined **fork trigger** applies: a license change in a new version, functionality moved out to AGPL, a security fix unreleased after 14 days, or 6 months without maintainer activity.

**`imap-codec` / `imap-types` 2.0.0-alpha:** exact pin. We contribute CONDSTORE/QRESYNC completion, IMAP4rev2 types (issue #702), ID and LIST-EXTENDED upstream: the maintainer has merged work from 17 contributors, and a shared codec is worth more than a private one. Time box: if our PRs are not reviewed within about 6 weeks of submission, carry an in-tree fork (`third_party/imap-codec-tab`). `cargo deny` refuses unknown git sources, so a fork must be vendored, not a git dependency.

Other dependencies the design now names: `hickory-resolver` (DNSSEC via `dnssec-aws-lc-rs`), `rustls`, `instant-acme`, `ammonia`, `lol_html`, `html2text`, `encoding_rs`, `quick-xml`, `psl`, `linkify`, `url`, `idna`, `tlsh2`, `imagesize`, `infer`, `whichlang`, `moka`, `governor`. Later: `image` (sandbox only), `tract-onnx` (sandbox only), `pdf-extract` (sandbox only), `openraft` (HA). Dev only: `jmap-client`, `libdav`, `async-imap`, `io-managesieve`, `mailcrab`. Reference only (not dependencies): KumoMTA (Apache-2.0, per-file code source for queue, retry, bounce classification and MTA-STS), mox (MIT, design and portable code), Rspamd (Apache-2.0, OSB tokenizer and Bayes).

### 2.3 Commit scope adjustments

Proposed additions to `tabellarius-git.md`, made in the change that creates the crates:

- `directory`: domains, accounts, aliases, masked aliases (moved from `spam`), recipient resolution.
- `mime`: hostile-content parsing and sanitising, security-critical.
- `dist`: packaging, systemd unit, repositories.

`security` already exists and covers `crypto` and `fetch`. Fork changes take the scope of their area (`smtp` for `smtp-proto-tab`, `dav` for `calcard-tab`). A pin bump of a fork-ready dependency is `chore(deps)`, or `fix(security)` when it clears an advisory.

---

## 3. Storage

### 3.1 Engine: SQLite + FTS5 kept, decided by a spike

The crates report recommends redb (pure Rust, mature, tiny dependency tree) plus tantivy. Revision 1 chose SQLite with FTS5. The merits, argued point by point:

| Criterion | SQLite (bundled `rusqlite`) + FTS5 | redb + tantivy | Edge |
|---|---|---|---|
| Memory budget | Page cache per connection, set explicitly (1 MB per account, 8 MB global); FTS5 lives in the same cache | redb cache defaults to 1 GiB per database and must be set (1 to 2 MB per account works); tantivy needs at least 15 MB per writer thread plus merge memory, mmapped readers | SQLite slightly; both fit if configured |
| Crash safety | WAL, the most tested storage engine in existence; index and data commit atomically | redb is ACID copy-on-write (5.0, actively developed), with repair on unclean shutdown (time to measure on multi-GB files); tantivy is derived data with an "indexed up to `seq`" watermark, rebuilt from the op log after a crash | SQLite |
| IMAP SEARCH, JMAP `Email/query`, Gmail operators | Filter (`inMailbox`, `hasKeyword`, size, dates, header fields) + sort + `collapseThreads` + position/anchor paging + `MATCH` are one SQL statement with indexes | Mutable state (memberships, keywords) must stay in redb because re-indexing a tantivy doc per flag change is too costly. Every text query then intersects tantivy hits with KV sets, sorting and paging happen in our code, and secondary indexes are hand-built (Stalwart's approach, built over years) | SQLite, by months of code |
| Substring semantics (IMAP SEARCH) | FTS5 prefix matching on tokens plus `LIKE` on denormalised header columns (trigram tokenizer optional) | n-gram tokenizer optional | Even |
| Ranking, stemming, typo tolerance | Basic (bm25 in FTS5, no stemming by default) | Strong | tantivy, but not an MVP need (Gmail sorts by date) |
| Replication via op log | Identical: the op log is ours, not the engine's | Identical | Even |
| Trusted base | C (SQLite), never fed untrusted SQL: static parameterised queries, `MATCH` strings built from our AST | Pure Rust (redb has 38 `unsafe` sites, tantivy 18) | redb on paper. In practice the binary already links aws-lc (C) for crypto (section 7.3), so pure Rust is no longer a property the product can claim |
| Maturity and bus factor | SQLite: decades, a consortium; `rusqlite` very active | redb: sole owner, very active; tantivy: 212 contributors, review bandwidth reportedly reduced after the Datadog acquisition | SQLite |
| Schema evolution | SQL migrations, `ALTER TABLE` | Own versioned value encodings and migration code | SQLite |
| Debuggability | `sqlite3` CLI on an account file | Custom tooling | SQLite |
| Encryption of the live database | Possible through a page-level cipher VFS (SQLite3 Multiple Ciphers; availability through `libsqlite3-sys` to verify) | No built-in page encryption; values could be encrypted in-app, which kills range scans on encrypted keys | SQLite, if the spike confirms |
| Future pure-Rust path | `turso_core` (pure-Rust SQLite rewrite, pre-1.0) could replace the C engine behind the same SQL later | n/a | SQLite keeps an exit |

**Recommendation: keep SQLite + FTS5.** It meets the query needs of three protocols with an order of magnitude less custom code, it has the strongest crash-safety record, and the pure-Rust argument is weakened by the aws-lc decision. **What it gives up:** a C storage engine in the trusted base, tantivy's ranking quality, and the crates report's preference for the smallest dependency tree.

**This stays a spike decision (S1, in M0, 2 to 2.5 weeks)** because neither side has measurements. Both prototypes implement the same typed store API slice: deliver, set keywords, move, query, `changes`, FTS. The spike must measure:

1. Idle RSS and PSS with 50 accounts (10k to 50k messages each, 500k total), 15 account handles open, after steady state; then RSS during ingest at 10 messages/s with indexing.
2. p50 and p99 latency of the canonical queries on a 50k-message mailbox:
   - JMAP Inbox page 1 and page at position 5000 (`inMailbox`, sort `receivedAt` desc, `collapseThreads`, limit 50);
   - unread in Inbox (`notKeyword $seen`);
   - Gmail compound `from:alice has:attachment older_than:1y "quarterly report"`;
   - IMAP `UID SEARCH TEXT "invoice"`;
   - `UID FETCH 1:* (FLAGS) (CHANGEDSINCE n)`;
   - `Email/changes` over 1000 changes.
3. Crash safety: 1000 SIGKILL iterations during mixed writes; zero lost acknowledged writes, zero corruption, index consistent (or rebuilt from the watermark); recovery time after an unclean shutdown on a 5 GB account.
4. Disk size of data plus index for the same corpus.
5. Lines of code needed for the query paths, as a proxy for maintenance.

**Decision rule:** SQLite stays unless it misses the memory budget or the p99 targets (100 ms for `Email/query`, 50 ms for IMAP FETCH CHANGEDSINCE) while redb + tantivy meets them. A pure-Rust preference alone does not flip it. If it flips, tantivy becomes an op-log consumer with a watermark, M1 grows by about 6 to 8 weeks, and ADR 3 and 5 change.

### 3.2 Files on disk

```
/var/lib/tabellarius/
  global.db            directory, credentials, wrapped DEKs (keyring), DKIM keys (encrypted),
                       settings, certs, admin, audit, spam global state
  queue.db             outbound queue, delivery history, suppression lists, bounce key ring
  accounts/<acct-id>/
    account.db         mail, DAV, Sieve, Bayes tokens, FTS5, op log, change log
                       (page-level encryption with the account DEK if spike S2 confirms; else FDE)
    blobs/ab/cd/<blob-id>  immutable blobs, encrypted with the account DEK
  spool/               incoming DATA being received (encrypted with an ephemeral spool key)
  backups/             encrypted snapshots (pre-upgrade and scheduled)
master key: never in the data directory; systemd LoadCredentialEncrypted (TPM-bound when available)
            or a root-only file passed through LoadCredential
```

Per-account files (the mox model) give isolation, per-account export and deletion, parallel writes across accounts and natural sharding for later multi-node. They cost file handles at large scale (lazy open, idle close) and per-file migrations (lazy on open plus a background sweep).

### 3.3 Blob store

- **Blob id = HMAC-SHA-256(account blob key, plaintext)**, not a plain SHA-256: a plain content hash in a file name lets anyone with disk access confirm that an account holds a given known message. Paths are sharded by id prefix.
- **Format:** versioned envelope header (`fmt=1`, `alg=AES-256-GCM`, `kid`, base nonce), then the body in 64 KiB chunks, each sealed with a derived nonce and its index as AAD (streaming encryption and decryption, random access by chunk for IMAP partial FETCH). Optional zstd before encryption (decided in the spike on CPU versus disk).
- **Write path:** spool, then encrypt into the recipient's `blobs/` (tmp + fsync + rename), fsync the directory, then commit the DB rows. A crash leaves an orphan blob, never a dangling row.
- **No cross-recipient hardlinks** (a change from revision 1): each account's blob is encrypted under its own key, so the bytes differ. Multi-recipient local delivery writes one blob per recipient. That costs disk for internal mail to many recipients, and buys per-account crypto-shredding.
- **Deferred deletion:** a destroyed message's blob is unlinked by the GC after a grace period (24 h default). That makes online backups consistent and is the first half of phase-4 undelete.

### 3.4 Account data model (JMAP-first)

Messages are immutable. A message belongs to one or more mailboxes. Every membership has its own IMAP UID. Keywords belong to the message.

| Table | Key columns | Notes |
|---|---|---|
| `mailbox` | `id`, `parent_id`, `name`, `role`, `attributes`, `sort_order`, `uid_validity`, `uid_next`, `is_subscribed`, `created_seq`, `updated_seq` | Roles: inbox, junk, sent, drafts, trash, archive; RFC 9979 attributes `Snoozed`, `Scheduled`, `Memos` exposed as IMAP special-use and JMAP roles |
| `message` | `id`, `blob_id`, `thread_id`, `size`, `received_at`, `sent_at`, `msgid_hash`, `subject_norm`, `from_addr`, `preview`, `system_flags`, `spam_score`, `spam_explanation`, `auth_results` (compact), `unsubscribe` (verified RFC 8058 target, if any), `origin`, `retention_until`, `created_seq`, `updated_seq` | Sort and filter fields denormalised at insert |
| `message_keyword` | `message_id`, `keyword` | Custom keywords using RFC 9979 names (`$canunsubscribe`, `$unsubscribed`, `$muted`, `$followed`, `$hasattachment`, `$maskedemail`, `$new`, `$memo`, `$notify`, `$autosent`), plus `$Junk`/`$NotJunk` and user labels |
| `membership` | `mailbox_id`, `uid`, `message_id`, `modseq` | Primary key (`mailbox_id`, `uid`): labels as `mailboxIds`, `maxMailboxesPerEmail = null` |
| `vanished` | `mailbox_id`, `uid`, `modseq` | QRESYNC tombstones, pruned after the horizon |
| `thread_ref` | `msgid_hash`, `thread_id` | Threading |
| `changelog` | `seq`, `type`, `object_id`, `kind` | JMAP `/changes`, DAV sync, later EAS |
| `oplog` | `seq`, `op` (versioned), `blob_refs`, `origin`, `at` | Replication and consumers |
| `quota` | used bytes, count, limits | Transactional |
| `fts_message` (FTS5) | subject, from, to/cc, body text (capped), attachment names | Same transaction as the insert |
| `dav_collection`, `dav_object` | kind, sync seq; uid, href, etag (= seq), raw text, indexed fields | Includes a system "Collected recipients" address book (Gmail "other contacts") that feeds autocomplete and the known-correspondent signal |
| `sieve_script` | name, content, active | |
| `bayes_token`, `spam_learned` | token hash, counts; message, learned as | Per-mailbox model, idempotent learning |
| `correspondent` | address hash, first seen, last sent-to, last received, aligned-auth flag | Relationship layer: first contact, known correspondent |

**IMAP mapping** (unchanged from revision 1, confirmed by the Gmail report as Gmail's own IMAP semantics):

- UIDVALIDITY is per mailbox and stable forever. UIDs are per membership and strictly increasing.
- Sequence numbers live in session memory.
- COPY adds a membership with shared flags. MOVE changes it. EXPUNGE removes one membership. A message without memberships is destroyed or moved to Trash.
- An optional `\All` virtual mailbox (All Mail) lists every message once, for clients that expect it.

**MODSEQ, CONDSTORE, QRESYNC:**

- One `seq` per account, incremented per write transaction. A keyword change updates the `modseq` of all memberships of that message.
- `HIGHESTMODSEQ` = `max(membership.modseq, vanished.modseq)` per mailbox, from an index. A client older than the tombstone horizon gets a full resync.

**JMAP state** is the account `seq`. `Foo/changes` reads `changelog`. The same `seq` is the WebDAV sync-token and later the EAS SyncKey basis.

**Threads** are assigned at insert by references plus normalised subject, and never merged (JMAP `threadId` is immutable). Thread ordering for the Gmail-style "mute" (`$muted` on a thread: new messages skip Inbox) is a delivery-time check on the thread's keyword.

### 3.5 Global and queue databases

`global.db`: domains (DKIM selectors and encrypted keys, DMARC defaults, catch-all), accounts (`mailbox`, `sender`), aliases, masked aliases, credentials (typed, PHC strings), WebAuthn credentials, TOTP seeds (encrypted), sessions, the keyring (wrapped DEKs with `kid` and algorithm), settings, ACME account and certificates (keys encrypted), admin roles, audit log, spam global state, DNS check results.

`queue.db` holds queue entries designed for later features (security report item 8):

- envelope and DSN parameters (`RET`, `ENVID`, `NOTIFY`, `ORCPT`);
- per-recipient status, `next_attempt`, `attempts`, `hold_until`, `identity_id`, `submitted_by`, trace id;
- **TLS requirement** (`none`, `opportunistic`, `mta-sts`, `dane`, `requiretls`) and per-attempt TLS outcome (version, group, PQ or not, DANE and MTA-STS result);
- inbound authentication results for relayed and forwarded mail;
- a **hop chain** field (per-hop MAIL FROM / RCPT TO), so DKIM2's chain of custody can be added without a migration;
- delivery events, suppression lists, and the bounce token key ring.

### 3.6 Replication readiness: the op log

Unchanged rule: every mutation is a typed, versioned `Op` applied through `apply(&mut Tx, &Op)` and logged in the same transaction. All non-determinism (ids, UIDs, `seq`, timestamps, thread choice, spam verdict, blob ids) is resolved before the op is built.

- Replication later means shipping each account's op log plus blobs to a follower running the same `apply`, bootstrapped from an encrypted snapshot plus the log tail. Lorica's cluster plane (mTLS enrollment, CA, framed RPC) is the transport to reuse; `openraft` if consensus is wanted.
- Consumers: spam learner, spam metric, audit, webhooks, and a tantivy indexer if the bake-off ever picks it.
- **Replication streams and backups are encrypted** with the account DEK (security report: anything exported must be symmetric or hybrid-PQ).
- Determinism property test: random op sequences on two empty databases give identical dumps.

### 3.7 Full-text search

FTS5 in each account database, indexed in the insert transaction:

- body text capped at 1 MB; attachment names indexed (needed for Gmail `filename:`);
- `unicode61` tokenizer with diacritics removal;
- IMAP substring semantics approximated by prefix matching, with exact `LIKE` on header columns.

One query AST serves IMAP SEARCH and JMAP filters. The Gmail operators are parsed in the webmail into standard JMAP filters. `list:` maps to the `header` filter on `List-Id`, and `filename:` maps to a private filter extension backed by the attachment-name column. Tantivy stays the revisit option above about 1 million messages per account.

### 3.8 Quotas

Account and domain quotas, maintained transactionally, enforced at RCPT (`452 4.2.2`), end of DATA, IMAP APPEND and JMAP import/upload, and exposed through IMAP QUOTA (RFC 9208) and JMAP Quota (RFC 9425). Warnings at 80 and 95 percent.

### 3.9 Backups, restore, export

- `tabellarius backup --to <dir>`: SQLite online backup of each database. Each account snapshot is re-sealed with that account's DEK; global and queue snapshots are sealed with a backup key derived from the master key. Blobs are copied as they are, already encrypted. Incremental runs copy only new blobs. The output works with restic, borg or rsync.
- `restore`, `check` (blob/row consistency, FTS consistency, quota recount, decryptability of a sample), per-account export (mbox or Maildir, `.ics`, `.vcf`) for portability (GDPR Art. 20).
- Automatic pre-migration snapshots.
- Restoring requires the master key: `tabellarius keys export-recovery` writes a recovery bundle the operator must store offline. Without it, a lost server means lost backups. That is the price of encrypted backups, stated loudly in setup.

### 3.10 Encryption at rest and data lifecycle (new)

**Model: envelope encryption, server-readable** (security report recommendation, adopted):

- **Master key (KEK):** 256-bit, delivered by systemd credentials (`LoadCredentialEncrypted`, TPM2-bound when present, else host-key-bound), never stored in the data directory or config. A root-only file with `LoadCredential` is the fallback.
- **Per-account data key (DEK):** random 256-bit, wrapped by the KEK (AES-256-KW or AES-256-GCM), stored in the `global.db` keyring with `kid`, algorithm and creation date. Separate derived subkeys exist for blobs, blob-id HMAC, backups and (if S2 confirms) the account database page cipher.
- **Secrets always encrypted under the KEK:** DKIM private keys, TOTP seeds, ACME account and certificate keys, bounce-token and session-signing keys, webhook secrets.
- **Crypto agility:** every encrypted item carries `fmt`, `alg`, `kid`, nonce. Password hashes are PHC strings (`$argon2id$v=19$m=19456,t=2,p=1$...`, legacy `{SHA512-CRYPT}`, `{BLF-CRYPT}`). DKIM keys are per selector with algorithm. TLS groups and suites are configured in one module. **Background jobs:** KEK rotation (re-wrap DEKs, seconds), DEK rotation and algorithm migration (re-encrypt blobs, throttled), rehash-on-login for legacy and outdated argon2 parameters.
- **Live database:** if spike S2 confirms a page-level cipher reachable through `libsqlite3-sys` without OpenSSL (SQLite3 Multiple Ciphers is the candidate), account databases are encrypted with a DEK subkey. Otherwise `account.db` relies on documented full-disk encryption. FTS holds body text, so this matters for cloud volume snapshots.
- **Crypto-shredding:** deleting an account destroys its DEK in the live keyring. Its blobs, backups and replica copies become unreadable once the `global.db` backups that still hold the wrapped DEK expire. Erasure is therefore complete at the end of the backup retention window, and the admin console states that date.
- **HNDL:** at-rest crypto is symmetric AES-256 throughout. Any future asymmetric wrapping (per-user public keys, opt-in PGP on delivery in phase 3/4) must use hybrid ML-KEM + X25519.

**Data lifecycle: a registry, not per-feature code.** `store` holds a data inventory where every table and file kind declares its personal-data category, default retention and deletion hook. A CI test fails if a new table lacks an entry. Defaults:

| Data | Default retention | Deleted with the account |
|---|---|---|
| Mail, DAV, Sieve | until user deletion (+ 24 h blob grace) | yes (crypto-shredded) |
| Op log / changelog / tombstones | 7 / 30 / 30 days | yes |
| Delivery history (recipient addresses) | 30 days | yes (for the sender principal) |
| Auth and security events | 6 months, IPs pseudonymised after 30 days | yes, except security audit entries kept per policy |
| Greylist triplets, DNSBL cache | 30 days / TTL | n/a (not per account) |
| Sender reputation (other people's addresses) | 180 days sliding | the account's contributions removed |
| Bayes tokens, correspondents, spam metric | while the account exists; metric aggregates have no PII | yes |
| Backups | operator-defined (default 14 daily) | via crypto-shredding at expiry |
| journald logs | operator's journald policy; Tabellarius logs no message content and no full addresses at info level | n/a |

---

## 4. Mail flow

### 4.1 Inbound SMTP pipeline

```
connect ──> [L1] caps, PROXY protocol (opt-in), early talker, rDNS + FCrDNS, IP DNSBL started async
            implicit TLS on 465; on 25/587 STARTTLS: input buffer DISCARDED at the TLS switch,
            any pipelined bytes after STARTTLS => error and close
EHLO    ──> HELO sanity; SIZE, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING, REQUIRETLS (advertised phase 2),
            DSN, FUTURERELEASE (submission only)
MAIL    ──> SPF (HELO and MAIL FROM) started; sender domain DNSBL started
RCPT    ──> directory: exact > alias > plus-address > masked alias (disabled => 550 5.1.1) > catch-all
            bounce token address => bounce handler (HMAC verified)
            quota; greylisting (skipped for known correspondents with aligned auth, allowlists)
            high-confidence IP DNSBL => 550 with reason
DATA/BDAT ─> strict framing: only <CR><LF>.<CR><LF> ends DATA; a bare LF or bare CR anywhere in DATA
            or BDAT => 550 5.5.2 (Postfix smtpd_forbid_bare_newline model); BDAT state machine fuzzed
            stream to encrypted spool (size limit), then:
            DKIM verify (mail-auth), ARC verify (weak signal only), DMARC per RFC 9989
            (DNS tree walk, np tag; own policy layer if mail-auth lags), header sanity,
            cycle-safe MIME traversal (visited set + depth 32 + 1000 parts), content layers (section 5)
            global high-confidence verdict => 550 (never a later bounce)
            per recipient: Bayes + relationship signals => verdict; Sieve; actions
              (redirect and alias-to-external go through the queue with SRS + ARC seal)
            durable commit for every recipient
        ──> 250 only after every commit is durable
```

Points to fix early:

- **SMTP smuggling defenses** are part of the `smtp-proto` fork audit in M0 and of the differential fuzz suite (section 8.2). Outbound, line endings are normalised to CRLF before sending, so Tabellarius cannot become the smuggling sender either.
- **No PREAUTH, no plaintext AUTH before TLS**, on any protocol.
- **Reject during SMTP, never bounce later** (no backscatter). Per-recipient differences only change filing.
- **Spam explanation stored per message**, for "why is this in Junk" and admin audits.
- **Forwarding:** SRS on the envelope sender is mandatory (SPF breaks otherwise). The ARC seal is added on forwarded mail only. Gmail and Microsoft still use ARC to trust forwarders in 2026, and sealing is a library call in `mail-auth`. It is not added to ordinary mail, and it will be retired for DKIM2's chain of custody once that standard lands (ARC is heading to Historic).
- **RFC 8058 marking at delivery:** if `List-Unsubscribe` carries an HTTPS URL, `List-Unsubscribe-Post: List-Unsubscribe=One-Click` is present, and both headers are covered by a passing DKIM signature aligned with the From domain, the target is stored and `$canunsubscribe` is set. "Bulk-shaped without List-Unsubscribe" is a spam signal from the same parser.
- **Shadow mode** (`classify_only` per domain or recipient): the whole pipeline runs and records the verdict, then everything is delivered to a test mailbox. It is the cutover tool and the efficacy test.

### 4.2 Submission and outbound

**Submission:**

- 465 (implicit TLS, preferred and documented first) and 587 (STARTTLS required, same buffer discard).
- AUTH required, through `Auth` with scope `smtp-submit`. The envelope sender and header `From` must be allowed for that principal: own addresses, aliases, plus addresses, masked aliases (so replying "as" a masked alias works), or the identity's allowed senders.
- Rate limits; RFC 5322 validation (exactly one `From`; `Date` and `Message-ID` added when missing, never relayed broken); `Bcc` stripped; client IP removed from `Received` (configurable); DKIM signing at release time; enqueue.

**DKIM signing:** per domain, dual Ed25519 + RSA-2048, dated selectors, rotation from the admin console. Imported Modoboa keys keep their selectors. The module supports several algorithms per selector set, multi-string TXT records and large headers, so DKIM2 with ML-DSA-44 can be added when it reaches last call. For list identities, the signature covers `List-Unsubscribe` and `List-Unsubscribe-Post`.

**Queue and delivery:**

- `queue.db` indexed on `next_attempt`; a timer heap; bounded workers globally and per destination; connection reuse per MX.
- Route: MX lookup, MTA-STS policy through `fetch` (cached), DANE TLSA through hickory with DNSSEC validation and our rustls `ServerCertVerifier`. Requirement order: DANE when authenticated TLSA exists, else MTA-STS `enforce`, else opportunistic. REQUIRETLS honoured (phase 2 advertisement, queue field ready now).
- **PQ interop:** outbound TLS offers X25519MLKEM768 by default. A handshake failure on a host that previously negotiated classically, or on the first attempt, triggers one retry with classical groups only. That retry is recorded in the delivery history and never falls back to plaintext when policy requires TLS. There is no PQ-only mode on SMTP (peers fall back to plaintext).
- Retries: 5 min, 15 min, 30 min, 1 h, then every 2 h; expiry 5 days; delay DSN at 4 h for mailbox users.
- **TLS-RPT sending (MVP, small):** daily reports to domains that publish `rua`, generated with the `mail-auth-reports` fork from recorded TLS outcomes.

**Delivery history** (one event per recipient per step):

- `submitted` (who, IP, credential), `rejected_at_submission` (reason), `queued`, `held`;
- `attempt` (MX, IP, TLS version and group, DANE/MTA-STS outcome, remote reply), `deferred`, `delivered` (remote queue id);
- `bounced_sync`, `bounced_async`, `expired`, `canceled`, `suppressed`.

Provider replies are **decoded into plain-language causes**: Gmail 4.7.x rate limits and 5.7.x blocks (5.7.29 TLS verified; 5.7.26/5.7.27 meanings to confirm), and Microsoft `550 5.7.515`. This is what answers "why did that reset email never arrive?". Retention: 30 days by default.

### 4.3 Sending identities

A `sender` principal has credentials but no mailbox: it can never use IMAP, JMAP or DAV. It carries:

- **type:** `transactional` (password resets, alerts: no unsubscribe headers) or `list` (newsletters, notifications people subscribed to);
- one or more credentials (SMTP password or API key) with scope `smtp-submit`, optional source IP allowlist;
- allowed `MAIL FROM` / `From` addresses or patterns within owned domains;
- rate limits (per minute/hour/day, recipients per message);
- **suppression list:** hard bounces (default on) and, for `list` identities, unsubscribes. A suppressed recipient is refused at submission with a clear reason in the history;
- for `list` identities: Tabellarius injects `List-Unsubscribe` (an HTTPS URL on the webmail host with a signed token, plus a `mailto:` on the bounce domain) and `List-Unsubscribe-Post`, and honours requests immediately (Gmail asks within 48 h);
- its own delivery history; an optional bounce and unsubscribe webhook.

Phase 3/4: per-provider volume counters with a warning before 5,000/day to Gmail (bulk status is permanent), ARF feedback-loop parsing, DMARC/TLS-RPT dashboards. An HTTP send API for identities is phase 2.

### 4.4 Bounce attribution

Messages from a sending identity leave with `MAIL FROM:<b+<token>@<identity-domain>>`. The token is `base32(queue_id | recipient_index | key_id | truncated HMAC)`. The domain stays inside the From's organisational domain, so SPF aligns. Inbound mail to `b+...` is HMAC-checked first (forged bounces dropped), and the DSN (RFC 3464, plus heuristics) is parsed and attached to the exact message and recipient. Hard bounces feed the suppression list. Keys rotate with a 7-day acceptance window. Mailbox users keep their own address as envelope sender.

### 4.5 Undo send and scheduled send

Both are queue entries with `hold_until` (FUTURERELEASE, RFC 4865, exposed in JMAP as `sendAt`):

- **Undo send:** the account's window (default 10 s, configurable 5 to 30 s). `undoStatus: pending` until release, and `EmailSubmission/set` with `undoStatus: canceled` removes the entry and reopens the draft.
- **Scheduled send (now in MVP-B):** explicit date. Pending scheduled messages appear in the mailbox with the RFC 9979 `Scheduled` attribute (visible over IMAP too) and can be edited or cancelled.
- Held entries survive restarts. DKIM signs at release. SMTP clients can use FUTURERELEASE on submission.

---

## 5. Antispam architecture

### 5.1 Pipeline

Each layer emits `Signal { layer, name, score, detail }`. The verdict is an explainable additive score with thresholds.

| Layer | Signals (MVP) | When |
|---|---|---|
| L1 Connection | IP DNSBL (high and low confidence lists), no rDNS, FCrDNS mismatch, dynamic-IP rDNS, early talker, rate | connect to RCPT |
| L2 Envelope | SPF, greylisting, sender domain DNSBL, disabled masked alias, recipient count | MAIL/RCPT |
| L3 Authentication | DKIM, DMARC per RFC 9989 (`p=reject` fail rejects, `p=quarantine` fail to Junk), ARC as a weak positive only for listed forwarders, alignment | DATA |
| L4 Content | header sanity; links (URIBL, domain DNSBL, link text vs href mismatch, redirector unwrapping with limits, domain age later); HTML tricks; **hidden text** (zero size, same colour, `display:none`: a strong signal in its own right); **image spam** (image count and bytes vs text length, single large image, remote-only images); **bulk shape without `List-Unsubscribe`**; dangerous attachments (executables, macros, HTML attachments, password-protected archives); TLSH fuzzy hash and hash blocklists | DATA |
| L5 Relationship and reputation (strengthened) | **known correspondent** (sent to, replied to, in an address book including the collected one) with aligned auth: strong ham. **First contact** from an address or domain: mild signal plus a webmail banner. **Display-name impersonation:** the display name equals a known contact or an internal user while the address is external. **Lookalike domains:** UTS #39 skeleton of the From domain and link domains compared with the organisation's domains and known correspondents' domains (mixed-script "Highly Restrictive" profile, as Chrome does). Local sender reputation (address, domain, IP, ASN) learned from verdicts and feedback | DATA |
| L6 Statistical | per-mailbox Bayes (OSB tokens + structural tokens), server-wide prior while immature | per recipient |
| L7 Local classifier (phase 4) | optional score from the sandbox (section 1.3) | per recipient |

Why L5 matters more than revision 1 assumed: LLM-written phishing removes the wording tells that Bayes and content rules rely on (published results show SpamAssassin misclassifying up to 74 percent of LLM-rewritten spam). Authentication, relationship history and lookalike checks do not depend on wording. Bayes stays the right tool for the owner's actual problem, image-heavy junk.

Default thresholds: Junk at 6, SMTP reject at 15 (global layers only), tuned on corpora. Known-correspondent mail with aligned authentication can never be rejected and is capped below Junk unless a hard signal fires (malware hash, DMARC reject). That makes "no known-correspondent mail in Junk" a design property.

### 5.2 Per-mailbox learning

- **Model:** Bayes with Robinson-Fisher combining over OSB tokens and structural tokens (`img_count:3`, `text_len:tiny`, `has_list_unsubscribe:no`, `url_domain:...`, `reply_to_differs`, `hidden_text`, `html_only`...). It is built in-house (a few hundred lines; existing crates are toys), and Rspamd's Apache-2.0 tokenizer is the code source to port. Tokens are stored hashed in the account database.
- **Server-wide prior:** on by default for single-owner installs, explicit opt-in for organisations. Used while a mailbox has fewer than 200 spam and 200 ham examples.
- **Bootstrap:** the Modoboa importer trains each mailbox from its Junk folder (spam) and recent Inbox and Archive (ham).
- **Trigger:** the op log. An op with `origin = User` that adds or removes a Junk-role membership, or sets `$Junk`/`$NotJunk`, is a feedback event, whether it came from IMAP MOVE, COPY + EXPUNGE, JMAP, or phase-2 EAS `MoveItems`. Delivery, Sieve, Import and System origins do not train (except the import bootstrap).
- **Idempotent and reversible** (`spam_learned`). The same event updates sender reputation.

### 5.3 The spam metric

Per mailbox and ISO week, from the same events:

- **missed spam:** a user moves Inbox to Junk on a message the filter had delivered to Inbox;
- **false positive:** a user moves Junk to Inbox (or sets `$NotJunk`) on a message the filter had put in Junk;
- **known-correspondent false positive:** the same, for a sender flagged as a known correspondent at delivery.

The metric is shown in the admin and the webmail and exported to Prometheus. The brief's criterion becomes a query.

### 5.4 The local classifier slot (phase 4)

A `Classifier` trait with `Bayes` as the MVP implementation. The local model implements it inside the sandbox under the AI boundary of section 1.3, with `tract-onnx` (pure Rust, no ONNX Runtime library) as the runtime. Its RAM and CPU are documented separately from the 256 MB budget, and it is off by default. Categories (phase 3) use the same features with a multi-class classifier, not an LLM.

---

## 6. Webmail, account portal and admin

### 6.1 Frontend stack

Svelte 5 + Vite SPAs in TypeScript, embedded with `rust-embed` and built from `build.rs` with `SKIP_FRONTEND_BUILD` (Lorica's `lorica-dashboard` pattern). Three apps in one pnpm workspace with a shared `ui` package:

- **account portal** (MVP-A): sign-in with password + TOTP or passkey. It manages app passwords, sessions, 2FA, forwarding and Sieve redirects (with vacation), masked aliases, and shows the user's spam metric. This is the minimum a user needs when the only clients are Thunderbird, iOS Mail or the Gmail app, which all need app passwords once 2FA is on. All persistence vectors (forwarding, redirects, app passwords, sessions) are on one "Security" page, with step-up re-authentication for changes and email notification of new devices and new forwarding.
- **admin console** (MVP-A).
- **webmail** (MVP-B), which absorbs the portal's pages as its settings.

### 6.2 Webmail MVP-B scope

From the Gmail report, adopted:

- **Top features:** conversation threads; instant search with Gmail operators (client parser to JMAP filters, with autocompletion); undo send; **scheduled send**; **core keyboard shortcuts** (`c r a f e # j k o / x s z g i ?`, on by default with a toggle); **one-click unsubscribe button**.
- **Table stakes:**
  - archive, star, read/unread, spam/not-spam buttons (the training signal);
  - signatures and send-as identities (JMAP `Identity` with `htmlSignature`), including replying from a masked alias;
  - vacation responder (JMAP `VacationResponse` mapped to Sieve), and a basic filters editor generating Sieve (JMAP Sieve, RFC 9661);
  - recipient autocomplete (JMAP Contacts, RFC 9610, over the CardDAV store and the collected-recipients book);
  - drafts autosave; remote images blocked by default with per-message and per-sender allow; dark mode; live updates (EventSource); quota display; masked aliases;
  - 2FA and app passwords (the portal pages); folders UI on the labels-capable model.
- **Phase 3:** labels UI, snooze, templates, categories, Manage subscriptions page, mute, nudges, image proxy, Web Push (RFC 8620 + 9749), PWA, full shortcuts, calendar invite cards (with iCalendar text sanitised: the Zimbra CVE-2025-27915 lesson).
- **Do not build:** confidential mode, AMP for Email, cloud AI, tracking pixels or automatic read receipts.

### 6.3 Rendering hostile content

Each layer is assumed to fail:

1. **Server-side sanitiser** (`ammonia` with a minimal tag set: no SVG, no MathML, no forms, no `base`, no `meta http-equiv`; attributes allowlisted per tag; URL schemes allowlisted). `<style>` blocks are inlined with `css-inline` and then filtered, or dropped. Every RUSTSEC advisory for `ammonia` is tracked.
2. **CSS property allowlist:** no `:has()`, no attribute selectors on form-like elements, no `position: fixed`, no `@import`/`@font-face`. Every URL-bearing CSS function (`url()`, `image-set()`, `cross-fade()`) is rewritten or removed by **one** rewriting function (shared with the phase-3 image proxy and fuzzed). Selectors are scoped to the message container.
3. **Sandboxed iframe:** no `allow-scripts`, never `allow-scripts` with `allow-same-origin`; links get `rel=noopener noreferrer`.
4. **Strict CSP:** a nonce-based `script-src` on the app (Lorica's `csp.rs`), `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`; a separate CSP on the message frame (`default-src 'none'; img-src` limited to the content origin or proxy; `style-src 'unsafe-inline'`).
5. **Separate content origin** (section 6.5).

Attachments are served from the content origin with `Content-Disposition: attachment`, `nosniff` and a sandboxing CSP. They are never inline-rendered as HTML, SVG or XML in the app origin. Previews run in the browser (pdf.js in a sandboxed frame), never through server-side converters in the core. The same rules apply to calendar descriptions, vCard notes and admin views of quarantined mail.

### 6.4 JMAP API surface (MVP-B)

| Capability | Spec | Used by |
|---|---|---|
| `core` (incl. EventSource push) | RFC 8620 | all |
| `mail` with `maxMailboxesPerEmail = null` | RFC 8621 | webmail |
| `submission` (`sendAt`, `undoStatus`, FUTURERELEASE) | RFC 8621 / 4865 | undo and scheduled send |
| `vacationresponse` | RFC 8621 | settings |
| `quota` | RFC 9425 | settings |
| `sieve` | RFC 9661 | filters |
| `contacts` (JSContact via the calcard fork) | RFC 9610 | autocomplete |
| `blob` | RFC 9404 | attachments |
| `websocket` | RFC 8887 | push alternative |
| MaskedEmail | Fastmail vendor spec | masked aliases |
| Private: `Email/unsubscribe` | Tabellarius | performs the RFC 8058 POST server-side through `fetch` (no user IP leak, no CORS), sets `$unsubscribed`; `mailto:` targets go through the queue |
| Private: `filename` filter condition | Tabellarius | Gmail `filename:` |

JMAP Calendars stays phase 4 (still a draft).

### 6.5 Authentication, sessions and origins

- **Auth service and credentials:** credential types are password, legacy hash (import), app password (scopes: `imap`, `smtp-submit`, `dav`, `jmap`, later `eas`; per device; revocable; last use shown), TOTP, passkey (WebAuthn: `webauthn-rs` license to confirm, else a maintained alternative), identity credential, and later OAuth tokens.
- **Rate limiting:** one limiter for every protocol, with exponential back-off, temporary blocks and uniform failure responses. Dummy-hash verification for unknown users avoids enumeration. Argon2id uses the OWASP baseline (m=19 MiB, t=2, p=1) under a concurrency semaphore.
- **Policy:** admins must use 2FA. Mailbox users are strongly prompted (on by default for new accounts created through the portal). **Once 2FA is on, the account password stops working on IMAP, SMTP and DAV**, and only app passwords do.
- **Web sessions:** `__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Strict`, idle and absolute timeouts, session list with remote revoke, and step-up re-auth for sensitive changes. JMAP POSTs from the webmail also require a custom header and `Origin` check. Third-party JMAP clients use `Authorization: Bearer`/`Basic` with app passwords. Push endpoints check `Origin`.
- **Three hosts (decided now, because retrofitting is expensive):**
  - `mail.<domain>` (webmail, JMAP, DAV, portal, autoconfig);
  - **`content.<mail-host>`** for message bodies, attachments, calendar descriptions and downloads. It receives no cookies (host-only `__Host-` cookies on the main host never reach it). Downloads use short-lived signed URLs in the JMAP `downloadUrl` template. Organisations can configure a separate registrable domain for full site isolation;
  - the admin listener (`127.0.0.1:9443` by default).

  Setup generates the DNS record for the content host, and ACME includes it as a SAN from M3.
- **Persistence controls** (security report): forwarding, Sieve redirects, app passwords and sessions are visible in one place and logged in the audit trail. A new one notifies the user.

### 6.6 HTTP surface and asset shipping

- **Public listener (443, plus 80 for HTTP-01 and redirects):** webmail, portal, JMAP, `/dav` with `/.well-known/caldav` and `/.well-known/carddav`, the List-Unsubscribe endpoint for list identities, and MTA-STS policy on `mta-sts.<domain>`.
- **Client autoconfiguration** (all cheap, all in MVP-A): Mozilla autoconfig on `autoconfig.<domain>`, RFC 6186 SRV records (`_imaps`, `_submissions`, `_caldavs`, `_carddavs`), Apple `.mobileconfig` (mail + CalDAV + CardDAV in one profile, with an app password generated for it), and Microsoft Autodiscover for Outlook IMAP. EAS Autodiscover comes in phase 2.
- **Assets:** hashed Vite filenames; Brotli and gzip variants built ahead of time; `Cache-Control: immutable`; per-request CSP nonce.

---

## 7. Configuration, TLS/ACME, DNS checks, migration, packaging, release

### 7.1 Configuration

Unchanged from revision 1: a minimal bootstrap TOML (data directory, hostname, listeners, admin listener, log level). Everything else lives in `global.db`, edited through the console, API or CLI with an audit trail, and can be exported and imported as TOML with a diff preview. Good defaults are code.

### 7.2 Setup flow

`tabellarius setup` (also a first-run page):

1. Hostname, first domain, admin password + TOTP or passkey enrolment, ACME contact.
2. **Master key:** created and installed as an encrypted systemd credential. A recovery bundle is printed, and setup does not continue until the operator confirms it is stored offline.
3. Preflight: outbound port 25 reachable, PTR resolves to a name that resolves back to the IP (Gmail requirement), own IP on blocklists, inbound ports reachable (optional external check, off by default).
4. Generate DKIM keys and the records: SPF, DKIM, DMARC per RFC 9989 (start at `p=none` with `rua`, guided ramp to `quarantine` and `reject`), MTA-STS policy and TXT, TLS-RPT, autoconfig and SRV records, content host, CAA, TLSA when DNSSEC is on.
5. Print the exact records. With a DNS provider API (Cloudflare, OVH, Route53, Aliyun from `lorica-acme`; `dns-update` (Apache-2.0 OR MIT) is an alternative source of providers), offer to create them.
6. Verify, record, re-check daily, and alert through `notify` on drift.

### 7.3 TLS, crypto provider and ACME

**One provider for the whole binary: rustls with aws-lc-rs.**

- Why: X25519MLKEM768 is on by default in rustls with aws-lc-rs (and preferred in 0.23.48). `mail-auth` and `mail-send` default to aws-lc. Hickory has `dnssec-aws-lc-rs`. DKIM2's ML-DSA-44 is available through aws-lc. `ring` has no ML-KEM and has had no release in 2026 under a single owner.
- Enforcement: `cargo deny` `[bans]` denies `ring` (the mirror image of Lorica's audit rule M-6, which keeps ring and bans aws-lc). Every dependency is configured with `default-features = false` and the aws-lc feature. Any dependency that cannot drop ring is replaced.
- What it gives up: alignment with Lorica's audited choice. It also adds a C/assembly build (aws-lc-sys may need CMake and a C toolchain in the Docker build image), a slightly larger binary, and a larger C component in the trusted base. In exchange, post-quantum key exchange works by default today, and there is one provider instead of two.

**Consequence for Lorica reuse:**

- The vendored `lorica-tls` Lorica-owned files use ring in a handful of places: `rustls::crypto::ring::sign::any_supported_type` and `default_provider()` in `cert_resolver.rs` and `http_client.rs`, `ring::digest` for leaf fingerprints in `cert_resolver.rs` and `lib.rs`.
- The vendored `lorica-acme` uses `ring::digest` in `driver.rs`, `ring::hmac` and `ring::rand` in the Aliyun challenger, `ring::digest` SHA-1 in the OVH challenger, and instant-acme's `ring` feature.
- About a dozen call sites, with aws-lc-rs exposing a ring-compatible API (`aws_lc_rs::digest`, `hmac`, `rand`). The port is mechanical, fits in M3, and goes in the provenance table.
- The useful part of Lorica's `http_client` design carries over unchanged: every outbound client is handed a preconfigured TLS config, so no dependency picks a provider of its own.
- Swapping `lorica-error` for our error type stays as planned. Lorica itself is not changed; whether Lorica should also move to aws-lc for PQ is a separate question for that project.

**Other TLS decisions:**

- **Certificates:** classical (ECDSA P-256 by default) for the foreseeable future, since there is no PQ WebPKI before Merkle Tree Certificates (2027+). Certificate and ACME code must not assume a fixed key type.
- **Certificate set:** MX hostname, webmail host, content host, `mta-sts.`, `autoconfig.` per domain, grouped into SAN certificates.
- **DANE-safe rotation** (unchanged): the MX key is reused across renewals; TLSA "current + next" is published before a yearly key rotation.
- **TLS-ALPN-01** is added for hosts without port 80.
- **Protocol floor:** TLS 1.2 minimum, 1.3 preferred. One config module holds groups and suites so an interop incident is a setting, not a release.

### 7.4 Modoboa importer

Unchanged plan, with security additions:

| Data | Method |
|---|---|
| Domains, mailboxes, aliases, quotas | Modoboa CSV export, or read-only DB connection (decided at the M10 spike) |
| Password hashes | Imported verbatim as PHC/crypt strings. Verified with the matching legacy algorithm (`{SHA512-CRYPT}`, `{BLF-CRYPT}`; bcrypt's 72-byte limit noted) and rehashed to argon2id on first login. Weak schemes (plain, MD5-crypt, unsalted SHA) imported but flagged. The admin console shows the share of legacy hashes and can force a reset after N days. The exact schemes come from the owner's database |
| Mail | Maildir import preserving flags, keywords, **UIDVALIDITY and UIDs from `dovecot-uidlist`**; IMAP pull with a master user as fallback. Everything is re-encrypted into the account blob store |
| Sieve, calendars and contacts (Radicale), DKIM keys (same selectors) | As before |
| Spam training | Bayes bootstrap from Junk and Inbox/Archive; correspondents table seeded from Sent |

The importer is idempotent with delta re-runs and a dry-run report.

### 7.5 Packaging, upgrades, release pipeline (CRA-shaped)

- **Packaging** reused from Lorica: `dist/` build scripts, the `.deb`/`.rpm` spec, APT/DNF repositories on GitHub Pages, package-upgrade tests, and `tag-release.yml` (signed tags minted by a gated workflow). The systemd unit is derived from `lorica.service`, adding `LoadCredentialEncrypted` for the master key, the mail ports and `MemoryMax`.
- **Upgrades** are restarts with automatic pre-migration snapshots, forward-only migrations, refusal to run against a newer schema, and versioned op formats.
- **Release and disclosure pipeline, in place before the first public release (M11):**
  - `SECURITY.md`, GitHub private vulnerability reporting, advisories with CVEs through the GitHub CNA, a triage SLA, a stated support period per release line;
  - CycloneDX SBOM per release asset, `cargo-auditable` builds;
  - GitHub artifact attestations (Sigstore) aiming at SLSA Build L2/L3 through an isolated reusable workflow, plus signed packages;
  - OpenSSF Scorecard, pinned actions, least-privilege tokens;
  - `cargo deny` (Lorica's license allowlist, AGPL/GPL denied, unknown git sources denied, `ring` banned) and `cargo audit` on every PR and daily on `main`;
  - committed `Cargo.lock`, `--locked` builds, review of `build.rs` and proc-macro changes on every bump, a cooldown before adopting fresh releases;
  - the Lorica audit practice (per-release security review document).
  - Phase 2: `cargo-vet` with imported audit sets, reproducible-build verification, a funded external audit, an OSS-Fuzz application.
- **CRA stance:** a non-monetised Apache-2.0 project published by an individual is outside the CRA. The pipeline above lets a future monetising entity (paid support, hosting) comply without retrofitting, and NIS2-regulated adopters will ask for the same artefacts. Whether the owner ever intends paid support is an owner decision (section 12.3).

---

## 8. Testing strategy

### 8.1 Unit and property tests

As in revision 1 (store invariants, op-log determinism, IMAP sequence mapping, query differential tests against a naive evaluator, Sieve termination), plus:

- **crypto:** envelope round trip for every `fmt`/`alg`, decrypt with rotated `kid`, tamper detection per chunk, KEK rotation re-wraps all DEKs, rehash-on-login;
- **lifecycle:** after account deletion, a scan of every registered store finds no rows, no files and no live DEK for the account; a CI check rejects unregistered tables;
- **auth policy:** an account with 2FA cannot authenticate on IMAP, SMTP or DAV with its password; the rate limiter is shared across protocols;
- **MIME:** a crafted message with cyclic `message/rfc822` nesting (CVE-2026-26312 shape) terminates within the limits.

### 8.2 Fuzzing (every parser) and differential tests

`cargo-fuzz` targets in `fuzz/`, run in CI (ClusterFuzzLite) with corpora in the repository:

- SMTP commands and DATA/BDAT framing, the STARTTLS transition, IMAP commands (including literals);
- MIME traversal and the HTML/CSS sanitiser (property: no script-capable construct, no un-rewritten URL);
- DKIM/SPF/DMARC/ARC records through `mail-auth`, DSN and ARF, Sieve parser and interpreter, the search grammar, JMAP JSON;
- WebDAV XML, iCalendar and vCard through the calcard fork (with RRULE expansion caps);
- importers, bounce tokens, autoconfig and MTA-STS policies, the encrypted blob header; WBXML in phase 2.

**Differential tests** run Tabellarius' SMTP framing, MIME and IMAP parsing against Postfix and Dovecot behaviour on the same corpus. Disagreements are where smuggling-class bugs live. Before each release, an AI-assisted review pass runs over the parsers: others will run one too.

### 8.3 Protocol conformance

| Protocol | Suite | How |
|---|---|---|
| IMAP | Dovecot `imaptest` (scripted + stress) | Docker, CI scripted, nightly stress |
| JMAP | Fastmail JMAP test suite; Stalwart's public test client if still published (its server tests are now private) as black-box tools; `jmap-client` as dev-dependency | Docker, nightly |
| CalDAV/CardDAV | CalDAVTester, the `caldav` Python server tester, `libdav` client tests | Docker, nightly |
| Sieve | Pigeonhole test scripts as data (license still to check) plus RFC examples | in-repo runner |
| SMTP | `swaks` scenarios incl. smuggling vectors, Postfix peer both ways | e2e |
| DKIM/SPF/DMARC | RFC vectors incl. RFC 9989 tree-walk cases, openspf suite | unit |
| MTA-STS/DANE/TLS-RPT | local signed zone (Unbound or Knot), TLSA good/bad/rollover, report generation | e2e |
| PQ TLS interop | handshake matrix against Postfix 3.11 (PQ), older Postfix, OpenSSL 3.5 `s_server`, a middlebox that drops large ClientHellos; classical retry path | e2e |

### 8.4 Interop and e2e

- Lorica's `tests-e2e-docker` model: Postfix peer, Unbound, Pebble (ACME), Modoboa fixture, scripted clients.
- Scenarios now include: 2FA + app-password flow, crypto-shredding of a deleted account in a backup, encrypted backup restore with the recovery bundle, list-identity unsubscribe end to end, forward to an external domain with SRS + ARC verified at the receiver, the content-origin cookie isolation check.
- Manual real-client checklist per release: Thunderbird, Thunderbird Android, **Gmail app on Android (IMAP)**, iOS Mail/Calendar/Contacts via mobileconfig, DAVx5, Apple Calendar.
- Phase 2: an automated **Gmail app regression suite** for EAS in an Android emulator against the current Gmail APK (nightly on a self-hosted runner), because the Gmail app's EAS client regressed twice in 2025-2026.

### 8.5 Spam efficacy

Offline corpus replay (private corpus kept out of the repo, public corpora for regression), an LLM-rewritten phishing set to verify that L3/L5 catch what Bayes misses, shadow mode before cutover, and the product's weekly metric in production.

### 8.6 Load, memory, crash

Unchanged: a 256 MB cgroup memory gate (50 accounts, 150 push/IDLE sessions), throughput targets (10 messages/s inbound with full pipeline; p99 `Email/query` under 100 ms on 50k messages), a SIGKILL crash loop followed by `tabellarius check`. Added: a login flood test (argon2 semaphore holds memory) and an encryption overhead measurement (ingest and FETCH with and without blob encryption).

---

## 9. Delivery plan

### 9.1 Effort scale (corrected)

Sizes are **owner-weeks**: weeks of the owner's own time, working in orchestrator mode with AI agents implementing on disjoint crates, already counting the agents' speed-up. **S** = 1 to 2, **M** = 3 to 5, **L** = 6 to 10, **XL** = 12 to 20. Calendar time = sum / availability. At about 44 productive weeks a year full time, 44 owner-weeks is one calendar year.

Revision 1 said "65 to 90 weeks, roughly 9 to 12 months to cutover". That conversion was wrong: it applied the agent speed-up twice. The corrected and enlarged figures are below.

### 9.2 MVP line

**Kept: MVP-A (cutover) before MVP-B (webmail).** The research reinforces it in one direction and qualifies it in another:

- The Gmail Android app adds a self-hosted account as plain IMAP with an app password. With MVP-A's app passwords, autoconfig and IMAP, the owner's phone works for mail from the cutover (calendar and contacts through DAVx5).
- Gmailify and POP fetch are ending (January 2027), so the webmail is the product's main differentiator against "forward to Gmail". MVP-B should therefore start immediately after cutover, not drift into phase 3.

**Gives up:** the owner keeps third-party clients for roughly a year after cutover.

### 9.3 MVP milestones (revised)

| # | Milestone | Content | Size (owner-weeks) | Change vs r1 | Exit criterion |
|---|---|---|---|---|---|
| M0 | Foundations, forks, supply chain, spikes | Workspace; CI from Lorica plus SBOM, attestations, Scorecard, `cargo deny` with `ring` banned; aws-lc-rs build in Docker; **fork intake**: `smtp-proto` 0.2.5 (smuggling audit, fuzz), `calcard` 0.3.14 and `jmap-tools` 0.1.8 (import, provenance, fuzz harness), `mail-auth` 0.13.3 report module; exact pins and mirror for `mail-parser`/`mail-builder`/`mail-auth`; checks: `mail-auth` RFC 9989 support, `mail-parser` 1.0.4 on the CVE-2026-26312 shape, `webauthn-rs` license, Pigeonhole license; first `imap-codec` upstream PRs opened; spikes S1 to S6 | **L (6-8)** | was M (3-5) | Spikes answered; ADRs 3, 5, 26 confirmed or revised |
| M1 | Store core | DBs, migrations, op log, `seq`, memberships/UIDs/modseq, threads, quotas, event bus; **keyring, envelope-encrypted blobs, crypto agility headers, rotation jobs**; **data inventory, retention sweeper, per-account deletion**; encrypted backup/restore/check | **XL (10-14)** | was L (6-10) | Determinism, crash loop, crypto and lifecycle tests green |
| M2 | Directory, auth, inbound SMTP | Directory and masked aliases; **auth service** (typed credentials, argon2 semaphore, legacy verifiers, app passwords, TOTP, one rate limiter, 2FA policy); SMTP inbound on the fork with smuggling defenses and STARTTLS discard; SPF/DKIM/ARC-verify; **DMARC per RFC 9989** (own layer if needed); cycle-safe MIME; delivery to Inbox | **L (6-8)** | was M (3-5) | e2e: Postfix delivers; smuggling vectors rejected |
| M3 | TLS, ACME, setup, DNS checks | Vendored tls/acme **ported to aws-lc-rs**, PQ groups, DANE verifier, TLS-ALPN-01; setup incl. master key and recovery bundle; DNS records incl. content host and SRV; autoconfig, mobileconfig, Autodiscover (IMAP) | M (4-5) | content | Fresh VM to valid certs and green DNS report |
| M4a | imap-codec upstream work | CONDSTORE/QRESYNC completion, IMAP4rev2 types, ID, LIST-EXTENDED; fork if review stalls past the time box | **M (3-5)** | new | Merged upstream or carried in `third_party/` |
| M4 | IMAP server | rev1/rev2, IDLE, CONDSTORE, QRESYNC, MOVE, UIDPLUS, SPECIAL-USE incl. RFC 9979 attributes, LIST-EXTENDED/STATUS, ESEARCH, LITERAL+, NAMESPACE, ID, ENABLE, QUOTA, SEARCH via FTS5 with complexity budgets, APPEND, optional `\All` | XL (12-16) | | imaptest passes; Thunderbird, iOS Mail and Gmail app (IMAP) in daily use on a test domain |
| M5 | Submission, queue, outbound, identities | Submission (465 first), DKIM, queue with future-proof metadata, MX/MTA-STS (via `fetch`)/DANE, PQ classical retry, DSN, **TLS-RPT sending**, delivery history with provider-code decoding, identities incl. **list type** (List-Unsubscribe endpoint, suppression), bounce tokens, SRS + ARC seal on forwards | **L (8-10)** | was L (6-10), more content | **First production use:** automated senders relay through Tabellarius |
| M6 | Antispam | L1-L6 incl. **relationship layer, UTS #39 lookalikes, display-name impersonation, hidden text**, TLSH, Bayes, op-log learning, metric, `$canunsubscribe` marking, shadow mode, corpus harness incl. LLM-rewritten set | L (8-10) | content | Shadow mode meets the target on real traffic for 2 weeks |
| M7 | Sieve | Interpreter with step limits, vacation, extensions as in r1, scripts managed through the portal | L (6-8) | | Pigeonhole-derived tests pass |
| M8 | CalDAV/CardDAV | On the calcard fork (hardened RRULE expansion), sync-collection, collected-recipients book, DAVx5/iOS/Thunderbird | L (8-10) | fork reduces parsing work, hardening adds | Clients sync; CalDAVTester core set |
| M9 | Admin console + account portal | Admin as in r1, plus the **account self-service portal** (2FA TOTP + passkeys, app passwords, sessions, forwarding/redirect visibility, masked aliases, vacation, step-up, notifications) | **L (6-9)** | was M (3-5) | Owner manages everything without CLI |
| M10 | Modoboa importer | As in r1, plus legacy-hash flags and re-encryption | M (4-5) | | Full dry run on a copy of the owner's server |
| M11 | Hardening, release pipeline, cutover | Packaging, upgrade tests, memory gate, crash loop, threat model, security review, `SECURITY.md`, private reporting, support policy, docs | M (4-6) | | **MX to Tabellarius, Modoboa shut down (MVP-A)** |
| | **MVP-A subtotal** | | **85-114** | was 65-90 | about 2 to 2.6 years full time |
| M12 | JMAP server | Core, Mail, Submission (`sendAt`, undo, scheduled), Vacation, Quota, Sieve, **Contacts (RFC 9610)**, Blob, MaskedEmail, `Email/unsubscribe` via `fetch`, push, signed download URLs on the content origin | L (8-10) | | JMAP suites pass |
| M13 | Webmail core | Threads, sanitised reading on the content origin, compose, search with operators, undo + **scheduled send**, **core shortcuts**, **one-click unsubscribe**, archive/star/spam | XL (14-18) | split from r1's XL | Owner reads and writes mail daily in it |
| M14 | Webmail table stakes | Signatures/send-as, vacation, filters editor, autocomplete, drafts autosave, image blocking with per-sender allow, dark mode, quota, settings absorbing the portal | M (4-6) | new | 4 weeks of daily use without falling back to another client |
| | **MVP-B subtotal** | | **26-34** | was 30-40 incl. M12 | about 7 to 9 months full time |
| | **Total MVP** | | **111-148** | was 95-130 | about 2.5 to 3.4 years full time |

**Critical path:** M0 → M1 → M2 → M4a → M4 → M6 → M10 → M11. M3 precedes any public exposure (M5). M5, M7, M8 and M9 interleave with M4 and M6, with agents working on disjoint crates.

**Scope lever (owner decision, section 12.3):** moving M8 (CalDAV/CardDAV, 8-10 weeks) to just after cutover while a standalone Radicale serves calendars and contacts for a few months shortens MVP-A to about 77-104 owner-weeks. That gets Postfix, Dovecot and the leaky spam filter out of production about two months earlier. It bends the "DAV in MVP" decision in sequencing only. I recommend it if the effort figure is a problem, and not otherwise.

### 9.4 Phases after the MVP

| Phase | Content | Size | Notes |
|---|---|---|---|
| 2, the phone | **Gate: EAS patent and IP review first.** EAS **14.1 and 16.1** (own WBXML codec on `quick-xml`; Provision, FolderSync, Sync for mail/calendar/contacts, Ping, ItemOperations, SendMail, SmartReply/Forward, MoveItems feeding Junk ops, Autodiscover), app-password auth, device list and remote wipe semantics; **Gmail app regression suite**; **DAVx5 stays the documented fallback**. Plus ManageSieve, POP3, REQUIRETLS advertisement, HTTP send API, attachment text indexing in the sandbox, `cargo-vet`, reproducible builds, external audit | EAS XL+ (16-24), rest M | Microsoft requires EAS 16.1 on its own services; the Gmail app's 16.1 support is unverified, so both versions are tested |
| 3, Gmail parity | Labels UI, filters from a message with "apply to existing", snooze (`Snoozed` mailbox + scheduler + `$new`), templates, category tabs (multi-class on spam features), Manage subscriptions, mute, nudges, multiple inboxes, Web Push + PWA, image proxy (via `fetch`), emoji reactions display, calendar invite cards, full shortcuts, identity per-provider volume counters, ARF parsing | L to XL | Store already supports it |
| 4, organisation | Multi-tenancy, OIDC SSO and OAuth AS with OAUTHBEARER (mailmaint profile), LDAP, shared mailboxes and calendars (IMAP ACL, JMAP sharing), undelete UI (blob grace to retention), delivery dashboard, DMARC (RFC 9990/9991) and TLS-RPT ingestion and dashboards (reports fork), SIEM audit export, local classifier in the sandbox, opt-in PGP/S-MIME on delivery with RFC 9980 PQ keys, JMAP Calendars when published | XL | Hooks laid in the MVP |
| Maturity, HA | Warm standby by encrypted op-log shipping, then automatic failover (`openraft`), Lorica cluster transport | XL | Queues node-local first |
| Watch | DKIM2 (ML-DSA-44) at WG last call, ARC to Historic, CABF/MTC PQ certificates, ML-DSA in rustls/aws-lc-rs | | DKIM module and queue hop chain are ready |

---

## 10. Architecture decisions (ADR list)

| # | Decision | Recommendation | Why | Gives up |
|---|---|---|---|---|
| 1 | Process model | One process, one Tokio runtime, task per connection; no N-worker mode | Stateful single-writer storage and one cross-protocol rate limiter make N workers a distributed-state problem | Per-worker crash isolation |
| 2 | Isolation and AI boundary | Sandboxed helper (same binary, seccomp, rlimits) for risky decoders and the local model; the model is a pure classifier: no tools, no network, score only, hidden text stripped | Contains decoders, keeps heavy memory out of the budget, closes the prompt-injection path by construction | IPC cost; no generative AI features without a new decision |
| 3 | Storage engine | SQLite WAL (bundled `rusqlite`), one DB per account + global + queue; confirmed by bake-off S1 with a written decision rule | Indexes, transactions and FTS5 serve IMAP, JMAP and Gmail operators with far less code and the best crash record | A C storage engine in the trusted base; tantivy-grade ranking |
| 4 | Blob storage | Immutable files encrypted per account, keyed HMAC ids, deferred deletion | Crypto-shredding, no content-confirmation via file names, crash-safe ordering, undelete foundation | Cross-recipient dedupe (r1's hardlinks) and some disk |
| 5 | Full-text search | FTS5 in the account DB, same transaction | Index never drifts, no extra RAM | Stemming, typo tolerance, relevance ranking |
| 6 | Change tracking | One `seq` per account for JMAP, IMAP, DAV, EAS | One mechanism, one compaction policy | Per-type state granularity |
| 7 | Write path | Deterministic versioned op log | Replication, learning, audit, derived indexes become consumers | Write-path ceremony |
| 8 | Mail model | Multi-mailbox membership, UID per membership, Gmail IMAP semantics, RFC 9979 names | Labels without migration; standard names instead of private ones | Strict RFC copy semantics |
| 9 | Threading | Assign at insert, never merge | Stable immutable `threadId` | A few split conversations |
| 10 | Spam architecture | Explainable layers; relationship and lookalike layer strengthened; per-mailbox Bayes; learning from op-log Junk moves | Works out of the box, resists LLM wording where Bayes alone does not | The ceiling of learned models until phase 4 |
| 11 | SMTP-time rejection | Reject on global high-confidence signals only | No backscatter | Per-recipient rejection |
| 12 | Search syntax | Gmail operators parsed client-side into JMAP filters; one server engine; private `filename` filter | Standards-only server | Operator syntax for third-party JMAP clients |
| 13 | Undo and scheduled send | `hold_until` queue entries, `Scheduled` mailbox, DKIM at release; both in MVP-B | One restart-safe mechanism | The undo window delays every send |
| 14 | Bounce attribution | Signed `b+<token>@domain` return path | Exact attribution, forged bounces dropped, feeds suppression | Unusual Return-Path |
| 15 | Authentication | One auth service, typed credentials, one rate limiter, argon2 semaphore; TOTP + passkeys + scoped app passwords in MVP-A; 2FA on means app passwords only on IMAP/SMTP/DAV | Closes the legacy-protocol MFA bypass; matches how the Gmail app adds accounts | Users must create app passwords per device |
| 16 | HTTP layout and origins | Webmail host, separate cookieless content host with signed URLs, admin on localhost; all in DNS/ACME from M3 | Hostile content can never run in the app origin; retrofitting the origin split is costly | One extra DNS record and SAN; a separate registrable domain is optional |
| 17 | Frontend | Svelte 5 + Vite SPAs (portal/admin, webmail), embedded, CSP nonce | Lorica's stack and tooling | React's mail-editor ecosystem |
| 18 | Lorica reuse | Vendor with provenance: `lorica-acme`, Lorica-owned `lorica-tls` files, dashboard crate, `lorica-notify`, worker primitives, `dist/`, CI, fuzz and release workflows; ported to aws-lc-rs | Small, loosely coupled pieces; independent release cadences | Manual fix porting between projects |
| 19 | Configuration | Minimal TOML, the rest in `global.db`, TOML export/import | Lorica's model | Config file as source of truth |
| 20 | Directory | Built-in, behind a trait for LDAP/OIDC | Self-contained MVP | Day-one enterprise directory |
| 21 | Upgrades | Restart-based, pre-migration snapshots, forward-only | Stores cannot be shared across an overlap | 1 to 2 s outage |
| 22 | DANE with ACME | Reuse MX key across renewals, pre-published TLSA | DANE survives 60-day renewals | Key rotation frequency |
| 23 | Release shape | MVP-A (cutover) before MVP-B (webmail), MVP-B right after | Modoboa leaves earlier; the phone works over IMAP + app passwords | A year on third-party clients |
| 24 | Crypto provider | rustls + aws-lc-rs for the whole binary, X25519MLKEM768 default, classical retry on outbound handshake failure, `ring` banned | PQ key exchange by default; one provider shared with `mail-auth` and hickory DNSSEC; ML-DSA path for DKIM2 | Lorica's ring alignment (audit M-6), a C build dependency, binary size |
| 25 | Third-party code | In-tree forks of `smtp-proto` 0.2.5, `calcard` 0.3.14, `jmap-tools` 0.1.8, `mail-auth` 0.13.3 reports; exact pins, mirror, fuzzing and fork triggers for `mail-parser`/`mail-builder`/`mail-auth`; `imap-codec` upstream contributions with a 6-week fork time box | Upstreams moved to AGPL on 2026-10-26; owning permissive forks is the only safe path; contributing to `imap-codec` keeps one shared codec | About 50k lines of forked code to maintain (calcard is 39k) |
| 26 | Encryption at rest | Envelope encryption, per-account DEK under a systemd-credential KEK, crypto agility headers, rotation jobs, encrypted backups and replicas, crypto-shredding; live DB page cipher if S2 confirms, else FDE | Keeps search, spam learning, Sieve and webmail working while protecting backups and enabling GDPR erasure | CPU per read/write; lost master key plus lost recovery bundle means lost data |
| 27 | Data lifecycle | Data inventory registry with retention and deletion hooks per store, enforced by CI | GDPR storage limitation and erasure by design | Ceremony for every new table |
| 28 | SMTP input strictness | CRLF-only end of data, bare LF/CR rejected, STARTTLS buffer discard, implicit TLS preferred, no PREAUTH, outbound CRLF normalisation | Smuggling and NO STARTTLS bug classes closed by design | Rejects mail from a few broken senders (bare LF) |
| 29 | Mail authentication standards | DMARC per RFC 9989 (own policy layer if needed), ARC verify as weak signal and seal on forwards only, SRS mandatory on forwards, DKIM module ready for DKIM2 | Current standards; forwarding to Gmail keeps working | A little ARC work that DKIM2 will supersede |
| 30 | Queue metadata | TLS requirement and outcome, DSN parameters, auth results, hop chain stored from day one | REQUIRETLS, DKIM2 and TLS-RPT become additive | Slightly wider rows |
| 31 | Outbound fetching | One SSRF-safe `fetch` client for MTA-STS, one-click unsubscribe and the image proxy; unsubscribe POST done server-side | No user IP leak, no CORS, one place to harden | Server makes outbound HTTP requests on user action |
| 32 | Release pipeline | CRA-shaped from the first public release: SBOM, cargo-auditable, attestations, Scorecard, private reporting, advisories, support period | Exempt today, ready if monetised, expected by NIS2 adopters | CI time and process upkeep |

---

## 11. Top risks and the cheapest spike that retires each

| # | Risk | Spike | Cost | Retires |
|---|---|---|---|---|
| S1 | Storage misses memory, latency or crash targets, or the redb + tantivy alternative is clearly better | **Bake-off** of both behind one store API slice, measuring the five items of section 3.1 with the written decision rule | 2 to 2.5 weeks (M0) | ADR 3, 5 |
| S2 | No page-level encryption for SQLite without OpenSSL, leaving FTS text in clear on disk | Build `libsqlite3-sys` with SQLite3 Multiple Ciphers (or equivalent) in the Docker image, measure overhead, confirm license | 2 to 3 days | ADR 26 (live DB part) |
| S3 | aws-lc-sys build friction, binary size, PQ ClientHello breaking SMTP delivery to some MX | Build in the CI image; handshake matrix against major providers and Postfix versions; validate the classical retry | 2 to 3 days | ADR 24 |
| S4 | Idle memory above 256 MB | Skeleton with all listeners (axum, rustls/aws-lc, rusqlite, hickory DNSSEC), 150 TLS sessions, 50 opened accounts; compare allocators | 3 days | Budget, allocator |
| S5 | IMAP interop and shared-flags COPY semantics; `imap-codec` gaps | Minimal IMAP server over the S1 store with Thunderbird, iOS Mail and the Gmail app (IMAP) for a week; imaptest; first upstream PR | 2 weeks | ADR 8, ADR 25 (imap part) |
| S6 | `mail-auth` lacks RFC 9989; `mail-parser` 1.0.4 still produces cyclic structures | Feed RFC 9989 vectors and a crafted cyclic `message/rfc822` message | Hours to 1 day | DMARC layer scope, MIME guard |
| 7 | `imap-codec` upstream review stalls | PRs opened in M0, time box of 6 weeks, then in-tree fork | none upfront | M4a slip |
| 8 | Owning 50k lines of forks (calcard above all) | Trim calcard to used paths in M0, fuzz harness from day one, RRULE caps | inside M0/M8 | Maintenance load |
| 9 | Remaining Stalwart crates move features to AGPL | Exact pins, mirror, fork triggers, own fuzzing | continuous | Supply chain |
| 10 | Spam target missed on real traffic | Shadow mode (Postfix copies inbound to Tabellarius), plus an LLM-rewritten phishing set | inside M6 | ADR 10 |
| 11 | The owner's VPS cannot send on port 25, bad PTR, listed IP | Provider check, PTR, blocklists, test sends to Gmail and Outlook | 1 hour | M5 precondition |
| 12 | Webmail XSS and CSS attacks (Roundcube, Zimbra, PortSwigger 2026) | Sanitiser + CSS allowlist + sandbox + content origin against an XSS/CSS payload corpus and real newsletters | 3 to 4 days at M13 start | Rendering design |
| 13 | Master key loss makes encrypted backups useless | Setup refuses to continue without recovery-bundle confirmation; restore drill in e2e | inside M1/M3 | ADR 26 operability |
| 14 | Schedule: about 2 to 2.6 years full time to cutover | MVP-A/B split, optional DAV-after-cutover lever, M5 production use early, strict exit criteria | none | Motivation risk |
| 15 | EAS patents; the Gmail app's EAS fragility | IP notice reading before phase 2; emulator regression suite; DAVx5 fallback documented | 2 to 3 days + phase 2 work | Phase 2 headline |
| 16 | Pigeonhole and `webauthn-rs` licenses unsuitable | License check in M0 | hours | Sieve test corpus, passkey crate |

---

## 12. What research settled and what stays open

### 12.1 Settled by the research

| Revision 1 open item | Resolution |
|---|---|
| Storage engine | SQLite + FTS5 kept against redb + tantivy, on the merits; bake-off S1 decides with a written rule (ADR 3, 5) |
| IMAP codec | `imap-codec`/`imap-types` 2.0 alpha, exact pin, upstream work on CONDSTORE/QRESYNC/rev2/ID/LIST-EXTENDED (M4a), fork after a 6-week time box (ADR 25) |
| Stalwart mail crates | `mail-parser`, `mail-builder`, `mail-auth` depend, pinned, fork-ready; `smtp-proto`, `calcard`, `jmap-tools`, `mail-auth` reports forked at last permissive versions (ADR 25) |
| DNS with DNSSEC | `hickory-resolver` with `dnssec-aws-lc-rs`; `domain` (NLnet Labs) as fallback |
| iCal/vCard/XML | `calcard` fork + `quick-xml`; `dav-server` as reading material |
| HTML sanitiser | `ammonia` (minimal tags, advisories tracked) + `lol_html` + `html2text` + CSS allowlist; `css-inline` for `<style>` |
| Password verifiers | `argon2`, `sha-crypt`, `bcrypt` (RustCrypto); Modoboa's actual schemes read from the owner's DB at M10 |
| Regex for Sieve | `regex` (linear time) |
| Local model runtime | `tract-onnx` in the sandbox (pure Rust; `ort` rejected because it needs the ONNX Runtime library) |
| WBXML | none exists: build on `quick-xml` (phase 2) |
| Antispam building blocks | own Bayes (Rspamd as code source), `tlsh2`, `psl`, `linkify`, `imagesize`, `infer`, `whichlang` |
| Outbound MTA code source | KumoMTA (Apache-2.0) per file for queue, retry, bounce classification, MTA-STS; mox (MIT) for design |
| Gmail MVP scope | top 3 + scheduled send + core shortcuts + one-click unsubscribe + table stakes (section 6.2) |
| Undo window | default 10 s, configurable 5 to 30 s (Gmail range) |
| Labels semantics | Gmail IMAP semantics, storage multi-membership from day one; Archive removes the Inbox membership |
| Snooze, categories hooks | `Snoozed` mailbox + scheduler + `$new`; multi-class classifier on spam features (phase 3) |
| Crypto provider and PQ | aws-lc-rs project-wide, X25519MLKEM768 default (ADR 24) |
| Encryption at rest | envelope, server-readable, per-account keys, crypto-shredding (ADR 26) |
| Auth defaults | TOTP + passkeys + app passwords in MVP-A, admin 2FA mandatory, 2FA => app passwords only (ADR 15) |
| CRA | outside scope while non-monetised; pipeline built CRA-shaped anyway (ADR 32) |
| AI-era threats | relationship and lookalike layer (ADR 10); pure-classifier AI boundary (ADR 2); differential fuzzing and AI-assisted review of parsers |
| DMARC/ARC | RFC 9989; ARC verify-only weak signal, seal on forwards only (ADR 29) |
| S/MIME and OpenPGP | out of the MVP; opt-in encryption on delivery with RFC 9980 PQ keys in phase 3/4; `smimeverify` display later |

### 12.2 Still to verify (small, scheduled in M0 unless noted)

- `mail-auth` 0.17 support for RFC 9989 (tree walk, `np`); if absent, our policy layer (S, in M2).
- `mail-parser` 1.0.4 behaviour on the CVE-2026-26312 message shape. OSV lists only the Stalwart server (0.13.0 to 0.15.4, fixed in 0.15.5) as affected, but the cyclic structure came from `mail-parser`. Our traversal guard applies regardless.
- SQLite page-level encryption route (S2).
- `webauthn-rs` license and maintenance; Pigeonhole test-script license.
- rustls control over the key-share order for the SMTP client (S3).
- Whether the Gmail app reads autoconfig, SRV or Autodiscover for "Other" accounts (publish all three anyway).
- Whether the Gmail app speaks EAS 16.1 (phase 2).
- Gmail 5.7.26/5.7.27 meanings for the provider-code decoder (M5).
- Modoboa's password schemes and export format on the owner's install (M10).
- DNSBL, URIBL and hash-list terms of use and what each query discloses (M6), with Spamhaus' free-use limits in mind; defaults on for lists whose terms allow it.

### 12.3 Owner decisions

1. **Accept the corrected effort** (85-114 owner-weeks to cutover, 111-148 to the webmail), or cut scope.
2. **MVP-A/MVP-B split** (recommended, kept), and the **DAV-after-cutover lever** (Radicale kept a few months; saves about 8-10 weeks on the cutover date).
3. **Content origin form:** `content.<mail-host>` subdomain by default (recommended) versus requiring a separate registrable domain.
4. **Master key custody:** systemd encrypted credential, TPM-bound when available (recommended), versus a root-only file; and acceptance that losing the key and its recovery bundle loses the data.
5. **2FA for mailbox users:** strongly prompted and on by default for new accounts (recommended), versus mandatory.
6. **Server-wide spam prior:** on for single-owner installs, opt-in for organisations (recommended).
7. **Commercial intent:** whether paid support or hosting is ever planned (decides CRA manufacturer status; the pipeline is ready either way).
8. **ManageSieve and POP3 in phase 2** (recommended), admin listener on localhost by default (recommended), CalDAV server-side scheduling out of the MVP (recommended).
9. **Git scope additions** `directory`, `mime`, `dist`, and moving masked aliases from `spam` to `directory`.
10. **Lorica follow-up (outside this project):** whether Lorica should also move from ring to aws-lc-rs for PQ, which would let the two projects share TLS code again.
