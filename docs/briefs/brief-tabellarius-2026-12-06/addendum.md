---
title: "Product Brief Addendum: Tabellarius"
created: 2026-12-06
updated: 2026-12-06
author: Romain G.
---

# Addendum: Tabellarius

Detail gathered while writing the brief, kept for the PRD and the architecture work. The full research reports of 2026-12-06 sit in `research/`: `crates.md` (Rust building blocks), `gmail.md` (Gmail features and context), `security.md` (security baseline), `architecture.md` (first architecture proposal). The research agents checked their facts against primary sources; the reports mark what they could not verify as UNVERIFIED.

## Landscape (as of 2026-12)

| Project | Language | License | Single binary | Webmail | Notes |
|---|---|---|---|---|---|
| Stalwart | Rust | AGPL-3.0 + SELv2 (commercial) | Yes | None official | IMAP4rev2, JMAP, SMTP, POP3, ManageSieve, CalDAV, CardDAV, WebDAV, EWS, ActiveSync. Feature-complete at the protocol level. Test suites and new feature work made private in 2026. |
| Bulwark | TypeScript | AGPL-3.0 | n/a | Is the webmail | Third-party JMAP webmail for Stalwart: mail, calendar, contacts, files, Gmail-style threads. |
| mox | Go | MIT | Yes | Basic, built in | Closest in philosophy and the main design reference; its code can be ported. Calendaring, Sieve, HTTP send API. |
| Modoboa | Python (Django) | ISC | No | Built in | Admin layer over Postfix, Dovecot, Rspamd or Amavis, Radicale. |
| Aerogramme | Rust | EUPL | n/a | No | IMAP only, encrypted mailboxes on Garage, built on `imap-codec`. Still active. |

New Rust mail servers seen in 2026 (inbuxa, madmail, tolk-jmap) are all AGPL, so they serve as reference only.

### Stalwart features reserved for the Enterprise edition

From stalw.art/compare: multi-tenancy with per-tenant quotas, per-domain directory backends, branding, account archiving and undelete, restore of deleted mail with metadata, AI spam classifier (cloud LLM providers), AI and LLM Sieve scripting, SCIM 2.0, LDAP failover, read replicas, sharded blob and in-memory stores, live telemetry, message delivery history, real-time dashboard, metric alerts. Add-ons: compliance (retention, legal hold, eDiscovery, journaling), lawful interception.

## Building blocks

Source: `research/crates.md`.

The October 2026 relicensing changed the picture. On 2026-10-24, `mail-auth` 0.14.0 moved its DMARC, ARF and TLS-RPT report code to the AGPL crate `smtp-report`. On 2026-10-26 (Stalwart v1.0.0), `smtp-proto`, `calcard`, `jmap-tools` and `sieve-rs` moved into the Stalwart monorepo as `AGPL-3.0-only OR LicenseRef-SEL`; `smtp-proto` is no longer published. None of Stalwart's server code was ever permissive, so there is no server to fork the way Lorica forked Pingora.

| Area | Crate | License | Decision |
|---|---|---|---|
| MIME parsing | `mail-parser` 1.0.4 | Apache-2.0 OR MIT | Depend, pinned, fork-ready (single owner) |
| Message building | `mail-builder` 2.0.1 | Apache-2.0 OR MIT | Depend, pinned, fork-ready |
| DKIM, SPF, DMARC, ARC | `mail-auth` 0.17.0 | Apache-2.0 OR MIT | Depend, pinned, fork-ready; check RFC 9989 support |
| DMARC and TLS-RPT reports | `mail-auth` 0.13.3 report module (last version before the move) | Apache-2.0 OR MIT | Fork in-tree |
| SMTP protocol | `smtp-proto` 0.2.5 | Apache-2.0 OR MIT | Fork in-tree (last permissive version) |
| iCalendar, vCard | `calcard` 0.3.14 (+ `jmap-tools` 0.1.8) | Apache-2.0 OR MIT | Fork in-tree |
| IMAP codec | `imap-codec` / `imap-types` 2.0.0-alpha | MIT OR Apache-2.0 | Depend and contribute IMAP4rev2, CONDSTORE, QRESYNC upstream; fork if review stalls past six weeks |
| DNS, DNSSEC, TLSA | `hickory-resolver` 0.26 | MIT OR Apache-2.0 | Depend |
| HTML sanitizing | `ammonia` 4.2 + `lol_html` 3.0 | MIT OR Apache-2.0 / BSD-3-Clause | Depend |
| Fuzzy hashing | `tlsh2` 1.1 | Apache-2.0 OR BSD-3-Clause | Depend or vendor |
| Local model (later) | `tract-onnx` 0.23 | MIT OR Apache-2.0 | Depend behind a feature flag |
| SMTP server and queue, IMAP, JMAP and DAV servers, Sieve, ManageSieve, antispam pipeline, MTA-STS and DANE, WBXML and EAS | none usable | - | Build. KumoMTA and Rspamd (Apache-2.0) serve as code sources |

Fork triggers for the pinned Stalwart crates: a license change, a feature moved to AGPL, a security fix unreleased after 14 days, six months without activity. Owning the forks means maintaining about 50,000 lines, 39,000 of them in `calcard`.

### Reused from Lorica

Copied in with a provenance table rather than shared as path dependencies: `lorica-acme`, the Lorica-owned modules of `lorica-tls` (cert resolver, OCSP, HTTP client), and the patterns of `lorica-dashboard` (rust-embed, CSP nonce), `lorica-notify`, `lorica-worker` primitives, `dist/` packaging, CI, fuzzing and release workflows, `deny.toml` and the hardened systemd unit. The TLS and ACME code is ported off `ring` to `aws-lc-rs` on the way in. Not reusable: `lorica-api`, the `lorica-config` schema, the Pingora crates. `lorica-cluster` replicates configuration, not data; only its mTLS enrollment may be reused for high availability later.

## Mail ecosystem in 2026

Source: `research/gmail.md`.

- **Gmailify and POP fetch end.** "Check mail from other accounts" closed to new users after Q1 2026 and ends for existing users in January 2027, along with Gmailify. Google's suggested replacement is forwarding, which keeps the Gmail interface but hands filtering and privacy to Google. Whether "Send mail as" through an outside SMTP server keeps working is UNVERIFIED. IMAP accounts in the Gmail mobile apps are not affected.
- **The Gmail Android app** adds a self-hosted account through "Other", then "Personal (IMAP)", with a password and no OAuth. Google suggests an app password. Whether the app reads Mozilla autoconfig, RFC 6186 SRV records or Autodiscover for these accounts is UNVERIFIED, as is what its "Report spam" action does on an IMAP account.
- **Sender requirements.** Gmail began rejecting more non-compliant mail in November 2025. All senders: SPF or DKIM, DKIM key of at least 1024 bits, forward-confirmed PTR, TLS, spam rate under 0.3%, RFC 5322 conformance. Bulk senders (about 5,000 messages a day to Gmail; once reached, the status is permanent): SPF and DKIM passing, a DMARC record (`p=none` allowed) with the From domain aligned with SPF or DKIM, and RFC 8058 one-click unsubscribe honored within 48 hours. Since 2025-05-05, Microsoft sends non-compliant mail from senders of 5,000 or more a day to its consumer domains to Junk; rejection is announced for a later, undated step.
- **Standards.** DMARC is now RFCs 9989, 9990 and 9991 (May 2026), with the organizational domain found by DNS tree walk instead of the Public Suffix List. RFC 9979 (May 2026) registers `$muted`, `$canunsubscribe`, `$unsubscribed`, `$new`, `$memo` and the `Snoozed`, `Scheduled` and `Memos` mailbox attributes: use these names. JMAP Calendars is still a draft; the JMAP extensions for Sieve (RFC 9661), Contacts (RFC 9610), Quotas (RFC 9425) and Blob (RFC 9404) are published. JMAP Mail (RFC 8621) submission with a hold (RFC 4865) covers undo and scheduled send.
- **Gmail AI in 2026.** Thread summaries, Help me write and suggested replies are free; inbox Q&A and AI Inbox are paid. Proton Scribe shows that a local model is viable (about a 4 GB download).

## Gmail feature set and phase

| Feature | Phase |
|---|---|
| Conversation threads | MVP-B |
| Instant search with operators (`from:`, `has:attachment`, `older_than:`) | MVP-B |
| Undo send | MVP-B |
| Scheduled send (same delayed submission as undo send) | MVP-B |
| Core keyboard shortcuts | MVP-B |
| One-click unsubscribe, performed by the server | MVP-B |
| Signatures, send-as, vacation, autocomplete | MVP-B |
| Remote images blocked by default, loaded through the server's image proxy on request | MVP-B |
| Labels instead of folders (storage ready from MVP-A) | 3 |
| Filters created from a message | 3 |
| Snooze | 3 |
| Reply templates | 3 |
| Automatic category tabs (reusing antispam signals) | 3 |
| Subscription management, mute, nudges, saved searches | 3 |
| Notifications (web push) and installable web app | 3 |
| Full keyboard shortcuts | 3 |
| Webmail calendar (once JMAP Calendars becomes an RFC), offline mode, delegation, S/MIME and OpenPGP, local AI summaries and replies | After phase 3, optional |
| Confidential mode, AMP email, cloud AI, tracking pixels, automatic read receipts | Not built |

Technical note on labels: JMAP lets a message belong to several mailboxes natively (`mailboxIds`). IMAP has no such concept, so a multi-label message appears as copies in several folders, the way Gmail exposes labels over IMAP. The storage holds one message in several mailboxes from MVP-A, so only the labels UI waits for phase 3.

## Exchange ActiveSync research

- The Gmail app on Android adds an "Exchange and Office 365" account that syncs mail, contacts and calendar. Choosing the IMAP path syncs mail only, and Android still has no built-in CalDAV or CardDAV: DAVx5 remains required.
- EAS also lets iOS Mail, iOS Calendar and Outlook mobile connect as an Exchange account.
- The Gmail app's EAS sync with third-party servers broke from late 2025 to about mid-January 2026, and broke again with Exchange Online in May 2026. Since 2026-03-01, Microsoft accepts only EAS 16.1 or later on its own services. Whether the Gmail app speaks EAS 16.1 is UNVERIFIED. Phase 2 targets EAS 14.1 and 16.1, with a regression suite against each Gmail app release.
- Microsoft publishes the MS-AS* specifications at no charge but states that patent rights are "available separately". Each document says it may be covered by the Open Specification Promise or the Community Promise; coverage has to be read per document. Microsoft's open-source covenant mentions "development and non-commercial distribution", which does not fit Apache-2.0's commercial freedom. Google (2009), Gecad (2009) and YuLong (2009) took EAS patent licenses.
- Before phase 2: read the IP notices of MS-ASCMD, MS-ASHTTP, MS-ASWBXML, MS-ASAIRS, MS-ASCAL, MS-ASCNTC, MS-ASEMAIL see how Stalwart, an AGPL implementation, handled the patent question, and check whether the patents behind the 2009 licenses have expired. If the check fails, phase 2 becomes polished DAVx5 and configuration-profile onboarding.

## Antispam notes

- The spam the author receives is true spam: image-heavy, junk text, no unsubscribe link. Not graymail.
- Image spam defeats text-only statistical filters. Useful signals: image-to-text ratio, missing List-Unsubscribe on bulk-shaped mail, unknown sender, fuzzy content hashes shared across servers (Pyzor-style), hash blocklists.
- LLM-written phishing defeats wording-based filters. Authentication, reputation, URL and attachment analysis, lookalike domains (UTS #39), display-name impersonation and first-contact checks still work.
- Learning trigger: a move into or out of Junk through IMAP, JMAP or (phase 2) ActiveSync trains the per-mailbox model.
- Junk-to-Inbox moves count as false positives; the missed-spam metric is defined in the brief's Success Criteria.
- Shadow mode: Modoboa's Postfix copies all inbound mail to Tabellarius, which classifies it without delivering it. The copies arrive from Modoboa's IP after Rspamd has added its headers, so the original client IP, HELO and envelope are recovered from the trusted Received header or passed with XCLIENT; layers that cannot be recovered are left out of the shadow measurement. Shadow results are scored against a hand-labeled sample, since nobody moves shadow copies to Junk. Shadow runs at least two weeks before cutover; the four-week criterion applies after cutover.
- Local AI model: optional, off by default, never sends content to a third party, runs as a pure classifier (no tools, no network) in an isolated process.

## Security baseline

Source: `research/security.md`. Non-negotiables for MVP-A; the webmail items land with MVP-B:

- `forbid(unsafe_code)` in project crates, reviewed exceptions only.
- SMTP and IMAP: only CRLF.CRLF ends DATA (prevents SMTP smuggling), careful BDAT handling, implicit TLS on 465 and 993, input buffer cleared at STARTTLS, no PREAUTH.
- Hard limits on MIME depth and part count; IMAP SEARCH, THREAD and LIST cost; recurrence expansion; and Sieve CPU time. Recent Stalwart and Dovecot CVEs are resource-exhaustion bugs. Check whether `mail-parser` 1.0.4 is affected by the cycle behind CVE-2026-26312.
- `cargo-fuzz` on every parser in CI, plus differential tests against Postfix and Dovecot.
- rustls with `aws-lc-rs`, hybrid X25519MLKEM768 on by default; outbound SMTP retries once with classical key exchange, never falls back to plaintext when policy requires TLS. `ring` banned through `cargo deny`.
- Outbound MTA-STS and DANE, TLS-RPT; DKIM with RSA and Ed25519; DMARC per RFC 9989 (check `mail-auth` support, otherwise build the DNS tree walk); ARC verified as a weak signal and sealed on forwards only; SRS on forwards.
- argon2id with a cap on concurrent hashes; Modoboa hashes verified and rehashed on login.
- One authentication service with typed credentials and one rate limiter for every protocol; TOTP and passkeys; scoped app passwords; the account password refused on IMAP, SMTP and DAV once 2FA is on.
- Forwarding rules, Sieve redirects, app passwords and sessions visible and revocable in one place.
- Webmail: sanitizer, CSS allowlist, sandboxed iframe, CSP, and a cookieless content origin with signed URLs; remote images blocked and proxied.
- Per-account envelope encryption of stored mail and secrets, every item tagged with algorithm, version and key ID; rotation jobs; crypto-shredding on account deletion. Threat model: protects stolen disks, leaked backups and deleted accounts, not a compromised host or the operator. Without a TPM the master key credential sits on the same host, which weakens protection of disk snapshots.
- `cargo deny` and `cargo audit`, `--locked`, CycloneDX SBOM, `cargo-auditable`, signed packages, build attestations, `SECURITY.md` and a disclosure process.

Decisions the author made on 2026-12-06, following best practice: the master key is an encrypted systemd credential, bound to the TPM when one exists, and setup requires confirming that the recovery bundle is stored; two-factor authentication is mandatory for administrators and offered to every user; the content origin is a subdomain of the mail domain by default, because a second registrable domain is a real cost for personal users. A subdomain is same-site with the webmail, so cookies with SameSite still flow and isolation rests on the sandbox and the CSP; the content frame never runs script. Large providers use a separate registrable domain for this reason, so it stays a documented option.

Regulation: no paid edition, paid support or paid hosting is planned, which should keep the project outside the manufacturer duties of the EU Cyber Resilience Act (CRA). This rests on secondary summaries: how the CRA treats donations, sponsorship and third-party paid support, and whether a mail server falls under Annex III, are UNVERIFIED. Any donation, sponsorship or support offer triggers a re-check. The release and vulnerability disclosure process follows CRA practices anyway.

Phases 2 to 4: REQUIRETLS, EAS device controls, `cargo-vet`, reproducible builds, external audit and OSS-Fuzz, OAuth and SSO, opt-in OpenPGP and S/MIME with post-quantum keys (RFC 9980), audit-log export. Watch: DKIM2 (with ML-DSA signatures), ARC moving to Historic, post-quantum certificates, ML-DSA in rustls, CRA implementing acts, NIS2 in France.

## Architecture direction

Source: `research/architecture.md`, which holds the ADR list and the proposed git scope changes. Input to the architecture workflow, not a decision record.

- **Process model:** one process on one Tokio runtime, protocols sharing in-process services. Lorica's N identical workers do not fit a store with a single writer. A sandboxed helper (same binary, seccomp) handles document extraction, image decoding and the later AI model.
- **Storage:** SQLite in WAL mode, one file per account plus global and queue databases, FTS5 search in the same transaction as the message, immutable blob files. A single change counter per account drives JMAP state, IMAP MODSEQ, DAV sync tokens and later EAS. Every write is a deterministic operation logged in the same transaction; this log is the basis for later replication and for spam learning. The alternative `redb` + `tantivy` (pure Rust) is weighed in a two-week spike measuring memory, query latency, crash recovery and code size; SQLite stays unless it misses the targets where the alternative meets them.
- **Crypto provider:** `aws-lc-rs` for the whole binary (see Security baseline and Reused from Lorica).
- **Milestones:** foundations and spikes; store; directory and auth with inbound SMTP; TLS and ACME; `imap-codec` upstream work; IMAP; submission and identities; antispam; Sieve; CalDAV and CardDAV; admin and account portal; Modoboa importer; hardening and cutover (MVP-A). Then JMAP; webmail core; webmail basics (MVP-B).

## Delivery estimate

The architecture research (`research/architecture.md`) estimated 85 to 114 owner-weeks to cutover and 26 to 34 more for the webmail. The author considers this too high.

A second estimate, calibrated on Lorica's git history: Lorica added about 137,000 lines in its first 3.5 weeks (v1.0.0 after 11 days, on top of the Pingora base) and about 20,000 to 40,000 lines a week in its active periods, tests and frontend included. Tabellarius is sized at roughly 250,000 to 330,000 lines for MVP-A and 80,000 to 115,000 for MVP-B. Mail protocols are weighted as 1.5 to 2 times harder per line than Lorica's management plane, and there is no upstream engine to start from. That gives about 4 to 7 months of active work to cutover and 1.5 to 2 more months for the webmail.

The estimate is low-confidence: lines are a crude proxy, Lorica's lines were written on top of an existing engine, and IMAP client interop and the four-week spam measurement take calendar time that cannot be compressed.

The plan uses this second estimate. Checkpoint: if the foundations and store milestones (about a fifth of MVP-A) take more than eight weeks of active work, the plan is redone against the architecture estimate, or CalDAV, CardDAV and the mailing-list identity type move out of MVP-A.

## Rejected alternatives

- **Build on or contribute to mox:** rejected; the author wants to control the whole chain end to end (Rust, reuse of Lorica's code, release and security process). The maturity of mox was not assessed.
- **Deploy Stalwart Community plus Bulwark now and build later:** rejected because it means two migrations, and Modoboa keeps working until Tabellarius can replace it.
- **Progressive web app as the main phone experience:** rejected by the author in favor of native integration in the Gmail app (ActiveSync).
- **Outlook desktop compatibility (EWS, MAPI):** rejected; years of extra work for one person.
- **CalDAV and CardDAV after cutover:** rejected by the author; they stay in MVP-A even though the cutover itself needs only mail. Revisited at the pace checkpoint.
- **High availability in the MVP:** rejected; SMTP retries cover short outages. Storage is designed so replication remains possible later.
- **One MVP including the webmail:** replaced by the MVP-A and MVP-B split, because the webmail is not needed to shut Modoboa down.
- **Per-user public-key encryption of stored mail (Stalwart model):** rejected as the default; it prevents server-side search, spam learning, Sieve and webmail reading.
- **Counting deleted spam in the spam metric:** rejected by the author; the metric counts Junk moves only.

## Name

Tabellarius: the Roman letter carrier, sibling of Lorica (the legionary's armor). Free on crates.io; `tabellarius.dev` and `.io` unregistered on 2026-12-06; `.com`, `.org`, `.eu` taken. Other candidates checked: Veredus, Epistula, Nuntius, Sigillum, Mansio.
