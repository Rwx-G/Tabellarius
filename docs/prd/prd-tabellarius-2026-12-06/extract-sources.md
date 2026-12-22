---
title: "PRD source extract: Tabellarius"
created: 2026-12-06
author: Romain G.
status: working input for the PRD, not a decision record
---

# PRD source extract: Tabellarius

Structured extract of product requirement candidates from the brief folder `docs/briefs/brief-tabellarius-2026-12-06/`. Capabilities, not implementation. Implementation detail is kept only where it carries a number, a limit or a testable consequence.

## Legend

Source tags:

- `[B §x]` brief.md (final, authority on scope and phases)
- `[AD §x]` addendum.md
- `[ML n]` .memlog.md line n (later lines override earlier ones)
- `[AR §x]` research/architecture.md (pre-PRD proposal, revision 2)
- `[SE §x]` research/security.md
- `[GM §x]` research/gmail.md
- `[CR §x]` research/crates.md

Phase tags: `MVP-A` (cutover, replaces Modoboa), `MVP-B` (JMAP + webmail), `P2` (phone), `P3` (Gmail experience), `P4` (organization), `MAT` (maturity, HA).

Markers: `CONFLICT` = a source disagrees with the brief (brief wins, noted only). `OPEN` = undecided. `UNVERIFIED` = flagged as such in the sources.

Actors: Operator (installs and runs the host), Admin (administrator account, separate from mailboxes), User (mailbox owner), Sending identity (automated sender, no mailbox), Remote MTA, Client (IMAP/SMTP/DAV/JMAP client).

---

## 1. Install, setup and host preflight

### Capabilities

- MVP-A. Operator can run a guided setup (CLI `tabellarius setup` and a first-run page) that sets hostname, first domain, admin password plus TOTP or passkey enrolment, ACME contact. [AR §7.2]
- MVP-A. System must create a master key, install it as an encrypted systemd credential (TPM-bound when a TPM exists, host-key-bound otherwise; root-only file via `LoadCredential` as fallback), and never store it in the data directory or config. [AD §Security baseline, ML 51, AR §3.10]
- MVP-A. System must produce a recovery bundle for the master key and refuse to continue setup until the operator confirms it is stored offline. Setup states loudly that losing key plus bundle loses all mail and backups. [B §Scope, AD §Security baseline, AR §7.2, §3.9]
- MVP-A. Installer preflight must check: outbound port 25 reachable, forward-confirmed reverse DNS (PTR resolves to a name resolving back to the IP), host IP blocklist status. Inbound port reachability is an optional external check, off by default. [B §Scope, AR §7.2]
- MVP-A. System must generate DKIM keys and the full record set: MX, SPF, DKIM, DMARC per RFC 9989 (start `p=none` with `rua`, guided ramp to `quarantine` then `reject`), MTA-STS policy and TXT, TLS-RPT, autoconfig, RFC 6186 SRV (`_imaps`, `_submissions`, `_caldavs`, `_carddavs`), content host, CAA, TLSA when DNSSEC is on. [AR §7.2, §2.2 dnscheck]
- MVP-A. System must print the exact records; with a supported DNS provider API it offers to create them (Cloudflare, OVH, Route53, Aliyun from `lorica-acme`; `dns-update` as alternative source). [AR §7.2]
- MVP-A. System must verify records, store results, re-check daily, and alert on drift (notification channel). [AR §7.2]
- MVP-A. System must obtain and renew ACME certificates for: MX hostname, webmail host, content host, `mta-sts.<domain>`, `autoconfig.<domain>` per domain, grouped as SAN certificates. HTTP-01 and TLS-ALPN-01 (hosts without port 80). [AR §7.3, §6.6]
- MVP-A. System must publish and serve the MTA-STS policy on `mta-sts.<domain>` automatically. [SE §3.1, AR §6.6]
- MVP-A. DANE-safe rotation: MX key reused across renewals; TLSA "current + next" published before a yearly key rotation; warn on rollover. [AR §7.3, §10 ADR 22, SE §3.1]
- MVP-A. Setup makes aligned SPF/DKIM/DMARC the default ("a correct installation is the easy one"). [B §What Makes This Different, SE §3.1]

### Defaults and limits

- Certificates: classical ECDSA P-256 by default; code must not assume a fixed key type (no PQ WebPKI before Merkle Tree Certificates, 2027+). [AR §7.3, SE §2.2]
- Content origin: `content.<mail-host>` subdomain by default; separate registrable domain is a documented option. [ML 65, AD §Security baseline]
- Admin listener: `127.0.0.1:9443` by default. [AR §6.5]

### Out of scope

- Windows runtime. [B §Scope]

### Open / UNVERIFIED

- Whether the Gmail app reads Mozilla autoconfig, SRV or Autodiscover for "Other" accounts: UNVERIFIED; publish all three. [GM §2.2, AR §12.2]
- No source defines what happens when preflight fails (block install, warn, or allow inbound-only). OPEN.

---

## 2. Domains, accounts, addresses

### Capabilities

- MVP-A. Admin can host multiple domains. [B §Scope]
- MVP-A. Admin can create aliases, a catch-all per domain, and quotas per account and per domain. [B §Scope, AR §3.8]
- MVP-A. System must accept plus-addressing (`user+tag@domain`). [B §Scope, ML 18]
- MVP-A. User can create, disable and revoke masked aliases (one random address per website) from the account portal; mail to a disabled masked alias is rejected `550 5.1.1`. [B §Scope, §Solution, AR §4.1]
- MVP-A. User can reply and send "as" a masked alias. [AR §4.2]
- MVP-A. Recipient resolution order: exact > alias > plus-address > masked alias > catch-all. [AR §4.1]
- MVP-A. Administrator accounts are separate from mailbox accounts; 2FA mandatory for administrators. [B §Scope, ML 60]
- MVP-A. Sending identities are a third principal type: credential without mailbox, can never use IMAP, JMAP or DAV (see section 6). [B §Solution, AR §4.3]
- MVP-A. Quotas enforced at RCPT (`452 4.2.2`), end of DATA, IMAP APPEND, JMAP import/upload; exposed via IMAP QUOTA (RFC 9208) and JMAP Quota (RFC 9425). [AR §3.8]
- MVP-A. Forwarding (aliases, catch-all to external, Sieve redirect) must be accepted by Gmail and Outlook: SRS plus ARC seal on forwards. [B §Solution, AR §4.1]
- MVP-B. JMAP MaskedEmail (Fastmail vendor spec) exposes masked aliases to the webmail. [AR §6.4]

### Defaults and limits

- Quota warnings at 80 and 95 percent. [AR §3.8]
- Address normalisation handles IDN and plus-addressing. [AR §2.2 types]

### Out of scope

- Multi-tenancy (P4), per-tenant quotas (P4). [B §Scope, §Vision]
- LDAP/OIDC directory (P4; directory built-in behind a trait). [AR §10 ADR 20]

### Open / UNVERIFIED

- Plus-address separator configurable or fixed `+`: not stated. OPEN (minor).
- Masked alias generation format and per-site labelling: not specified. OPEN (minor).

---

## 3. Authentication and sessions

### Capabilities

- MVP-A. One authentication service for every protocol with typed credentials: password, legacy imported hash, app password, TOTP, passkey (WebAuthn), sending-identity credential; later OAuth tokens. [AR §6.5, SE §10]
- MVP-A. User can enable TOTP and passkeys for webmail/portal sign-in. [B §Scope, SE §4.1]
- MVP-A. User can create scoped app passwords (scopes `imap`, `smtp-submit`, `dav`, `jmap`, later `eas`), one per device, revocable, with last use shown. [AR §6.5]
- MVP-A. Once 2FA is on, the account password must be refused on IMAP, SMTP and DAV; only app passwords work there. Testable: auth with account password on IMAP/SMTP/DAV fails for a 2FA account. [AD §Security baseline, AR §8.1]
- MVP-A. New hashes use argon2id (OWASP baseline m=19 MiB, t=2, p=1) under a concurrency cap. [SE §4.2, AR §6.5]
- MVP-A. Imported hashes (e.g. `{SHA512-CRYPT}`, `{BLF-CRYPT}`) verified verbatim and rehashed to argon2id on first successful login; weak schemes (plain, MD5-crypt, unsalted SHA) imported but flagged. [AD §Security baseline, SE §4.2, AR §7.4]
- MVP-A. Admin console shows the share of accounts still on legacy hashes and can force a reset after N days. [SE §4.2, AR §7.4]
- MVP-A. One rate limiter shared across all protocols, keyed by account, IP and /24 or /64; exponential back-off, temporary blocks, uniform failure responses; dummy-hash verification for unknown users (no enumeration). Testable: failures on IMAP count toward the SMTP limit. [B §Scope, AR §6.5, §8.1, SE §4.3]
- MVP-A. Persistence controls: forwarding rules, Sieve redirects, app passwords and sessions visible and revocable on one "Security" page, changes behind step-up re-authentication, user notified by email of new devices and new forwarding, all logged in the audit trail. [AD §Security baseline, AR §6.1, §6.5, SE §4.3]
- MVP-A. Web sessions: `__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Strict`, idle and absolute timeouts, session list with remote revoke. [AR §6.5]
- MVP-B. JMAP API: webmail POSTs require a custom header and `Origin` check; third-party JMAP clients use `Authorization: Bearer`/`Basic` with app passwords; push endpoints check `Origin`; CORS deny by default. [AR §6.5, SE §6.4]

### Defaults and limits

- argon2 concurrency: 2 concurrent hashes by default (login flood costs at most about 40 MB transient; 50 parallel would be about 1 GB). [AR §1.2, SE §4.2]
- 2FA: mandatory for admins; offered to users [ML 51, AD]. AR §6.5 proposes "strongly prompted, on by default for new accounts created through the portal". See conflict C7.
- Auth and security events retained 6 months, IPs pseudonymised after 30 days. [AR §3.10]

### Out of scope

- OAuth AS, OAUTHBEARER, OIDC SSO (P4). [B §Vision, SE §9.2]
- Breached-password check via third-party API: only opt-in or offline list (design suggestion). [SE §4.3]

### Open / UNVERIFIED

- `webauthn-rs` license and maintenance: UNVERIFIED. [AR §12.2, SE §4.1]
- Session idle and absolute timeout values: not given. OPEN.
- "Force reset after N days": N not given. OPEN (minor).

---

## 4. Inbound mail

### Capabilities

- MVP-A. System receives SMTP on 25 (STARTTLS) with EHLO extensions SIZE, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING, DSN. REQUIRETLS advertised in P2 only. [AR §4.1]
- MVP-A. SMTP smuggling defense: only `<CR><LF>.<CR><LF>` ends DATA; bare LF or bare CR anywhere in DATA or BDAT rejected `550 5.5.2`; careful BDAT state machine. Testable: smuggling vectors rejected in e2e. [AD §Security baseline, AR §4.1, §9.3 M2]
- MVP-A. STARTTLS: input buffer discarded at the TLS switch; pipelined bytes after STARTTLS cause error and close. No plaintext AUTH before TLS. [AD, AR §4.1]
- MVP-A. Authentication checks: SPF (HELO and MAIL FROM), DKIM verify, DMARC per RFC 9989 (DNS tree walk, `np` tag; `p=reject` fail rejects, `p=quarantine` fail to Junk), ARC verified as a weak positive signal for listed forwarders only. [B §Scope, AR §4.1, §5.1]
- MVP-A. Greylisting, skipped for known correspondents with aligned auth and allowlists. [ML 30, AR §4.1]
- MVP-A. Reject at SMTP time on global high-confidence verdicts only; never bounce later (no backscatter); per-recipient differences only change filing. [AR §4.1, §10 ADR 11]
- MVP-A. `250` returned only after every recipient's delivery is durably committed. Testable: SIGKILL crash loop loses no acknowledged message. [AR §4.1, §8.6]
- MVP-A. Delivery to per-account encrypted storage; spam verdict and explanation stored per message ("why is this in Junk"). [AR §4.1]
- MVP-A. Mail from a thread the user muted (`$muted`) skips Inbox at delivery. [AR §3.4] (Mute UI is P3; delivery check stated in AR as part of the model.)
- MVP-A. RFC 8058 marking: when `List-Unsubscribe` has an HTTPS URL, `List-Unsubscribe-Post: List-Unsubscribe=One-Click` is present and both are covered by a passing DKIM signature aligned with From, store the target and set `$canunsubscribe`. [AR §4.1]
- MVP-A. Sieve filtering with an in-house interpreter: per-user scripts, vacation, redirect (through the queue with SRS + ARC seal); step/CPU limits. [B §Scope, AR §4.1, §9.3 M7]
- MVP-A. DSNs and inbound bounces to `b+<token>` addresses are HMAC-checked; forged bounces dropped (section 6). [AR §4.4]
- MVP-A. Received DMARC and TLS-RPT reports are kept in a dedicated mailbox until the P4 dashboard. [B §Scope, ML 61]
- MVP-A. Optional PROXY protocol (opt-in). [AR §4.1]

### Defaults and limits

- MIME: cycle-safe traversal, depth 32, 1000 parts (CVE-2026-26312 shape must terminate within limits). [AR §4.1, §8.1]
- Hard limits on line length, literal size, header count and size, message size; spool to disk for large bodies. Values other than MIME depth/parts not given. [AR §1.2]
- Implicit TLS preferred on client protocols; port 25 is STARTTLS by nature. [SE §3.1]

### Out of scope

- REQUIRETLS advertisement (P2; queue metadata ready in MVP-A). [AR §4.2, SE §9.2]
- ManageSieve (P2). [B §Scope]

### Open / UNVERIFIED

- `mail-auth` 0.17 support for RFC 9989: UNVERIFIED; own policy layer if absent. [AR §12.2, GM §3.1]
- `mail-parser` 1.0.4 behaviour on CVE-2026-26312 shape: UNVERIFIED. [AD, AR §12.2]
- Maximum message size default: not given. OPEN.
- Sieve extension list: AR says "extensions as in r1" (r1 not in the folder). OPEN.
- Pigeonhole test-script license: UNVERIFIED. [AR §12.2]

---

## 5. Antispam

### Capabilities

- MVP-A. Layered filtering on by default, effective with no tuning. Layers: [ML 30, AR §5.1]
  - L1 connection: IP DNSBL (high and low confidence), no rDNS, FCrDNS mismatch, dynamic-IP rDNS, early talker, rate.
  - L2 envelope: SPF, greylisting, sender-domain DNSBL, disabled masked alias, recipient count.
  - L3 authentication: DKIM, DMARC RFC 9989, ARC weak positive, alignment.
  - L4 content: header sanity; URIBL, domain DNSBL, link text vs href mismatch, redirector unwrapping; HTML tricks; hidden text (zero size, same colour, `display:none`); image spam (image count/bytes vs text length, single large image, remote-only images); bulk shape without `List-Unsubscribe`; dangerous attachments (executables, macros, HTML attachments, password-protected archives); TLSH fuzzy hash and hash blocklists.
  - L5 relationship and reputation: known correspondent with aligned auth = strong ham; first contact = mild signal plus webmail banner; display-name impersonation; lookalike domains (UTS #39 skeleton vs own and correspondents' domains, Highly Restrictive mixed-script profile); local sender reputation (address, domain, IP, ASN).
  - L6 statistical: per-mailbox Bayes (OSB + structural tokens), server-wide prior while immature.
  - L7 local AI classifier: P4.
- MVP-A. Learning: a user move into or out of Junk (or `$Junk`/`$NotJunk`) in any client (IMAP MOVE, COPY+EXPUNGE, JMAP; P2 EAS) trains the per-mailbox model and updates sender reputation; idempotent and reversible. Delivery, Sieve, import and system moves do not train (except import bootstrap). [B §Solution, AD §Antispam notes, AR §5.2]
- MVP-A. System must compute the spam metric per mailbox and ISO week: missed spam (Inbox->Junk on filter-delivered Inbox mail), false positive (Junk->Inbox or `$NotJunk`), known-correspondent false positive. Shown in admin and (MVP-B) webmail, exported to Prometheus. [AR §5.3, AD]
- MVP-A. User sees own spam metric in the account portal. [AR §6.1]
- MVP-A. Shadow mode: classify a copy of live inbound traffic before cutover; original client IP, HELO and envelope recovered from the trusted Received header or XCLIENT; unrecoverable layers excluded from the measurement; scored against a hand-labelled sample. Runs at least 2 weeks before cutover. [B §Scope, AD §Antispam notes]
- MVP-A. Known-correspondent mail with aligned authentication can never be rejected and is capped below Junk unless a hard signal fires (malware hash, DMARC reject). [AR §5.1]
- MVP-A. Modoboa importer bootstraps Bayes from Junk (spam) and recent Inbox/Archive (ham) and seeds correspondents from Sent. [AR §5.2, §7.4]
- MVP-A. Blocklist defaults enable only lists whose terms allow the deployment's use; an organization may supply its own key. [B §Risks]
- P4. Optional local AI model: off by default, never sends content to a third party, pure classifier in an isolated sandboxed process (no tools, no network, no other mailboxes, score from a fixed label set, hidden text stripped). [B §Vision, AD, AR §1.3]

### Defaults and limits

- Thresholds: Junk at 6, SMTP reject at 15 (global layers only), tuned on corpora. [AR §5.1]
- Server-wide prior used while a mailbox has fewer than 200 spam and 200 ham; on by default for single-owner installs, opt-in for organizations (AR recommendation, owner decision pending). [AR §5.2, §12.3]
- Success: shadow mode misses at most 1 spam/week on hand-labelled sample; after cutover at most 1 spam/week reaching Inbox over 4 consecutive weeks (Inbox->Junk moves); zero known-correspondent mail classified as spam (Junk->Inbox moves plus weekly look at Junk). Deleted spam not counted. [B §Success Criteria, ML 49]
- MVP image-spam heuristics use image headers only (no full decoding in core). [AR §1.3]

### Out of scope

- Local AI model in MVP (P4). Cloud AI ever. [B §Scope]
- Category tabs (P3), ARF feedback-loop parsing (P3/P4). [AD, AR §9.4]

### Open / UNVERIFIED

- Whether "Report spam" in the Gmail app moves an IMAP message to the server's Junk folder: UNVERIFIED, open for the PRD. [B §Risks, AD]
- DNSBL, URIBL and hash-list terms of use and what each query discloses: UNVERIFIED. [AR §12.2]
- Pyzor-style shared fuzzy hashes: AD lists them as a signal; CR says BUILD own Pyzor client (ruzor GPL); Pyzor server terms UNVERIFIED. [AD, CR §7]
- Shadow-mode delivery semantics, see conflict C8.

---

## 6. Outbound mail and sending identities

### Capabilities

- MVP-A. Submission on 465 (implicit TLS, documented first) and 587 (STARTTLS required, buffer discard); AUTH required. [AR §4.2]
- MVP-A. Envelope sender and header From must be allowed for the authenticated principal (own addresses, aliases, plus addresses, masked aliases, identity's allowed senders). [AR §4.2]
- MVP-A. RFC 5322 validation on submission: exactly one From; Date and Message-ID added when missing; never relay broken mail; Bcc stripped; client IP removed from Received (configurable). [AR §4.2, GM §3.2]
- MVP-A. DKIM signing per domain, dual Ed25519 + RSA-2048, dated selectors, rotation from the admin console; imported Modoboa keys keep their selectors; signing at release time. [AR §4.2, SE §2.3]
- MVP-A. Persistent queue: bounded workers globally and per destination, connection reuse per MX. [AR §4.2]
- MVP-A. Route security: DANE when authenticated TLSA exists, else MTA-STS `enforce`, else opportunistic; never fall back to plaintext when policy requires TLS. [AR §4.2]
- MVP-A. Outbound TLS offers hybrid X25519MLKEM768; on handshake failure one retry with classical groups, recorded in delivery history. No PQ-only mode on SMTP. [AD, AR §4.2, SE §2.1]
- MVP-A. TLS-RPT daily reports sent to domains publishing `rua`; DMARC aggregate reports sent to other domains. [B §Scope, AR §4.2]
- MVP-A. Forwards: SRS on envelope sender mandatory; ARC seal added on forwarded mail only. [AD, AR §4.1]
- MVP-A. Outbound line endings normalised to CRLF (cannot become a smuggling sender). [AR §4.1]
- MVP-A. DSN parameters (`RET`, `ENVID`, `NOTIFY`, `ORCPT`) stored; delay DSN for mailbox users. [AR §3.5, §4.2]
- MVP-A. Sending identity: credential(s) with scope `smtp-submit`, optional source IP allowlist, allowed MAIL FROM/From addresses or patterns within owned domains, rate limits (per minute/hour/day, recipients per message), own delivery history, optional bounce and unsubscribe webhook. [B §Solution, AR §4.3]
- MVP-A. Identity types: `transactional` (no unsubscribe headers) and `list`. [B §Scope, AR §4.3]
- MVP-A. List identity: System injects `List-Unsubscribe` (HTTPS URL on the webmail host with signed token, plus `mailto:` on the bounce domain) and `List-Unsubscribe-Post`, DKIM covers both, unsubscribes honoured immediately (Gmail asks 48 h). [B §Scope, AR §4.3, GM §3.2]
- MVP-A. Suppression list per identity: hard bounces (default on) and, for list identities, unsubscribes; suppressed recipient refused at submission with a clear reason in history. [B §Scope, AR §4.3]
- MVP-A. Bounce attribution: identity mail leaves with `MAIL FROM:<b+<token>@<identity-domain>>` inside the From's organizational domain (SPF aligns); token HMAC-signed; DSN parsed (RFC 3464 + heuristics) and attached to the exact message and recipient; hard bounces feed suppression. Mailbox users keep their own address as envelope sender. [AR §4.4]
- MVP-A. Delivery history, one event per recipient per step: `submitted` (who, IP, credential), `rejected_at_submission`, `queued`, `held`, `attempt` (MX, IP, TLS version and group, DANE/MTA-STS outcome, remote reply), `deferred`, `delivered` (remote queue id), `bounced_sync`, `bounced_async`, `expired`, `canceled`, `suppressed`. [AR §4.2]
- MVP-A. Remote replies decoded into plain-language causes: Gmail 4.7.x rate limits and 5.7.x blocks, Microsoft `550 5.7.515`. Testable: every identity message has a record with the decoded answer. [B §Success Criteria, AR §4.2]
- MVP-B. Undo send and scheduled send are queue holds (`hold_until`, FUTURERELEASE RFC 4865, JMAP `sendAt`); held entries survive restarts; DKIM signs at release; SMTP clients may use FUTURERELEASE on submission. Pending scheduled messages appear in a mailbox with the RFC 9979 `Scheduled` attribute (visible over IMAP), editable and cancellable. [AR §4.5]

### Defaults and limits

- Retries: 5 min, 15 min, 30 min, 1 h, then every 2 h; expiry 5 days; delay DSN at 4 h. [AR §4.2]
- Delivery history retention 30 days. [AR §3.10, §4.2] (SE §8.3 suggests 30 to 90 days configurable.)
- Bounce key rotation with a 7-day acceptance window. [AR §4.4]
- Undo window default 10 s, configurable 5 to 30 s. [AR §4.5, §12.1]
- Receiver context: DKIM key >= 1024 bits, FCrDNS, TLS, spam rate < 0.3%; bulk = about 5,000/day to Gmail (permanent status); Microsoft Junk for non-compliant 5,000+/day senders since 2025-05-05. [AD §Mail ecosystem, GM §3.1]
- Success: test messages from each identity and mail forwarded to a Gmail address reach the inbox at Gmail and Outlook.com with SPF, DKIM and DMARC passing. [B §Success Criteria]

### Out of scope

- HTTP send API for identities (P2). [AR §4.3]
- Per-provider volume counters, 5,000/day Gmail warning, ARF parsing (P3/P4). [AR §4.3, GM §6.3]
- DMARC/TLS-RPT ingestion dashboards, delivery dashboard (P4). [B §Vision]
- Guaranteed inbox placement (product cannot guarantee it). [B §Risks]

### Open / UNVERIFIED

- Gmail 5.7.26 / 5.7.27 meanings: UNVERIFIED. [AR §12.2, GM §3.2]
- rustls control over key-share order (Postfix HRR-style behaviour): UNVERIFIED. [SE §2.1]
- Whether "Send mail as" in Gmail web keeps working: UNVERIFIED (context only). [AD, GM §2.1]
- Default rate-limit values for identities and for mailbox users: not given. OPEN.

---

## 7. Mail access (IMAP) and client autoconfiguration

### Capabilities

- MVP-A. IMAP on 993 (implicit TLS) and 143 (STARTTLS with buffer discard), never PREAUTH. [AD, AR §1.1]
- MVP-A. Required IMAP surface: IMAP4rev1 and IMAP4rev2, IDLE, CONDSTORE, QRESYNC, MOVE, UIDPLUS, SPECIAL-USE incl. RFC 9979 attributes (`Snoozed`, `Scheduled`, `Memos`), LIST-EXTENDED, LIST-STATUS, ESEARCH, LITERAL+, NAMESPACE, ID, ENABLE, QUOTA (RFC 9208), SEARCH backed by full-text index with complexity budgets, APPEND, optional `\All` virtual mailbox. Codec always-on extras: UNSELECT, SASL-IR, COMPRESS, BINARY, SORT/THREAD. [AR §9.3 M4, CR §2]
- MVP-A. Multi-mailbox membership: one message can belong to several mailboxes; UID per membership; UIDVALIDITY per mailbox and stable forever; COPY adds a membership with shared flags, MOVE changes it, EXPUNGE removes one membership; message without memberships is destroyed or moved to Trash (Gmail IMAP semantics). [B §Scope, AR §3.4]
- MVP-A. Keyword change updates the MODSEQ of all memberships of the message; a client older than the tombstone horizon gets a full resync. [AR §3.4]
- MVP-A. Keywords use RFC 9979 names: `$canunsubscribe`, `$unsubscribed`, `$muted`, `$followed`, `$hasattachment`, `$maskedemail`, `$new`, `$memo`, `$notify`, `$autosent`, plus `$Junk`/`$NotJunk`. Mailbox roles: inbox, junk, sent, drafts, trash, archive. [AD §Mail ecosystem, AR §3.4]
- MVP-A. Complexity budgets on SEARCH, THREAD and LIST (LIST wildcards matched without backtracking); per-connection timeouts. [AD, AR §1.2]
- MVP-A. Client autoconfiguration: Mozilla autoconfig on `autoconfig.<domain>`, RFC 6186 SRV, Apple `.mobileconfig` (mail + CalDAV + CardDAV in one profile, with an app password generated for it), Microsoft Autodiscover for Outlook IMAP. `/.well-known/caldav` and `/.well-known/carddav`. [B §Scope, AR §6.6]
- MVP-A. Phone at cutover: Gmail app on Android over IMAP with an app password; calendar and contacts via DAVx5. [B §Success Criteria, AR §9.2]
- MVP-A. Outlook desktop reaches mail over IMAP (no shared calendars or delegation). [B §Who This Serves]

### Defaults and limits

- QRESYNC tombstone and changelog horizon: 30 days. [AR §3.10]
- Account handles close after 5 idle minutes. [AR §1.4]

### Out of scope

- POP3: not in brief at all; AR places it in P2. See conflict C10.
- EAS Autodiscover (P2). EWS, MAPI never. [B §Scope, AR §6.6]

### Open / UNVERIFIED

- `imap-codec` 2.0 alpha gaps (IMAP4rev2, CONDSTORE/QRESYNC unfinished); upstream with 6-week fork time box. [AD, CR §2]
- Which mailbox (Inbox, `\All`, Archive) the Gmail app treats as All Mail; `\All` is optional. OPEN (interop).

---

## 8. Storage, search, backup, encryption, lifecycle

### Capabilities

- MVP-A. Embedded storage, no external database, cache or daemon. [B §What Makes This Different]
- MVP-A. Stored mail encrypted per account (envelope encryption, per-account data key wrapped by master key); protects stolen disks, leaked backups and deleted accounts, not a compromised host or the operator. [B §Solution, AD §Security baseline]
- MVP-A. Secrets always encrypted under the master key: DKIM private keys, TOTP seeds, ACME keys, bounce-token and session-signing keys, webhook secrets. [AR §3.10]
- MVP-A. Crypto agility: every encrypted item tagged with format, algorithm, version and key ID; KEK rotation, DEK rotation and algorithm migration as background jobs; password hashes as PHC strings. [AD, AR §3.10]
- MVP-A. No content confirmation from disk: blob identifiers keyed by account secret, not plain content hash. [AR §3.3]
- MVP-A. Full-text search over subject, from, to/cc, body text, attachment names; diacritics-insensitive. [B §Scope, AR §3.7]
- MVP-A. One change counter per account drives IMAP MODSEQ, JMAP state, DAV sync tokens (later EAS). [AD §Architecture direction]
- MVP-A. Storage designed so replication remains possible (deterministic op log). [B §Scope, AR §3.6]
- MVP-A. Operator can run encrypted backups (full and incremental, compatible with restic/borg/rsync), restore, and a consistency check (`check`: blob/row, FTS, quota recount, decryptability sample). Automatic pre-migration snapshots. [B §Scope, AR §3.9]
- MVP-A. Restore onto a fresh host from backup plus recovery bundle; verified before cutover. [B §Success Criteria]
- MVP-A. Crypto-shredding on account deletion: account DEK destroyed; erasure complete at the end of the backup retention window; admin console states that date. [AD, AR §3.10]
- MVP-A. Data inventory: every store declares personal-data category, default retention and deletion hook; after account deletion no rows, files or live DEK remain. [AR §3.10, §8.1]
- MVP-A. User/Admin can export an account: mbox or Maildir, `.ics`, `.vcf` (GDPR Art. 20). [AR §3.9]
- MVP-A. Deferred deletion: a destroyed message's blob removed after a grace period (foundation of P4 undelete). [AR §3.3]

### Defaults and limits

| Data | Default retention [AR §3.10] |
|---|---|
| Mail, DAV, Sieve | until user deletion, + 24 h blob grace |
| Op log / changelog / tombstones | 7 / 30 / 30 days |
| Delivery history | 30 days |
| Auth and security events | 6 months, IPs pseudonymised after 30 days |
| Greylist triplets / DNSBL cache | 30 days / TTL |
| Sender reputation | 180 days sliding |
| Bayes tokens, correspondents, spam metric | while the account exists |
| Backups | operator-defined, default 14 daily |
| Logs | no message content, no full addresses at info level |

- At-rest crypto symmetric AES-256 throughout; any future asymmetric wrapping must be hybrid ML-KEM + X25519. [AR §3.10, SE §2.6]
- FTS body text capped at 1 MB per message. [AR §3.7]
- Without a TPM the master key credential sits on the same host (weaker against disk snapshots). [AD]

### Out of scope

- Per-user public-key encryption of stored mail as default (rejected; kills search, learning, Sieve, webmail). Opt-in PGP/S/MIME on delivery P3/P4. [AD §Rejected alternatives, SE §5.2]
- Undelete UI (P4). Replication/HA (MAT). Cross-recipient deduplication. [B, AR §3.3]

### Open / UNVERIFIED

- Storage engine: SQLite+FTS5 (AR) vs redb+tantivy (CR); decided by a spike with a written rule. Not a PRD item, but the PRD should state the targets the spike measures (section NFR). [AD, AR §3.1, CR §6]
- Live account database encryption: page-level cipher only if spike S2 succeeds, else documented full-disk encryption. See conflict C5.
- Backup schedule default (AR implies scheduled snapshots, retention 14 daily) and backup target: OPEN.

---

## 9. CalDAV / CardDAV

### Capabilities

- MVP-A. CalDAV and CardDAV server with sync-collection, discovery (`/.well-known/caldav`, `/.well-known/carddav`, SRV). Clients: DAVx5, iOS, Thunderbird, Apple Calendar. [B §Scope, AR §9.3 M8, GM §2.3]
- MVP-A. System "Collected recipients" address book (Gmail "other contacts") feeds autocomplete and the known-correspondent signal. [AR §3.4]
- MVP-A. RRULE expansion capped (count and time window). [SE §3.2, AR §1.2]
- MVP-A. iCalendar and vCard text fields (DESCRIPTION, X-ALT-DESC, notes) treated as hostile HTML wherever rendered. [SE §3.2, AR §6.3]
- MVP-A. Modoboa/Radicale calendars and contacts imported. [B §Solution]
- MVP-B. JMAP Contacts (RFC 9610) over the same store for autocomplete. [AR §6.4]

### Defaults and limits

- Exit criterion: clients sync; CalDAVTester core set passes. [AR §9.3 M8]

### Out of scope

- CalDAV server-side scheduling (iTIP/iMIP processing) out of the MVP (AR recommendation, owner item). [AR §12.3]
- Shared calendars (P4). Webmail calendar (once JMAP Calendars is an RFC; AD says after P3 optional, AR says P4). [B §Vision, AD, AR §6.4]
- File sharing beyond what WebDAV/JMAP give for free. [B §Scope]

### Open / UNVERIFIED

- Whether CalDAV/CardDAV stays in MVP-A depends on the pace checkpoint (foundations + store over 8 active weeks triggers moving DAV and list identities out). [ML 62, 63, AD §Delivery estimate]
- Expansion cap values not given. OPEN (minor).

---

## 10. Admin console and account portal (MVP-A surfaces)

### Admin console capabilities

- MVP-A. Admin can view delivery history, manage sending identities and domains. [B §Scope]
- MVP-A. Admin can manage accounts, aliases, catch-all, quotas, DKIM key rotation, see DNS check results and drift alerts. [AR §4.2, §7.2, §9.3 M9]
- MVP-A. Admin can see legacy-hash share and force resets. [AR §7.4]
- MVP-A. Admin sees per-mailbox spam metric and the per-message spam explanation. [AR §5.3, §4.1]
- MVP-A. Admin sees the crypto-shredding completion date after an account deletion. [AR §3.10]
- MVP-A. Exit criterion: owner manages everything without the CLI. [AR §9.3 M9]
- MVP-A. Runtime settings edited through console, API or CLI with an audit trail; TOML export/import with diff preview. [AR §7.1]
- MVP-A. Admin views of quarantined mail use the same sanitising rules as the webmail (admin XSS is worse than user XSS). [SE §6.1, AR §6.3]
- MVP-A. Admin access to mailbox content explicit and logged (GDPR guidance). [SE §8.3]

### Account portal capabilities

- MVP-A. User can manage app passwords, two-factor (TOTP, passkeys), masked aliases, vacation responder, simple filters. [B §Scope, ML 60]
- MVP-A. User can view and revoke sessions, forwarding and Sieve redirects on one Security page with step-up and notifications. [AR §6.1]
- MVP-A. User can download a `.mobileconfig` profile with a generated app password. [AR §6.6]
- MVP-A. User sees own spam metric. [AR §6.1]
- MVP-B. Webmail absorbs the portal pages as its settings. [AR §6.1]

### Out of scope

- DMARC/TLS-RPT report dashboard, delivery dashboard, real-time dashboard (P4). [B §Scope, §Vision]

### Open

- Admin role granularity (single admin role vs scoped roles): not specified for MVP-A. OPEN.
- Admin listener exposure model (localhost by default; how a remote admin reaches it): OPEN.

---

## 11. Modoboa importer

### Capabilities

- MVP-A. Import domains, mailboxes, aliases, quotas. [B §Solution, AR §7.4]
- MVP-A. Import password hashes verbatim; verify with legacy algorithm, rehash on first login; flag weak schemes. [AR §7.4]
- MVP-A. Import DKIM keys with the same selectors. [B, AR §4.2]
- MVP-A. Import Sieve scripts. [B]
- MVP-A. Import calendars and contacts from Radicale. [B, AR §7.4]
- MVP-A. Import stored mail from Maildir preserving flags, keywords, UIDVALIDITY and UIDs (from `dovecot-uidlist`) so clients do not resynchronize; IMAP pull with a master user as fallback; everything re-encrypted into the account store. [B §Solution, AR §7.4]
- MVP-A. Train spam from imported Junk and Inbox/Archive; seed correspondents from Sent. [AR §5.2, §7.4]
- MVP-A. Importer is idempotent, supports delta re-runs and produces a dry-run report. Exit: full dry run on a copy of the owner's server. [AR §7.4, §9.3 M10]

### Cutover sequence (assembled from sources, order is a synthesis)

1. Host preflight green (port 25, FCrDNS, clean IP). [B §Risks]
2. Shadow mode at least 2 weeks on live traffic copied from Modoboa's Postfix; meets the shadow spam target. [AD, B §Success Criteria]
3. Dry-run import on a copy, then delta re-runs. [AR §7.4]
4. Restore from backup onto a fresh host verified. [B §Success Criteria]
5. MX switched to Tabellarius, Modoboa shut down; sending identities relay through Tabellarius (AR places identity relay earlier, at M5). [AR §9.3]
6. Four-week post-cutover spam measurement. [B §Success Criteria]

### Defaults and limits

- Peak RAM under 1 GB while importing the largest mailbox. [B §Success Criteria]

### Open / UNVERIFIED

- Password hash schemes actually present in the author's Modoboa database: open for the PRD. [B §Risks, SE §4.2]
- Source of directory data: Modoboa CSV export or read-only DB connection (decided at importer spike). [AR §7.4]
- Rspamd/Amavis per-user settings, Modoboa forwards and auto-replies: not mentioned anywhere. OPEN.

---

## 12. JMAP server and webmail (MVP-B)

### JMAP capabilities

- MVP-B. JMAP capabilities: Core with EventSource push (RFC 8620), Mail with `maxMailboxesPerEmail = null` (RFC 8621), Submission with `sendAt`/`undoStatus`/FUTURERELEASE, VacationResponse, Quota (RFC 9425), Sieve (RFC 9661), Contacts (RFC 9610), Blob (RFC 9404), WebSocket (RFC 8887), MaskedEmail (Fastmail vendor spec), private `Email/unsubscribe`, private `filename` filter condition. [AR §6.4]
- MVP-B. Download URLs are short-lived signed URLs on the content origin. [AR §6.5]

### Webmail features (brief list)

- MVP-B. Conversation threads; search with operators; undo send; scheduled send; core keyboard shortcuts; server-side one-click unsubscribe; signatures; send-as; vacation responder; address autocomplete; remote images blocked by default and loaded through an image proxy on request. [B §Scope, ML 48, 57]
- MVP-B (AR/GM table stakes, under "basics any webmail has"): archive, star, read/unread, spam/not-spam buttons (training signal); replying from a masked alias; basic filters editor generating Sieve; drafts autosave; per-message and per-sender image allow; dark mode; live updates (EventSource); quota display; folders UI on the labels-capable model; 2FA and app password pages. [AR §6.2, GM §6.2]

### Search operators (candidate MVP-B set)

Brief names only "search with operators"; AD example set: `from:`, `has:attachment`, `older_than:`. Operators parsed in the webmail into standard JMAP filters. [AD, AR §3.7, §10 ADR 12]

| Operator | JMAP mapping [GM §5.1, AR §3.7] | Candidate phase |
|---|---|---|
| `from: to: cc: bcc: subject:` | FilterCondition fields | MVP-B |
| free text, `"phrase"`, `-term`, `OR`, `()`, `AND` | `text` + operator trees | MVP-B |
| `has:attachment` | `hasAttachment` | MVP-B |
| `filename:` | private `filename` filter (attachment-name index) | MVP-B |
| `list:` | `header` on `List-Id` | MVP-B |
| `after: before: older_than: newer_than:` | `after` / `before` | MVP-B |
| `larger: smaller: size:` | `minSize` / `maxSize` | MVP-B |
| `in:` (folder), `is:unread/read/starred` | `inMailbox`, `hasKeyword` | MVP-B |
| `header: deliveredto: rfc822msgid:` | `header` | MVP-B (candidate) |
| `label: has:userlabels` | labels | P3 |
| `category:` | categories | P3 |
| `in:snoozed is:muted` | Snoozed mailbox, `$muted` | P3 |
| `AROUND`, `is:important` | no clean mapping | not planned |

Full Gmail operator list for reference: [GM §1.4].

### Core keyboard shortcuts

- `c r a f e # j k o / x s z g i ?` (AR) / `c r a f e # j k / x s z g i ?` (GM). On by default with a toggle (Gmail ships them off). Full set (`l v b m`) P3. [AR §6.2, GM §6.1]

### Defaults and limits

- Undo window default 10 s, configurable 5 to 30 s. [AR §4.5]
- Unsubscribe: POST performed server-side through the SSRF-safe fetcher (no user IP leak, no CORS), sets `$unsubscribed`; `mailto:` targets go through the queue. [AR §6.4]
- Image proxy: strips cookies and Referer, hides user IP, size and content-type limits, validates images, refuses private/loopback/link-local/metadata ranges after resolution; every URL-bearing HTML/CSS construct goes through one rewriting function, fuzzed. [SE §6.2, AR §2.2 fetch, §6.3]
- Rendering: server sanitiser (no SVG, MathML, forms, `base`, `meta http-equiv`); CSS property allowlist (no `:has()`, no attribute selectors on form-like elements, no `position: fixed`, no `@import`/`@font-face`); sandboxed iframe never with `allow-scripts`; strict nonce CSP on the app and `default-src 'none'` CSP on the message frame; content origin receives no cookies; content frame never runs script. [AD, AR §6.3, ML 65]
- Attachments: served from content origin with `Content-Disposition: attachment`, `nosniff`, sandboxing CSP; never inline-rendered as HTML/SVG/XML in the app origin; previews in browser (pdf.js sandboxed). [AR §6.3]
- MVP-B success: author uses the webmail as the only desktop client and no longer opens Thunderbird; AR exit: 4 weeks of daily use without fallback. [B §Success Criteria, AR §9.3 M14]

### Out of scope (MVP-B)

- Labels UI and the rest of the Gmail feature set (P3). [B §Scope]
- Not built ever: confidential mode, AMP for Email, cloud AI, tracking pixels, automatic read receipts. [AD §Gmail feature set]

### Open / UNVERIFIED

- Exact MVP-B operator set (table above is a candidate). OPEN.
- Browser support matrix, responsive/mobile web scope for MVP-B: not in sources. OPEN.
- Localization/languages: not in sources. OPEN.

---

## 13. Operations

### Capabilities

- MVP-A. Signed `.deb` and `.rpm` with an SBOM, Linux only; APT/DNF repositories on GitHub Pages; package-upgrade tests. [B §Scope, AR §7.5]
- MVP-A. One process, never root after start (`CAP_NET_BIND_SERVICE`), no configuration option that executes anything as root. [AR §1.2]
- MVP-A. Hardened systemd unit: `Type=notify`, `LoadCredentialEncrypted` for the master key, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `ProtectProc=invisible`, `MemoryMax=` backstop. [AR §1.1, §1.2, §7.5]
- MVP-A. Upgrades are restarts with automatic pre-migration snapshots, forward-only migrations, refusal to run against a newer schema; 1 to 2 s outage accepted. [AR §7.5, §10 ADR 21]
- MVP-A. Configuration: minimal bootstrap TOML (data directory, hostname, listeners, admin listener, log level); everything else in the embedded store, edited via console, API or CLI (Unix socket) with audit trail; TOML export/import with diff preview; good defaults are code. [AR §7.1]
- MVP-A. CLI verbs: `serve`, `setup`, `import`, `backup`, `restore`, `check`, `admin ...`, `keys rotate`, `keys export-recovery`. [AR §2.2, §3.9]
- MVP-A. Metrics exported to Prometheus (spam metric, panic counter). Notifications on DNS drift. Audit log. [AR §5.3, §1.2, §7.2]
- MVP-A. Logs to journald; no message content and no full addresses at info level. [AR §3.10]
- MVP-A. Key rotation jobs (KEK seconds, DEK throttled). [AR §3.10]

### Out of scope

- HA and replication (MAT). SIEM audit export (P4). Live telemetry dashboards (P4). [B, SE §9.2]

### Open

- Health endpoint for external monitoring: not specified beyond sd_notify and `check`. OPEN.
- Supported distributions and versions for packages: not specified. OPEN.

---

## 14. Release, supply chain and disclosure

### Capabilities

- MVP-A. Every parser fuzzed in CI (cargo-fuzz, ClusterFuzzLite, corpora in repo): SMTP commands and DATA/BDAT framing, STARTTLS transition, IMAP commands, MIME traversal, HTML/CSS sanitiser, DKIM/SPF/DMARC/ARC records, DSN and ARF, Sieve, search grammar, JMAP JSON, WebDAV XML, iCalendar/vCard, importers, bounce tokens, autoconfig and MTA-STS policies, encrypted blob header. [B §Success Criteria, AR §8.2]
- MVP-A. Differential tests of SMTP framing, MIME and IMAP parsing against Postfix and Dovecot. AI-assisted review pass over parsers before each release. [AD, AR §8.2]
- MVP-A. `forbid(unsafe_code)` in project crates, reviewed exceptions only. [AD]
- MVP-A. `cargo deny` (AGPL/GPL denied, unknown git sources denied, `ring` banned) and `cargo audit` on every PR and daily on main; committed `Cargo.lock`, `--locked` builds, `build.rs`/proc-macro review on bumps, cooldown before adopting fresh releases. [AD, AR §7.5]
- MVP-A. CycloneDX SBOM per release asset, `cargo-auditable`, signed packages, build attestations (Sigstore, aiming SLSA Build L2/L3), OpenSSF Scorecard, pinned actions, least-privilege tokens. [AD, AR §7.5]
- MVP-A. `SECURITY.md`, GitHub private vulnerability reporting, advisories with CVEs via GitHub CNA, triage SLA, stated support period per release line, per-release security review document; in place before the first public release. [AD, AR §7.5]
- MVP-A. Forks of last permissive versions kept in-tree with provenance; pinned fork-ready deps with fork triggers: license change, feature moved to AGPL, security fix unreleased after 14 days, six months without activity. [AD §Building blocks]
- MVP-A. No high-severity finding open at cutover. [B §Success Criteria]
- P2. `cargo-vet`, reproducible builds, funded external audit, OSS-Fuzz. [AD]

### Defaults

- CRA: no paid edition, support or hosting planned, so outside CRA manufacturer duties; process follows CRA practices anyway; any donation, sponsorship or support offer triggers a re-check. [AD §Security baseline, ML 50]

### Open / UNVERIFIED

- CRA treatment of donations, sponsorship, third-party paid support; Annex III classification of a mail server: UNVERIFIED. [AD, SE §8.1]
- Triage SLA and support period values: not given. OPEN.

---

## 15. Phase 2 to 4 and maturity

### P2, the phone

- EAS 14.1 and 16.1 so the Gmail app and iOS pick up mail, calendar and contacts in one step; app-password auth; device list and remote wipe semantics; EAS moves into/out of Junk train spam. [B §Vision, AD, AR §9.4]
- Gate: EAS patent and IP review (MS-ASCMD, MS-ASHTTP, MS-ASWBXML, MS-ASAIRS, MS-ASCAL, MS-ASCNTC, MS-ASEMAIL; Stalwart's handling; 2009-era patent expiry). If it fails, P2 becomes polished DAVx5 and configuration-profile onboarding. [B §Risks, AD]
- Gmail app regression suite against each Gmail release (emulator, nightly). DAVx5 stays the documented fallback. [B §Risks, AR §8.4, GM §2.3]
- ManageSieve. [B §Vision]
- Success: adding the account in the Gmail app on Android with only address and password (app password once 2FA is on) syncs mail, calendar and contacts. [B §Success Criteria]
- AR/SE additions not in brief: POP3, REQUIRETLS advertisement, HTTP send API, attachment text indexing in sandbox, EAS Autodiscover. [AR §9.4, SE §9.2]
- UNVERIFIED: whether the Gmail app speaks EAS 16.1; Gmail app consumer EAS flow for non-Microsoft servers. [AD, GM §7]

### P3, the Gmail experience

- Labels UI (storage ready from MVP-A), filters created from a message (with "apply to existing"), snooze (`Snoozed` mailbox + server timer + `$new`), reply templates, automatic category tabs (reusing antispam signals), subscription management, mute, nudges, saved searches / multiple inboxes, Web Push (RFC 8620 + 9749) and installable web app, full shortcuts. [AD §Gmail feature set]
- AR/GM additions: emoji reactions display, calendar invite cards with sanitised iCalendar text, per-provider volume counters, ARF parsing. [AR §9.4, GM §6.2]
- After P3, optional: webmail calendar (once JMAP Calendars is an RFC), offline mode, delegation, S/MIME and OpenPGP, local AI summaries and replies. [AD]

### P4, the organization

- Multi-tenancy, SSO and LDAP, shared mailboxes and calendars, mail undelete, delivery dashboard, DMARC and TLS-RPT report dashboard, optional local AI spam model isolated on the server. [B §Vision]
- AR/SE additions: OAuth AS with OAUTHBEARER (mailmaint profile), SIEM audit export, opt-in PGP/S/MIME on delivery with RFC 9980 PQ keys, JMAP Calendars when published, multi-tenant isolation tests. [AR §9.4, SE §9.2]
- Success: an organization of a few dozen mailboxes runs Tabellarius as main mail server with P4 features, verified on a test deployment. [B §Success Criteria, ML 66]

### Maturity

- Replication and high availability following Lorica's path (warm standby by encrypted op-log shipping, then automatic failover). [B §Vision, AR §9.4]

### Watch list

- DKIM2 with ML-DSA-44, ARC to Historic, PQ certificates (MTC), ML-DSA in rustls/aws-lc-rs, CRA implementing acts, NIS2 in France. [AD]

### Never

- Outlook desktop protocols (EWS, MAPI), chat, video, file sharing beyond JMAP/WebDAV, cloud AI, Windows, license keys or editions. [B §Scope, §Success Criteria]

---

## 16. Cross-cutting NFR candidates

### Resources and performance

- RAM under 256 MB for 50 accounts with 150 open IDLE or push sessions, local AI off. [B §Success Criteria] AR scenario: 10k to 50k messages per account, 15 account handles open; estimate 85 to 150 MB idle. [AR §1.5]
- RAM under 1 GB at peak while importing the largest mailbox or absorbing an inbound burst; comfortable on a 2 GB VPS. [B §Success Criteria]
- CPU budget: to be set in the PRD. [B §Success Criteria] OPEN.
- Inbound throughput 10 messages/s with full pipeline. [AR §8.6]
- p99 latency on a 50k-message mailbox: JMAP `Email/query` under 100 ms; IMAP `UID FETCH ... CHANGEDSINCE` under 50 ms. Canonical query set in [AR §3.1]. 
- Memory gate as CI (256 MB cgroup), login-flood test, encryption overhead measurement. [AR §8.6]
- Local AI model RAM/CPU documented separately from the 256 MB budget. [AR §5.4]

### Reliability and crash safety

- Zero lost acknowledged writes and zero corruption over 1000 SIGKILL iterations during mixed writes; index consistent or rebuilt; recovery time measured on a 5 GB account. [AR §3.1, §8.6]
- `250` only after durable commit. [AR §4.1]
- Queue holds (undo/scheduled send) survive restarts. [AR §4.5]
- Panic containment per connection; panic counter metric. [AR §1.2]
- Single node; SMTP retries cover short outages. [AD §Rejected alternatives]

### Security

- See sections 3, 4, 12, 14. Every parser bounded and fuzzed to at least Lorica's standard. [B §Risks]
- TLS 1.2 minimum, 1.3 preferred; hybrid X25519MLKEM768 on by default; one crypto provider (`aws-lc-rs`, `ring` banned). [AD, AR §7.3]
- Fail closed under any config (Dovecot lesson). [SE §3.2]

### Privacy and GDPR

- No mail content to third parties; no cloud AI. [B §Scope, AD]
- Retention defaults (section 8), per-account export and erasure including backups via crypto-shredding. [AR §3.10]
- Logs: CNIL guidance 6 months to 1 year for access logs. [SE §8.3]
- Unsubscribe and image loads performed server-side to avoid leaking user IP. [AR §6.4, SE §6.2]

### Observability

- Prometheus metrics, spam metric per mailbox/week, delivery history, audit log, DNS drift alerts, journald logging without content. [AR §5.3, §7.2, §3.10]

### Compatibility test matrix (real clients and peers)

| Client or peer | Protocol | Phase | Source |
|---|---|---|---|
| Thunderbird (desktop) | IMAP, SMTP, CalDAV/CardDAV | MVP-A | [AR §8.4] |
| Thunderbird Android | IMAP | MVP-A | [AR §8.4] |
| Gmail app on Android | IMAP + app password | MVP-A | [B, AR §8.4] |
| iOS Mail, Calendar, Contacts | IMAP, DAV via mobileconfig | MVP-A | [AR §8.4] |
| DAVx5 | CalDAV/CardDAV | MVP-A | [AR §8.4] |
| Apple Calendar | CalDAV | MVP-A | [AR §8.4] |
| Outlook desktop | IMAP via Autodiscover | MVP-A | [B, AR §6.6] |
| Gmail, Outlook.com receivers | inbox placement, SPF/DKIM/DMARC pass | MVP-A | [B §Success Criteria] |
| Postfix 3.11 (PQ), older Postfix, OpenSSL 3.5, middlebox dropping large ClientHello | SMTP TLS | MVP-A | [AR §8.3] |
| Gmail app, iOS Mail, Outlook mobile, Samsung Mail | EAS | P2 | [AD, GM §2.2] |

Conformance suites: Dovecot imaptest, Fastmail JMAP suite, CalDAVTester, Pigeonhole scripts (license UNVERIFIED), swaks incl. smuggling vectors, openspf, RFC 9989 tree-walk vectors, local signed zone for MTA-STS/DANE/TLS-RPT. [AR §8.3]

### Accessibility

- No source sets an accessibility requirement. Only mention: Gmail screen reader support listed as UNVERIFIED in the feature inventory. [GM §1.8] OPEN for MVP-B and admin/portal UIs.

### Licensing

- No feature at any point requires a license key or a separate edition; Apache-2.0; DCO, no CLA. [B §Success Criteria, AD]

---

## 17. Source-vs-brief conflicts (brief wins)

| # | Topic | Brief | Source says |
|---|---|---|---|
| C1 | Image proxy phase | MVP-B [B §Scope, ML 57] | P3 [AR §6.2, §9.4, §2.2 fetch; GM §6.2]; MVP baseline [SE §9.1] |
| C2 | ARC sealing | MVP-A includes ARC; sealed on forwards [B, AD] | Verify only, "do not sign" [SE §3.1, §9.1] |
| C3 | DMARC aggregate report sending | MVP-A sends DMARC and TLS-RPT aggregate reports [B §Scope, ML 61] | AR plans only TLS-RPT sending in MVP (M5), DMARC reports P4 [AR §4.2, §9.4]; CR says build reports in P4 [CR §1] |
| C4 | Effort estimate | Plan uses Lorica-calibrated 4-7 months to MVP-A [ML 54, 62, AD] | 85-114 owner-weeks to MVP-A, 26-34 to MVP-B [AR §9.3] |
| C5 | Encryption of stored mail | "Storage encrypted per account" [B §Scope] | Live `account.db` (incl. FTS body text) page-encrypted only if spike S2 succeeds, else full-disk encryption [AR §3.2, §3.10] |
| C6 | List identity type phase | MVP-A [B §Scope] | "MVP or early phase 3" [GM §6.3] |
| C7 | 2FA for users | Offered to every user [ML 51, AD] | On by default for new portal accounts, strongly prompted [AR §6.5] |
| C8 | Shadow mode | Classifies a copy, without delivering [B, AD §Antispam notes] | Classify then deliver everything to a test mailbox [AR §4.1] |
| C9 | CalDAV/CardDAV timing | Stays in MVP-A (revisited at pace checkpoint) [ML 63] | Lever proposed to move after cutover with Radicale [AR §9.3] |
| C10 | P2 content | EAS 14.1/16.1 + ManageSieve [B §Vision] | Adds POP3, REQUIRETLS, HTTP send API, attachment indexing [AR §9.4] |
| C11 | JMAP Calendars / webmail calendar | After P3, optional [AD] | P4 [AR §6.4, §9.4] |
| C12 | Storage engine | Not in brief; AD says spike decides | CR recommends redb + tantivy; AR SQLite + FTS5 [CR §6, AR §3.1] |
| C13 | Peak memory | Under 1 GB peak [B] | "peaks stay under 2 GB with wide margin" [AR §1.5] |
| C14 | Portal filters | "Simple filters" [B] | Sieve scripts managed through the portal [AR §9.3 M7] (superset, not contradiction) |

---

## 18. Open questions that block the PRD

1. Supported scale for MVP-A and P4: accounts, mailbox size, inbound rate. Named open by the brief; the NFRs above assume 50 accounts and 10k-50k messages. [B §Risks]
2. CPU budget: the brief defers it to the PRD. [B §Success Criteria]
3. Encryption-at-rest requirement wording (C5): is full-disk encryption an acceptable fallback for the live account database and search index, or is per-account encryption of the index mandatory?
4. Gmail app "Report spam" on IMAP: if it does not move to the server's Junk, phone users cannot train or count missed spam, which weakens the spam success criterion. [B §Risks]
5. Modoboa password schemes present: decides whether any user faces a forced reset at cutover. [B §Risks]
6. DMARC aggregate sending in MVP-A (C3) is in scope but not planned or estimated in the architecture proposal: confirm it stays.
7. 2FA default for mailbox users (C7) and server-wide spam prior default: owner decisions listed in [AR §12.3].
8. Shadow-mode semantics (C8): classify-only or deliver to a test mailbox; changes the cutover requirement.
9. MVP-B operator set and accessibility target: needed to make the webmail requirements testable.
