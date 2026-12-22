---
title: "PRD reconciliation against the research reports: Tabellarius"
created: 2026-12-06
author: Romain G.
status: review input for the PRD, not a decision record
---

# PRD reconciliation against the research reports

Target: `prd.md` and `addendum.md` in this folder. Inputs: `research/security.md` (SE), `research/gmail.md` (GM), `research/architecture.md` (AR), `research/crates.md` (CR) in `docs/briefs/brief-tabellarius-2026-12-06/`, checked against `brief.md` (B) and the brief `addendum.md` (BA). The brief wins where it conflicts with research. Conflicts C1 to C14 settled in the PRD addendum are not re-reported. Pure implementation choices (crates, storage engine internals) are ignored unless the PRD states something that contradicts them.

## Summary

| Severity | Count |
|---|---|
| High | 4 |
| Medium | 20 |
| Low | 21 |
| **Total** | **45** |

Factual claims in the PRD that the research contradicts or does not support: R-04 (Sieve `reject` vs "never bounce", internal contradiction), R-11 (ARC trust scope), R-12 (NFR-17 vs fuzzy-hash sharing), R-13 (FR-55 vs NFR-20), R-14 (archive vs FR-49), R-22 (CR-5 overclaim), R-28 (MTA-STS mode), R-29 (RFC citations), R-39 (CRA stated as fact). RFC numbers otherwise checked and consistent with the research: 9989 (DMARC), 9979 (keywords and mailbox attributes), 8617, 8461, 7672, 8460, 8058, 4865, 8314, 9051, 6376, 8463, 7208, 4791, 6352, 6578, 5228.

---

## High

### R-01 CSRF, Origin checks and the JMAP authentication model are absent

- **Research:** SE §6.4 and §9.1 ("Bearer-token JMAP API, SameSite cookies, Origin checks on push"); AR §6.5 ("JMAP POSTs from the webmail also require a custom header and `Origin` check. Third-party JMAP clients use `Authorization: Bearer`/`Basic` with app passwords. Push endpoints check `Origin`"); SE §6.4 "CORS: deny by default; no wildcard with credentials". BA §Security baseline (author decision): the content origin is a subdomain, "same-site with the webmail, so cookies with SameSite still flow and isolation rests on the sandbox and the CSP".
- **What it says:** because the default Content origin is same-site with the Webmail host, `SameSite=Strict` is not a CSRF boundary against it. State-changing requests need a custom header plus an exact `Origin` check; push (EventSource, WebSocket) checks `Origin`; CORS is deny-by-default. Cookies use the `__Host-` prefix so a sibling subdomain cannot overwrite them.
- **PRD:** FR-20 states cookie attributes only ("host-only, secure, HTTP-only, same-site-strict"). FR-69 states app passwords for third-party clients. No CSRF, Origin, CORS or push-origin requirement anywhere; FR-61 also allows the Admin console behind a reverse proxy, where the same question applies.
- **Fix:** add a requirement (FR-20 or a new FR in §4.13): every state-changing request on the Webmail, Account portal, Admin console and JMAP API requires a custom request header and an `Origin` matching the serving host; JMAP push endpoints check `Origin`; CORS denies cross-origin credentialed requests by default; session cookies carry the `__Host-` prefix. Testable: a credentialed POST from the Content origin or any foreign origin is refused.

### R-02 No shared SSRF-safe outbound fetcher; one-click unsubscribe has no SSRF limits at all

- **Research:** AR §2.2 (`tabellarius-fetch`: "SSRF guard (deny private, loopback, link-local and metadata ranges after resolution), size, time and redirect limits, no cookies. Used by MTA-STS policy fetch, one-click unsubscribe and the image proxy"), AR ADR 31; SE §6.2 (proxy "enforces size and content-type limits, re-encodes or at least validates images, refuses private/loopback addresses"; "every URL-bearing HTML/CSS construct must go through one rewriting function, tested by fuzzing", after 2026 bypasses via `image-set()`); GM §5.2 (unsubscribe needs "Outbound HTTPS client with SSRF protections").
- **What it says:** three features make the server fetch attacker-chosen URLs. All go through one client that resolves, then checks the resolved address (and every redirect hop) against private, loopback, link-local and cloud-metadata ranges, with size, time and redirect caps and no cookies.
- **PRD:** FR-74 (unsubscribe POST performed by the server) states no restriction. FR-76 says "refuses private and internal network addresses" but not "after resolution", not per redirect, and no size, type or time limits, no image validation, no single URL rewriter for CSS. FR-37 (MTA-STS policy fetch to arbitrary recipient domains) states none.
- **Fix:** add one requirement (NFR in Security, referenced by FR-37, FR-74, FR-76): every server-side fetch of an externally supplied URL refuses destinations in private, loopback, link-local and metadata ranges as resolved at connect time and on each redirect, caps redirects, response size and time, sends no cookies; the image proxy also enforces content-type and validates images; every URL-bearing HTML and CSS construct (`src`, `url()`, `image-set()`, `cross-fade()`) is rewritten by one function. Testable: DNS-rebinding and redirect-to-`169.254.169.254` vectors are refused.

### R-03 How the cookieless Content origin authorizes downloads is unspecified

- **Research:** SE §6.4 ("Download/upload URLs: short-lived signed URLs on the untrusted origin, so attachments can be fetched without a cookie on that origin"); AR §6.5 ("Downloads use short-lived signed URLs in the JMAP `downloadUrl` template"), AR §9.3 M12; BA §Security baseline ("a cookieless content origin with signed URLs").
- **What it says:** the Content origin receives no cookies, so access to bodies and attachments is authorized by short-lived, signed, per-user URLs.
- **PRD:** FR-75 says the Content origin "receives no cookies" and serves attachments, but never says how a request there is authorized. Absent from FR-69 too. An architect could ship unauthenticated or long-lived URLs.
- **Fix:** add to FR-75: bodies, attachments and blob downloads on the Content origin are reachable only through signed URLs bound to the account and object, expiring after a short lifetime `[ASSUMPTION: minutes]`; an expired, altered or other-account URL is refused. Same rule for the Admin console's message views (FR-62).

### R-04 Sieve `reject` contradicts "never bounce an accepted message"

- **Research:** AR §4.1 ("Reject during SMTP, never bounce later (no backscatter). Per-recipient differences only change filing") and ADR 11; extract §4 (same, AR §10 ADR 11).
- **What it says:** after DATA is accepted, per-recipient decisions only change filing; nothing generates a bounce to an external sender.
- **PRD:** FR-24 "The system never sends a bounce for a message it accepted from an external sender." FR-26 lists `reject` among supported Sieve actions, running "at delivery". A Sieve `reject` (RFC 5429) after acceptance sends a rejection message to the envelope sender: backscatter, and a direct contradiction inside the PRD.
- **Fix:** state the invariant in FR-26: `reject`/`ereject` produce an SMTP-time refusal only when the decision can be returned in the SMTP transaction (for example a single-recipient transaction); otherwise the message is discarded for that recipient and no message is sent to the sender. Let the architecture pick the mechanism; the PRD fixes the outcome.

---

## Medium

### R-05 Step-up re-authentication misses 2FA and password changes

- **Research:** SE §4.3 ("re-auth (step-up) for sensitive actions (adding app passwords, forwarding rules, changing 2FA)").
- **PRD:** FR-19 requires re-authentication for forwarding rules, redirects, App passwords and new-device sign-in only.
- **Fix:** add to FR-19: changing the password, disabling or changing 2FA, adding or removing a passkey, and regenerating recovery codes require re-authentication, send a notification and are audited.

### R-06 Account enumeration through timing is not covered

- **Research:** SE §4.3 ("Constant-time verification path also for unknown users (dummy hash) to avoid user enumeration"); AR §6.5 ("Dummy-hash verification for unknown users avoids enumeration"); extract §3.
- **PRD:** FR-18 "Responses do not reveal whether an account exists" (content only).
- **Fix:** extend FR-18: response content and response time for an unknown account are indistinguishable from a wrong password on an existing one, on every protocol. Testable with a timing comparison in CI.

### R-07 Admin API and command-line access have no credential model

- **Research:** SE §3.2 (Exchange CVE-2025-53786 row: "admin API keys, OIDC client secrets and signing keys scoped and rotatable; no shared service principal"); SE §10 item 3 (unified credential model); AR §2.2 (`tabellarius-admin`: "Admin REST API ... CLI over a Unix socket"), AR §7.1.
- **PRD:** FR-60 and FR-80 say settings are editable "from the Admin console, an API or the command line". Nothing says how the API authenticates, whether API credentials are scoped, rotatable and audited, or who may use the CLI socket.
- **Fix:** add to FR-9 or FR-80: API access uses per-Administrator credentials that are scoped, revocable, rotatable and audited, and inherit the 2FA requirement at creation; the local command line is restricted to the service user and root (socket permissions), and its actions are audited under the invoking identity.

### R-08 STARTTLS buffer discard, no plaintext auth and no PREAUTH are stated for SMTP only

- **Research:** SE §3.2 (NO STARTTLS row: command injection, PREAUTH stripping) and §9.1; AR §4.1 ("No PREAUTH, no plaintext AUTH before TLS, on any protocol"), AR §4.2 (587 "same buffer discard"); BA §Security baseline ("SMTP and IMAP: ... input buffer cleared at STARTTLS, no PREAUTH").
- **PRD:** FR-22 sits under inbound SMTP. FR-35 (port 587) and FR-48 (port 143) say "mandatory STARTTLS" without buffer discard; PREAUTH is never mentioned.
- **Fix:** move the STARTTLS rules into a cross-protocol requirement (or extend FR-22): on every STARTTLS listener (25, 587, 143) input buffered before the switch is discarded and pipelined bytes after the command close the connection; no authentication before TLS on any listener; the IMAP server never sends PREAUTH. Autoconfiguration advertises implicit TLS (465, 993) first.

### R-09 Outbound CRLF normalization and Bcc stripping are absent

- **Research:** SE §3.2 SMTP smuggling row ("As a sender, normalise line endings before sending"); AR §4.1 ("Outbound, line endings are normalised to CRLF ... so Tabellarius cannot become the smuggling sender"), AR §4.2 ("`Bcc` stripped"), ADR 28.
- **PRD:** FR-35 validates `From`, adds `Date`/`Message-ID`, removes the client IP; FR-37 covers delivery. Neither covers line-ending normalization or `Bcc` removal.
- **Fix:** add to FR-35: the `Bcc` header is removed before delivery; outgoing data is normalized to CRLF so no bare CR or LF leaves the server. Testable with the smuggling vector set used for FR-22, run outbound.

### R-10 Connection caps, session caps, timeouts, and THREAD/LIST budgets

- **Research:** SE §3.2 Dovecot row (CVE-2026-33607 LIST backtracking, CVE-2026-40014 O(N^2) THREAD) and §9.1 "Resource budgets everywhere"; AR §1.2 ("per-IP and global connection caps, per-account session caps ... complexity budgets for IMAP SEARCH, THREAD and LIST patterns (LIST wildcards matched without backtracking), plus per-connection timeouts"); BA §Security baseline.
- **PRD:** FR-48 budgets SEARCH only. NFR-13 covers parser size and depth, not connection or session counts, timeouts, THREAD or LIST. FR-18 covers authentication rate only.
- **Fix:** extend FR-48 to SEARCH, THREAD, SORT and LIST patterns (LIST matching without backtracking); add an NFR for per-IP and global connection caps, per-account session caps and idle and command timeouts on every listener, with defaults that hold NFR-2 during a connection flood.

### R-11 ARC is trusted for any sealer, not for listed forwarders

- **Research:** AR §5.1 L3 ("ARC as a weak positive only for listed forwarders"); extract §4 ("ARC verified as a weak positive signal for listed forwarders only").
- **PRD:** FR-23 "verifies ARC as a weak positive signal for forwarders". Anyone can add a valid ARC seal, so an unscoped positive signal is exploitable.
- **Fix:** FR-23: an ARC chain counts as a positive signal only when the sealer is on a list of trusted forwarders (shipped default plus Administrator additions); other seals are ignored for scoring.

### R-12 NFR-17 forbids the shared fuzzy-hash signal FR-28 relies on

- **Research:** BA §Antispam notes ("fuzzy content hashes shared across servers (Pyzor-style), hash blocklists" listed as useful signals for the author's image spam); CR §7 ("BUILD own Pyzor client"); SE §1.1 (fuzzy hashes and hash blocklists remain valid for image spam).
- **PRD:** FR-28 lists "fuzzy content hashes"; FR-33 "hash lists"; NFR-17 allows only "DNS-based reputation queries" to reach a third party. A Pyzor-style query sends a content digest to a non-DNS third-party server, so the PRD as written forbids it while the brief's antispam notes count on it.
- **Fix:** decide in NFR-17: either allow content-digest queries (Pyzor-style, hash lists) listed and disclosed in the Admin console like DNS lists (FR-33), or state that fuzzy hashes are local only (TLSH against local and downloaded lists) and drop shared queries. The first keeps the signal the image-spam target depends on; the second keeps the privacy rule absolute.

### R-13 Account deletion vs the append-only audit log

- **Research:** AR §3.10 data lifecycle table (auth and security events "deleted with the account: yes, except security audit entries kept per policy").
- **PRD:** FR-55 "After deletion, no row, file or live key of the account remains outside backups." NFR-20 requires an append-only, tamper-evident audit log that includes account security events and Administrator access to mail content. The two cannot both hold.
- **Fix:** FR-55: audit-log entries are exempt and kept for their own retention (NFR-18), with the account identifier pseudonymized where the hash chain allows; state the exception explicitly in the deletion test.

### R-14 Archive semantics conflict with FR-49 under multi-Mailbox membership

- **Research:** GM §5.2 Archive row ("Remove Inbox membership; Archive mailbox role"); AR §12.1 ("Archive removes the Inbox membership"); AR §3.4 (optional `\All` virtual mailbox).
- **PRD:** FR-70 lists "archive" without defining it. FR-49: "A message left with no membership goes to Trash." If Archive means "remove the Inbox membership" (the research's label semantics), an Inbox-only message archived from the Webmail would land in Trash.
- **Fix:** define Archive in FR-70: move to the Mailbox with the Archive role (folders UI in MVP-B), so a message always keeps one membership; state whether an `\All` virtual Mailbox is offered over IMAP (see R-37).

### R-15 COPY plus EXPUNGE, and COPY into Junk, are not defined as Junk moves

- **Research:** AR §5.2 trigger ("adds or removes a Junk-role membership, or sets `$Junk`/`$NotJunk` ... whether it came from IMAP MOVE, COPY + EXPUNGE, JMAP"); extract §5.
- **PRD:** Glossary "Junk move" says "moves a message into or out of the Junk Mailbox". With FR-49, COPY into Junk adds a membership while the message stays in Inbox; clients without MOVE use COPY then EXPUNGE. Whether these train and count (FR-29, FR-31) is undefined, and Q2 (Gmail app behavior) depends on it.
- **Fix:** glossary and FR-29: a Junk move is any User-originated change that adds or removes a Junk-role membership or sets `$Junk`/`$NotJunk`, including COPY and COPY plus EXPUNGE; define what happens to the Inbox membership when only a COPY into Junk occurs.

### R-16 First-contact banner and impersonation warnings have no UI requirement

- **Research:** AR §5.1 L5 ("First contact from an address or domain: mild signal plus a webmail banner"); SE §9.1 ("Anti-phishing heuristics: ... display-name impersonation, first-contact banner"), SE §1.3.
- **PRD:** FR-28 scores relationship signals; FR-30 stores explanations. No Webmail requirement (FR-70 to FR-77) shows a first-contact or display-name-impersonation warning to the User.
- **Fix:** add to FR-70 or FR-75: the conversation view shows a banner for first contact from an address or domain and a warning when the display name matches a known contact or internal User while the address is external or a lookalike. Needed by the UX workflow.

### R-17 Webmail folder management is not stated

- **Research:** GM §6.2 MVP row ("folders UI on a labels-capable storage model"); AR §6.2 ("folders UI on the labels-capable model").
- **PRD:** FR-70 allows moving messages; FR-77 lists settings. Creating, renaming, nesting and deleting Mailboxes in the Webmail is absent, and §7 only lists "Mailbox list".
- **Fix:** add to FR-70 or FR-77: a User can create, rename, nest, reorder and delete Mailboxes (role Mailboxes protected), with the result visible over IMAP.

### R-18 The List identity unsubscribe endpoint is not specified

- **Research:** AR §4.3 ("an HTTPS URL on the webmail host with a signed token, plus a `mailto:` on the bounce domain"), AR §6.6 (public listener hosts "the List-Unsubscribe endpoint for list identities"); GM §3.2 (HTTPS endpoint served by Tabellarius plus mailto).
- **PRD:** FR-45 requires headers and immediate honoring but not the endpoint: a public HTTPS endpoint already in MVP-A (before the Webmail), an unforgeable per-recipient token, and processing of `mailto:` unsubscribe mail.
- **Fix:** add to FR-45: the system serves the unsubscribe endpoint on the public HTTPS host from MVP-A; tokens are signed per message and recipient so a third party cannot unsubscribe someone else; repeated requests are idempotent; `mailto:` unsubscribes on the bounce domain are honored the same way.

### R-19 Who validates DNSSEC for DANE is unstated

- **Research:** SE §3.1 DANE row ("validate outbound (needs a DNSSEC-validating resolver)"); CR §1 recommendation ("rustls `ServerCertVerifier` fed by hickory TLSA lookups with DNSSEC validation enabled"); AR §4.2.
- **PRD:** FR-37 "using DANE when the receiver publishes authenticated TLSA records" without saying where authentication comes from. Trusting an upstream resolver's AD bit over the network is not authentication.
- **Fix:** FR-37: the server validates DNSSEC itself for TLSA, MX and MTA-STS lookups (or, if the architecture relies on a local validating resolver, Preflight FR-2 checks it). Testable with the local signed zone in CR-3.

### R-20 Trusted proxy handling is absent

- **Research:** AR §4.1 ("PROXY protocol (opt-in)"); extract §4 ("Optional PROXY protocol (opt-in)").
- **PRD:** FR-61 documents the Admin console behind a reverse proxy such as Lorica, and FR-18 keys the rate limiter by source network. Behind a proxy every client shares the proxy's address, and the rate limiter, audit log and Delivery history record the wrong IP.
- **Fix:** add to FR-80: a list of trusted proxies whose PROXY protocol header or forwarding header is honored, off by default; untrusted forwarding headers are ignored. Testable: rate limiting stays per client behind Lorica.

### R-21 TLS groups and suites are not an operator setting; no PQ-only guard

- **Research:** SE §2.1 ("Do not offer a PQC-only mode for SMTP server-to-server: it causes plaintext fallback at peers"), SE §2.7 item 2 ("groups configurable for interop incidents"); AR §7.3 ("One config module holds groups and suites so an interop incident is a setting, not a release"), AR §4.2.
- **PRD:** NFR-14 and FR-37 fix the defaults but give the Operator no way to change groups during an interop incident, and do not forbid a PQ-only SMTP mode.
- **Fix:** add to NFR-14: TLS groups and cipher suites are runtime settings (audited) with secure defaults; the SMTP client and server never offer a PQ-only group set.

### R-22 CR-5 promises receiver requirements the server cannot control

- **Research:** GM §3.1 (all-sender rules include "spam rate < 0.3%"; Gmail marketing mail needs "a visible body link"), GM §3.2 (what the server must do).
- **PRD:** CR-5 "Default outbound behavior meets the Gmail, Yahoo and Microsoft sender requirements for all senders". Spam rate and body unsubscribe links depend on the sender's content and behavior, so CR-5 is not testable as written and overclaims.
- **Fix:** scope CR-5 to the server-controllable subset: aligned SPF/DKIM/DMARC, DKIM key size, forward-confirmed PTR (FR-2), TLS, RFC 5322 conformance (FR-35), RFC 8058 headers for List identities (FR-45). Name spam rate and body links as the sender's responsibility.

### R-23 No phishing efficacy requirement

- **Research:** AR §8.5 ("an LLM-rewritten phishing set to verify that L3/L5 catch what Bayes misses"), AR §11 risk 10; SE §1.1 (LLM-rewritten spam made SpamAssassin misclassify up to 73.7%).
- **PRD:** SM-3 and SM-4 measure spam only; nothing requires the relationship and lookalike layers (FR-28) to catch wording-independent phishing.
- **Fix:** add a secondary metric or an FR-28 acceptance criterion: on a maintained corpus of LLM-rewritten phishing, lookalike-domain and display-name-impersonation messages, the filter files at least a stated share to Junk or flags them `[ASSUMPTION: threshold set after the first corpus run]`.

### R-24 The Sieve extension set is referenced but never defined

- **Research:** extract §4 (Sieve extension list OPEN, AR §9.3 M7 "extensions as in r1", r1 not available); GM §5.2 (vacation via Sieve, imap4flags, RFC 9661 for JMAP).
- **PRD:** CR-1 cites "Sieve (RFC 5228 and the extensions of FR-26)", but FR-26 lists actions, not extensions. Modoboa script compatibility (FR-26) and JMAP Sieve (FR-69) both depend on the set.
- **Fix:** list the MVP-A extensions in FR-26 (at least `fileinto`, `envelope`, `imap4flags`, `vacation`, `copy`, `body`, `variables`, `subaddress`, `relational`, `date`, `mailbox`, `reject`/`ereject` per R-04), checked against the scripts in the author's Modoboa install.

---

## Low

### R-25 Password hash parameters and rehash on outdated parameters

- **Research:** SE §4.2 (argon2id, OWASP baseline m=19 MiB, t=2, p=1), SE §2.7 item 1 (PHC strings); AR §3.10 ("rehash-on-login for legacy and outdated argon2 parameters").
- **PRD:** FR-15 says "memory-hard hash" and upgrades imported hashes only.
- **Fix:** FR-15: stored hashes are self-describing (PHC strings); parameters at least the OWASP baseline; a hash with outdated parameters is rehashed on the next successful sign-in.

### R-26 Symmetric key strength and future asymmetric wrapping

- **Research:** SE §2.6 (AES-256 quantum-resilient, AES-128 contested), SE §5.2 (any asymmetric wrapping must be hybrid ML-KEM + X25519); AR §3.10 ("symmetric AES-256 throughout").
- **PRD:** FR-54 states no key strength; §9 opens opt-in OpenPGP/S/MIME after P3 without the hybrid rule.
- **Fix:** FR-54: at-rest and backup encryption use 256-bit symmetric keys; any asymmetric key wrapping introduced later uses a hybrid post-quantum KEM.

### R-27 Certificate key-type agility

- **Research:** SE §2.2 ("certificate and ACME code must not assume a fixed key type"); AR §7.3 (ECDSA P-256 default, MTC 2027+).
- **PRD:** FR-6 is silent on key type.
- **Fix:** FR-6: ECDSA P-256 by default; key type is a setting so a later PQ or MTC issuance needs no release.

### R-28 MTA-STS `enforce` versus `testing`

- **Research:** AR §4.2 ("DANE when authenticated TLSA exists, else MTA-STS `enforce`, else opportunistic"); extract §6.
- **PRD:** FR-37 "otherwise MTA-STS when published". A receiver in `testing` mode must not cause delivery failure (RFC 8461). FR-4 does not say which mode Tabellarius publishes for its own domains.
- **Fix:** FR-37: only `enforce` policies block delivery; `testing` failures are reported via TLS-RPT. FR-4: own policy published in `testing` first, switched to `enforce` once TLS-RPT reports are clean `[ASSUMPTION]`.

### R-29 RFC citations incomplete in CR-1; report format unverified

- **Research:** GM §3.1 and SE §3.1 (DMARC is RFC 9989 with RFC 9990 aggregate and RFC 9991 failure reports); AR §3.8 (IMAP QUOTA RFC 9208, JMAP Quota RFC 9425); AR §6.6 (RFC 6186 SRV); AR §4.4 (DSN RFC 3464). CR §1 describes the `mail-auth` 0.13.3 report module (2026-09-18) as DMARC aggregate, ARF and TLS-RPT generation without saying whether it follows the RFC 9990 aggregate format.
- **PRD:** CR-1 omits RFC 9990 although FR-38 sends DMARC aggregate reports, and omits 9208, 9425, 6186, 3461/3464. The PRD addendum states the 0.13.3 fork "covers generation" without noting the format question.
- **Fix:** add RFC 9990, 9208, 9425, 6186, 3461 and 3464 to CR-1; in the addendum, mark RFC 9990 conformance of the forked report module as to verify.

### R-30 DMARC record generation per RFC 9989

- **Research:** GM §0 item 5 and §3.1 (`pct`, `rf`, `ri` deprecated; new `np` tag; SPF alignment on MAIL FROM only).
- **PRD:** FR-4 and FR-23 cite RFC 9989 but do not carry the testable consequences.
- **Fix:** FR-4: generated records use no deprecated tags and set `np`; FR-23: `np` is evaluated. Covered by the CR-3 tree-walk vectors.

### R-31 Parser limit numbers and the cyclic-MIME test

- **Research:** AR §1.2, §4.1 (MIME depth 32, 1000 parts, cycle-safe traversal), AR §8.1 (CVE-2026-26312 shape terminates), AR §3.7 (FTS body text capped at 1 MB).
- **PRD:** NFR-13 requires limits without values; FR-56 has no indexing cap, which Users notice as unsearchable text.
- **Fix:** NFR-13: name the MIME defaults and the cyclic `message/rfc822` regression test; FR-56: body text beyond the cap is not indexed, and the cap is stated.

### R-32 "Push" in FR-69 is ambiguous

- **Research:** GM §6.2 (EventSource live updates in MVP; Web Push RFC 8620 + 9749 in phase 3); AR §6.4.
- **PRD:** FR-69 "WebSocket and push" can be read as Web Push, which is P3 (FR-85).
- **Fix:** FR-69: "EventSource and WebSocket push"; Web Push stays in FR-85.

### R-33 Search operator set gaps

- **Research:** extract §12 operator table (`size:` MVP-B; `header:`, `deliveredto:`, `rfc822msgid:` MVP-B candidates), GM §1.4.
- **PRD:** FR-71 omits `size:` and the three candidates and does not mention `AND`.
- **Fix:** add `size:` and `AND`; decide the three candidates explicitly (include or list as P3).

### R-34 Local AI boundary under-specified

- **Research:** SE §1.4 (classifier with no tools, bounded score from a fixed set, hidden text stripped); AR §1.3 ("no network (enforced by seccomp, not configuration)").
- **PRD:** FR-34 says isolated, no third party, score only.
- **Fix:** FR-34: no tools, no network enforced by the sandbox, output from a fixed label set, input is sanitized visible text with hidden text stripped and reported as a signal.

### R-35 User visibility of Administrator access to mail

- **Research:** SE §8.3 ("Admin access to mailbox content must be explicit, logged, and visible to the user where the organisation's policy allows").
- **PRD:** FR-62 logs it; the User never sees it.
- **Fix:** FR-62: the access appears on the User's Security page unless the Operator disables it, with the setting itself audited.

### R-36 OAuth grants as a persistence vector

- **Research:** SE §4.3 (persistence via "forwarding rules, Sieve redirects, app passwords and OAuth grants"; all four on one screen).
- **PRD:** FR-19 covers the first three; OAuth arrives with P4 (FR-86).
- **Fix:** FR-86: OAuth grants join the Security page and its step-up and notification rules when OAuth ships.

### R-37 Gmail app All Mail and the optional `\All` Mailbox

- **Research:** AR §3.4 (optional `\All` virtual mailbox "for clients that expect it"); extract §7 (which mailbox the Gmail app treats as All Mail: OPEN).
- **PRD:** FR-48 and §13 do not mention it.
- **Fix:** add to §13 as an interop question verified with Q2 and Q3; decide whether `\All` ships in MVP-A.

### R-38 DAVx5 fallback and Gmail app regression suite after P2

- **Research:** GM §2.3 ("keep DAVx5 as the documented, supported fallback even after phase 2"), GM §6.4; AR §8.4 (automated Gmail app EAS regression suite); B §Risks.
- **PRD:** FR-83 makes DAVx5 the fallback only if the IP review fails; the regression suite appears only as a CR-2 row.
- **Fix:** FR-83: DAVx5 onboarding stays supported after EAS ships; each Gmail app release is checked by an automated EAS regression suite.

### R-39 CRA position stated as fact

- **Research:** SE §8.1 (non-monetised FOSS outside the CRA per secondary summaries; donations, paid support and Annex III classification UNVERIFIED); BA §Security baseline ("should keep the project outside ... This rests on secondary summaries").
- **PRD:** §8 "which keeps the project outside the EU Cyber Resilience Act's manufacturer duties".
- **Fix:** §8: "which should keep ... (based on secondary summaries, see §13 Q6)".

### R-40 Dangerous-attachment flag and preview scope in the Webmail

- **Research:** SE §6.3 ("Flag dangerous types"; previews in-browser in a sandboxed frame); AR §6.3 (pdf.js in a sandboxed frame, no server-side converters).
- **PRD:** FR-28 scores dangerous attachments; FR-75 serves attachments as downloads. No User-facing flag, and MVP-B preview scope is undefined for the UX workflow.
- **Fix:** FR-75: dangerous attachment types are flagged in the conversation view; state whether in-browser previews (images, PDF in a sandboxed frame) are MVP-B or P3.

### R-41 Undo-send cancel behavior

- **Research:** AR §4.5 ("`undoStatus: canceled` removes the entry and reopens the draft").
- **PRD:** FR-39 says held messages "can be canceled or edited" without the resulting state.
- **Fix:** FR-39: canceling during the undo window returns the message to the compose view as a draft.

### R-42 Queue keeps the per-message TLS requirement (REQUIRETLS readiness)

- **Research:** SE §9.2 (REQUIRETLS phase 2) and §10 item 8; AR §3.5 and ADR 30 (TLS requirement and outcome stored from day one).
- **PRD:** REQUIRETLS is not mentioned in any phase.
- **Fix:** list REQUIRETLS in P2 (§4.15) and state in FR-37 that each queued message records its TLS requirement and per-attempt TLS outcome.

### R-43 Change-log horizon and forced full resynchronization

- **Research:** AR §3.4 ("A client older than the tombstone horizon gets a full resync"), AR §3.10 (op log 7 days, change log and tombstones 30 days).
- **PRD:** NFR-18 lists no retention for change tracking; FR-48 and FR-65 promise no full resync after import but say nothing about long-offline clients.
- **Fix:** NFR-18: change log and tombstones kept 30 days; FR-48: a client offline longer than that performs a full resynchronization.

### R-44 DKIM RSA key size

- **Research:** GM §3.1 (Gmail requires DKIM keys of at least 1024 bits), GM §3.2 and SE §2.3 (RSA-2048 plus Ed25519).
- **PRD:** FR-36 says "an RSA key" without size; imported Modoboa keys (FR-36, FR-64) may be shorter.
- **Fix:** FR-36: new RSA keys are 2048 bits; imported keys under 1024 bits are flagged with a rotation prompt in the Admin console.

### R-45 Minimum sanitizer rules not named

- **Research:** SE §6.1 (no script, SVG, MathML, forms, `<base>`, `<meta http-equiv>`; CSS property allowlist without `:has()`, attribute selectors on form-like elements, `position: fixed`, `@import`, `@font-face`); AR §6.3.
- **PRD:** FR-75 says "sanitized" and relies on a payload corpus. The UX workflow needs to know which content will not render (forms, SVG, fixed overlays).
- **Fix:** FR-75: name the excluded element and CSS classes as the minimum rule set; the corpus test stays the acceptance check.
