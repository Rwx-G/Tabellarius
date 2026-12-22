---
title: "UX source extract: Tabellarius"
created: 2026-12-06
author: Romain G.
sources:
  - docs/prd/prd-tabellarius-2026-12-06/prd.md (final)
  - docs/prd/prd-tabellarius-2026-12-06/addendum.md
  - docs/briefs/brief-tabellarius-2026-12-06/addendum.md (Gmail feature table; the PRD addendum has none)
  - docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md (final)
  - docs/prd/epics.md
---

# UX source extract: Tabellarius

Working extract for the `bmad-ux` workflow. Ids are PRD ids (FR, NFR, CR, SM, UJ), spine ids (AD) and story ids (S n.m). `[A]` marks a value the source tags `[ASSUMPTION]`.

## 1. Surfaces

| Surface | Host / origin | Users | Gate | Main views (PRD 7 unless noted) |
|---|---|---|---|---|
| Setup (first-run page) | Loopback by default; beyond loopback only with a one-time setup token (>=128 bits, one use, one hour, printed to console and journal), served over TLS with an ephemeral self-signed cert whose fingerprint is printed (S 7.8 [A]). `serve` runs in first-run mode, no mail listener open. | Operator | MVP-A (S 7.8) | first-run page with setup token, Preflight, DNS diff, Recovery bundle test; plus host name, Install type, first Hosted domain, first Administrator + TOTP, ACME contact, notification address, backup target (FR-1); certificate issuance, DNS check and test message progress after commit (S 7.8) |
| Shadow labeling view (interim) | Admin listener (loopback), reached through a single-use CLI-minted link, session scoped to labeling (S 4.16 [A]) | Operator | MVP-A, week-16 slice; ships before the UX contract and is replaced by S 11.13 | labeling queue, message render in sandboxed frame, report vs SM-3 progress |
| Admin console | Admin listener, loopback only by default (FR-69); exposure needs an explicit setting; remote access via SSH tunnel or reverse proxy. `/api/v1/admin` only there (AD-31). | Administrator accounts (TOTP always) | MVP-A; "completed" MVP-A+ (every server feature, CLI parity test S 15.25) | overview, domains, accounts, Administrator accounts, aliases, Sending identities and Delivery history, outbound queue, Suppression lists, DNS and certificates, reputation services and trust lists, rejection log, Spam metric per account, legacy-hash status, consistency check result, Shadow mode report and labeling, import reports, Cutover checklist, settings, audit log. MVP-A+: backups and restores, TOML import/export with diff preview |
| Account portal | Web host (glossary); `/api/v1/account` | Users (Mailbox accounts), often non-technical (UJ-8) | MVP-A; "completed" MVP-A+; becomes Webmail settings in MVP-B (FR-71) | sign-in, password and 2FA, App passwords, Security page, vacation, Forwarding, filtering rules (Sieve upload), Spam metric. MVP-A+: Masked aliases, rule editor, device setup (iOS profile), sent-mail Delivery history |
| Webmail | Web host; mail views over JMAP, bodies from Content origin (AD-25) | Users | MVP-B | Mailbox list, Conversation list, Conversation view, compose, search, settings (absorbing the Account portal) |
| Content origin | `content.<mail-host>` by default, optionally separate registrable domain (FR-67, AD-16). Cookieless. | Embedded, not navigated | MVP-A | message bodies, attachments (download only), proxied images, inside sandboxed iframes without `allow-scripts` |
| List unsubscribe confirmation page | Web host, token-authorized, no session (S 5.12) | External recipients of List identity mail (anonymous) | MVP-A | minimal page from shared catalog; GET asks for confirmation, POST performs it [A: restyled once bmad-ux exists] |
| iOS profile download | Web host, single-use link valid 10 min [A], `410 Gone` after (S 15.15) | Users on iPhone | MVP-A+ | `.mobileconfig` download |
| Server-generated messages | Mail, rendered from catalog message codes in the recipient account's language (AD-25) | Users, Administrators | MVP-A (FR first at MVP-A+) | NDRs and delay notices (FR-42), quota 80/95 percent (FR-15), security notifications (FR-21), 2FA reset notice (FR-10), Administrator alerts (FR-90), pending-redirect notice (S 9.4) |
| CLI | Host, service user and root (FR-23, FR-89) | Operator | MVP-A | setup, import, backup, restore, check, keys, Administrator 2FA reset, Cutover recording; the import runs from the CLI and its reports are read in the console (PRD 7) |

Not built by the project but part of the journeys: Thunderbird, Gmail app on Android (IMAP + App password), DAVx5, iOS Mail/Calendar/Contacts (CR-2).

## 2. User roles

- **Operator** - installs and runs the host. On a Personal install, also the Administrator and a User (glossary).
- **Administrator account** - manages the server through the Admin console; separate from Mailbox accounts, never receives mail, always 2FA, cannot sign in to IMAP/SMTP/DAV/JMAP or the Web host sign-in (FR-11, S 11.4). Single role in MVP-A [A]; scoped roles in P4.
- **User** - owns one Mailbox account; uses Account portal, then Webmail, plus standard clients.
- **Install type** - Personal (one owner, maybe family accounts) or Organization; set at setup, changeable; drives a few defaults (FR-31, FR-36, FR-70).
- **Sending identity** - a credential, not a person; managed by Administrators (FR-47). No UI of its own.
- **External recipient** - meets only the unsubscribe page (FR-52).
- Personas: **Romain** (author, Personal install, technical, UJ-1 to UJ-7), **Claire** (part-time IT lead, 25-person firm, Organization install, UJ-8), **employees** (non-technical Users, webmail, phones, a few desktop clients).
- Consequence worth designing for: on a Personal install Romain holds two accounts (Administrator on the loopback console, User on the Web host portal/Webmail) with two sign-ins.

## 3. Journeys

PRD 2.3; reconstructed by the PM from the brief, not narrated by the author [A].

**UJ-1. Romain installs on a fresh VPS and gets a green DNS report** `MVP-A`
1. Fresh Debian host, signed package installed, a domain he controls.
2. Opens the first-run page with the one-time setup token the package printed.
3. Preflight checks outbound port 25, reverse DNS of every public address, blocklist status, clock.
4. Setup creates the Master key and makes him prove the Recovery bundle by decrypting a test object with it.
5. Setup shows the DNS records as a diff against what is published; certificates are issued.
- Climax: DNS check turns green for MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT; a test message reaches his Gmail address with SPF, DKIM, DMARC passing.
- Resolution: server ready for accounts.
- Edge: provider blocks port 25 or IPv6 has generic rDNS; Preflight names the cause and the exact request to send to the provider, disables outbound IPv6 until fixed.

**UJ-2. Romain moves from Modoboa without his clients noticing** `MVP-A`
1. Imports directory and DKIM keys; updates SPF; relays Sending identities through Tabellarius.
2. Turns on Shadow mode >= 2 weeks; labels the stored sample.
3. Runs a dry-run import of a Modoboa copy; reads the report.
4. Verifies a restore from an off-host backup on a second host.
5. Makes Modoboa relay all inbound to Tabellarius; final delta import; switches MX.
- Climax: Thunderbird and the Gmail app keep working without full resync (UIDs and passwords came across).
- Resolution: Modoboa stopped, kept installed; four-week spam measurement; removed only after it ends without rollback.
- Edge: severe bug in week one; exports every account to Maildir with Dovecot UID lists and restarts Modoboa without client resync (FR-76).

**UJ-3. Romain reads mail on the phone and pushes spam to Junk** `MVP-A`
1. Entry: account added in the Gmail app as personal IMAP with an App password created in the Account portal.
2. Reads new mail; a junk message reached the Inbox; moves it to Junk.
- Climax: the next similar message goes straight to Junk; the Account portal shows this week's missed-spam count.
- Resolution: Inbox stays clean with no setting changed. Calendars/contacts via DAVx5 until P2.
- Edge: Gmail app "Report spam" may not move to the server's Junk (Q2); moves from another client still train.

**UJ-4. Romain finds out why a password-reset email never arrived** `MVP-A`
1. A user of his code forge reports the reset email never came; the forge sends through its own Sending identity.
2. In the Admin console he opens the forge's Sending identity, filters Delivery history by recipient, opens the Delivery record.
- Climax: the record shows attempt, receiving server, source address, TLS details and the remote answer decoded in plain language ("Gmail rate-limited this sender, retry scheduled at 14:05"), then final delivery.
- Resolution: he knows whether to wait, fix DNS, or tell the user to check spam.
- Edge: address bounced before; record says whether it is on the Suppression list, which answer put it there, when it expires, how to remove it.

**UJ-5. Romain gives a shop its own address, then kills it** `MVP-A+`
1. Signed in to the Account portal.
2. Creates a Masked alias labeled with the shop's name; pastes it in the shop's form.
3. Months later spam arrives on it; disables it, then deletes it to tidy the list.
- Climax: further mail to it is refused at SMTP time, before and after deletion; his primary address was never exposed.

**UJ-6. Romain clears his inbox in the Webmail** `MVP-B`
1. Signs in with his passkey.
2. Reads Conversations; searches `from:bank has:attachment newer_than:30d`.
3. Unsubscribes from a newsletter with one click; archives with keyboard shortcuts.
4. Sends a reply, cancels it within the undo window to fix a typo.
- Climax: he no longer opens Thunderbird. (Release gate in S 18.15 replays exactly this path on every browser.)

**UJ-7. Romain recovers from a dead host** `MVP-A`
1. Has the Recovery bundle and an off-host backup.
2. On a new host: installs the package, provides the bundle, restores the latest backup, runs the consistency check.
- Climax: all Mailboxes, Sending identities, DKIM keys, settings back; clients reconnect with existing App passwords.
- Edge: bundle predates a Master key rotation; restore names the missing key generation instead of failing on the first message.

**UJ-8. Claire moves a 25-person firm off a hosted suite** `P4` orientation
1. Organization install.
2. Creates the domain and accounts in the Admin console.
3. Sends each employee a link to the Account portal.
4. Employees install the iOS configuration profile or follow the Android setup they are given.
- Climax: mail, calendars, contacts work on every device; she has Delivery history for the firm's automated senders.
- Resolution: shared Mailboxes and SSO in P4; until then she knows exactly what is missing.

## 4. Stated UI requirements

### PRD 7 User Interface Goals (verbatim)

- **Admin console.** "Appliance-style, as in Lorica: clarity and information density over visual polish; uniform status colors (green healthy, orange warning, red failing); every destructive action confirmed; every server feature represented by `MVP-A+`."
- **Account portal.** "A small set of plain pages, reachable from a link the Administrator sends; written for non-technical Users (UJ-8)."
- **Webmail.** "Designed after Gmail: a familiar layout (Mailbox list, Conversation list, reading pane or full view), keyboard-first, fast. It must feel at home to a daily Gmail user on day one."
- "The Modoboa import runs from the command line; its reports are viewed in the Admin console. Detailed design is the job of the UX workflow, which should start from these surfaces."

### Setup

- FR-1: guided setup sets host name, Install type, first Hosted domain, first Administrator with 2FA, ACME contact, notification address (FR-90), backup target. Page on loopback or one-time token (one use, one hour). Idempotent: re-run changes nothing unless confirmed. First Administrator cannot complete without TOTP; passkey enrollment refused on `localhost`.
- FR-2: each failed Preflight check names the cause and the fix (e.g. the request to send to the provider). A failed check blocks completion unless explicitly overridden [A]; override audited; console keeps showing the failed check. Override is per check with a typed confirmation (S 7.7).
- FR-3: setup does not finish until the Operator proves the Recovery bundle works ("A checkbox is not enough"); proof by upload or paste (S 7.8). Setup page and console state the protection given (TPM vs no TPM).
- FR-4: records shown as a diff against what the domain publishes; stricter existing policy kept; SPF merged.
- FR-5: end-of-setup test message to an external address; reports SPF/DKIM/DMARC result.
- S 7.7/7.8: setup resumable at first incomplete step [A]; CLI and page drive one engine; after commit the page shows certificate issuance and the DNS check until done.

### Admin console

- FR-68: full scope list (see section 1). Settings changes recorded in audit log. MVP-A+: every feature, backups/restores, TOML export/import with diff preview (CR-4).
- FR-69: loopback by default; every request authenticated, including loopback.
- FR-2 / FR-3: overview shows overridden Preflight checks and the Master key protection statement (S 11.10).
- FR-6: warning 14 days before cert expiry without renewal [A].
- FR-4 MVP-A+: guide the DMARC ramp to `quarantine`/`reject` after 4 weeks at `p=none` and MTA-STS to `enforce` after 2 weeks [A], pointing to received reports first (S 15.12).
- FR-7: DANE disabled with a visible warning when validation unavailable.
- FR-17: shows how many accounts still use legacy hashes; can force a reset.
- FR-35: proposes messages to label (every spam-scored message plus a random share [A: 10 percent]); sample viewable through FR-67; report gives missed spam per week, false positives, Known correspondent false positives, per-layer not-evaluated share.
- FR-36 / NFR-22: lists each enabled service and every outside contact, what each query discloses, and its terms; commercial-tier key entry.
- FR-40: rotate DKIM keys; imported RSA < 2048 flagged with rotation prompt, < 1024 flagged as rejected by Gmail.
- FR-43: queue by destination domain; hold/release, retry now, delete with or without NDR; searching a User's mail is audited.
- FR-50 / FR-51: Suppression list view/search/remove; Delivery history search by recipient, time, status; record shows each attempt with host, source address, TLS, policy, decoded plain-language cause.
- FR-61: console states the date by which deletion is complete in backups; deletion cancellable during grace (7 days [A]).
- FR-70 MVP-A+: content access only through an explicit action stating a reason; dialog states it is a procedural control; on Organization installs documents the duty to inform staff (S 15.19).
- FR-76: once the rollback window closes, prompt to remove Modoboa from the Trusted relay list.
- FR-77: Cutover checklist with nine items and status; Cutover itself stays an Operator action (no control switches DNS or stops services, S 14.3).
- NFR-25: audit log viewable; warns when checkpoints are not anchored off host; states tamper evidence does not resist root.
- AD-23 / S 11.10: settings list shows reason, safe default, bounds, restart needed, security-weakening flag; weakening changes need explicit confirmation and stay marked.
- S 11.4 / S 11.10: new Administrator forced through password change and TOTP enrollment first; last-Administrator disable/delete refused and explained; secrets (initial password, tokens) shown once.

### Account portal

- FR-71: password, 2FA, App passwords, Security page, vacation, Forwarding, filtering rules, Spam metric. MVP-A+: Masked aliases, iOS profile, rule editor, sent-mail Delivery history.
- FR-18: TOTP offered to every User, "encouraged" (S 11.7: dismissible prompt on overview at each sign-in [A]); recovery codes issued; MVP-A+ passkeys (RP id = registrable domain of mail host).
- FR-19: App password scoped to protocols, labeled by device, shown once, lists creation date, last use time, last use protocol.
- FR-21: one Security page listing web sessions, App passwords, Forwarding, filtering-rule redirects; revocable. Changes on the web require re-authentication. Admin-created Forwarding read-only with who created it. External redirect from any channel inactive until confirmed on the web with re-auth. MVP-A+: Administrator content access shown here (FR-70).
- FR-29: Sieve upload, vacation responder, simple Forwarding target; MVP-A+ simple rule editor generating Sieve. Upload errors give line and reason, or name the unsupported extension (S 11.9).
- FR-33 / FR-34: verdict explanation (score, layers, decision) and Spam metric per ISO week (missed spam, false positives, Known correspondent false positives separate).
- FR-14 MVP-A+: Masked aliases list with label, creation date, last message received; create, disable, re-enable, delete. Delete warns the address refuses mail forever and is never reused (S 15.3).
- FR-46 MVP-A+: Delivery history of own sent mail, last 30 days.
- FR-56 MVP-A+: iOS profile download with a newly generated App password; single-use link, 10 minutes [A].
- FR-66 / S 12.7: User can export own account (download via signed Content origin URL [A]).
- S 11.7: sign-in failure never says whether the account exists; password change requires step-up and ends other sessions [A]; 2FA enrollment shows QR and manual key, then recovery codes once with a way to save them.

### Webmail

- FR-79: Conversations; Archive, delete, star, read/unread, move, spam/not spam on whole Conversations or single messages; create, rename, nest, reorder, delete Mailboxes (role Mailboxes undeletable); first-contact banner; display-name impersonation / lookalike warning; dangerous attachments flagged; images preview in sandboxed frame; PDF preview P3.
- FR-80: free text plus operators `from: to: cc: bcc: subject: has:attachment filename: list: header: deliveredto: rfc822msgid: after: before: older_than: newer_than: larger: smaller: size: in: is:unread is:read is:starred`, quoted phrases, `-`, `AND`, `OR`, parentheses. Label/category/snooze/mute operators P3.
- FR-81: compose, reply, forward; rich text, attachments, signatures; any Send-as address; automatic drafts; sending through the Hold queue with undo and schedule.
- FR-45: undo window default 10 s, User-configurable 5 to 30 s; cancel returns to compose as draft; held messages cancelable/editable; scheduled messages in a `Scheduled` Mailbox.
- FR-82: core Gmail shortcuts (compose, reply, reply all, forward, archive, delete, next, previous, open, search, select, star, mark as spam, undo, go to, help), on by default, switchable off.
- FR-83: unsubscribe button only when one-click headers are covered by passing aligned DKIM; request performed by the server.
- FR-84: remote images blocked by default; load once or always for a sender; through image proxy.
- FR-85: signatures, Send-as addresses, vacation, filtering rules, Forwarding, Masked aliases, 2FA, App passwords; address autocomplete; dark mode; live updates without reload; quota display.
- FR-33: verdict details in the Webmail. FR-46: sent-mail Delivery history in Webmail.
- S 18.2: Conversation list virtualized, fetches only the visible window on 50,000-message accounts; every open tab converges.
- S 18.4: bulk actions with per-Conversation partial-failure reporting; undo restores memberships and reverses training.
- S 18.6: Trash and Junk excluded unless `in:` names them [A]; unknown operator searched as free text [A]; invalid query shows an error without a request; highlighted snippets.
- S 18.12: Account portal URLs redirect to matching Webmail settings pages; portal pages ship once.

### Brief addendum: Gmail feature phasing

| Feature | Phase |
|---|---|
| Conversation threads; instant search with operators; undo send; scheduled send; core shortcuts; one-click unsubscribe (server); signatures, send-as, vacation, autocomplete; remote images through proxy | MVP-B |
| Labels UI (storage ready from MVP-A); filters from a message; snooze; reply templates; automatic category tabs; subscription management, mute, nudges, saved searches; web push and installable web app; full shortcuts; PDF preview | P3 (FR-93) |
| Webmail calendar (after JMAP Calendars RFC), offline mode, delegation, S/MIME and OpenPGP, local AI summaries and replies | After P3, optional (FR-96) |
| Confidential mode, AMP email, cloud AI, tracking pixels, automatic read receipts | Never (PRD 9) |

## 5. Accessibility, i18n and browser floor

- **NFR-27 Accessibility:** WCAG 2.2 AA. Webmail from MVP-B; Admin console, Account portal and setup page from MVP-A+.
  - S 16.9: automated check per view fails the PR tier on any A/AA violation; status colors also conveyed by text or icon with text alternative; AA contrast; keyboard-only main tasks (sign in with 2FA, create App password, create Masked alias, confirm a redirect, run a backup, import configuration) with visible focus, no trap, WCAG 2.2 target sizes; manual screen-reader audit per release (NVDA on Firefox, VoiceOver on Safari [A]).
  - S 18.9: shortcuts can be turned off (SC 2.1.4); help dialog keyboard-reachable and announced. S 18.14: both themes meet AA contrast.
  - Component library and rich-text editor are chosen only after checking WCAG 2.2 AA support (spine Deferred).
- **NFR-28 Browsers:** current and previous major Firefox, Chrome, Edge, Safari, from each surface's first release. Webmail designed for desktop, usable on a phone browser from 360 px [A]. Tests use Firefox, Chromium, WebKit in Docker [A].
- **NFR-29 Languages:** English and French, built for translation. MVP-A surfaces may ship English first, French at MVP-A+; Webmail ships both from MVP-B [A].
  - AD-25: one EN/FR catalog compiled into SPAs and Rust crates; backend stores message codes + parameters rendered in the recipient account's language.
  - S 11.1: lint fails on literal user-facing strings outside the catalog, on missing EN keys, on EN/FR parameter mismatch; missing FR falls back to EN.
  - S 16.10: browser language is the default until a choice is saved [A]; choice stored as the account language attribute; French date, number and plural formats.

## 6. Technical constraints on the UI

- **Stack (AD-25):** Svelte 5 + Vite + TypeScript SPAs in one pnpm workspace `frontend/` (`ui`, `admin`, `portal`, `webmail`), shared `ui` package, embedded in the binary with `rust-embed`, hashed precompressed assets with `Cache-Control: immutable`.
- **APIs (AD-25, AD-31):** console calls `/api/v1/admin` (admin listener and CLI socket only); portal and Webmail settings call `/api/v1/account` (Web host); Webmail mail views call JMAP and the Content origin. No private endpoint for one screen; no private JMAP capability duplicating the account API (exception: a private unsubscribe method [A], S 18.10). CI parity test: every admin API operation reachable from a console view (S 15.25).
- **Origins (AD-16):** Web host serves portal, Webmail, JMAP, DAV, autoconfig, MTA-STS, unsubscribe. Content origin is cookieless and serves bodies, attachments, proxied images. Admin listener is a separate origin on loopback.
- **Untrusted content (FR-67, AD-16, S 11.6):** message HTML only in a sandboxed iframe without `allow-scripts`, from the Content origin, under its own restrictive CSP; one shared message-frame component in `ui`; lint forbids raw HTML insertion in `admin`, `portal`, `ui`. Sender names and subjects inserted as text only. Signed URLs bound to principal and object, expire after 10 min [A] (frames must refetch a fresh URL, S 18.3). Attachments served as downloads with `nosniff`. Remote resources blocked in MVP-A; proxy in MVP-B. Reply quotes built from the server-sanitized body.
- **CSP:** app shells carry a per-request nonce; no inline script without it; Webmail `frame-src` limited to the Content origin, `connect-src` to the Web host (S 18.1). No embedding beyond these frames is described.
- **Sessions (FR-22, AD-31):** `__Host-`, Secure, HttpOnly, SameSite=Strict cookies; every state change needs a custom header and matching `Origin`; no credentialed CORS. Timeouts [A]: Administrator 15 min idle / 8 h absolute; User 7 days idle / 30 days absolute. Expired session returns to sign-in.
- **Step-up (AD-31):** sensitive routes (2FA, App passwords, password, Forwarding, redirect confirmation, iOS profile, revocations) need re-authentication within a window of 5 min [A]; a `403` step-up problem code drives a re-auth prompt.
- **Passkeys (FR-1, FR-18, S 15.22):** refused on `localhost` and IP-literal origins (so not through an SSH tunnel to the console); RP id is the mail host's registrable domain. Passkey is a second factor, not passwordless [A].
- **Non-enumeration (FR-20):** sign-in errors identical for unknown account, wrong password, wrong code, App password or identity credential.
- **Secrets shown once:** App passwords, recovery codes, API tokens, identity credentials, Administrator initial password.
- **Dependencies (AD-24, S 11.1):** zero runtime npm dependencies preferred; S 11.1 enforces an allow list of one (`svelte`) [A]; any new runtime dependency needs owner approval. Component library and rich-text editor deferred to the first frontend story and S 18.7, after a WCAG 2.2 AA and maintenance check. JMAP sync engine and list virtualization built in-house.
- **Size (NFR-8):** binary with Webmail and console assets under 80 MB [A].
- **Latency (NFR-6):** Webmail search or list query under 100 ms in use, 500 ms cold (server side, p99).
- **Privacy (NFR-22, NFR-24):** no third-party fonts, analytics or CDNs implied by "no outside contacts" beyond the listed ones; unsubscribe and images fetched by the server.
- **Admin listener exposure (FR-69, S 11.4):** non-loopback bind without explicit setting refuses to start; documentation covers SSH tunnel and reverse proxy (FR-8).

## 7. Screen inventory from stories

Stories marked (P) name the `bmad-ux` contract as prerequisite.

### Setup
- S 7.8 (P) First-run page: same steps as CLI setup (S 7.7); Preflight with per-check override by typed confirmation; TOTP-only first Administrator; Recovery bundle proof by upload or paste; protection statement; then live cert issuance, DNS check and test message.

### Admin console
- S 4.16 (no P, interim) Shadow labeling view: proposed messages with score, signals, decision, sandboxed render; label spam/not spam (changeable); per-week report and SM-3 progress (300 labeled, 50 spam). English only.
- S 11.10 (P) Shell, sign-in (TOTP always, forced first-run password and TOTP), overview (overridden Preflight checks, Master key protection), Administrator accounts, API tokens (label, scopes, expiry, last use; revoke), settings list with edit and weakening confirmation, audit log with filters, chain verification and anchoring warning.
- S 11.11 (P) Domains (add, verify with per-record result, remove with blocking items listed, postmaster/abuse shown), accounts (create, suspend, rename, delete, reset password/2FA, quota with usage, grant Send-as), Aliases (external target marked as Forwarding), Catch-all (one per domain), legacy-hash list with forced reset.
- S 11.12 (P) Sending identities (CRUD, credentials shown once, limits, release suspension), Delivery history search and record, Suppression list search/remove, queue by destination with hold/release/retry/delete, DKIM rotation with records and key-size flags, rejection log search.
- S 11.13 (P) DNS results (expected vs published, run on demand), certificates (hosts, key type, expiry warning), reputation services and outside contacts with disclosures and terms, trust lists (defaults marked), Spam metric per account, Shadow report and labeling (replaces S 4.16), import reports with hash schemes.
- S 12.3 (P, console view only) Last consistency check result: date, items found, repairs, remaining failures.
- S 12.5 (P, console view only) Account deletion: destruction date, backup-complete date, cancel during grace.
- S 14.3 (P) Cutover view: nine FR-77 items with status, evidence and fix (colors: green passing, orange unknown, red failing); no control that switches DNS or stops services; MX records and CLI commands shown; rollback window with weekly SM-4 results and confirm-weekly-review action; prompt to remove Modoboa from Trusted relays.
- S 15.12 (P) Domain view DMARC/MTA-STS ramp proposals linking to the Reports Mailbox; apply via DNS provider when configured; never lowers a stricter policy.
- S 15.19 (P, dialog) Administrator content access dialog requiring a reason; procedural-control statement; duty to inform staff on Organization installs.
- S 15.22 (P) Passkey registration for Administrators (refused on localhost/IP literal; last passkey of an Administrator not removable).
- S 15.25 (P) Backups view (list, verify status, off-host warning, back up now, per-account/per-Mailbox restore with confirmed, reasoned steps), configuration TOML export/import with diff preview highlighting weakening and restart-needing changes, views for every MVP-A+ feature (Masked alias domain, per-domain quotas, report settings, DNS provider credentials, TLSA status, sendmail identity mapping, Organization display switch).
- S 16.9 (P), S 16.10 (P) Accessibility and French across console, portal, setup.

### Account portal
- S 11.7 (P) Sign-in (password then code), password change, 2FA enrollment (QR, manual key, recovery codes), disable/regenerate with step-up, App passwords create/list/revoke.
- S 11.8 (P) Security page: sessions (current marked), App passwords, own Forwarding, redirects with state (active / awaiting confirmation), Admin-created external Aliases/Catch-all read-only with creator; revoke with step-up.
- S 11.9 (P) Vacation (text, optional dates), Forwarding (active at once after step-up), Sieve upload with errors, Spam metric per week with drill-down to verdict and sandboxed message.
- S 12.7 (P, portal view only) Export own account as download.
- S 15.3 (P) Masked aliases: list, create with copy action, disable, re-enable, delete with permanence warning; live update.
- S 15.15 (P) iOS device setup: device name, App password created, single-use 10-minute download link.
- S 15.17 (P) Sent-mail Delivery history: newest first, status, recipient, decoded cause; record with attempts; 30-day cap.
- S 15.18 (P) Rule editor: conditions (sender, recipient, subject, header contains/is/matches; size; plus tag) and actions (file into, mark read, flag, discard, redirect, stop); reorder; round trip; non-representable script shown read-only with replace option.
- S 15.20 (P) Security page section: Administrator accesses (date, kind, Administrator name, reason).
- S 15.22 (P) Passkey registration and list on Security page.
- S 16.10 (P) Language switch.
- S 5.12 (no P) Unsubscribe confirmation page on Web host (anonymous).

### Webmail
- S 18.1 (P) Sign-in (password, TOTP/recovery/passkey), sign-out, session revoked returns to sign-in; usable at 360 px.
- S 18.2 (P) Mailbox list (roles, nested, unread counts) and Conversation list (senders, subject, preview, date, unread, star, attachment icon), virtualized, live updates, reconnect resync.
- S 18.3 (P) Conversation view: ordered messages in sandboxed frames, first-contact banner, impersonation warning, attachments with size and danger flag, image preview, verdict details, mark read on open [A].
- S 18.4 (P) Actions on Conversations and single messages, bulk with partial-failure report, undo.
- S 18.5 (P) Mailbox create, rename, nest, reorder, delete with confirmation; role Mailboxes have no delete.
- S 18.6 (P) Search box with Gmail operators, inline error for invalid query, snippets.
- S 18.7 (P) Compose/reply/forward: rich text, attachments with progress and cancel, From picker with signature swap, autosave drafts, autocomplete.
- S 18.8 (P) Undo control during the window, undo-window setting (5 to 30 s), schedule picker in User time zone, Scheduled Mailbox, cancel/edit held messages.
- S 18.9 (P) Keyboard shortcuts, shortcut help dialog, setting to turn them off.
- S 18.10 (P) Unsubscribe button, error on failure.
- S 18.11 (P) Remote images blocked banner, load once, always for sender (DMARC-aligned only), allowance removable in settings.
- S 18.12 (P) Settings: password, 2FA, passkeys, App passwords (with `jmap` scope), Security page; portal URLs redirect here.
- S 18.13 (P) Settings: vacation, rules (upload and editor), Forwarding, redirect confirmation, Masked aliases, Spam metric, sent-mail Delivery history.
- S 18.14 (P) Settings: Send-as identities (display name, reply-to, signature, add plus-address), theme (light, dark, system), quota with 80/95 percent warnings, language.
- S 18.15 (P) Release gates: UJ-6 on the browser matrix, accessibility, languages, size.

## 8. Open questions and gaps

Needs with no surface:
1. **User onboarding link.** PRD 7 and UJ-8 say the portal is "reachable from a link the Administrator sends", but no story builds an invitation or first-password flow for Users. S 11.11 only creates accounts and resets passwords; how a non-technical User gets their first credential is undefined.
2. **Android and Gmail-app setup.** UJ-3 (Gmail app with an App password) and UJ-8 ("follow the Android setup they are given") have no guided surface in MVP-A. Only iOS gets a profile (S 15.15). SM-11 targets a DAVx5 path "in at most 10 steps from a link in the Account portal" but only in P2. Gmail app autoconfiguration is open (Q3).
3. **Redirect confirmation screen.** FR-21 and S 9.4 require web confirmation with re-auth. S 11.8 lists pending redirects and S 16.9 tests "confirm a redirect", but no MVP-A story owns the confirmation action UI. Only S 18.13 states it, for the Webmail.
4. **Console overview content.** PRD 7 lists "overview", but S 11.10 only puts overridden Preflight checks and the protection statement there. Alerts (FR-90 events), queue backlog, disk thresholds, cert or DNS health and the notification-channel settings have no defined view.
5. **Quota for Users before MVP-B.** FR-15 sends 80/95 percent notifications, but the portal has no quota display. Only the Webmail does (FR-85).
6. **Account export in the portal.** FR-66 and S 12.7 give Users self-export, but the PRD 7 portal table does not list it.
7. **Collected recipients.** FR-59 says the book is User-editable, but only over CardDAV (S 10.6). No web view exists before or after MVP-B.
8. **Sending from a Masked alias before the Webmail.** FR-14 says "send or reply from it" at MVP-A+. Without the Webmail this depends on configuring Send-as in a desktop client, and no guidance surface exists.
9. **Phone-width portal.** NFR-28 sets 360 px only for the Webmail. UJ-8 and S 15.15 imply the portal is opened on phones (iOS profile download), but no width floor is stated for it.
10. **Setup to console handoff.** Nothing says where the Operator lands after the first-run page, or how they then reach the loopback console. The first Administrator also cannot use a passkey there (localhost/IP literal refusal).

Surfaces with no journey:
11. Unsubscribe confirmation page (S 5.12): an anonymous external audience with no journey. It is styled "once bmad-ux exists".
12. Account portal Security page, Sieve upload, vacation and Forwarding have no UJ. UJ-3 and UJ-5 touch only App passwords, the Spam metric and Masked aliases.
13. Admin console settings, audit log, queue, rejection log, trust lists, legacy hashes, backups and TOML import have no journey. UJ-4 (Delivery history) and UJ-8 (domain and accounts) are the only console journeys. UJ-2 touches Shadow labeling and Cutover only implicitly.
14. UJ-7 (recovery) is CLI-only. No surface supports it, although FR-63 MVP-A+ adds console restores.
15. Webmail settings beyond the UJ-6 path (Send-as, signatures, theme, Masked aliases, Delivery history) have no journey.
16. Server-generated notification texts (NDRs, security, quota, Administrator alerts) are a content-design surface with no journey and no stated tone.

Inconsistencies and open items:
17. Status colors: PRD 7 says "orange warning", while S 14.3 uses "orange unknown" for the checklist. Pick one meaning.
18. A Personal install needs two accounts and two sign-ins on two hosts for one person (Administrator on loopback, User on the Web host). PRD FR-11 makes this deliberate, but the UX should address it.
19. Component library vs the S 11.1 runtime allow list of only `svelte` [A]. Adopting a component library or rich-text editor needs owner approval (AD-24).
20. Open PRD questions with UX impact: Q2 (Gmail app "Report spam"), Q3 (Gmail app autoconfig), Q4 (virtual `\All` Mailbox), Q10 (Gmailify win-back import).
21. Many UI behaviors rest on assumptions to confirm: session timeouts, the 5-minute step-up window, the 10-minute signed URLs and iOS link, Gmail-default behaviors in S 18.3, 18.4 and 18.6, the 2FA prompt at each sign-in, and the 360 px width.
