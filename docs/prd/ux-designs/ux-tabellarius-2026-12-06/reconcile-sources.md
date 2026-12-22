---
title: UX spines reconciled against sources
created: '2026-12-06'
author: 'Romain G.'
spines: DESIGN.md, EXPERIENCE.md
decision log: .memlog.md
sources: prd.md (section 7, journeys, glossary, NFR-22, NFR-25, NFR-27 to NFR-29, UI-bearing FRs), ARCHITECTURE-SPINE.md (AD-16, AD-18, AD-24, AD-25, AD-31, AD-32), epics.md (bmad-ux stories plus 4.16, 5.12, 7.8, 14.3)
---

# Reconcile: UX spines against sources

Counts: Dropped 22, Contradicted 8, Intended changes 10, Fine (grouped) 14.

## Dropped

| # | Source | What is missing | Where it should go |
|---|---|---|---|
| D1 | FR-5, story 7.6, UJ-1 | Setup never collects the external test address, and story 7.6 gets the receiver's SPF/DKIM/DMARC result from headers the Operator pastes back. No paste step, no "receiver does not expose results" state. UJ-1 climax reads as automatic. | EXPERIENCE: setup step 3 or 7 (address field, paste-headers step, three outcome states); UJ-1 steps 6-7. |
| D2 | FR-90, FR-6, FR-7, FR-39, FR-40, FR-64, FR-76, NFR-25 | Overview needs-attention cards have no source catalog: certificate renewal failure and 14-day expiry warning, queue backlog (100 messages older than 1 h), backup failure, server address blocklisted, blocklist "query refused", suspended submission with one-action release, disk thresholds (20 / 15 percent, reserve), clock drift, DANE disabled (no validating resolver), short imported DKIM keys, Modoboa still on the Trusted relay list, unanchored audit checkpoints. | EXPERIENCE: IA Overview row or Component Patterns, needs-attention card (list of card sources, level, fix action). |
| D3 | Story 14.3, FR-76 | Cutover view after the switch: switch date, weekly SM-4 results, count of consecutive passing weeks, rollback export available from CLI, weekly review confirmation (confirmed and audited), and the prompt to remove Modoboa from the Trusted relay list with a link, gone once removed. | EXPERIENCE: IA Server row (Cutover), UJ-2 after the climax, needs-attention card source. |
| D4 | FR-10, FR-61, stories 11.11, 12.5 | Account deletion dialog does not state that the account refuses inbound mail with a permanent answer at once, and the console does not show the destruction date and the date the deletion is complete in backups. | EXPERIENCE: Dialog pattern (account deletion line), Pending state row, IA Directory. |
| D5 | NFR-25, story 11.10 | Audit log screen: MAC chain verification result up to the latest checkpoint, warning when checkpoints are not anchored off the host (no webhook or external address), statement that tamper evidence does not resist root. Pseudonym shown when the map no longer resolves. | EXPERIENCE: IA Security row (audit log), State Patterns, Voice (fixed wording). |
| D6 | Story 7.5, FR-4 | DNS diff row states: matching, missing, different (current and proposed), not ours, unknown (Unavailable, never "missing"), DNSSEC failure; required vs recommended marking; warning that a changed DKIM key breaks verification of mail signed with the old one; CAA blocks issuance. | EXPERIENCE: setup step 6, Component Patterns (new DNS diff row); DESIGN: Components (diff row visuals). |
| D7 | FR-21, story 11.8 | Forwarding an Administrator created (Alias or Catch-all with an external target) is listed read-only on the Security page, naming the creating Administrator; only User-created entries are revocable. Sessions list marks the current session. | EXPERIENCE: IA Portal Security row; Security-sensitive UI (Redirects). |
| D8 | FR-70, story 15.20 | Organization install switch that hides Administrator access entries from the Security page (audited, console shows it off, never available on Personal). Spine says access is always listed. | EXPERIENCE: Security-sensitive UI (Administrator content access), IA Settings. |
| D9 | FR-3, UJ-7, AD-30 | Master key rotation prompt and "rotation not complete until a new Recovery bundle is verified" state; where the Operator gets the Recovery bundle before setup step 5 (produced by the root `tabellarius keys` step). | EXPERIENCE: setup step 5 (source of the bundle, CLI hint), Overview card source. |
| D10 | FR-15, story 18.14 | Quota warning state at 80 and 95 percent in the portal Home and the Webmail Mailbox list; over-quota state. | EXPERIENCE: State Patterns; DESIGN: progress-track warning and failing fills. |
| D11 | FR-17, story 11.11 | Legacy-hash view: forced reset for one or all accounts. Under the invitation model this means issuing links in bulk; no pattern covers it. | EXPERIENCE: IA Directory, Invitation link panel (bulk case). |
| D12 | Story 5.12 | Unsubscribe confirmation page behavior: GET changes nothing and shows a confirm button that posts the token; success, already unsubscribed (idempotent) and invalid token states; no session; language source for an anonymous visitor. | EXPERIENCE: Other surfaces row, Key Flows or State Patterns. |
| D13 | Stories 11.2, 11.7, 7.7 | TOTP enrollment: QR code plus manual key, provisioning secret shown once, confirm a code before activation. Not in the secret panel list. | EXPERIENCE: Secret panel uses; Activation flow step 3. |
| D14 | FR-90, story 7.7 | Notification channels: at least one channel that does not depend on outbound mail (local Mailbox or webhook) is required; removing the last one must be refused; private webhook address needs an explicit audited listing. | EXPERIENCE: IA Settings, field error state. |
| D15 | FR-35, SM-3, story 4.16 | Shadow progress against the SM-3 minimum (300 labeled, 50 spam, two weeks); labels changeable until Shadow mode ends; opening a sample message is audited. | EXPERIENCE: UJ-2 step 2-3, IA Spam row. |
| D16 | FR-2, UJ-1 edge case | IPv6 source address with failing reverse DNS is excluded from delivery until fixed; generic PTR is a warning, not a failure. | EXPERIENCE: UJ-1 failure, setup step 2. |
| D17 | Story 18.8 | Undo too late: server answers `cannotUnsend`, Webmail says the message was sent. Scheduled send in the past refused in the view. | EXPERIENCE: State Patterns or Undo windows. |
| D18 | Story 18.4, 18.5 | Destroying from Trash and deleting a user Mailbox need a confirmation; role Mailboxes offer no delete action. | EXPERIENCE: Dialog pattern uses; Webmail IA. |
| D19 | Story 16.10 | Before sign-in or before a saved choice, language follows the browser. Spine states the pre-sign-in rule for theme only. | EXPERIENCE: Foundation Theme row or Voice. |
| D20 | Story 11.7 | Password change requires the current password and ends the account's other web sessions; the User should be told. | EXPERIENCE: Step-up prompt or Portal Security. |
| D21 | FR-4 (MVP-A+), story 15.11 | Apply the DNS diff through a provider API, never deleting records it did not create, on confirmation. | EXPERIENCE: IA Directory (MVP-A+). |
| D22 | FR-51 | Delivery record shows the policy used (DANE, MTA-STS, none); UJ-4 climax omits it. | EXPERIENCE: UJ-4 step 4. |

## Contradicted

| # | Spine says | Source says | Memlog |
|---|---|---|---|
| C1 | State "Link expired or used" covers activation page, iOS profile and setup token with "Ask your administrator for a new one." | Story 7.8: an expired or reused setup token tells the Operator to restart the service. Story 15.15: the User generates the iOS link themselves (410 Gone). | Not explained. Split the message per surface. |
| C2 | Setup step 4: "passkey refused on loopback and IP literals". | Story 7.8: no WebAuthn route in first-run mode on any origin; setup offers TOTP only (passkeys are MVP-A+). | Not explained. |
| C3 | Invitation link panel shows a QR code (DESIGN invitation-panel, EXPERIENCE). | AD-24 prefers zero runtime dependencies; story 11.1 allows only `svelte` at runtime. A QR encoder is a new dependency (npm or Rust) needing owner approval. | Memlog decides QR, silent on the dependency. |
| C4 | Webmail Mailbox list: "role Mailboxes (Inbox, Starred, Sent, Drafts, Scheduled, Archive, Junk, Trash)". | FR-55 and glossary: roles are Inbox, Junk, Sent, Drafts, Trash, Archive, plus the Scheduled attribute. Starred is a `$flagged` view, not a Mailbox. | Not explained. |
| C5 | Queue delete: "their senders will not be told" vs safer alternative "Delete and tell senders". | FR-43, FR-27: the report goes only to authenticated local senders; external senders are never told. | Not explained. Copy must say "local senders". |
| C6 | Account deletion during grace is a "reversible deletion" with the plain dialog. | FR-10, story 12.5: a closed account refuses inbound mail permanently at once; those refusals cannot be undone. | Not explained. Keep plain dialog if wanted, but state the irreversible part. |
| C7 | Step-up window "carried from AD-31"; session timeouts "per AD-31". | AD-31 sets neither. The 5-minute window is story 11.3 and 9.4; timeouts are the FR-22 assumption. | Citation fix only. |
| C8 | Console tone: calm-contemporary, 15 px, generous spacing, compact density only for long tables. | PRD section 7: "Appliance-style, as in Lorica: clarity and information density over visual polish." | Explained (memlog visual direction). Listed under I1. |

## Intended changes from the memlog

| # | Memlog decision | Sources to update |
|---|---|---|
| I1 | Calm-contemporary visual direction chosen over lorica-sibling and quiet-utility. | PRD section 7 (Admin console "appliance-style ... density over visual polish"). |
| I2 | Users onboard through a single-use activation link (72 h), Administrator never sees a User password; Administrator password reset issues the same link; imported Modoboa hashes kept. | FR-10 (reset password), FR-17 (forced reset of legacy hashes), PRD section 7 portal and UJ-8 wording, stories 2.5 (CLI create), 3.1 (`account create` initial password, `set-password`), 11.11 (create and reset), 11.7 (activation page), plus a story owning the activation page and invitation mail. |
| I3 | Separate Administrator and Mailbox accounts on both install types, no shortcut session, console links to the portal. | No conflict with FR-11 or the glossary. Story 11.10 (portal link in the console). |
| I4 | Portal and Webmail designed for phones from 360 px; console for desktop and tablet. | NFR-28 ("designed for desktop, usable on a phone"), stories 18.1, 18.2, 18.15; portal stories 11.7, 11.8, 11.9, 15.3, 15.15, 15.17 gain a 360 px criterion. |
| I5 | Theme follows the OS with a per-account override, on every surface. | FR-85 (dark mode, Webmail only), FR-68 and FR-71 (console, portal), stories 11.10, 11.7, 16.9 (contrast in both themes); 18.14 already matches. |
| I6 | Status colors: green passing, orange warning, red failing, grey unknown. | PRD section 7, stories 14.3 ("orange unknown"), 11.10, 16.9 (three colors only). |
| I7 | Console IA: Overview needs-attention cards and tiles, notification channels in Settings. | PRD section 7 table (overview content), FR-68, story 11.10 (overview), story 13.8 (channels editable in the console). |
| I8 | Portal IA: Connect a device guides (Thunderbird, Gmail app on Android, DAVx5) at MVP-A, quota on Home, My data (export, language). | PRD section 7 table (device setup only iOS at MVP-A+, no export, no quota), FR-71, stories 11.7 (guide creates the scoped App password), 12.7 (portal view), 16.10 (language switch place). |
| I9 | Setup ends on a handoff screen: offer the Operator's own Mailbox account (invitation), console address, SSH tunnel command. | FR-1, story 7.8. |
| I10 | Phone Webmail uses visible buttons; swipe gestures deferred to P3. | FR-93 (P3 Gmail experience) and the brief addendum Gmail table, if swipe is to be tracked. No MVP source conflict. |

## Fine

- PRD section 7 surfaces table: every main view of setup, console, portal and Webmail has an IA entry, with MVP-A, MVP-A+ and MVP-B placement kept.
- Journeys UJ-1 to UJ-8 each have a flow with climax and failure; added Activation, Redirect and Setup-to-console flows cover source gaps 1, 3 and 10.
- Glossary terms used capitalized and verbatim (Hosted domain, Mailbox, Conversation, Sending identity, Masked alias, Delivery history, Suppression list, App password, Operator, Install type).
- NFR-22: system font stack, inline SVG icons, initials avatars only, outside contacts listed in the Spam section, no Google branding.
- NFR-27 and story 16.9: AA in both themes, status never by color alone, keyboard main tasks, automated check per view, manual screen-reader audit.
- NFR-29 and AD-25: one EN/FR catalog, account language for server-generated text, French formats.
- FR-1, FR-2, FR-3, story 7.8: token with TLS fingerprint, Preflight with cause and fix and typed override that stays visible, Recovery bundle proof by upload or paste, protection statement, resumable setup.
- FR-18 to FR-23, AD-31: non-enumerating messages, step-up on sensitive routes driven by the server code, secrets shown once, recovery codes, tokens, session timeouts, account separation, passkey refusal on loopback and IP literals in the console.
- FR-21, story 9.4: external redirects inactive until web confirmation after step-up, pending notice mailed once, no Administrator can confirm.
- FR-14, FR-29, FR-33, FR-34, FR-46, FR-56, FR-66, FR-71: portal sections, Sieve upload errors, verdict drill-down, 30-day sent Delivery history, iOS link single use 10 minutes, typed delete for Masked aliases.
- FR-43, FR-50, FR-51, FR-68, story 11.12: queue search audited and said so, Suppression list entry with cause, expiry and Remove, compact tables.
- FR-67, AD-16, AD-18: one sandboxed frame from the Content origin with silent URL refresh, chrome-side impersonation and first-contact warnings, reasoned Administrator content access stating it is procedural.
- FR-77, story 14.3 (checklist part): nine items with status, evidence and fix; no control that switches DNS or stops services; CLI-equivalent hints.
- FR-45, FR-79 to FR-85, stories 18.1 to 18.15: Gmail layout and shortcuts with off switch, 10 s undo (5 to 30), search operators with inline error, one-click unsubscribe, remote images with DMARC-aligned "always" allowance, portal URLs redirect into Webmail settings. FR-59 web view and FR-14 send-before-Webmail are deliberately left open in the spine.
