---
title: UX sync review of the PRD, epics and architecture spine
reviewed: 2026-12-06
author: Romain G.
scope: prd.md, addendum.md, .memlog.md (entries 31 to 41), epics.md, EXPERIENCE.md and DESIGN.md (Intended changes from sources, memlog decisions), ARCHITECTURE-SPINE.md
---

# UX sync review

## Verdict

Pass with fixes. Every row of the UX "Intended changes from sources" table is in the PRD with the same numbers and rules (72 hours, 15 to 128 characters, no composition rules, no periodic change, embedded list with no outside contact, no CAPTCHA, 5 to 60 s with a 10 s default, 360 px design width, 320 px reflow, calm-contemporary console, neutral grey unknown, accessibility statement URL, 2-minute idle warning, single-key shortcut switch, formal vous). No PRD statement still contradicts the table. Story counts add up: 200 stories, slice 1 = 18 + 13 + 11 = 42, slices 34, 59, 37 and 28, coverage map and frontmatter consistent, NFR-27 to NFR-29 copies in epics.md identical to the PRD. Release tags are coherent. No U+2014 character in any reviewed file.

The findings are gaps the update opened rather than contradictions: a 2FA bypass through a reset Activation link, and NFR-28 (an `MVP-A` requirement) carried by only some of the `MVP-A` UI stories.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 2 |
| Medium | 6 |
| Low | 10 |

## High

### H1. A reset Activation link signs the holder in without the second factor

- Where: prd.md FR-10 line 236 ("chooses a password (FR-17), is offered 2FA (FR-18), and is signed in to the Account portal"); epics.md story 3.1 lines 1616 to 1625, story 11.7 lines 4678 to 4681. EXPERIENCE.md Activation flow does not cover an account that already has 2FA.
- Problem: an Administrator password reset of a Mailbox account with 2FA on issues the same link as account creation. As written, redeeming it sets a password and signs the holder in, "offered 2FA", with no TOTP or recovery code asked. The link is a bearer credential that may be mailed to an external address in clear. A builder following FR-10 and story 11.7 builds a web session that skips 2FA, against FR-18 ("mandatory" for Administrators, and once on for a User the account must not be reachable on the password alone).
- Fix: add to FR-10: "When the account has 2FA on, the Activation link only sets the password; the User then signs in with the password and the second factor, unless the Administrator also reset 2FA (FR-10 2FA reset)." Add an acceptance criterion to story 3.1 (`auth::activate` leaves TOTP and recovery codes untouched and opens no session when 2FA is on) and to story 11.7 (after a reset link on a 2FA account, the page asks for a TOTP or recovery code before landing on the portal; a test covers both cases). Add the row to EXPERIENCE.md Activation flow.

### H2. NFR-28 is an MVP-A gate requirement, but most MVP-A UI stories carry no phone or reflow criterion

- Where: prd.md §10.1 line 1050 (NFR-28 in the Cutover gate) and NFR-28 line 970; .memlog.md entry 41 (reflow kept at MVP-A on purpose); epics.md story 4.16 line 2630 (browsers only), stories 11.8 (line 4707), 11.9 (line 4734), 11.10 (line 4764), 11.11 (line 4809), 11.12 (line 4846), 11.13 (line 4883): no NFR-28 in Covers and no 320 px criterion. Only 7.8, 11.7 and 14.3 test it at MVP-A; 16.9 tests every view only at `MVP-A+`.
- Problem: the Account portal Security page, Rules and Spam pages (11.8, 11.9) must be designed for phones from 360 px, and every console screen must reflow to 320 px, from the Cutover gate. The builder of those stories has no criterion and will likely build desktop-first screens, which 16.9 then catches one gate late; that is exactly the retrofit the memlog decision 41 wanted to avoid. The "refined when picked up" sentence in UX Design Requirements (line 190) is not a testable criterion.
- Fix: add NFR-28 to the Covers line of 4.16, 11.8, 11.9, 11.10, 11.11, 11.12 and 11.13, with one criterion each: portal stories "passes on the phone layout at 360 CSS pixels and completes at 320 CSS pixels without loss of function (NFR-28)"; console and labeling stories "at 320 CSS pixels the view reflows to a single column with every action available, tables scrolling inside their own container (NFR-28)". Add 11.8 and 11.9 to the "phone layouts" list in UX Design Requirements.

## Medium

### M1. The Administrator Activation link has no defined origin and no route class on the authenticated admin listener

- Where: prd.md FR-11 line 248 ("opens it where the Admin console is reached"), FR-69 line 732 ("Every request to the Admin console and the admin API is authenticated"); epics.md story 11.4 lines 4553 to 4559 (route test allow list "reserved for the FR-90 health routes"; link "redeemed only through `/api/v1/admin` on the admin listener"); story 11.10 line 4781.
- Problem: the admin listener sits on loopback and is reached through an SSH tunnel or a reverse proxy, so the server cannot know the host and port the new Administrator will use; story 11.4 does not say what the issued link contains. The redemption route, like the sign-in route, answers without a session, but the 11.4 route test admits only the health routes, so the story as written fails its own test.
- Fix: story 11.4: state that the Administrator link is a console path plus token (or a token the console accepts in a field), resolved against whatever origin serves the console; extend the route-test allow list to "the sign-in and Activation link redemption routes, authenticated by their credential or token, and the FR-90 health routes". FR-69: add "a sign-in or Activation link request is authenticated by its credential".

### M2. No way for an Administrator to change or reset their own password

- Where: prd.md FR-11 lines 244 to 252, FR-17 line 305 ("whenever a User or an Administrator chooses or changes a password"), FR-89 line 869; epics.md stories 11.4 and 11.10: no Administrator password change or reset; FR-89 lists only the 2FA reset.
- Problem: FR-17 assumes an Administrator password change path that no FR or story provides, and the amended FR-11 removed the generated password without adding a reset. A forgotten Administrator password today means root creates a new Administrator through the CLI socket and deletes the old one, which is not written down anywhere.
- Fix: FR-11: add "An Administrator can change their own password after step-up; another Administrator, or root on the host, can issue a new Activation link for an Administrator account, which ends its sessions." Add the criterion to story 11.4 (route and root CLI command) and the screen to story 11.10; add the command to FR-89.

### M3. Unicode passwords without a normalization rule

- Where: prd.md FR-17 line 305 ("spaces and any Unicode character allowed"); epics.md story 3.11 line 2026 ("each Unicode code point counted as one character"), story 3.1 line 1614.
- Problem: NIST SP 800-63B rev 4 recommends normalizing Unicode (NFKC or NFKD) before hashing. Without a rule, "é" typed as one composed code point on one device and as "e" plus a combining accent on another hashes differently, so a French User who chose an accented password cannot sign in from some clients; the length count also differs between the two forms.
- Fix: FR-17: add "Passwords are normalized to Unicode NFKC before length counting, list lookup and hashing; imported hashes are verified on the raw input first." Story 3.11: add a criterion with a composed and a decomposed form of the same password that sign in alike.

### M4. Story 3.11 bounds the binary size but not the list size, memory or startup cost

- Where: epics.md story 3.11 lines 2019 to 2022 ("a compact form", only NFR-8 checked); prd.md NFR-1 line 928, NFR-7 line 934.
- Problem: "compact form" is not testable, and NFR-1 counts anonymous memory: a list decompressed into the heap at startup counts against the 256 MB budget and adds to the 3 s startup, while one read in place from the binary does not. A probabilistic structure (Bloom or similar) also refuses some good passwords, which needs a stated rate. Entries shorter than 15 characters are already refused by length and need not be embedded.
- Fix: add criteria to story 3.11: the list keeps only entries of 15 to 128 characters after normalization; it is looked up in place from the binary's read-only data with no heap copy (or its heap use is a row in the `types::limits` budget); its embedded size is capped `[ASSUMPTION: 10 MB]`; with a probabilistic structure, the false-positive rate is stated and tested; NFR-1 and NFR-7 nightly gates still pass.

### M5. The absolute-limit warning and activity reporting of the UX spine are in no requirement or story

- Where: EXPERIENCE.md Interaction Primitives, Time limits (line 365): key presses and pointer input count as activity, reported at most once a minute; before the 8 h absolute limit the dialog offers "Sign in again" in place, keeping the page and unsaved input. prd.md FR-22 line 349 has the idle warning only; epics.md stories 11.4 (line 4564) and 11.10 (lines 4785 to 4787) cover the idle warning only.
- Problem: an 8-hour limit is under the 20-hour exception of WCAG 2.2.1, so the `MVP-A+` audit of story 16.9 fails on the absolute limit without a warning. Without activity reporting, an Administrator filling a long form with no request expires at 15 minutes unless they answer the dialog, which is the UX's intent only for idle users.
- Fix: FR-22: add "Before the absolute limit, the Admin console offers to sign in again in place, keeping the page; input activity in the console counts as use." Story 11.4: an activity route that renews the idle timer at most once a minute, distinct from polling. Story 11.10: a criterion for the absolute-limit dialog with in-place re-authentication and unsaved input kept in memory.

### M6. PRD §10.3 does not list the UX-driven additions to the Cutover gate

- Where: prd.md §10.3 lines 1067 to 1085 (confirmed by the owner before the UX update), §12 line 1118 (additions of §10.3 are not sized).
- Problem: the update adds Cutover-gate scope that is in neither the brief nor §10.3: the Activation link flow and its activation page, the embedded common and breached password list, phone-first Account portal layouts, 320 px reflow of every surface, the idle warning. The pace checkpoint of §12 counts on §10.3 to know what is unsized, and the owner confirmation of §10.3 does not cover these items.
- Fix: add one §10.3 row, gate `MVP-A`: "Activation links (FR-10, FR-11), password rules with an embedded list (FR-17), phone-first portal and 320 px reflow (NFR-28), idle warning (FR-22) | From the UX contract; owner decisions in the UX memlog". Mark which ones are levers (the breached list and the phone-first portal could move to `MVP-A+` if the checkpoint is missed; reflow stays per memlog 41).

## Low

### L1. The UX spines still describe the PRD as not yet updated

- Where: EXPERIENCE.md line 33 ("the PRD and epics updates are pending"); DESIGN.md line 668 ("PRD section 7, which asks for an appliance-style console").
- Fix: EXPERIENCE.md line 33: "The PRD and epics absorbed these changes on 2026-12-06 (PRD memlog)". DESIGN.md line 668: drop the appliance-style clause, keep "PRD section 7 sets the calm-contemporary console".

### L2. Activation link token entropy is not stated

- Where: epics.md story 3.1 line 1618 ("a random single-use token"); story 7.8 line 3589 sets 128 bits for the setup token.
- Fix: story 3.1: "a random token of at least 128 bits".

### L3. The expired-link page may name the issuing Administrator, which stories 3.1 and 11.7 neither allow nor forbid

- Where: EXPERIENCE.md lines 334 and 395 (inviter address "when the server knows it" [ASSUMPTION]); epics.md story 3.1 line 1625, story 11.7 line 4681.
- Problem: naming the inviter means keeping spent and expired link records past use, which needs a retention (NFR-23) and makes the page differ from a never-issued token.
- Fix: decide in story 11.7: either drop the inviter line, or keep spent and expired link records for 30 days `[ASSUMPTION]` with the inviter only, and add that retention to NFR-23.

### L4. Sending an Activation link to an external address has no server path in any story

- Where: prd.md FR-10 line 236; epics.md story 11.11 line 4834 (console only).
- Fix: story 11.11: "the link is sent through `delivery::send_system` from the postmaster address of the account's domain; the audit entry records the target address, never the link".

### L5. Story 18.9 lags FR-82 and the UX spine

- Where: epics.md story 18.9 lines 7654 to 7668; EXPERIENCE.md line 368.
- Problem: the per-account storage is still tagged `[ASSUMPTION]` although FR-82 now fixes "one setting per account"; Control+Z and Control+Enter keeping working with single-key shortcuts off is missing; `v` (Move to) is absent.
- Fix: drop the assumption tag; add "Control+Z and Control+Enter still work with single-key shortcuts off"; add `v` or record its omission.

### L6. The formal vous is checked for the MVP-A surfaces only

- Where: epics.md story 16.10 line 6737; story 18.15 lines 7884 to 7886 (French entries present, register not checked).
- Fix: story 18.15: "every French Webmail entry uses the formal vous (NFR-29), checked in the release catalog review".

### L7. The UX Design Requirements story lists are incomplete

- Where: epics.md line 190.
- Fix: password rules also in stories 3.1, 7.8, 11.4, 11.7, 11.10 and 18.12; idle warning also in 11.4; add "the single-key shortcut switch (story 18.9)".

### L8. Slice 1 epic estimates no longer sum to the slice estimate

- Where: epics.md lines 301, 315, 321, 327: 3 to 3.5 plus 2.5 plus 2 to 2.5 weeks gives 7.5 to 8.5 weeks for an 8-week slice.
- Fix: state the slice as "8 weeks (7.5 to 8.5 from the epic estimates)" or trim an epic range so the sum fits.

### L9. Story 3.11 prerequisite can hold up the week 8 checkpoint

- Where: epics.md story 3.11 line 2015 (owner approval of the list source and license); line 1597 (epic 3 closes the week 8 checkpoint).
- Fix: get the approval before slice 1 starts, or state that 3.11 is not part of the checkpoint criterion (inbound stored and read in Thunderbird) so a late approval does not count as a missed checkpoint.

### L10. Activation link records have no declared retention

- Where: prd.md NFR-23 line 959.
- Fix: add "pending Activation links until used or expired, then purged" to the NFR-23 defaults (and the inviter retention if L3 keeps it).

## Architecture gaps

The spine does not contradict the new rules; it is silent on parts it should own.

| ID | Gap | Where | Fix |
|---|---|---|---|
| A1 | Activation link tokens have no stated owner row, lifecycle class, key label or purge. | AD-4 table, AD-9 HKDF label list, AD-12, AD-17 | AD-12: "`auth` issues Activation link tokens as a credential type accepted only on the redemption route"; AD-4: pending links in the `auth` credentials group, op-logged; AD-9: a closed-list label for the token keyed hash; AD-17: expired and spent links purged by an op with an explicit cutoff. |
| A2 | Pre-session token routes are not part of the API surfaces, and the Administrator link has no origin on a loopback listener. | AD-16 Origins, AD-31 API surfaces, FR-69 reading | AD-31: list the sign-in and Activation link redemption routes on both surfaces as authenticated by credential or token, under the state-change guard; the Administrator link is a path plus token resolved against the console's serving origin. |
| A3 | AD-31 defines cookies but no session timer model: what renews the idle timer, how polling is marked, the session-status route, "Stay signed in", the absolute-limit re-sign-in; password change is missing from the step-up list. | AD-31 Sessions and Step-up | AD-31: idle renewed by authenticated non-polling requests and an activity route (at most once a minute); polling carries a header the guard honors and never renews; "Stay signed in" renews idle only; re-sign-in before the absolute limit issues a new session id; add password change to step-up routes. |
| A4 | The embedded password list fits no dependency rule and no budget. | AD-24 (crates, forks, npm, Lorica only), Conventions memory budget, S4 budget table, Deferred | AD-24: a rule for embedded data sets (pinned source and digest, license on the allow list, `THIRD_PARTY.md` row, SBOM entry); `types::limits`: a row for the list (in-place lookup, zero heap target); Deferred: owner approval of the list source before story 3.11. |
| A5 | The Activation link mailed to an external address is a new system-mail source. | AD-13 (`delivery::send_system` callers), AD-32 | AD-13: name Activation link mail among `send_system` sources, never queued with the link in a log or Delivery record. |
| A6 | Per-account preferences (undo window, shortcut switch, theme) have no owner; story 18.8 flags it. | AD-4 directory row ("quota, type, language") | AD-4: "account attributes and User preferences (quota, type, language, undo window, shortcuts, theme)" under `directory`. |
| A7 | The accessibility statement URL must be readable by signed-out pages on both hosts. | AD-23, AD-31 | AD-23 or AD-31: a public, read-only route for the presentation settings that anonymous pages need. |
| - | Undo window up to 60 s: no contradiction. AD-13 holds any `hold_until` in `queue.db`, cancel works until the worker claims, and the 60 s window changes no store, key or timer rule. | AD-13, story 17.9 | None. |
