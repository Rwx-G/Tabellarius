---
title: Tabellarius experience
status: final
created: '2026-12-06'
updated: '2026-12-06'
author: 'Romain G.'
sources:
  - docs/prd/prd-tabellarius-2026-12-06/prd.md
  - docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md
  - docs/prd/epics.md
  - ../Lorica/lorica-dashboard/frontend (sibling repository, read-only behavior and visual reference)
---

# Tabellarius experience

Mockups: the accepted key screens and the chosen direction live in `mockups/` ([key-console-overview](mockups/key-console-overview.html), [key-portal-home-phone](mockups/key-portal-home-phone.html), [key-activation-phone](mockups/key-activation-phone.html), [key-webmail-desktop](mockups/key-webmail-desktop.html), [direction-calm-contemporary](mockups/direction-calm-contemporary.html)). They illustrate this file and DESIGN.md; on any conflict the spines win over a mock.

## Foundation

| Item | Decision |
|---|---|
| Surfaces | Setup page, Admin console, Account portal (MVP-A, completed MVP-A+), Webmail (MVP-B, absorbs the portal as settings). Plus small pages: activation link, unsubscribe confirmation, iOS profile download, interim Shadow labeling view. |
| Hosts | Setup page and Admin console on the admin listener, loopback only by default; remote use through an SSH tunnel or a reverse proxy. Portal, Webmail and activation page on the Web host. Message bodies from the cookieless Content origin only (AD-16). |
| Form factors | Portal and Webmail designed for phones as first-class layouts, then tablet and desktop. Console and setup page designed for desktop and tablet [ASSUMPTION: the console is used over loopback or an SSH tunnel from a computer]. Every surface reflows to 320 CSS px without loss of function (Responsive & Platform). |
| UI system | None yet. Svelte 5 SPAs with a shared `ui` package (AD-25). Component library and rich-text editor deferred until checked for WCAG 2.2 AA and maintenance (AD-24, story 11.1, story 18.7); new runtime dependencies need owner approval. |
| Visual reference | `DESIGN.md` owns the look; this file owns behavior. Tokens are cited as `{colors.accent}`; component names match DESIGN.md Components. |
| Accounts | Administrator accounts and Mailbox accounts stay separate on Personal and Organization installs alike (CIS Control 5.4): two accounts, two sign-ins, no shortcut session. The console links to the Account portal. |
| Theme | Follows the OS setting; a manual light or dark override is saved per account. Pages before sign-in follow the OS only. |
| Language | The account's language attribute, switched in My data or Webmail settings. Before sign-in, or until a choice is saved, the browser's preferred language (story 16.10 [ASSUMPTION in source]); anonymous pages (unsubscribe, activation, setup) follow the browser. |

### Intended changes from sources

These spines depart from the PRD and epics on purpose. Each change is recorded in `.memlog.md`; the PRD and epics absorbed them on 2026-12-06 (PRD `.memlog.md`), so the table now records where each change came from.

| Source | Change in these spines | Memlog decision |
|---|---|---|
| FR-10; stories 2.5, 3.1, 11.11 | The Administrator never sets or sees a User password: account creation and an Administrator's password reset of a Mailbox account issue a single-use activation link (Invitation link panel) in place of an Administrator-set password. Imported Modoboa hashes stay valid. | User onboarding |
| FR-11 | A new Administrator account is onboarded through the same single-use activation link as a Mailbox account (72 hours, choose a password, then 2FA); the server never generates a password for the creating Administrator to hand over. | Administrator onboarding |
| FR-17 | Adds password rules after NIST SP 800-63B rev 4 (Password field). FR-17 covers hash storage only; the rules are an addition, not an inheritance. | Password rules |
| NFR-28; story 18.15 | The Webmail is designed for phones, not only usable on them, and the Account portal is designed for phones too. | Mobile |
| Memlog Mobile line; NFR-27, NFR-28 | Every surface reflows to 320 CSS px without loss of function (WCAG 1.4.10): portal and Webmail below the 360 px design width, and the console and setup page, still designed for desktop and tablet, as a single column. Replaces the earlier "read-only below 768 px" assumption. | Review fixes, 2026-12-06 |
| PRD section 7 | Calm-contemporary console in place of the appliance-style console (DESIGN.md, Brand & Style). | Visual direction |
| Story 14.3 | Unknown is neutral grey, not orange (DESIGN.md, Colors). | Status colors |
| FR-45; story 18.8 | Undo-send window range 5 to 60 s instead of 5 to 30 s, so a slower user can reach Undo. | Undo send window |
| PRD section 7 | A Settings field for an accessibility statement URL, linked from the footer of every surface, for public-sector deployments (Directive (EU) 2016/2102). | Accessibility statement |

## Information Architecture

### Setup page (MVP-A, story 7.8)

| Step | Content |
|---|---|
| 1 Token | One-time setup token when not on loopback, entered on an auth card (DESIGN.md Layout); TLS fingerprint check. |
| 2 Preflight | Port 25, reverse DNS, blocklists, clock; each failure states cause and fix; per-check override by typed confirmation. IPv6 reverse DNS per FR-2 and story 7.3: a failing PTR excludes that address from delivery until it passes; a generic PTR name is a warning. |
| 3 Server | Host name, Install type, first Hosted domain, ACME contact, notification address, backup target. |
| 4 First Administrator | Password and TOTP only: no passkey option in first-run mode, passkeys arrive at MVP-A+ (story 7.8). TOTP enrollment as in Component Patterns. |
| 5 Master key | Protection statement (TPM or not); Recovery bundle proof by upload (Choose file button, drop zone optional) or paste. The bundle is the one root received from `tabellarius keys init` before setup; when the Master key credential is missing, setup stops and names that command (stories 7.1, 7.7). |
| 6 DNS | Records as a diff against what is published, one DNS diff row per record. |
| 7 Progress | Live certificate issuance and DNS check. Test message: the external address field is prefilled with the step 3 notification address, editable; setup sends the message, then asks the Operator to paste the headers of the received copy. Outcomes: SPF, DKIM and DMARC passing; a failure with the receiver's reason; or "This receiver does not show its results" (unknown, not a failure) (FR-5, story 7.6). |
| 8 Handoff | Offer to create the Operator's own Mailbox account (issues an invitation); console address; SSH tunnel command; the root CLI command that resets an Administrator's 2FA [ASSUMPTION]. |

Step navigation, resume and failures: Setup step pattern and State Patterns.

### Admin console sidebar (MVP-A, completed MVP-A+)

| Section | Contents | Journeys |
|---|---|---|
| Overview | Needs-attention cards (sources in Component Patterns), service health tiles, overridden Preflight checks, Master key protection, recent activity | UJ-1, Setup to console |
| Mail flow | Queue by destination, Delivery history, Suppression list, rejection log | UJ-4 |
| Directory | Domains with DNS diff rows; DKIM rotation, policy ramp and DNS provider apply (MVP-A+, story 15.11). Mailbox accounts: create (invitation), suspend and resume, rename, delete with grace, quota, password reset (new invitation link), 2FA reset (the User is notified), Send-as grants (FR-10); legacy-hash list with forced reset (FR-17); content access (MVP-A+, FR-70). Aliases and Catch-all (FR-12). | UJ-8, Activation |
| Sending identities | Identities, credentials, limits, per-identity Delivery history | UJ-4 |
| Spam | Spam metric per account; Shadow mode report and labeling with SM-3 progress (story 4.16); reputation services and outside contacts (NFR-22); trust lists | UJ-2 |
| Server | Certificates, backups and restores (MVP-A+), consistency check result, import reports, Cutover checklist and rollback-window view (FR-76, story 14.3) | UJ-2, UJ-7 |
| Security | Administrator accounts (Administrator onboarding), passkeys (MVP-A+), API tokens (FR-23), audit log (story 11.10, NFR-25) | none (gap) |
| Settings | Settings list with reasons and bounds (AD-23), notification channels (FR-90, story 7.7), Administrator access listing switch (Organization install, MVP-A+, FR-70), TOML export and import with diff (MVP-A+, CR-4), accessibility statement URL | none (gap) |

Sidebar footer: signed-in Administrator, theme override, "Open the Account portal", Help [ASSUMPTION], sign out. Sections list their pages; tabs appear only inside an object. A record opened from a list, such as the Delivery record, opens in a Drawer (Component Patterns). Below 768 px the sidebar sits behind a menu button (Responsive & Platform). Drawn in [key-console-overview](mockups/key-console-overview.html).

### Account portal (MVP-A, completed MVP-A+)

| Section | Contents | Journeys |
|---|---|---|
| Home | Quota (warning from 80 percent, over-quota state), dismissible 2FA prompt, Connect a device (Thunderbird, Gmail app on Android, DAVx5; iOS profile at MVP-A+) | UJ-3, Activation |
| Security | Password (change asks for the current password after step-up, applies the Password field rules and ends the account's other web sessions; the confirmation says so, story 11.7), 2FA and recovery codes, passkeys (MVP-A+), App passwords, web sessions with the current one marked, Forwarding and redirects with the redirect confirmation screen (Administrator-created Forwarding read-only, FR-21), Administrator accesses (MVP-A+) | UJ-3, Redirect |
| Rules | Vacation, Forwarding, filtering rules (Sieve upload; rule editor at MVP-A+) | Redirect |
| Spam | Weekly Spam metric, drill-down to verdicts and the sandboxed message | UJ-3 |
| My data | Export, language, theme override (on wider screens [ASSUMPTION: theme placed here]; on phones theme is its own More item) | none (gap) |
| Masked aliases (MVP-A+) | List, create, disable, re-enable, delete; a short guide to add an alias as a From address in the User's mail client, so the User can send from it before the Webmail (FR-14) | UJ-5 |
| Delivery history (MVP-A+) | Own sent mail, last 30 days | none (gap) |

Navigation, as drawn in [key-portal-home-phone](mockups/key-portal-home-phone.html):

| Width | Navigation |
|---|---|
| Phones (320 to 767 px) | Tab bar with five tabs: Home, Security, Rules, Spam, More. More opens a page holding My data, theme, Help [ASSUMPTION] and Sign out; at MVP-A+ also Masked aliases and Delivery history [ASSUMPTION]. A sub-page (a device guide) keeps its parent tab current and adds a Back link. |
| Wider screens (768 px and up [ASSUMPTION: breakpoint]) | Top navigation: Home, Security, Rules, Spam, My data, then the avatar, the address, Help [ASSUMPTION] and Sign out at the right; at MVP-A+ Masked aliases and Delivery history join the bar [ASSUMPTION]. Content capped at `{spacing.portal-content-max}` and centered. |

Entry pages: sign-in, password reset, activation link page (set password, offer 2FA, then Connect a device) and link errors, all on the auth card (DESIGN.md Layout), drawn in [key-activation-phone](mockups/key-activation-phone.html).

Collected recipients (FR-59) have no portal page: until the Webmail they stay editable over CardDAV only, as the system address book in the User's contacts client.

### Webmail (MVP-B)

| Region | Contents | Journeys |
|---|---|---|
| Top bar | Mark, Search field with operators, account menu (settings, theme, Help [ASSUMPTION], sign out) | UJ-6 |
| Mailbox list | Compose button; role Mailboxes Inbox, Sent, Drafts, Archive, Junk and Trash, plus the Scheduled Mailbox (FR-55) and Starred (a view, not a Mailbox); the User's Mailboxes; quota with warnings from 80 and 95 percent. Role Mailboxes offer no delete action. | UJ-6 |
| Conversation list | Virtualized list, bulk toolbar, range count | UJ-6 |
| Reading pane or full view | Conversation header and messages; reading pane optional per account | UJ-6 |
| Compose | Full compose, From picker, attachments, schedule | UJ-6 |
| Settings | Portal sections (portal URLs redirect here) plus Send-as and signatures, theme, shortcuts (on or off), undo window, remote images allowances, collected recipients | UJ-6 (partial), Redirect |

On phones the regions stack: Mailbox list as a drawer, Conversation list as the home view, Conversation view full screen [ASSUMPTION: drawer]. Each region's behavior: Webmail components under Component Patterns. Desktop and 360 px layouts are drawn in [key-webmail-desktop](mockups/key-webmail-desktop.html).

### Other surfaces

| Surface | Reached from | Journeys |
|---|---|---|
| Activation link page ([key-activation-phone](mockups/key-activation-phone.html)) | Invitation link (copy, QR or mail to an external address) | Activation |
| Interim Shadow labeling view (story 4.16, replaced by the Spam section) | Single-use link minted by the CLI | UJ-2 |
| Unsubscribe confirmation | Link in List identity mail, anonymous, no session; language from the browser. Opening the link changes nothing and shows a Confirm button that posts the token (story 5.12). Outcomes in State Patterns. | none (gap) |
| iOS profile download (MVP-A+) | Connect a device, single-use 10-minute link | UJ-8 |
| Server-generated messages | Mail in the recipient's language, with `Content-Language` set | Redirect (pending-redirect notice) |
| CLI | Host shell | UJ-2, UJ-7 |

## Voice and Tone

Microcopy. Brand posture lives in `DESIGN.md`.

| Do | Don't |
|---|---|
| "Mail from example.net is sent unsigned, so receivers like Gmail may refuse it." | "DKIM_MISSING" |
| "How to fix it. Add this TXT record, then run the check again." | "Please contact your administrator." when the reader is the administrator |
| "Gmail rate-limited this sender. Retry scheduled at 14:05." | "421 4.7.28" alone (show the raw answer below the plain one) |
| "That did not work. Check the address, the password and the code." | "No account with this address." |
| "These messages will never be delivered, and their local senders will not be told." (external senders are never told, FR-43) | "Are you sure?" |
| "Nothing in Junk." plus what Junk is for | "No data." |
| Name the object and the count in every confirmation | Blame the reader ("You entered an invalid value") |

- Plain language for non-technical Users: no protocol names unless the reader must type them (server names, ports).
- Every error states the cause and the next step; when the fix is outside Tabellarius (DNS provider, hosting provider), give the exact record or request to send.
- Sentence case everywhere; no exclamation marks; no emoji.
- French catalog uses the formal "vous" in the UI. Every string comes from the EN/FR catalog (AD-25); dates, numbers and plurals follow the account language. Tab bar labels stay within about 10 characters in both languages so they fit at 320 px [ASSUMPTION].
- Accessible names come from the catalog and start with the visible label (WCAG 2.5.3); names of row actions include the object ("Delete alias sales@example.org").
- Server-generated messages (NDRs, quota, security notices, pending redirects) follow the same rules: what happened, what it means, what to do.
- Audit log limits are stated plainly and never softened: "Checkpoints are not anchored off this host. Add a webhook or an external notification address." and "Tamper evidence does not resist root on this host." (NFR-25, story 11.10).

## Component Patterns

Behavioral. Visual specs live in `DESIGN.md` Components, under the same names. Drawn in the mocks: console patterns in [key-console-overview](mockups/key-console-overview.html), password field and field error in [key-activation-phone](mockups/key-activation-phone.html), tab bar, top navigation, copyable value, secret panel and Connect-a-device guide in [key-portal-home-phone](mockups/key-portal-home-phone.html), Webmail components in [key-webmail-desktop](mockups/key-webmail-desktop.html).

### Shared

| Component | Use | Behavioral rules |
|---|---|---|
| Brand lockup | Every header and auth card | The mark image is named "Tabellarius"; the wordmark is hidden from assistive technology. In headers it links to the surface's home view. |
| Link | Running text | Underlined. A link that opens a new tab says so in its text or with a hidden "(opens in a new tab)". |
| Icon button and tooltip | Icon-only controls | A real `button` or `a` with a catalog name. Its tooltip shows on hover and on focus, can be dismissed with Escape, can be hovered, and stays until the pointer or focus leaves (WCAG 1.4.13). A tooltip never holds information found nowhere else. |
| Checkbox, Radio, Switch, Select | Forms, filters, settings, bulk selection | Native inputs, styled. Every one has a visible label tied to it. Switch: `role="switch"` with `aria-checked` and the visible On or Off word; it applies at once and confirms through the page status. A disabled control whose reason matters (offline, typed confirmation) uses `aria-disabled="true"`, stays focusable and points to its reason with `aria-describedby`. |
| Field error | Every form (form validation) | Submit stays enabled. Validation runs on submit: each failing field gets an error under it (cause and fix), `aria-invalid="true"` and `aria-describedby` to that error, and focus moves to the first failing field. Live hints inform before submit but never block it. Server-side refusals use the same placement. In-progress buttons ("Saving...") use `aria-disabled`, keep focus, and the outcome is announced through the page status. Buttons disabled on purpose: the typed confirmation and offline actions, each with the reason stated. |
| Dialog | Every destructive action, step-up, session warning | Rules below. |
| Typed confirmation field | Irreversible actions | Label quotes the text: "Type example.net to confirm". Paste allowed; leading and trailing spaces ignored; case ignored for domains and addresses. The destructive button stays `aria-disabled` until the text matches, and the change is announced politely. |
| Step-up prompt | Sensitive routes (password, 2FA, App passwords, Forwarding, redirect confirmation, iOS profile, revocations) | Triggered by the server's step-up problem code, not guessed by the client. Dialog asks for the password, then the code when 2FA is on, with the Sign-in fields rules. On success the original action resumes with the form as it was, never re-entered. Valid 5 minutes [ASSUMPTION carried from stories 9.4 and 11.3]. Failure uses the non-enumerating sign-in message. |
| Session warning | Administrator sessions | Rules under Interaction Primitives, Time limits. |
| Toast | Confirmations of done actions, undo | Polite; never takes focus; sits above fixed bars and never over the focused element. Without Undo it stays 6 s; any toast pauses while hovered or focused. An Undo toast stays for the undo window. Undo is also reachable with Control+Z (Command+Z on macOS) while focus is not in a text field, even with single-key shortcuts off [ASSUMPTION], and the announcement says so ("Message sent. Undo with Control Z."). One toast at a time on phones [ASSUMPTION]. Toasts live in a region named "Notifications". |
| Banner | Above page content | Present at page load: static content with its icon and words, not a live region. Raised by a user action (a failed save): `role="alert"`. Raised by polling or reconnection: announced once through the page status. Degraded and neutral notices are dismissible per session [ASSUMPTION]. |
| Empty state | Lists with no items | Says what the list holds and how items arrive, with one action. |
| Avatar | Lists, headers, Conversation rows | Decorative (`aria-hidden`): the sender name carries the identity. Initials only. |
| Copyable value | Connect-a-device guide, invitation and secret panels, Webmail settings | Label and a Copy button on one line; the value alone on the next line at full width, never wrapped mid-token. A longer value scrolls sideways and the value line is focusable so the keyboard can scroll it. The Copy button names what it copies ("Copy incoming server name"). Console records and commands in code blocks may wrap, since they are copied whole. |
| Progress track | Quota, Shadow mode progress, setup progress, uploads | Quota is a meter with `aria-valuetext` ("1.2 GB of 10 GB used, 12 percent"); setup and uploads are progress bars whose value text names the step or file. The percentage stays in text beside the track. |
| Sandboxed message frame | Shadow labeling, Spam drill-down, Webmail Conversation view, content access | One shared component in `ui`. The `iframe` has a title ("Message from Prize Desk"), is reachable and scrollable by keyboard, and its document sets `lang` from the part's `Content-Language`, else the account language. Body from the Content origin with a signed URL; on expiry the frame fetches a fresh URL silently. Remote images blocked with a banner offering "Load once" and "Always for this sender" (MVP-B, DMARC-aligned senders only). Links open in a new tab with no referrer and the sanitizer adds a hidden "(opens in a new tab)" [ASSUMPTION]. Dark theme: an HTML body keeps a light canvas with a "Show in dark" toggle [ASSUMPTION]. Remote-image and verdict banners are announced once when the Conversation opens. Attachments download, never render inline, except image previews in the frame. |
| CLI-equivalent hint | Console actions with a CLI twin; CLI-only actions (Cutover, restore, Administrator 2FA reset, import) | Disclosure button "Command line" (`aria-expanded`) with the exact command and a Copy button. For CLI-only steps the hint takes the place of the action button: the console shows status and the command, never a control that switches DNS or stops services (story 14.3). |
| Drawer | Console records; Webmail Mailbox list on phones | Beside the list (desktop): a non-modal region labeled by its `h2` title; opening moves focus to the title; Escape and Close return focus to the row link; F6 moves between list and drawer [ASSUMPTION]; the drawer has its own URL, so Back closes it and a link reopens it [ASSUMPTION]. Over the list (tablet): modal, content behind `inert`, focus trapped. Below 768 px: a full-screen view with Back. Closing with unsaved changes asks once (Lorica pattern). Webmail phone Mailbox drawer: modal, focus on the current Mailbox, Escape closes, focus returns to the menu button, which carries `aria-expanded`. |
| Secret panel | App passwords, recovery codes, API tokens, identity credentials, invitation links, TOTP enrollment | Shown once, with Copy; recovery codes also offer Download. Leaving needs an explicit "I have saved it" or "Done"; closing early asks once. Never retrievable later: the only path is revoke and create anew. |
| TOTP enrollment | Setup step 4, Administrator onboarding, portal Security, Activation | QR code (SVG from the `qrcode` crate) with the name "QR code for your authenticator app. The manual key is below.", plus the manual key with Copy, in a secret panel shown once. 2FA turns on only after a valid code is confirmed in a Code field; the recovery codes then follow in their own secret panel (stories 11.2, 11.7). |

**Dialog rules.**

- Names the action, the count and the consequence, lists affected items, offers a safer alternative when one exists ("Delete and tell local senders"). Title labels the dialog.
- Initial focus on Cancel; Escape and backdrop cancel; focus returns to the opener.
- Irreversible actions add a Typed confirmation field with the exact object name (address, domain or count) [ASSUMPTION: the typed text]. Typed: Preflight override (story 7.7), Masked alias delete, queue delete without NDR, security-weakening settings.
- Plain dialog: destroying from Trash, deleting a user Mailbox (messages with no other Mailbox move to Trash), account deletion.
- Account deletion states the one irreversible part, the immediate permanent refusal of inbound mail (FR-10, story 11.11), and shows the cancel deadline.

### Console

| Component | Use | Behavioral rules |
|---|---|---|
| Needs-attention card | Console Overview, setup Preflight | One card per problem, failing before warning, newest first within a level. Names the object, the consequence and the fix; actions run the fix or re-run the check in place. A card disappears only when the next check passes, with focus handled per Dynamic updates; overridden checks stay visible as warning (FR-2). Cards are not live regions. No card: "Nothing needs your attention." Sources below. |
| Status pill | Everywhere | Four states only: passing, warning, failing, unknown ("Not checked yet"). The word is part of the accessible name; the reason comes from a detail link or a disclosure button, never a hover-only tooltip. |
| Service tile | Console Overview | One service with its status pill, one figure and one sentence; the tile is one link to the matching section, named by the service and its status. A tile that cannot be read shows "-" and says so. |
| Data table | Console lists | Server-side search and filters with a result count; paged at 50 rows [ASSUMPTION]. Compact density on queue, Delivery history, audit log, Suppression list and rejection log. A row opens a Drawer (the Delivery record) or the object's own page, where tabs may divide the object. Controls an Administrator cannot use are hidden, not disabled. Semantics below. |
| Filter bar | Above data tables | Labeled fields; filters apply on change, are reflected in the URL so Back and links restore them [ASSUMPTION], and show as removable chips named "Remove filter: recipient alice@example.net". "Clear filters" resets. Searching a User's mail in the queue is audited (FR-43) and says so beside the field. |
| DNS diff row | Setup step 6, Directory domains | One row per record: matching, missing, different (current and proposed values side by side), not ours (left as published), unknown (lookup unavailable, never shown as missing) or DNSSEC failure. Each row is marked required (SPF, DKIM, DMARC alignment) or recommended. Key and CAA warnings per story 7.5. Proposed values are copyable. |
| Setup step | Setup page | The indicator is an ordered list; the current step has `aria-current="step"` and the page title says "Step 3 of 8, Server". Next saves the step and moves focus to the next step's `h1`. Completed steps can be reopened; a change re-runs the later steps that depend on it (a new host name regenerates the DNS step) [ASSUMPTION]. Token and First Administrator steps are not reopened once done. Resume opens the first incomplete step with every saved step kept; unsaved input of the step in progress is lost, and the step says so [ASSUMPTION]. |
| Invitation link panel | Account creation (Mailbox and Administrator accounts), password reset of a Mailbox account by an Administrator, forced reset of legacy hashes | Rules below. |

**Data table semantics.**

- Native `table` with `th scope="col"`, labeled by a `caption` or by the page heading.
- The row name sits in the first cell as a real link or button that opens the drawer or page; the whole-row click is a pointer convenience only.
- The open row's link carries `aria-current="true"` and the row shows the accent bar plus tint, never the tint alone.
- Sortable headers hold a button; the `th` carries `aria-sort`.
- Row action names include the object: "Delete alias sales@example.org", "Remove alice.martin@example.net from the Suppression list".
- Selection checkboxes are labeled by the row name; the header checkbox is "Select all on this page".
- The result count is a polite status; paging moves focus to the caption.
- New rows from polling follow Dynamic updates (Interaction Primitives).

**Invitation link panel rules.**

- Single-use link valid 72 hours [ASSUMPTION], shown once with Copy and a QR code named "QR code of the invitation link shown above", optional send to an external address (`autocomplete="email"`).
- States the expiry time and that the Administrator never sees the password.
- "New link" invalidates the previous one [ASSUMPTION]. The account row shows "Invitation pending, expires on ..." until used.
- Imported Modoboa accounts keep their hashes and get no invitation until a forced reset.
- Bulk forced reset (story 11.11): one panel lists every account with its link, Copy per row and Download of the list, shown once [ASSUMPTION: bulk delivery].

**Administrator onboarding.**

| Step | Rule |
|---|---|
| Create | An Administrator creates the account in Security (FR-11); the server issues the activation link in an Invitation link panel, as for a Mailbox account. |
| Activation | The new Administrator opens the link where the console is reached (loopback, SSH tunnel or reverse proxy), chooses a password (Password field), then enrolls TOTP before any other page (story 11.10). |
| Expired or used link | Same page and wording as for a Mailbox account (State Patterns); the creating Administrator issues a new link from the Administrator row. |
| Lost device | Root CLI 2FA reset (FR-11), audited. |

### Needs-attention card sources

Levels and fix actions are [ASSUMPTION] where the source does not set them.

| Card | Level | Fix action |
|---|---|---|
| Required DNS record missing or wrong at the on-demand check (FR-5, MVP-A) | Failing | The record to add in a code block with Copy; run the DNS check again |
| Certificate renewal failed (FR-6, FR-90) | Failing | Cause; retry renewal |
| Certificate expires within 14 days without a successful renewal (FR-6) | Warning | Cause; retry renewal |
| Queue backlog: over 100 messages older than 1 hour (FR-90) | Warning | Open the queue by destination |
| Backup failed (FR-90) | Failing | Cause; run the backup again |
| Server address blocklisted (FR-90) | Failing | List name and the delisting request to send |
| Blocklist answers "query refused", counted as unavailable, never as listed (FR-7) | Warning | The list's terms and the setting that disables it |
| Submission suspended for a Mailbox account or Sending identity (FR-39) | Failing | Names the account or identity; one action releases it |
| Free space below 20 percent, then 15 percent (FR-64) | Warning | Free space or grow the volume |
| Free-space reserve reached: inbound mail and uploads refused temporarily (FR-64) | Failing | Free space or grow the volume |
| Clock drift (FR-2, FR-90) | Failing | Fix time synchronization; re-run the check |
| DANE disabled, no DNSSEC-validating resolver (FR-7) | Warning | Configure a validating resolver |
| Hosted domain without an RSA DKIM key, because the imported one was shorter than 2048 bits and not kept (FR-40) | Warning | Create the missing key and publish its record |
| Master key rotation not complete until a new Recovery bundle is verified (FR-3) | Warning | CLI-equivalent hint for bundle export and `tabellarius keys verify-recovery` |
| Overridden Preflight check (FR-2) | Warning | Re-run the check |
| Audit checkpoints not anchored off the host (NFR-25) | Warning | Add a webhook or an external notification address |
| Rollback window closed and Modoboa still on the Trusted relay list (FR-76, story 14.3) | Warning | Link to the Trusted relay list; the card disappears once the entry is removed |
| DNS record drifted at the daily check (FR-5, MVP-A+) | Warning | Open the domain's DNS diff |

### Account portal and sign-in

| Component | Use | Behavioral rules |
|---|---|---|
| Tab bar | Account portal, phones | Per Information Architecture. The current tab carries `aria-current="page"`. Labels may wrap to two lines. Fixed while the page scrolls, except on short viewports (DESIGN.md Layout). |
| Top navigation | Account portal, wider screens | A `nav` named "Account portal"; the current link carries `aria-current="page"`. More is a page listing its items, not a menu overlay [ASSUMPTION]. Sign out sits in More on phones and at the right of the top navigation on wider screens. |
| Auth card | Sign-in, reset, activation, setup token entry, link errors | One `h1` (the card title). The "For address" line wraps, never truncates. Fields follow Sign-in fields or Password field; link errors per State Patterns. Help sits in the card footer on every auth card [ASSUMPTION]. |
| Connect-a-device guide | Portal Home and Security, Webmail settings | Rules below. |

**Sign-in fields** (sign-in, step-up, TOTP and recovery codes, setup token; WCAG 3.3.8 and 1.3.5).

- Paste is never blocked in any credential field.
- Address: `autocomplete="username"`. Current password: `autocomplete="current-password"`, with a Show toggle. New password: `autocomplete="new-password"` (Password field).
- One Code field serves TOTP and recovery codes, never split into boxes: `autocomplete="one-time-code"`, `inputmode="numeric"` for TOTP; accepts pasted codes with spaces; a recovery code ignores case, spaces and hyphens. "Use a recovery code instead" switches the label, not the field. No auto-submit on the sixth digit.
- The setup token field accepts paste.
- No CAPTCHA, puzzle or cognitive test anywhere; rate limiting answers with a wait (FR-20).

**Password field** (activation, password reset, portal Security password change, setup first Administrator, Administrator onboarding [ASSUMPTION: same rules for Administrator passwords]).

- Rules after NIST SP 800-63B rev 4 (extends FR-17): at least 15 characters, at most 128; no composition rules; no periodic change; spaces and Unicode allowed; checked against a local list of common and breached passwords embedded in the binary, with no outside contact (NFR-22).
- A hint under the field states the rules in one sentence and is tied by `aria-describedby`.
- A live checklist shows each rule with an icon and a state word (Met, Not yet, No); the match with "Type the password again" is one row. The visible list is not a live region: a separate hidden polite status speaks only changed states, about 1 s after typing stops ("Length met. Not a common password: met.").
- Each field has a Show toggle (a `{spacing.target-touch}` button named "Show password", `aria-pressed`). A hidden username field with `autocomplete="username"` lets password managers save the pair [ASSUMPTION].
- The page says the administrator never sees the password.

**Connect-a-device guide rules.**

- Pick a device, then numbered steps.
- The guide creates an App password scoped to the protocols that device needs, labeled with the device name, under step-up, shown once inside the steps.
- Address, username, server names and ports are copyable values.
- Until the device connects, a "Not used yet" pill says the page updates on its own; then the guide shows the App password's first use [ASSUMPTION], announced politely ("First used just now from IMAP.").
- "I have saved it" closes the guide as for any secret panel. iOS: generates the profile link (single use, 10 minutes).

### Webmail

| Component | Use | Behavioral rules |
|---|---|---|
| Mailbox list | Webmail, left column; phone drawer | A `nav` named "Mailboxes"; each Mailbox is a link, the current one with `aria-current="page"`. Counts are part of the name: "Inbox, 3 unread". Role Mailboxes offer no delete; user Mailboxes reorder with Move up and Move down besides drag. The quota is a meter with value text. |
| Conversation list | Webmail, middle column or home view on phones | Model: a native list (`ul`), not a grid. Each row is a `li` with `aria-setsize` (the Mailbox total) and `aria-posinset`, kept on every rendered row while virtualization renders only a window. The list is one Tab stop: the current row's link holds focus (roving `tabindex`); `j`/`k` and Up/Down move it, Enter or `o` opens; Tab then moves through that row's checkbox, star and verdict chip before leaving the list. The range count is text and a polite status when it changes. New mail from push is inserted without moving focus; when it lands above the focused or visible rows, a "3 new" button appears at the top and is announced politely. |
| Conversation row | Each Conversation in the list | The row link's name summarizes it: "Unread. Alice Martin, me, 3 messages. October invoices for the Durand file. 08:20. 1 attachment. Starred." The checkbox is labeled "Select: October invoices for the Durand file"; `x` toggles it. Star toggle: a button named "Star" with `aria-pressed`, also `s`. Checked and open rows show the check or the accent bar, never the tint alone; the open row's link carries `aria-current="true"`. |
| Verdict chip | Conversation row and header | A button showing the short reason; it opens the verdict details (score, layers, decision) as a disclosure (`aria-expanded`) in the Conversation header. |
| Search field | Top bar | Inside a `search` landmark, labeled "Search mail"; `/` focuses it. Gmail operators (story 18.6) are parsed before any request: an invalid query gets a Field error naming the operator and the fix, `aria-invalid`, and no request. Results replace the list under a heading "Results for ..." and the count is announced politely. Escape clears the field, then leaves it. |
| Bulk toolbar | Above the Conversation list when rows are checked | A group named "Bulk actions"; the count ("3 selected") is a polite status. The page checkbox selects the page; "Select all 412 in Inbox" extends to the Mailbox. Actions: Archive, Delete, Move to (a menu, also `v`), Mark as read or unread, Spam. Each ends with an Undo toast; partial failures per State Patterns. Unchecking the last row hides the toolbar and returns focus to the list. |
| Conversation header | Reading pane or full view | The subject is the view's `h1` and receives focus when a Conversation opens. Actions: Reply, Reply all, Forward, Archive, Delete, Move to, Mark as unread, Spam. Back (full view and phones) returns focus to the originating row. |
| Compose | New message, reply, forward | Opens in the content area (desktop) or full screen (phones), never as a floating window [ASSUMPTION]; a reply opens inline under the Conversation. Focus goes to To, or to the body for a reply. From is a native select of the Send-as addresses (story 18.14). Recipients use an address autocomplete combobox (FR-85). Attachments: "Attach files" button with the file picker; the drop zone is also a button; each upload shows progress with Cancel. Send: button, also Control+Enter [ASSUMPTION]; Schedule is a menu button beside Send with native date and time inputs. The draft saves automatically and a polite "Draft saved" fires at most once a minute [ASSUMPTION]. Discard asks once when the draft has content. The rich-text editor waits for its WCAG check (AD-24, story 18.7). |
| Shortcut help dialog | `?`, and a link in the Conversation header | Modal dialog titled "Keyboard shortcuts"; lists the active shortcuts in the account language as a table (keys, action); says whether single-key shortcuts are on and links to the setting. Escape closes and returns focus. |

## State Patterns

Drawn in the mocks: field error and expired link in [key-activation-phone](mockups/key-activation-phone.html), unknown ("Not used yet") and quota states in [key-portal-home-phone](mockups/key-portal-home-phone.html), failing and warning cards in [key-console-overview](mockups/key-console-overview.html), empty state in [direction-calm-contemporary](mockups/direction-calm-contemporary.html).

### General

| State | Surface | Treatment |
|---|---|---|
| Loading | All | Text with spinner ("Loading queue..."); buttons swap to the in-progress verb ("Saving...") and keep focus. Webmail fetches only the visible window of the Conversation list. |
| Empty | Lists, Overview | Empty state pattern; Overview with no problem shows "Nothing needs your attention" above healthy tiles. |
| Unknown | Checks not yet run | Grey pill "Not checked yet" with a Run check action; never orange. |
| Error, field | Forms | Field error pattern. Sieve upload errors give line and reason or name the unsupported extension. Notification channel refusals per FR-90 and story 7.7. |
| Error, page | All | Failing banner with cause and next step; content already loaded stays visible. |
| Partial failure | Webmail bulk actions, Overview tiles | Lists what failed per Conversation and why, keeps the rest applied; tiles that could not be read show "-" and a sentence saying so. |
| Offline or reconnecting | Webmail, console, portal | Banner "Reconnecting..." with the time of the last update; actions that need the server are `aria-disabled` with the reason. Webmail resyncs on return and every open tab converges (story 18.2). Console polling pauses in hidden tabs and catches up on return. |
| Session ending | Administrator sessions | Session warning dialog (Interaction Primitives, Time limits). |
| Expired session | All signed-in surfaces | The next request returns to sign-in with "Your session ended. Sign in again."; after sign-in the same page reopens, with unsaved form input restored where the warning said it would be. Timeouts per FR-22 [ASSUMPTION in source]: Administrator 15 min idle, 8 h absolute; User 7 days idle, 30 days absolute. |
| Step-up required | Sensitive routes | Step-up prompt; the page behind stays as it was. |
| Pending | Redirects, invitations, held messages, account deletion | Warning pill with the deadline or the action that completes it. A deleted account shows its destruction date and the date the deletion is complete in backups (FR-61, story 12.5). |
| Suspended account | Console account row | Warning pill "Suspended" with Resume; mail keeps arriving (FR-10). |
| Quota | Portal Home, Webmail Mailbox list | Usage and limit; warning from 80 percent, failing from 95 percent [ASSUMPTION: 95 percent shown as failing]; over quota says that new mail is refused temporarily until space is freed (FR-15). |
| Spam metric before the first full week | Portal and console Spam | Unknown pill "Not enough data yet" and the date the first full ISO week completes. |
| 2FA prompt dismissed | Portal Home | Hidden for 30 days, then shown again while 2FA is off [ASSUMPTION]; portal Security always offers 2FA. |
| Audit log integrity | Console audit log | Passing pill when the MAC chain verifies up to the latest checkpoint, failing pill naming the first broken entry otherwise [ASSUMPTION: failure detail]; unanchored checkpoints stay a warning banner; an account whose pseudonym no longer resolves shows the pseudonym. |
| Unsubscribe outcomes | Unsubscribe confirmation | Success and already unsubscribed show the same "You are unsubscribed" (idempotent); an invalid or altered token says the link is not valid and changes nothing, without naming the address (story 5.12). |
| Upgrade | All SPAs | Stale code after an upgrade triggers one guarded reload (Lorica pattern). |

### Sign-in and links

| State | Surface | Treatment |
|---|---|---|
| Sign-in refused | Sign-in, step-up | "That did not work. Check the address, the password and the code." for every failure (Non-enumeration). |
| Sign-in slowed | Sign-in | "Too many attempts. Wait a minute, then try again." shown alike for any address, with the wait when known; no CAPTCHA (FR-20) [ASSUMPTION: wording]. |
| Recovery code used | Sign-in code step | Same Code field; the code is spent; after sign-in portal Security says how many codes remain [ASSUMPTION]. |
| Suspended at sign-in | Sign-in | Only after the password, and the code when 2FA is on, both verify: "This account is suspended. Ask your administrator." Every other case keeps the neutral message [ASSUMPTION]. |
| Lost 2FA device, User | Sign-in code step | The code step always shows "Use a recovery code instead" and "No codes left? Ask your administrator to reset two-factor sign-in." The Administrator resets it from the account row; the User is notified (FR-10). |
| Link expired or used, invitation or reset | Activation page ([key-activation-phone](mockups/key-activation-phone.html), frame 3) | Auth card. Title: "This link has expired or was already used." Cause: "An invitation link works once, and for 72 hours." [ASSUMPTION: 72 h] "What to do" box: "Ask your administrator for a new invitation link. The new link replaces this one." A "Sign in" button covers the person who already chose a password with this link. The page is one answer for a used, expired, replaced or unknown link (FR-10, AD-12): it names neither the invited account nor the Administrator who issued the link, and offers no mail link to anyone (Non-enumeration). Reset links use the same page with reset wording. |
| Link expired or used, setup token | Setup page | "This setup token has expired or was already used. Restart the service to get a new one." (story 7.8) |
| Link expired or used, iOS profile | Profile download (410 Gone) | "This download link has expired or was already used. Create a new one from Connect a device." (story 15.15) |
| Link expired or used, Shadow labeling | Interim labeling view | "This labeling link has expired or was already used. Create a new one from the command line." with the command in a CLI-equivalent hint (story 4.16). |

### Setup and console operations

| State | Surface | Treatment |
|---|---|---|
| Recovery bundle refused | Setup step 5 | Names the cause: not a Recovery bundle, damaged, or made before the last key rotation (names the generation). Retry in place; setup cannot continue until a bundle decrypts the test object. |
| Certificate issuance failing | Setup step 7 | Failing row with the CA's reason in plain words and Retry. Setup can still finish; the Overview keeps the Certificate renewal failed card until issuance succeeds [ASSUMPTION]. |
| DNS provider apply failed (MVP-A+) | Directory, domain | Failing banner with the provider's answer; lists records applied and not applied; the diff stays with Retry [ASSUMPTION]. |

### Webmail compose

| State | Surface | Treatment |
|---|---|---|
| Draft not saved | Compose | Polite "Draft not saved. Retrying."; after repeated failures a warning banner in compose; the content stays in the page and Discard asks before losing it. |
| Attachment too large | Compose | Refused before upload with the limit named (story 18.7); the file is not added. |
| Upload failed | Compose | Per-file error on its chip with Retry and Remove; Send waits for uploads or asks to send without the failed file. |
| Send refused | Compose | Over quota (FR-15), submission suspended (FR-39, "Ask your administrator"), or From not a Send-as address (names it). Error at the top of compose with `role="alert"`, focus moved to it; the draft stays open. |
| Offline | Compose | Editing continues; Send is `aria-disabled` with "Sending needs a connection."; the draft saves when the connection returns [ASSUMPTION: no offline send queue]. |

## Interaction Primitives

- **Keyboard.** Every task works without a mouse; Tab order follows reading order; Escape closes the topmost dialog; Enter submits forms, never a destructive dialog with focus on Cancel.
- **Focus.** `{components.focus-ring}` on every focusable element (DESIGN.md Focus ring). Dialogs trap focus and return it to the opener.
- **Focus not obscured.** The scroll container reserves the height of every fixed or sticky element with `scroll-padding-top` and `scroll-padding-bottom`: tab bar plus safe-area inset, the Webmail phone New message button, and sticky headers (the Webmail top bar is sticky; console page headers scroll [ASSUMPTION]). Toasts sit above fixed bars and move when the focused element would sit under them. Content under an overlaying drawer or dialog is `inert`.
- **Page changes.** Each view of the three SPAs sets `document.title` as "Page - Section - Tabellarius" from the catalog. After navigation focus moves to the new view's `h1` (`tabindex="-1"`). Back and Forward restore focus to the control that led there when it still exists. A language switch updates `<html lang>` and the title without reload.
- **Landmarks and headings.** Per surface: a skip link to `main`, one `header`, one `main`, each `nav` named ("Console sections", "Account portal", "Mailboxes"), the drawer as a named region, the "Notifications" region. One `h1` per view; Overview sections ("Needs attention", "Services", "Recent activity") are `h2` and cards `h3`; the drawer title is `h2`; a dialog's title labels it.
- **Dynamic updates.** One polite status region per page carries announcements. When an update removes the focused element (a card whose check now passes), focus moves to the next card, else to the section heading, and the status says "example.net DKIM check passing. 1 item needs attention.". Polling and push never remove, move or reorder content above the focused element: new rows wait behind an "N new" button or are added below. `role="alert"` is for errors raised by a user action and the session warning only, never for content present at page load. Console lists stop refreshing while focus is in a form being edited and catch up when it leaves.
- **Time limits.** Two minutes before the Administrator idle limit [ASSUMPTION: 2 minutes], a dialog "Your session ends in 2 minutes." takes focus on "Stay signed in", which renews the session; the warning is announced assertively. Key presses and pointer input in the page count as activity, reported at most once a minute [ASSUMPTION]; background polling never renews a session. Before the 8 h absolute limit the same dialog offers "Sign in again" in place (password and code), keeping the page. Unsaved form input survives the re-authentication in memory, never in storage and never for secret fields; where it cannot, the warning names what would be lost. User sessions (7 and 30 days) need no warning.
- **Undo windows.** Send: 10 s default, 5 to 60 s per account (Intended changes from sources); cancel returns the draft to compose. When release already started (`cannotUnsend`), the Webmail says the message was sent. Scheduled send refuses, in the view, a time in the past or beyond the server's maximum delay (story 18.8). Webmail archive, delete, move and spam: Undo toast, `z` and Control+Z; undoing a spam action also reverses its training. Console: no undo; confirmation instead.
- **Copy to clipboard.** Copy buttons on records, commands, secrets and links, each named for what it copies; the label changes to "Copied" for 2 s and a polite announcement fires [ASSUMPTION: duration].
- **Shortcuts (Webmail).** `c`, `r`, `a`, `f`, `e`, `#`, `j`/`k`, `o`/Enter, `/`, `x`, `s`, `v`, `!`, `z`, `g` then `i`/`s`/`t`/`d`, `?` for help (story 18.9; `v` for Move to is added [ASSUMPTION]). On by default; one switch turns single-key shortcuts off for the account (WCAG 2.1.4); never run while typing in a field. Control+Z and Control+Enter work with single-key shortcuts off. Console and portal: no single-character shortcuts [ASSUMPTION].
- **Pointer.** On phones, actions are visible buttons; swipe gestures are deferred to P3 [ASSUMPTION]. Every drag has a single-pointer alternative (WCAG 2.5.7): Move up and Move down for Mailboxes and rules, Move to for Conversations, Attach files and Choose file for every drop zone, and the reading-pane width as a setting or a separator operable with arrow keys.
- **Motion.** Under `prefers-reduced-motion`: the drawer and the Mailbox drawer appear without sliding, toasts without entry movement, `j`/`k` scrolling jumps instead of smooth scrolling, removed cards vanish without collapse animation, and the spinner stops while its loading text stays.

## Accessibility Floor

Behavioral. Contrast, forced colors and target sizes live in `DESIGN.md`.

- WCAG 2.2 AA (NFR-27): Webmail from MVP-B; console, portal and setup page from MVP-A+, built to it from their first story.
- Automated check per view fails the PR tier on any A or AA violation (story 16.9; 18.15 for the Webmail), including target sizes and the CI contrast pairs.
- Status never by color alone: pill text or an icon with a text alternative. Selection never by tint alone.
- Keyboard-only main tasks with visible focus, no trap and WCAG 2.2 target sizes: sign in with 2FA, create an App password, create a Masked alias, confirm a redirect, run a backup, import configuration (story 16.9), plus the UJ-6 path (story 18.15).
- Reflow: every view works at 320 CSS px and at 400 percent zoom; tested in French with the text-spacing overrides of WCAG 1.4.12.
- Shortcut help dialog reachable by keyboard and announced; shortcuts can be turned off (WCAG 2.1.4, story 18.9).
- Live regions per Dynamic updates: one polite status per page; assertive only for errors from a user action and the session warning.
- `lang` set from the account language; in the language picker each option is written in its own language with its own `lang` ("Français", `lang="fr"`); a quoted remote answer in another language carries its `lang` when known.
- Help, when offered, sits in the same place on every page of a surface: console sidebar footer, portal More page and top navigation, Webmail account menu, auth card footer (WCAG 3.2.6) [ASSUMPTION: help content].
- Manual screen-reader audit each release [ASSUMPTION in source: NVDA on Firefox, VoiceOver on Safari].

## Security-sensitive UI

| Concern | Rule |
|---|---|
| Secrets once | Secrets appear only in the secret panel, once, never in URLs, logs, toasts or mail (the invitation link may be mailed only to the external address the Administrator types). |
| Step-up | Driven by the server's problem code; the client never caches the proof. No Administrator, CLI principal or token can confirm a User's redirect. |
| Accessible authentication | No CAPTCHA or cognitive test; paste allowed in every credential field; password managers supported through `autocomplete` (Sign-in fields). |
| Untrusted content | Message HTML only in the sandboxed message frame without scripts, from the Content origin. Sender names, subjects and file names inserted as text. Display-name impersonation and lookalike warnings and first-contact banners sit outside the frame, in Tabellarius chrome the sender cannot imitate. Dangerous attachments flagged before download. |
| Non-enumeration | Sign-in, activation and password reset messages are identical whether or not the account exists, and for a wrong password, code, App password or identity credential (FR-20); the rate-limit message too. The suspended message appears only after full valid credentials. The expired-link page gives one answer for a used, expired, replaced or unknown link and names neither the invited account nor the Administrator who issued it (FR-10, AD-12). |
| Account separation | Administrator sign-in refuses Mailbox credentials and the reverse, with the same neutral message; the console links to the portal instead of switching sessions. |
| Passkeys | Never on the setup page (TOTP only in first-run mode, story 7.8). In the console and portal (MVP-A+), not offered on loopback or IP-literal origins; the page says why and points to TOTP. |
| Administrator content access (MVP-A+) | Only through an explicit action that requires a reason; the dialog states it is a procedural control, not a technical one. Audit and the User's Security page listing per FR-70 and story 15.20. |
| Weakening settings | Marked as weakening in the settings list, need typed confirmation, stay flagged afterwards. |
| Redirects | An external redirect from any channel stays inactive until the User confirms it on the web after step-up; the pending state is visible and mailed once. Administrator-created Forwarding is read-only for the User (FR-21, story 11.8). |

## Responsive & Platform

| Width | Portal and Webmail | Console and setup |
|---|---|---|
| 320 to 767 px | Designed (drawn at 360, checked at 320): one column, stacked views, bottom-anchored primary action where useful, `{spacing.target-touch}` targets (`{spacing.control-auth}` controls on auth cards); portal tab bar | Single column: sidebar behind a menu button (`aria-expanded`), cards and tiles stacked, drawer as a full-screen view with Back, data tables scroll sideways inside their own container; every task available |
| 768 to 1199 px | Portal top navigation with content capped at `{spacing.portal-content-max}`; two panes in the Webmail (list and Conversation) [ASSUMPTION] | Designed: drawer over the list (modal) |
| 1200 px and up | Portal as above; Webmail three columns with optional reading pane | Designed: full sidebar, drawer beside the list |

A 1280 px window at 400 percent zoom is 320 CSS px wide and gets the narrow layout. On viewports under 400 px tall the tab bar and sticky headers scroll with the page [ASSUMPTION]. Auth-style pages use the auth card at every width (DESIGN.md Layout).

Breakpoint values are [ASSUMPTION]. Browsers: current and previous major Firefox, Chrome, Edge and Safari from each surface's first release (NFR-28).

## Inspiration & Anti-patterns

- **Kept from Lorica:** sidebar with grouped sections, Cancel-focused confirmation dialog, drawers with an unsaved-changes guard, settings in collapsible sections with per-section save (validation on submit, not a disabled Save), role-hidden controls, polling that pauses in hidden tabs and never renews the session, guarded reload after an upgrade, contrast test in CI.
- **Fixed from Lorica:** OS theme follow, i18n, `aria-current`, toast live region, skip link, typed confirmation for irreversible actions, responsive shell down to 320 px.
- **Kept from Gmail:** layout, Conversations, search operators, shortcuts, undo send, one-click unsubscribe.
- **Rejected:** Google branding in any form; confidential mode, AMP email, tracking pixels, automatic read receipts (PRD 9); remote avatars; a combined Administrator and User session; split one-digit code boxes; CAPTCHA.

## Key Flows

### UJ-1. Romain installs Tabellarius on a fresh VPS and gets a green DNS report (MVP-A)

1. Romain installs the signed package on a fresh Debian host; it prints a one-time setup token.
2. He opens the setup page through an SSH tunnel and pastes the token.
3. Preflight runs: port 25, reverse DNS, blocklists and clock pass as green pills.
4. He fills in the Server step and creates the first Administrator with TOTP.
5. Setup states the Master key protection and asks him to upload the Recovery bundle; it decrypts a test object.
6. The DNS step shows each record as a diff with Copy buttons; he publishes them.
7. The progress step turns every DNS check green; his notification address is already in the test address field, he changes it to his Gmail address, setup sends the test message, and he pastes the headers of the copy he received.
8. **Climax:** setup reports SPF, DKIM and DMARC passing at Gmail.

Failure: the provider blocks port 25. The Preflight card names the cause and the exact request to send to the provider; he can override only by typing the check name, and the override stays visible on the Overview. If his IPv6 address has a failing reverse DNS, the card gives the fix and outbound IPv6 stays off until the check passes; a generic PTR name only warns.

### Setup to console. Romain finishes setup and reaches the console (MVP-A)

The Overview of step 5 is drawn in [key-console-overview](mockups/key-console-overview.html) (with two problems open instead of none).

1. The handoff step appears after the test message.
2. It offers to create Romain's own Mailbox account; he accepts and gets an invitation link panel (shown once, Copy, QR).
3. It shows the console address and the SSH tunnel command with a Copy button.
4. From his laptop he runs the tunnel, opens the console, signs in with his password and TOTP.
5. **Climax:** the Overview opens on "mail.example.org is running. Nothing needs your attention.", with every service tile green and the Master key protection stated.

Failure: he lost the TOTP device. Sign-in gives the neutral message; he resets the Administrator's 2FA with the root CLI command (FR-11), which the handoff step lists beside the tunnel command [ASSUMPTION].

### Activation. Inès activates her account from an invitation and connects her phone (MVP-A)

Inès is a bookkeeper at Claire's firm, on an Android phone [ASSUMPTION: new protagonist]. Steps 2 and 3 and the failure are drawn in [key-activation-phone](mockups/key-activation-phone.html); steps 4 to 6 in [key-portal-home-phone](mockups/key-portal-home-phone.html).

1. Claire creates Inès's account and sends the invitation to Inès's personal address.
2. Inès opens the link on her phone; the activation page, an auth card, greets her by address only.
3. She chooses a password against the live checklist (a few unrelated words pass the 15-character minimum), types it again, and taps Set password; had the entries differed, the error would appear under the second field with focus moved there. The page offers 2FA, she scans the QR code (or copies the manual key), confirms a code, and saves the recovery codes shown once.
4. She lands on Connect a device, on portal Home with the tab bar, and picks "Gmail app on Android".
5. No step-up appears: an Activation link redemption that also completed any required second factor counts as a fresh re-authentication for the step-up window (stories 11.3 and 11.7), and she is still inside that window; past it, the step-up would ask for her password, then a code. The guide creates an App password labeled "Inès's phone" for IMAP and SMTP and shows it once inside step 3 of the guide.
6. She follows the numbered steps, copying the server name and the App password, each on its own line with its Copy button.
7. **Climax:** her Inbox appears in the Gmail app, and the guide announces "First used just now from IMAP."

Failure: she opens the link four days later. The page says the link has expired or was already used, that a link works once and for 72 hours, and to ask her administrator for a new invitation link; it names no one, gives the same answer as for an unknown link, and offers Sign in in case she had already chosen her password. Claire's "New link" invalidates the old one.

### Redirect. Romain confirms an external redirect (MVP-A)

1. After the Modoboa import, one of Romain's rules redirects mail to an outside address; it arrives as pending.
2. He receives one notice: a redirect awaits confirmation and does nothing until confirmed.
3. He opens the portal, Security, Forwarding and redirects; the row shows the target, a warning pill "Awaiting confirmation" and the channel "Imported".
4. He chooses Confirm; the step-up prompt asks for his password and code.
5. The confirmation screen states the target address and that copies of his mail will go there.
6. **Climax:** the pill turns to "Active" and the next matching message is redirected.

Failure: he does not recognize the target. He chooses Remove; the rule stays inactive and the change is recorded and notified.

### UJ-2. Romain moves from Modoboa without his clients noticing (MVP-A)

1. He imports the directory and DKIM keys from the CLI; the console Server section shows the import report with hash schemes.
2. He has the filter judge his own mail offline, and sets it to refuse nothing for its score at first. On a server with more mail he could turn on Shadow mode; the Overview card then counts days and labeled messages against the SM-3 minimum (300 labeled including 50 spam, over at least two weeks).
3. With Shadow mode, he labels the sample in the Spam section, each message in the sandboxed frame; the view says that opening a message is audited, and he can change a label until Shadow mode ends.
4. He reads the dry-run import report, verifies a restore on a second host, then follows the Cutover checklist: nine items, each with status, evidence and fix, CLI commands shown.
5. **Climax:** after the MX switch, Thunderbird and the Gmail app keep working without a full resync.
6. During the rollback window the Cutover view shows the switch date, each week's SM-4 result and the count of consecutive passing weeks; he confirms each weekly review (confirmation dialog, audited). When the window closes, an Overview card prompts him to remove Modoboa from the Trusted relay list, links to it, and disappears once he does.

Failure: a severe bug in week one. The Cutover view's CLI-equivalent hint gives the export command; he exports every account to Maildir with UID lists and restarts Modoboa without client resync (FR-76).

### UJ-3. Romain reads his mail on the phone and pushes spam to Junk (MVP-A)

1. In the portal, Connect a device, he creates an App password for the Gmail app (step-up, shown once), as in [key-portal-home-phone](mockups/key-portal-home-phone.html).
2. He reads mail; a junk message reached the Inbox; he moves it to Junk.
3. **Climax:** the next similar message goes straight to Junk, and the portal Spam section shows this week's missed-spam count.

Failure: the Gmail app "Report spam" does not move the message to the server's Junk; moves from another client still train (Q2).

### UJ-4. Romain finds out why a password-reset email never arrived (MVP-A)

Steps 1 to 4 are drawn in [key-console-overview](mockups/key-console-overview.html), the Delivery record in a drawer.

1. In the console, Sending identities, he opens the Sending identity of his code forge.
2. He filters Delivery history by recipient in the compact table.
3. He opens the Delivery record from the row link; focus moves to the drawer title.
4. **Climax:** the record shows each attempt, receiving server, source address, TLS details and the policy used (DANE, MTA-STS or none), and the answer in plain language: "Gmail rate-limited this sender. Retry scheduled at 14:05.", then the final delivery.

Failure: the address bounced before. The record says it is on the Suppression list, which answer or unsubscribe put it there, when it expires if it does, and offers Remove.

### UJ-5. Romain gives a shop its own address, then kills it (MVP-A+)

1. In the portal, Masked aliases, he creates one labeled with the shop's name and copies it.
2. Months later spam arrives on it; he disables it.
3. He deletes it; the dialog warns the address refuses mail forever and is never reused, and he types the address to confirm.
4. **Climax:** further mail to it is refused at SMTP time, and his primary address was never exposed.

Failure: he mistypes the address in the confirmation field. Delete stays unavailable and the field says the text does not match yet; once he pastes the address shown in the label, Delete becomes available.

### UJ-6. Romain clears his inbox in the Webmail (MVP-B)

The reading pane and the Undo toast of step 4 are drawn in [key-webmail-desktop](mockups/key-webmail-desktop.html).

1. He signs in with his password and passkey.
2. He reads Conversations and searches `from:bank has:attachment newer_than:30d`.
3. He unsubscribes from a newsletter with one click and archives with `e`.
4. He sends a reply and cancels it from the Undo toast to fix a typo.
5. **Climax:** he no longer opens Thunderbird.

Failure: an invalid query shows an inline error without a request; a failed unsubscribe shows an error that says why.

### UJ-7. Romain recovers from a dead host (MVP-A)

1. On a new host he installs the package, provides the Recovery bundle and restores the latest backup from the CLI.
2. He runs the consistency check; the console Server section shows the result.
3. **Climax:** Mailboxes, Sending identities, DKIM keys and settings are back; clients reconnect with their App passwords.

Failure: the bundle predates a Master key rotation. The restore names the missing key generation instead of failing on the first message.

### UJ-8. Claire moves a 25-person firm off a hosted suite (P4 orientation)

1. She picks the Organization install at setup.
2. In the console, Directory, she adds the domain and creates the accounts; each creation shows an invitation link panel.
3. She sends each employee their link; each follows the Activation flow, then installs the iOS profile or follows the Android guide.
4. **Climax:** mail, calendars and contacts work on every device, and she has Delivery history for the firm's automated senders.

Failure: an employee's link expires; Claire issues a new link from the account row.
