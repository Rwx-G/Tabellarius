# Spine Pair Review - Tabellarius

## Overall verdict

The pair is a usable contract for the MVP-A surfaces. Every token reference resolves, every color has a hex value and a dark twin (avatars aside, by stated assumption), all eight PRD journeys plus three memlog-born flows have protagonists, numbered steps, a climax and mostly a failure path, and both files follow the canonical section order. Three things would hurt downstream consumers: the memlog's intended changes to FR-10, FR-17 and NFR-28 are applied silently (only the calm-contemporary and status-color departures are flagged), the input boundary colors fall well under the 3:1 non-text contrast that NFR-27 requires, and the Webmail components that UJ-6 depends on (compose, Mailbox list, search, bulk toolbar) have no spec in either file.

## 1. Flow coverage - adequate

Checked: UJ-1 to UJ-8 from PRD section 2.3, the PRD section 7 surface table, FR-10, FR-11, FR-67 to FR-71, and the memlog flows (Setup to console, Activation, Redirect). Each UJ has a Key Flow with a named protagonist, numbered steps and a bolded climax; all but UJ-5 have a failure path. The PRD section 7 views all map to an IA row.

### Findings

- **medium** No flow, state or pattern covers how a further Administrator account is onboarded (FR-11, story 11.10: "a new Administrator is taken through password change and TOTP enrollment first"). The spines mention an "Administrator initial password" in a secret panel and "new Administrator first sign-in" for TOTP enrollment, but the Password field pattern does not list that forced change among its uses, and the "Administrator never sees a password" model for Users is not reconciled with an Administrator-set initial password for Administrators (EXPERIENCE.md, Component Patterns rows Secret panel, TOTP enrollment, Password field; IA Security). *Fix:* add a short flow or pattern row: who creates the account, what is shown once (password or invitation link), forced change and TOTP at first sign-in, and why it differs from User onboarding if it does.
- **medium** FR-10 account actions other than create, delete and forced reset are absent: suspend (and the suspended-account sign-in message), rename, reset 2FA with User notification, Send-as grants (EXPERIENCE.md, IA Admin console, Directory row; State Patterns). *Fix:* list them in the Directory row and add a "Suspended" state with its sign-in wording under the non-enumeration rule.
- **low** UJ-5 has no failure path (EXPERIENCE.md, Key Flows, UJ-5). *Fix:* add one, for example the typed confirmation not matching, or a disabled alias receiving mail and what the sender sees.
- **low** Activation step 5 asks for the password again (step-up) seconds after she set it, and asks only the password although 2FA was just turned on (EXPERIENCE.md, Key Flows, Activation, step 5; Component Patterns, Step-up prompt). *Fix:* state whether activation sets a fresh re-authentication time (story 11.3, `reauthenticated_at`) so no step-up appears, or say the prompt asks password then code.

## 2. Token completeness - adequate

Checked: all 114 `{path.to.token}` references in both files resolve against the DESIGN.md frontmatter; every color is a six-digit hex; every light color has a `-dark` twin except the eight avatar tokens (stated as [ASSUMPTION]); contrast was recomputed for about 50 load-bearing pairs in both themes. Text pairs pass AA (muted on bg 5.5:1, accent-text on accent-soft 7.6:1, dark muted on surface 7.2:1, all status `-text` on `-soft` 6.7:1 or more).

### Findings

- **high** Input boundaries fail WCAG 2.2 SC 1.4.11 (3:1 non-text): `{colors.field}` on `{colors.surface}` is 1.15:1, `{colors.line}` on `{colors.surface}` 1.28:1 and on `{colors.field}` 1.12:1; dark theme 1.16:1 and 1.35:1. The input, input-auth, typed confirmation field and filter bar fields rely on that fill and border alone, while the Colors section claims AA "for every pair above in both themes" and NFR-27 is a release gate (DESIGN.md, frontmatter `components.input`, Colors, Contrast targets). *Fix:* add a field-border token at 3:1 or more against surface, surface-2 and bg in both themes (around `#868c91` light and `#6b737a` dark, to be verified) and use it on every text input; keep `{colors.line}` for separators only.
- **medium** Several component values are free-text strings a resolver cannot flatten: `password-checklist.state-word` ('13px, weight 650'), `tab-bar.typography` ('13px, weight 550'), `avatar.typography` ('12px, weight 650'), `field-error.typography` ('{typography.body-sm}, weight 550'), `tab-bar-item-active.indicator`, `kbd.border`, `secret-panel.once-line`, `empty-state.icon-tile`, `status-pill-unknown.dot` (DESIGN.md, frontmatter `components`). *Fix:* add typography tokens for the tab label, avatar initials and checklist state word, and split each composite into separate keys (background, foreground, radius, size).
- **low** Most typography roles carry no `fontFamily` and several no `lineHeight` (title-*, figure, body-message, body-sm, label, label-form, pill, chip, group-label, table-compact, meta); inheritance from `{typography.body}` is implied by "System font stack only" but never stated (DESIGN.md, frontmatter `typography`). *Fix:* say once that roles without `fontFamily` use `{typography.body.fontFamily}` and give line heights for label, pill and chip.
- **low** The banner component has no color keys for its failing, warning and info variants (prose only), and the QR colors are literal hex (`#ffffff`, `#15191c`) instead of references to `{colors.surface}` and `{colors.heading}` (DESIGN.md, frontmatter `components.banner`, `components.invitation-panel`). *Fix:* add variant keys mapped to the `-soft` and `-text` tokens; reference the light tokens for the QR and keep the "both themes" note.

## 3. Component coverage - adequate

Checked: 31 rows in DESIGN.md Components against 22 rows in EXPERIENCE.md Component Patterns, plus every component named in IA, State Patterns and Key Flows. MVP-A console, portal and auth components are covered on both sides with real rules.

### Findings

- **high** The Webmail components UJ-6 runs through have neither a visual nor a behavioral spec: Compose (full compose, From picker, attachments, schedule picker, send and undo), Mailbox list (role Mailboxes, counts, Starred view, quota, phone drawer), search field with operators (the invalid-query inline error of UJ-6 failure), bulk toolbar with range count, Conversation view header and reply actions, shortcut help dialog. Only tokens (`compose-button`, `search-field`, `mailbox-column`) and IA lines exist, while stories 18.2, 18.7 to 18.9 list this contract as a prerequisite (EXPERIENCE.md, IA Webmail; DESIGN.md, Components). *Fix:* add a row for each to both tables, or mark the Webmail component set as deferred to a later UX pass and say so in Foundation.
- **medium** The Needs-attention card catalog has no entry for the first card of the canonical Overview mock: "DNS check failing / example.net has no DKIM record", shown failing at MVP-A. The catalog only has "DNS record missing or drifted (FR-5, MVP-A+) Warning". With spines winning, a developer either drops the mock's main example or levels it differently (EXPERIENCE.md, Needs-attention card sources; mockups/key-console-overview.html, frame 1). *Fix:* add an MVP-A card for a required record failing the on-demand check (failing level) and keep daily drift as the MVP-A+ warning, or redraw the mock.
- **medium** The Drawer has a visual row but no behavioral row: where focus goes on open, Escape and Close returning focus to the row, whether the list behind stays operable, whether the drawer has its own URL; the unsaved-changes guard sits inside the Data table row. Auth card, Progress track, Avatar, Typed confirmation field and Brand mark also lack behavioral rows, their rules being scattered across IA, State Patterns and the Dialog row (EXPERIENCE.md, Component Patterns). *Fix:* add a Drawer row; add short rows or explicit "behavior in ..." pointers for the others.
- **medium** The setup page has no step component: step indicator, whether earlier steps can be revisited or edited, what persists when resuming at the first incomplete step (EXPERIENCE.md, IA Setup page; DESIGN.md, Layout "Setup page"). *Fix:* add a Setup step row to both tables.

## 4. State coverage - adequate

Checked every IA surface for loading, empty, focus, field and page error, partial failure, offline, expired session, step-up, permission and pending states. The general table is strong (Loading, Empty, Unknown, Offline, Expired session, Upgrade, Audit log integrity, three link-expiry variants, Unsubscribe outcomes).

### Findings

- **medium** Sign-in states are missing: rate-limited or slowed sign-in (FR-20), signing in with a recovery code instead of TOTP (stories 11.3, 11.7), a suspended account (FR-10), and a User who lost the 2FA device (route to an Administrator reset) (EXPERIENCE.md, State Patterns; Security-sensitive UI, Non-enumeration). *Fix:* add rows with the wording, keeping the non-enumerating message.
- **medium** Setup failure states are missing for the Recovery bundle proof (wrong, corrupted or older bundle), certificate issuance failing in the Progress step, and the DNS provider apply failing (MVP-A+) (EXPERIENCE.md, IA Setup page steps 5 and 7; Directory row). *Fix:* add a state row per failure with cause, next step and whether setup can continue.
- **medium** Webmail compose states are missing: draft save failure, attachment too large or upload failed, send refused (over quota, submission suspended under FR-39, From not a Send-as address), compose while offline (EXPERIENCE.md, State Patterns; IA Webmail Compose). *Fix:* add rows; the Offline row only says actions are disabled.
- **low** Smaller gaps: the interim Shadow labeling link used or expired; whether the dismissed 2FA prompt on portal Home returns; the Spam metric before a first full ISO week (unknown or empty) (EXPERIENCE.md, IA Other surfaces, Account portal Home and Spam). *Fix:* one line each.

## 5. Visual reference coverage - adequate

Files: `mockups/` holds five files, all linked inline at the relevant sections of both spines with what each illustrates; the spines-win rule is stated at the top of each file; the mocks that predate the Signaculum and the accepted IA are flagged. `imports/` and `wireframes/` are empty or absent. `brand/` holds four files.

### Findings

- **medium** `brand/brand.html` is referenced nowhere, and `brand/logo-tabellarius-mark-small.svg`, retired by the memlog ("the full Signaculum mark is used at every size"), still sits in `brand/` unreferenced, where a consumer looking for a small cut will find it (brand/; DESIGN.md, Brand & Style). *Fix:* remove the retired file or move it to `.working/logos/`; link `brand.html` from the Mark paragraph as the size sheet.
- **low** DESIGN.md sends readers to `.working/logos/` for exploration rounds, a scratch folder, although the memlog records that `.working` links were replaced (DESIGN.md, Brand & Style, Mark). *Fix:* drop the pointer; the memlog already records the rounds.

## 6. Bloat and overspecification - adequate

Checked for restated sources, pixel literals where tokens exist, prose where tables fit, and sections no consumer reads. DESIGN.md prose carries an appropriate editorial voice and stays tied to decisions.

### Findings

- **medium** Many EXPERIENCE.md table cells hold paragraph-length rule sets that are hard to source-extract: Dialog and destructive confirmation, Invitation link panel, Password field, Connect-a-device guide, and the IA Directory, Spam, Server, Security and Settings rows. Several restate PRD and epic detail verbatim (SM-3 numbers, audit log properties, notification channel rules, Administrator access listing) (EXPERIENCE.md, IA Admin console; Component Patterns). *Fix:* split the longest cells into sub-bullets or per-component subsections and cite the FR or story instead of restating it where the UI adds nothing.
- **low** Provenance narrative inside the contract: the "Needs closed by this IA" table, "[ASSUMPTION per memlog]", "memlog also allows an ellipsis", "by the owner's choice", "accepted with the mock" (EXPERIENCE.md, IA; Component Patterns, Copyable value; DESIGN.md, Brand & Style, Layout). *Fix:* keep the decision, leave the provenance in the memlog; keep the [ASSUMPTION] tags.
- **low** The auth card layout is restated three times with literal 420 px and 16 px values (DESIGN.md Layout, EXPERIENCE.md IA entry pages, EXPERIENCE.md Responsive), and component paddings use pixel literals where spacing tokens exist (`8px 16px`, `5px 12px`, `11px 12px`, `22px 24px`, `24px 20px`) (DESIGN.md frontmatter `components`). *Fix:* keep the auth card in DESIGN.md Layout and point to it; map paddings to `{spacing.*}`.

## 7. Inheritance discipline - thin

Checked: `sources` in EXPERIENCE.md resolve from the project root (PRD, architecture spine, epics, `../Lorica/lorica-dashboard/frontend`); UJ titles against PRD 2.3; glossary terms against PRD section 3; component names across both files and the token keys; EXPERIENCE.md token references; FR, AD and story citations (AD-16, AD-24, AD-25, AD-31 and all 31 cited story numbers exist).

### Findings

- **high** Three memlog changes to the sources are applied without being flagged as intended changes, so a consumer reading the PRD or epics alongside the spines meets silent conflicts: (a) the invitation and activation link replaces the Administrator-set password and password reset of FR-10, while stories 2.5, 3.1 and 11.11 still say the Administrator "resets its password" (the memlog itself says "PRD and epics to update"); (b) the NIST SP 800-63B rev 4 rules are cited as "(FR-17)" although FR-17 covers hash storage only, so the rules read as inherited when they are an addition; (c) the portal and Webmail are "designed for phones from 360 px", extending NFR-28 (Webmail "designed for desktop and stays usable on a phone") and adding the portal. Only the calm-contemporary departure from PRD section 7 and the story 14.3 status color are flagged (EXPERIENCE.md, Foundation Form factors, Component Patterns Invitation link panel and Password field; DESIGN.md, Brand & Style). *Fix:* add one "Intended changes from sources" list in EXPERIENCE.md Foundation naming each FR, NFR and story, the memlog decision, and that the PRD and epics updates are pending; change "(FR-17)" to "(extends FR-17)".
- **medium** Component names drift between the two files and the token keys: Bottom tab bar and Top navigation versus Portal navigation; Field error versus Form validation; "Data table, compact" versus Data table; Keys versus `kbd`; Brand mark versus `brand-lockup`; Conversation row and Verdict chip (two rows) versus one combined row; Invitation link panel versus `invitation-panel`; Connect-a-device guide versus `device-guide`; CLI-equivalent hint versus `cli-hint`; Sandboxed message frame versus `message-frame`. *Fix:* one name per component used in both tables, with the token key derived from it.
- **low** UJ titles are not verbatim: UJ-1 drops "Tabellarius" ("Romain installs on a fresh VPS"), UJ-3 says "reads mail" for "reads his mail" (EXPERIENCE.md, Key Flows). *Fix:* copy the PRD titles.
- **low** DESIGN.md cites story 18.14 for the CI contrast test; for the console, portal and setup page it is story 16.9 (18.14 covers Webmail themes). EXPERIENCE.md also repeats DESIGN values as literals (44 px, 760 px, 420 px, 3 px ring with 2 px offset) instead of naming the tokens (DESIGN.md, Colors, Contrast targets; EXPERIENCE.md, Component Patterns, Responsive, Interaction Primitives). *Fix:* cite 16.9 and 18.14; reference `{spacing.target-touch}`, `{spacing.portal-content-max}`, `{spacing.auth-card-max}`, `{components.focus-ring}`.
- **low** "Administrator password reset" in the Invitation link panel uses reads as resetting an Administrator's password, which no source provides through a link (EXPERIENCE.md, Component Patterns, Invitation link panel). *Fix:* "password reset of a Mailbox account by an Administrator".

## 8. Shape fit - strong

Checked: DESIGN.md sections are in canonical order (Brand & Style, Colors, Typography, Layout & Spacing, Elevation & Depth, Shapes, Components, Do's and Don'ts). EXPERIENCE.md has every required default (Foundation, Information Architecture, Voice and Tone, Component Patterns, State Patterns, Interaction Primitives, Accessibility Floor, Key Flows); Responsive & Platform is present as required by four surfaces and breakpoints; Inspiration & Anti-patterns is present as required by Lorica and Gmail references; the invented Security-sensitive UI section earns its place for a mail server.

### Findings

- **low** Icon rules (stroke, sizes, no icon package) sit under Shapes (DESIGN.md, Shapes, last paragraph). *Fix:* move them to Components or Brand & Style.

## Mechanical notes

- No em dash and no emoji in either spine.
- No Mermaid diagrams to check.
- DESIGN.md frontmatter: `name`, `description`, `colors`, `typography`, `rounded`, `spacing`, `components` present; extra `status`, `created`, `updated`, `author` keys are harmless. No `sources` key, consistent with the examples.
- EXPERIENCE.md frontmatter: `title`, `status`, `created`, `updated`, `author`, `sources` present; all four sources resolve from the project root.
- All 114 token references resolve. Unreferenced but defined: most `components.*` keys (prose cites them by name, not by `{components.x}` path) and spacing `2` to `7`; not defects.
- Computed ratios differ slightly from stated ones where checked (star 3.99:1 on surface, 3.62:1 on bg, stated 3.4:1); both pass 3:1.
- Status-color change against story 14.3 (orange unknown) is flagged in DESIGN.md; story 14.3 itself still says orange unknown and needs the same update as FR-10.
- Placeholder identities (Romain, Claire, Inès, example.org, example.net) are used consistently.
