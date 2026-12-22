---
title: Accessibility review of the Tabellarius UX spines
reviewed: DESIGN.md, EXPERIENCE.md, .memlog.md, mockups/ (five files)
target: WCAG 2.2 AA (NFR-27), EN 301 549 relevance for EU public use
date: '2026-12-06'
author: 'Romain G.'
---

# Accessibility review: Tabellarius UX spines

## Verdict

**Not yet ready to build against WCAG 2.2 AA. Fix the high findings in the spines before stories are written.**

The base is good. Every text pair DESIGN.md defines passes AA in both themes, most of them by a wide margin. Status is never shown by color alone. Validation on submit with focus moved, destructive dialogs with Cancel focus, a skip link, `aria-current`, the password Show toggle, the copyable value pattern and switchable single-key shortcuts are all specified, and mostly at a level above typical product specs.

The gaps are structural, not cosmetic. Input boundaries fail 1.4.11 in both themes. The console has no reflow below 768 px, so it fails 1.4.10 at 400 percent zoom. Nothing stops the fixed tab bar, the FAB, the toasts or the tablet drawer from hiding focus (2.4.11). The 15-minute Administrator idle timeout has no warning (2.2.1). The 3.3.8 authentication rules are not written down. Neither the console tables nor the Webmail Conversation list has keyboard and screen-reader semantics. SPA route changes and live-updating content have no focus or announcement policy. An implementer would have to invent each of these, and the usual invention fails AA.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 9 |
| Medium | 14 |
| Low | 12 |

Severity is by user impact. Critical means a core journey is blocked for a whole group of users with no workaround. High means an AA failure or a near-certain AA failure in a core flow. Medium means an AA failure in a secondary place, or a gap likely to be implemented wrongly. Low means polish, documentation accuracy or AAA-adjacent.

## 1. Contrast results

Computed with the WCAG 2.x relative luminance formula from the hex values in DESIGN.md front matter (script kept outside the repository). The threshold is 4.5:1 for text and 3:1 for UI components and graphical objects.

### Text pairs (all pass)

| Pair | Light | Dark |
|---|---|---|
| text on bg / surface / surface-2 / field | 12.24 / 13.49 / 12.79 / 11.77 | 14.04 / 12.73 / 11.89 / 10.99 |
| heading on bg / surface / field | 16.05 / 17.68 / 15.44 | 17.03 / 15.44 / 13.33 |
| muted on bg / surface / surface-2 / field | 5.53 / 6.10 / 5.78 / 5.32 | 7.94 / 7.20 / 6.72 / 6.21 |
| muted on accent-soft (snippet in selected row) | 5.23 | 5.81 |
| accent (links) on surface / bg / field | 6.02 / 5.46 / 5.25 | 8.38 / 9.24 / 7.23 |
| accent-text on surface / accent-soft | 8.89 / 7.62 | 10.85 / 8.76 |
| on-accent on accent / accent-hover | 6.02 / 8.16 | 9.24 / 11.97 |
| on-fill on failing-fill | 6.54 | 6.54 |
| passing-text on passing-soft | 6.78 | 9.07 |
| warning-text on warning-soft | 6.70 | 8.99 |
| failing-text on failing-soft | 6.71 | 8.25 |
| unknown-text on unknown-soft | 5.32 | 6.21 |
| failing-text on surface (field error) | 7.83 | 8.95 |
| passing-text / failing-text on surface-2 (checklist) | 7.37 / 7.43 | 10.03 / 8.36 |
| toast: bg on heading | 16.05 | 17.03 |
| toast Undo: opposite accent on heading | 8.85 | 5.55 |
| avatar text on avatar bg (four pairs, same in both themes) | 7.17, 7.31, 6.94, 8.23 | same |
| QR `#15191c` on `#ffffff` | 17.68 | 17.68 |

### UI components and states

| Pair | Light | Dark | Result |
|---|---|---|---|
| Focus ring (accent) on bg / surface / surface-2 / field | 5.46 / 6.02 / 5.71 / 5.25 | 9.24 / 8.38 / 7.82 / 7.23 | Pass |
| Focus ring on accent-soft (selected row, active nav) | 5.16 | 6.76 | Pass |
| Focus ring on failing-soft / warning-soft (inside cards, banners) | 5.15 / 5.38 | 7.73 / 7.12 | Pass |
| **Focus ring on toast** (accent on heading) | **2.94** | **1.84** | **Fail** |
| **Input border** line on surface | **1.28** | **1.35** | **Fail** |
| **Input border** line on bg / surface-2 | **1.16 / 1.21** | **1.49 / 1.26** | **Fail** |
| **Input fill** field on surface / bg | **1.15 / 1.04** | **1.16 / 1.28** | **Fail** |
| **Search field** surface on bg (border line) | **1.10** (border 1.16) | **1.10** (border 1.49) | **Fail** |
| Invalid input border failing-text on surface | 7.83 | 8.95 | Pass |
| **Selected state** accent-soft vs surface / bg | **1.17 / 1.06** | **1.24 / 1.37** | **Fail when tint is the only cue** |
| **Inline link** accent vs surrounding text | **2.24** | **1.52** | **Fail 1.4.1 without underline** |
| Progress fill accent / warning / failing on field track | 5.25 / 3.02 / 4.54 | 7.23 / 7.83 / 6.00 | Pass (warning at the edge) |
| Card top rule warning / failing on surface | 3.46 / 5.20 | 9.07 / 6.95 | Pass (redundant with pill anyway) |
| Star on surface / accent-soft | 3.99 / 3.42 | 9.07 / 7.32 | Pass |
| passing on surface (icons) | 4.29 | 9.14 | Pass |
| Disabled primary (50 percent opacity) on surface | 2.23 | 3.26 | Exempt (1.4.3 and 1.4.11 exclude inactive components) |
| Disabled secondary text (50 percent) on surface | 2.93 | 4.20 | Exempt |
| Dialog surface vs 45 percent backdrop | 2.90 | 1.02 | No SC; see L3 |

Placeholder text has no token. The mocks draw it in `{colors.muted}`, which gives 5.32:1 on field and passes; see M4.

## 2. Findings

### High

**H1. Input boundaries fail 1.4.11 in both themes.**
Location: DESIGN.md `components.input` (`background: field`, `border: 1px solid line`), `input-auth`, `search-field`, `filter-bar.field`, `typed-confirmation-field`; mocks `.in`, `.search`, `.psearch`.
A text field is found by its outline or fill. Both sit near 1.1 to 1.3:1 against the card in light and dark. Low-vision users on phone auth cards and in console filter bars cannot tell where to tap or type. The label above the field does not show the hit area.
Fix: add a `field-border` token, for example light `#80878d` (3.64 on surface, 3.30 on bg, 3.18 on field) and dark `#737b82` (3.89 on surface-dark, 4.29 on bg-dark, 3.36 on field-dark). Use it for every text input, select, search field, checkbox and radio boundary. Keep `line` for decorative separators. Add these pairs to the CI contrast test (story 18.14).

**H2. Reflow to 320 CSS px (1.4.10) is not designed for any surface, and the console has no small-width layout.**
Location: EXPERIENCE.md Responsive & Platform ("360 to 767 px ... Console and setup: Not designed; usable read-only scrolling"); Foundation, Form factors ("from 360 px"); DESIGN.md Layout (sidebar 248 px, drawer 480 px).
At 400 percent zoom on a 1280 px desktop the viewport is 320 CSS px wide. A low-vision Operator gets a console that needs two-dimensional scrolling and is explicitly read-only, so every key Admin task fails 1.4.10 (setup, run a backup, read a Delivery record). The portal and Webmail floor of 360 px also misses 320 by 40 px. At a 256 px tall viewport (1.4.10 vertical case, a zoomed landscape phone), the fixed 56 px tab bar plus header leave little room for content.
Fix: make 320 px the designed floor for portal, Webmail, auth cards and setup. Give the console and setup page a single-column layout below 768 px: sidebar behind a menu button, cards stacked, the drawer as a full-screen view with Back, and tables allowed to scroll sideways inside their own container (the 1.4.10 exception covers data tables). Below about 400 px of viewport height, the portal tab bar should scroll with the page or shrink to icons with visible labels kept in the More list.

**H3. Focus can be hidden by fixed and overlaying UI (2.4.11).**
Location: DESIGN.md `tab-bar` and Layout ("fixed to the bottom edge while the page scrolls"); mock key-webmail-desktop `.pfab` (fixed New message button, bottom 16 px) and `.ptoast` (bottom 80 px), `.toast` (desktop, over the Mailbox list); EXPERIENCE.md Responsive (tablet console with the 480 px drawer and icon sidebar); no statement about sticky headers anywhere.
When a keyboard or switch user tabs forward on a phone-width layout, which is what any desktop at 200 to 400 percent zoom shows, the browser scrolls the focused control to the bottom edge, under the tab bar or the FAB. On the tablet console, a 480 px drawer over a list hides row controls that remain in the tab order.
Fix: state the rule in EXPERIENCE.md Interaction Primitives. Every fixed or sticky element reserves its height through `scroll-padding-top` and `scroll-padding-bottom` on the scroll container (tab bar height plus safe-area inset plus FAB clearance). Toasts never cover the focused element: place them above the FAB and tab bar, and move them when focus would sit under them. When a drawer overlays content, which is any width where list and drawer do not fit side by side, the content under it is `inert`. Decide whether the Webmail top bar and console page headers are sticky, and apply the same padding rule if they are.

**H4. The Administrator idle timeout has no warning or extension (2.2.1), and the expiry loses form input.**
Location: EXPERIENCE.md State Patterns, Expired session ("Administrator 15 min idle, 8 h absolute ... Polling never renews a session; only user actions do"; "after sign-in the same page reopens [ASSUMPTION]").
A screen-reader or switch user who spends more than 15 minutes on a long settings form, a Cutover checklist or the audit log gets signed out without notice. If typing does not count as a "user action", the next submit fails and the input is gone. 2.2.1 requires a warning with at least 20 seconds to extend. The security exception does not cover session timeouts.
Fix: two minutes before the idle limit, show a dialog "Your session ends in 2 minutes" with "Stay signed in" (focus on it, assertive announcement). Count key presses and pointer input in the page as activity for the idle timer (report it to the server with a throttled call). The 8 h absolute limit gets the same warning. Keep unsent form state in memory, never in storage for secret fields, and restore it after re-authentication. Turn the "same page reopens" assumption into a rule. The User limits (7 and 30 days) are above 20 h and need nothing.

**H5. Accessible authentication (3.3.8) and input purpose (1.3.5) are unspecified for sign-in, step-up, 2FA codes, recovery codes and the setup token.**
Location: EXPERIENCE.md Component Patterns (Step-up prompt, TOTP enrollment, Password field covers only new passwords), Setup step 1 Token, Key Flows UJ-6 step 1; DESIGN.md Step-up prompt †.
With a 15-character minimum, sign-in depends on password managers and paste. A common implementation splits the TOTP code into six one-digit boxes, blocks paste on the code or password field, or adds a CAPTCHA on rate limiting. Each one locks out users with cognitive, memory or motor disabilities.
Fix: add a "Sign-in fields" row to Component Patterns. Paste is never blocked on any authentication field. Sign-in uses `autocomplete="username"` and `"current-password"` and has a Show toggle. The code field is one input with `inputmode="numeric"` and `autocomplete="one-time-code"`, accepts pasted codes with spaces, and does not auto-submit on the sixth digit without the user's action. A recovery code field accepts paste and ignores case, spaces and hyphens. The setup token field accepts paste. There is no CAPTCHA or puzzle anywhere: rate limiting and lockout messages only, which already fits FR-20. The TOTP manual key in the secret panel has Copy, which is already in the pattern; keep it. External address fields use `autocomplete="email"`.

**H6. Live and polled content can remove or move focus, and the announcement policy is too coarse.**
Location: EXPERIENCE.md Needs-attention card ("A card disappears only when the next check passes"; actions "re-run the check in place"), Interaction Primitives Live updates (console polling, Masked aliases live, JMAP push), Connect-a-device guide ("the page updates on its own"); mock key-console-overview line 215 (`role="alert"` on a static needs-attention card).
The Operator presses "Run DNS check" inside a card, the check passes, and the card and the focused button vanish. Focus falls to `<body>` and a screen-reader user is lost. Polling or JMAP push that inserts rows above the focus shifts the list under a keyboard user. `role="alert"` on a card announces it on every page load and possibly on every poll.
Fix: add a "Dynamic updates" rule to Interaction Primitives. (a) When the focused element is removed, move focus to a stable target, the next card or the section heading, and announce the result politely ("example.net DKIM check passing. 1 item needs attention."). (b) Polling never inserts, removes or reorders content above the focused element without telling the user. New items appear below a polite "2 new" notice, or are announced once. (c) One polite status region per page summarizes changes. Assertive is reserved for blocking banners, save errors and session warnings. Needs-attention cards are not live regions. (d) The "First used just now" change in the device guide is announced politely. (e) 2.2.2: console auto-refresh pauses while focus is inside a table or form [recommended], or offers "Pause live updates".

**H7. Console data tables have no keyboard and screen-reader semantics.**
Location: EXPERIENCE.md Data table ("Row opens a drawer ... the open row stays marked selected"), Filter bar; DESIGN.md Data table, compact; mock key-console-overview lines 302 to 308 (clickable `tr` with no link or button, `aria-selected="true"` on a `tr` in a plain table, which is invalid outside grid or treegrid).
UJ-4 (find why a mail did not arrive) is a key flow, and NFR-27 requires the console to meet AA. As specified, a row opens on click only, the open row is shown by a 1.17:1 tint, sorting is not described, and row actions carry generic names such as "Remove".
Fix: add a "Data table semantics" block. Use a native `table` with `th scope="col"` and a `caption` or `aria-labelledby` to the page heading. The first meaningful cell holds a real link or button that opens the drawer, and the whole-row click is a pointer convenience only. The open row carries `aria-current="true"` (not `aria-selected`) plus a non-color marker: a 3 px `{colors.accent}` left bar (5.16:1 on accent-soft) or a "Open" icon with text. Sortable headers contain a button, and the `th` carries `aria-sort`. Row action names include the object ("Remove alice.martin@example.net from the Suppression list"). The result count is a polite status, as in the mock. Paging moves focus to the table caption. Bulk selection uses real checkboxes with a header "Select all on this page" checkbox.

**H8. The Webmail Conversation list has no accessibility model.**
Location: EXPERIENCE.md Webmail IA ("Virtualized list, bulk toolbar, range count"), Conversation row and verdict chip, Shortcuts (`j`/`k`, `x`, `o`); DESIGN.md `conversation-row-selected` (tint only, 1.17:1 light, 1.24:1 dark); mock key-webmail-desktop (rows are `div`s with no role or name).
UJ-6 is the Webmail's core journey. A virtualized list breaks screen-reader browse mode and browser find unless it is designed for that. Unread is conveyed by weight and an accent dot, the bulk-selected state has no visual at all, and the row's spoken name is undefined.
Fix: pick one model and write it down. Recommended: a `role="grid"`-free list of rows, each row a single link or button with a composed accessible name ("Unread. Alice Martin, me, 3 messages. October invoices for the Durand file. 08:20. 1 attachment. Starred."), plus a separate checkbox per row for bulk selection. Keep `j`/`k` as roving focus over rows. Set `aria-setsize` and `aria-posinset` on rendered rows so virtualization keeps position. The range count ("1 to 50 of 1,204") is text. The verdict chip and star are their own buttons (star with `aria-pressed`). Show selected and bulk-selected states with a visible check and the left accent bar, not by tint alone. New mail from JMAP push follows H6.

**H9. SPA route changes have no title, focus or announcement rule.**
Location: EXPERIENCE.md Interaction Primitives Focus (skip link and `aria-current` only); Foundation UI system (Svelte 5 SPAs, AD-25); Language row (account language can change in session).
In three SPAs, choosing a nav item changes the view without a page load. A screen-reader user hears nothing and focus stays on the old link or drops to `<body>`. 2.4.2 also needs a unique `<title>` per view.
Fix: add to Interaction Primitives. Every route sets `document.title` as "Page - Section - Tabellarius" (EN and FR catalog). After navigation, focus moves to the new view's `h1` (`tabindex="-1"`). The Webmail moves focus to the Conversation heading when a Conversation opens and back to the originating row on Back. Switching language updates `<html lang>` and the title without a reload. Back and Forward restore focus to the element that triggered the navigation when it still exists.

### Medium

**M1. Inline links are not distinguishable from text (1.4.1).** Location: DESIGN.md Colors (Accent "Links"), no link component. The accent is 2.24:1 against `{colors.text}` (light) and 1.52:1 (dark), so color alone cannot mark a link in running text: fix boxes, "Write to", "Back", device guide steps, verdict details. Fix: links in running text are underlined (1px, `text-underline-offset: 2px`). Navigation lists and buttons that are clearly controls are exempt. Add a Link row to DESIGN.md Components.

**M2. The focus ring fails on the toast and is clipped inside scroll containers.** Location: DESIGN.md `focus-ring`, Toast †; mock `.list{overflow:hidden}`, `.tbl{overflow:hidden}`, copyable value `overflow-x:auto` with a focusable value line. The ring on the toast is 2.94:1 (light, accent on heading) and 1.84:1 (dark), below 3:1 (1.4.11). Outer rings with a 2 px offset are cut off by `overflow:hidden` parents, so the Undo button, the focused Conversation row and the scrollable value line lose visible focus (2.4.7). Fix: inside the toast, use the opposite theme's accent for the ring, as already done for the Undo text (8.85:1 light, 5.55:1 dark). For elements inside clipping containers, use an inset ring (`outline-offset: -3px`) or a 3 px inner `box-shadow`. Add a focus-ring row for each container type to the CI contrast test.

**M3. Selection state relies on a 1.1 to 1.4:1 tint (1.4.11).** Location: DESIGN.md `conversation-row-selected`, `nav-item-active`, Data table open row, filter chip on accent-soft. accent-soft vs surface is 1.17 (light) and 1.24 (dark). The active console nav item adds weight 600, but its text color differs from `{colors.text}` by only 1.52:1, so weight is the only non-tint cue there. Fix: give every "selected", "open" or "current" state a second, shape-based cue: a 3 px accent bar at the leading edge (5.16:1 light, 6.76:1 dark on accent-soft), a check icon, or the filled icon already used by the tab bar.

**M4. No form-control set beyond text inputs and buttons.** Location: DESIGN.md Components (no checkbox, radio, switch, select, placeholder or disabled-with-reason entries); EXPERIENCE.md Settings, Filter bar, theme override, bulk selection, "Always for this sender". Implementers will reach for native controls at 13 to 16 px, styled with `{colors.line}`, and fail 1.4.11 and 2.5.8. Fix: add components for checkbox, radio, switch (with a visible on/off word, `role="switch"` and `aria-checked`), select and the placeholder (muted, never a label substitute). Specify 3:1 boundaries (H1 token), 24 px minimum target (44 px on phone layouts), checked marks at 3:1, and forced-colors appearance (M14). Disabled controls whose reason matters (offline, typed confirmation) use `aria-disabled="true"` and stay focusable, with the reason tied by `aria-describedby`.

**M5. Undo toasts are hard to reach in time for keyboard and screen-reader users.** Location: EXPERIENCE.md Toast ("auto-dismiss after 4 s unless it carries Undo"), Undo windows ("Send: 10 s default, 5 to 30 s"), Shortcuts ("one switch turns them off"). A user with single-key shortcuts off, or a screen-reader user who hears "Message sent" with focus elsewhere, has no documented way to reach Undo within 10 s. 30 s is only three times the default, short of 2.2.1's tenfold extension, although the send itself is what the user asked for. Fix: the timer pauses while the pointer is over the toast or focus is inside it. Undo is reachable through a modified shortcut that works even when single-key shortcuts are off (for example Ctrl+Z, or a documented landmark "Notifications" reachable by F6). The announcement includes the shortcut ("Message sent. Undo with Control Z."). Offer a "longer undo window" choice in settings, up to 60 s or more. Toasts without Undo stay at least 6 s and pause on hover and focus.

**M6. The password checklist live region will be noisy.** Location: EXPERIENCE.md Password field ("A live checklist ... polite live region, tied to the field by aria-describedby"); mock key-activation-phone line 174 (`ul aria-live="polite"`). Every keystroke can re-announce the whole list, and `aria-describedby` reads it again on focus. Screen-reader users get a flood of speech while typing a 15-character password. Fix: keep `aria-describedby` for the hint only. Drive a separate visually hidden polite status that speaks only state changes, debounced about 1 s after typing stops ("Length met. Not a common password: met."). Do not make the visible list itself live.

**M7. Drawer focus management is unspecified.** Location: DESIGN.md Drawer; EXPERIENCE.md Data table ("Row opens a drawer beside the list"), Webmail on phones ("Mailbox list as a drawer"), Portal navigation (More as a page, which is fine). Fix: console record drawer, when side by side with the list: non-modal `role="region"` with a heading. Opening moves focus to the drawer heading. Escape and Close return focus to the row's open control. F6 or the skip link moves between list and drawer. When it overlays (tablet, small widths): modal dialog behavior, `inert` behind, focus trap. Webmail phone Mailbox drawer: modal, focus on the current Mailbox, Escape closes, focus returns to the menu button, and the menu button carries `aria-expanded`.

**M8. Hover-only labels and tooltips (1.4.13), and no general rule for icon-only controls.** Location: DESIGN.md Layout, Console (tablet) ("Sidebar collapses to icons with labels on hover and focus"); EXPERIENCE.md Status pill ("a tooltip or detail link gives the reason"); mock key-webmail-desktop (account avatar as a `span` with `aria-label`, phone Delete and Mailboxes icon buttons). Tablet users have no hover, so the icon sidebar loses its labels exactly where it is used. Tooltips need to be dismissible with Escape, hoverable and persistent. Fix: on tablets, keep labels visible under the icons (as the portal tab bar does) or offer a labeled expand toggle. Give status reasons through a disclosure button or the detail link, not a tooltip. Add a rule: every icon-only control is a real `button` or `a` with an accessible name from the catalog that starts with any visible text (2.5.3), and shows a visible tooltip on hover and focus that meets 1.4.13.

**M9. Dragging alternatives (2.5.7) are only covered for reordering.** Location: EXPERIENCE.md Interaction Primitives, Pointer (Move up and Move down for Mailboxes and rules only); Compose (attachments); Setup step 5 (bundle upload); Rules (Sieve upload). Gmail-familiar behaviors invite drag: dropping attachments into Compose, dragging Conversations onto a Mailbox, resizing the reading pane, drop zones for uploads. Fix: state that every drag has a single-pointer alternative. "Attach files" button with a file picker. "Move to" menu, which is also the `v` shortcut in Gmail's set. Reading-pane width as a setting or keyboard-operable splitter (`role="separator"` with arrow keys). Every drop zone is also a button that opens the file picker.

**M10. Target sizes are not specified for small desktop controls (2.5.8).** Location: DESIGN.md Layout ("at least target-min everywhere") without per-component values for the star toggle, row checkboxes, sortable header buttons, filter chip remove (24 px in the mock, at the limit), the toast Undo (32 px), inline copy icons in compact rows (6 px row padding). Fix: list the minimum hit area per small control in DESIGN.md Components (24 by 24 px including padding, or 24 px spacing circles that do not overlap) and test it in the per-view automated check (story 16.9).

**M11. Redundant entry (3.3.7) in setup and around re-authentication.** Location: EXPERIENCE.md Setup step 3 (notification address) and step 7 (external address for the test message); Step-up prompt ("the original action resumes without re-entering the form [ASSUMPTION]"); Expired session (H4). Fix: prefill the test message address with the notification address given in step 3, editable. Make the step-up resume a rule, not an assumption. Restore form input after an expired session (H4). The "Type the password again" field is covered by the security exception, so keep it. The typed confirmation is covered by the essential exception.

**M12. Text spacing (1.4.12) and French string length are untested in fixed-size components.** Location: DESIGN.md `tab-bar` (five tabs in 360 px, about 72 px each, 13 px label), `tab-bar-item-active` (fixed 56 by 30 px indicator), Auth card ("For address" line "truncates with an ellipsis"), chips and pills (`white-space: nowrap`), copyable value. French labels such as "Indésirables" or "Paramètres", plus 0.12em letter spacing and 0.16em word spacing, will overflow or clip the tab labels. The truncated address on the auth card has no other visible source. Fix: allow tab labels to wrap to two lines (min height grows), and set the FR catalog limit for tab labels (about 10 characters at 320 px). Do not truncate the "For address" line: let it wrap at `@` and dots, or put the full value in a copyable value. Test every view with the text-spacing bookmarklet in FR at 320 px.

**M13. The sandboxed message frame is not specified for assistive technology or dark theme.** Location: EXPERIENCE.md Sandboxed message frame; DESIGN.md Sandboxed message frame. Fix: the `iframe` has a `title` ("Message from Prize Desk") and is reachable and scrollable by keyboard. Its document sets `lang` from the part's `Content-Language` when present, and inherits the account language otherwise. Links that open a new tab say so in the frame's surrounding text or by an added visually hidden "(opens in a new tab)" if the sanitizer can rewrite them. In dark theme, plain-text bodies use theme colors. HTML bodies keep a light canvas by default with an "Show in dark" toggle [recommended], because sender-chosen colors on a forced dark canvas often drop below 4.5:1. Remote-image and verdict banners are announced once as a polite region when the Conversation opens.

**M14. Forced colors and contrast preferences are not covered (EN 301 549 clause 11.7, WCAG 1.4.11 in Windows contrast themes).** Location: DESIGN.md (no `forced-colors` or `prefers-contrast` mention); status pill dots, tab-bar active pill, progress fill, selected tint, unread dot are all background-color paints that disappear in Windows contrast themes. Fix: add a short "Forced colors" section. Status dots and the unread dot become `CanvasText` borders or SVG with `forced-color-adjust` handled. The progress fill uses `Highlight`. Selected rows use a `Highlight` bar. Focus rings use `outline` (already true, keep it). Under `prefers-contrast: more`, swap `line` for the H1 `field-border` token on cards and separators.

### Low

**L1. Some ratios quoted in DESIGN.md are slightly off.** Location: DESIGN.md Colors table and Dark theme paragraph. Text on bg is 12.24:1, not 12.6. On-fill is 6.54, which rounds to 6.5 rather than 6.6. on-accent-dark is 9.24, not "about 10". All still pass. Fix: quote the CI-computed values, or drop the numbers and point to the CI contrast test as the source of truth.

**L2. Disabled-at-50-percent and "Saving..." states can drop focus.** Location: DESIGN.md Buttons ("Disabled: 50 percent opacity with the reason in text nearby"); EXPERIENCE.md Loading ("buttons swap to the in-progress verb"). Exempt from contrast, but a natively `disabled` button that had focus loses it in several browsers, and its reason is unreachable by Tab. Fix: use `aria-disabled="true"` for in-progress and reasoned disabled states, keep focus on the button, and announce completion through the page's polite status.

**L3. Dialog edges vanish in dark theme.** Location: DESIGN.md Elevation & Depth (dark shadows "nearly invisible"), `dialog.backdrop`. Dialog surface vs the dimmed page is 1.02:1 in dark, 2.90:1 in light. No SC fails, but low-vision users lose the modal boundary. Fix: dialogs and overlay drawers get a 1 px `field-border` (H1) outline in dark, and the dark backdrop goes darker (for example 60 percent black).

**L4. No heading hierarchy rule.** Location: EXPERIENCE.md (silent); mock key-console-overview lines 210 to 216 (`h1` Overview, then `h3` card titles before the `h2` Services). Fix: one `h1` per view. Overview sections are `h2` ("Needs attention", "Services", "Recent activity"), cards are `h3`. The drawer title is `h2`. Dialog titles are the dialog's label.

**L5. Landmarks are drawn in the mocks but not written in the spines.** Location: EXPERIENCE.md Interaction Primitives. Fix: per surface, one `header`, one `main`, each `nav` with a distinct label ("Console sections", "Account portal", "Mailboxes"), the drawer as a labeled region, and the toast container as a labeled region "Notifications". The skip link targets `main`.

**L6. No consistent help mechanism (3.2.6), and nothing for the EU Web Accessibility Directive.** Location: EXPERIENCE.md (no help, documentation or contact entry; "Write to" appears only on the expired-link page). Fix: if any help is offered, put it in the same relative place on every page of a surface: console sidebar footer, portal More list and top bar, Webmail account menu, auth card footer ("Help" and, for Users, "Contact your administrator"). For public-sector deployments, ship an editable accessibility statement page and a feedback link (Directive (EU) 2016/2102, EN 301 549 clause 12).

**L7. Language details beyond `<html lang>`.** Location: EXPERIENCE.md Accessibility Floor ("lang set from the account language"), Foundation Language. Fix: in the language picker, each option is written in its own language with its own `lang` ("Français" with `lang="fr"`). Mixed-language strings (a French UI quoting an English receiver's answer such as "421 4.7.28 ...") wrap the quoted part in `lang="en"` when known. Server-generated mails set `Content-Language`.

**L8. Counts and toggles need full names.** Location: mock key-webmail-desktop (Inbox "3" badge, `.n`), EXPERIENCE.md Conversation row (star toggles in place). "Inbox 3" is ambiguous when spoken. Fix: badge text exposed as "Inbox, 3 unread". The star toggle uses `aria-pressed` with the name "Star". The quota meter keeps `aria-valuetext`, as in the portal mock.

**L9. QR codes need a text alternative.** Location: DESIGN.md Invitation link panel †, EXPERIENCE.md TOTP enrollment. Fix: `role="img"` with an accessible name such as "QR code of the invitation link shown above" or "QR code for your authenticator app; the manual key is below". The link and the key stay as copyable text, which is already specified.

**L10. Reduced motion is stated but not scoped.** Location: EXPERIENCE.md Accessibility Floor ("prefers-reduced-motion removes transitions"). Fix: list what moves (drawer slide, toast entry, spinner, smooth scrolling for `j`/`k`, card removal) and what replaces it (instant show, static spinner with the loading text already specified).

**L11. The typed confirmation field should not block paste and should name the expected text.** Location: EXPERIENCE.md Dialog and destructive confirmation. 3.3.8 does not apply (it is not authentication), but blocking paste or hiding the expected string harms users with dyslexia. Fix: the label quotes the exact text to type ("Type example.net to confirm"), paste is allowed, the match ignores leading and trailing spaces and is case-insensitive for domains and addresses, and the button state change is announced.

**L12. Type sizes are set in px.** Location: DESIGN.md typography (all tokens in px; `kbd` 11.5 px, `chip` and `mono` 12.5 px). Browser zoom works, but users who raise the browser's default font size (a common low-vision setting, EN 301 549 clause 11.7 user preferences) see no change. Fix: express type tokens in rem in the implementation (15 px = 0.9375rem) and keep px only as the design reference. Consider 13 px as the floor for `mono` in console tables.

## 3. What an implementer would otherwise have to invent

These spine gaps are covered by the findings above and gathered here for the spine update:

1. A `field-border` token and its use (H1).
2. A sub-768 px console layout and the 320 px floor everywhere (H2).
3. A scroll-padding and overlay rule for every fixed or sticky element (H3).
4. Session warning, activity definition and form restore (H4).
5. A sign-in fields pattern with autocomplete, paste and code-entry rules (H5).
6. A dynamic-update policy: focus on removal, insertion above focus, one status region, assertive scope (H6).
7. Table semantics and the Conversation list model, including bulk selection visuals (H7, H8, M3).
8. SPA title and focus on route change (H9).
9. Link styling, checkbox, radio, switch, select and placeholder components (M1, M4).
10. Drawer modality per width (M7), and tooltip and icon-button rules (M8).
11. Drag alternatives beyond reordering (M9), and per-control minimum targets (M10).
12. Message frame title, language and dark handling (M13), and forced-colors fallbacks (M14).
13. Help placement and an accessibility statement for public deployments (L6).
