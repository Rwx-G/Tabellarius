---
name: Tabellarius
description: Visual identity of the Tabellarius setup page, Admin console, Account portal and Webmail. One calm-contemporary identity, light and dark, system fonts, no outside contacts.
status: final
created: '2026-12-06'
updated: '2026-12-06'
author: 'Romain G.'
colors:
  # Light theme. Dark values carry the -dark suffix. Ratios quoted in the prose are from the CI contrast test inputs (stories 16.9, 18.14).
  bg: '#f4f4f1'
  surface: '#ffffff'
  surface-2: '#f9f9f7'
  field: '#eef0ee'
  field-border: '#80878d'
  line: '#e2e4e0'
  text: '#2b2f33'
  muted: '#5c6369'
  heading: '#15191c'
  accent: '#0f6b8a'
  accent-hover: '#0b566f'
  accent-soft: '#e2f0f4'
  accent-text: '#0b5068'
  on-accent: '#ffffff'
  star: '#b86e00'
  passing: '#2f8a57'
  passing-soft: '#e5f3ea'
  passing-text: '#1b5e38'
  warning: '#c77700'
  warning-soft: '#fdf1dc'
  warning-text: '#7f4700'
  failing: '#c8372d'
  failing-soft: '#fde9e7'
  failing-text: '#9c241b'
  failing-fill: '#b3261e'
  on-fill: '#ffffff'
  unknown: '#5c6369'
  unknown-soft: '#eef0ee'
  unknown-text: '#5c6369'
  avatar-1-bg: '#dbe9f0'
  avatar-1-text: '#0b5068'
  avatar-2-bg: '#f1e4d8'
  avatar-2-text: '#6b3d14'
  avatar-3-bg: '#e3e8d8'
  avatar-3-text: '#3c5222'
  avatar-4-bg: '#e9e2f0'
  avatar-4-text: '#4d3566'
  bg-dark: '#121416'
  surface-dark: '#1b1e21'
  surface-2-dark: '#202427'
  field-dark: '#262a2e'
  field-border-dark: '#737b82'
  line-dark: '#30353a'
  text-dark: '#dde1e4'
  muted-dark: '#a3abb2'
  heading-dark: '#f4f6f7'
  accent-dark: '#6cc3df'
  accent-hover-dark: '#9fd9ec'
  accent-soft-dark: '#16323b'
  accent-text-dark: '#9fd9ec'
  on-accent-dark: '#121416'
  star-dark: '#f3b34f'
  passing-dark: '#6fd39a'
  passing-soft-dark: '#173024'
  passing-text-dark: '#8fe0b1'
  warning-dark: '#f3b34f'
  warning-soft-dark: '#35290f'
  warning-text-dark: '#f6c677'
  failing-dark: '#f28a80'
  failing-soft-dark: '#3a1c19'
  failing-text-dark: '#f7aaa2'
  failing-fill-dark: '#b3261e'
  on-fill-dark: '#ffffff'
  unknown-dark: '#a3abb2'
  unknown-soft-dark: '#262a2e'
  unknown-text-dark: '#a3abb2'
typography:
  # Roles without a fontFamily use {typography.body.fontFamily}. Sizes are the design reference in px; the implementation sets them in rem.
  display:
    fontFamily: 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
    fontSize: 28px
    fontWeight: '650'
    lineHeight: '1.2'
    letterSpacing: -0.015em
  title-conversation:
    fontSize: 22px
    fontWeight: '650'
    lineHeight: '1.3'
    letterSpacing: -0.01em
  title-empty:
    fontSize: 20px
    fontWeight: '650'
    lineHeight: '1.3'
  title-dialog:
    fontSize: 19px
    fontWeight: '650'
    lineHeight: '1.3'
  title-section:
    fontSize: 18px
    fontWeight: '650'
    lineHeight: '1.3'
  title-card:
    fontSize: 17px
    fontWeight: '650'
    lineHeight: '1.35'
  wordmark:
    # TABELLARIVS beside the mark; 18px in the auth card lockup, 17px in the portal header.
    fontFamily: 'Georgia, "Times New Roman", serif'
    fontSize: 18px
    fontWeight: '400'
    lineHeight: '1'
    letterSpacing: 0.16em
  figure:
    fontSize: 30px
    fontWeight: '650'
    lineHeight: '1.15'
    letterSpacing: -0.01em
  body:
    fontFamily: 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
    fontSize: 15px
    fontWeight: '400'
    lineHeight: '1.55'
  body-message:
    fontSize: 15px
    fontWeight: '400'
    lineHeight: '1.6'
  body-sm:
    fontSize: 14px
    fontWeight: '400'
    lineHeight: '1.5'
  label:
    fontSize: 14px
    fontWeight: '550'
    lineHeight: '1.35'
  label-form:
    # Field labels and full-width buttons on auth cards.
    fontSize: 15px
    fontWeight: '600'
    lineHeight: '1.35'
  input-touch:
    # Text typed in auth-card inputs; 16px keeps iOS from zooming on focus.
    fontSize: 16px
    fontWeight: '400'
    lineHeight: '1.4'
  field-error:
    fontSize: 14px
    fontWeight: '550'
    lineHeight: '1.5'
  meta:
    fontSize: 13px
    fontWeight: '400'
    lineHeight: '1.45'
  pill:
    fontSize: 13px
    fontWeight: '600'
    lineHeight: '1.3'
  checklist-state:
    fontSize: 13px
    fontWeight: '650'
    lineHeight: '1.3'
  tab-label:
    fontSize: 13px
    fontWeight: '550'
    lineHeight: '1.2'
  chip:
    fontSize: 12.5px
    fontWeight: '400'
    lineHeight: '1.3'
  group-label:
    fontSize: 12px
    fontWeight: '600'
    lineHeight: '1.3'
  avatar-initials:
    fontSize: 12px
    fontWeight: '650'
    lineHeight: '1'
  table-compact:
    fontSize: 13px
    fontWeight: '400'
    lineHeight: '1.4'
  mono:
    # Console tables, drawers and code blocks; 13px is the floor for mono text.
    fontFamily: 'ui-monospace, "Cascadia Code", "SF Mono", Consolas, "Liberation Mono", monospace'
    fontSize: 13px
    lineHeight: '1.45'
  mono-value:
    # Copyable values in the portal, activation and Webmail settings.
    fontFamily: 'ui-monospace, "Cascadia Code", "SF Mono", Consolas, "Liberation Mono", monospace'
    fontSize: 14px
    lineHeight: '1.45'
  mono-secret:
    # The value inside a secret panel (shown once).
    fontFamily: 'ui-monospace, "Cascadia Code", "SF Mono", Consolas, "Liberation Mono", monospace'
    fontSize: 17px
    lineHeight: '1.4'
    letterSpacing: 0.04em
  keyboard-key:
    fontFamily: 'ui-monospace, "Cascadia Code", "SF Mono", Consolas, "Liberation Mono", monospace'
    fontSize: 11.5px
    lineHeight: '1.3'
rounded:
  xs: 6px
  sm: 8px
  md: 10px
  lg: 12px
  xl: 14px
  2xl: 16px
  3xl: 20px
  full: 9999px
spacing:
  '1': 4px
  '2': 8px
  '3': 12px
  '4': 16px
  '5': 20px
  '6': 24px
  '7': 28px
  '8': 36px
  gutter: 16px
  section-gap: 24px
  page-x: 36px
  page-y: 28px
  card-x: 20px
  card-y: 18px
  sidebar-width: 248px
  mailbox-column: 232px
  conversation-column: 440px
  row-y: 12px
  table-row-y: 10px
  table-row-y-compact: 6px
  phone-margin: 16px
  reflow-min: 320px
  target-min: 24px
  target-touch: 44px
  control-auth: 48px
  auth-card-max: 420px
  portal-content-max: 760px
  tab-bar-height: 56px
  drawer-width: 480px
  selection-bar: 3px
components:
  button-primary:
    background: '{colors.accent}'
    foreground: '{colors.on-accent}'
    hover: '{colors.accent-hover}'
    radius: '{rounded.lg}'
    typography: '{typography.label}'
    padding: '{spacing.2} {spacing.4}'
    min-height: '{spacing.target-min}'
  button-secondary:
    background: '{colors.surface}'
    foreground: '{colors.text}'
    border: '1px solid {colors.field-border}'
    radius: '{rounded.lg}'
    typography: '{typography.label}'
    padding: '{spacing.2} {spacing.4}'
  button-destructive:
    background: '{colors.failing-fill}'
    foreground: '{colors.on-fill}'
    radius: '{rounded.lg}'
    padding: '{spacing.2} {spacing.4}'
  button-small:
    typography: '{typography.meta}'
    radius: '{rounded.md}'
    padding: '{spacing.1} {spacing.3}'
    min-height: '{spacing.target-min}'
    min-height-phone: '{spacing.target-touch}'
  button-auth:
    # Full-width primary and secondary buttons on auth cards.
    base: '{components.button-primary}'
    width: 100%
    min-height: '{spacing.control-auth}'
    typography: '{typography.label-form}'
  icon-button:
    size: '{spacing.target-min}'
    size-phone: '{spacing.target-touch}'
    radius: '{rounded.md}'
    icon-size: 18px
    foreground: '{colors.muted}'
  compose-button:
    background: '{colors.accent}'
    foreground: '{colors.on-accent}'
    radius: '{rounded.xl}'
    padding: '{spacing.3} {spacing.5}'
  link:
    foreground: '{colors.accent}'
    hover: '{colors.accent-hover}'
    text-decoration: underline
    underline-thickness: 1px
    underline-offset: 2px
  focus-ring:
    outline: '3px solid {colors.accent}'
    offset: 2px
    offset-inset: -3px
    outline-on-toast: '3px solid {colors.accent-dark}'
    outline-on-toast-dark: '3px solid {colors.accent}'
  input:
    background: '{colors.field}'
    border: '1px solid {colors.field-border}'
    radius: '{rounded.lg}'
    placeholder: '{colors.muted}'
    min-height: '{spacing.target-touch}'
    focus: '{components.focus-ring.outline}'
  input-auth:
    base: '{components.input}'
    height: '{spacing.control-auth}'
    typography: '{typography.input-touch}'
    label: '{typography.label-form}'
    invalid-border: '2px solid {colors.failing-text}'
  code-field:
    # One field for a TOTP code or a recovery code; never split into boxes.
    base: '{components.input-auth}'
    typography: '{typography.mono-value}'
  select:
    base: '{components.input}'
    chevron: '{colors.muted}'
  checkbox:
    size: 18px
    hit-area: '{spacing.target-min}'
    border: '2px solid {colors.field-border}'
    radius: '{rounded.xs}'
    checked-background: '{colors.accent}'
    checked-mark: '{colors.on-accent}'
  radio:
    size: 18px
    hit-area: '{spacing.target-min}'
    border: '2px solid {colors.field-border}'
    radius: '{rounded.full}'
    checked-dot: '{colors.accent}'
  switch:
    track-width: 40px
    track-height: 24px
    off-track: '{colors.field}'
    off-border: '2px solid {colors.field-border}'
    off-thumb: '{colors.muted}'
    on-track: '{colors.accent}'
    on-thumb: '{colors.on-accent}'
    state-word: '{typography.meta}'
  password-toggle:
    foreground: '{colors.accent-text}'
    typography: '{typography.label}'
    height: '{spacing.target-touch}'
    min-width: 80px
    radius: '{rounded.md}'
  password-checklist:
    background: '{colors.surface-2}'
    border: '1px solid {colors.line}'
    radius: '{rounded.lg}'
    typography: '{typography.body-sm}'
    state-word: '{typography.checklist-state}'
    met: '{colors.passing-text}'
    not-yet: '{colors.muted}'
    failed: '{colors.failing-text}'
  field-error:
    foreground: '{colors.failing-text}'
    typography: '{typography.field-error}'
    icon-size: 18px
  auth-card:
    base: '{components.card}'
    max-width: '{spacing.auth-card-max}'
    padding-phone: '{spacing.6} {spacing.5}'
    padding-wide: '{spacing.7}'
    mark: 48px
    title: '{typography.display}'
  copyable-value:
    label: '{typography.label}'
    background: '{colors.field}'
    typography: '{typography.mono-value}'
    radius: '{rounded.sm}'
    padding: '{spacing.3}'
    min-height: '{spacing.target-touch}'
    white-space: nowrap
    overflow-x: auto
  search-field:
    background: '{colors.surface}'
    border: '1px solid {colors.field-border}'
    radius: '{rounded.xl}'
    padding: '0 {spacing.4}'
    min-height: '{spacing.target-touch}'
  status-pill-passing:
    background: '{colors.passing-soft}'
    foreground: '{colors.passing-text}'
    dot: '{colors.passing-text}'
    radius: '{rounded.full}'
    typography: '{typography.pill}'
  status-pill-warning:
    background: '{colors.warning-soft}'
    foreground: '{colors.warning-text}'
    dot: '{colors.warning-text}'
    radius: '{rounded.full}'
    typography: '{typography.pill}'
  status-pill-failing:
    background: '{colors.failing-soft}'
    foreground: '{colors.failing-text}'
    dot: '{colors.failing-text}'
    radius: '{rounded.full}'
    typography: '{typography.pill}'
  status-pill-unknown:
    background: '{colors.unknown-soft}'
    foreground: '{colors.unknown-text}'
    dot-style: ring
    dot-color: '{colors.unknown}'
    radius: '{rounded.full}'
    typography: '{typography.pill}'
  info-pill:
    background: '{colors.accent-soft}'
    foreground: '{colors.accent-text}'
    radius: '{rounded.full}'
    typography: '{typography.pill}'
  card:
    background: '{colors.surface}'
    border: '1px solid {colors.line}'
    radius: '{rounded.2xl}'
    shadow: '0 1px 3px rgba(21,25,28,.06)'
    padding: '{spacing.card-y} {spacing.card-x}'
  needs-attention-card-failing:
    base: '{components.card}'
    top-rule: '4px solid {colors.failing}'
    pill: '{components.status-pill-failing}'
  needs-attention-card-warning:
    base: '{components.card}'
    top-rule: '4px solid {colors.warning}'
    pill: '{components.status-pill-warning}'
  fix-box:
    background: '{colors.surface-2}'
    border: '1px solid {colors.line}'
    radius: '{rounded.lg}'
  code-block:
    background: '{colors.field}'
    foreground: '{colors.heading}'
    radius: '{rounded.sm}'
    typography: '{typography.mono}'
  service-tile:
    background: '{colors.surface}'
    border: '1px solid {colors.line}'
    radius: '{rounded.2xl}'
    figure: '{typography.figure}'
  progress-track:
    track: '{colors.field}'
    fill: '{colors.accent}'
    fill-warning: '{colors.warning}'
    fill-failing: '{colors.failing}'
    height: 8px
    radius: '{rounded.full}'
  setup-step:
    marker-size: 28px
    marker-radius: '{rounded.full}'
    marker-current: '{colors.accent}'
    marker-current-foreground: '{colors.on-accent}'
    marker-done: '{colors.passing-soft}'
    marker-done-foreground: '{colors.passing-text}'
    marker-todo-border: '2px solid {colors.field-border}'
    label: '{typography.label}'
  nav-item:
    foreground: '{colors.text}'
    radius: '{rounded.md}'
    typography: '{typography.body-sm}'
    min-height: '{spacing.target-min}'
  nav-item-active:
    background: '{colors.accent-soft}'
    foreground: '{colors.accent-text}'
    fontWeight: '600'
    indicator-width: '{spacing.selection-bar}'
    indicator-color: '{colors.accent}'
  top-navigation:
    background: '{colors.surface}'
    border-bottom: '1px solid {colors.line}'
    padding: '{spacing.1} {spacing.6}'
    item: '{components.nav-item}'
    item-active: '{components.nav-item-active}'
    item-min-height: '{spacing.target-touch}'
  tab-bar:
    background: '{colors.surface}'
    border-top: '1px solid {colors.line}'
    tab-min-height: '{spacing.tab-bar-height}'
    padding-bottom: 'max(8px, env(safe-area-inset-bottom))'
    foreground: '{colors.muted}'
    typography: '{typography.tab-label}'
    icon-size: 22px
  tab-bar-item-active:
    indicator-width: 56px
    indicator-height: 30px
    indicator-background: '{colors.accent-soft}'
    indicator-radius: '{rounded.full}'
    foreground: '{colors.accent-text}'
    fontWeight: '700'
    icon: filled
  drawer:
    background: '{colors.surface}'
    border-left: '1px solid {colors.line}'
    border-overlay-dark: '1px solid {colors.field-border-dark}'
    width: '{spacing.drawer-width}'
    shadow: '-12px 0 32px rgba(21,25,28,.08)'
    padding: '{spacing.6}'
    title: '{typography.title-dialog}'
  data-table:
    background: '{colors.surface}'
    separator: '1px solid {colors.line}'
    radius: '{rounded.2xl}'
    row-padding-y: '{spacing.table-row-y}'
    typography: '{typography.body-sm}'
    row-hover: '{colors.surface-2}'
    open-row-background: '{colors.accent-soft}'
    open-row-indicator-width: '{spacing.selection-bar}'
    open-row-indicator-color: '{colors.accent}'
  data-table-compact:
    base: '{components.data-table}'
    row-padding-y: '{spacing.table-row-y-compact}'
    typography: '{typography.table-compact}'
  filter-bar:
    field: '{components.input}'
    chip-radius: '{rounded.full}'
    chip-border: '1px solid {colors.field-border}'
  dialog:
    background: '{colors.surface}'
    radius: '{rounded.3xl}'
    width: 470px
    shadow: '0 20px 50px rgba(21,25,28,.25)'
    backdrop: 'rgba(21,25,28,.45)'
    backdrop-dark: 'rgba(0,0,0,.6)'
    border-dark: '1px solid {colors.field-border-dark}'
    icon-tile-radius: '{rounded.xl}'
  typed-confirmation-field:
    base: '{components.input}'
    typography: '{typography.mono}'
  secret-panel:
    background: '{colors.surface-2}'
    border: '1px solid {colors.line}'
    radius: '{rounded.lg}'
    value: '{typography.mono-secret}'
    once-line-background: '{colors.warning-soft}'
    once-line-foreground: '{colors.warning-text}'
    once-line-radius: '{rounded.sm}'
  invitation-link-panel:
    # QR codes are SVG from the qrcode crate; light tokens in both themes for scanner reliability.
    base: '{components.secret-panel}'
    qr-background: '{colors.surface}'
    qr-foreground: '{colors.heading}'
  dns-diff-row:
    base: '{components.data-table}'
    value: '{components.code-block}'
    required-marker: '{components.info-pill}'
  connect-a-device-guide:
    step-marker: '{components.info-pill}'
    settings-value: '{components.copyable-value}'
  cli-equivalent-hint:
    background: '{colors.surface-2}'
    radius: '{rounded.lg}'
    value: '{components.code-block}'
  banner:
    radius: '{rounded.lg}'
    padding: '{spacing.3} {spacing.4}'
    failing-background: '{colors.failing-soft}'
    failing-foreground: '{colors.failing-text}'
    warning-background: '{colors.warning-soft}'
    warning-foreground: '{colors.warning-text}'
    info-background: '{colors.accent-soft}'
    info-foreground: '{colors.accent-text}'
  toast:
    background: '{colors.heading}'
    foreground: '{colors.bg}'
    radius: '{rounded.lg}'
    action-foreground: '{colors.accent-dark}'
    action-foreground-dark: '{colors.accent}'
    focus: '{components.focus-ring.outline-on-toast}'
  tooltip:
    background: '{colors.heading}'
    foreground: '{colors.bg}'
    radius: '{rounded.sm}'
    typography: '{typography.meta}'
  avatar:
    size: 32px
    radius: '{rounded.full}'
    typography: '{typography.avatar-initials}'
  mailbox-list:
    width: '{spacing.mailbox-column}'
    item: '{components.nav-item}'
    item-active: '{components.nav-item-active}'
    count: '{typography.pill}'
    quota: '{components.progress-track}'
  conversation-list:
    width: '{spacing.conversation-column}'
    background: '{colors.surface}'
    range-count: '{typography.meta}'
  conversation-row:
    background: '{colors.surface}'
    separator: '1px solid {colors.line}'
    padding: '{spacing.row-y} {spacing.4}'
    checkbox: '{components.checkbox}'
  conversation-row-unread:
    sender-subject-color: '{colors.heading}'
    sender-subject-weight: '700'
    date-color: '{colors.accent-text}'
    date-weight: '650'
    dot: '{colors.accent}'
  conversation-row-selected:
    # Open in the reading pane, or checked for bulk actions; the tint never stands alone.
    background: '{colors.accent-soft}'
    indicator-width: '{spacing.selection-bar}'
    indicator-color: '{colors.accent}'
  bulk-toolbar:
    background: '{colors.surface}'
    border-bottom: '1px solid {colors.line}'
    min-height: '{spacing.target-touch}'
    count: '{typography.label}'
    action: '{components.button-small}'
  conversation-header:
    title: '{typography.title-conversation}'
    meta: '{typography.meta}'
    action: '{components.button-small}'
  compose:
    background: '{colors.surface}'
    border: '1px solid {colors.line}'
    radius: '{rounded.2xl}'
    field-row-separator: '1px solid {colors.line}'
    field: '{components.input}'
    body: '{typography.body-message}'
    send: '{components.button-primary}'
    attachment: '{components.attachment-chip}'
  shortcut-help-dialog:
    base: '{components.dialog}'
    width: 560px
    key: '{components.keyboard-key}'
  verdict-chip:
    background: '{colors.warning-soft}'
    foreground: '{colors.warning-text}'
    radius: '{rounded.full}'
    typography: '{typography.chip}'
  attachment-chip:
    border: '1px solid {colors.field-border}'
    radius: '{rounded.full}'
    typography: '{typography.chip}'
    min-height: '{spacing.target-min}'
  collapsed-message:
    background: '{colors.surface-2}'
    border: '1px solid {colors.line}'
    radius: '{rounded.lg}'
  sandboxed-message-frame:
    border: '1px solid {colors.line}'
    radius: '{rounded.xl}'
    padding: '{spacing.4} {spacing.5}'
  keyboard-key:
    border: '1px solid {colors.line}'
    border-bottom-width: 2px
    radius: '{rounded.xs}'
    typography: '{typography.keyboard-key}'
  empty-state:
    background: '{colors.surface}'
    radius: '{rounded.2xl}'
    icon-tile-size: 64px
    icon-tile-radius: '{rounded.3xl}'
    icon-tile-background: '{colors.passing-soft}'
    title: '{typography.title-empty}'
  brand-lockup:
    # Signaculum mark (brand/logo-tabellarius-mark.svg) beside the TABELLARIVS wordmark.
    mark-header: 32px
    mark-auth: 48px
    gap: 10px
    wordmark: '{typography.wordmark}'
    wordmark-color: '{colors.heading}'
---

Mockups: the accepted key screens and the chosen direction live in `mockups/` ([key-console-overview](mockups/key-console-overview.html), [key-portal-home-phone](mockups/key-portal-home-phone.html), [key-activation-phone](mockups/key-activation-phone.html), [key-webmail-desktop](mockups/key-webmail-desktop.html), [direction-calm-contemporary](mockups/direction-calm-contemporary.html)). They illustrate this file; on any conflict this file and EXPERIENCE.md win over a mock. Known drift: [direction-calm-contemporary](mockups/direction-calm-contemporary.html) (console Overview in light and dark, the Webmail with reading pane, a destructive confirmation and an empty state) predates the accepted information architecture in its sidebar grouping; that mock, [key-console-overview](mockups/key-console-overview.html) and [key-webmail-desktop](mockups/key-webmail-desktop.html) still draw the earlier petrol square in place of the Signaculum (Brand & Style).

## Brand & Style

Tabellarius is a mail server for people who never asked to run one, and a mailbox for people who never think about servers. The style is **calm contemporary**: soft stone neutrals, one petrol accent, 15 px body text, generous spacing, rounded cards and initials avatars. Calm is a function, not decoration: the console leads with what needs attention, written as a cause and a fix in plain sentences, so a worried Operator reads the problem before the noise.

One identity covers every surface: setup page, Admin console, Account portal and Webmail. The console adds a compact table density for long operational lists; nothing else changes between surfaces. PRD section 7 sets this calm-contemporary console (EXPERIENCE.md, Intended changes from sources); density survives only as the compact table variant. Theme follows the operating system by default, with a manual light or dark override saved per account.

The Webmail is familiar to a daily Gmail user by layout and behavior, never by look. It carries the Tabellarius mark, the petrol accent and the stone neutrals.

**Mark.** The Signaculum: a red wax seal struck with a laurel wreath around a Roman capital T, its wax thinning to a lighter margin at the poured edge. The seal is the one warm object in a calm interface: it signs the product, it is never a status color. The wordmark is `TABELLARIVS` in Roman capitals (V for U), letter-spaced, beside the mark. One mark at every size: no flat or simplified cut. The size sheet is [brand.html](brand/brand.html) (192 to 16 px, light and dark, with the lockup).

| File | Use |
| --- | --- |
| [logo-tabellarius-mark.svg](brand/logo-tabellarius-mark.svg) | Every surface: sign-in and auth cards, the setup page, sidebar and portal headers, documentation, the repository |
| [logo-tabellarius-favicon.svg](brand/logo-tabellarius-favicon.svg) | The same mark under the favicon name, for browser tabs and app icons; at 16 px the laurel reads as texture around the T |

`brand/` holds only the mark, the favicon and the size sheet [brand.html](brand/brand.html).

The seal colors (`#9c241b` body, `#ad2c22` thin margin, `#7a1b14` impression, `#bb3d30` rim, `#6e1711` edge, `#fde9e7` laurel and T) belong to the mark only and never appear as UI tokens. The wordmark is set in the system serif (`{typography.wordmark}`) for now; before the first public release it is converted to outlined paths so it renders the same everywhere `[ASSUMPTION]`. The mark and wordmark as drawn on auth cards and in the portal header: [key-activation-phone](mockups/key-activation-phone.html), [key-portal-home-phone](mockups/key-portal-home-phone.html).

## Colors

Each role has a light value and a `-dark` twin. Text on a tint always uses the matching `-text` token, never the base hue. Ratios below are light-theme values unless marked dark.

Contrast targets: AA (4.5:1 text, 3:1 non-text) for every pair below in both themes, including `{colors.field-border}` on every surface and tint, and the focus ring on every container it can appear on (the toast included). The CI contrast test computes the values and is their source of truth, the way Lorica's contrast test does: story 16.9 for the setup page, console and portal, story 18.14 for the Webmail (NFR-27).

| Role | Tokens | Use | Contrast | Not used for |
|---|---|---|---|---|
| Canvas | `{colors.bg}` | App background behind cards and columns | - | Inputs, dialogs |
| Surfaces | `{colors.surface}`, `{colors.surface-2}` | Cards, lists, reading pane, dialogs; quiet inner panels, collapsed messages, fix boxes | - | Status |
| Field | `{colors.field}` | Input fill, code blocks, progress tracks, unknown pill | - | Buttons, the only cue of a control |
| Field border | `{colors.field-border}` | Boundary of every control: inputs, selects, the search field, checkboxes, radios, switches, secondary buttons, chips with an action | 3.6, 3.5, 3.3 and 3.2:1 on surface, surface-2, bg and field; 3.9, 3.6, 4.3 and 3.4:1 dark; at least 3.1:1 on every soft tint | Separators |
| Line | `{colors.line}` | Separators, card, panel and table edges | - | Text, the only boundary of a control |
| Ink | `{colors.heading}`, `{colors.text}`, `{colors.muted}` | Headings and unread items; body; secondary text and placeholders | Text 12.2:1 on bg; muted 5.5:1 on bg, 6.1:1 on surface, 5.3:1 on field | Disabled text below AA |
| Accent (petrol) | `{colors.accent}`, `{colors.accent-hover}`, `{colors.accent-soft}`, `{colors.accent-text}`, `{colors.on-accent}` | Links (underlined in running text), focus ring, primary and Compose buttons, active nav, selection bar, info pill, unread marker, progress | Accent 6.0:1 on surface; accent-text 7.6:1 on accent-soft; selection bar 5.2:1 light, 6.8:1 dark on accent-soft | Status meaning |
| Passing (green) | `{colors.passing}`, `-soft`, `-text` | Healthy service, check passed, verified sender | - | Success toasts that need no attention |
| Warning (orange) | `{colors.warning}`, `-soft`, `-text` | Degraded, expiring, overridden check, probable junk | Warning-text 6.7:1 on soft | Unknown state |
| Failing (red) | `{colors.failing}`, `-soft`, `-text`, `-fill`, `{colors.on-fill}` | Failing check, error, destructive button fill | On-fill 6.5:1 | Decoration, unread counts |
| Unknown (grey) | `{colors.unknown}`, `-soft`, `-text` | Not checked yet, no data, check could not run | - | Disabled controls |
| Star | `{colors.star}` | Starred icon | Non-text: 4.0:1 on surface, 3.4:1 on accent-soft | Warnings |
| Avatars | `{colors.avatar-1-bg}` to `{colors.avatar-4-text}` | Initials avatars | Four AA pairs | Status, identity verification |

Status semantics are fixed: green passing, orange warning, red failing, neutral grey unknown or not yet checked. This replaces the "orange unknown" of story 14.3 (EXPERIENCE.md, Intended changes from sources). Color never carries status alone: every pill has a word, every card a title. Selected, open and current states never rest on the `{colors.accent-soft}` tint alone (1.2:1 against surface): each adds a `{spacing.selection-bar}` accent bar at the leading edge, a check, or a filled icon.

Dark theme: values come from the chosen direction. Four dark values were not in it and are [ASSUMPTION]: `{colors.on-accent-dark}` (dark ink on the light petrol button, 9.2:1), `{colors.accent-hover-dark}` (reuses accent-text), `{colors.star-dark}` (reuses warning), `{colors.failing-fill-dark}` (same fill as light, white text stays 6.5:1). Avatar pairs keep their light values in dark [ASSUMPTION]. The unknown tokens reuse the neutral field and muted values [ASSUMPTION].

### Forced colors and contrast preferences

| Element | Under `forced-colors: active` | Under `prefers-contrast: more` |
|---|---|---|
| Status pill dots, unread dot | Drawn as SVG with `CanvasText` fill, or as a 1 px `CanvasText` border | Unchanged |
| Progress fill | `Highlight` | Unchanged |
| Selection bar, active nav, tab-bar indicator | `Highlight` bar; the filled icon and bold label remain | Unchanged |
| Control boundaries | System `ButtonBorder` or `CanvasText` | Already `{colors.field-border}` |
| Card, panel and table separators | `CanvasText` 1 px | `{colors.line}` swapped for `{colors.field-border}` |
| Focus ring | Kept as `outline`, which the system recolors | Unchanged |

## Typography

System font stack only, no font files: NFR-22 forbids outside contacts, and shipping fonts adds weight to the binary (NFR-8). Every role without its own `fontFamily` uses `{typography.body.fontFamily}`. Weights 650 and 550 render on variable system fonts and round to 600 and 500 elsewhere; both outcomes are acceptable. Tabular figures everywhere (`font-variant-numeric: tabular-nums`). Sizes are given in px as the design reference; the implementation sets them in rem against a 16 px root (15 px is 0.9375rem) so a raised browser default font size scales the interface.

| Role | Token | Where |
|---|---|---|
| Page title | `{typography.display}` | Console and portal page header, setup step title, auth card title |
| Conversation title | `{typography.title-conversation}` | Webmail Conversation header |
| Empty and dialog titles | `{typography.title-empty}`, `{typography.title-dialog}` | Empty states, confirmations, drawers |
| Section and card titles | `{typography.title-section}`, `{typography.title-card}` | Overview sections, needs-attention cards |
| Figure | `{typography.figure}` with a `{typography.body-sm}` unit | Service tiles, quota, Spam metric |
| Body | `{typography.body}`; `{typography.body-message}` for plain-text messages and compose | Default text |
| Small body and labels | `{typography.body-sm}`, `{typography.label}` | Nav items, card text, buttons |
| Auth card forms | `{typography.label-form}`, `{typography.input-touch}` | Field labels and full-width buttons; typed text at 16 px so phones do not zoom on focus |
| Field errors | `{typography.field-error}` | The sentence under a failing field |
| Wordmark | `{typography.wordmark}` | `TABELLARIVS` beside the mark: 18 px on auth cards, 17 px in the portal header |
| Meta | `{typography.meta}` | Timestamps, hints, small buttons, snippets, tooltips |
| Pills, chips, group labels | `{typography.pill}`, `{typography.chip}`, `{typography.group-label}` | Status, attachments, sidebar groups (sentence case, no uppercase) |
| Small fixed labels | `{typography.tab-label}`, `{typography.avatar-initials}`, `{typography.checklist-state}` | Tab bar labels, avatar initials, password checklist state words |
| Compact tables | `{typography.table-compact}` [ASSUMPTION] | Queue, Delivery history, audit log, Suppression list, rejection log |
| Code and keys | `{typography.mono}` (13 px, the floor for mono), `{typography.keyboard-key}` | Console: DNS records, commands, addresses and IDs in tables and drawers; shortcut keys |
| Copyable values | `{typography.mono-value}` (14 px) | Portal, activation and Webmail settings: server names, ports, usernames, addresses; the code field |
| Secrets | `{typography.mono-secret}` (17 px, 0.04em tracking) | The value inside a secret panel (App password, recovery codes, tokens) |

## Layout & Spacing

4 px base scale `{spacing.1}` to `{spacing.8}` (4 to 36 px). Gutter `{spacing.gutter}` between cards and tiles, `{spacing.section-gap}` between sections. Every surface reflows to `{spacing.reflow-min}` (320 CSS px, a 1280 px window at 400 percent zoom) without loss of function (WCAG 1.4.10); only data tables may scroll sideways, inside their own container.

| Surface | Layout |
|---|---|
| Console (desktop, 1200 px and up) | Sidebar `{spacing.sidebar-width}` on `{colors.bg}`, content padded `{spacing.page-y}` `{spacing.page-x}`. Page header: title and one-line state sentence left, actions right. Overview: needs-attention cards in a two-column grid, then service tiles three across, then two-up cards, then recent activity. A record opened from a list (the Delivery record) slides in as a right-hand drawer `{spacing.drawer-width}` wide and the list stays visible beside it. See [key-console-overview](mockups/key-console-overview.html). |
| Console (tablet, 768 to 1199 px) | Sidebar collapses to icons with their labels always visible under each icon (no hover-only label); tiles two across; the drawer overlays the list [ASSUMPTION: breakpoints]. |
| Console and setup (narrow, below 768 px and at 400 percent zoom) | One column with `{spacing.phone-margin}` margins. The sidebar hides behind a menu button in a slim header (mark, page title, menu); cards and tiles stack; the drawer becomes a full-screen view with a Back button; data tables keep their columns and scroll sideways inside their card. |
| Webmail (desktop, 1200 px and up) | Top bar (mark, search, avatar) over three columns: Mailbox list `{spacing.mailbox-column}`, Conversation list `{spacing.conversation-column}`, reading pane fluid. Reading pane optional; without it the Conversation opens full width. See [key-webmail-desktop](mockups/key-webmail-desktop.html). |
| Webmail (tablet, 768 to 1199 px) | Two panes: Conversation list and Conversation [ASSUMPTION]. |
| Webmail (phone, 320 px and up) | One column, `{spacing.phone-margin}` side margins, views stack, primary actions as visible buttons; New message as a fixed button bottom right. Drawn at 360 px, checked at 320 px. |
| Portal (phone, 320 px and up) | Header with the 32 px mark and wordmark, one column with `{spacing.phone-margin}` side margins, then the bottom tab bar fixed to the bottom edge while the page scrolls. Drawn at 360 px, checked at 320 px. See [key-portal-home-phone](mockups/key-portal-home-phone.html). |
| Portal (wider screens) | Top navigation bar across the window (mark and wordmark, section links, avatar, address and Sign out right); page content capped at `{spacing.portal-content-max}` and centered, padded `{spacing.page-y}` `{spacing.6}`. Device cards sit three across. |
| Bottom tab bar (portal, phone) | Five equal tabs (Home, Security, Rules, Spam, More), each at least `{spacing.tab-bar-height}` tall so every target exceeds `{spacing.target-touch}`; bottom padding `max(8px, env(safe-area-inset-bottom))` clears the phone's gesture area. Labels may wrap to two lines and the bar grows with them. The current tab is marked four ways, never by color alone: a `{colors.accent-soft}` pill behind the icon, a filled icon, a bold label and `aria-current="page"`. Below 400 px of viewport height (a zoomed landscape phone) the bar scrolls with the page instead of staying fixed [ASSUMPTION: 400 px]. |
| Auth card (activation, sign-in, reset, setup token entry, link errors) | One centered card on `{colors.bg}`. Phones: full width inside `{spacing.phone-margin}` margins; a tall card starts at the top margin and scrolls. Wider screens: card at most `{spacing.auth-card-max}` wide [ASSUMPTION: 420 px], centered horizontally and vertically. Lockup (48 px mark and wordmark) centered on top, then the `{typography.display}` title. Inputs and buttons `{spacing.control-auth}` tall, buttons full width. This is the one definition of the auth card; EXPERIENCE.md points here. See [key-activation-phone](mockups/key-activation-phone.html). |
| Setup page | Step indicator above a single centered column of steps, max width of a card pair [ASSUMPTION]; below 768 px the indicator shrinks to "Step 3 of 8" with the step name. The token entry step uses the auth card. |

Density: default rows use `{spacing.table-row-y}`; long console tables use `{spacing.table-row-y-compact}` with `{typography.table-compact}` [ASSUMPTION].

Target sizes: at least `{spacing.target-min}` by `{spacing.target-min}` everywhere, padding included (WCAG 2.2 SC 2.5.8); on phone layouts every control is at least `{spacing.target-touch}` tall, small buttons included, and auth-card controls `{spacing.control-auth}`. The small desktop controls are listed with their hit areas, and the per-view automated check of story 16.9 (18.15 for the Webmail) measures them:

| Control | Minimum hit area |
|---|---|
| Star toggle, row and header checkboxes, radio | `{spacing.target-min}` square around the 18 px mark |
| Sortable column header button | Full header cell height, at least `{spacing.target-min}` |
| Filter chip remove, attachment chip | `{spacing.target-min}` square or chip height |
| Toast Undo, inline Copy in compact rows | `{spacing.target-min}` tall, the row grows if needed |
| Icon buttons (`{components.icon-button}`) | `{spacing.target-min}`, `{spacing.target-touch}` on phones |

## Elevation & Depth

Borders and tone carry separation; shadows stay faint. Cards: `{colors.line}` border plus a faint shadow (1 px offset, 3 px blur) at 6 percent of `{colors.heading}`. Dialogs: the only strong shadow (`0 20px 50px`, 25 percent) over a 45 percent ink backdrop. Columns of the Webmail sit as `{colors.surface}` sheets with top corners rounded on the `{colors.bg}` canvas. In dark theme, depth comes from the `bg` to `surface` to `surface-2` steps; shadows read as nearly invisible, so dialogs and overlaying drawers add a 1 px `{colors.field-border-dark}` edge (at least 4.5:1 against the dimmed page) over a 60 percent black backdrop (`{components.dialog.backdrop-dark}`).

## Shapes

Rounded, never sharp, never bubbly.

| Radius | Used for |
|---|---|
| `{rounded.xs}` (6 px) | Keys, checkboxes |
| `{rounded.sm}` (8 px) | Code blocks, tooltips |
| `{rounded.md}` (10 px) | Nav items, small buttons, icon buttons, icon tiles |
| `{rounded.lg}` (12 px) | Buttons, inputs, fix boxes, collapsed messages |
| `{rounded.xl}` (14 px) | The search field, Compose button, message frames |
| `{rounded.2xl}` (16 px) | Cards, tiles, lists, compose, the reading pane |
| `{rounded.3xl}` (20 px) | Dialogs, empty-state icon tiles |
| `{rounded.full}` | Pills, chips, avatars, radios, progress tracks |

## Components

Components marked † have no mock yet; their visuals are composed from the tokens above [ASSUMPTION]. Drawn in the mocks: console components in [key-console-overview](mockups/key-console-overview.html) and [direction-calm-contemporary](mockups/direction-calm-contemporary.html); auth card, password field and field error in [key-activation-phone](mockups/key-activation-phone.html); tab bar, top navigation, copyable value, secret panel and Connect-a-device guide in [key-portal-home-phone](mockups/key-portal-home-phone.html); Webmail components in [key-webmail-desktop](mockups/key-webmail-desktop.html). Each name below is used unchanged in EXPERIENCE.md Component Patterns; the token key is the name in kebab case. Every control boundary uses `{colors.field-border}`; `{colors.line}` only separates.

### Foundations and forms

| Component | Anatomy and visual states |
|---|---|
| Icon | Inline SVG, 24 viewBox, 1.75 stroke, round caps and joins, 18 px (22 px in dialogs and the tab bar). No icon package (AD-24). |
| Button | Primary: `{colors.accent}` fill, `{colors.on-accent}` text. Secondary: surface with a `{colors.field-border}` edge. Destructive: `{colors.failing-fill}`. Small variant for in-card and row actions, still `{spacing.target-touch}` tall on phone layouts. Auth variant (`{components.button-auth}`): full width, `{spacing.control-auth}` tall, `{typography.label-form}`, stacked 10 px apart. Focus: `{components.focus-ring}`. Disabled or in progress: 50 percent opacity with the reason or the in-progress verb in text; never used to block a form with invalid input (EXPERIENCE.md, Field error). |
| Icon button † | `{components.icon-button}`: icon only, `{colors.muted}`, hover tint `{colors.surface-2}`; a tooltip on hover and focus repeats its name. |
| Link | `{components.link}`: accent text, underlined 1 px with a 2 px offset in running text (fix boxes, notes, verdict details, device guide steps). Navigation lists, tabs and buttons that read as controls are not underlined. |
| Focus ring | `{components.focus-ring}`: 3 px accent outline, 2 px offset. Inside a clipping container (Conversation list, table card, copyable value line) the ring is drawn inset (`offset-inset`). On the toast it uses the opposite theme's accent (`outline-on-toast`: 8.9:1 light, 5.6:1 dark). |
| Input | `{components.input}`: `{colors.field}` fill, `{colors.field-border}` edge, `{rounded.lg}`, `{spacing.target-touch}` tall; placeholder in `{colors.muted}`, never a label substitute. Invalid: 2 px `{colors.failing-text}` edge. Auth variant `{components.input-auth}`. |
| Select † | `{components.select}`: input box with a muted chevron; native list. |
| Checkbox † | `{components.checkbox}`: 18 px box, 2 px `{colors.field-border}` edge; checked: accent fill with an on-accent check (6.0:1 light, 9.2:1 dark). Indeterminate: a bar instead of the check. |
| Radio † | `{components.radio}`: 18 px circle, 2 px field-border edge, accent dot when checked. |
| Switch † | `{components.switch}`: 40 by 24 px track; off: field track, field-border edge, muted thumb; on: accent track, on-accent thumb. The word "On" or "Off" sits beside it in `{typography.meta}`. |
| Tooltip † | `{components.tooltip}`: inverse ink, `{typography.meta}`, placed beside its control without covering it. |
| Auth card | `{components.auth-card}`: card radius and shadow, lockup centered (48 px mark, wordmark), `{typography.display}` title (or `{typography.title-empty}` on confirmation and error cards, under a 64 px icon tile tinted by intent), a muted "For address" line that wraps after `@` and dots rather than truncating, fields, then full-width buttons and a centered muted note. Error cards add a fix box "What to do". Layout per Layout & Spacing. |
| Password field | `{components.input-auth}` with the Show toggle (`{components.password-toggle}`: eye icon and the word "Show", 44 px tall) inside the right end of the field; a muted hint under it; then the live checklist (`{components.password-checklist}`): one row per rule with an icon, the rule and a state word, "Met" in passing-text with a check icon, "Not yet" in muted with a dashed ring, "No" in failing-text with a cross. |
| Code field † | `{components.code-field}`: one auth input in `{typography.mono-value}` for a TOTP code or a recovery code, never split into one box per digit. |
| Field error | Under its field: alert icon and a sentence in `{components.field-error}`; the field edge turns 2 px `{colors.failing-text}`. Error text is never color alone: icon, word and sentence. |
| Copyable value | `{components.copyable-value}`: label left and a small Copy button right on one line; the value alone on the next line at full width in `{typography.mono-value}` on `{colors.field}`, never wrapped. A value longer than the line scrolls sideways. |
| Typed confirmation field † | `{components.typed-confirmation-field}`: mono input under the consequence; its label quotes the text to type. |

### Navigation and structure

| Component | Anatomy and visual states |
|---|---|
| Brand lockup | The Signaculum ([logo-tabellarius-mark.svg](brand/logo-tabellarius-mark.svg)) beside the `TABELLARIVS` wordmark, per `{components.brand-lockup}`: 32 px mark in the console sidebar, portal header and Webmail top bar; 48 px mark on auth cards; the favicon file in browser tabs. The Webmail shows "Mail" in place of the wordmark [ASSUMPTION]. |
| Tab bar | `{components.tab-bar}` per Layout: 22 px icon in a 56 by 30 px indicator over a `{typography.tab-label}` label that may wrap to two lines; current tab per `{components.tab-bar-item-active}`. |
| Top navigation | `{components.top-navigation}`: brand lockup (32 px mark), section links as nav items with the current one in `{components.nav-item-active}`, then avatar, address and a small Sign out button pushed right. |
| Nav item | `{components.nav-item}`; current: `{components.nav-item-active}` with the `{spacing.selection-bar}` accent bar at the leading edge, tint and weight. |
| Setup step † | `{components.setup-step}` indicator: numbered 28 px markers joined by a line; done: passing tint with a check; current: accent fill; to do: field-border ring. Each marker carries the step name below it. |
| Drawer | `{components.drawer}`: right-hand sheet over the page edge with a left border and a soft shadow, `{typography.title-dialog}` title with a muted key line and Close right, then a definition list (140 px label column, 13 px text, values in `{typography.mono}`, wrapping inside the column as drawn). Placement per Layout & Spacing; when it overlays the list, it adds the dark-theme edge of Elevation & Depth. |
| Dialog | Icon tile tinted by intent (failing tint for destructive), title as a question naming count and object, consequence paragraph, affected items in a `{colors.surface-2}` list, buttons right: Cancel, safer alternative, destructive. Session warning and step-up prompt are dialog variants. |
| Step-up prompt † | Dialog variant: title "Confirm it is you", password then code fields, accent primary button. |
| Banner † | Full-width strip above content per `{components.banner}`: failing tint for blocking, warning tint for degraded, info tint for neutral notices; icon, sentence, optional action. |
| Toast | `{components.toast}`: inverse ink (`{colors.heading}` background, `{colors.bg}` text), optional Undo text button in the opposite theme's accent [ASSUMPTION]; it sits above the tab bar and the fixed New message button, never over them. |
| Empty state | Centered on a surface card: icon tile, `{typography.title-empty}` title, one explaining sentence, one action. |
| Keyboard key | `{components.keyboard-key}`: `kbd` with a 2 px bottom border, shown in the search placeholder, empty states and the shortcut help dialog. |

### Console

| Component | Anatomy and visual states |
|---|---|
| Status pill | Dot plus word on a soft tint: passing, warning, failing; unknown uses a hollow grey ring dot [ASSUMPTION]. Info pill has no dot. |
| Needs-attention card | Card with a 4 px top rule in failing or warning, status pill, `{typography.title-card}` title naming the object, one-sentence consequence, then a fix box ("How to fix it.") with any record in a code block and at most two buttons (primary fix, secondary re-check). |
| Service tile | Icon tile, service name, status pill right, figure with unit, one meta line; optional progress track. |
| Progress track | `{colors.field}` track, `{colors.accent}` fill. Quota switches the fill to `{colors.warning}` from 80 percent and `{colors.failing}` from 95 percent and over quota [ASSUMPTION: 95 percent as failing], always with the percentage in text beside it. |
| DNS diff row † | Data-table row: record type and name, status pill (matching: passing; missing or different: failing when required, warning when recommended; unknown and not ours: grey; DNSSEC failure: failing) [ASSUMPTION: pill mapping], a "Required" or "Recommended" info pill, then current and proposed values in stacked code blocks with Copy on the proposed one. |
| Data table | Surface card, line separators, row hover tint `{colors.surface-2}` [ASSUMPTION], mono for addresses and IDs, status pills in a status column, row actions as small buttons, the row name as a link in the first cell. Sortable headers show an arrow for the current sort. The open row: `{colors.accent-soft}` tint plus the `{spacing.selection-bar}` accent bar at its leading edge. Compact variant (`{components.data-table-compact}`) per Layout. |
| Filter bar † | Search input plus selects and removable filter chips (field-border edge) above a table; result count right. |
| Secret panel | Surface-2 panel: label and a primary Copy button on one line, the secret on its own line in `{typography.mono-secret}`, never wrapped (scrolls sideways when longer), then a warning-tinted line starting "Shown once." with what to do if it is lost. |
| Invitation link panel † | Secret panel plus a QR code (`{colors.heading}` on `{colors.surface}`, the light values in both themes for scanner reliability) rendered server-side as SVG by the `qrcode` crate, expiry line, optional "Send to an external address" field. TOTP enrollment reuses the same QR treatment beside the manual key in mono. |
| Connect-a-device guide | Device picker as cards on `{colors.surface-2}` (icon tile, name, one-line use, chevron; stacked on phones, three across on wider screens), then a page with a Back link, numbered steps with info-pill markers, copyable values and the App password in a secret panel inside its step, a first-use status pill ("Not used yet", unknown) and a full-width "I have saved it" button. |
| CLI-equivalent hint † | Collapsed disclosure "Command line" under the action; when open, a code block with a Copy button. |
| Avatar | 32 px circle, two initials in `{typography.avatar-initials}`, one of four pairs chosen from the address [ASSUMPTION]. Never a remote image. |

### Webmail

| Component | Anatomy and visual states |
|---|---|
| Search field | `{components.search-field}`: in the top bar, magnifier icon, placeholder "Search mail" with the `/` key, field-border edge. Invalid query: 2 px failing-text edge and a field error under the field. |
| Mailbox list | `{components.mailbox-list}`: Compose button on top, then role Mailboxes, Starred, a group label and the User's Mailboxes as nav items with an icon; unread counts right-aligned in `{typography.pill}`; current Mailbox per nav-item-active (bar, tint, weight); quota track and its sentence at the bottom. On phones it is a drawer from the leading edge, full height. |
| Conversation list | `{components.conversation-list}`: bulk toolbar or the range count ("1 to 50 of 412") on top, then Conversation rows. A "3 new" pill button appears at the top when new mail arrives above the visible rows. |
| Conversation row | Checkbox, avatar, senders with message count, date; subject; snippet in muted; chips row (attachments, verdict chip, star toggle). Unread per `{components.conversation-row-unread}`: sender and subject in heading color at weight 700, accent date with dot. Open in the reading pane or checked: `{components.conversation-row-selected}`, tint plus the accent bar, and a checked checkbox when checked. |
| Verdict chip | Warning tint with a short reason ("Probably junk: sender not verified, never wrote to you before"), as a button with a disclosure chevron. |
| Bulk toolbar † | `{components.bulk-toolbar}`: replaces the range count while rows are checked: page checkbox (checked, indeterminate), "3 selected" count, then the bulk actions (the set in EXPERIENCE.md, Bulk toolbar) as small buttons with icons and words; on phones icons with words below. A "Select all 412 in Inbox" link follows the count when a full page is checked. |
| Conversation header | `{components.conversation-header}`: subject in `{typography.title-conversation}`, a meta line (count and Mailbox), then the actions (the set in EXPERIENCE.md, Conversation header) as small buttons and "Shortcuts: press ?". The verdict panel sits under it, outside the message frame, as drawn. Phones: Back left and icon buttons with labels in a top bar. |
| Sandboxed message frame | Bordered `{rounded.xl}` container: header (avatar, sender, address, time), verification pill line, sandboxed body, attachment chips, reply actions. Earlier messages fold to collapsed rows. In dark theme a plain-text body uses theme colors; an HTML body keeps a light canvas inside the frame [ASSUMPTION]. |
| Compose † | `{components.compose}`: a surface sheet with field rows separated by lines (From select, To, Cc and Bcc revealed by a link, Subject), the body in `{typography.body-message}`, attachment chips with per-file progress tracks, then a footer: Send (primary) with a schedule menu button joined to it, Attach files, and Discard as an icon button right. Desktop: fills the reading-pane area, or the Conversation area without a reading pane; a reply opens inline under the Conversation. Phones: full screen with Send in the top bar. |
| Shortcut help dialog † | `{components.shortcut-help-dialog}`: dialog titled "Keyboard shortcuts", two columns of rows (keys in `{components.keyboard-key}`, action in body-sm) grouped by Navigate, Act, Compose; a line stating whether single-key shortcuts are on, with a link to the setting. |

## Do's and Don'ts

| Do | Don't |
|---|---|
| Pair every status color with a word, or an icon with a text alternative | Use color alone, or orange for "unknown" |
| Keep the petrol accent for action, focus and selection | Use the accent to mean healthy or failing |
| Draw every control boundary in `{colors.field-border}` | Rely on `{colors.line}` or the field fill to show where an input is |
| Mark selected, open and current with a bar, check or filled icon plus the tint | Show selection by the accent-soft tint alone |
| Underline links in running text | Mark a link in a sentence by color alone |
| Use the system font stack | Load web fonts, icon fonts or any third-party asset |
| Give the Webmail Gmail's layout and keys | Copy Google's logo, multicolor palette, Material styling or product names in the UI chrome |
| Show initials avatars | Fetch sender pictures or Gravatar |
| Use compact density for long console tables only | Shrink portal or Webmail text below `{typography.meta}` |
| Test both themes at AA, and forced colors | Ship a theme-specific hex outside this file |
| Write the cause and the fix in the card | Show a bare error code or a red banner without a next step |
| Put a copyable value alone on a full-width line, under its label and Copy button | Let a server name, address or secret wrap mid-token on a phone |
| Use the Signaculum mark at every size | Draw a flat, simplified or recolored cut, or reuse the seal reds as UI colors |
