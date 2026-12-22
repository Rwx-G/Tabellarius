# Lorica dashboard: visual language and UI conventions (extract)

Source root: `Lorica/lorica-dashboard/frontend` (abbreviated `FE/` below). Read-only extraction, 2026-12-06. Lorica dashboard version 1.11.0 (`FE/package.json`).

Stack: Svelte 5 (runes) + Vite + TypeScript, no CSS framework, no component library. One global stylesheet `FE/src/app.css` (1158 lines, headed "Lorica Design System") plus scoped `<style>` per component. Hash router (`FE/src/lib/router.ts`), lazy route chunks (`FE/src/routes/Dashboard.svelte`). Bundle originally ~59 KB (`Lorica/docs/stories/story-1.5-dashboard-skeleton.md`). Embedded in the Rust binary, served on the management port.

## Design tokens

All in `FE/src/app.css` lines 7-165. Theme switched by `data-theme` on `<html>`.

### Colors

| Token | Light | Dark | Role |
|---|---|---|---|
| `--color-bg` | `#f8fafc` | `#0b1120` | page background |
| `--color-bg-card` | `#ffffff` | `#151e2e` | cards, tables, drawers |
| `--color-bg-input` | `#f1f5f9` | `#1e293b` | inputs, secondary button, gray badge |
| `--color-bg-nav` | `#ffffff` | `#0f1729` | sidebar |
| `--color-bg-elevated` | `#ffffff` | `#1a2435` | modals, toast base |
| `--color-bg-hover` | `rgba(0,0,0,.04)` | `rgba(255,255,255,.06)` | row and nav hover |
| `--color-text` | `#334155` | `#cbd5e1` | body text |
| `--color-text-muted` | `#5a697e` | `#94a3b8` | labels, hints, th, inactive nav (AA-tuned) |
| `--color-text-heading` | `#0f172a` | `#f1f5f9` | h1-h3, KPI values |
| `--color-primary` | `#2563eb` | `#3b82f6` | links, focus, active nav, accent |
| `--color-primary-hover` | `#1d4ed8` | `#2563eb` | |
| `--color-primary-subtle` | `rgba(37,99,235,.08)` | `rgba(59,130,246,.1)` | active nav bg, focus ring, blue badge bg |
| `--color-border` | `#e2e8f0` | `#1e293b` | card/table/input borders |
| `--color-border-subtle` | `rgba(0,0,0,.06)` | `rgba(255,255,255,.06)` | row separators |
| `--color-green` / `-subtle` | `#16a34a` / 8% | `#34d399` / 10% | healthy, success |
| `--color-orange` / `-subtle` | `#d97706` / 8% | `#fbbf24` / 10% | degraded, warning |
| `--color-red` / `-subtle` | `#dc2626` / 8% | `#f87171` / 10% | down, error, destructive |
| `--color-error` | `#dc2626` | `#f87171` | alias of red |
| `--color-{green,orange,red,primary}-text` | `#166534` `#92400e` `#991b1b` `#1e40af` | `#34d399` `#fbbf24` `#fca5a5` `#93c5fd` | text on a `-subtle` tint (badges), AA-guaranteed |
| `--color-text-on-solid` | `#ffffff` | `#0b1120` | text on solid base color |
| `--color-{primary,red,orange}-fill` (+`-hover`) | `#2563eb` `#dc2626` `#b45309` (hover `#1d4ed8` `#b91c1c` `#92400e`) | same as light | solid button fills, carry white text at AA in both themes |
| `--color-text-on-fill` | `#ffffff` | `#ffffff` | text on fills |

Palette is Tailwind slate + blue-600/500 + green/amber/red, hand-copied as hex (no Tailwind dependency).

Secondary accent palette (not tokenized, hardcoded, not theme-aware): blue `#3b82f6`, green `#10b981`, purple `#8b5cf6`, cyan `#06b6d4`, red `#ef4444`, orange `#f59e0b`, slate `#64748b`, pink `#ec4899`, teal `#14b8a6`, amber `#d97706`; used at 8% for subsection header tints and 12%/25% for summary chips (`FE/src/components/SubsectionHeader.svelte:60-69`, `FE/src/components/RouteDrawer.svelte:640-648`).

### Typography

- `--sans`: `'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif`. Inter is named but never loaded (no `@font-face`, no font files): in practice the system UI font.
- `--mono`: `'JetBrains Mono', ui-monospace, 'Cascadia Code', Consolas, monospace` (also not loaded).
- Root `font-size: 15px`, `line-height: 1.5`, `font-variant-numeric: tabular-nums` globally.
- Scale: `--text-xs` 11px, `--text-sm` 12px, `--text-base` 13px, `--text-md` 14px, `--text-lg` 18px, `--text-xl` 24px. h1 24px, h2 20px, h3 16px, weight 600, letter-spacing -0.01em. KPI value 1.75rem bold mono.
- Table headers: 12px uppercase, letter-spacing 0.05em, muted. Nav section labels: 11px uppercase, 0.08em.

### Spacing, radii, shadows, motion

- Spacing: `--space-1..10` = 4, 8, 12, 16, 20, 24, 32, 40 px (no 7, 9).
- Radii: `sm` 4px, `md` 6px (buttons, inputs), `lg` 8px (banners, toasts), `xl` 12px (cards, tables, modals), `full` (badges).
- Shadows light: `sm 0 1px 2px rgba(0,0,0,.05)`, `md 0 2px 8px .08 + 0 1px 2px .04`, `lg 0 8px 24px .12`. Dark (`:root` default block) 0.3/0.4 opacities. Shadows are light; borders carry most separation.
- Transitions: fast 0.15s, base 0.2s, slow 0.3s, all `ease`. Global `prefers-reduced-motion` kill switch (`app.css:61`). A `.theme-transitioning` class exists but nothing applies it (dead CSS).

## Layout

- Shell: `#app` is a flex row (`app.css:179`). Left sidebar `nav.sidebar` 230px, sticky, full height, `--color-bg-nav`, right border (`FE/src/components/Nav.svelte`). Content `main.content` flex 1, padding 32px 40px, scrolls (`FE/src/routes/Dashboard.svelte`).
- No top bar. Sidebar header: logo 28px + product name (20px bold) + version (11px muted, right). Footer: signed-in username, Change password, Sign out (red on hover).
- Navigation: flat list grouped by uppercase section labels (Infrastructure, Security, Monitoring, Fleet, System). Items: 18px stroke icon + label; active = primary-subtle bg, primary text, 3px left border, weight 600. Items hidden by role (Viewer) and by context (standalone vs cluster).
- Global banners above page content: log-store failure (solid red, `role="alert"`, `FE/src/components/LogStoreBanner.svelte`), fleet bar with role badge and read-only / break-glass text (`Dashboard.svelte`).
- Page structure: `.page-header` (h1 left, primary action right, 24px below) then optional filter bar (search input + selects), then `.table-wrapper` card. Overview is sections of `h2` + "View details" link + `?` helper toggle + KPI card grid (`FE/src/routes/Overview.svelte`).
- Editing: create/edit of complex objects in a right-side drawer, `clamp(900px, 55vw, 1280px)`, header with summary chips, tab bar, scrollable body, sticky footer actions (`RouteDrawer.svelte`, `StreamDrawer.svelte`). Simple objects in centered modals (max 520px).
- Settings: one long page of collapsible sections (`.settings-collapsible-header` with chevron, `aria-expanded`), each ending with its own Save row (`FE/src/components/settings/SettingsSaveBar.svelte`).
- Density: compact admin density. Body text 13-14px, table cells 12px/16px padding, nav items 8px/12px. Desktop-first: no shell breakpoint, sidebar never collapses; only a handful of component-level `@media` rules (drawers, export tabs).
- Login: centered card with logo, subtitle, two fields, show-password toggle (`FE/src/routes/Login.svelte`). First login forces a password change screen.

## Components

- Table: global `table`/`th`/`td` styles, wrapped in bordered `.table-wrapper` radius 12px, horizontal scroll, row hover tint, `.num` right-aligned mono, `.mono`, `.truncate` (`app.css:341-390`). Row actions are 32px icon buttons (`.btn-icon`, `.btn-icon-danger`). Name cell opens detail via `.link-btn`. No pagination component; search filters client-side, Logs uses a limit select.
- Buttons: `.btn` + `.btn-primary` (solid fill), `.btn-secondary` (input surface), `.btn-cancel` (outline), `.btn-danger` (red tint + border), `.btn-danger-solid` (destructive confirm), `.btn-warning` (solid amber, irreversible non-destructive: upgrade, cache purge). Press scale 0.98, disabled opacity 0.5. Settings rows use outlined `.settings-btn-edit/-delete/-test` (blue/red/green).
- Forms: `.form-group` label above (13px, muted, weight 500), input on `--color-bg-input`, focus = primary border + 3px primary-subtle ring; `.form-row` 2-column grid; `.required` red asterisk; `.hint` 12px muted below; `.field-error` per field; `.form-error` block at top; `.form-actions` right-aligned. `FieldHelpButton` opens a `HelpModal` with long-form explanation and a "Got it" button. `ChipListInput` for list values. Read-only state = whole `fieldset disabled`.
- Badges: pill, 12px weight 500, tint bg + `-text` color: `.badge-green/-orange/-red/-blue/-gray` (`app.css:589-623`). Specialized: `StatusBadge` (dot + Healthy/Degraded/Down/Unknown), `CertExpiryBadge` (Valid / Nd left / Expired with 30/7-day thresholds), `AutomationBadge`, `ScopeBadge` (node-local vs fleet-wide).
- Status indicators: `.status-dot` 8px with 3px same-hue glow ring (`app.css:640-668`); pulsing green dot for live WebSocket (`Logs.svelte:769`); "Last update: HH:MM:SS" with dot on Overview.
- KPI card: `Card.svelte`, centered uppercase 12px title + 28px mono value, optional green/orange/red 3px left border and colored value.
- Gauges: horizontal fill bars, green < 70%, orange >= 70%, red >= 90% (`FE/src/routes/System.svelte:68`, `Cluster.svelte`, `StreamBudget.svelte`).
- Dialogs: `ConfirmDialog.svelte` (title, one message, Cancel + confirm, style danger/primary/warning, max 400px); `.overlay` + `.modal` generic (rgba(0,0,0,.6) backdrop, fadeIn + slideUp); `HelpModal.svelte`.
- Drawer: right slide-in 0.25s, tabs with error dot per tab, unsaved-edits guard via ConfirmDialog.
- Toasts: bottom-right stack, 280-420px, auto-dismiss 4s, close button; success solid green, error solid red, warning tinted amber on elevated surface (`FE/src/components/Toast.svelte`, `FE/src/lib/toast.ts`). 146 call sites.
- Banners: `.error-banner` (red tint, red border, radius 8px), `.settings-warning`, read-only notes (`role="note"`), Overview getting-started checklist banner (dismissable, steps with check/circle and "Go").
- Wizard: 4-step nginx import (`FE/src/components/nginx-wizard/`).
- Charts: none. No chart library; data viz is KPI cards, gauges, percentile tables, and an SVG world map for country picking (`FE/src/assets/world-map.svg`, `CountryPicker.svelte`).
- Icons: inline SVG strings, 24 viewBox, stroke 2, round caps, Feather/Lucide shapes, 16-18px, injected with `{@html}` (`Nav.svelte` `getIcon`, per-route `editIcon`/`trashIcon`). No icon package.

## Status color semantics

- Green = healthy, valid, success, 2xx, under 70% usage.
- Orange/amber = degraded, warning, expiring (<= 30 days), 4xx, 70-89% usage, zero-count needing setup (e.g. 0 routes), break-glass open, irreversible-action button.
- Red = down, expired/critical (<= 7 days), 5xx, >= 90% usage, errors, destructive.
- Blue (primary) = informational, active, links. Gray = unknown, neutral, 3xx (muted).
- Rule: text on a tint always uses the `-text` token, never the base color (`app.css:97-101`). Every status shows a text label next to the color (dot + word), never color alone.

## Interaction patterns

- Confirmations: `ConfirmDialog` for every delete (24 importers). Initial focus on Cancel (`data-autofocus`), so Enter on focus cancels; Enter elsewhere confirms; Escape and backdrop click cancel. Default label "Delete", red solid. Irreversible non-destructive actions use amber solid. Some flows show a preview before confirming (binary upgrade, config import diff). No type-the-name confirmation.
- Unsaved changes: drawers warn on close with dirty state; settings Save is disabled when not dirty or a field fails validation, with an inline note explaining why ("No unsaved changes.", "Correct the fields marked above to save."). Saves send only changed sections.
- Loading: `.loading` text with CSS spinner ("Loading dashboard..."), button label swap ("Saving..."). No skeletons.
- Empty states: `.empty-state` dashed-border card, centered muted text and CTA (`app.css:327`); "No Not Found" page via `Placeholder.svelte` with one sentence saying what to do.
- Errors: page-level `.error-banner`; partial failure listed explicitly ("Some figures could not be read and show '-'"); stale lazy chunk after upgrade triggers one guarded reload (`FE/src/lib/chunk-reload.ts`).
- Live updates: polling via `visibleInterval` that pauses in hidden tabs and catches up on return (`FE/src/lib/visible-interval.ts`); Overview 30s, cluster 10s, log-store 30s. WebSocket for Logs (falls back to 5s polling, label "Live (WebSocket)" vs "Auto-refresh (5s)") and load-test progress. Polls do not renew the session; only user clicks/keys do (30 min idle sign-out).
- Role awareness: controls hidden (not just disabled) for roles that cannot write; read-only reasons stated in text. Automation-owned objects open read-only with a badge.
- Copy style: plain sentences that state cause and next action; contextual `?` helpers explaining concepts inline.

## Accessibility measures

- `FE/src/app-contrast.test.ts` parses the theme blocks of `app.css` and asserts WCAG AA 4.5:1 in both themes for: badge text on its tint over every surface incl. row hover, muted text on every surface, text on every solid fill and hover, primary/danger button rules (reads actual CSS rules), warning toast over opaque base.
- Focus: `:focus-visible` 2px primary outline on buttons, nav items, icon buttons; inputs use border + 3px ring.
- Modals: `modalFocus` attachment (`FE/src/lib/modal-focus.ts`) moves focus in, traps Tab/Shift+Tab, restores focus to opener; `role="dialog"`, `aria-modal`, `aria-labelledby`. HelpModal lacks the attachment.
- ARIA: `role="alert"` for blocking banners and save errors, `role="status"` / `aria-live="polite"` for async notes, `aria-expanded` on collapsibles, `role="tablist"`/`aria-selected` in StreamDrawer, `aria-label` on icon-only buttons, `.sr-only` utility.
- Gaps observed: active nav item has no `aria-current`; toasts have no live region; no skip link; RouteDrawer tab bar lacks tablist roles.
- `prefers-reduced-motion` respected globally.

## i18n approach

None. All strings hardcoded in English in components. Dates use `toLocaleString()` with browser locale in some places and forced `'en-US'` in others (`CertificateList.svelte:84`, `StreamBudget.svelte:33`), so formatting is inconsistent. `index.html` has `lang="en"`.

## Theme

Light and dark both exist. Light is default; there is no `prefers-color-scheme` follow. Choice is stored server-side as a per-user preference (`always` = light, `never` = dark) and loaded after sign-in (`FE/src/lib/theme.ts`, `FE/src/App.svelte`). Toggle lives in Settings > Appearance (`FE/src/components/settings-tabs/AppearanceTab.svelte`), not in the shell. `<meta name="color-scheme" content="light dark">` in `index.html`.

## Dependencies

- Runtime: none besides `svelte` (all `package.json` entries are devDependencies: svelte 5.59, vite 8, typescript 6, vitest 5, testing-library, eslint, svelte-check, jsdom).
- No component library, no CSS framework, no icon package, no chart library, no font files.
- CSP3 per-request nonce placeholder in `index.html`, so no inline scripts/styles beyond nonced ones.

## Screenshots available (not inspected)

`Lorica/docs/screenshots/`: `overview.png`, `overview-guide.png`, `routes.png`, `routesDrawer.png`, `security.png`, `system.png`. `Lorica/docs/assets/`: `lorica-logo.png`. Captions in `Lorica/docs/dashboard.md`. No dedicated design or UX document exists in `Lorica/docs` beyond `dashboard.md` (page inventory).

## Reusable as-is vs Lorica-specific

Reusable as-is:
- The token set in `app.css` lines 7-165 (both themes, `-subtle`/`-text`/`-fill` split) and `app-contrast.test.ts` with it.
- Global primitives: buttons, forms, tables, badges, status dots, banners, empty state, loading, modal shell.
- `ConfirmDialog`, `Toast` + `toast.ts`, `Card`, `StatusBadge`, `Placeholder`, `HelpModal`/`FieldHelpButton`, `SettingsSaveBar`.
- Helpers: `modal-focus.ts`, `visible-interval.ts`, `router.ts`, `chunk-reload.ts`, `theme.ts` (needs a preferences API).
- Patterns: sidebar shell with grouped sections, drawer-with-tabs editor, collapsible settings with per-section save, role-hidden controls, activity-only session renewal.

Lorica-specific or needing rework:
- Nav items, icons set, section groups, fleet bar, log-store banner, cluster/break-glass semantics.
- RouteDrawer/StreamDrawer contents, nginx wizard, CountryPicker/world map, CertExpiryBadge thresholds (cert concept may carry over to Tabellarius TLS/ACME).
- Hardcoded secondary accent palette (not themed, not contrast-tested).
- Theme preference encoding (`always`/`never`) is a reuse of a prompt-preference vocabulary, awkward for a fresh product.
- Gaps to fix rather than copy: no i18n, mixed locale formatting, Inter/JetBrains Mono declared but not shipped, no `prefers-color-scheme`, no responsive shell (a webmail needs one), missing `aria-current`/toast live region, dead `.theme-transitioning` rule.
