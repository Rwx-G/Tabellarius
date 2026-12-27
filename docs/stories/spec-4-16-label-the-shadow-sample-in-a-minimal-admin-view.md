---
title: 'Story 4.16: Label the Shadow sample in a minimal admin view'
type: 'feature'
created: '2026-12-26'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-14-serve-message-content-from-the-cookieless-content-origin.md'
  - '{project-root}/docs/stories/spec-4-15-run-shadow-mode-on-live-traffic-from-a-trusted-relay.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The sample exists and nobody can label it, so SM-3 cannot be shown.

**Approach:** One page on a loopback listener, opened by a link from the command line. The criteria of story 4.16 apply, as read under Design Notes.

## Boundaries & Constraints

**Always:**

*Workspace*
- `frontend/` has `ui` (tokens, message frame, dialog, toast, catalog) and `admin`, at the versions of the spine. `svelte` is the one entry of `dependencies`, or `pnpm audit --prod` would look at nothing.
- Node and pnpm are in the CI image alone, each by version and SHA-256.
- `crates/admin/build.rs` installs with the frozen lock and builds in `OUT_DIR`, then writes a table of `include_bytes!`: hashed name, type, plain, gzip and brotli bytes. No package runs a script; none younger than a day is taken.
- Without pnpm, `cargo build` fails and names both ways out. With `SKIP_FRONTEND_BUILD` it succeeds, the pages answer 404 and the command says why. The release check refuses a binary without pages.
- PR tier: `svelte-check` with warnings as errors, vitest, audit, licences, and a test that parses each component and refuses `{@html}`, `innerHTML`, a `style` attribute and text outside of the catalog. Release tier: two builds equal byte for byte, `pnpm sbom --prod`.
- First limits: 200 KiB plain in all, 60 KiB of script in brotli.

*Listener and link*
- Protocol `admin`, `127.0.0.1:325` in the packaged bootstrap file: below 1024, so that no other user of the host can have the origin while the server is down. One above is served with a warning. Any address but loopback is refused until 11.4. Its origin is `http://127.0.0.1:<port>`, or the key `admin_origin` behind a TLS proxy on the host. With a port below 1024 it also answers as `http://127.0.0.1:8725`, the end of the tunnel on the computer of the Administrator. Another `Host` gets 421.
- `tabellarius admin shadow label` prints the link, when it ends, and `ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 127.0.0.1:8725:127.0.0.1:325 <user>@<mail host>`, with the link for each side. It first says what would fail: no sample, listener, pages, or certificate for the content host.
- The link is `<origin>/shadow#<token>`: 256 bits, 10 minutes, one use; a new one ends the one before. The page takes it out of the address bar, then posts it. No `GET` uses it up, no log has it.
- When the cookie does not come back, the page says that this browser keeps none here, and names those that do.

*Session and guard*
- `auth` holds one labelling session, in memory, for the `LocalPeer { uid }` that made the link: 15 minutes idle, 8 hours in all. A new redemption, the end of the mode and a restart end it.
- Cookie: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`.
- `GET` never renews. The activity route, at most once a minute, and guarded changes do. The page warns 2 minutes before either end. Each label is saved at once.
- `http` gets the guard of AD-31 and a router builder that takes no route without its class: `Session`, `PreSession` or `Public`. Every change needs `Tabellarius-Request: 1` and the exact `Origin`, with a cookie or without.
- Shell: `default-src 'none'`; scripts by nonce; styles, pictures and requests from `'self'`; frames from the content host alone; `frame-ancestors`, `base-uri` and `form-action` `'none'`; Trusted Types with the policy of Svelte alone; `no-store`, `nosniff`, `no-referrer`.
- Only pages of the sample get the admin origin in `frame-ancestors`.

*Labelling*
1. **One by one, blind.** Every caught message and a tenth of the rest, in one queue: by draw number, times ten for the rest. Shown: sender, recipients, subject, date, names of files, the message in its frame. Score, signals and decision have a route of their own, which refuses until there is a label.
   - `s` **Spam**, `w` **Wanted**: saved, next message. `k` **Skip**: at the end. `z`, Control+Z **Undo**: one gesture, up to 20.
   - A switch turns the letters off; they do nothing in a text field. A click in the message gives it the keyboard: the page says so, and how to come back.
2. **The rest of a week, from a list.** Only messages that would have reached the Inbox, which the page says, once the queue has none of the week. 100 at a time by draw, sorted by sender within the page: sender, subject, first words, a box **Spam**. After the last row: "Label 3 spam and 97 wanted". It sends the ids on the screen, never "all"; one undo takes them back.
3. **Where you and the filter differ,** with score, signals and layers. A label can change until the mode ends.
- The sample keeps whether a message was opened, how its label was given, and whether it changed after the decision was shown.
- What was not saved is kept and offered again, with what is ticked by then. A label whose answer was lost is the page's own and is replaced; one of another window stays, is named, and can be changed. An undo whose answer was lost looks first, and asks once more.
- After 2 seconds without an answer the page says that the server is slow, and that a key was not taken.
- Every page says "212 of 300 labelled, 38 of 50 spam".

*Report,* the same in the view and in `tabellarius admin shadow report`
- Each ISO week: copies, messages in the sample, share of the Inbox and of the caught labelled, missed spam, false positives, those from Known correspondents, share not evaluated by layer with causes.
- Missed spam is a plain count only when all is labelled. Otherwise it comes with the most there may be at 95 percent, by the hypergeometric law over the messages of the week, in a bound that holds at every look: whoever stops at the best moment is not told more than is so. A week with a message that was opened and has no label gives no numbers until it has one, in the view and in the command. A copy that is not in the sample counts as spam that may have been missed. When some are not in the sample, the week has as many messages as Inbox verdicts, never too few.
  - "All 520 messages that would have reached the Inbox are labelled. 1 was spam."
  - "52 of 520 are labelled, and none was spam. Up to 28 may have been missed (95 percent confidence). Label 370 more to show that it is 1 at most."
- SM-3 is *shown*, *not met* or *not shown yet*, by condition: 14 days, 300 labels, 50 spam, one missed at most in every week, no Known correspondent caught, every caught message labelled.
- "No message came from a Known correspondent: no account knows anybody before mail and contacts are imported. That none was caught proves nothing." SM-3 is not shown while this stands.
- Always: "This is about mail the live server let in. What it refused during SMTP is not here." "N labels were given from the list, by sender, subject and first words." "N labels were changed after the filter's decision was seen."
- The report kept at the end has all this.

*Audit and privacy*
- `content` alone gives a URL of the sample, for an actor, after `audit::record`. One entry covers the next 50 messages shown, opened or listed: who, when, "up to 50 messages". No entry, nothing shown. So is the use of a link.
- No sender, subject or message id in an address, a title, a log or browser storage. Files are named, never offered.

*Look, language, access*
- `tokens.css` alone holds values, those of the final `DESIGN.md`; a test compares them and computes the contrasts. Light and dark follow the system.
- English, in one JSON catalog with parameters and `Intl.PluralRules`. French is one more file (11.1).
- WCAG 2.2 AA: native controls, one status region, focus on the heading of the new message, never colour alone. One column at 320 pixels, tables scroll in their own container.

**Never:** another origin than the content host; Node on the host of a User; `localStorage`, but for the switch of the letters; the console, accounts or settings.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Link used, late, replaced, unknown | redemption | one answer, with the command to run | 403 |
| No session, from loopback | any `Session` route | refused | 401 |
| No header; `Origin` missing or other | a change | handler not run | 403 |
| Decision before the label | any | refused | 409 |
| Mode ended, or message gone | next gesture | says so; the kept report, or the next message | 404 |
| Audit log refuses | open a message | not shown | 500, names the check |
| Content host out of reach | frame empty | subject and first words stay; a line says what to check | N/A |

</frozen-after-approval>

## Code Map

- `crates/http/src/web.rs`; `crates/auth/src/link.rs`; `crates/tabellarius/src/bootstrap.rs`, `listeners.rs`, `shadow_reports.rs`
- `crates/content/src/urls.rs`: anybody can sign for the sample today; `serve.rs:148` the policy
- `crates/spam/src/shadow/sample.rs`, `report.rs` (`SampleCount` lacks Known correspondents), `family.rs:120`
- `crates/admin/src/shadow.rs`; `crates/audit/src/lib.rs`; `docker/ci.Dockerfile`; `scripts/check.sh`

## Tasks & Acceptance

**Execution:**
- [x] `docker/`, `scripts/`, `frontend/`, `crates/admin/build.rs` -- workspace and gates
- [x] `crates/types`, `crates/auth`, `crates/http` -- limits, session, guard, router builder, shell
- [x] `crates/spam` -- queue, list, three columns, bound, kept report
- [x] `crates/audit`, `crates/content` -- two actions; the form for the sample
- [x] `crates/admin`, `crates/tabellarius` -- routes, listener, `label`, `report`
- [x] `tests/e2e` -- `run.sh labeling`, nightly
- [x] `dist/`, `docs/operations/`, threat model, `docs/testing.md`, spine, epics, PRD NFR-28, `CHANGELOG.md`

**Acceptance Criteria:**
- Given every route, listed by the builder, when asked without a session, then only `Public` and `PreSession` ones answer, and every change refuses a request without the header or the origin
- Given 1,000 drawn messages, when the queue is cut anywhere, then its share of caught ones is that of the whole within chance, and no answer before a label tells the decision
- Given a week labelled until the bound is lowest, then the missed spam is above it in 5 percent at most, by exact count
- Given 300 messages opened, then the audit log has 6 entries for them and one for the link
- Given a kill after a label was acknowledged, then the label is there and the session is not
- Given the printed `ssh` command against an OpenSSH server, when the link is opened in Chromium and Firefox, then 20 messages are labelled and undone by keyboard alone, and the view and the command report the same
- Given WebKit, then the same passes with `admin_origin` behind TLS; over loopback it passes, or the page says that the cookie was not kept
- Given each view, light and dark, at 320 and 1280 pixels, then axe finds nothing at A and AA, only tables scroll sideways, and no request leaves the two hosts

## Design Notes

**Read in sources on 2026-12-26:**
- `__Host-` on `http://127.0.0.1`: Chromium from 138 (Edge has its engine), Firefox today. Safari takes `Secure` on loopback since 27.0, not in 26; its notes do not name prefixes, and Playwright's WebKit on Linux is another port: one try on a Mac is owed.
- `127.0.0.1` is the only IP a CSP matches, hence no `::1`.
- The tunnel does not carry the frame: the browser needs the public DNS, port 443 and certificate of the content host.
- A cookie has no port: other services on 127.0.0.1 of that computer receive it. Hence a session that opens this view alone.

**Criteria read otherwise than written:**
- *Score, signals, decision:* after the label. Before, a tired reader confirms them and SM-3 measures agreement.
- *Both kinds in the order of the draw:* one mixed queue, or the heading tells.
- *Each opening recorded:* in blocks of 50; 300 entries hide the rest of the log.
- *`rust-embed`:* the table does it, with no crate.
- *Previous Safari:* 27 or later over loopback, until Safari 28.
- *No design contract yet:* there is one. It has no single letters in the console; this view does, with the switch WCAG 2.1.4 asks for.
- *SBOM:* none for Rust yet; this makes that of the frontend.

**New packages, tools alone:** vitest 5.1.2 (MIT); axe-core 4.14.1 (MPL-2.0), in the harness. Vite brings `lightningcss` (MPL-2.0). The licence check takes these two by name, for tools only. TypeScript stays at 6.0.3.

**Not proved:** Playwright has one version of each engine; the previous major rests on the build target.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `release`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh labeling`, `browser`, `shadow` -- expected: exit 0

**Built otherwise than written:**
- *The bound:* a confidence sequence for draws without replacement, not the bound of one look: who reads it on the way and stops when it pleases was wrong more than one time in twenty. It takes some 5 percent more labels.
- *A week is told* once it is over, copies under way included, and nothing of its queue is left without a label. Until then the report has no numbers of it, Differences and the list have none of it, and the status never tells a decision. What was told is marked, on every message of the week: a label that changes, or comes, after that is known as one after the decision was seen. So the report is asked for with a `POST`, on the view and on the socket. No gesture closes a week.
- *The list is not blind*, and cannot be: it has only what would have reached the Inbox. The guide says what that means for the figure.
- *A label* goes with the one the page believes is there. When another window gave another one, that stays and is said.
- *A page that was not opened by its link* shows a button before it asks for anything, since a link in a message can have the address of the view.
- *The listener `admin`* does not stop the start when its port is taken. It is tried again, and no link is given until it is open.
- *What hyper answers itself*, to a request it cannot read, has none of the headers and no body either.
- *Node* is 26.15.1. The tests and scripts of the frontend are not type-checked: that needs `@types/node`.
- *vitest and axe-core* came after the rest, once the owner had accepted them. Vitest has no page to click in without another package, so its tests run in the Chromium of the e2e image, in the PR tier, on the pages as they are built. What the views share is still tested on the runner of Node, compiled as for a server. The axe pass is in `run.sh labeling`. The license of axe-core is checked by name on the lock file of the harness, and that of `lightningcss` by `scripts/check_npm_licenses.py`.
