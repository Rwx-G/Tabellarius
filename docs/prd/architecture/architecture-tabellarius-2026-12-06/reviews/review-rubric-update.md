# Rubric review: spine update of 2026-12-06 (epic breakdown and UX sync questions A1 to A7)

Reviewer: rubric walker (good-spine checklist, `reviewer-gate.md`).
Scope: whole spine, focus on the ADs amended today (AD-2, AD-3, AD-4, AD-6, AD-7, AD-8, AD-9, AD-12, AD-13, AD-16, AD-23, AD-24, AD-31, conventions), checked against PRD FR-10, FR-11, FR-15, FR-17, FR-21, FR-22, FR-45, FR-69, FR-73, FR-75, NFR-23, NFR-27 and epics stories 1.8, 3.7, 3.11, 6.2, 11.3, 11.4, 13.x first-run, 17.6, 17.7.

## Verdict

Revise before finalizing. The update closes every question it set out to close, the AD-2 allow-list stays acyclic with the new `dnscheck -> acme` edge, the removed edges (`content -> sandbox`, `imap -> queue`, `admin -> fetch`) are consistent across AD-2, AD-13, AD-19 and AD-25, and the commit scope map covers every crate. But four amendments introduce or leave a divergence point the level below will hit: the AD-31 guard scope contradicts itself on pre-session routes, the AD-31 "closed" exemption list misses whole route classes, the AD-6 import rule only covers the first import pass, and the AD-7 draft exception is scheduled for acknowledgment after the IMAP story that implements the lifecycle. No critical findings.

Counts: critical 0, high 4, medium 7, low 10.

## High

### H1. AD-31 guard scope contradicts itself on pre-session routes

- **Location:** AD-31 Guard and Exemptions; `.memlog.md` decisions "AD-31 guard scope" and "A2 pre-session routes".
- **Finding:** Guard reads "every state-changing request authenticated by a session cookie needs the custom header and an `Origin` equal to the serving host". Exemptions then say the sign-in and Activation link redemption routes are "under the guard". Those requests carry no session cookie, so under the Guard sentence the guard does nothing for them. Story 11.3 tests the guard only "with a valid session"; story 11.4 and the first-run story (lines 3627 to 3628 of `epics.md`) expect it on cookieless routes. One implementer builds "check if a session cookie is present" and leaves sign-in and redemption open to login CSRF (an attacker signs the victim into the attacker's account, or posts a password to a leaked link from another origin); another builds "check every non-GET request". The rule does not prevent the divergence it names ("each app writing its own CSRF guard or exemption").
- **Fix:** Rewrite Guard as: "every state-changing request on a router the binary mounts needs the custom header and an `Origin` equal to the serving host, whether or not it carries a cookie, except (a) a request authenticated by an `Authorization` header and carrying no session cookie, and (b) the RFC 8058 POST. A request carrying both a cookie and `Authorization` is refused." Keep "under the guard" in Exemptions, which then means something.

### H2. AD-31 "closed list" of routes answering without a session is not closed

- **Location:** AD-31 Exemptions, router test sentence; AD-16 Origins and First run.
- **Finding:** The list names pre-session routes, the RFC 8058 POST, health and the presentation route, and the router test asserts "every route without a session is on this list". AD-16 and the PRD require other session-less routes that are not on it: the first-run page and its POST routes (FR-1, AD-16 First run, one-time token), every content-origin route (signed URLs, AD-16 Untrusted HTML), autoconfig and the MTA-STS policy (AD-16 Origins), ACME HTTP-01 and the port 80 redirect (runtime view), the static SPA shells and assets the sign-in pages load, and metrics behind its token (conventions). As written, the router test cannot pass, so each story will add its own exemption, which is what the rule exists to stop.
- **Fix:** Restate the list by class: (1) pre-session routes authenticated by the credential or token they carry (sign-in, Activation link redemption, first-run with its one-time token), under the guard; (2) capability-URL routes authorized only by a signed token, no cookie, GET only except the RFC 8058 POST (content origin, one-click unsubscribe); (3) public static routes, GET and HEAD only (app shells, hashed assets, autoconfig, MTA-STS policy, ACME HTTP-01, port 80 redirect); (4) health on the admin listener; (5) metrics behind its scoped token. Make the router test assert that every route without a session belongs to one declared class, and that classes 2 to 5 have no state-changing method other than the RFC 8058 POST.

### H3. AD-6 raises the account `seq` above the source HIGHESTMODSEQ only before the first imported membership

- **Location:** AD-6 Rule, import sentence; FR-73, FR-75; stories 6.2 (line 3148) and the Cutover story (lines 5728 to 5742).
- **Finding:** FR-75 and epic 6 repeat delta imports until the Cutover, and the Cutover record holds a final delta. Between the first import and the final delta, users keep working on Dovecot, whose HIGHESTMODSEQ keeps rising, while the Tabellarius account `seq` rises only with local ops. A client that last synced with Dovecot after the first pass can then see a HIGHESTMODSEQ lower than the one it cached, which RFC 7162 forbids and which clients answer with a full resynchronization, the exact failure FR-73 excludes. The rule says "before the first imported membership" and nothing about later passes.
- **Fix:** Replace with: "At the start of every import pass, the first and every delta including the final one, `migrate` raises the account `seq` above the highest source HIGHESTMODSEQ read in that pass, by a `store` op carrying that value, before writing that pass's memberships." Add a Cutover-story acceptance test where the source HIGHESTMODSEQ grows between passes.

### H4. AD-7 draft exception is acknowledged "before story 17.6", but the IMAP lifecycle ships in story 3.7

- **Location:** AD-7 Rule (`[ASSUMPTION]` on the Drafts exception); Deferred, "Owner calls from the epic breakdown", AD-7 item.
- **Finding:** The exception applies "on every protocol". Story 3.7 (epic 3, week 8 slice, MVP-A) implements IMAP EXPUNGE of a last membership as "moves to Trash" with no Drafts case, and Thunderbird's draft autosave (APPEND new, `\Deleted` plus EXPUNGE old) hits that path from the first IMAP slice. With the acknowledgment deadline set at the MVP-B JMAP story, IMAP is built and shipped under the base rule and JMAP later under the exception, so the two protocols disagree on drafts for a whole phase, which is the divergence AD-7 exists to prevent. This is also a checklist miss: an item under Deferred lets two units diverge.
- **Fix:** Move the acknowledgment deadline to "before story 3.7 (IMAP lifecycle)", and add the Drafts case to story 3.7's acceptance criteria (a `\Draft` message whose last membership is the Drafts-role Mailbox is destroyed on EXPUNGE, the same as JMAP destroy in 17.6). If the owner refuses, story 17.6's assumption is dropped instead, before either story starts.

## Medium

### M1. Push connections renew the idle timer

- **Location:** AD-31 Sessions; FR-22 ("background polling never renews a session"); story 17.7.
- **Finding:** Renewal is "by authenticated requests without the polling header". Browsers cannot set custom headers on EventSource or WebSocket requests, so the Webmail's cookie-authenticated push connection, and every reconnect, counts as activity and keeps a User session alive indefinitely. Story 17.7 does not address renewal.
- **Fix:** Add to Sessions: "push connections (EventSource, WebSocket upgrade) and their reconnects never renew; only requests without the polling header that are not push, and the activity route, renew."

### M2. Step-up list omits Forwarding and recovery codes

- **Location:** AD-31 Step-up; FR-21 ("Creating or changing Forwarding or a redirect, creating an App password, changing the password, changing or disabling 2FA, regenerating recovery codes ... Changes made on the web require re-authentication").
- **Finding:** The list names 2FA, App passwords, password change and external redirect confirmation. User Forwarding is not a Sieve redirect and is missing; recovery code regeneration is arguably under "2FA" but not named. The step-up decorator is per route, so an implementer of the Forwarding route reads this list and leaves it out.
- **Fix:** Name them: "2FA changes and recovery code regeneration, App password creation, password change, creating or changing User Forwarding, external redirect confirmation". Better, bind the list to FR-21's bullet by reference so it cannot drift.

### M3. No spine rule for the enrollment-pending principal

- **Location:** AD-12 (acceptance matrix), AD-31 Sessions; FR-10 (reset link on a 2FA account never opens a session), FR-11 (new Administrator enrolls TOTP before any other page); story 11.4.
- **Finding:** `auth` owns the principal type, yet the spine does not say what a redeemed link yields: a session restricted to TOTP enrollment (new Administrator, or after a 2FA reset), a full portal session (User without 2FA, FR-10), or nothing (reset link on a 2FA account). Story 11.4 invents "must enroll TOTP before any other admin route answers" for the admin surface only; the portal and the Webmail will each decide alone, and an Administrator who abandons enrollment after setting a password has an undefined sign-in path.
- **Fix:** Add to AD-12: "Redemption yields one of three outcomes decided by `auth`: an enrollment-only principal (Administrator without TOTP, or any account whose 2FA was reset and whose policy requires it), accepted by the enrollment and sign-out routes only; a full session (User with 2FA off); no session (2FA on). Password sign-in of an Administrator without enrolled TOTP yields the same enrollment-only principal."

### M4. Activation link mail has no crash rule, and cannot be an intent

- **Location:** AD-13 (Activation link mail), AD-27 (cross-store flows), AD-12.
- **Finding:** Issuing the link commits in `global.db`; sending it enqueues in `queue.db`. AD-27 says cross-store flows are intents, but the intent would need the plaintext link, which AD-12 forbids storing. A crash between the two commits leaves a pending link that was never mailed, or (if the order is reversed) mail with a link that does not exist. Two stories (11.10, 11.11) will pick different orders.
- **Fix:** State in AD-13: "Activation link mail is enqueued after the link commit and is not an intent; a crash in between leaves a pending link without mail, shown pending in the console, and the Administrator reissues it." Alternatively derive the token as HMAC(server key, intent id) under the `activation-link` label so the intent can regenerate it; the first is simpler and matches the shown-once model.

### M5. AD-3 leaves no write path for journal, derived and ephemeral tables

- **Location:** AD-3 Rule ("Only `store`, `vfs` and the owning crates' `apply` code touch SQLite ... except `migrate`'s `apply` code"); AD-4 owner table; AD-17 classes.
- **Finding:** Journal tables (sessions, security events, import jobs and reports, delivery attempts, DMARC rows, rejection log), derived rows built by builders and ephemeral state are written outside any op `apply` (AD-17: journal is "outside the op log"). Read literally, the amended AD-3 forbids `migrate` from writing its own import reports and `auth` from writing sessions. Implementers will either route journal writes through fake ops or hold a connection, the two outcomes AD-3 prevents.
- **Fix:** Replace the `apply` clause with: "Only `store`, `vfs` and the owning crate's code given a `store::Tx` (op `apply`, derived builders, journal and ephemeral writers registered for its tables) touch SQLite; `migrate` is the one L4 crate given such a `Tx`, for its own tables only."

### M6. Presentation route on the admin listener conflicts with FR-69 and story 11.4

- **Location:** AD-23 (public settings), AD-31 Exemptions ("one read-only presentation route per surface"); FR-69 ("Every request to the Admin console and the admin API is authenticated, including from loopback"); story 11.4 (allow list "holds only the pre-session routes ... and the FR-90 health routes").
- **Finding:** The new unauthenticated route on the admin listener is a reading of FR-69 that is neither tagged nor in the Deferred owner list, and the existing story 11.4 router test would fail on it.
- **Fix:** Drop the route and inject the public settings into the app shell HTML at serve time, which is already rendered per request for the CSP nonce (AD-16); the sign-in, activation and setup pages then read them with no extra route on either surface. If the route stays, tag it as a PRD reading and add a story 11.4 update to the Deferred list.

### M7. Sessions are journal class, so an acknowledged revocation can be lost

- **Location:** AD-4 (`global.db | sessions | auth | journal`), AD-17 (journal: group commit at most every second).
- **Finding:** Revocation from the Security page (FR-21), "a reset link ends their sessions" (FR-11), password change ending other sessions (story 11.4) and suspension are security actions acknowledged to the user. With a group commit up to one second behind, a crash in that window revives the revoked session after restart.
- **Fix:** Keep session creation and renewal in the journal, but make session ending durable before the reply: either a `RevokeSessions` op on an op-logged revocation table (session ids or a per-principal `revoked_before` timestamp) or an explicit synchronous commit for revocations, stated in AD-31 Sessions.

## Low

### L1. AD-30 root-only list omits the Administrator password reset link

- **Location:** AD-30 CLI principals; FR-11, FR-89; story 11.4 (`tabellarius admin administrator reset-password`, `LocalPeer { uid: 0 }` only).
- **Fix:** "root-only actions (Administrator 2FA reset, Administrator password reset link, key rotation)".

### L2. `server.keys` uses a class AD-17 does not define

- **Location:** AD-4 (`server.keys` class "key file, outside the op log"), AD-17 class table ("every table, file kind and log stream registers ... class"); also `.lock`, `spool/`, blob files.
- **Fix:** Add a `key file` (and `file`) class to AD-17, or state that file kinds register category, retention and deletion hook but no class. Also name `server.keys` in the AD-26 manifest so restore verifies it with the rest of the set.

### L3. Activation link token properties are not fixed

- **Location:** AD-12 (Activation links), AD-9 (closed HKDF labels).
- **Fix:** State: at least 128 bits of entropy (as FR-19 for App passwords); the stored keyed hash records the server DEK generation it was computed under, so a server DEK rotation does not invalidate pending links; failed redemptions count in the AD-12 rate limiter.

### L4. FR-15 reading is not listed with the PRD readings

- **Location:** AD-8 Quota; Deferred, owner calls.
- **Finding:** FR-15 says the end-of-data temporary error applies "otherwise"; AD-8 delivers over quota when several targets share the transaction. The reading is sound (one end-of-data reply per SMTP transaction) but untagged, unlike the FR-87, NFR-18 and NFR-22 readings next to it.
- **Fix:** Add it to the "Owner calls from the epic breakdown" list with its cost (one message may overshoot a full Mailbox by up to the maximum message size).

### L5. Capability map not updated for the amendments

- **Location:** Capability to Architecture Map.
- **Fix:** FR-9 to FR-16 row: add `auth` and AD-12, AD-31 (Activation links). FR-17 to FR-23 row: add AD-24 (embedded password list). NFR-27 to NFR-29 row: add AD-23, AD-31 (public settings).

### L6. "First Hosted domain" and bounces of Activation link mail

- **Location:** AD-13 Activation link mail.
- **Fix:** Define "first" as the oldest existing Hosted domain by creation; when none exists, the link is only shown. Send with DSN `NOTIFY=NEVER` (or `RET=HDRS`) so a bounce never carries the link back into a local Mailbox.

### L7. Seq jump at import leaves a gap in the op log sequence

- **Location:** AD-6 import op, AD-5 envelope `seq`, AD-11 watermarks.
- **Fix:** State that `seq` may jump (the raising op carries its target value and replay reproduces it) and that consumers and `tabellarius check` compare positions, never assume contiguity.

### L8. Activation link residue after redemption

- **Location:** AD-12, AD-17; FR-10 ("the server keeps no record of who issued a spent link").
- **Finding:** The issuing op, with its `actor` and the keyed hash, stays in the `global.db` op log and backups until truncation.
- **Fix:** Record in the AD-17 registry row that this residue is bounded by op log truncation at the next verified backup and by backup retention, as AD-26 already does for destroyed-account residue.

### L9. Stack row uses "invitation links"

- **Location:** Stack, `qrcode` row.
- **Fix:** Use the glossary term "Activation links".

### L10. Admin listener scheme and tunnel port are implicit

- **Location:** AD-16 Origins (Administrator Activation links), AD-31 Guard (`Origin` equal to the serving host), AD-31 cookies (`__Host-`, `Secure`).
- **Finding:** On loopback the admin listener serves plain HTTP (story 11.4 assumption); `__Host-` cookies and the `Origin` check then rely on browsers treating `http://127.0.0.1` as secure and on the tunnel's local port matching the listener port.
- **Fix:** State that the loopback admin listener is plain HTTP on a loopback origin, that the returned `ssh -L` command maps the same local port, and that the guard compares `Origin` with the listener's configured origin. When the listener is exposed (explicit setting), omit the tunnel command.

## Checklist walk

| Checklist item | Result |
| --- | --- |
| Fixes the real divergence points, misses none | Mostly; H1, H2, M1, M3, M4, M5 are divergence points left open or reopened |
| Every Rule enforceable and prevents its divergence | AD-31 Guard and Exemptions (H1, H2), AD-3 (M5), AD-6 (H3) fall short |
| Nothing under Deferred lets two units diverge | AD-7 draft acknowledgment deadline (H4) |
| Named tech verified current | Yes; `qrcode` 0.15.0 added with owner approval; no other version changes in this update |
| Ratifies brownfield codebase | Not applicable (no code yet) |
| Covers the driving spec | Yes for the cited FRs, with gaps in FR-21 step-up (M2), FR-22 polling (M1), FR-73 delta passes (H3) |
| Parent spine inherited | None |
| Every dimension decided, deferred or open | Yes; deployment, CI, operations, observability and backups remain covered |
