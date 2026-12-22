---
title: 'Adversarial divergence review of the 2026-12-06 spine update'
reviewed: 'ARCHITECTURE-SPINE.md (status draft, updated 2026-12-06) and .memlog.md entries 53 to 86'
lens: 'Build two units one level down that each obey every AD to the letter yet still build incompatibly: clashing shared-data shapes, two owners of one entity, conflicting state-mutation paths. Each pair is a hole to close with a new or tightened AD.'
author: 'Romain G.'
date: '2026-12-06'
---

# Adversarial divergence review of the spine update

## Verdict

**Not ready for parallel builders.** The amendments close the questions they were written for, but seven of them open or leave a hole where two stories built by different people, each obeying every AD as written, produce incompatible results. None is critical (each would surface in a nightly drill, a restore or a security test before release), but four of the seven are security or durability holes that would ship silently if the drill that catches them is skipped or arrives late. Close the seven high pairs with the AD fixes below, then rerun this lens on the amended text.

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 7 |
| Medium | 9 |
| Low | 6 |

Severity scale: **critical**, a silent loss of mail or of a security property that no planned test catches; **high**, a loss or security break that ships unless a specific late test (restore drill, nightly kill loop) happens to cover it, or an AD whose own acceptance test cannot pass; **medium**, an incompatibility caught in CI or review but forcing an ad hoc per-story decision of the kind the spine exists to prevent; **low**, a wording gap with a narrow or cosmetic impact.

## Method

Each amendment area named in the brief was attacked by picking two stories from `docs/prd/epics.md` that land in different epics (so plausibly different builders), reading their acceptance criteria, and checking whether both can obey every AD and still disagree on a shape, an owner or a mutation path. Stories still carrying a pre-amendment `[ASSUMPTION]` (6.2, 7.2, 14.2, 17.6, 17.8, 18.8, 18.11) were read against the amended AD, since a builder will read both.

## Summary of pairs

| Id | Severity | Area | Unit A | Unit B | AD to fix |
| --- | --- | --- | --- | --- | --- |
| H1 | High | Keyed hashes vs server DEK rotation | 15.1 / 3.3 / 3.1 (`directory`, `auth`) | 1.11 DEK rotation (`store`) | AD-9, AD-12 |
| H2 | High | `server.keys` in backups and rotation | 12.4 backup, 12.6 restore | 1.10 / 7.1 / 7.2 key bootstrap and rotation | AD-9, AD-26, AD-17 |
| H3 | High | Session revocation durability | 11.3 / 11.4 revocations (`auth`) | 12.4 incremental backup, 1.13 journal class | AD-4, AD-31, AD-26 |
| H4 | High | Session idle timer vs push | 17.7 JMAP push, 18.2 Webmail live updates | 11.3 / 11.4 idle timer | AD-31 |
| H5 | High | Imported MODSEQ on delta runs | 6.2 delta and 14.2 final delta (`migrate`) | 3.8 CONDSTORE and QRESYNC (`imap`, `store`) | AD-6 |
| H6 | High | Import idempotency mapping | 6.2 import mapping (`migrate`) | 1.13 journal class, AD-4 table placement | AD-4, AD-3, AD-17 |
| H7 | High | Closed list of routes without a session | 4.14, 2.8, 15.14, 7.8, 4.16, 17.1, 16.9 | 11.3 / 11.4 router tests | AD-31, AD-23 |
| M1 | Medium | Pre-session routes "under the guard" | 4.16 guard layer (`http`) | 11.3 / 11.4 sign-in and redemption | AD-31 |
| M2 | Medium | Activation link surface binding | 11.7 portal activation page | 11.4 Administrator links | AD-12, AD-31 |
| M3 | Medium | JMAP Identity across two stores | 17.8 `Identity/set` (`jmap`) | 18.14 Send-as settings, 2.5 grants, 15.1 Masked aliases | AD-4, AD-6 |
| M4 | Medium | Stored signature sanitizer rewriter | 17.8 `htmlSignature` (`jmap`) | 18.14 signatures (`admin` account API) | AD-16 |
| M5 | Medium | `migrate` owns op-logged tables without `audit` or `alert` | 6.1, 14.2 (`migrate`) | 1.1 `layers.toml` check | AD-2, AD-18 |
| M6 | Medium | AD-7 lifecycle on Import removals | 6.2 delta mirror (`migrate`) | 3.7 / `store` lifecycle | AD-7 |
| M7 | Medium | Imported Mailbox import point | 6.2 import (`migrate`) | 3.8 QRESYNC (`imap`) | AD-6 |
| M8 | Medium | External address in the audit chain | 11.11 Activation mail audit entry | 12.5 destruction, AD-18 pseudonyms | AD-13, AD-18 |
| M9 | Medium | Admin listener origin | 11.4 link and tunnel command | 4.16 guard Origin check, 7.9 reverse proxy | AD-16, AD-31 |
| L1 | Low | `server.keys` lifecycle class | 1.13 registry | AD-4 `server.keys` row | AD-17 |
| L2 | Low | `seq` jump from the import raise | 6.2 raise op (`migrate`) | 1.11 / 1.14 / AD-11 consumers | AD-5, AD-6 |
| L3 | Low | Draft exception evaluation order | 17.5 JMAP patch | 3.7 IMAP STORE then EXPUNGE | AD-7 |
| L4 | Low | Activation token in request logs | 11.11 link format | `http` tracing convention | AD-13, Conventions |
| L5 | Low | Password list fetched at build time | 3.11 build step | 1.2 locked offline CI build | AD-24 |
| L6 | Low | Activation mail body in DSNs and backups | 11.11 send through `send_system` | 5.4 DSN, 12.4 backup of `queue/blobs/` | AD-13 |

## High

### H1: Keyed-hash lookup records do not survive a server DEK rotation

**Units.** A: story 15.1 (`directory`) stores a deleted Masked alias as a permanent refusal record holding only a keyed hash of the address under a key derived from the server DEK; story 3.3 (`auth`) stores App passwords as HMAC under a server-DEK-derived key; story 3.1 stores Activation links the same way (AD-12, label `activation-link`); story 11.3 stores session cookie hashes, 11.5 API token hashes, 11.2 recovery codes, 5.1 Sending identity credentials. B: story 1.11 (`store`) implements server DEK rotation, which AD-9 names explicitly ("replaced ... on KEK or server DEK rotation").

**How each obeys.** A derives its MAC key from the server DEK through an HKDF label from the closed list, exactly as AD-9 Hierarchy requires ("every working key is derived from a DEK with HKDF-SHA-256"). B rotates the server DEK and "keeps several generations live until no item names the old one" (AD-9). AD-9 Items requires a key generation only on "every encrypted item"; a keyed hash is not an encrypted item, so A stores none, and B correctly finds no item naming the old generation.

**Incompatibility.** After B retires the old generation, every lookup in A computes the hash under the new key and matches nothing: App passwords, Sending identity credentials, API tokens and sessions all stop authenticating at once, and pending Activation links become unredeemable. Worst, the Masked alias refusal records of 15.1 silently stop refusing, so a deleted Masked alias is reissuable and its address falls through to the Catch-all, breaking FR-14's "never issued again" with no error anywhere. The hash cannot be recomputed under the new key because the plaintext is gone by design.

**Severity.** High. Server DEK rotation is rarely exercised and no planned test combines it with keyed lookups.

**AD fix.** Add an AD-9 bullet **Keyed lookups**: "A keyed hash used for lookup (credential verifiers, session and token hashes, Activation links, refusal records) records the key generation it was computed under, and a lookup tries every live generation, newest first. A server DEK generation is not retired while a keyed-hash row names it; rows with a bounded life (sessions, links, tokens) simply expire. Permanent lookup records (Masked alias refusal records) use a random server lookup key wrapped like a DEK that never rotates, mirroring the per-account blob-id key." Add `activation-link` and the refusal-record label to the list of labels whose rows carry a generation.

### H2: `server.keys` has no defined place in a backup set, and two stories re-wrap the server DEK in two places

**Units.** A: story 12.4 (backup) seals "server sets under the server DEK" (AD-26 Manifest) and story 12.6 (restore) restores from a full set plus incrementals with the Recovery bundle. B: stories 1.10, 7.1 and 7.2 (`store`, `tabellarius keys`) create and rotate the server DEK; 7.2 says the server DEK "in the `global.db` keyring" is re-wrapped "by `store` keyring ops", and 7.1 verifies the bundle by unwrapping "the server DEK in the keyring".

**How each obeys.** A follows AD-26 literally: every server-side file in a set is sealed under the server DEK, and AD-9 says `server.keys` is "copied into every backup set", so `server.keys` goes into the server set and is sealed with it. B follows AD-9: `server.keys` is rewritten atomically outside the op log, while per-account DEK generations are keyring ops; 7.2 and 7.1, written before the amendment, still treat the server DEK as a keyring row, which AD-9 no longer forbids in words because it never says the keyring holds no server DEK copy.

**Incompatibility.** (1) A circular seal: restore needs the server DEK to open the server set, and the server DEK is inside it, so every backup is unrestorable; the restore drill of 12.6 is the first place this fails. (2) An incremental set copies only op-log tails (12.4), so a server DEK rotation between a full and an incremental set leaves the incremental sealed under a generation that no `server.keys` copy in the chain holds. (3) Two re-wrap paths: a builder of 7.2 writes keyring ops for the server DEK while `store` rewrites `server.keys`; a crash between them, or a retirement that reads only one location, retires a KEK generation still needed by the other.

**Severity.** High. Backups that cannot be restored are the failure mode FR-63 and SM-2 exist to rule out.

**AD fix.** In AD-26 Manifest: "`server.keys` is copied into every set, full or incremental, as the KEK-sealed file it is, outside the server-DEK seal; the manifest lists it with its digest and the server DEK generations it holds, and is itself MACed under the server DEK so restore checks it after unwrapping. A server DEK rotation and a backup barrier are serialized." In AD-9 Hierarchy: "The server DEK exists only in `server.keys`; the `global.db` keyring never holds it. KEK rotation is complete only when `server.keys` and the keyring both name the new generation; retirement reads both." Update stories 7.1 and 7.2 to name `server.keys` instead of the keyring.

### H3: Session revocation lives in the journal class, so a crash or a restore brings revoked sessions back

**Units.** A: stories 11.3 and 11.4 (`auth`) revoke sessions on sign-out, password change ("their other sessions end"), Administrator reset, disable and delete ("sessions end at once"). B: story 1.13 implements the journal class ("batched with group commit at most every second, outside the op log and replay"), and story 12.4 builds incremental sets from "op-log tails since the previous manifest".

**How each obeys.** A writes sessions in the AD-4 `sessions | auth | journal` row, so a revocation is a journal delete. B implements journal exactly as AD-17 defines it and copies only op-log tails into incrementals, exactly as AD-26 says.

**Incompatibility.** A revocation acknowledged to the User can be lost in the one-second group-commit window if the process dies, and is always lost across a restore from a full set plus incrementals: the restored `sessions` table is the one in the last full snapshot, so every session revoked since then, including the ones ended because a password was compromised, works again on the restored host. The password change itself is op-logged and survives, which makes the outcome worse: the new password and the old attacker's session coexist.

**Severity.** High. Silent reversal of a security action.

**AD fix.** AD-4 and AD-31: "Session creation and idle renewal are journal; every revocation (sign-out, password change, reset, disable, delete, re-sign-in ending the old session) is an op-logged `auth` op, either deleting by session id or raising a per-account session epoch that every session is checked against." AD-26 Epoch: "A full restore invalidates every session and every reauthentication timestamp." Both together; the second alone leaves the crash window.

### H4: Push connections renew the idle timer forever

**Units.** A: story 17.7 (`jmap`) serves push over EventSource and WebSocket to cookie-authenticated Webmail clients, and 18.2 keeps the Webmail current through it. B: stories 11.3 and 11.4 (`auth` session extractor) implement AD-31 Sessions: "the idle timer is renewed by authenticated requests without the polling header".

**How each obeys.** A authenticates the EventSource GET and the WebSocket upgrade by session cookie and checks `Origin` as AD-31 Guard requires for push. B renews on every authenticated request that lacks the polling header.

**Incompatibility.** An EventSource request cannot carry a custom header, so it can never carry the polling header; every reconnect (and 17.7's `closeafter` makes reconnects routine) renews the idle timer. JMAP requests sent over an open WebSocket do not pass through the HTTP middleware at all, so whether they renew is undefined and each builder decides. The result is a Webmail tab left open on an unattended machine that never reaches the FR-22 7-day idle limit, which AD-31 states as a security setting.

**Severity.** High. The idle limit becomes ineffective for exactly the client that stays open longest.

**AD fix.** Invert the rule in AD-31 Sessions: "The idle timer is renewed only by the activity route (at most once a minute) and by state-changing requests carrying the guard header; GET requests, push connections (EventSource, WebSocket upgrade and every frame on an open socket) and requests carrying the polling header never renew." Cost: the Webmail and the portal must report activity, which 11.10 already does for the console.

### H5: The MODSEQ raise happens only before the first import, not before each delta

**Units.** A: story 6.2 (`migrate`) re-runs the mail import as deltas while Users keep working on Dovecot, and 14.2 runs the final delta. B: story 3.8 (`imap`, `store`) answers CONDSTORE and QRESYNC from the account `seq`.

**How each obeys.** A raises the account `seq` above the source `HIGHESTMODSEQ` "before the first imported membership" (AD-6) and applies later flag changes at the current `seq`. B keeps `HIGHESTMODSEQ` monotonic and derived from `seq` (AD-6).

**Incompatibility.** Between the first import and the final delta, Dovecot's `HIGHESTMODSEQ` keeps rising with every flag change Users make, independently of Tabellarius's `seq`. A client synchronized against Dovecot at Cutover holds a modseq that can exceed Tabellarius's `HIGHESTMODSEQ`; its `CHANGEDSINCE` and `QRESYNC` then return no changes for flags the final delta did apply, which is the FR-73 failure ("invisible flag changes") the amendment was written to prevent. Some clients treat a server `HIGHESTMODSEQ` below their cached value as corruption and resync fully, which is the other FR-73 failure.

**Severity.** High. It breaks the Cutover promise for the owner's own accounts; 14.2's e2e test covers it only if the stand-in sees flag changes between deltas.

**AD fix.** AD-6: "Before applying the first op of every import run (initial, delta and final), `migrate` raises the account `seq` above the highest source `HIGHESTMODSEQ` read in that run, by the same `store` op; a run that reads a lower value raises nothing."

### H6: The import mapping that makes re-runs idempotent has no store that can hold it

**Units.** A: story 6.2 (`migrate`) keeps "the mapping from source message to imported membership ... in `migrate` journal tables" and requires that a forced kill during import leaves "no duplicate and no missing message" on re-run. B: story 1.13 (`store`) implements the journal class and the AD-17 registry, and AD-4 lists `migrate` tables only in `global.db`.

**How each obeys.** A places the mapping where AD-4 allows `migrate` tables (`global.db`, journal like its job reports), and delivers each message through `delivery::deliver` into `account.db` (AD-28). B group-commits journal rows up to a second later, outside any op transaction (AD-17).

**Incompatibility.** The message commit is in `account.db`, the mapping in `global.db` journal; there is no cross-store transaction (AD-27) and the journal is not even in the same transaction as anything. A kill between the two leaves imported messages without a mapping, and the re-run imports them again: duplicates, exactly what 6.2's acceptance test forbids. The only correct placement, the mapping in `account.db` in the same batch as the delivery op, is a `migrate` table in `account.db`, which AD-3 and AD-4 do not allow.

**Severity.** High. The acceptance criterion cannot be met under the ADs; the builder must invent a placement.

**AD fix.** AD-4 add a row: "`account.db` | import mapping (source folder and file key to message and membership) | `migrate` | op-logged, pruned by an op with an explicit cutoff when the Operator closes the migration". AD-3: extend the `migrate` exception to "its import, mapping and Cutover tables". AD-28: "`DeliverMessage` with origin `Import` carries the mapping op of the caller's batch."

### H7: The closed list of routes without a session cannot pass its own router test

**Units.** A: story 4.14 (Content origin routes, signed URLs, no session), 2.8 (MTA-STS policy), 15.14 and 15.15 (autoconfig, configuration profiles), 7.8 (first-run page behind a one-time token), 4.16 (CLI-minted Shadow labeling link that creates a session), 17.1 and 10.3 (JMAP and DAV authenticated by `Authorization`), 16.9 and 18.15 (the AD-23 presentation route on both surfaces). B: stories 11.3 and 11.4, whose router tests assert "every route without a session is on this list" (AD-31) and, in 11.4, that the admin listener allow list "holds only the pre-session routes ... and the FR-90 health routes".

**How each obeys.** Each A route follows its own AD: AD-16 for content and MTA-STS, AD-16 First run, AD-31 Guard for `Authorization` clients, AD-23 for the presentation route. B implements the AD-31 test as written.

**Incompatibility.** None of the A routes except the presentation route appears in the AD-31 closed list, and 11.4's allow list excludes even that one, so either B's test fails on every story in A or each A builder appends an exemption, which is the "each app writing its own exemption" that AD-31 names in Prevents. The presentation route also has no stated path: if mounted under `/api/v1/admin` it contradicts "for Administrator sessions, FR-23 tokens and `LocalPeer`".

**Severity.** High. The AD's own enforcement test is unsatisfiable, so the closed list will not stay closed.

**AD fix.** Rewrite AD-31 Exemptions by authenticator class: "Every route declares one authenticator from a closed enum in `http`: `Session`, `Authorization`, `SignedUrl` (content origin, unsubscribe), `OneTimeToken(kind)` (Activation link, first-run token, labeling link), `Public` (read-only GET of static or public data: presentation route, MTA-STS, autoconfig, health). The router test asserts every route has a declaration, that every `Public` route is a GET, and that every non-GET route without `Authorization` carries the guard. The presentation route is `GET /api/v1/public/presentation` on each surface, outside both API surfaces."

## Medium

### M1: Pre-session routes are "under the guard", but the guard fires only on cookie-authenticated requests

**Units.** A: story 4.16 builds the `http` guard layer as AD-31 Guard defines it: "every state-changing request authenticated by a session cookie needs the custom header and an `Origin`". B: stories 11.3 and 11.4 build the sign-in and Activation link redemption routes, "under the state-change guard" (AD-31 Exemptions).

**How each obeys.** A checks requests that carry a session cookie; B mounts its routes behind A.

**Incompatibility.** A sign-in or redemption POST carries no session cookie, so the guard passes it unchecked. A cross-site form can sign a victim's browser into the attacker's account (login CSRF; `SameSite=Strict` governs sending cookies, not storing them), after which drafts the victim writes land in the attacker's account.

**Severity.** Medium.

**AD fix.** AD-31 Guard: "The guard applies to every state-changing request that does not carry `Authorization`, with or without a cookie; only the RFC 8058 POST is exempt."

### M2: An Activation link is not bound to a surface, and redemption issues a session outside the acceptance matrix

**Units.** A: story 11.7 (portal activation page on the Web host) lands the User "signed in, on Connect a device" after redemption. B: story 11.4 issues Administrator links meant only for the admin listener redemption route.

**How each obeys.** Both call `auth::activate`; AD-12 says links are "accepted only by the redemption route" and AD-31 places that route "on both surfaces". AD-12's acceptance matrix governs `authenticate`, which redemption does not call.

**Incompatibility.** An Administrator link opened on the Web host is accepted by A's route, sets the password on the internet-facing surface, and opens a Web host session for an Administrator principal that AD-12 refuses at web sign-in, before the TOTP enrollment 11.4 enforces only on admin routes. The reverse (a Mailbox link on the admin listener) is accepted too. `tabellarius account activate` (3.1) is a third redemption channel the AD does not list.

**Severity.** Medium.

**AD fix.** AD-12: "An Activation link records its principal type; the redemption route of the other surface refuses it with the same answer as an unknown link. A session opened after redemption is issued only where the acceptance matrix would accept the principal on that surface; Administrator redemption opens no session." AD-31: name the CLI redemption command as transitional and removed when 11.7 lands.

### M3: JMAP Identity spans two stores and two id spaces

**Units.** A: story 17.8 (`jmap`) implements `Identity/get` and `Identity/set`, and its `[ASSUMPTION]` stores Identity attributes in `global.db`. B: story 18.14 (account API in `admin`) edits display names, reply-to and signatures, which AD-4 now places in `account.db` under `directory`; story 2.5 stores Send-as grants and 15.1 Masked aliases in `global.db`.

**How each obeys.** AD-4 owns grants, Aliases and Masked aliases in `global.db` and the per-address attributes in `account.db`, both under `directory`. AD-6 says "every JMAP type maps to one store" and lists Identity among the types whose `global.db` changes reach the changelog by intent.

**Incompatibility.** Identity is two stores, not one, so AD-6 contradicts AD-4. A uses the grant or alias id as `Identity.id`; B keys attributes by the address or by an `account.db` row id: the two ids diverge, and a plus-address Identity created by the User (17.8) has no stated home. Revoking a grant or deleting a Masked alias in `global.db` leaves an orphan attribute row in `account.db` with no flow that removes it. "Identity" in AD-6 can also be read as a Sending identity (`identity` crate), a third entity.

**Severity.** Medium.

**AD fix.** AD-4 and AD-6: "A JMAP Identity is an `account.db` row owned by `directory` (id, address, display name, reply-to, signatures), including plus-address Identities. `global.db` grants, Aliases and Masked aliases are the authority for which addresses are allowed; a change there that removes an address runs an idempotent intent that deletes the matching Identity rows and adds the changelog entry. JMAP Identity is unrelated to Sending identities."

### M4: Stored signatures are sanitized with whichever rewriter the caller supplies

**Units.** A: story 17.8 (`jmap`) passes `htmlSignature` through the `mime` sanitizer before storage. B: story 18.14 (account API handler in `admin`) does the same for the Webmail settings.

**How each obeys.** AD-16: `mime` "rewrites every URL through a rewriting trait supplied by its caller"; `content` implements it "with signed, short-lived URLs bound to a principal". A, rendering-minded, supplies `content`'s rewriter; B supplies an identity rewriter.

**Incompatibility.** A stores 10-minute signed Content origin URLs in the signature, which compose then inserts into outgoing mail, where they are dead links that also reveal the Content origin host; B stores raw remote URLs. The same signature saved from two clients produces two different stored forms.

**Severity.** Medium.

**AD fix.** AD-16 Untrusted HTML: "HTML authored by the User and stored for reuse (signatures, vacation HTML) is sanitized by one `content` storage function that keeps or strips URLs by a fixed rule and never signs them; signed URLs are issued only at render time."

### M5: `migrate` owns op-logged `global.db` tables but has no `audit` or `alert` edge

**Units.** A: story 6.1 writes "one `audit::entry` naming the invoking system user" per import, and 14.2 audits Cutover actions and calls `alert::raise` at window close. B: story 1.1 checks `layers.toml` against `cargo metadata`.

**How each obeys.** A follows AD-18 ("the acting service adds `audit::entry` to its own batch") now that AD-3 makes `migrate` an owner of op-logged tables. B enforces the AD-2 row for `migrate`, which lists neither `audit` nor `alert`.

**Incompatibility.** A does not compile under B. `AlertSink` injection covers alerts, but AD-2 offers no injected audit handle, and AD-18 requires the entry in the same batch.

**Severity.** Medium. Caught in CI, but each builder will pick a different workaround (route through `admin`, inject, or add the edge).

**AD fix.** AD-2: add `audit` and `alert` to the `migrate` row (both L2, acyclic). The Cutover record then follows AD-18 like any `global.db` owner.

### M6: Delta imports that remove a message move it to Trash instead of mirroring the source

**Units.** A: story 6.2 (`migrate`) removes "messages gone from the source ... with origin `Import`" so the account mirrors Dovecot until Cutover. B: `store`'s AD-7 lifecycle, built in 3.7.

**How each obeys.** A removes the membership through a `store` op. B applies AD-7's protocol-neutral rule: removing the last membership outside Trash moves the message to Trash, whatever the origin.

**Incompatibility.** A User who deletes a message on Dovecot moves it to Dovecot's Trash (a new file, new UID). The next delta sees the Inbox file gone (B moves the Tabellarius copy to Trash) and a new file in Trash (A imports it): the message is now twice in Trash, and the Trash UIDs diverge from Dovecot's, defeating FR-73 for Trash.

**Severity.** Medium.

**AD fix.** AD-7: "Removals with origin `Import` mirror the source: removing the last membership destroys the message, never moves it to Trash."

### M7: The import point that QRESYNC needs has no field

**Units.** A: story 6.2 creates imported Mailboxes. B: story 3.8 answers QRESYNC from `changelog`, vanished records and `vanished_floor`.

**How each obeys.** AD-6 says an imported Mailbox starts with `vanished_floor` 0 and answers QRESYNC "from a modseq below the import point with `VANISHED` for every UID below `UIDNEXT` without a membership". B implements AD-6's stored fields: `highestmodseq` and `vanished_floor`.

**Incompatibility.** "Import point" is not a stored field, and `vanished_floor` 0 is the value every new Mailbox has, so B cannot tell an imported Mailbox from a native one. B returns only recorded vanished UIDs, missing UIDs Dovecot expunged before import that the client still lists, or each builder invents its own marker.

**Severity.** Medium.

**AD fix.** AD-6: "Each Mailbox stores `import_modseq` (0 when native), set by the `migrate` import op; a QRESYNC whose modseq is below it answers `VANISHED` for every known UID without a membership."

### M8: The Activation mail audit entry puts an external address in the undeletable chain

**Units.** A: story 11.11 sends Activation link mail and, per AD-13, "the audit entry ... names the target address only". B: story 12.5 destroys an account and asserts "no row ... names the account, except audit entries under its pseudonym".

**How each obeys.** A writes the external address the Administrator typed, as AD-13 says. B deletes the pseudonym map, as AD-18 says, which covers account names only.

**Incompatibility.** The User's private external address stays in plaintext in the MAC chain forever, which AD-18 cannot remove without breaking the chain, contradicting FR-61 and NFR-23 for that User.

**Severity.** Medium.

**AD fix.** AD-18: "Entries name accounts and any personal address by keyed pseudonym; the pseudonym map rows of external addresses are linked to the account and deleted with it." AD-13 then reads "the audit entry names the target address by pseudonym".

### M9: The admin listener has no defined origin for links and the Origin check

**Units.** A: story 11.4 builds Administrator links "from the admin listener address in the bootstrap file" with an `ssh -L` tunnel command. B: story 4.16 builds the guard comparing `Origin` to "the serving host"; story 7.9 and 11.4's exposure setting put the admin listener behind a reverse proxy.

**How each obeys.** A follows AD-16 Origins; B follows AD-31 Guard.

**Incompatibility.** "Serving host" is undefined for the admin listener. If B compares to the bootstrap address, a tunnel with a different local port, or `localhost` versus `127.0.0.1`, refuses every state change; if B reads the `Host` header, a reverse-proxied listener passes. Behind a reverse proxy A's link points at an address the Administrator cannot reach.

**Severity.** Medium.

**AD fix.** AD-16 and AD-31: "The admin listener has one public origin (a bootstrap key, default `http://127.0.0.1:<port>`), used to build Administrator links and as the guard's expected `Origin`; the tunnel command maps the same local port."

## Low

### L1: `server.keys` has a lifecycle class AD-17 does not define

Story 1.13 builds the AD-17 registry with five classes and fails CI on an unregistered file kind; AD-4 registers `server.keys` as "key file, outside the op log", which is not one of them. **Fix:** add a `key file` class to AD-17 (durable, atomic replace, outside replay, copied into every backup set, deletion only by retirement).

### L2: The import `seq` raise leaves a gap that consumers may read as a missing op

Story 6.2 raises `seq` by a value-carrying op (AD-6); stories 1.11 and 1.14 and the AD-11 consumers are free to assume `seq` is contiguous (the most natural implementation, oplog rowid, makes it so everywhere else). A consumer or backup verifier that checks `seq == watermark + 1` stalls or reports a broken tail. **Fix:** AD-5 Mechanism: "`seq` is strictly increasing, not contiguous; consumers and verifiers compare by order only."

### L3: The draft exception depends on the order of keyword and membership changes

A JMAP `Email/set` update that clears `$draft` and removes the Drafts membership in one patch (17.5) and an IMAP `STORE -FLAGS \Draft` then `EXPUNGE` (3.7) express the same intent, but whether the message is destroyed or moved to Trash depends on whether `apply` reads the keyword before or after the batch. **Fix:** AD-7: "The draft exception reads `\Draft` as it was before the batch."

### L4: The Activation token reaches request logs if it is in the URL path

Story 11.11 builds the link; AD-13 keeps it out of mail logs and Delivery records only. A link of the form `/activate/<token>` lands in `http` request tracing and in `Referer` headers. **Fix:** AD-12 or Conventions: "The token travels in the URL fragment and is posted to the redemption route; no request log records a pre-session token."

### L5: The password list source may be fetched at build time

Story 3.11 generates the list "from a pinned source checked by its digest"; story 1.2 builds with `--locked` in Docker, and AD-24 forbids git dependencies but says nothing about a build script that downloads. **Fix:** AD-24 Embedded data: "The data set is vendored in the repository (or a vendored release artifact) and verified by digest; no build step reaches the network."

### L6: The Activation mail body outlives the link in DSNs and backups

Activation mail leaves through `delivery::send_system` (AD-13, story 11.11), so its body sits in `queue/blobs/` and is copied into backup sets (12.4) for the 14-day retention, and a remote bounce returns the full body, link included, to the `postmaster` Mailbox (5.4). The link is single-use and expires in 72 hours, so the exposure is bounded. **Fix:** AD-13: "Activation link mail is submitted with `RET=HDRS`, and its queue body is deleted at delivery or expiry rather than at the general queue retention."

## Areas checked without a divergence found

- **AD-24 memory row for the password list:** the zero-heap rule and the `types::limits` row are consistent between 3.11 and the memory budget convention.
- **DMARC evaluation rows (AD-4, `queue` journal):** 4.2 writes and 15.8 reads through `queue`'s API; the journal loss window only drops report rows, which is acceptable for aggregate reports. 15.8's exclusion of Shadow traffic should move into the AD-4 row text when the story lands.
- **User preferences under `directory` in `global.db`:** 18.8 and 18.9 read and write through the account API; no second owner found.
- **Per-sender image allowances under `content`:** 18.11 writes through `content` from both JMAP and the account API; one owner, deleted with `account.db`.
- **AD-13 system mail callers:** `send_system` callers (DSN, reports, notifications, Activation mail) share one entry point; the only issues are L6 and M8.
- **AD-7 draft exception vs undo send (17.9, 18.8):** a canceled submission returns to Drafts by intent and is then superseded under the exception; consistent.
