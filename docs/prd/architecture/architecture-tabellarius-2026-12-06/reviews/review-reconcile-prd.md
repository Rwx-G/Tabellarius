---
title: 'Review: reconcile ARCHITECTURE-SPINE against the PRD'
type: review
target: docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md
inputs:
  - docs/prd/prd-tabellarius-2026-12-06/prd.md
  - docs/prd/prd-tabellarius-2026-12-06/addendum.md
created: '2026-12-06'
author: 'Romain G.'
---

# Review: reconcile the architecture spine against the PRD

## Verdict

The spine covers the PRD's gates and nearly every FR area with a sensible invariant, and its capability map follows the real FR numbering, but six high-severity gaps would make Cutover-gate requirements hard or impossible to meet as written: spam training on deletes from Junk, no durable home for outbound message content, the Account portal calling an API the spine forbids on the web host, a self-contradicting schema rule for FR-87 rollback, CLI processes that can become a second writer, and a server-wide outbound ceiling that system traffic bypasses. No finding is critical; none requires reopening the paradigm.

Scope of the check: every AD rule and Binds line, the Consistency Conventions, Stack notes relevant to requirements, Structural Seed, Spikes, Delivery slices, Capability map and Deferred list, against PRD FR-1 to FR-98, NFR-1 to NFR-33, CR-1 to CR-5, sections 7 to 13 and the PRD addendum. Mere absence of detail is not reported. `extract-architecture.md`, `extract-versions.md` and `.memlog.md` were read only to avoid flagging decisions the owner already took.

## Summary

| ID | Severity | Spine location | PRD reference | Problem in one line |
| --- | --- | --- | --- | --- |
| H1 | high | AD-20, AD-7 | FR-31, FR-34, SM-3, SM-4, glossary "Junk move" | Deleting spam from Junk trains it as ham and counts a false positive |
| H2 | high | AD-4, AD-8 | FR-45, FR-41, NFR-11, NFR-12, FR-60 | Outbound message content has no durable, keyed home; the spool key dies with the process |
| H3 | high | AD-16, AD-23, AD-25 | FR-69, FR-71, FR-21, FR-85, UJ-3 | Portal and Webmail settings need a user API that the origin rule forbids on the web host |
| H4 | high | AD-22, AD-5 | FR-87 (MVP-A and MVP-A+ bullets), NFR-15 | "Refuse a newer schema" makes "previous minor runs on the migrated store" impossible |
| H5 | high | AD-1, AD-3, AD-23, Structural Seed | FR-72, FR-75, FR-76, FR-89, FR-11, FR-23, NFR-3 | CLI commands (import, check, backup, keys) can open stores as a second writer; CLI auth path undefined |
| H6 | high | AD-13 | FR-39, FR-16, FR-29 | `enqueue_system` traffic (forwards, redirects, vacation) bypasses the server-wide ceiling and warm-up cap |
| M1 | medium | AD-4, AD-17 | FR-27, FR-35, NFR-23, FR-68, FR-72 | Rejection log, Shadow sample, security events, import reports and check results have no store |
| M2 | medium | AD-5, AD-9, AD-17 | FR-61, NFR-23 | Op-log retention can keep a deleted account's wrapped DEK and personal data in live storage indefinitely |
| M3 | medium | AD-8 | FR-64, FR-90 | "Writers answer temporary errors" below the reserve blocks Administrator actions the PRD keeps working |
| M4 | medium | AD-18, AD-11, AD-2 | NFR-25, FR-70, FR-43, FR-66, FR-21 | Two incompatible audit write paths; read-only audited actions are not ops |
| M5 | medium | AD-2 diagram | FR-68, FR-52, FR-56, FR-36 | Normative dependency graph lacks edges the capability map needs |
| M6 | medium | AD-2, AD-3 | FR-21, FR-29, FR-73, FR-78, FR-92 | No L2 owner for Sieve scripts, so the cross-channel redirect confirmation has no chokepoint |
| M7 | medium | AD-14 | FR-4, FR-6, FR-36, NFR-19, NFR-22 | No home for DNS provider API or HTTP reputation clients; no audited private-webhook exception |
| M8 | medium | AD-10, AD-13, Stack | NFR-18, FR-41 | rustls cannot do TLS below 1.2; the plaintext path NFR-18 implies is not stated |
| M9 | medium | AD-9, Deployment | FR-1, FR-3, FR-89, NFR-21, UJ-7 | Who creates and rotates the systemd credential, given the service never runs as root |
| M10 | medium | Spikes S1 | FR-60 note, §12 "Encryption of metadata", addendum | S1 exit rule keeps SQLite silently when both engines miss the targets with encryption on |
| M11 | medium | Delivery slices, Deferred | §12 pace checkpoints, §10.3, addendum | The architecture estimate the PRD relies on (and §10.3 re-sizing) is dropped |
| M12 | medium | Conventions (Settings), AD-15, AD-17, AD-23 | §8 "Good defaults over configurability", NFR-20 | The guardrail on adding settings and the fail-closed configuration rule have no AD or convention |
| M13 | medium | AD-19 | FR-30, FR-36, FR-84, addendum (shared fuzzy hashes) | Image fuzzy hashing and image validation need decoding, which the main process may not do |
| M14 | medium | AD-9, AD-5 | FR-60 (rotation without downtime) | Blob ids keyed from the DEK change on DEK rotation, but ids are frozen in the op log |
| M15 | medium | AD-26 | FR-63, SM-2, AD-8 | Backup definition covers store snapshots and op-log tails, not blobs |
| L1 | low | AD-14 Binds | FR-40, FR-41, FR-83 | Wrong citation (FR-40 is DKIM) and FR-83 missing |
| L2 | low | Capability map, frontmatter, Deployment CI | NFR-9, NFR-10, CR-1 to CR-5 | Bound requirements not mapped; CR-3 suites absent from CI |
| L3 | low | AD-7, AD-12, AD-13, AD-25 Binds | FR-16, FR-29, FR-57, FR-78, FR-79, FR-83, FR-91, NFR-28 | Binds lines incomplete or off; JMAP missing from the post-2FA password refusal |
| L4 | low | Capability map rows FR-72 to FR-77, FR-1 to FR-8 | FR-76, FR-77, FR-2 | Rows omit `smtp`, `admin` and AD-18 |
| L5 | low | AD-15, AD-3 | NFR-14 | A panic inside a store writer's `apply` stops that store for everyone |
| L6 | low | AD-16 | FR-8, FR-1 | PROXY protocol and the first-run setup page are outside the origin model |
| L7 | low | AD-24, AD-10 | NFR-31, NFR-18, §8 Licensing | MPL-2.0 allowance and RustCrypto in totp-rs vs "permissive" and "one provider" |
| L8 | low | Conventions (Metrics) | FR-34 (MVP-A+), FR-69 | Per-account Spam metric labels would put account data on the metrics endpoint |
| L9 | low | AD-4, AD-8, AD-12 | NFR-2, NFR-3, NFR-23 | Persisting authentication events through the `global.db` writer during a 1,000/s flood |
| L10 | low | Deferred | §13 Q2, Q3, Q6 | Open questions that touch AD-20 and the importer are not tracked |
| L11 | low | AD-25 | NFR-29, FR-2, FR-15, FR-21, FR-42, FR-51 | Server-generated user-facing text is outside the one EN/FR catalog |

## High

### H1. Deleting spam from Junk trains it as ham

- **Severity:** high
- **Spine location:** AD-20 (training event = `origin = User` op that "adds or removes a Junk-role membership"), AD-7 (expunging the last membership outside Trash moves the message to Trash).
- **PRD reference:** FR-31, FR-34 (false positives = "Junk moves out of Junk"), SM-3, SM-4, SM-C1, glossary "Junk move".
- **Problem:** most clients delete a message in Junk by `MOVE` to Trash (Thunderbird, iOS Mail, the Gmail app), or by `\Deleted` plus `EXPUNGE`, which AD-7 turns into a move to Trash. Under AD-20 both remove a Junk-role membership with `origin = User`, so every deleted spam is learned as non-spam and counted as a false positive. This poisons per-account statistics and server-wide reputation, and makes the SM-3 and SM-4 gates unmeasurable. The PRD glossary has the same ambiguity, but the spine is the place where the rule becomes code.
- **Suggested fix:** define training by source and destination role. Into Junk from any non-Junk Mailbox trains spam. Out of Junk into a Mailbox that is neither Trash nor Junk trains not-spam and counts a false positive. Junk to Trash, expunge in Junk and destruction never train. The automatic move to Trash in AD-7 carries `origin = System`. Record this as a PRD clarification for the owner (glossary "Junk move", FR-34).

### H2. Outbound message content has no durable, keyed home

- **Severity:** high
- **Spine location:** AD-4 (layout declared exhaustive: "nothing else is written there"), AD-8 (write order defined for inbound only).
- **PRD reference:** FR-45 ("Held messages survive restarts"), FR-41 (retries up to 5 days), FR-47 (Sending identities own no Mailbox), NFR-11, NFR-12, FR-60, FR-61.
- **Problem:** `queue.db` holds queue metadata, delivery history and suppression lists; blobs live only under `accounts/<id>/blobs`; the only other content area, `spool/`, is "encrypted under an ephemeral per-process key", so its content is unreadable after a restart. Mail from a Sending identity has no account to hold its blob. Held, scheduled and retrying messages, DSNs and forwards therefore have no store that survives a restart. The key under which a User's queued mail is encrypted (per-account DEK as FR-60 says, or a server key) is also undecided, which affects FR-61 crypto-deletion.
- **Suggested fix:** add a queue content area to AD-4 (for example `queue/blobs/`, sealed under a KEK-wrapped queue key, or account blobs referenced from the queue for User submissions with an intent per AD-27). Extend AD-8 to submission: `250` on 465/587 and the JMAP `EmailSubmission/set` success only after the queue entry and its content are durable. State the FR-61 deletion path for a closed account's queued mail.

### H3. The Account portal and Webmail settings need an API the origin rule forbids on the web host

- **Severity:** high
- **Spine location:** AD-16 (Prevents "admin endpoints reachable from the web host"; admin listener on loopback), AD-23 ("Console, portal, CLI and API tokens all use the same versioned admin API"), AD-25 ("Admin console and portal call only the admin API; the webmail calls only JMAP and the content origin").
- **Problem:** the portal is served on the public web host (FR-69 keeps the admin listener on loopback; UJ-3 and UJ-8 have Users reach the portal from a link). If it calls "the admin API", that API must be on the web host, which AD-16 forbids; if it is not, the portal cannot work. In MVP-B the Webmail absorbs the portal pages (FR-85: 2FA, App passwords, Forwarding, Security page, password), none of which JMAP provides, yet AD-25 restricts the Webmail to JMAP.
- **PRD reference:** FR-69, FR-71, FR-21, FR-22, FR-85, UJ-3, UJ-8.
- **Suggested fix:** split the surface in AD-16 and AD-23: a user-scope API (for example `/api/v1/account/...`) on the web host, User principals only, session cookies per FR-22; an admin-scope API only on the admin listener and the Unix socket. Same versioning and problem-details conventions. In AD-25, let the Webmail call JMAP, the content origin and the user-scope API (or define private JMAP capabilities for those settings, and say which).

### H4. AD-22 contradicts itself on the FR-87 rollback

- **Severity:** high
- **Spine location:** AD-22 ("the previous minor runs on the migrated store" and "The binary refuses to open a store with a newer schema"), AD-5 (op variants are append-only; replay applies them).
- **PRD reference:** FR-87 (MVP-A: refuse a newer schema; MVP-A+: previous minor still runs on the migrated store so a rollback keeps new mail), NFR-15.
- **Problem:** after an expand-only migration the store's schema version is newer than the previous minor's, so the previous minor refuses to open it, and the MVP-A+ bullet cannot hold. Op variants added in the new minor are also unknown to the previous minor, so its replay, restore or check fails on a log written after the upgrade.
- **Suggested fix:** record two numbers per store: schema version and minimum reader version. Expand-only migrations raise the first, not the second; a binary refuses only stores whose minimum reader version exceeds its own. New op variants are either not emitted until the next minor, or are declared skippable by older readers with a stated effect on replay. FR-87's MVP-A bullet then reads as "refuses a store it cannot read".

### H5. CLI commands can become a second writer; the CLI authentication path is undefined

- **Severity:** high
- **Spine location:** AD-1 (`serve` is the only long-lived process), AD-3 (one writer task per database), AD-23 (the CLI reaches the admin API over a Unix socket), Structural Seed (binary commands `serve, setup, sandbox, import, backup, restore, check, admin, keys`).
- **PRD reference:** FR-72 and FR-75 (import from the command line, re-run many times), FR-76 (the final delta import runs while Modoboa already relays inbound mail to a running Tabellarius), NFR-3 (the server keeps serving during an import), FR-89, FR-11 (root-only 2FA reset), FR-23 (admin API accepts only per-Administrator tokens; no token can create Administrators or change 2FA; CLI actions audited under the invoking system user).
- **Problem:** the spine does not say whether `import`, `check`, `backup`, `restore` and `keys` run inside `serve` or as separate processes that open the stores. A separate process writing account databases while `serve` delivers relayed mail breaks AD-3 and the UID guarantees of FR-75. The CLI's principal is also undefined: FR-23 says the admin API accepts only tokens, while FR-11 and FR-23 need a root or service-user principal that tokens cannot be.
- **Suggested fix:** add a rule: every command that touches live stores is a client of the running `serve` over the Unix socket, authenticated by peer credentials (root or the service user), audited under that system user, and runs on the server's writer tasks (with the importer's one-core cap). Commands that must run without `serve` (first setup, restore onto a fresh host, an offline check) take an exclusive data-directory lock that `serve` also takes, so two writers can never coexist. State in AD-12 or AD-23 that the socket principal is distinct from token principals.

### H6. System traffic bypasses the server-wide ceiling and warm-up cap

- **Severity:** high
- **Spine location:** AD-13 ("`queue::submit` alone enforces account, identity and server limits ..."; forwards, Sieve redirects, DSNs, reports and notifications enter through `queue::enqueue_system`).
- **PRD reference:** FR-39 ("A server-wide ceiling applies to all outbound mail"; the 14-day warm-up cap is server-wide), FR-16, FR-29, §10.3 ("one leaked password burns the shared IP").
- **Problem:** forwards and redirects are the usual way a compromised account, or a flood to an Alias with an external target, burns the IP. As written they skip the server ceiling and the warm-up cap, and a redirect created through a compromised account escapes the account's own limits.
- **Suggested fix:** enforce the server-wide ceiling and the warm-up cap at release time in the delivery scheduler, over every entry whatever its entry point. Count forwards and redirects against the forwarding account's limits too. DSNs and notifications may take a priority lane but still count toward the ceiling.

## Medium

### M1. PRD-mandated stores missing from the layout

- **Severity:** medium
- **Spine location:** AD-4 (declared exhaustive), AD-17 (CI fails on unregistered tables).
- **PRD reference:** FR-27 (searchable rejection log, NFR-23: 30 days), FR-35 (encrypted Shadow mode sample, up to 5,000 messages, deleted when Shadow mode ends), NFR-23 (authentication and security events, 6 months, IP pseudonymized after 30 days), FR-72 (import reports), FR-68 (last consistency check result), FR-30 (greylisting triplets).
- **Problem:** none of these has a place in AD-4. The Shadow sample matters most: it holds full messages, belongs to no account, and must be deleted at the end, so the key it is sealed under decides whether deletion is real.
- **Suggested fix:** add them to the `global.db` listing (or a named file kind) with their AD-17 category. Seal the Shadow sample under its own KEK-wrapped key that is destroyed when Shadow mode ends.

### M2. Op-log retention vs account deletion and retention limits

- **Severity:** medium
- **Spine location:** AD-5 ("the log is kept back to the latest verified snapshot"), AD-9 ("Account deletion destroys the DEK"), AD-17.
- **PRD reference:** FR-61 ("no row, file or live key of the account remains outside backups"), NFR-23 (IP pseudonymization at 30 days, Delivery history 30 days).
- **Problem:** the `global.db` op log contains the op that stored the account's wrapped DEK, its credentials and its addresses; `queue.db`'s log holds its Delivery history. These stay in live storage until a verified snapshot truncates the log. If backups fail or are not verified, nothing bounds that, and FR-61 and NFR-23 are breached in live storage. TOTP seeds sit under the KEK rather than the DEK, so DEK destruction does not shred them (row deletion still must).
- **Suggested fix:** bound op-log truncation by a local snapshot cadence independent of backup success, shorter than the FR-61 grace period and the shortest NFR-23 retention, and alert when it lags. Register the op logs themselves in AD-17 with that bound.

### M3. Disk reserve blocks Administrator actions

- **Severity:** medium
- **Spine location:** AD-8 ("Below the disk reserve (FR-64), writers answer temporary errors before starting a transaction").
- **PRD reference:** FR-64 (temporary errors for inbound SMTP, IMAP APPEND and uploads; "keeps serving reads and Administrator actions"), FR-90 (disk-threshold notification to a local Mailbox).
- **Problem:** "writers" covers Administrator actions, audit entries, local notifications, expunges and account deletions, which the PRD keeps working, and some of which free space.
- **Suggested fix:** apply the reserve to intake ops (SMTP DATA, APPEND, JMAP upload, import). Keep a smaller hard floor below which every write stops, so the store stays consistent.

### M4. Two audit write paths; audited reads are not ops

- **Severity:** medium
- **Spine location:** AD-18 ("Every service writes through `audit::record`"), AD-11 ("Server-wide consumers (audit, notifications) read the `global.db` and `queue.db` op logs"), AD-2 diagram (only `admin` depends on `audit`).
- **PRD reference:** NFR-25, FR-70 (opening a User's mail), FR-43 (searching a User's Delivery records), FR-66 (export with a reason), FR-21 (sign-in from a new device), FR-2 (Preflight override).
- **Problem:** AD-11 derives audit from op logs, AD-18 has services write it directly. Several audited actions are reads (content access, searches, exports) that produce no op, so op-log derivation cannot cover them. The graph gives `auth`, `config`, `directory`, `queue`, `dnscheck` and the binary no edge to `audit`.
- **Suggested fix:** keep AD-18's direct path as the only one: `audit::record` appends a `global.db` op, written before the audited read is served. Remove audit from AD-11's consumer list and add the missing edges in AD-2.

### M5. The normative dependency graph lacks edges the capability map needs

- **Severity:** medium
- **Spine location:** AD-2 ("dependencies point down the layers only (diagram below)") and its diagram.
- **PRD reference:** FR-68 (console covers Sending identities, Spam metric, Shadow report, reputation services, DNS results, certificates, import reports), FR-52 (unsubscribe endpoint on the web host updates the Suppression list), FR-56 (autoconfig needs directory data), FR-36 (HTTP-based reputation services).
- **Problem:** `admin` has no edge to `identity`, `spam`, `dnscheck`, `tls`, `acme`, `sieve`, `search`, `notify` or `migrate`; `http` none to `identity`, `queue` or `directory`; `spam` none to `fetch`. AD-3 forbids reading another crate's tables except through its API, so a coding agent that treats the diagram as the allow-list cannot build these features.
- **Suggested fix:** state whether the diagram is the allow-list (then complete it) or an illustration (then say the layer rule is what CI checks, and how).

### M6. No owner for Sieve scripts, so FR-21's cross-channel rule has no chokepoint

- **Severity:** medium
- **Spine location:** AD-2 (`sieve` is a pure L1 codec; only `smtp` and `migrate` depend on it), AD-3 (one owning crate per table).
- **PRD reference:** FR-21 (a rule adding or changing an external redirect stays inactive until confirmed on the web, "whatever channel uploaded it": portal, raw upload, JMAP, ManageSieve), FR-29, FR-73, FR-78 (JMAP Sieve), FR-92.
- **Problem:** no L2 crate owns the Sieve script table, and `jmap` and `admin` cannot parse scripts. Each channel would have to re-implement redirect detection, which is exactly the divergence FR-21 forbids.
- **Suggested fix:** name the owning L2 crate (a small `filters` service, or `directory` alongside Forwarding) whose `SetSieveScript` op parses the script, extracts redirect targets and stores new external ones as pending confirmation. Every channel, the importer included, goes through it.

### M7. HTTP clients outside `fetch` and ACME; private webhook exception

- **Severity:** medium
- **Spine location:** AD-14 ("The ACME client is the only other HTTP client").
- **PRD reference:** FR-6 (DNS challenge, MVP-A), FR-4 (DNS provider API, MVP-A+), FR-36 (shared hash services), NFR-19 (a private-address webhook is allowed only when listed explicitly, and the listing is audited), NFR-22 (every outside contact listed with what it discloses).
- **Problem:** DNS provider APIs and any HTTP-based reputation service have no allowed client. AD-14 also gives no place for the audited private-address allowlist NFR-19 requires.
- **Suggested fix:** route DNS provider and reputation HTTP calls through `fetch`, with the endpoint as a setting, and add the audited private-address allowlist to `fetch`. Have `fetch` and the DNS reputation client register each destination class so the Admin console list of NFR-22 comes from one registry.

### M8. TLS below 1.2 and the plaintext path

- **Severity:** medium
- **Spine location:** AD-10, AD-13, Stack (rustls with aws-lc-rs).
- **PRD reference:** NFR-18 ("Inbound port 25 and opportunistic outbound delivery accept older TLS or plaintext and record the downgrade"), FR-41.
- **Problem:** rustls negotiates only TLS 1.2 and 1.3, so "accept older TLS" can only be met by plaintext. AD-13 states the post-quantum classical retry but not a plaintext retry for opportunistic destinations whose handshake fails, nor how an inbound downgrade is recorded. Without it, mail to a TLS 1.0-only receiver retries until expiry.
- **Suggested fix:** state that TLS below 1.2 is never negotiated; that an opportunistic destination failing TLS gets one plaintext retry (never under DANE, MTA-STS `enforce` or a TLS requirement), recorded in the Delivery history and remembered like the post-quantum fallback; and that inbound plaintext is recorded in Authentication-Results. Confirm the reading with the owner.

### M9. Creating and rotating the Master key credential without root

- **Severity:** medium
- **Spine location:** AD-9 (KEK "comes only from a systemd encrypted credential"), Deployment ("never root after binding", `LoadCredentialEncrypted`).
- **PRD reference:** FR-1 (first-run page), FR-3 (setup creates the Master key; rotation needs a verified new Recovery bundle), FR-89 (key rotation), NFR-21, UJ-7 (restore onto a new host from the Recovery bundle).
- **Problem:** writing a systemd encrypted credential needs root (host key or TPM). The first-run page is served by the unprivileged service, so it cannot create the key, rotate it or install it from a Recovery bundle.
- **Suggested fix:** state which root-run step creates and rotates the credential (package `postinst` or `tabellarius keys` as root), how the first-run page receives the Recovery bundle challenge from it, and that a rotation takes effect on a service restart.

### M10. S1 exit rule does not escalate a double miss

- **Severity:** medium
- **Spine location:** Spikes table, S1 ("SQLite stays unless it misses NFR-1, NFR-2 or NFR-6 ... while redb + tantivy meets them").
- **PRD reference:** FR-60 `[NOTE FOR PM]`, §12 "Encryption of metadata", addendum "Targets the storage spike must measure".
- **Problem:** if both engines miss the targets with encryption on, the rule keeps SQLite and moves on. The PRD says that case goes to the author, and that the full-disk-encryption fallback is never the architect's default. S2 escalates; S1 does not.
- **Suggested fix:** add to the S1 exit rule: "if neither engine meets NFR-1, NFR-2 and NFR-6 with metadata and index encryption on, the result goes to the owner (FR-60)".

### M11. The architecture estimate is dropped

- **Severity:** medium
- **Spine location:** Delivery slices, Deferred.
- **PRD reference:** §12 ("the additions of §10.3 are not sized and are re-estimated in the architecture workflow"; the pace lever "redoes the plan against the architecture estimate"), addendum (DMARC aggregate reports "not yet sized in the architecture estimate").
- **Problem:** the spine has slices but no estimate, and does not reconcile the research's 85 to 114 owner-weeks (recorded in `extract-architecture.md`) with the brief's 4 to 7 months. The pace lever and the second checkpoint review have nothing to measure against.
- **Suggested fix:** add a per-slice estimate that sizes the §10.3 additions and FR-44, or list the estimate in Deferred with an owner and a date before epic planning.

### M12. "Good defaults over configurability" and fail-closed configuration

- **Severity:** medium
- **Spine location:** Conventions (Settings: "every setting has a default that works without tuning"), AD-15 (limits are "constants or settings"), AD-17 (retention defaults "are settings"), AD-23.
- **PRD reference:** §8 ("A new setting needs a stated reason a single default cannot serve"; "A setting that weakens security is never the default"), NFR-20 (no configuration, including an invalid or partial one, yields an open relay, unauthenticated access or plaintext authentication).
- **Problem:** the spine keeps the "default that works" half of the guardrail and drops the half that limits settings, while AD-15 and AD-17 invite every limit and retention to become one. NFR-20 is cited nowhere in the ADs; nothing says settings are validated before their op is built or that a missing value fails closed.
- **Suggested fix:** extend the Settings convention: each key is registered with its reason, safe default, bounds and whether it weakens security (such changes audited and shown in the console); setting ops are validated before they are built; a listener whose configuration is missing or invalid refuses service rather than opening. Make AD-15 limits constants unless a reason is recorded.

### M13. Image signals and image validation need decoding

- **Severity:** medium
- **Spine location:** AD-19 ("MVP-A image-spam signals read headers and metadata only"; the main process never decodes images).
- **PRD reference:** FR-30 (image-heavy spam, fuzzy content hashes), FR-36 and addendum ("The image-spam target depends on" shared fuzzy hashes), FR-84 (the proxy "validates the image before serving it", MVP-B).
- **Problem:** perceptual image hashes and image validation both decode images. AD-19 forbids that in the main process and names no sandbox role for them, so MVP-A loses the signal the addendum says image spam depends on, and FR-84 has no compliant place to validate.
- **Suggested fix:** name an `image` sandbox role and say from which gate it exists. If MVP-A keeps headers and metadata only, say that raw-attachment digests are the MVP-A fuzzy input and ask the owner whether that still meets the image-spam goal. For FR-84, validate in the sandbox role, or restrict validation to signature and header checks and say so.

### M14. Blob ids under DEK rotation

- **Severity:** medium
- **Spine location:** AD-9 (blob id = HMAC of the plaintext under the account's blob-id key; subkeys derived from the DEK), AD-5 (op log records blob ids, variants immutable).
- **PRD reference:** FR-60 ("keys rotate and algorithms migrate in the background without downtime").
- **Problem:** if the blob-id key is derived from the DEK, rotating the DEK changes every blob id, which rows and the immutable op log already record. Rotation would then require rewriting history or keep the old DEK alive forever.
- **Suggested fix:** state that the blob-id MAC key is a separate per-account key with its own generation, not rotated with the content key, and that DEK rotation re-encrypts content under the same ids (the header's key id names the new generation).

### M15. Backups do not name blobs

- **Severity:** medium
- **Spine location:** AD-26 ("an encrypted snapshot of each store plus its op-log tail, with a manifest recording the `seq` of every store").
- **PRD reference:** FR-63 (full and incremental backups), SM-2, AD-8's own invariant (never a row without its blob).
- **Problem:** blobs are neither in the database snapshots nor in the op log, so the backup definition as written can restore rows without their blobs. Incremental backups need a blob delta rule.
- **Suggested fix:** add blobs to the manifest: the set of blob ids referenced at each recorded `seq`, copied once since blobs are immutable, with restore refusing a set whose referenced blobs are missing.

## Low

### L1. AD-14 citations

- **Spine location:** AD-14 Binds "NFR-19, FR-40, FR-84, FR-90".
- **PRD reference:** FR-40 is DKIM signing; MTA-STS is FR-41; one-click unsubscribe through the fetcher is FR-83.
- **Problem and fix:** replace FR-40 with FR-41 and add FR-83.

### L2. Bound requirements not mapped

- **Spine location:** frontmatter `binds` (NFR-1 to NFR-33, CR-1 to CR-5), Capability map NFR rows, Deployment (CI line).
- **PRD reference:** NFR-9 (connection limits), NFR-10 (P4 scale), CR-1 to CR-5, CR-3 (imaptest, Fastmail JMAP suite, CalDAVTester, SMTP smuggling vectors, DMARC vectors, signed DNS zone in CI).
- **Problem and fix:** the map skips NFR-9 and NFR-10 (rows jump from NFR-8 to NFR-11) and has no CR row. Add NFR-9 to AD-15, NFR-10 as mapped-only, a CR row (CR-3 in the CI line and the e2e harness, CR-4 to AD-23, CR-5 to AD-13), and list the CR-3 suites in the CI line.

### L3. Binds lines incomplete or off

- **Spine location:** AD-7, AD-12, AD-13, AD-25.
- **PRD reference:** FR-16, FR-29, FR-57, FR-83 (all enter the queue), FR-79 (Conversations), FR-78 (third-party JMAP clients use App passwords), FR-91, NFR-28.
- **Problem and fix:** AD-13 lists FR-45 twice and omits FR-16, FR-29, FR-57 and FR-83. AD-7 cites FR-80 where FR-79 is the Conversation requirement. AD-25 omits NFR-28. AD-12's acceptance rule refuses the account password after 2FA on IMAP, SMTP and DAV only; add JMAP for third-party clients (FR-78) and later EAS (FR-91), and cite them.

### L4. Capability map rows miss crates and ADs

- **Spine location:** rows "FR-72 to FR-77" (`migrate` only) and "FR-1 to FR-8".
- **PRD reference:** FR-76 (Trusted relay in SMTP), FR-77 (checklist in the console), FR-2 (override written to the audit log).
- **Problem and fix:** add `smtp` and `admin` to the import row, and AD-18 to the setup row.

### L5. Panic in a store writer

- **Spine location:** AD-15 (a panic ends its connection or message task), AD-3 (one writer task per database).
- **PRD reference:** NFR-14.
- **Problem and fix:** a panic inside `apply`, triggered by one message, would stop the writer task of `global.db` or `queue.db` and with it the whole service. State that the writer catches an unwind per op, rolls back the transaction, fails that op and keeps running.

### L6. PROXY protocol and the first-run page

- **Spine location:** AD-16.
- **PRD reference:** FR-8 ("PROXY protocol or forwarding headers"), FR-1 (first-run page on loopback or behind a one-time token, before certificates exist).
- **Problem and fix:** add PROXY protocol to the trusted-proxy rule, and say which listener and TLS posture the first-run page uses.

### L7. Licensing and crypto-provider readings

- **Spine location:** AD-24 (MPL-2.0 allowed for unmodified dependencies), AD-10 (exceptions: password hashing, the WebAuthn verifier).
- **PRD reference:** NFR-31 ("every dependency carries a permissive license"), §8 Licensing, NFR-18 ("One cryptographic provider serves the whole binary").
- **Problem and fix:** MPL-2.0 is not permissive in the strict sense; `.memlog.md` notes it is allowed by `deny.toml`, but the PRD wording is stricter. `totp-rs` brings RustCrypto HMAC-SHA1, which AD-10's exception list does not cover. Ask the owner to confirm the MPL-2.0 reading of NFR-31 (or prefer the permissive `passkey` crate), and compute TOTP with aws-lc-rs HMAC or add it to the exception list.

### L8. Per-account metric labels

- **Spine location:** Conventions (Metrics).
- **PRD reference:** FR-34 MVP-A+ (Spam metric exported to Prometheus), FR-69 (metrics endpoint exposes no account data), NFR-24.
- **Problem and fix:** a per-account metric with the address as a label puts account data on the metrics endpoint. Specify aggregate metrics or pseudonymous account labels.

### L9. Authentication events under a sign-in flood

- **Spine location:** AD-4, AD-8 (`synchronous = FULL` on every commit), AD-12.
- **PRD reference:** NFR-2 (1,000 attempts per second), NFR-3 (answers within 1 second during the flood), NFR-23 (authentication and security events kept 6 months).
- **Problem and fix:** if each failed attempt is persisted through the single `global.db` writer with a full sync, the flood saturates the writer that directory and Administrator ops share. State that failures live in the ephemeral rate-limit state and only security events and aggregated counts are persisted.

### L10. Open questions not tracked

- **Spine location:** Deferred.
- **PRD reference:** §13 Q2 (Gmail app "Report spam" behavior, which bears on AD-20 and SM-4), Q3 (Gmail app autoconfiguration), Q6 (Modoboa forwards, auto-replies, per-user Rspamd settings).
- **Problem and fix:** add them, with the spike or epic that answers each.

### L11. Server-generated text outside the catalog

- **Spine location:** AD-25 ("User-facing strings come from one EN/FR catalog", in the frontend workspace).
- **PRD reference:** NFR-29, FR-2 (failure causes), FR-15 (quota notices), FR-21 (security notifications), FR-42 (DSNs), FR-51 (plain-language decoded answers).
- **Problem and fix:** these strings are produced by Rust crates. Say whether the catalog is shared with the server (and how a recipient's language is chosen) or that server-generated text is English until a stated gate.
