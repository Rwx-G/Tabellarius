---
title: "Adversarial review: PRD Tabellarius"
created: 2026-12-06
author: Romain G.
reviewed: prd.md, addendum.md (draft of 2026-12-06)
---

# Adversarial review: PRD Tabellarius

## Verdict

The PRD is well structured and unusually explicit on security intent, but it is not ready to drive architecture: it contains five defects that would cause mail loss, IP blocklisting or broken IMAP semantics in the first month of production, it omits several requirements every mail operator hits immediately (outbound abuse control, queue management, non-delivery reports, disk-full behavior, IPv6, resolver behavior), and it gates a two-mailbox personal Cutover on product-grade NFRs that will push SM-1 out by months.

Counts: 5 critical, 17 high, 22 medium, 12 low.

Severity scale:

- **Critical** - as written, the requirement set leads to mail loss, a burned sending IP, or a contradiction that makes a core gate unpassable.
- **High** - a first-month production incident, a security hole, or a requirement an implementer can satisfy while missing the intent.
- **Medium** - a gap or inconsistency that will cost rework or a support incident, but has a workaround.
- **Low** - precision, wording, or scope hygiene.

---

## Critical

### C-1. Multi-Mailbox membership breaks IMAP deletion semantics and contradicts the imaptest gate

- **Location:** FR-49, FR-48 (imaptest), CR-3, FR-13.
- **Problem:** FR-49 says copying adds a membership "with shared flags" and "a flag change on a message is visible in every Mailbox it belongs to". In IMAP, `\Deleted` (and `\Recent`) are per-mailbox state, and a COPY produces an independent message. Sharing `\Deleted` across memberships means `STORE +FLAGS \Deleted` in one Mailbox followed by `EXPUNGE` in another removes a message the User never deleted there. Separately, "a message left with no membership goes to Trash" makes permanent deletion impossible: expunging from Trash leaves no membership, which sends it back to Trash. Quota (FR-13) is then never freed. Finally, imaptest's COPY and flag tests assume independent copies, so the FR-48 / CR-3 gate cannot pass against FR-49 as written.
- **Failure scenario:** Thunderbird without MOVE (or with a server-side filter) does COPY to Archive, then `\Deleted` + EXPUNGE in Inbox. With shared `\Deleted`, the Archive membership is also flagged; the next EXPUNGE in Archive (Thunderbird compacts automatically) destroys the archived message. Users empty Trash and quota never drops; the over-quota temporary error (FR-13) then defers all inbound mail for five days and senders bounce it.
- **Fix:** Rewrite FR-49: system flags `\Seen`, `\Flagged`, `\Answered`, `\Draft` and keywords are shared; `\Deleted` and `\Recent` are per membership. "No membership left" moves to Trash only when the last membership is removed outside Trash; expunge from Trash destroys the message. State which imaptest tests are expected to diverge (if any) and why, so CR-3 stays a real gate. Add a test: COPY, delete original, expunge, copy survives.

### C-2. No outbound abuse control for Mailbox accounts or the server as a whole

- **Location:** FR-35, FR-42 (Sending identities only), FR-14, FR-26 (redirect), FR-82, §5 Security.
- **Problem:** Rate limits exist only for Sending identities. Mailbox accounts have no per-minute, per-hour, per-day or recipient-count limit, there is no server-wide outbound ceiling, no anomaly detection, no automatic suspension, and no outbound spam scoring. Forwarding (Alias, Catch-all, Sieve redirect) forwards whatever arrives, including mail the filter scored as spam. Identity defaults of 5,000 per day each, from a fresh VPS IP with no warm-up, are themselves a reputation risk. Everything shares one IP: the password-reset identity of the forge dies with the rest.
- **Failure scenario:** a User reuses a password, or an App password leaks from a phone backup. A spammer authenticates on 587 and sends 200,000 messages overnight. The IP lands on Spamhaus and Microsoft's blocklist by morning; all Sending identities, including password resets, fail for weeks. Alternatively, a catch-all forwarding to Gmail relays every spam it receives; Gmail downgrades the IP within days.
- **Fix:** Add an FR "Outbound abuse control `MVP-A`": per-account rate and recipient limits with defaults; a server-wide hourly ceiling; automatic suspension of submission (not of the account) when a threshold trips, with an Administrator notification and a one-click release; outbound mail scored by the server-wide content layers with a reject threshold; forwarding skipped (filed locally, not forwarded) for mail at or above the Junk threshold; first-week warm-up caps for new installs. Add a test: a compromised-credential burst is stopped before N messages leave.

### C-3. "Reject or file, never bounce" contradicts Sieve reject, forwarding, vacation and the DSN extension

- **Location:** FR-24, FR-26 (reject, vacation, redirect), FR-14, FR-21 (DSN extension), FR-10 (Aliases to external addresses).
- **Problem:** FR-24 forbids sending a bounce for a message accepted from an external sender. But: (a) the Sieve `reject` action runs at delivery, after `250`, and with several local recipients in one SMTP transaction it cannot be expressed as an SMTP reply, so it must generate a bounce or silently drop; (b) an Alias or redirect to an external address can be refused by the remote server after acceptance, which either generates a DSN to the original (possibly forged) sender or loses the mail silently; (c) FR-21 advertises DSN, and RFC 3461 obliges a "delivered" or "relayed" notification when the sender asks for `NOTIFY=SUCCESS`; (d) vacation replies to forged senders are backscatter unless constrained. The PRD picks neither behavior, so the implementer will pick one per code path.
- **Failure scenario:** spam forging `random@victim.example` is accepted, filed to Inbox, and the User's catch-all forward to Gmail is refused by Gmail as spam. The server either sends a DSN to the forged victim (backscatter, the IP lands on backscatterer.org) or drops it (a legitimate forwarded message is lost with no trace anywhere).
- **Fix:** State the policy per path: Sieve `reject` is executed as `ereject` at SMTP time when the transaction has a single recipient and as a discard plus Delivery history note otherwise; forwarding failures generate a DSN only when the original message passed aligned SPF or DKIM, otherwise they are logged and dropped with a Delivery history record visible to the User; `NOTIFY=SUCCESS` is honored only for authenticated-sender mail; vacation follows RFC 5230 limits (no reply to null sender, `Auto-Submitted`, list headers, Junk-filed mail; once per sender per 7 days). Add a backscatter test to the end-to-end suite.

### C-4. Disk-full behavior is unspecified, and the default backup target sits on the same disk

- **Location:** FR-21, FR-57, NFR-9, FR-82, §5 Reliability.
- **Problem:** Nothing says what happens when the data volume fills: no free-space reserve, no RCPT-time temporary refusal, no read-only mode, no alert threshold. FR-57 defaults to 14 daily encrypted copies in "a local directory", which on a typical single-disk VPS is the same volume as the store, doubling or tripling disk use and protecting against nothing that destroys the disk. Backup failure is the only related notification.
- **Failure scenario:** a 40 GB VPS with 15 GB of mail: fourteen backups plus pre-migration snapshots (FR-57, FR-79) fill the disk. The single-writer store fails mid-transaction; SMTP either keeps answering `250` before the commit fails or the process crash-loops and nothing is received. A provider disk failure the next week takes the live store and every backup at once.
- **Fix:** Add an FR: below a configurable free-space reserve (for example 10 percent or 2 GB), inbound SMTP and APPEND answer temporary errors, submission keeps working for the Administrator, the store stays consistent, and the Administrator is alerted at two earlier thresholds. FR-57: refuse a backup target on the same filesystem as the data directory unless the Operator overrides it explicitly; setup asks for the target; the Cutover checklist (FR-68) requires an off-host copy. Add the disk-full case to the NFR-9 kill loop.

### C-5. The Cutover window has a UID collision, no catch-up for late mail, and no rollback

- **Location:** FR-65, FR-67, FR-68, UJ-2, SM-1, addendum Cutover sequence steps 4 to 6.
- **Problem:** FR-67 allows delta re-imports "as many times as needed", and FR-65 preserves UIDs. Once MX points to Tabellarius, new mail gets UID N+1 locally, while Modoboa (still receiving from senders with cached MX or retrying queues for days) may assign the same UID N+1 to a different message. A post-switch delta import must then renumber, which breaks UIDVALIDITY stability for the clients the whole migration exists to protect. There is also no requirement for flag changes made on Modoboa after the final delta, no reverse path back to Modoboa if a severe bug appears in week one, and SM-1 declares success at the moment Modoboa is shut down, which rewards destroying the rollback option.
- **Failure scenario:** the author switches MX with a 1-hour TTL. Over the next two days, 30 messages still land on Modoboa. A delta import either drops them, or inserts them with new UIDs while preserving UIDVALIDITY, so Thunderbird's cache now disagrees with the server and shows the wrong body under a cached UID. In week two a store bug corrupts a mailbox; there is no way back to Modoboa without a full client resync and lost mail.
- **Fix:** Specify the window: before MX switch, Modoboa relays to Tabellarius (transport map) instead of delivering locally, so no message can be delivered on both; the final delta runs after that switch; any message found on Modoboa later is imported as a new message with a fresh UID in the same UIDVALIDITY (legal: UIDs only grow). Add a rollback requirement: until SM-4 completes, the Operator can export every account to Maildir with Dovecot-compatible UID lists (FR-59 extended) and Modoboa is kept installed and stopped, not removed. Redefine SM-1 as "Modoboa stopped for four weeks with no rollback needed".

---

## High

### H-1. MVP-A is too large for the Cutover goal, and the pace checkpoint cannot fire usefully

- **Location:** §10.1, §12 pace checkpoint, SM-1, SM-7, SM-8, NFR-1 to NFR-21.
- **Problem:** MVP-A includes about 60 FRs, 21 NFRs (7-day soak, 1,000-kill loop, differential testing against Postfix and Dovecot, fuzzing of every parser including WebDAV, iCalendar and vCard), signed APT and DNF repositories for five distributions, two web UIs, Shadow mode, DANE publication and outbound DMARC reports. The goal is to move two personal mailboxes and a handful of senders. The pace checkpoint applies only to "foundations and store milestones", which are not defined anywhere, and offers only two items to cut. No estimate appears in the PRD, and the addendum admits FR-38 is not sized.
- **Failure scenario:** foundations finish in seven weeks, so the checkpoint passes. The remaining MVP-A then takes a year because each of 20 secondary features is "only a week". The author keeps paying for Modoboa, and the motivation that drives a solo project erodes before anything ships.
- **Fix:** Split MVP-A into a Cutover gate and a public-release gate. Keep in the Cutover gate, respecting the owner's decision: FR-1 to FR-4 (records printed, no provider API), FR-6 without TLSA rollover, FR-7 to FR-13, FR-15 to FR-19 (TOTP only, no passkeys yet), FR-21 to FR-24, FR-26 (raw Sieve and importer, no rule editor UI), FR-28 to FR-30, FR-32, FR-35 to FR-37, FR-41 to FR-46 (FR-45 per the checkpoint), FR-48 to FR-50, FR-52 and FR-53 (owner decision; Radicale also goes away at Cutover), FR-54, FR-55, FR-56, FR-57, FR-58, FR-59 (needed for rollback, C-5), FR-64 to FR-68, FR-79 to FR-81, `.deb` for Debian only, and NFR-9, NFR-11, NFR-13 for internet-facing parsers only (SMTP, MIME, DKIM, SPF, DMARC, ARC, IMAP). Move to the public-release gate: DNS provider API (FR-4), daily drift alerts (FR-5), DANE and TLSA rollover (FR-4, FR-6), ARC sealing (FR-14), FR-25, FR-27, FR-31 export, FR-38, FR-40 UI, FR-51 (iOS profile, Autodiscover, Outlook in CR-2), FR-62, passkeys, TPM binding, RPM and DNF, CR-4 diff preview, NFR-10 soak, differential testing, fuzzing of authenticated-only parsers. Define the checkpoint milestones by deliverable (for example: SMTP in, store, IMAP read path working against Thunderbird) and add a second checkpoint at the halfway point of the Cutover gate.

### H-2. No outbound queue management for the Administrator

- **Location:** FR-60, FR-44, FR-82.
- **Problem:** The Admin console scope lists Delivery history of Sending identities but nothing to act on the queue: list by destination, retry now, hold, release, delete, return to sender, pause a destination domain. Users' outbound mail is not searchable by the Administrator at all (FR-40 is User-only, FR-44 is identity-only).
- **Failure scenario:** the IP gets blocklisted at Microsoft. 3,000 messages pile up for `outlook.com`, retrying every 2 hours and deepening the block. The Administrator can see a backlog notification (FR-82) and do nothing except stop the server.
- **Fix:** Add an FR "Queue management `MVP-A`" covering per-destination view, hold and release of a destination, retry now, delete with or without a DSN, and Administrator search across all outbound Delivery records (User and identity) with the access logged per NFR-20.

### H-3. No non-delivery report for local Users

- **Location:** FR-37, FR-40.
- **Problem:** FR-37 defines a delay notice after 4 hours and expiry after 5 days, but nowhere requires a non-delivery report (RFC 3464 DSN) to the submitting User on permanent failure or expiry. FR-40 only lets the User look it up.
- **Failure scenario:** the author mistypes a client's address. The remote server answers `550 5.1.1`. Nothing appears in the Inbox; the author waits a week for a reply that will never come.
- **Fix:** Require a DSN to the submitting Mailbox account on every permanent failure and on expiry, with the decoded remote answer from FR-44 in the human-readable part. Sending identities keep FR-43 behavior instead.

### H-4. IPv6 and multiple addresses are absent

- **Location:** FR-2, FR-4 (SPF), FR-37, CR-5.
- **Problem:** Preflight checks "the host IP" (singular). Most VPS images have IPv6 enabled; the MTA will prefer AAAA records to Gmail and Microsoft. Gmail applies stricter rules to IPv6 senders (PTR required, authentication required). Nothing covers per-family reverse DNS, HELO matching per source address, SPF containing both families, or choosing or disabling outbound IPv6.
- **Failure scenario:** IPv4 PTR is perfect, IPv6 has the provider's generic PTR. Every message to Gmail goes out over IPv6 and is rejected with a 550 citing IPv6 sending guidelines. Preflight was green.
- **Fix:** Preflight checks forward-confirmed reverse DNS and blocklist status for every public address of each family the server will use; outbound source address per family is configurable, and IPv6 outbound is disabled by default when its PTR fails; SPF generation includes every outbound address; Delivery records show the source address used.

### H-5. The DNS resolver is unspecified, which silently breaks DANE and blocklists

- **Location:** FR-28, FR-33, FR-37, FR-4 (TLSA), FR-2, §8 (one binary).
- **Problem:** DANE requires DNSSEC-validated answers; trusting the AD bit from a remote resolver is insecure, and systemd-resolved does not validate by default. Major DNS blocklists refuse queries arriving through large public resolvers and return special codes (for example `127.255.255.x`) meaning "query refused", which naive code treats as "listed". The PRD neither requires a validating resolver nor defines how blocklist error codes are handled.
- **Failure scenario:** the VPS uses the provider's or a public resolver. Blocklist queries return the refusal code for every IP; the reject layer refuses every inbound message at SMTP time from the first minute after Cutover. Or DANE is "on" but validates nothing.
- **Fix:** Add an FR: the server uses a DNSSEC-validating recursive resolver (built in, or a local one checked at preflight); DANE is disabled with a visible warning when validation is unavailable; blocklist return codes outside the documented listing range are treated as "unavailable", never as "listed", and raise an Administrator alert; preflight tests a known-listed and a known-clean test entry for each enabled list.

### H-6. Authentication rate limiting enables account lockout and collapses behind a reverse proxy

- **Location:** FR-18, FR-61, FR-15, FR-17.
- **Problem:** A limiter "keyed by account" that blocks the account lets anyone lock the owner out of every protocol by spraying bad passwords for that address. FR-61 recommends a reverse proxy such as Lorica for the Admin console (and the portal and webmail will often sit behind one too), in which case every web sign-in arrives from the proxy's address and the network key either blocks everyone or nobody. The Argon2 concurrency cap (FR-15) turns a sign-in flood into an outage of legitimate sign-ins. App password entropy and storage are not specified, so the implementer cannot decide whether App passwords need the same limiter.
- **Failure scenario:** a botnet sprays `romain@` on 587 from 5,000 addresses. The account-keyed limit trips; the author's phone and Thunderbird are refused for hours.
- **Fix:** Account-keyed limits slow down only unknown sources; sources with a recent successful sign-in for that account and App passwords are exempt. App passwords are generated with at least 128 bits of entropy, shown once, stored hashed with a fast keyed hash (not Argon2), which removes them from the Argon2 cap. Require PROXY protocol or a trusted-proxy list for client address extraction on every listener.

### H-7. Persistence controls are bypassable through protocols other than the portal

- **Location:** FR-19, FR-26 (raw Sieve upload), FR-69 (JMAP Sieve), FR-84 (ManageSieve), FR-17.
- **Problem:** FR-19 requires re-authentication and a notification when a forwarding rule or redirect is created, but the stated path is the Account portal. A raw Sieve upload, JMAP Sieve (MVP-B) and ManageSieve (P2) all create redirects, and JMAP and ManageSieve authenticate with App passwords that cannot do interactive re-authentication.
- **Failure scenario:** an attacker holding a JMAP-scoped App password uploads a Sieve script with `redirect :copy "drop@attacker.example"`. The User's entire mail is silently copied out for months; FR-19's notification never fires.
- **Fix:** Any Sieve script, from any channel, that adds or changes an external redirect target is stored but inactive until confirmed through the web with re-authentication; the notification fires on submission. Apply the same to vacation responders that include external addresses and to `:copy` redirects. Test it per channel.

### H-8. Known correspondent can be poisoned and then bypasses the filter

- **Location:** FR-53, FR-24, FR-28, FR-29 (sender reputation), glossary.
- **Problem:** "Every address a User sends mail to" includes vacation replies, Sieve redirects and replies to spam ("please remove me"). A Known correspondent with aligned authentication is never refused and not filed to Junk. Any spammer that triggers a vacation reply, or that the User answers once, gets a permanent filter bypass. Separately, FR-29 lets one account's Junk moves update a shared sender reputation, so on a multi-user install one User can push a legitimate sender into Junk for everyone.
- **Failure scenario:** the author goes on holiday; 400 spam senders with valid SPF on throwaway domains get a vacation reply and become Known correspondents. Their next campaigns land in the Inbox, and SM-4 fails while the counter-metric SM-C1 forbids raising the score.
- **Fix:** Only messages composed by the User (submission or Webmail, not automatic replies, redirects, DSNs or vacation) add to collected recipients; an address the User moved to Junk loses Known status; Known status is per Mailbox account. Server-wide reputation updates need agreement from several accounts or are Administrator-gated on multi-user installs.

### H-9. Client-set junk keywords will corrupt training and the Spam metric

- **Location:** glossary (Junk move), FR-29, FR-31, SM-4.
- **Problem:** The Junk move definition includes setting `$Junk` or `$NotJunk` from any client. Desktop clients with their own adaptive junk filtering (Thunderbird is the usual example) set junk keywords and move messages automatically, without a human decision. The PRD treats those as explicit User signals.
- **Failure scenario:** Thunderbird's local classifier tags every incoming newsletter as ham and auto-moves some messages to Junk. The server trains on thousands of unreviewed verdicts, the per-account statistics drift toward Thunderbird's mistakes, and the Spam metric counts machine actions as missed spam. SM-4 becomes unmeasurable.
- **Fix:** Count only Mailbox moves (and the JMAP or EAS equivalents) as Junk moves; ignore keyword-only changes for training, or accept only the RFC-registered keywords after verifying the major clients' behavior during interop testing. Record the client `ID` on each training event so the metric can exclude automatic clients. Add Thunderbird adaptive-junk behavior to the §13 open questions.

### H-10. "Stolen disks are protected" is false on the reference deployment

- **Location:** §4.10 description, FR-3, FR-54, §12 encryption risk.
- **Problem:** Without a TPM, an encrypted system credential is protected by a host secret stored on the same disk. Most small VPS offerings expose no TPM. A disk image or provider snapshot therefore contains both the wrapped Master key and the secret to unwrap it; encryption at rest protects backups and deleted accounts, not a stolen disk. The PRD only says snapshots are "less protected". There is also no requirement on how Master key rotation (FR-81) interacts with older backups and an already-stored Recovery bundle, and "confirm the Recovery bundle is stored offline" is a checkbox, not a test.
- **Failure scenario:** the Operator rotates the Master key in month three. Two weeks later the host dies. The Recovery bundle on the USB stick predates the rotation, and the newer backups cannot be decrypted. Or the bundle passphrase was never tested and is wrong.
- **Fix:** State the threat model honestly per configuration (TPM, no TPM, optional boot-time passphrase unlock with its unattended-restart cost). Require the Recovery bundle to cover every key generation still needed by retained backups, require a new bundle after rotation with the rotation not completing until it is confirmed, and verify the bundle at setup by decrypting a test object with it (not a checkbox).

### H-11. Account deletion is immediate and irreversible, and restore is whole-host only

- **Location:** FR-8, FR-55, FR-57, FR-86 (undelete in P4).
- **Problem:** Deletion destroys the data key at once. Restore exists only "onto a fresh host" for the whole server. There is no grace period, no per-account, per-Mailbox or per-message restore until P4.
- **Failure scenario:** the Administrator deletes the wrong account, or a User empties a Mailbox by mistake in Thunderbird. The only recovery is restoring the entire server from last night's backup onto another host, losing every other account's mail since then.
- **Fix:** Deletion first suspends and schedules destruction after a grace period (for example 7 days) with a cancel action; key destruction happens at the end. Add per-account restore from backup into a live server (as a new Mailbox named after the restore date) in MVP-A; it is also the only humane answer to "I deleted my folder".

### H-12. Upgrades have no rollback path that does not lose mail

- **Location:** FR-79, FR-57, NFR-7, CR-4.
- **Problem:** Migrations are forward-only and the binary refuses a newer schema. The only rollback is restoring the pre-migration snapshot, which discards every message received since. A full-store snapshot on a large store cannot complete inside the 5-second interruption unless it relies on filesystem copy-on-write, which the PRD does not require. Client behavior during the restart (IDLE drop, in-progress submissions, outbound connections) is unspecified.
- **Failure scenario:** a release with a migration bug corrupts message flags on day two. The Operator restores the snapshot and loses two days of inbound mail, or keeps the bad release.
- **Fix:** Require migrations to be split into expand and contract releases so the previous minor version can still read the store for one release cycle; or require the snapshot plus an operation log replay so a rollback re-applies messages received after it. Specify that the snapshot is taken in the background before the restart and that the 5-second target excludes it. Specify graceful drain: IMAP sends `BYE`, SMTP answers 421, submissions in progress complete.

### H-13. Bounce classification can permanently suppress valid recipients

- **Location:** FR-43, FR-46, UJ-4.
- **Problem:** "Hard bounces add the recipient to the Suppression list" without defining a hard bounce. Many 5xx answers are policy or reputation rejections (Gmail 550 5.7.1, Microsoft 550 5.7.708) that say nothing about the recipient.
- **Failure scenario:** the IP has a bad day at Microsoft. Every password reset to an Outlook address that day returns 5.7.x and is suppressed. Weeks later users still never receive resets, silently.
- **Fix:** Only recipient-invalid enhanced codes (5.1.1, 5.1.10, 5.2.1 and similar, per a documented table) suppress. Policy and reputation 5xx answers mark the attempt failed and alert the Administrator without suppressing. Suppression entries record the triggering answer and expire after a configurable period.

### H-14. The crash-safety test does not test durability

- **Location:** NFR-9, FR-21.
- **Problem:** 1,000 forced kills of the process test crash consistency, not durability: data written to the OS page cache survives `kill -9`. A store that never calls fsync passes NFR-9 while violating FR-21's "250 only after durable storage" on power loss or kernel panic.
- **Failure scenario:** the VPS host reboots ungracefully. The last 30 seconds of acknowledged mail are gone; senders were told `250` and will never retry.
- **Fix:** Add a power-loss variant: run the store on a VM or a fault-injecting block layer (for example dm-flakey or a VM hard reset) and verify every acknowledged message survives. State the fsync requirement explicitly for the SMTP data path.

### H-15. Memory, latency and encrypted index targets conflict, and the memory metric is undefined

- **Location:** NFR-1, NFR-2, NFR-6, FR-54 (index encryption), SM-C3, addendum spike targets.
- **Problem:** The reference load is 50 accounts of up to 50,000 messages, an index of several gigabytes. NFR-1 caps resident memory at 256 MB, NFR-6 wants a p99 search under 100 ms, FR-54 wants the index encrypted per account, and SM-C3 forbids meeting memory by dropping caches until latency breaks. Whether p99 is measured warm or cold is unstated. "Resident memory" is undefined: with mmap-based stores, RSS includes file-backed pages, and a cgroup memory limit (the CI gate) counts page cache, which the kernel reclaims, so the gate mostly tests "not OOM-killed".
- **Failure scenario:** the spike chooses a design, CI passes, and in production a cold search on an account not touched for an hour takes 800 ms while the team argues whether NFR-6 applies to cold queries.
- **Fix:** Define memory as anonymous memory (or PSS excluding file-backed pages) and measure it separately from page cache. Define NFR-6 for warm and cold cases with separate targets (for example cold p99 under 500 ms). Make the spike report the cost of index encryption on cold queries explicitly.

### H-16. The first-run setup page can be claimed by whoever reaches it first

- **Location:** FR-1, UJ-1, FR-61.
- **Problem:** Setup can run "from a first-run page". Nothing says where it listens or how the first visitor proves they are the Operator. FR-61's loopback default covers the Admin console, not necessarily the setup page.
- **Failure scenario:** the package starts the service on install; a scanner finds the first-run page on the public address within minutes and creates the first Administrator account with its own TOTP.
- **Fix:** The first-run page listens on loopback only, or requires a one-time setup token printed to the journal and console by the package, valid for one hour and one use.

### H-17. Server-side fetchers can reach the loopback Admin listener

- **Location:** FR-74, FR-76, FR-37 (MTA-STS policy fetch), FR-6, FR-61, FR-82.
- **Problem:** The private-address restriction is stated only for the image proxy (FR-76). The unsubscribe fetcher (FR-74) posts to a URL from an attacker-authored message, and outbound MTA-STS fetches `https://mta-sts.<recipient domain>/`, whose DNS the attacker controls. FR-61 makes loopback the access boundary of the Admin console, and FR-82 puts the health and metrics endpoints on the same listener.
- **Failure scenario:** an attacker sends a DKIM-signed newsletter whose `List-Unsubscribe` points at a hostname that resolves to `127.0.0.1` on the admin port. The User clicks unsubscribe; the server POSTs to its own admin API from loopback. Or a recipient domain's `mta-sts` host resolves to `::1` and the fetcher probes internal services.
- **Fix:** One outbound HTTP fetcher for every server-side fetch, with a single policy: resolve then pin the address, refuse loopback, private, link-local, unique-local, IPv4-mapped and NAT64 ranges, refuse redirects to such addresses, cap size and time. The Admin listener authenticates every request including from loopback; loopback is defense in depth, not authorization.

---

## Medium

### M-1. Notifications are addressed to accounts that cannot receive mail

- **Location:** FR-5, FR-82, glossary (Administrator account "never receives mail"), FR-13.
- **Problem:** FR-5 notifies "the Administrator", whose account never receives mail. Email notifications about outbound failures (queue backlog, IP blocklisting) travel through the failing outbound path.
- **Failure scenario:** the IP is blocklisted at Gmail; the alert email to the Operator's Gmail address is itself refused.
- **Fix:** Configure an explicit notification address (local Mailbox preferred, delivered locally without the outbound queue) plus webhook; require at least one channel that does not depend on outbound SMTP.

### M-2. postmaster and abuse addresses are not required

- **Location:** FR-7, FR-10, FR-25.
- **Problem:** RFC 5321 requires `postmaster` for every domain; `abuse` is expected by RFC 2142 and by blocklist operators. Nothing guarantees they exist, survive catch-all changes, or bypass the reject layer.
- **Failure scenario:** a blocklist operator writes to `postmaster@` to report a compromised account; the address does not exist and the listing stays.
- **Fix:** Every Hosted domain has `postmaster` and `abuse` routed to a configured Mailbox, not removable, exempt from SMTP-time content rejection.

### M-3. Deleting a Masked alias undoes its revocation through the Catch-all

- **Location:** FR-10 (resolution order), FR-12.
- **Problem:** A disabled Masked alias is refused, but a deleted one no longer matches and falls through to the Catch-all. Also, Masked aliases in a personal domain reveal the owner through the domain name, which the PRD does not acknowledge.
- **Failure scenario:** the author deletes the spammed shop alias to tidy the list; the spam now arrives through the Catch-all.
- **Fix:** Deleted Masked aliases leave a tombstone that keeps refusing mail; Catch-all never matches a tombstoned address. Allow a dedicated domain for Masked aliases.

### M-4. Users can send as any Alias, not only those that reach them

- **Location:** FR-35, FR-72.
- **Problem:** "Own addresses, Aliases, plus-addresses and Masked aliases" does not restrict Aliases to those that deliver to the submitting User.
- **Failure scenario:** in the 25-person firm, an employee sends as `ceo@` or `billing@` (Aliases delivering to others) and it passes DKIM and DMARC.
- **Fix:** A User may send as an Alias only if the Alias resolves to their account, or if an Administrator granted send-as explicitly.

### M-5. DMARC reject at SMTP time conflicts with mailing lists and the zero false positive goal

- **Location:** FR-23, FR-24, SM-4, SM-C1.
- **Problem:** Mailing lists and forwarders break DKIM; mail from `p=reject` domains via lists is refused at SMTP time. ARC is only a "weak positive signal", so a valid ARC chain from a trusted forwarder does not prevent the reject.
- **Failure scenario:** a colleague (Known correspondent) at a `p=reject` domain posts to a technical list the author is on; the list copy is refused and the author never sees it; SM-4's Known correspondent check cannot even notice it because it never reached Junk.
- **Fix:** A valid ARC chain from a configurable trusted-sealer list overrides DMARC `reject` to "accept and score"; mail with list headers and a DMARC failure is filed, not refused; record refused messages in a queryable rejection log so false refusals are measurable.

### M-6. Deliverability success metrics depend on a declared non-goal

- **Location:** SM-5, FR-14, §9 ("Guaranteed inbox placement" is a non-goal), CR-5.
- **Problem:** SM-5 requires inbox placement at Gmail and Outlook.com, which §9 says the product cannot guarantee. "Mail forwarded to a Gmail address passes authentication" is unachievable for messages whose original DKIM breaks in transit and whose ARC seal Gmail does not trust. CR-5 includes complaint-rate thresholds the product cannot control.
- **Failure scenario:** a fresh IP lands in Outlook.com's Junk for its first weeks; SM-5 fails though the software is correct.
- **Fix:** Measure what the software controls: SPF, DKIM, DMARC pass on test messages, forwarded mail keeps a passing SPF (via SRS) and an intact original DKIM where the original had one. Keep inbox placement as an observed, non-gating indicator.

### M-7. Spam success metrics and Shadow mode measure less than they claim

- **Location:** SM-3, SM-4, FR-32, addendum (Shadow mode classify-only, "no second copy").
- **Problem:** SM-3's "hand-labeled sample" has no minimum size; a 20-message sample passes trivially. SM-4 has no baseline volume: if the author receives 3 spam a week, "at most one" is weak evidence. The usual way to copy traffic from Postfix (`always_bcc` or `recipient_bcc_maps`) replaces the envelope recipients, so per-account statistics and routing cannot be evaluated on the copy. Layers excluded from the shadow score (greylisting, connection reputation) mean SM-3 measures a different filter than production. Labeling requires storing the copies, which contradicts "no second copy of the author's mail".
- **Failure scenario:** Shadow mode passes on a small sample with half the layers excluded; after Cutover the full filter, with greylisting and per-account statistics live, behaves differently and SM-4 fails.
- **Fix:** Set a minimum labeled sample (for example all inbound mail of the two weeks, or at least 300 messages with at least 50 spam), name the capture mechanism (a Postfix content filter or milter tap preserving envelope recipients), state retention and encryption of shadow copies and their deletion at Cutover, and report the share of messages for which each layer was excluded.

### M-8. TLS 1.2 minimum on port 25 conflicts with opportunistic TLS

- **Location:** NFR-14, FR-21, FR-37.
- **Problem:** "TLS 1.2 minimum on every listener" includes inbound port 25 and, by extension, opportunistic outbound. A legacy MTA offering only TLS 1.0 fails the handshake; some senders then defer instead of retrying in plaintext. Outbound, a failed opportunistic handshake either falls back to plaintext (contradicting the spirit of NFR-14) or fails delivery (contradicting opportunistic TLS).
- **Failure scenario:** an old appliance at a customer site cannot deliver invoices to the firm for five days.
- **Fix:** Apply the TLS 1.2 floor to submission, IMAP, DAV, HTTPS and policy-required outbound (DANE, MTA-STS). Port 25 inbound and opportunistic outbound accept older versions or plaintext and record the downgrade in authentication results and Delivery history.

### M-9. Port 443 sharing and ACME behind a reverse proxy are not covered

- **Location:** FR-6 (TLS-ALPN), FR-61, §2.3 UJ-1, sibling-project context.
- **Problem:** Webmail, portal, autoconfig, MTA-STS, the Content origin and the TLS-ALPN challenge all want port 443. An Operator already running Lorica or another web server on the host cannot satisfy TLS-ALPN-01 or serve these hosts without a defined proxy mode.
- **Failure scenario:** the author installs on the host that already runs Lorica; certificate issuance fails and setup cannot finish.
- **Fix:** Define a "behind reverse proxy" mode: HTTP-01 or DNS-01 challenges, PROXY protocol or trusted forwarded headers for client addresses (also needed by H-6), and documented Lorica routes.

### M-10. Certificates for legacy client host names are missing

- **Location:** FR-6, FR-65 ("reconnects without a full resynchronization"), UJ-2.
- **Problem:** Certificates cover "the mail host" and per-domain MTA-STS and autoconfig hosts. Existing clients are configured with Modoboa's host name, which may differ from the new server host name, and small companies commonly use `mail.<each domain>`.
- **Failure scenario:** the Gmail app is configured for `mail.olddomain.example`; after the A record switch it gets a certificate for another name and refuses to connect.
- **Fix:** Allow additional client-facing host names per Hosted domain, issue certificates for them, and add "client host names covered" to the Cutover checklist.

### M-11. Passkey relying-party scope will break between MVP-A and MVP-B

- **Location:** FR-1, FR-16, FR-61, FR-63 ("Account portal pages become the Webmail settings").
- **Problem:** WebAuthn credentials are bound to an RP ID. A passkey registered on the Admin console through an SSH tunnel to `localhost`, or on a portal host that differs from the later Webmail host, does not work on the new origin.
- **Failure scenario:** in MVP-B every User's passkey stops working when the portal moves into the Webmail host; the Administrator's passkey stops working when the console moves behind a reverse proxy.
- **Fix:** Fix the RP ID policy now: the registrable mail domain (or a stated parent) as RP ID; refuse passkey enrolment on `localhost`; fall back to TOTP for loopback setup.

### M-12. Generated DNS records can downgrade or clobber existing ones

- **Location:** FR-4, FR-6 (TLSA rollover), FR-64.
- **Problem:** DMARC "starts at `p=none`", including for imported domains that already publish `p=reject`. SPF is generated without merging existing includes for other senders. With a DNS provider API, "offers to create them" can overwrite. TLSA rollover "publishes the next key's TLSA record before switching" but does not wait for propagation.
- **Failure scenario:** the author's domain already has `p=reject`; setup's printed records downgrade it to `p=none`, inviting spoofing during migration. A newsletter tool's SPF include disappears.
- **Fix:** Show a diff against live records; for imported or existing domains keep the stricter current policy; merge SPF mechanisms; switch TLSA keys only after the new record has been observed on all authoritative servers and two TTLs have elapsed.

### M-13. Retention rules conflict with an append-only audit log, and deletion leaves residue

- **Location:** NFR-18, NFR-19, NFR-20, FR-55.
- **Problem:** Security events go to a hash-chained, append-only audit log, yet NFR-18 requires their IP addresses to be pseudonymized after 30 days and deleted after 6 months; a naive hash chain cannot be pruned. Account deletion (FR-55) says nothing about the account's addresses in other accounts' collected recipients, Delivery history, sender reputation or the audit log. The system journal keeps IP addresses under its own retention, outside the product's control. Per-account spam statistics have no retention.
- **Failure scenario:** a GDPR erasure request: the Operator cannot pseudonymize old audit entries without breaking tamper evidence, and the journal still holds the IPs a year later.
- **Fix:** Design the audit log with periodic signed checkpoints so segments can be pruned or pseudonymized; list every store that references an account and its handling on deletion; document journald retention settings in the package and log pseudonymized identifiers by default.

### M-14. Administrator access to content has unaudited paths, and tamper evidence is overstated

- **Location:** FR-62, FR-59 (Administrator export), FR-58 (decryption sample), FR-81, NFR-20.
- **Problem:** FR-62 requires a reason for opening a message, but the Administrator can export a whole account (FR-59) and the CLI can do anything. A hash chain on the same host does not resist the root user rewriting it.
- **Failure scenario:** in the firm, an Administrator exports a colleague's mailbox; the audit log shows "export" with no reason, or the CLI path logs nothing.
- **Fix:** Every content-access path (export, CLI, restore preview) requires a reason and writes the audit entry; anchor the audit chain head periodically outside the host (notification channel or backup) and state that tamper evidence does not cover root.

### M-15. The supported scale is untested extrapolation

- **Location:** NFR-5.
- **Problem:** "Tested at 50 accounts, supports 500 accounts and 20 GB each" is a 10x claim with no test, implying up to 10 TB on one host with a single writer per store.
- **Fix:** Either test at 500 accounts (synthetic) before claiming it, or state "tested at 50, expected to scale to 500, unverified".

### M-16. No connection and resource limits per source or per account

- **Location:** NFR-11, NFR-13, FR-48, FR-21.
- **Problem:** Parser limits exist, but there are no limits on concurrent connections per IP, IMAP connections per account, SMTP sessions per IP, slow-client timeouts, or command rates.
- **Failure scenario:** a misbehaving client opens 400 IMAP connections; one botnet holds 2,000 slow SMTP sessions; NFR-1 and NFR-2 are blown and legitimate senders get 421.
- **Fix:** Add defaults for each limit, with metrics and documented tuning.

### M-17. "Known malware" detection is undefined and fuzzy hashing may leave the host

- **Location:** FR-24, FR-28, NFR-17.
- **Problem:** FR-24 relies on "known malware" as a hard signal, but no antivirus is in scope (an external daemon would violate the one-binary rule) and nothing defines detection. "Fuzzy content hashes" may mean external hash networks, which NFR-17 forbids except for DNS-based queries.
- **Fix:** State malware handling explicitly: dangerous attachment type policy, hash lists over DNS, no signature scanning in MVP-A. State whether fuzzy hashes are local only or queried over DNS, and list them in FR-33.

### M-18. The Cutover sequence and checklist are inconsistent

- **Location:** addendum Cutover sequence, FR-68, FR-36, §10.2 note, FR-65.
- **Problem:** Step 2 relays Sending identities through Tabellarius before the dry-run import of step 4, which brings the DKIM keys and selectors; without them identities sign with new selectors, contradicting FR-36 "DNS does not change at Cutover", and SPF must already include the new IP. FR-68's checklist omits identity relay, SPF, and client host names. The §10.2 note says the Cutover "needs only mail", but FR-65 imports Radicale and SM-1 shuts Modoboa down; deferring FR-52 means keeping a standalone Radicale, which the PRD never says.
- **Fix:** Import directory and DKIM keys first, update SPF, then relay identities; add those items to FR-68; state the Radicale fallback if FR-52 moves.

### M-19. The Admin API's authentication is unspecified

- **Location:** FR-60, FR-80.
- **Problem:** Settings are "editable from the Admin console, an API or the command line". No requirement says how the API authenticates, whether tokens are scoped, expire, or bypass 2FA.
- **Fix:** API tokens are created by a 2FA-authenticated Administrator, scoped, expiring, revocable, logged; no token can create Administrator accounts.

### M-20. No break-glass path for lost 2FA

- **Location:** FR-1, FR-9, FR-16, FR-81.
- **Problem:** A single Administrator who loses their TOTP device and recovery codes is locked out of a console that cannot be used without 2FA. The Administrator cannot reset a User's 2FA either.
- **Fix:** A root-only CLI command resets an Administrator's 2FA with an audit entry; Administrators can reset a User's 2FA with notification to the User.

### M-21. Default greylisting delays one-time codes from first-contact senders

- **Location:** FR-28, §8 good defaults.
- **Problem:** Greylisting is skipped only for Known correspondents. Verification codes and password resets come from senders the User never wrote to; some large senders retry from different addresses.
- **Failure scenario:** the author signs up somewhere; the confirmation code arrives 20 minutes later, after it expired.
- **Fix:** Skip greylisting for senders with aligned DKIM from domains with a good reputation, use a /24 and /64 triplet, and allow-list major sender networks; or make greylisting score-triggered rather than default for all.

### M-22. List identity requirements stop at headers

- **Location:** FR-45, CR-5.
- **Problem:** Bulk-sender requirements include a low complaint rate and processing of feedback loops; the one-click endpoint needs signed, non-enumerable tokens and a public HTTPS listener. None is stated.
- **Fix:** Require signed unsubscribe tokens bound to identity and recipient, the endpoint host in FR-6, and ingestion of ARF feedback reports into the Suppression list.

---

## Low

### L-1. Time synchronization is not checked

- **Location:** FR-2.
- **Problem and fix:** TOTP, DKIM `x=`, ACME and certificate validation depend on the clock. Add a clock-sync check to Preflight and a health warning on drift.

### L-2. No local mail injection for the host

- **Location:** §8, FR-35.
- **Problem and fix:** Replacing Postfix removes `/usr/sbin/sendmail`; cron, unattended upgrades and system mail fail silently. Provide a sendmail-compatible injector or document the expected alternative.

### L-3. One expiry for all outbound mail

- **Location:** FR-37.
- **Problem and fix:** A password reset retried for 5 days is worse than failing fast. Allow a per-identity expiry.

### L-4. WCAG and languages are bound to MVP-B but apply to MVP-A surfaces

- **Location:** NFR-22, NFR-24, §10.1.
- **Problem and fix:** The Admin console and Account portal ship in MVP-A, but NFR-22 and NFR-24 are scheduled with MVP-B. State whether MVP-A UIs are exempt or retrofit them deliberately.

### L-5. Muted delivery rule without a mute control

- **Location:** FR-27.
- **Problem and fix:** No MVP-A client sets the muted state; it is untestable dead code until P3. Move it to P3.

### L-6. Throughput test conditions are undefined

- **Location:** NFR-4.
- **Problem and fix:** DNS lookups dominate inbound latency. State whether the test uses a local DNS fixture and what message mix and size distribution it uses.

### L-7. Conformance tooling cost is unacknowledged

- **Location:** CR-3, CR-2.
- **Problem and fix:** CalDAVTester is old and hard to run in CI; Outlook desktop Autodiscover for IMAP is unreliable and newer Outlook syncs IMAP through Microsoft's cloud, which conflicts with the privacy stance. Confirm both are worth MVP-A effort.

### L-8. Quota edge cases

- **Location:** FR-13.
- **Problem and fix:** Quota notifications must bypass quota; a single account can exhaust a domain quota; RCPT-time checks cannot see message size without `SIZE`. State the behavior for each.

### L-9. The iOS profile carries a plaintext App password

- **Location:** FR-51.
- **Problem and fix:** Make the profile download one-time, short-lived, signed, and the App password revocable from the device list.

### L-10. The third-party exception list is incomplete

- **Location:** NFR-17.
- **Problem and fix:** MTA-STS fetches, ACME, unsubscribe requests, image fetches, DNS provider APIs and webhooks also reach third parties. List them.

### L-11. "Single-owner install" is undefined

- **Location:** FR-29 assumption.
- **Problem and fix:** The author's install has two Mailbox accounts. Define the criterion (for example, a setting chosen at setup).

### L-12. Post-quantum fallback semantics

- **Location:** FR-37, NFR-14.
- **Problem and fix:** "One retry uses classical key exchange" does not say whether the fallback is remembered per destination or retried each time, nor whether it applies under DANE or MTA-STS. Specify both and cache the result per destination for a bounded period.
