---
stepsCompleted: ['step-01-validate-prerequisites', 'step-02-design-epics', 'step-03-create-stories', 'step-04-final-validation']
inputDocuments:
  - docs/prd/prd-tabellarius-2026-12-06/prd.md
  - docs/prd/prd-tabellarius-2026-12-06/addendum.md
  - docs/prd/prd-tabellarius-2026-12-06/.memlog.md
  - docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md
  - docs/prd/architecture/architecture-tabellarius-2026-12-06/.memlog.md
  - docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md
  - docs/prd/ux-designs/ux-tabellarius-2026-12-06/EXPERIENCE.md
  - docs/prd/ux-designs/ux-tabellarius-2026-12-06/.memlog.md
author: 'Romain G.'
---

# Tabellarius - Epic Breakdown

## Overview

This document provides the complete epic and story breakdown for Tabellarius, decomposing the requirements from the PRD and the architecture spine into implementable stories. Stories for the Admin console, the Account portal and the Webmail name the `bmad-ux` contract (`DESIGN.md`, `EXPERIENCE.md`) as a prerequisite; that contract now exists (UX Design Requirements).

## Requirements Inventory

### Functional Requirements

98 FRs, one line each; the full text and bullets are in the PRD, section 4.

- **FR-1: Guided setup `MVP-A`** The Operator can run a guided setup that sets the server host name, the Install type, the first Hosted domain, the first Administrator account with 2FA enrollment, the ACME contact, the notification address (FR-90) and the backup target (FR-63).
- **FR-2: Host preflight `MVP-A`** The system checks, before accepting the configuration: outbound port 25 is reachable; every public IPv4 and IPv6 address the server will send from has forward-confirmed reverse DNS; none of these addresses is listed on any IP blocklist enabled by FR-36; the clock is synchronized; the DNS resolver validates DNSSEC (FR-7).
- **FR-3: Master key and Recovery bundle `MVP-A`** The system creates the Master key at setup, stores it outside the data directory as an encrypted system credential, and produces a Recovery bundle.
- **FR-4: DNS records `MVP-A`** The system generates DKIM keys and the record set for each Hosted domain: MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, the Web host, the Content origin host and CAA.
- **FR-5: DNS verification and drift alerts `MVP-A`** The system verifies every record after setup and on demand.
- **FR-6: Certificates `MVP-A`** The system obtains and renews ACME certificates for the mail host, the additional client host names of each Hosted domain (for example `mail.<domain>` kept from the previous server), the Web host, the Content origin, and the MTA-STS and autoconfig hosts of each Hosted domain, and serves the MTA-STS policy itself.
- **FR-7: DNS resolution `MVP-A`** The system resolves DNS through a DNSSEC-validating resolver, built in or local to the host and checked by the Preflight.
- **FR-8: Reverse proxy mode `MVP-A`** The Operator can run the web interfaces behind a reverse proxy (such as Lorica) on a host where another server owns port 443.
- **FR-9: Hosted domains `MVP-A`** The Administrator can add, verify and remove Hosted domains. Verification means the records of FR-4 resolve as expected.
- **FR-10: Mailbox accounts `MVP-A`** The Administrator can create, suspend, rename and delete Mailbox accounts, set their quota, reset their password, and reset their 2FA (the User is notified). The Administrator never sets or sees a User's password: creation and password reset issue a single-use Activation link, which only sets the password when the account has 2FA on.
- **FR-11: Administrator accounts `MVP-A`** The Administrator can create further Administrator accounts. Administrator accounts are distinct from Mailbox accounts and always require 2FA. A new Administrator is onboarded through the same Activation link, pointing at the admin listener and handed over with the SSH tunnel command (choose a password, then TOTP); an Administrator changes their own password after re-authentication, and another Administrator or root issues a reset link.
- **FR-12: Aliases and Catch-all `MVP-A`** The Administrator can create Aliases delivering to local Mailbox accounts or external addresses, and one Catch-all rule per Hosted domain.
- **FR-13: Plus-addressing `MVP-A`** Mail to `user+tag@domain` is delivered to `user@domain`, and the tag is available to filtering rules.
- **FR-14: Masked aliases `MVP-A+`** A User can create a Masked alias with a label, disable it, re-enable it and delete it from the Account portal, and send or reply from it.
- **FR-15: Quotas `MVP-A`** The Administrator can set a storage quota per Mailbox account.
- **FR-16: Forwarding `MVP-A`** Forwarding rewrites the envelope sender with SRS, and does not forward what the filter judged to be spam.
- **FR-17: Password storage and rules `MVP-A`** The system stores passwords as self-describing hashes with a memory-hard algorithm at no less than the OWASP baseline parameters, and from `MVP-A+` accepts imported Modoboa hashes. New passwords follow NIST SP 800-63B rev 4: 15 to 128 characters after Unicode NFKC normalization, no composition rules, no periodic change, checked against an embedded list of breached password hashes derived from Have I Been Pwned (no plaintext breach data) and refused when they contain the account address, its local part of at least 4 characters, the Hosted domain or the product name.
- **FR-18: 2FA `MVP-A`** A User can enable TOTP for the Account portal and, in MVP-B, the Webmail. 2FA is offered to every User, encouraged, and mandatory for Administrator accounts.
- **FR-19: App passwords `MVP-A`** A User can create App passwords, each scoped to one or more protocols and labeled by device, and revoke them.
- **FR-20: Authentication rate limiting `MVP-A`** The system applies one rate limiter to authentication across every protocol, keyed by source network and by account.
- **FR-21: Security page and persistence controls `MVP-A`** A User can see and revoke, on one Security page of the Account portal, their web sessions, App passwords, Forwarding and filtering-rule redirects.
- **FR-22: Web sessions and request protection `MVP-A`** Web sessions for the Admin console, Account portal and Webmail use host-only (`__Host-` prefixed), secure, HTTP-only, same-site-strict cookies with idle and absolute timeouts.
- **FR-23: Admin API and command-line access `MVP-A`** The admin API accepts only per-Administrator tokens created by an Administrator signed in with 2FA; tokens are scoped, expire, can be revoked and are logged on use. The local command line is reachable only by the service user and root.
- **FR-24: SMTP reception `MVP-A`** The system receives mail over SMTP with STARTTLS and the standard extensions for size, pipelining, 8-bit and UTF-8 mail, chunking and delivery status notifications.
- **FR-25: Protocol strictness `MVP-A`** The system accepts only the standard SMTP end-of-data sequence, rejects bare line feeds and bare carriage returns, and on every listener that offers STARTTLS (25, 587, 143) discards any input buffered before the TLS switch and closes connections that pipeline data after the command.
- **FR-26: Sender authentication checks `MVP-A`** The system evaluates SPF, DKIM and DMARC on every inbound message following RFC 9989 (including the `np` tag), and evaluates ARC chains.
- **FR-27: Refuse or file, never backscatter `MVP-A`** The system refuses a message at SMTP time only on server-wide verdicts: DMARC `reject` (as qualified in FR-26), a listing on a blocklist the default set marks high-confidence (the classification is documented per list), a known-malicious attachment hash or a forbidden attachment type (FR-30), or a total score above the reject threshold from server-wide layers. Otherwise it accepts and files the message.
- **FR-28: Received reports `MVP-A+`** The system files incoming DMARC and TLS-RPT aggregate reports addressed to a Hosted domain's report address into a dedicated Mailbox until the P4 report dashboard exists.
- **FR-29: Filtering rules (Sieve) `MVP-A`** A User can upload a Sieve script and set a vacation responder and a simple Forwarding target in the Account portal. Rules run at delivery.
- **FR-30: Layered filtering `MVP-A`** The system scores every inbound message with layers covering connection reputation and blocklists, envelope checks and greylisting, sender authentication, content (links, hidden text, image-heavy mail, dangerous attachments, fuzzy content hashes, bulk mail without unsubscribe), relationship (Known correspondent, first contact, display-name impersonation, lookalike domains) and per-account statistics.
- **FR-31: Learning from Junk moves `MVP-A`** A Junk move from any client trains that Mailbox account's statistics and updates sender reputation.
- **FR-32: Known correspondents `MVP-A`** The system keeps, per Mailbox account, the addresses its User composed mail to (through submission or the Webmail) and the addresses in their contacts.
- **FR-33: Verdict explanation `MVP-A`** The system stores, for every message, the score, the layers that fired and the decision, and shows them to the User (Account portal, then Webmail) and the Administrator.
- **FR-34: Spam metric `MVP-A`** The system computes the Spam metric per Mailbox account and ISO week and shows it in the Account portal and the Admin console.
- **FR-35: Shadow mode `MVP-A`** The Operator can run Shadow mode: the system receives a copy of live inbound traffic from a Trusted relay, with the original envelope recipients, classifies it and delivers nothing.
- **FR-36: Reputation services and their terms `MVP-A`** The default configuration enables only the blocklists, hash lists and shared fuzzy-hash services whose terms allow the deployment's use, taking the Install type into account, and the Administrator can supply a key for a commercial tier.
- **FR-37: Local AI spam model `P4`** The Operator can enable an optional local spam classifier. It is off by default, runs isolated from the main process with no network access (enforced by the sandbox, not by configuration) and no tools, receives only the sanitized visible text with hidden text stripped, sends nothing to any third party, and returns only a label from a fixed set.
- **FR-38: Submission `MVP-A`** Users and Sending identities submit mail on implicit-TLS port 465 and on port 587 with mandatory STARTTLS, after authentication.
- **FR-39: Outbound abuse control `MVP-A`** The system limits outbound mail per Mailbox account and for the whole server, and stops a burst before it damages the server's reputation.
- **FR-40: DKIM signing `MVP-A`** The system signs outgoing mail of every Hosted domain with an Ed25519 key and a 2048-bit RSA key, and the Administrator can rotate keys from the Admin console.
- **FR-41: Delivery and transport security `MVP-A`** The system delivers queued mail with retries, using DANE when the receiver publishes DNSSEC-validated TLSA records, otherwise MTA-STS when the receiver's policy is in `enforce` mode, otherwise opportunistic TLS.
- **FR-42: Delivery reports to Users `MVP-A`** The system sends the submitting User a non-delivery report on every permanent failure and on expiry, and a delay notice after 4 hours, each with the remote answer decoded as in FR-51.
- **FR-43: Queue management `MVP-A`** The Administrator can view the outbound queue by destination domain, hold and release a destination or a message, retry now, and delete messages with or without a non-delivery report; the report goes only to authenticated local senders, and forwarded mail follows FR-16.
- **FR-44: Outbound aggregate reports `MVP-A+`** The system sends daily TLS-RPT reports and DMARC aggregate reports in the RFC 9990 format to domains that request them.
- **FR-45: Hold queue: undo send and scheduled send `MVP-B`** A User can delay a submitted message until a release time: a short undo window by default, or a chosen date for scheduled send. Held messages can be canceled or edited until release.
- **FR-46: Delivery history for Users `MVP-A+`** A User can see the Delivery history of messages they sent in the last 30 days, in the Account portal and later the Webmail.
- **FR-47: Identity management `MVP-A`** The Administrator can create, suspend and delete Sending identities, each with one or more credentials, allowed sender addresses or patterns within Hosted domains, an optional source IP allowlist, and a type (Transactional identity or List identity).
- **FR-48: Identity rate limits `MVP-A`** Each Sending identity has limits per minute, per hour and per day and a maximum number of recipients per message, within the server-wide ceiling of FR-39.
- **FR-49: Bounce attribution `MVP-A`** The system attributes every bounce of a Sending identity's message to that message and recipient, and discards forged bounces.
- **FR-50: Bounce classification and Suppression list `MVP-A`** Only answers that say the recipient address is invalid (enhanced status codes 5.1.1, 5.1.10, 5.2.1 and the others in a documented table) add the recipient to the Sending identity's Suppression list, unless a documented answer says that the code is about a rate. Policy and reputation refusals mark the attempt failed and alert the Administrator without suppressing.
- **FR-51: Delivery history search `MVP-A`** The Administrator can search the Delivery history of any Sending identity by recipient, time and status, and open a Delivery record.
- **FR-52: List identities `MVP-A`** For a List identity, the system adds one-click unsubscribe headers covered by the DKIM signature, serves the unsubscribe endpoint, honors unsubscribes immediately, and adds unsubscribed recipients to the Suppression list, where they do not expire.
- **FR-53: IMAP access `MVP-A`** Users access their mail over IMAP on implicit-TLS port 993 and on port 143 with mandatory STARTTLS (FR-25), with IMAP4rev1 and IMAP4rev2 and the extensions modern clients rely on: IDLE, CONDSTORE, QRESYNC, MOVE, UIDPLUS, SPECIAL-USE, LIST-EXTENDED, LIST-STATUS, ESEARCH, LITERAL+, NAMESPACE, ID, ENABLE, QUOTA, SORT and THREAD.
- **FR-54: Multi-Mailbox membership `MVP-A`** A message can belong to several Mailboxes. Copying adds a membership, moving changes it, and expunging removes one membership.
- **FR-55: Standard keywords and Mailbox roles `MVP-A`** The system uses the registered names for keywords and Mailbox attributes (RFC 9979: `$muted`, `$canunsubscribe`, `$unsubscribed`, `$new`, `$memo` and others; `Scheduled`, `Snoozed`, `Memos`) and the standard roles Inbox, Junk, Sent, Drafts, Trash and Archive.
- **FR-56: Client autoconfiguration `MVP-A+`** The system publishes client configuration through Mozilla autoconfig, SRV records (implicit TLS listed first), Microsoft Autodiscover for IMAP clients, and `.well-known` discovery for CalDAV and CardDAV.
- **FR-57: Local mail injection `MVP-A+`** Programs on the host can send mail through a `sendmail`-compatible command, so cron, unattended upgrades and system notices keep working once Postfix is gone.
- **FR-58: CalDAV and CardDAV `MVP-A`** Users sync calendars and address books with DAVx5, iOS, Thunderbird and Apple Calendar over CalDAV and CardDAV, with incremental sync.
- **FR-59: Collected recipients `MVP-A`** The system adds every address a User composes mail to into a system address book that the User can edit (FR-32 rules), used for autocomplete and the Known correspondent signal.
- **FR-60: Encryption at rest `MVP-A`** The system encrypts every stored message body and attachment, mail metadata, the search index, and every stored secret (DKIM keys, TOTP seeds, ACME keys, signing keys), with 256-bit symmetric keys per account wrapped by the Master key.
- **FR-61: Account deletion `MVP-A`** When a Mailbox account is deleted, the system closes it at once (FR-10) and, after a grace period `[ASSUMPTION: 7 days]` during which the Administrator can cancel, destroys its data key and removes its data from live storage. The Admin console states the date by which the deletion is complete in backups.
- **FR-62: Full-text search `MVP-A`** The system indexes subject, sender and recipient names and addresses, body text and attachment names, insensitive to case and diacritics, for IMAP SEARCH and, in MVP-B, the Webmail.
- **FR-63: Backup and restore `MVP-A`** The Operator can run encrypted full and incremental backups to a target that common backup tools can copy, and restore them onto a fresh host with the Recovery bundle.
- **FR-64: Disk space protection `MVP-A`** Below a free-space reserve on the data volume `[ASSUMPTION: 10 percent or 2 GB, whichever is larger]`, the system answers temporary errors to inbound SMTP, IMAP APPEND and uploads, keeps the store consistent, and keeps serving reads and Administrator actions.
- **FR-65: Consistency check `MVP-A`** The Operator can run a consistency check that verifies message files against metadata, the search index, quota counters and a decryption sample, and repairs what can be rebuilt.
- **FR-66: Account export `MVP-A`** A User or the Administrator can export a Mailbox account: mail as mbox or Maildir, calendars as iCalendar, contacts as vCard.
- **FR-67: Safe message rendering `MVP-A`** Every web interface that shows message content (Admin console, Shadow mode labeling, Account portal, Webmail) renders it sanitized, in a sandboxed frame served from the Content origin that never runs script and receives no cookies, under a restrictive content security policy.
- **FR-68: Admin console scope `MVP-A`** The Administrator can manage, from the Admin console: Hosted domains, Mailbox accounts, Administrator accounts, Aliases, Catch-all rules, quotas, Sending identities with their Delivery history and Suppression lists, the outbound queue, DKIM keys, DNS check results, certificates, reputation services and the trusted-forwarder and Trusted relay lists, the rejection log, the Spam metric of each account, legacy-hash status, the last consistency check result, the Shadow mode report and labeling, the import reports, the Cutover checklist, settings and the audit log.
- **FR-69: Admin console exposure `MVP-A`** The Admin console listens on the loopback interface only by default; exposing it elsewhere requires an explicit setting, and remote access is documented through an SSH tunnel or a reverse proxy (FR-8).
- **FR-70: Administrator access to mail content `MVP-A+`** An Administrator can open the content of a User's mail, export it, or preview it during a restore only through an explicit action that states its reason; every such action, from the Admin console or the command line, is written to the audit log and shown on the User's Security page.
- **FR-71: Account portal scope `MVP-A`** A User can manage, in the Account portal: password, 2FA, App passwords, the Security page (FR-21), vacation responder, Forwarding, filtering rules and their Spam metric.
- **FR-72: Directory import `MVP-A`** The Operator can import Hosted domains, Mailbox accounts, Aliases, quotas and DKIM keys with their selectors, and from `MVP-A+` password hashes, from a Modoboa installation, from the command line, with the report viewable in the Admin console.
- **FR-73: Mail, filters, calendars and contacts import `MVP-A`** The Operator can import stored mail with flags, keywords, UIDVALIDITY and UIDs, Sieve scripts, and Radicale calendars and contacts.
- **FR-74: Spam bootstrap from import `MVP-A`** The importer trains each Mailbox account's statistics from its Junk Mailbox (spam) and recent Inbox and Archive (not spam), and seeds Known correspondents from Sent.
- **FR-75: Dry run and delta import `MVP-A`** The Operator can run the import as a dry run that writes a report without changing anything, and re-run it as many times as needed; each re-run imports only what changed.
- **FR-76: Cutover window and rollback `MVP-A`** The Cutover follows a sequence in which no message is delivered on both servers, and it can be undone until SM-4 completes.
- **FR-77: Cutover checklist `MVP-A`** The Admin console shows a Cutover checklist and its status: Preflight passed; directory and DKIM keys imported and SPF updated; Sending identities relaying through Tabellarius; client host names covered by certificates (FR-6); no mail refused for its score in the first weeks (SM-3); dry-run import clean; off-host backup present and restore verified on a fresh host (SM-2); Modoboa relaying to Tabellarius; DNS records ready to switch.
- **FR-78: JMAP server `MVP-B`** The system serves JMAP Core, Mail, Submission, VacationResponse, Quota, Sieve, Contacts, Blob, the masked-email extension, and push over EventSource and WebSocket, to the Webmail and to third-party JMAP clients.
- **FR-79: Conversation view `MVP-B`** A User reads mail grouped into Conversations, and can Archive, delete, star, mark read or unread, move, and mark as spam or not spam (a Junk move) whole Conversations or single messages.
- **FR-80: Search with operators `MVP-B`** A User can search with free text and the operators `from:`, `to:`, `cc:`, `bcc:`, `subject:`, `has:attachment`, `filename:`, `list:`, `header:`, `deliveredto:`, `rfc822msgid:`, `after:`, `before:`, `older_than:`, `newer_than:`, `larger:`, `smaller:`, `size:`, `in:`, `is:unread`, `is:read`, `is:starred`, quoted phrases, `-` exclusion, `AND`, `OR` and parentheses.
- **FR-81: Compose and send `MVP-B`** A User can compose, reply and forward with rich text, attachments and signatures, choose any of their Send-as addresses, and save drafts automatically.
- **FR-82: Keyboard shortcuts `MVP-B`** A User can drive the Webmail with the core Gmail shortcuts (compose, reply, reply all, forward, archive, delete, next, previous, open, search, select, star, mark as spam, undo, go to, help), on by default; one setting per account turns every single-key shortcut off.
- **FR-83: One-click unsubscribe `MVP-B`** When a message carries a one-click unsubscribe header pair covered by a passing DKIM signature aligned with `From`, the Webmail shows an unsubscribe button; the server performs the request through the outbound fetcher (NFR-19) and marks the message unsubscribed, so the User's address and IP are not exposed to the sender's web server.
- **FR-84: Remote images `MVP-B`** Remote images are blocked by default; a User can load them for one message or always for a sender, and they are then fetched through the server's image proxy, built on the outbound fetcher (NFR-19).
- **FR-85: Webmail settings and basics `MVP-B`** A User can manage signatures, Send-as addresses, the vacation responder, filtering rules, Forwarding, Masked aliases, 2FA and App passwords from the Webmail, with address autocomplete, dark mode, live updates without reload, and quota display.
- **FR-86: Packages and repositories `MVP-A`** The project publishes a signed `.deb` package for Debian, with an SBOM.
- **FR-87: Upgrades `MVP-A`** An upgrade takes a snapshot in the background before any schema migration, then restarts the service, applies migrations and refuses to start on a schema newer than the binary.
- **FR-88: Configuration `MVP-A`** The system starts from a minimal bootstrap file (data directory, host name, listeners, log level) and keeps every other setting in its store, editable from the Admin console, the admin API (FR-23) or the command line.
- **FR-89: Command line `MVP-A`** The Operator can run, from the command line: serve, setup, import, backup, restore, check, administrative commands, the Administrator 2FA reset and password reset link (FR-11), key rotation and Recovery bundle export.
- **FR-90: Health, metrics and notifications `MVP-A`** The system exposes a health endpoint and Prometheus metrics on the administration listener, and sends notifications through the channels the Administrator configures: a local Mailbox account, an external address, a webhook.
- **FR-91: Exchange ActiveSync `P2`** Users add their account to the Gmail app on Android or to iOS Mail as an Exchange account, with only an address and a password (an App password once 2FA is on), and get mail, calendars and contacts.
- **FR-92: ManageSieve `P2`** Users manage filtering rules from clients that speak ManageSieve, under the redirect rule of FR-21.
- **FR-93: Gmail experience `P3`** Users get labels, filters created from a message, snooze, reply templates, automatic category tabs, subscription management, mute (with muted Conversations skipping the Inbox at delivery), nudges, saved searches, Web Push notifications and an installable web app, PDF preview, and the full shortcut set, as listed in the brief addendum's Gmail feature table.
- **FR-94: Organization features `P4`** Administrators get multi-tenancy, SSO and LDAP, OAuth for clients (with grants listed on the Security page under FR-21's rules), shared Mailboxes and calendars, mail undelete, a delivery dashboard, DMARC and TLS-RPT report dashboards, feedback-loop report processing for List identities, audit log export to a SIEM, and the optional local AI spam model (FR-37).
- **FR-95: Later-phase security `P2`** REQUIRETLS, reviewed dependency audits (`cargo-vet`), reproducible builds, a funded external audit and OSS-Fuzz, from the brief addendum's security roadmap. OAuth and SSO are in FR-94, opt-in encryption in FR-96.
- **FR-96: After phase 3, optional `Later`** Webmail calendar (once JMAP Calendars is an RFC), offline mode, delegation, S/MIME and OpenPGP in the Webmail and opt-in on delivery (with hybrid post-quantum keys), and local AI summaries and replies bound by the same constraints as FR-37.
- **FR-97: Unphased additions `Later`** Recorded from the research, not yet assigned to a phase: Sending identity webhooks for bounces and unsubscribes and an HTTP send API; indexing of attachment content (PDF, office documents) in an isolated process; a generic IMAP import from another provider (§13 Q10).
- **FR-98: Replication and high availability `MAT`** Operators run a warm standby fed by the encrypted operation log (NFR-15), then automatic failover.

### NonFunctional Requirements

33 NFRs and 5 compatibility requirements; the full text is in the PRD, sections 5 and 6.

- **NFR-1: Idle memory.** Memory stays under 256 MB on the reference load. Enforced as a CI gate.
- **NFR-2: Peak memory.** Memory stays under 1 GB while importing a synthetic Mailbox account of 100,000 messages and 10 GB, while absorbing an inbound burst of 50 messages per second for one minute, and during a sign-in flood of 1,000 attempts per second. On a 2 GB VPS without swap, none of these cases triggers the kernel's out-of-memory killer.
- **NFR-3: CPU.** At idle on the reference load, average CPU use stays under 2 percent of one core over 10 minutes. The importer uses at most one core by default so the server keeps serving during an import. During the NFR-2 burst and sign-in flood on 2 cores, IMAP commands and submissions keep answering within 1 second. `[ASSUMPTION: 2 percent; one core; 1 second]`
- **NFR-4: Inbound throughput.** The full inbound pipeline (checks, filtering, rules, delivery, indexing) sustains 10 messages per second on 2 cores without queue growth, with DNS answered by a local test fixture and a message mix of median size 75 KB. `[ASSUMPTION: 2 cores; 75 KB median]`
- **NFR-5: Supported scale.** MVP-A is tested at the reference load. 500 Mailbox accounts and 20 GB per Mailbox account on one host is a design target, verified before the `MVP-A+` release by a synthetic test with 500 accounts and 1,000 open sessions that passes when memory stays under 1 GB and NFR-6 holds; until then it is stated as unverified. `[ASSUMPTION: 500 accounts, 20 GB, 1,000 sessions]`
- **NFR-6: Latency.** On a 50,000-message Mailbox account, server side, 99th percentile: an IMAP incremental resynchronization under 50 ms; an IMAP full-text SEARCH under 200 ms when the account is in use and under 500 ms on first access after an hour idle; `MVP-B` a Webmail search or list query under 100 ms in use and under 500 ms on first access after an hour idle. `[ASSUMPTION: 200 ms IMAP SEARCH; 500 ms cold]`
- **NFR-7: Startup.** The service accepts connections within 3 seconds of start on the reference load. `[ASSUMPTION: Lorica targets 2 seconds]`
- **NFR-8: Binary size.** The binary, Webmail and Admin console assets included, stays under 80 MB. `[ASSUMPTION: Lorica targets 50 MB without a webmail]`
- **NFR-9: Connection limits.** Every listener has per-address and global connection caps, per-account session caps, idle and command timeouts, with defaults that keep NFR-2 during a connection flood and metrics for each limit. `[ASSUMPTION: 20 concurrent SMTP connections per address, 20 IMAP sessions per account, 30-minute IMAP idle timeout, 5-minute SMTP command timeout]`
- **NFR-10: Phase 4 scale.** `P4` An Organization install passes with 500 Mailbox accounts, 2,000 open sessions, a largest Mailbox account of 20 GB and 20 inbound messages per second, with memory under 1.5 GB and NFR-6 holding. `[ASSUMPTION: the brief's "mid-sized organizations" is narrowed to this until a real deployment says otherwise]`
- **NFR-11: Crash consistency.** No acknowledged message or committed change is lost and no store is corrupted over 1,000 forced kills during mixed writes, including writes on a full disk; recovery time on a 5 GB account is measured and reported.
- **NFR-12: Durability.** Every acknowledged message and committed change survives a power loss: tested by hard resets of a virtual machine (or a fault-injecting block device) during mixed writes, with every message that received `250` present afterwards.
- **NFR-13: Stability.** `MVP-A+` Memory grows by less than 5 percent between the first and the seventh day of a soak test on the reference load.
- **NFR-14: Containment.** A failure while handling one connection or one message never takes down the process; such failures are counted in a metric.
- **NFR-15: Replication-ready storage.** Every committed change is recorded, in the same transaction, as an ordered and deterministic operation sufficient to rebuild the server on an empty store: accounts, and server-wide state (domains, Sending identities, settings, the outbound queue); verified by replaying the log onto an empty store and comparing. This keeps FR-98 possible without a storage redesign.
- **NFR-16: Memory safety.** Project code contains no `unsafe` blocks except reviewed, documented exceptions.
- **NFR-17: Parser hardening.** Every parser of external input has explicit size, depth and cost limits and a fuzz target run in CI. MIME traversal is cycle-safe, with default limits of 32 nesting levels and 1,000 parts, and a cyclic `message/rfc822` regression test. Internet-facing parsers (SMTP, MIME, DKIM, SPF, DMARC, ARC, DSN, IMAP, HTML and CSS) are fuzzed from MVP-A. `MVP-A+`: the other parsers (Sieve, search syntax, JMAP, WebDAV, iCalendar, vCard, importers, autoconfig and MTA-STS policies), and differential tests of SMTP framing, MIME and IMAP parsing against Postfix and Dovecot.
- **NFR-18: Transport security.** TLS 1.2 is the minimum and 1.3 preferred on submission, IMAP, DAV, HTTPS and policy-required outbound delivery. TLS 1.0 and 1.1 are never negotiated. On port 25 only, inbound and in opportunistic outbound delivery, a peer that cannot negotiate TLS 1.2 or later gets plaintext SMTP unless MTA-STS or DANE requires TLS for that peer, and the downgrade is recorded in authentication results and Delivery history. Post-quantum hybrid key exchange is on by default; SMTP never offers post-quantum groups alone. TLS groups and cipher suites are audited runtime settings, so an interop incident needs no release. One cryptographic provider serves the whole binary.
- **NFR-19: Server-side fetching.** Every request the server makes to an externally supplied URL (MTA-STS policies, one-click unsubscribe, the image proxy, webhooks) goes through one fetcher that resolves the name, pins the address, refuses loopback, private, link-local, unique-local, IPv4-mapped, NAT64 and cloud-metadata ranges, applies the same check on every redirect, caps redirects, response size and time, and sends no cookies. A webhook target on a private address is allowed only when the Administrator lists that address explicitly, and the listing is audited; URLs from messages are never exempt. Testable: DNS-rebinding and redirect-to-metadata vectors are refused.
- **NFR-20: Fail closed.** No configuration, including an invalid or partial one, results in an open relay, unauthenticated access or plaintext authentication.
- **NFR-21: Least privilege.** The process never runs as root after binding its ports, runs under a hardened service unit, and offers no setting that executes commands.
- **NFR-22: Third parties.** No mail content, address book or metadata is sent to a third party. The only outside contacts are listed in the Admin console with what each discloses: DNS reputation queries, content digests to shared hash services (FR-36), the ACME certificate authority, DNS provider APIs (opt-in), MTA-STS policy fetches, unsubscribe requests and image fetches made on a User's action, Administrator-configured webhooks, outbound DMARC and TLS-RPT aggregate reports (FR-44), which the Administrator can turn off, and outbound mail delivery itself. No cloud AI, ever.
- **NFR-23: Retention.** Every store of personal data declares its retention and its deletion path. Defaults: Delivery history 30 days; change log and deletion records 30 days; authentication and security events 6 months with IP addresses pseudonymized after 30 days; rejection log 30 days; sender reputation 180 days; Suppression list entries made by a bounce 180 days, those made by an unsubscribe until an Administrator removes them or the identity is deleted; recipients of a List identity 180 days after its last message to them; Shadow mode sample until Shadow mode ends; pending Activation links until used or expired, then purged; backups 14 daily copies; mail, calendars and contacts until the User deletes them; per-account spam statistics while the account exists; the Spam metric 400 days.
- **NFR-24: Logs.** Logs are structured, carry no message content and no full addresses at the default level, carry pseudonymized client identifiers, and go to the system journal with a retention the package sets to match NFR-23.
- **NFR-25: Audit log.** Administrator actions, setting changes, Administrator access to mail content and account security events (FR-21) are written to an append-only audit log viewable in the Admin console. It is tamper-evident through a hash chain with periodic signed checkpoints, so segments past retention can be pruned or pseudonymized without breaking verification. Each checkpoint is also sent to the webhook or external notification address (FR-90), outside the host; without either, the Admin console warns that checkpoints are not anchored off the host. Tamper evidence does not resist root on the host, and the documentation says so. `[ASSUMPTION: hash chain as in Lorica]`
- **NFR-26: Metrics.** Queue sizes, delivery outcomes, spam verdicts, the Spam metric (`MVP-A+`), authentication failures, connection limits, resource use and internal failures are exported as Prometheus metrics.
- **NFR-27: Accessibility.** The web interfaces meet WCAG 2.2 level AA: the Webmail from `MVP-B`, the Admin console, Account portal and setup page from `MVP-A+`. With the same timing, a setting holds the URL of an accessibility statement, for public-sector deployments under Directive (EU) 2016/2102; when it is set, the footer of every surface links to it.
- **NFR-28: Browsers and screen sizes.** From their first release, the web interfaces support the current and previous major versions of Firefox, Chrome, Edge and Safari. Over plain HTTP on the loopback address, where Safari takes a `Secure` cookie from version 27 alone, Safari 27 or later is supported, or an earlier one through the TLS origin of `admin_origin`. The Account portal and the Webmail are designed for phones from 360 CSS pixels wide as well as for tablets and desktops; the setup page and the Admin console are designed for desktop and tablet. Every surface reflows to 320 CSS pixels wide without loss of function (WCAG 2.2 success criterion 1.4.10); in the Admin console, tables may scroll inside their own container. `[ASSUMPTION: browser set and 360-pixel phone design width]`
- **NFR-29: Languages.** The interfaces ship in English and French and are built for translation; the MVP-A surfaces may ship in English first and gain French in `MVP-A+`; the Webmail ships in both from `MVP-B`. The French interface addresses the reader with the formal "vous". `[ASSUMPTION: English and French]`
- **NFR-30: Platform.** Linux on x86_64. `[ASSUMPTION: aarch64 added after MVP-B]`
- **NFR-31: Licensing.** Apache-2.0; every dependency carries a permissive license accepted by the project's license policy; no feature requires a license key or a separate edition.
- **NFR-32: Supply chain.** Releases ship with an SBOM, signed packages and build attestations; dependency audits and license checks gate every change; forked upstream code is kept in-tree with its provenance.
- **NFR-33: Vulnerability handling.** Vulnerabilities are reported privately, acknowledged within 48 hours, assessed within 7 days and fixed or mitigated within 30 days for critical issues; only the current minor release line is supported; each release carries a security review. `[ASSUMPTION: 48 hours, 7 days, 30 days]`
- **CR-1: Standards.** The system implements the standards behind its features, among them SMTP and message format (RFC 5321, 5322), the SMTP extensions of FR-24, delivery status notifications (RFC 3461, 3464), submission over TLS (RFC 8314), IMAP4rev1 and rev2 (RFC 3501, 9051) and the extensions of FR-53, IMAP and JMAP quota (RFC 9208, 9425), JMAP (RFC 8620, 8621 and the extensions of FR-78), CalDAV (RFC 4791), CardDAV (RFC 6352), WebDAV sync (RFC 6578), SRV discovery (RFC 6186), DKIM (RFC 6376, 8463), SPF (RFC 7208), DMARC (RFC 9989) and its aggregate reports (RFC 9990), ARC (RFC 8617), MTA-STS (RFC 8461), DANE for SMTP (RFC 7672), TLS-RPT (RFC 8460), one-click unsubscribe (RFC 8058), future release (RFC 4865), Sieve (RFC 5228, vacation RFC 5230, reject RFC 5429, and the extensions of FR-29), and IMAP and JMAP keyword names (RFC 9979).
- **CR-2: Clients.** Each release is checked against this matrix:
- **CR-3: Conformance suites.** Dovecot imaptest, the Fastmail JMAP test suite, CalDAVTester, SMTP smuggling vectors, DMARC tree-walk vectors and a local signed DNS zone for DANE, MTA-STS and TLS-RPT run in CI for the features they cover. CalDAVTester is old and costly to run in CI; it is kept because no maintained alternative covers CalDAV.
- **CR-4: Configuration format.** `MVP-A+` The configuration export is versioned, and a release imports every earlier format version.
- **CR-5: Receiver requirements.** The server-controllable part of the Gmail, Yahoo and Microsoft sender requirements is met by default: aligned SPF, DKIM and DMARC; DKIM keys of at least 1,024 bits; forward-confirmed reverse DNS (FR-2); TLS; RFC 5322 conformance (FR-38); one-click unsubscribe headers for List identities (FR-52). Complaint rates and body unsubscribe links are the sending application's responsibility and are documented as such.

### Additional Requirements

No starter template: the architecture fixes a greenfield Cargo workspace. Epic 1 Story 1 is the workspace scaffold (`Cargo.toml`, `layers.toml`, `deny.toml`, `rust-toolchain.toml`, CI test tiers, `THIRD_PARTY.md`), with the Lorica components copied under provenance (AD-24).

Requirements from `ARCHITECTURE-SPINE.md` (AD ids are stable and cited by stories):

- **Workspace and enforcement:** crate layers and the exhaustive allow-list in `layers.toml`, checked in CI (AD-2); `cargo deny` bans (`ring`, OpenSSL), `rusqlite` and RustCrypto wrappers, and no MPL-2.0 exception until the passkey story adds a crate-scoped one if the owner accepts it (AD-3, AD-10, AD-24); `clippy::disallowed_methods` gates for HTTP clients, rustls config builders, DNS resolvers and the clock (AD-10, AD-14, AD-29, conventions); `#![forbid(unsafe_code)]` everywhere except `vfs` (AD-15).
- **Spikes before persistence:** S1 storage bake-off with S2 page encryption on, S3 TLS build and post-quantum interop, S4 idle memory, S5 IMAP interop, S6 mail-auth and mail-parser checks, each with its exit rule; only `store` persists state until S1 exits.
- **Storage core:** single writer per store, typed operations, `OpFamily` registry with postcard payloads, writer `prepare` step, multi-family batches, op-log retention and replay, lifecycle classes and the registry CI test (AD-3 to AD-5, AD-17); store layout and table ownership (AD-4); write ordering, acknowledgement and blob collection (AD-8); intents with an `IntentHandler` registry (AD-27).
- **Keys and encryption:** KEK generations from a systemd encrypted credential, server and per-account DEK generations, HKDF labels, opaque key handles, blob sealing and blob-id key, `vfs` page encryption (AD-9); Recovery bundle (AD-10).
- **Protocols and services:** one change counter per account (AD-6); mail data model (AD-7); one auth service with transport proof and acceptance matrix (AD-12); every outgoing message through `delivery`, outbound worker in `smtp` (AD-13); one fetcher and egress registry (AD-14); input containment (AD-15); HTTP origins, content service, host set, trusted proxies (AD-16); audit service (AD-18); sandbox with the `image` role from MVP-A (AD-19); spam learning from the op log (AD-20); one query language (AD-21); local delivery pipeline (AD-28); one DNS resolver (AD-29).
- **Operations:** expand-then-contract migrations with `min_reader_version` (AD-22); settings registry and live handles, bootstrap TOML (AD-23); backups with a barrier manifest, restore epoch, tombstone re-application, destruction flow (AD-26); process lifecycle, data-directory lock, CLI over the Unix socket, drain, watchdog (AD-30); sessions, request guard, `/api/v1/admin` and `/api/v1/account` (AD-31); alerts and notifications (AD-32).
- **Observability:** root spans with pseudonymized `peer` and `account`, health endpoints, one `prometheus-client` registry behind a token, per-component memory budget in `types::limits` (conventions).
- **Frontend:** Svelte 5 + Vite + TypeScript pnpm workspace (`ui`, `admin`, `portal`, `webmail`) embedded by `build.rs`, one EN/FR catalog shared with the Rust crates, npm supply-chain gates (AD-24, AD-25).
- **Testing:** PR, nightly and release tiers; e2e Docker harness with pebble, peer MTAs and the local signed DNS zone, created in story 1.2; fuzz targets for every L1 crate and internet-facing parser; replay property test; Miri on `vfs` (conventions).
- **Packaging:** hardened systemd unit from Lorica (`Type=notify`, `WatchdogSec=`, `LoadCredentialEncrypted`), landed with the interim host of story 2.14 and packaged unchanged; signed `.deb` with SBOM at MVP-A, `.rpm` and repositories at `MVP-A+` (FR-86, AD-30).
- **Interim host:** from slice 1 the owner's host runs the binary under the final unit and credential layout, with the Master key created by a minimal `tabellarius keys init` and a Preflight run before start; the host carries over to the Cutover unchanged (story 2.14, spine Deployment and environments).
- **Delivery slices:** week 8, week 16, Cutover, public release (`MVP-A+`), MVP-B, as fixed in the spine; the per-slice effort estimate is produced in this workflow.
- **Owner items pending** (spine Deferred): MPL-2.0 `webauthn-rs` (before the passkey story 15.22), AD-22 refinement of FR-87, UIDVALIDITY change at a full restore epoch. Stories touching them carry the item as a prerequisite. The AD-10 one-provider reading, the AD-10 plaintext retry, the AD-9 `queue/blobs/` reading and PRD §13 Q11 (password list source: Have I Been Pwned Pwned Passwords, story 3.11) are settled by the owner and gate no story.

### UX Design Requirements

The `bmad-ux` contract is `docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md` (look) and `EXPERIENCE.md` (behavior), with PRD section 7 and NFR-27 to NFR-29. Its intended changes (EXPERIENCE.md, Foundation) are absorbed in the PRD and in the stories they touch: Activation links instead of Administrator-set passwords (stories 2.5, 3.1, 6.1, 15.26, 11.4, 11.7, 11.10, 11.11), password rules (stories 3.1, 3.2, 3.11, 7.7, 7.8, 11.4, 11.7, 11.10, 18.12), phone layouts from 360 CSS pixels (stories 11.7, 11.8, 11.9, 12.7, 18.1, 18.2, 18.15), reflow to 320 CSS pixels on every MVP-A screen (stories 4.16, 7.8, 11.7 to 11.13, 12.3, 12.5, 12.7, 14.3, then 16.9 for every view and 18.15 for the Webmail), the calm-contemporary console with a neutral grey unknown status (stories 11.10, 14.3, 16.9), the 2-minute idle warning, the absolute-limit warning and activity reporting (stories 11.4, 11.10), the 5 to 60 second undo window (story 18.8), the single-key shortcut switch (story 18.9), the accessibility statement URL (stories 16.9, 18.15) and the formal French register (stories 16.10, 18.15). Every MVP-A screen story carries its NFR-28 criterion; other details are refined against the contract when a story is picked up.

### FR Coverage Map

- FR-1: Epic 7 - Guided setup
- FR-2: Epic 7 (first checks for the interim host in Epic 2) - Host preflight
- FR-3: Epic 7 (Master key credential creation for the interim host in Epic 2) - Master key and Recovery bundle
- FR-4: Epic 7 - DNS records
- FR-5: Epic 7 - DNS verification and drift alerts
- FR-6: Epic 2 - Certificates
- FR-7: Epic 2 - DNS resolution
- FR-8: Epic 7 - Reverse proxy mode
- FR-9: Epic 2 - Hosted domains
- FR-10: Epic 2 (Activation links and password reset in Epic 3) - Mailbox accounts
- FR-11: Epic 11 - Administrator accounts
- FR-12: Epic 2 - Aliases and Catch-all
- FR-13: Epic 2 - Plus-addressing
- FR-14: Epic 15 - Masked aliases
- FR-15: Epic 12 - Quotas
- FR-16: Epic 9 - Forwarding
- FR-17: Epic 3 - Password storage and rules
- FR-18: Epic 11 - 2FA
- FR-19: Epic 3 - App passwords
- FR-20: Epic 3 - Authentication rate limiting
- FR-21: Epic 11 (redirect confirmation in Epic 9) - Security page and persistence controls
- FR-22: Epic 11 - Web sessions and request protection
- FR-23: Epic 11 - Admin API and command-line access
- FR-24: Epic 2 - SMTP reception
- FR-25: Epic 2 - Protocol strictness
- FR-26: Epic 4 - Sender authentication checks
- FR-27: Epic 4 - Refuse or file, never backscatter
- FR-28: Epic 15 - Received reports
- FR-29: Epic 9 - Filtering rules (Sieve)
- FR-30: Epic 4 - Layered filtering
- FR-31: Epic 4 - Learning from Junk moves
- FR-32: Epic 4 - Known correspondents
- FR-33: Epic 4 - Verdict explanation
- FR-34: Epic 4 - Spam metric
- FR-35: Epic 4 - Shadow mode
- FR-36: Epic 4 - Reputation services and their terms
- FR-37: Deferred (after MVP-B) - Local AI spam model
- FR-38: Epic 8 - Submission
- FR-39: Epic 8 - Outbound abuse control
- FR-40: Epic 5 - DKIM signing
- FR-41: Epic 5 - Delivery and transport security
- FR-42: Epic 8 - Delivery reports to Users
- FR-43: Epic 8 - Queue management
- FR-44: Epic 15 - Outbound aggregate reports
- FR-45: Epic 17 (server) and Epic 18 (interface) - Hold queue: undo send and scheduled send
- FR-46: Epic 15 - Delivery history for Users
- FR-47: Epic 5 - Identity management
- FR-48: Epic 5 - Identity rate limits
- FR-49: Epic 5 - Bounce attribution
- FR-50: Epic 5 - Bounce classification and Suppression list
- FR-51: Epic 5 - Delivery history search
- FR-52: Epic 5 - List identities
- FR-53: Epic 3 - IMAP access
- FR-54: Epic 3 - Multi-Mailbox membership
- FR-55: Epic 3 - Standard keywords and Mailbox roles
- FR-56: Epic 15 - Client autoconfiguration
- FR-57: Epic 15 - Local mail injection
- FR-58: Epic 10 - CalDAV and CardDAV
- FR-59: Epic 10 - Collected recipients
- FR-60: Epic 1 - Encryption at rest
- FR-61: Epic 12 - Account deletion
- FR-62: Epic 3 - Full-text search
- FR-63: Epic 12 - Backup and restore
- FR-64: Epic 12 - Disk space protection
- FR-65: Epic 12 - Consistency check
- FR-66: Epic 12 - Account export
- FR-67: Epic 11 (content origin and sanitizer land in Epic 4) - Safe message rendering
- FR-68: Epic 11 - Admin console scope
- FR-69: Epic 11 - Admin console exposure
- FR-70: Epic 15 - Administrator access to mail content
- FR-71: Epic 11 - Account portal scope
- FR-72: Epic 6 - Directory import
- FR-73: Epic 6 - Mail, filters, calendars and contacts import
- FR-74: Epic 6 - Spam bootstrap from import
- FR-75: Epic 6 - Dry run and delta import
- FR-76: Epic 14 - Cutover window and rollback
- FR-77: Epic 14 - Cutover checklist
- FR-78: Epic 17 - JMAP server
- FR-79: Epic 18 - Conversation view
- FR-80: Epic 18 - Search with operators
- FR-81: Epic 18 - Compose and send
- FR-82: Epic 18 - Keyboard shortcuts
- FR-83: Epic 18 - One-click unsubscribe
- FR-84: Epic 18 - Remote images
- FR-85: Epic 18 - Webmail settings and basics
- FR-86: Epic 13 - Packages and repositories
- FR-87: Epic 13 - Upgrades
- FR-88: Epic 13 - Configuration
- FR-89: Epic 13 - Command line
- FR-90: Epic 13 - Health, metrics and notifications
- FR-91: Deferred (after MVP-B) - Exchange ActiveSync
- FR-92: Deferred (after MVP-B) - ManageSieve
- FR-93: Deferred (after MVP-B) - Gmail experience
- FR-94: Deferred (after MVP-B) - Organization features
- FR-95: Deferred (after MVP-B) - Later-phase security
- FR-96: Deferred (after MVP-B) - After phase 3, optional
- FR-97: Deferred (after MVP-B) - Unphased additions
- FR-98: Deferred (after MVP-B) - Replication and high availability

`MVP-A+` bullets inside `MVP-A` FRs (FR-6, FR-18, FR-63, FR-86, FR-87, FR-88, CR-4) are covered in Epic 15 or Epic 16; their `MVP-A` part stays with the epic listed above.

## Epic List

Five delivery slices from the architecture spine order the epics. Each epic builds only on earlier epics. Estimates are active weeks for the owner with coding agents, calibrated on Lorica's history as in the brief addendum `[ASSUMPTION]`.

| Slice | Epics | Stories | Estimate | Pace the estimate needs | Cumulative |
| --- | --- | --- | --- | --- | --- |
| 1. Week 8 | 1 to 3 | 45 | 8 weeks (the epic estimates sum to 7.5 to 9) | 5.6 stories a week | 8 weeks |
| 2. Week 16 | 4 to 6 | 34 | 8 weeks | 4.2 stories a week | 16 weeks |
| 3. Cutover (`MVP-A`) | 7 to 14 | 60 | 8.5 to 14 weeks | 4.3 to 7.1 stories a week | 24.5 to 30 weeks (5.5 to 7 months) |
| 4. Public release (`MVP-A+`) | 15 and 16 | 38 | 6 to 10 weeks | 3.8 to 6.3 stories a week | 30.5 to 40 weeks |
| 5. MVP-B | 17 and 18 | 28 | 6 to 9 weeks | 3.1 to 4.7 stories a week | 36.5 to 49 weeks |

The brief's checkpoint applies at the end of slice 1: if epics 1 to 3 take more than eight active weeks, the plan is redone against the research estimate (85 to 114 owner-weeks to Cutover), or CalDAV, CardDAV and List identities move out of `MVP-A`. The research estimate stays the fallback scenario; the Lorica-calibrated one is the plan. The breakdown holds 205 stories, each sized for one dev-agent session of one to three days. The plan therefore needs about 5 stories a week from slice 1; at 3 to 4 stories a week slice 1 alone takes 10 to 14 weeks. The pace measured over the first three weeks of slice 1 is the earliest reading of the checkpoint.

### Slice 1: Week 8

#### Epic 1: Verified workspace and encrypted store

The owner has a Cargo workspace whose CI enforces the layer allow-list, the license and crypto bans and the test tiers; the S1 to S6 spike verdicts are recorded; and an encrypted, crash-safe store with a replayable op log exists for every later epic to build on.
**FRs covered:** FR-60, and FR-54 and FR-55 as interop evidence from spike S5 (with NFR-1, NFR-11, NFR-12, NFR-15, NFR-16 and AD-2 to AD-5, AD-8, AD-9, AD-17, AD-24, AD-27)
**Estimate:** 3 to 3.5 weeks (21 stories)

#### Epic 2: Inbound mail arrives durably

The owner can point the MX of a test domain at the server and mail is accepted on port 25 over TLS, resolved to accounts, Aliases and plus-addresses created from the CLI, and committed durably before the `250`. The owner's host runs the binary as an interim host under the final unit and credential layout, and carries over to the Cutover unchanged.
**FRs covered:** FR-6, FR-7, FR-9, FR-10, FR-12, FR-13, FR-24, FR-25, FR-2 and FR-3 (interim host)
**Estimate:** 2.5 to 3 weeks (14 stories)

#### Epic 3: Read mail in Thunderbird

A User reads, flags, moves and searches their mail from Thunderbird and K-9 Mail over IMAP with a password or an App password, protected by rate limiting.
**FRs covered:** FR-10 (Activation links), FR-17, FR-19, FR-20, FR-53, FR-54, FR-55, FR-62
**Estimate:** 2 to 2.5 weeks (10 stories)

### Slice 2: Week 16

#### Epic 4: Spam filtering and Shadow mode

Inbound mail is checked (SPF, DKIM, DMARC, ARC), filtered through every layer including image spam, learned from Junk moves and explained; Shadow mode runs on live traffic with a minimal labeling view so the SM-3 measurement window starts.
**FRs covered:** FR-26, FR-27, FR-30, FR-31, FR-32, FR-33, FR-34, FR-35, FR-36, FR-67 (content origin and sanitizer)
**Estimate:** 3.5 weeks (16 stories)

#### Epic 5: Applications send mail through Sending identities

The owner's tools send through Sending identities with their own credentials and rate limits; mail leaves DKIM-signed over DANE or MTA-STS, bounces are attributed and classified, suppressed addresses are skipped, and the delivery history is searchable.
**FRs covered:** FR-40, FR-41, FR-47, FR-48, FR-49, FR-50, FR-51, FR-52
**Estimate:** 3 weeks (12 stories)

#### Epic 6: Rehearse the Modoboa migration

The owner imports their Modoboa directory, mail, filters, calendars and contacts in a dry run, bootstraps the spam filter from the imported Junk, and repeats delta imports until the Cutover.
**FRs covered:** FR-72, FR-73, FR-74, FR-75
**Estimate:** 1.5 weeks (6 stories)

### Slice 3: Cutover (`MVP-A`)

#### Epic 7: Install a healthy host

An Operator installs the server through guided setup with a host preflight, gets the Master key and the Recovery bundle, publishes generated DNS records, verifies them on demand (daily drift alerts are `MVP-A+`, epic 15), and can run behind a reverse proxy.
**FRs covered:** FR-1, FR-2, FR-3, FR-4, FR-5, FR-8
**Estimate:** 1 to 2 weeks (9 stories)

#### Epic 8: Users send mail

A User sends mail from their client through authenticated submission, with outbound abuse control, delivery reports and an Administrator view of the queue.
**FRs covered:** FR-38, FR-39, FR-42, FR-43
**Estimate:** 1 to 1.5 weeks (6 stories)

#### Epic 9: Filtering rules and forwarding

A User filters mail with Sieve rules and vacation replies, and forwards mail, with external redirects confirmed before they take effect.
**FRs covered:** FR-16, FR-29, FR-21 (redirect confirmation)
**Estimate:** 1 to 1.5 weeks (6 stories)

#### Epic 10: Calendars and contacts

A User syncs calendars and contacts over CalDAV and CardDAV, and the server collects the recipients they write to.
**FRs covered:** FR-58, FR-59
**Estimate:** 1 to 2 weeks (6 stories)

#### Epic 11: Account security, admin console and portal

Administrators and Users manage accounts and their security from the Admin console and the Account portal: Administrator accounts, 2FA, the Security page, web sessions, the Admin API and CLI tokens, and safe rendering of message content. Prerequisite: the `bmad-ux` contract for the console and the portal.
**FRs covered:** FR-11, FR-18, FR-21, FR-22, FR-23, FR-67, FR-68, FR-69, FR-71
**Estimate:** 2 to 3 weeks (13 stories)

#### Epic 12: Data stays safe

Quotas are enforced, accounts are deleted and destroyed cleanly, the audit log is checkpointed and pruned, backups run and restore drills pass, the disk never fills silently, consistency is checked and a User can export their account.
**FRs covered:** FR-15, FR-61, FR-63, FR-64, FR-65, FR-66 (with NFR-25 signed audit checkpoints)
**Estimate:** 1 to 2 weeks (8 stories)

#### Epic 13: Operate the server

The Operator installs a signed `.deb`, upgrades with a drain and a migration that the previous minor can still read, manages the configuration and the CLI, and watches health, metrics and notifications.
**FRs covered:** FR-86, FR-87, FR-88, FR-89, FR-90
**Estimate:** 1 to 1.5 weeks (9 stories; story 13.9, added on 2026-12-27, is not in it)

#### Epic 14: Run the Cutover

The owner moves their real domain from Modoboa within a bounded window, with a rollback path and a Cutover checklist in the console.
**FRs covered:** FR-76, FR-77
**Estimate:** 0.5 week (4 stories)

### Slice 4: Public release (`MVP-A+`)

#### Epic 15: Complete for other users

Masked aliases, received and sent aggregate reports, delivery history for Users, client autoconfiguration, local mail injection, audited Administrator access to mail content, passkeys and the remaining `MVP-A+` bullets of earlier FRs.
**FRs covered:** FR-14, FR-28, FR-44, FR-46, FR-56, FR-57, FR-70, and the `MVP-A+` bullets of FR-6, FR-18, FR-63, FR-86, FR-87, FR-88, CR-4
**Estimate:** 4 to 6 weeks (26 stories)

#### Epic 16: Ready for public release

`.rpm` and the APT and DNF repositories, minor-version rollback, the 7-day soak, the NFR-5 scale test, the remaining fuzz targets, WCAG 2.2 AA and the French catalog.
**FRs covered:** the `MVP-A+` bullets of FR-86 and FR-87 (with NFR-5, NFR-13, NFR-17, NFR-27, NFR-29)
**Estimate:** 2 to 4 weeks (12 stories)

### Slice 5: MVP-B

#### Epic 17: JMAP server

Clients use JMAP for mail, submission and push, with the server side of the hold queue for undo send and scheduled send.
**FRs covered:** FR-78, FR-45 (server)
**Estimate:** 3 to 4 weeks (13 stories)

#### Epic 18: Webmail

A User reads and writes mail in the browser: conversations, search with operators, compose and send, keyboard shortcuts, one-click unsubscribe, remote images and settings. Prerequisite: the `bmad-ux` contract for the webmail.
**FRs covered:** FR-79, FR-80, FR-81, FR-82, FR-83, FR-84, FR-85, FR-45 (interface)
**Estimate:** 3 to 5 weeks (15 stories)

### Out of scope for this breakdown

FR-37 (`P4`), FR-91 to FR-95 (`P2` to `P4`), FR-96 and FR-97 (`Later`), FR-98 (`MAT`) and NFR-10 (`P4`, Phase 4 scale) are phased after MVP-B and get their own breakdown when their phase opens.

## Epic 1: Verified workspace and encrypted store

The owner has a Cargo workspace whose CI enforces the layer allow-list, the license and crypto bans and the test tiers; the S1 to S6 spike verdicts are recorded; and an encrypted, crash-safe store with a replayable op log exists for every later epic to build on.

**Estimate:** 3 to 3.5 weeks

### Story 1.1: Scaffold the Cargo workspace with an enforced layer allow-list

As a contributor,
I want a Cargo workspace whose crate layers, unsafe policy and forbidden calls are checked mechanically,
So that no later story can add a dependency edge, an `unsafe` block or a raw clock, HTTP, TLS or DNS constructor without the build failing.

**Covers:** NFR-16, NFR-30, AD-2, AD-3 (`migrate` the one L4 table owner), AD-15, AD-10 (TLS config gate), AD-14 (HTTP client gate), AD-29 (resolver gate), conventions (Time, Errors, crate names)

**Acceptance Criteria:**

**Given** an empty repository holding the existing root files and `rust-toolchain.toml` pinned to 1.100.1
**When** the scaffold lands
**Then** a root `Cargo.toml` declares a workspace (edition 2024, `resolver = "3"` `[ASSUMPTION]`) with members `crates/types` (`tabellarius-types`) and `crates/tabellarius` (the binary, printing its version only) `[ASSUMPTION: the binary exists from story 1.1 so registries assembled later have a home]`
**And** the release profile sets `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"`
**And** `cargo build --locked`, `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass inside the project's Linux x86_64 Docker build image

**Given** `layers.toml` transcribing the whole AD-2 table (every crate, its layer and its allowed edges, the `types` edge implicit for all, the forks and the rows allowed to use them)
**When** the layer check runs in the PR tier against `cargo metadata`
**Then** it fails on any workspace edge not listed in `layers.toml`, on any dependency cycle, on any edge from a lower layer to a higher one, on any L3-to-L3 edge, and on a fork used by a crate whose row does not list it
**And** it fails when a crate exists in the workspace but has no row in `layers.toml`
**And** it fails when an L1 crate depends, directly or transitively, on `tokio`, `rand` or `getrandom` `[ASSUMPTION: the spine states L1 purity but not how it is checked; these crates are the mechanical proxy]`
**And** a fixture with an `imap -> smtp` edge and a fixture with a `types -> store` edge each make the check fail with a message naming the offending edge and the AD-2 row
**And** the transcription carries the amended rows: `migrate` lists `audit` and `alert`, `dnscheck` lists `acme`, and fixtures adding the edges the spine rejected (`content -> sandbox`, `imap -> queue`, `admin -> fetch`) each fail the check
**And** `layers.toml` marks `migrate` as the one L4 crate that owns tables (its import jobs, import mapping and Cutover record, AD-3, AD-4), so it is the only crate above L2 that story 1.11 lets hold a `store::Tx`, for its own tables only `[ASSUMPTION: the table-owner mark lives in layers.toml beside the edges]`

**Given** the unsafe policy of AD-15
**When** the PR-tier policy check scans every workspace crate root, forks included
**Then** every crate carries `#![forbid(unsafe_code)]`, except `vfs`, which is the only crate allowed `#![deny(unsafe_code)]`
**And** a crate root missing the attribute, or a second crate using `deny`, fails the check with the crate's name

**Given** `clippy.toml` with `disallowed-methods` entries, each with a reason citing its AD
**When** clippy runs in the PR tier
**Then** calls to `std::time::SystemTime::now` and `std::time::Instant::now` fail everywhere except the system implementation of `types::Clock`
**And** rustls `ServerConfig::builder` and `ClientConfig::builder` constructors fail outside `tls` (AD-10), HTTP client constructors (hyper-util legacy client, any other client builder) fail outside `fetch`, `acme` and the CLI socket client (AD-14), and `hickory-resolver` resolver constructors fail outside `dns` (AD-29)
**And** entries naming crates not yet in the dependency graph do not break the build [ASSUMPTION: for example clippy's per-entry `allow-invalid`; each entry becomes enforceable when its crate lands]
**And** a test crate calling `SystemTime::now` makes clippy fail, proving the gate is live

**Given** `crates/types`
**When** it is first published to the workspace
**Then** it defines the `Clock` trait (UTC Unix milliseconds as `i64`), a system implementation and a manual test clock
**And** it defines no I/O, no Tokio dependency and uses `thiserror` for its errors

### Story 1.2: Gate dependencies, licenses and CI tiers with recorded provenance

As a contributor,
I want `deny.toml`, the PR, nightly and release CI tiers and `THIRD_PARTY.md` aligned with the spine,
So that a copyleft license, a second crypto provider, an unvetted source or an unrecorded copy is refused on every change.

**Covers:** NFR-31, NFR-32, NFR-33 (daily audit), AD-3 (rusqlite wrapper), AD-10 (one provider, as the owner confirmed), AD-24, CR-3 (e2e harness), conventions (Test tiers, Commits)

**Acceptance Criteria:**

**Given** the root `deny.toml` that predates the spine (it allows `MPL-2.0` globally and bans nothing)
**When** it is rewritten for the spine
**Then** `[licenses] allow` lists permissive licenses only, without `MPL-2.0`, and `[licenses]` carries no `exceptions` entry, so any MPL-2.0 crate fails the check; whether a crate-scoped MPL-2.0 exception is ever added is the owner's decision at the passkey story, not this one
**And** a fixture crate depending on an MPL-2.0 crate makes `cargo deny check` fail
**And** `[bans] deny` lists `ring`, `openssl` and `openssl-sys`
**And** `rusqlite` and `libsqlite3-sys` are denied with `wrappers = ["tabellarius-store", "tabellarius-vfs"]`
**And** `argon2` and the RustCrypto crates the imported-hash verifiers need are denied with `wrappers = ["tabellarius-auth"]`, and RustCrypto AEAD and block-cipher crates are denied outright `[ASSUMPTION: the exact RustCrypto crate list is fixed in this story's review]`
**And** `[sources]` denies unknown registries and every git source, AGPL and GPL are refused, and `cargo deny check` passes on the workspace
**And** `[bans]` allows a single version of `aws-lc-sys`, which `mail-auth` also depends on directly, so an `aws-lc-rs` upgrade that `mail-auth` has not followed fails the check (AD-24)
**And** a PR-tier check fails when `mail-parser`, `mail-builder`, `mail-auth`, `imap-codec`, `imap-types` or `postcard` is required without an exact `=` pin, once the crate is in the graph
**And** a fixture crate depending on `ring` and a fixture depending on `rusqlite` outside `store` each make `cargo deny check` fail

**Given** GitHub Actions workflows
**When** they are added
**Then** the PR tier runs fmt, clippy, unit and integration tests, the `layers.toml` check, the unsafe-policy check and `cargo deny`, all with `--locked`, inside the same Docker image developers use locally
**And** the nightly tier exists with jobs that later stories fill (forced-kill loop, resource gates, Miri on `vfs`, longer fuzzing, CR-3 suites) and the release tier exists as a manually dispatched workflow (power-loss, soak, scale, client matrix, differential tests, accessibility) `[ASSUMPTION: a job whose subject does not exist yet is added by the story that creates the subject, not as an empty placeholder]`
**And** `cargo audit` runs daily on `main`, with any ignore documented in `.cargo/audit.toml` with its rationale
**And** every third-party action is pinned by commit hash, and a workflow using a tag-only reference fails a lint step
**And** a local script runs the PR tier in Docker on the Windows development host with the same result as CI

**Given** the conventions' e2e Docker harness, which no earlier story creates
**When** this story adds it under `tests/e2e/` `[ASSUMPTION: Docker Compose project on an isolated network, driven by one script that CI and the development host share]`
**Then** the harness starts a container built from the project's Docker build image for the server under test, a pebble ACME server, a peer Postfix MTA, and an authoritative DNS server serving the local signed zone of CR-3 with a correctly signed name, an unsigned delegation and a name with a broken signature, plus a validating resolver pointed at it
**And** a smoke test, run in the nightly tier, starts every container, checks that pebble answers its directory, that the peer MTA answers `EHLO`, and that the validating resolver answers `Secure`, `Insecure` and `Bogus` for the three zone names, then stops them and leaves no container or volume behind
**And** later stories add their own fixtures (firewall rules, Dovecot, browsers, proxies) to the harness rather than creating another one

**Given** the AD-24 Lorica reuse list (cert resolver, outbound client and its clippy gate, `lorica-acme`, dashboard embedding and CSP nonce, systemd unit, `dist/`, CI, fuzz layout)
**When** this story copies the CI workflows, the fuzz layout and the outbound-client clippy gate
**Then** each copied file carries a provenance header (source repository, path, commit, original copyright, license) and a `THIRD_PARTY.md` row, and only files under Lorica's sole copyright are copied
**And** `THIRD_PARTY.md` lists the four forks AD-24 names (`smtp-proto-tab` 0.2.5, `calcard-tab` 0.3.14, `jmap-tools-tab` 0.1.8, `mail-auth-reports-tab`) as pending, each vendored with its row by the story that first uses it [ASSUMPTION: the cert resolver, `lorica-acme`, the outbound client, the dashboard embedding and the `dist/` packaging are copied by the epics that build `tls`, `acme`, `fetch`, `admin` and packaging; the systemd unit is copied by story 2.14]
**And** a PR-tier check fails when a directory under `third_party/` has no `THIRD_PARTY.md` row or no upstream license file
**And** the same check covers embedded data sets compiled into the binary (AD-24 Embedded data): each needs a vendored file, a recorded pinned source and digest that the check verifies, a license on the allow list or a recorded statement that its source sets no licensing terms, and a `THIRD_PARTY.md` row, plus an SBOM entry checked once the SBOM exists (story 13.4); the first one is the Have I Been Pwned derived password list of story 3.11

**Given** that `.claude/` is not committed (spine Deferred, "Scope list visibility")
**When** this story lands
**Then** `CONTRIBUTING.md` carries the Conventional Commits scope list and the crate-to-scope mapping from the spine's conventions, and the DCO requirement stays intact

### Story 1.3: Spike S3, TLS build and post-quantum interoperability

As the owner,
I want aws-lc-rs and rustls built in our Docker image and a handshake matrix run against real mail peers,
So that AD-10's single provider and post-quantum default are confirmed or amended before any listener is built on them.

**Covers:** NFR-18, AD-10, spine Structural Seed (S3)

**Acceptance Criteria:**

**Given** a spike under `spikes/s3-tls/` `[ASSUMPTION: spikes sit outside the workspace members, so the layer and unsafe checks do not apply to them, and they never ship]`
**When** it builds `aws-lc-rs` 1.19.0 and rustls 0.23.48 in the project's Docker build image and in the CI image
**Then** both builds succeed with `--locked`, and the build time and binary size delta are recorded

**Given** a minimal SMTP client and server using rustls with X25519MLKEM768 offered first and TLS 1.2 as the floor
**When** the handshake matrix runs: inbound from and outbound to the MX of the major mailbox providers and at least two Postfix versions in current Debian releases `[ASSUMPTION: which providers and Postfix versions; outbound tests need a host with port 25 open]`
**Then** each cell records the negotiated version, group and suite
**And** SMTP never offers post-quantum groups alone
**And** a peer that fails the hybrid handshake is retried once with an explicit classical group list and the retry succeeds
**And** an opportunistic peer that fails TLS entirely gets one plaintext retry, which is never attempted when DANE, MTA-STS `enforce` or a TLS requirement applies
**And** a peer offering only TLS 1.0 or 1.1 never negotiates them, inbound or outbound (NFR-18)

**Given** the matrix results
**When** the spike closes
**Then** a verdict file `spikes/s3-tls/VERDICT.md` `[ASSUMPTION: verdict location for every spike]` states the exit rule from the spine, each criterion met or missed with its evidence, and AD-10 confirmed or the amendment proposed to the owner
**And** the spine's Deferred section is updated with the result, after which the spike code is removed

### Story 1.4: Spike S2, page encryption

As the owner,
I want the SQLite page cipher decided on evidence,
So that metadata and the search index are encrypted at rest (FR-60) without a second crypto library unless I decide otherwise.

**Covers:** FR-60 (metadata and search index; the `[NOTE FOR PM]` escalation), AD-9 (Pages, `server.keys` byte format), AD-4 (`server.keys`), AD-10, spine Structural Seed (S2)

**Acceptance Criteria:**

**Given** two prototypes under `spikes/s2-pages/`: a Rust VFS that encrypts pages through aws-lc-rs, and SQLite3 Multiple Ciphers 2.7.1
**When** the Rust VFS prototype is evaluated
**Then** it fixes a nonce scheme (AES-256-GCM-SIV, or AES-256-GCM with bounded per-page subkeys) with a written argument that no nonce repeats under one key across page rewrites, crashes and WAL checkpoints
**And** it fixes the reserved bytes per page (nonce, tag, key generation) and shows that a page records the key generation that sealed it
**And** it implements the WAL shared-memory methods, so WAL mode with one writer and concurrent readers works
**And** SQLite is built with `SQLITE_TEMP_STORE=3`, and no temporary file appears on disk during a large sort or FTS5 merge

**Given** each prototype holding a database with sentinel strings in rows and in an FTS5 index
**When** the raw database file, its WAL and any journal are scanned
**Then** no sentinel appears in plaintext
**And** a flipped bit in any page makes the read fail with an error, never return altered data
**And** opening with the wrong key fails before any row is returned

**Given** the wrapped server DEK generations live only in `server.keys` beside `global.db`, read before `global.db` opens (AD-4, AD-9)
**When** the spike closes
**Then** the verdict fixes the byte format of `server.keys`: a format version, then entries each sealed under one live KEK generation and carrying that KEK generation id and the server DEK generation id, plus the server lookup key sealed under the KEK (AD-9 Keyed lookups)
**And** it shows that a truncated file, a flipped bit in any entry or an unknown format version fails to open with an error before any store is opened, never with a partly read key set

**Given** the measurements
**When** the verdict is recorded in `spikes/s2-pages/VERDICT.md`
**Then** it states the exit rule: Rust VFS confirmed, or SQLite3MC with an owner decision on AD-10 and a crate-scoped `deny.toml` exception
**And** it records per-page CPU overhead and cold read latency to feed S1
**And** if neither candidate is acceptable, the result goes to the owner as an FR-60 decision; no fallback (such as full-disk encryption) is adopted by default

### Story 1.5: Spike S1, storage bake-off with encryption on

As the owner,
I want SQLite + FTS5 and redb + tantivy compared behind one store API slice with S2 page encryption on,
So that the storage engine is chosen against the PRD targets before any other crate persists state.

**Covers:** FR-60 (feasibility with encryption on), NFR-1, NFR-2, NFR-6, NFR-11, NFR-12, NFR-15, AD-3, AD-9, AD-21, PRD addendum "Targets the storage spike must measure", spine Structural Seed (S1)
**Prerequisites:** Story 1.4 verdict (S2) recorded

**Acceptance Criteria:**

**Given** one store API slice (append a message with its index rows, set keywords, add and remove a membership, list a mailbox by UID range, changes since a `seq`, full-text query) implemented on SQLite + FTS5 with the S2 cipher and on redb + tantivy with equivalent encryption, under `spikes/s1-storage/`
**When** the reference load is generated (50 Mailbox accounts of 10,000 to 50,000 messages, median 75 KB)
**Then** anonymous resident memory (`RssAnon`, page cache excluded) is recorded for each engine at idle (NFR-1) and during the import of a synthetic account of 100,000 messages and 10 GB (NFR-2)
**And** the canonical query set on a 50,000-message account is timed at the 99th percentile warm and cold (first access after an hour idle, simulated by closing handles and dropping the page cache `[ASSUMPTION]`), against NFR-6 (incremental resync under 50 ms, full-text SEARCH under 200 ms warm and 500 ms cold)

**Given** each engine under mixed writes
**When** 1,000 forced kills are run, including runs on a full data volume
**Then** no acknowledged write is lost and no store fails its integrity check, and recovery time on a 5 GB account is reported (NFR-11)
**And** a power-loss run on a fault-injecting block device or a hard-reset virtual machine finds every acknowledged write present (NFR-12)
**And** replaying each engine's op log onto an empty store rebuilds an account whose logical dump equals the original (NFR-15)

**Given** the results, including the query-layer code size of each engine
**When** the verdict is recorded in `spikes/s1-storage/VERDICT.md`
**Then** it applies the exit rule: SQLite stays unless it misses NFR-1, NFR-2 or NFR-6 (warm and cold) while redb + tantivy meets them
**And** if neither engine meets the targets with encryption on, the result goes to the owner as an FR-60 decision, with no silent fallback
**And** the spine's Deferred entry "Storage engine and page cipher details" is updated; a flip to redb + tantivy amends AD-3, AD-9 and AD-21 and the stories from 1.9 on are rewritten before they start
**And** until this verdict is recorded, no crate other than `store` (and the spikes) persists state

### Story 1.6: Spike S4, idle memory skeleton and budget table

As the owner,
I want a skeleton process measured with every listener, 150 TLS sessions and 50 accounts open,
So that the AD-1 pool sizes, the allocator and the per-component memory budget are set before features consume the 256 MB.

**Covers:** NFR-1, NFR-3 (idle CPU, recorded), AD-1, conventions (Memory budget), spine Structural Seed (S4)
**Prerequisites:** Story 1.3 (S3) and Story 1.5 (S1) verdicts recorded

**Acceptance Criteria:**

**Given** a skeleton under `spikes/s4-memory/` binding ports 25, 465, 587, 993, 143, 80, 443 and the loopback admin listener, on one multi-thread Tokio runtime with the AD-1 initial sizes (`min(cores, 4)` workers, 16 blocking threads, 2 concurrent hashes)
**When** it holds 150 idle TLS sessions and 50 account stores open on the S1 engine with encryption on, for 10 minutes
**Then** anonymous resident memory is under 256 MB and is recorded per component (runtime, TLS sessions, store caches, read pools, channel depths)
**And** average CPU over the 10 minutes is recorded against NFR-3's 2 percent of one core

**Given** at least the system allocator and one alternative allocator `[ASSUMPTION: which alternative is the spike's choice]`
**When** both run the same scenario
**Then** the verdict picks one, with the numbers, and records any change to the AD-1 pool sizes

**Given** the measurements
**When** the spike closes
**Then** `types::limits` holds the per-component budget table with the initial values (SQLite caches, read pools, `moka` caches, channel depths, in-flight bytes, sandbox children)
**And** `spikes/s4-memory/VERDICT.md` states the exit rule and its result, and the spine's Deferred entry "Allocator and pool sizes" is updated
**And** the measurement method (`RssAnon` sampling of the process) is kept as the basis of the nightly NFR-1 gate `[ASSUMPTION: the gate itself runs on the real binary once listeners exist]`

### Story 1.7: Derive every working key from a KEK-wrapped DEK hierarchy

As an Operator,
I want the Master key read only from a systemd encrypted credential and every data key wrapped by it,
So that the data directory and backups never hold a usable key and a Master key rotation re-wraps keys without rewriting data.

**Covers:** FR-60 (256-bit keys per account wrapped by the Master key; key identifiers; hybrid post-quantum rule for future asymmetric wrapping), NFR-16, AD-9 (Hierarchy, Handles), AD-10 (At rest)
**Prerequisites:** Story 1.5 verdict (S1) recorded

**Acceptance Criteria:**

**Given** the `crypto` crate (L2, depends only on `types`, aws-lc-rs as its only cipher provider)
**When** the service starts with `$CREDENTIALS_DIRECTORY` holding the named Master key credential
**Then** `crypto` loads every KEK generation it contains, each a 256-bit key with a generation id `[ASSUMPTION: credential file format]`
**And** a missing, unreadable or malformed credential makes startup fail with an error naming the credential, never a fallback key
**And** the KEK bytes are never written to disk, logged or exposed by any API, and no type holding them implements `Debug`

**Given** a KEK generation
**When** a server DEK, a per-account DEK generation, the `shadow/` DEK or a per-account blob-id key is created
**Then** it is 256 bits from the aws-lc-rs random generator and leaves `crypto` only wrapped, with format version, algorithm, KEK generation id and nonce recorded in the wrapped form
**And** unwrapping with the wrong KEK generation, or after any bit flip, fails

**Given** a DEK
**When** a working key is requested
**Then** it is derived with HKDF-SHA-256 and a label from the closed list in `crypto` (page encryption, blob sealing, audit MAC, server token and URL keys, daily log pseudonym, and the others later stories add to the list)
**And** no API derives a working key from the KEK
**And** a unit test shows the derivation is deterministic per (DEK, label) and distinct across labels

**Given** two KEK generations
**When** the KEK is rotated
**Then** every DEK is re-wrapped under the new generation, every derived working key is unchanged, and data sealed before the rotation still opens

**Given** a caller outside `crypto`
**When** it obtains a key
**Then** it receives an opaque seal or MAC handle that exposes no bytes, does not implement `Debug`, and zeroizes on drop (compile-fail tests for `Debug` and byte access)
**And** `crypto` offers no asymmetric key-wrapping API; its documentation states that any asymmetric wrapping added later must be hybrid ML-KEM plus X25519 (FR-60, AD-10)

### Story 1.8: Seal blobs and encrypted items with self-describing headers

As a User,
I want every stored message body and attachment sealed under my account's keys with identifiers that reveal nothing,
So that a leaked disk or backup shows neither my mail nor whether a given message is stored.

**Covers:** FR-60 (bodies and attachments; algorithm, version and key identifier per item; identifiers do not reveal content), AD-9 (Items), AD-10
**Prerequisites:** Story 1.7

**Acceptance Criteria:**

**Given** a plaintext of any size and an account seal handle
**When** `crypto` seals it as a blob
**Then** the output is a header (format version, algorithm, DEK generation, nonce) followed by 64 KiB AES-256-GCM chunks whose associated data carries the chunk index and the final-chunk flag
**And** sealing and opening a 50 MB blob hold at most one chunk buffer in memory beyond the caller's buffers `[ASSUMPTION: streaming bound]`

**Given** a sealed blob
**When** a chunk is removed, truncated, reordered, duplicated, or the final-chunk flag is moved
**Then** opening fails with an integrity error and returns no plaintext for the damaged blob
**And** a chunk copied from another blob sealed under the same DEK also fails to open `[ASSUMPTION: the spine names chunk index and final flag as associated data; a per-blob nonce prefix or blob binding is added so cross-blob splicing fails]`

**Given** an item header naming an unknown format version, an unknown algorithm or a DEK generation not in the keyring
**When** it is opened
**Then** opening fails with a typed error naming the missing generation or the unknown version, never a panic

**Given** a per-account blob-id key
**When** a blob id is computed
**Then** it is HMAC-SHA-256 of the plaintext under that key, rendered in lowercase base32
**And** the same plaintext in two accounts yields two unrelated ids
**And** after a DEK rotation, re-sealing a blob in place under the new generation keeps its id

### Story 1.9: Encrypt every database page in the `vfs` crate

As a User,
I want my mail metadata and search index encrypted on disk,
So that the account databases leak nothing without the keys.

**Covers:** FR-60 (mail metadata, search index, stored secrets in `global.db`; background rotation), NFR-16, AD-9 (Pages), AD-15
**Prerequisites:** Story 1.4 verdict (S2) and Story 1.5 verdict (S1, SQLite retained), Story 1.7

**Acceptance Criteria:**

**Given** the `vfs` crate (L2, depends only on `crypto` and `types`) implementing the S2 verdict's page scheme
**When** the crate is built
**Then** it carries `#![deny(unsafe_code)]`; every `unsafe` block sits under a local `#[allow(unsafe_code)]` with a `SAFETY:` comment and an entry in a reviewed register of the crate's unsafe sites [ASSUMPTION: register file, for example `crates/vfs/UNSAFE.md`]
**And** a PR-tier check fails when an `allow(unsafe_code)` has no register entry
**And** the nightly tier runs the crate's tests under Miri for the code that does not call into SQLite's C library `[ASSUMPTION: Miri cannot execute the C library]`

**Given** a database opened through `vfs` with a page key derived from a DEK by the page-encryption label
**When** rows, an FTS5 index and a sentinel secret (as a DKIM private key would be stored in `global.db`) are written and checkpointed in WAL mode
**Then** the main file, the WAL and the shared-memory file contain none of the sentinels in plaintext
**And** a bit flipped in any page makes the read fail with a SQLite error, never altered data
**And** opening with a different DEK fails before any row is returned
**And** `PRAGMA temp_store` reports memory and no temporary file is created during a large sort

**Given** a DEK rotation to a new generation
**When** the database keeps serving reads and writes
**Then** pages sealed under the old generation still read, pages written afterwards are sealed under the new one, and a background sweep re-seals the remaining old pages without blocking readers `[ASSUMPTION: sweep mechanism; the spine requires old generations to stay live until no item names them]`
**And** once the sweep reports no page on the old generation, the generation can be retired

**Given** the S1 measurements
**When** the production `vfs` replaces the spike prototype
**Then** the S1 query set run on it stays within 10 percent of the spike's encrypted timings `[ASSUMPTION: regression bound]`

### Story 1.10: Open encrypted stores in an exclusively locked data directory

As an Operator,
I want one process at a time to own the data directory and its stores,
So that a second server or a stray command can never become a second writer.

**Covers:** FR-60 (`global.db` and `queue.db` under the server DEK), NFR-11, AD-3, AD-4, AD-30 (Lock)
**Prerequisites:** Story 1.9

**Acceptance Criteria:**

**Given** the `store` crate (L2, depends on `vfs`, `crypto`, `types`) and an empty data directory
**When** it is opened
**Then** the AD-4 tree is created (`.lock`, `server.keys`, `global.db`, `queue.db`, `queue/blobs/`, `accounts/`, `shadow/`, `spool/`; the byte format of `server.keys` is fixed by S2) with permissions limited to the service user `[ASSUMPTION: mode 0700]`
**And** a first server DEK generation and the random server lookup key are created, each sealed under the current KEK and written only to `server.keys` by an atomic replace (temporary file, fsync, rename), and `global.db` and `queue.db` are created through `vfs` under the server DEK (AD-9)
**And** no `global.db` keyring row holds the server DEK, in any generation (AD-9)
**And** each store records its schema version and `min_reader_version` in its bookkeeping tables

**Given** a process holding the store open
**When** a second process opens the same data directory
**Then** it fails at once with an error naming the data directory and stating that another process holds `.lock`
**And** when the first process is killed with SIGKILL, the next open succeeds without manual cleanup

**Given** an opened store
**When** connections are made
**Then** each database has exactly one write connection with `synchronous = FULL` and WAL mode, and a small read pool sized from `types::limits`
**And** all SQLite and file work runs on the store's bounded blocking pool, never on a runtime thread

**Given** a data directory created by a different KEK set
**When** it is opened
**Then** opening fails with an error naming the KEK generation the store needs, and no file is modified

### Story 1.11: Commit typed operations through one writer per store

As a contributor,
I want every persistent change to be a registered, versioned op applied and logged by the single writer of its store,
So that state is never written outside the op log and a binary never misreads an op it does not know.

**Covers:** FR-60 (per-account DEK generations, rotation without downtime), NFR-11, NFR-14, NFR-15, AD-3, AD-5 (Mechanism with golden fixtures, Same transaction, Determinism, Evolution), AD-9 (keyring, Keyed lookups), AD-15, AD-24 (`postcard` exact pin), conventions (Identifiers, Operations)
**Prerequisites:** Story 1.10

**Acceptance Criteria:**

**Given** the `OpFamily` trait in `store` and family ids registered in `types`
**When** a family is defined
**Then** each variant is a verb + noun in PascalCase, its payload is encoded with `postcard`, and the envelope `(seq, family, variant, version, origin, actor, client, at, payload)` is appended to that database's `oplog` in the same transaction as the family's `apply`
**And** `global.db`, `queue.db` and each `account.db` keep their own `oplog` and `seq`
**And** every mutating API takes an `Actor { principal, reason, client }` defined in `types`

**Given** the registry the binary assembles
**When** the PR-tier registry test runs
**Then** it fails on a duplicate `(family, variant)` and on a variant whose number changed against the committed list of registered ids `[ASSUMPTION: a committed golden list is the reference for "renumbered"]`

**Given** `postcard` pinned `=1.2.0` in the workspace (AD-5, AD-24)
**When** an op variant is added
**Then** it ships in the same change with a golden byte fixture in `store`'s tests: a fixed payload and its exact encoded envelope bytes
**And** a PR-tier test encodes every registered variant's fixture payload and fails on any byte difference, and fails on a registered variant with no fixture
**And** a codec upgrade (including `postcard` 2.0) lands only if every committed fixture is reproduced byte for byte; fixtures are never regenerated to make an upgrade pass

**Given** a submission to a writer
**When** it is processed
**Then** store-derived inputs (entity ids, `seq`) are resolved in a `prepare` step serialized with `apply`; ids are typed newtypes, allocated there and never reused
**And** `apply` receives only a `store::Tx`: it has no clock, randomness, network, blob, settings or other-store access by construction
**And** the caller's future resolves only after the commit with `synchronous = FULL` returns

**Given** an `apply` that panics or returns an error
**When** the writer handles it
**Then** the transaction rolls back, that submission fails with an error, the failure is counted, and the writer keeps serving the next submission (NFR-14)

**Given** a store whose `oplog` contains a family or variant the binary does not know
**When** it is opened
**Then** opening fails with a journal message naming the store and the unknown `(family, variant)`, and nothing is skipped
**And** the exit path is distinct from a transient failure so the service unit can avoid a restart loop `[ASSUMPTION: a dedicated exit status the systemd unit lists as non-restartable, wired into the unit by story 2.14]`

**Given** the store-owned keyring family in `global.db`
**When** an account store is first created, or an account or `shadow/` DEK is rotated, or the KEK is rotated
**Then** the per-account DEK generation and blob-id key, the new DEK generation, or the re-wrapped account and `shadow/` DEKs are recorded as keyring ops
**And** a server DEK rotation, or the KEK re-wrap of the server DEK, only replaces `server.keys` atomically outside the op log and never writes a keyring op (AD-9)
**And** `accounts/<id>/account.db` opens lazily under its DEK and closes after 5 idle minutes (tested with the manual `Clock`)
**And** after a DEK rotation both generations stay live until no item names the old one

**Given** keyed hashes used for lookup (App password and Sending identity credential verifiers, session and API token hashes, recovery codes, Activation links, deleted Masked alias refusal records)
**When** a row is written
**Then** it records the key generation its hash was computed under, and a lookup tries every live generation, newest first (AD-9)
**And** a server DEK generation is not retired while a keyed-hash row names it; rows with a bounded life (sessions, links, tokens) expire instead
**And** a PR-tier test writes a bounded-life keyed-hash row and a permanent lookup row under test labels, rotates the server DEK, retires every generation the rules allow, and both rows still match afterwards; the stories that add each credential or refusal record (3.1, 3.3, 5.1, 11.2, 11.3, 11.5, 15.1) reuse this test with their own label
**And** permanent lookup rows use the server lookup key: random, created at setup, sealed under the KEK in `server.keys`, never rotated and never derived from the server DEK, so a server DEK rotation leaves them matching (AD-9 Keyed lookups)

**Given** the `store::Tx` handed to op `apply`, derived-row builders and registered journal and ephemeral writers
**When** a crate other than `store`, `vfs` or a table's owner tries to obtain one
**Then** it cannot by construction: the writer hands a `Tx` only to the registered owner of the tables touched, and `migrate` is the only L4 crate registered, for its own tables only (AD-3)

### Story 1.12: Apply multi-family batches with derived rows atomically

As a contributor,
I want one writer submission to carry ops from several owning crates plus derived rows,
So that a change touching several table owners in one store commits or fails as a whole.

**Covers:** NFR-11, NFR-15, AD-5 (Same transaction, Derived rows), AD-8 (storage growth declaration), AD-17 (derived class)
**Prerequisites:** Story 1.11

**Acceptance Criteria:**

**Given** two test op families owned by two different test crates
**When** a caller builds one batch from functions that return ops from each crate and submits it
**Then** every op is applied and logged in one transaction with strictly increasing `seq` values, in batch order (not necessarily contiguous, AD-5)
**And** a later op's `prepare` sees the effects of earlier ops in the same batch `[ASSUMPTION]`
**And** owning crates also expose functions that submit their own batches

**Given** a batch of four ops whose third fails in `apply`
**When** it is submitted
**Then** nothing from the batch persists: no rows, no `oplog` entries, and `seq` is unchanged

**Given** a submission carrying derived rows (as index rows will be)
**When** it commits
**Then** the derived rows are written in the same transaction and do not appear in the `oplog`
**And** each derived table names its builder and builder version, and replay rebuilds the rows with that builder

**Given** any registered op variant
**When** the registry is built
**Then** each variant declares whether it grows storage, and the store exposes that classification for the disk reserve `[ASSUMPTION: refusal below the reserve is enforced with FR-64 in epic 12]`

### Story 1.13: Register the lifecycle of every table, file kind and log stream

As an Administrator,
I want every place that holds personal data to declare its retention and deletion path,
So that nothing is kept forever by accident and account deletion can reach every copy.

**Covers:** NFR-23 (declaration and defaults), AD-17 (key file class, op log residue), AD-4 (`server.keys`), AD-5 (retention prunes as ops), AD-9
**Prerequisites:** Story 1.12

**Acceptance Criteria:**

**Given** the lifecycle registry
**When** a table, a file kind (account blobs, queue blobs, spool, Shadow sample, lock file) or a log stream is registered
**Then** a table or log stream declares its personal-data category, retention, deletion hook and class (op-logged, derived, journal, bookkeeping, ephemeral), with NFR-23 defaults where they apply; a file kind declares category, retention and deletion hook without a class (blobs follow the rows that reference them, the spool is ephemeral, `.lock` holds no data)
**And** the store's own tables (`oplog`, consumer watermarks, intents, schema versions as bookkeeping; keyring as op-logged) are registered

**Given** `server.keys`
**When** it is registered
**Then** it is the only entry of the key file class: durable, replaced atomically, outside the op log and replay, copied outside the seal into every backup set, changed only by setup, rotation and retirement (AD-17, AD-9)
**And** the registry test fails if any other table or file declares the key file class, or if `server.keys` declares another class
**And** the replay property test of story 1.14 excludes it, and a test shows replay of every store leaves `server.keys` byte-identical

**Given** an entity deleted while ops that name it remain in the op log (an Activation link's issuing op with its actor and keyed hash, a destroyed account's Collected recipients in other accounts' logs)
**When** its table is registered
**Then** the registry row states that this residue is bounded by op log truncation at the next verified backup and by backup retention (AD-17, AD-26)

**Given** fresh `global.db`, `queue.db` and `account.db` stores
**When** the PR-tier lifecycle test lists every table they contain
**Then** it fails naming any table without a registration
**And** FTS5 shadow tables are covered by their parent table's registration `[ASSUMPTION]`

**Given** a table of the journal class
**When** rows are written
**Then** they are group-committed at most every second outside the `oplog`, and an op-logged row that references a journal row fails a test

**Given** a retention prune of an op-logged table
**When** it runs
**Then** it is an op carrying an absolute cutoff computed by the caller, so replaying it at any later time deletes exactly the same rows

### Story 1.14: Retain the op log and prove replay rebuilds every store

As an Operator,
I want the op log kept exactly as long as backups and consumers need it and replay proven on every change,
So that the server can be rebuilt from its log and later fed to a standby (NFR-15).

**Covers:** NFR-15, NFR-11, AD-5 (Retention, Replay, Proof, `seq` strictly increasing but not contiguous, golden fixtures), AD-6 (import raise), AD-11 (durable consumers, watermarks), AD-2 (`AlertSink` injection), conventions (Test tiers)
**Prerequisites:** Story 1.13

**Acceptance Criteria:**

**Given** a durable consumer reading a store's `oplog`
**When** it applies an effect in a target store
**Then** its watermark for that target store advances in the same transaction as the effect, and its effects are idempotent on the source `(store, seq)`
**And** a crash between two target stores replays only the missing half (integration test with a forced failure)

**Given** a store with consumer watermarks and, optionally, a recorded verified backup snapshot position
**When** log retention runs
**Then** the log is truncated only below the older of the latest verified snapshot and the lowest durable watermark; with no verified snapshot recorded, nothing is truncated
**And** log growth past a threshold without a verified snapshot, and a consumer lagging past a threshold, each raise an alert through the `AlertSink` trait defined in `types` and injected by the caller, with thresholds in `types::limits` `[ASSUMPTION: threshold values]`

**Given** an empty store and a recorded log
**When** the log is replayed
**Then** every consumer watermark is set to the position replay reached, so consumers do not repeat effects already contained in the replayed ops
**And** derived rows are rebuilt by their builders

**Given** the PR-tier property test
**When** random op sequences from every registered family run on two empty stores of each kind (`global.db`, `queue.db`, `account.db`)
**Then** the logical dumps of op-logged tables are identical (derived, journal, bookkeeping and ephemeral tables excluded)
**And** replaying the committed test corpus onto an empty store gives a dump equal to the original
**And** the corpus lives in the repository so later families extend it
**And** the corpus is stored as encoded op bytes, so a codec change that alters any encoding fails here as well as on the golden byte fixtures of story 1.11

**Given** a log whose `seq` has gaps (a `store` op that raises the account `seq` to a given value, as the AD-6 import raise does)
**When** consumers, retention, backups, replay and `tabellarius check` compare log positions
**Then** they compare by order only and never assume `seq + 1` follows `seq`: a consumer whose watermark falls inside a gap resumes at the next existing entry, retention truncates by position, and replay reproduces the gap exactly
**And** a PR-tier test raises `seq` by an arbitrary amount between two ops and runs a consumer, a retention pass and a replay across the gap with no missed or repeated effect
### Story 1.15: Write blobs durably before the commit and collect them safely

As a User,
I want my message bodies on disk and synced before the server reports success,
So that a crash, a full disk or a power loss never loses an acknowledged message or leaves a row without its body.

**Covers:** FR-60 (bodies and attachments), NFR-11, NFR-12, AD-8 (Order, Blob collection), AD-4, AD-9 (queue blobs under the server DEK)
**Prerequisites:** Story 1.8, Story 1.14

**Acceptance Criteria:**

**Given** a blob to store for an account
**When** it is written
**Then** it is sealed to a temporary file in the target directory, fsynced, renamed to `accounts/<id>/blobs/ab/cd/<blob-id>`, the directory is fsynced, and only then is the database commit with `synchronous = FULL` made and success returned
**And** a queue blob follows the same order under `queue/blobs/` with the server DEK
**And** queue and account blob ids are distinct types, so a queue entry cannot reference an account blob
**And** the inbound spool with its ephemeral per-process key lands with inbound SMTP `[ASSUMPTION: epic 2]`

**Given** a write whose content already exists as a blob of the account
**When** it is committed
**Then** the reference is recorded in the same writer step that checks the blob exists, and the blob is not rewritten

**Given** a blob whose last reference was removed
**When** collection runs inside the account writer
**Then** references (message rows, uploads) are re-checked in the same step that deletes, and the blob is deleted only after a 24-hour grace (manual `Clock` in tests)
**And** a write that reuses the blob during the grace keeps it alive

**Given** a full data volume during a blob write
**When** the write fails with no space left
**Then** the caller gets a typed error, the temporary file is removed, no rename happens and the store stays consistent

**Given** the nightly forced-kill loop
**When** 1,000 SIGKILLs hit mixed writes (blobs, multi-family batches in `global.db`, `queue.db` and several `account.db`), part of them on a nearly full volume `[ASSUMPTION: a small loop-mounted filesystem]`
**Then** after each restart every store passes `PRAGMA integrity_check`, every acknowledged write is present, no row lacks its blob, and orphans are only temporary files or blobs inside the grace
**And** recovery time on a 5 GB account is measured and reported in the job output (NFR-11)

**Given** the release-tier power-loss test
**When** a virtual machine is hard-reset, or a fault-injecting block device drops unsynced writes, during mixed writes
**Then** every write acknowledged before the cut is present afterwards (NFR-12)

### Story 1.16: Complete cross-store flows through registered intents

As a contributor,
I want every flow that spans two stores recorded as an intent with a registered handler,
So that a crash between two commits never leaves half a flow and a new flow cannot be forgotten by the startup sweep.

**Covers:** NFR-11, AD-27, AD-17 (bookkeeping), AD-4
**Prerequisites:** Story 1.14

**Acceptance Criteria:**

**Given** the `IntentHandler` trait in `store` and intent kinds registered like op families
**When** the binary assembles the intent registry
**Then** a PR-tier test fails on an intent kind without a handler and on a duplicate kind id

**Given** a cross-store flow
**When** it starts
**Then** its first commit is in `global.db` or `queue.db` and records the intent under a deterministic id in that store's bookkeeping `intents` table
**And** each follow-up commit in another store is idempotent on the intent id: running it twice has the effect of once `[ASSUMPTION: the target store records applied intent ids as bookkeeping]`
**And** each intent kind documents the authoritative store of the entity it touches

**Given** a process killed after an intent commit and before its follow-ups
**When** the store opens at the next start
**Then** the startup sweep completes every open intent in `global.db` and `queue.db` before the store reports ready
**And** account databases are never enumerated by the sweep; only those an open intent names are opened
**And** the forced-kill loop of story 1.15 includes intent flows and finds every follow-up applied exactly once

### Story 1.17: Spike S5, IMAP interoperability on shared flags

As the owner,
I want real clients to live with multi-Mailbox membership and shared flags for a week,
So that AD-7 and the `imap-codec` pin are confirmed before the IMAP epic builds on them.

**Covers:** FR-54 (interop evidence), FR-55 (§13 Q4 input), AD-7, AD-20 (§13 Q5 input), spine Structural Seed (S5), spine Deferred (§13 Q2)

**Acceptance Criteria:**

**Given** a prototype IMAP server under `spikes/s5-imap/` built on `imap-codec` 2.0.0-alpha.10 and `imap-types` 2.0.0-alpha.8 (exact pins), with COPY adding a membership, MOVE changing it, flags and keywords shared across memberships and `\Deleted` per membership, holding its state in its own scratch database `[ASSUMPTION]`
**When** Thunderbird, iOS Mail and the Gmail app on Android use one test account for a week
**Then** the verdict records, per client, whether it accepts shared-flags COPY semantics without duplicates, lost flags or resync loops
**And** it records which clients set `$Junk` or `$NotJunk` without a human action (§13 Q5), which Mailbox the Gmail app treats as All Mail (§13 Q4), and whether the Gmail app's "Report spam" moves the message to Junk (§13 Q2)

**Given** Dovecot imaptest
**When** it runs against the prototype
**Then** the results are recorded, with each divergence caused by shared flags listed with its reason, as FR-54 requires for CR-3

**Given** gaps found in `imap-codec` or `imap-types`
**When** the spike closes
**Then** at least one upstream pull request is open, and the pins are confirmed or changed in the verdict
**And** `spikes/s5-imap/VERDICT.md` states the exit rule and its result, and the spine's Deferred entries for §13 Q2, Q4 and Q5 are updated

Story 3.10 removed `spikes/s5-imap/` once the nightly tier had its runs; the verdict stays in the git history (`b4a3fab`).

### Story 1.18: Spike S6, mail-auth and mail-parser checks

As the owner,
I want `mail-auth` and `mail-parser` tested against RFC 9989 vectors and hostile MIME,
So that the DMARC layer, the MIME guard and resolver injection are decided before the filtering epic.

**Covers:** NFR-17 (MIME limits and cyclic `message/rfc822` evidence), AD-29, AD-10, spine Structural Seed (S6)

**Acceptance Criteria:**

**Given** `mail-auth` 0.17.0 (exact pin, `default-features = false`, features `aws-lc-rs` and `arc`, the Stack row) and `mail-parser` 1.0.4 (exact pin) in `spikes/s6-mailauth/`
**When** the spike builds
**Then** `cargo deny check` with the story 1.2 policy passes (no `ring`, no OpenSSL, one `aws-lc-sys` version although `mail-auth` depends on it directly)

**Given** the RFC 9989 test vectors (tree walk, the `np` tag, deprecated tags)
**When** `mail-auth`'s DMARC evaluation runs on them
**Then** every vector's outcome is recorded, and the verdict decides whether an own DMARC policy layer is needed

**Given** a cyclic `message/rfc822` message and messages past 32 nesting levels and 1,000 parts
**When** `mail-parser` parses them
**Then** the verdict records whether traversal terminates within bounded memory and time, and what guard `mime` must add to enforce the NFR-17 limits

**Given** a `hickory-resolver` instance standing in for the `dns` crate
**When** `mail-auth` evaluates SPF, DKIM and DMARC
**Then** every lookup goes through that resolver, and the verdict records how `mail-auth` takes the shared resolver (AD-29)
**And** `spikes/s6-mailauth/VERDICT.md` states the exit rule and its result, and the spine's Deferred entry on the DMARC layer and resolver injection is updated

### Story 1.19: Rotate keys and maintain the store without an operator

As the Operator,
I want the store to rotate page keys before their seal ceiling, retire account DEK generations and run its maintenance from one entry point,
So that no database stops accepting writes, no key generation lingers, and the future `serve` tick has one call to make.

**Covers:** FR-60 (background rotation, rotation without downtime), AD-9, AD-8, AD-17, AD-27, Time convention

**Acceptance Criteria:**

**Given** a page key whose seals reach the rotation threshold below its ceiling
**When** writes continue
**Then** the store adds a DEK generation and switches to it, writes keep succeeding, and `Store::maintain` drives the re-seal sweep in bounded steps without blocking readers
**And** an account DEK generation is retired only once no page and no account blob is sealed under it, account blobs being re-sealed in place with the same id
**And** `Store::maintain` runs journal commits, op log retention, blob collection, intent pruning and retry, idle account close and rotation in bounded steps, reporting each failed step without stopping the others
**And** a clock run far ahead and then set back never lets an open intent apply a follow-up twice (wall-clock high-water mark)

### Story 1.20: Detect stale database copies and close the durability gaps

As the Operator,
I want a database put back from an older copy to be refused at open, and the durability loop to cover torn writes and a real full disk,
So that a partial rollback of the data directory is caught and the crash guarantees hold on real file systems.

**Covers:** FR-60, NFR-12, AD-5, AD-9 (S2 result), AD-11

**Acceptance Criteria:**

**Given** a database replaced by an older copy past the detection granularity
**When** the store opens it
**Then** the open is refused with an error naming the database, while a rollback of the whole data directory is a documented residual (story 15.21 brings a trusted counter)
**And** a nearly full first open reports a full disk, never a refused journal
**And** the durability loop injects torn writes and runs on a loopback ext4 volume until ENOSPC, losing no acknowledged write

### Story 1.21: Harden CI with fuzzing, coverage, hygiene and dependency updates

As a Contributor,
I want every parser fuzzed, coverage measured, text hygiene and sign-off checked, and dependency updates proposed,
So that the CI gates match the spine's test tiers and Lorica's quality bar from the first push.

**Covers:** spine Test tiers (fuzz smoke), NFR-27, AD-3, AD-10

**Acceptance Criteria:**

**Given** `sh scripts/check.sh`
**When** it runs
**Then** it runs a fuzz smoke on every parser target, `typos` and a hygiene test refusing em dashes, emoji and CRLF
**And** `sh scripts/check.sh fuzz` and `sh scripts/check.sh cov` run the nightly fuzzing and coverage, coverage reported without a threshold
**And** Dependabot, CODEOWNERS, a DCO check, fork guards and workflow caching are in place, every tool and action pinned

## Epic 2: Inbound mail arrives durably

The owner can point the MX of a test domain at the server and mail is accepted on port 25 over TLS, resolved to accounts, Aliases and plus-addresses created from the CLI over the admin Unix socket, and committed durably before the `250`. The server runs as one supervised process, resolves DNS through one validating resolver, and obtains its certificates with ACME. From this epic on, the owner's host runs it as an interim host (story 2.14) under the final systemd unit and credential layout, which later slices extend and the Cutover adopts unchanged.

**Estimate:** 2.5 to 3 weeks

### Story 2.1: Run the server as one supervised process with an admin socket

As an Operator,
I want `tabellarius serve` to start from a minimal bootstrap file, hold the data directory and take administrative commands only over a local Unix socket,
So that every later capability runs inside one supervised process that the CLI drives without becoming a second writer.

**Covers:** AD-1, AD-23 (bootstrap file), AD-30, AD-31 (`/api/v1/admin` on the CLI socket), NFR-7, NFR-14, NFR-20, NFR-21, NFR-24; groundwork for FR-88 and FR-89 (completed in epic 13)

**Acceptance Criteria:**

**Given** a bootstrap TOML holding only the data directory, host name, listeners, log level and the credential name of the Master key
**When** the Operator runs `tabellarius serve`
**Then** the process loads the KEK generation from the systemd encrypted credential through the epic 1 key hierarchy, opens `global.db` and `queue.db`, binds its listeners, and only then signals `READY=1`
**And** the nightly startup gate measures that connections are accepted within 3 seconds of start on the reference data set (NFR-7)

**Given** a bootstrap file with an unknown key, a missing required key, or an unparseable listener address
**When** `serve` starts
**Then** it exits non-zero with a journal message naming the offending key, and no listener is ever opened (NFR-20)

**Given** `serve` is running
**When** a second `tabellarius serve` is started on the same data directory
**Then** it exits non-zero because the exclusive lock on `.lock` is held, and the first process keeps serving

**Given** `serve` is running
**When** a CLI command is run by the service user or by root
**Then** the CLI reaches the admin Unix socket, the server reads the peer UID from the socket credentials, and the request is served under `/api/v1/admin` with the principal `LocalPeer { uid }`
**And** the same command from any other UID is refused before any handler runs, and the socket file permissions deny other users

**Given** `serve` is not running
**When** a CLI command that reads or writes a store is run
**Then** it fails with a "server not running" message and opens no store itself [ASSUMPTION: offline store access is reserved to `setup`, `restore` and offline `check` as AD-30 lists]

**Given** the process was started as uid 0
**When** it has bound its ports
**Then** it refuses to serve and exits with a message pointing to the service user [ASSUMPTION: refuse rather than drop privileges; the unit of story 2.14 runs it as the service user with `CAP_NET_BIND_SERVICE`] (NFR-21)

**Given** a running server with a store write in flight
**When** it receives SIGTERM
**Then** it stops accepting, sends each open protocol's goodbye, lets in-flight transactions reach their durable commit within the drain deadline (1.5 s default, FR-87), flushes the writers and exits zero
**And** a store writer task that dies makes the process exit non-zero so systemd restarts it, and the `WATCHDOG=1` probe stops being fed while any writer is unresponsive

**Given** a test connection handler that panics
**When** the panic occurs
**Then** only that task ends, the process keeps serving other connections, and the internal-failure counter on the metrics registry increments (NFR-14)
**And** the root span of every connection carries `conn_id`, `protocol` and a pseudonymized `peer`, and no full address appears in logs at the default level (NFR-24)
**And** `serve` opens the store with `Store::open_with_intents` and the binary's `registry::intents()`, and logs each failure that `Store::intent_sweep` reports (from story 1.16)
**And** a process-level test starts the binary with an invalid op, lifecycle or intent registry and sees it exit with `exit_status::FAILURE` before any store is opened (from story 1.13)
**And** the logging this story sets up registers each of its log streams in `crates/tabellarius/src/registry.rs::lifecycle` with its class (journal or ephemeral), personal-data category, retention and deletion hooks (from story 1.13)
**And** the maintenance tick calls `Store::maintain` (story 1.19) on every open database

### Story 2.2: Change settings from the CLI with an audit trail

As an Operator,
I want registered settings that I can read and change from the CLI, with every change written to a tamper-evident audit log,
So that later features read live, validated settings and every administrative action leaves a verifiable record.

**Covers:** AD-17, AD-18, AD-23, NFR-15, NFR-20, NFR-25 (MAC chain and pseudonyms; the console view comes in story 11.10, signed checkpoints and pruning in story 12.8, off-host anchoring in story 13.8)

**Acceptance Criteria:**

**Given** the `config` crate
**When** a setting is registered
**Then** its registration declares a dotted snake_case key, the reason it exists, a safe default, bounds, whether a change needs a restart, and whether it weakens security
**And** the drain deadline of story 2.1 is the first registered setting, with its 1.5 s default (FR-87)

**Given** a running server
**When** the Operator runs `tabellarius admin config set <key> <value>` with a valid value
**Then** `config` validates the value before building the op, commits the settings op and an `audit::entry` naming `LocalPeer { uid }` in one `global.db` batch, and every service holding that section's handle sees the new value after the commit
**And** for a restart-only setting the CLI states that the value applies at the next start

**Given** an unknown key, a value of the wrong type, or a value outside the registered bounds
**When** the Operator sets it
**Then** the command fails with an error naming the key and the bound, and neither a settings op nor an audit entry is committed

**Given** a setting registered as weakening security
**When** it is changed
**Then** its audit entry marks the change as weakening security and `tabellarius admin config list` shows the setting flagged

**Given** a sequence of audited actions
**When** the Operator runs `tabellarius admin audit verify` [ASSUMPTION: a CLI verify command ahead of the console view]
**Then** every entry's MAC chains to the previous one under a versioned key derived from the server DEK, with the link computed in the writer's `prepare` step
**And** on a test copy of `global.db` where one entry's bytes were altered, verification fails at exactly that entry

**Given** an audited action that names a Mailbox account
**When** its entry is written
**Then** the entry carries the account's keyed pseudonym and the mapping lives in a separate deletable table
**And** deleting a mapping row leaves the chain verifiable

**Given** an action that is not itself a `global.db` op
**When** the acting service calls `audit::record`
**Then** the audit entry is committed before the action takes effect, and if that commit fails the action does not happen

**Given** the settings, audit and pseudonym tables
**When** the PR tier runs
**Then** each table is registered in the AD-17 lifecycle registry with its class and retention, the registry test passes, and the replay property test covers the `config` and `audit` op families (NFR-15)

### Story 2.3: Resolve DNS through one DNSSEC-validating resolver

As an Operator,
I want every DNS lookup to go through one validating resolver whose answers state whether they were authenticated,
So that no later check (ACME, DANE, blocklists, sender authentication) treats an unvalidated or refused answer as trustworthy.

**Covers:** FR-7 (both bullets; the Preflight check itself is epic 7, DANE is epic 5), AD-29, AD-32 (raising alerts), NFR-1 (cache budget)

**Acceptance Criteria:**

**Given** the `dns` crate built on `hickory-resolver` with `dnssec-aws-lc-rs`
**When** any lookup completes
**Then** its answer is typed `Secure`, `Insecure`, `Bogus` or `Unavailable`, and a `Bogus` answer never hands records to the caller

**Given** the local signed DNS zone of the e2e harness (CR-3) holding a correctly signed name, an unsigned delegation and a name with a broken signature
**When** each name is resolved
**Then** the answers are `Secure`, `Insecure` and `Bogus` respectively (nightly tier)

**Given** the resolver uses the nameservers configured on the host and validates in process [ASSUMPTION: built-in validation over the host's nameservers is the default reading of "built in or local to the host"]
**When** the validation self-check at startup or its periodic re-run finds that validation does not work (DNSSEC records stripped upstream, trust anchor check failing)
**Then** `dns` reports its validation state as unavailable, never returns `Secure` while in that state, and raises one deduplicated alert stating that DANE is disabled (FR-7)
**And** `tabellarius admin dns status` shows the validation state, from the same `dns` self-check that the Preflight runs

**Given** this story needs alerts and no crate raises them yet
**When** it lands
**Then** the `alert` crate exists with its op-logged alerts table in `global.db`, typed events deduplicated by key, `tabellarius admin alerts list`, and an `AlertSink` injected into `dns` by the binary (AD-2 gives `dns` no `alert` edge)
**And** dispatch through `notify` is left to epic 13, and the alerts table is registered in the AD-17 registry and covered by the replay property test

**Given** a DNSBL lookup against a list whose documented listing codes are supplied by the caller
**When** the answer is a documented code, NXDOMAIN, or a code outside the documented set (for example a "query refused" code)
**Then** the result is `Listed` with the code, `NotListed`, or `Unavailable` respectively, and an undocumented code also raises an alert (FR-7)

**Given** any crate other than `dns` constructing a resolver or calling a standard-library or Tokio name lookup
**When** clippy runs in the PR tier
**Then** `clippy::disallowed_methods` fails the build

**Given** the resolver cache
**When** it fills
**Then** its size stays within the `dns` entry of the per-component memory budget in `types::limits`, and its usage is exported as a metric
**And** an alert raised again while its condition holds, such as the op log growth and consumer lag alerts that `Store::retain_oplog` raises on every pass past its threshold, yields one alert, which is cleared once the condition is gone (from story 1.14)
**And** each failure that `Store::intent_sweep` reports when `serve` opens the store (story 2.1) is raised as an alert (from story 1.16)

### Story 2.4: Add, verify and remove Hosted domains from the CLI

As an Administrator,
I want to add, verify and remove Hosted domains and their client host names from the command line,
So that the server knows which domains it receives mail for and which host names need certificates.

**Covers:** FR-9 (add, remove, `postmaster` and `abuse`, removal refusal; verification limited as stated below), FR-6 (additional client host names of each Hosted domain), AD-4, AD-5, AD-12 (directory snapshot), AD-16 (host set), AD-18

**Acceptance Criteria:**

**Given** a running server
**When** the Administrator runs `tabellarius admin domain add example.org`
**Then** the `directory` crate commits a `CreateDomain` op and its `audit::entry` in one `global.db` batch, rebuilds the in-memory directory snapshot after the commit, and `domain list` shows the domain
**And** the domain is stored in lowercase A-label form [ASSUMPTION: internationalized domains are normalized to A-labels], an already hosted domain or a syntactically invalid name is refused, and nothing is committed on refusal

**Given** a Hosted domain
**When** its `postmaster` and `abuse` addresses are resolved
**Then** both route to the configured Mailbox account, they cannot be removed, they keep routing after any Catch-all change, and the resolution marks them exempt from SMTP-time content refusal for the epic 4 layers
**And** the target is set with `--postmaster-account` naming an existing Mailbox account in any Hosted domain, or, when omitted, becomes the first Mailbox account created in the domain; until a target exists, mail to these addresses gets a temporary 4xx reply [ASSUMPTION: first-account default and temporary refusal, since a new domain has no account yet]

**Given** a Hosted domain still used by a Mailbox account or an Alias
**When** the Administrator removes it
**Then** the removal is refused with the list of entities still using it, and nothing is committed
**And** the refusal check is a usage hook that the epic 5 Sending identities register into without a `directory` dependency on `identity` [ASSUMPTION: hook injected by the binary, as AD-2 allows]

**Given** the bootstrap host name and the Hosted domains
**When** the host set is derived
**Then** it holds the mail host, the Web host, the Content origin (default `content.<mail-host>`), and for each Hosted domain `mta-sts.<domain>`, `autoconfig.<domain>` and its additional client host names (for example `mail.example.org`, added with `tabellarius admin domain host-name add`)
**And** the Web host defaults to the mail host until setup in epic 7 sets it [ASSUMPTION], and the host-set handle that `acme` and `http` hold changes only after the commit that changes the set

**Given** a Hosted domain
**When** the Administrator runs `tabellarius admin domain verify example.org`
**Then** the command resolves through `dns` that the MX points to the mail host and that every host-set name of the domain resolves to the server's addresses, and reports each check as pass or fail with its DNSSEC state
**And** the output states that the full FR-4 record set (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, CAA) is verified from epic 7 on

**Given** the `directory` op family
**When** the PR tier runs
**Then** the replay property test covers it and the domain tables are registered in the AD-17 registry

### Story 2.5: Manage Mailbox accounts from the CLI

As an Administrator,
I want to create, suspend, rename, close and reopen Mailbox accounts, set their quota and grant Send-as addresses from the CLI,
So that addresses in a Hosted domain resolve to accounts with their own encrypted store, ready to receive mail.

**Covers:** FR-10 (create, suspend, rename, delete as closing with cancellation, quota attribute, Send-as grants; the Activation link issued at creation and on password reset is story 3.1, 2FA reset is epic 11, destruction after the grace period is epic 12), FR-55 (role Mailboxes created), FR-60, AD-4, AD-7, AD-9, AD-27

**Acceptance Criteria:**

**Given** a Hosted domain `example.org`
**When** the Administrator runs `tabellarius admin account create alice@example.org`
**Then** one `global.db` batch commits the `directory` `CreateAccount` op, the `store` keyring op holding a new account DEK generation wrapped by the current KEK generation, the account's blob-id key, an `audit::entry`, and an intent to create the account store
**And** the intent handler creates `accounts/<id>/account.db` with the Mailboxes Inbox, Junk, Sent, Drafts, Trash and Archive under their RFC 9979 names, each with a UIDVALIDITY fixed at creation

**Given** a forced kill after the `global.db` commit and before the account store exists
**When** `serve` restarts
**Then** the startup sweep completes the open intent and the account store exists exactly once with its six Mailboxes (nightly forced-kill loop, NFR-11)

**Given** `account create`
**When** it runs
**Then** it takes no password argument or prompt: the account has no usable password until its owner uses the Activation link that story 3.1 adds to creation (FR-10)

**Given** an address outside every Hosted domain, or an address already used by an account or an Alias
**When** an account is created with it
**Then** creation is refused and nothing is committed

**Given** an existing account
**When** the Administrator suspends it
**Then** recipient resolution keeps returning it as deliverable, so it keeps receiving mail, and the account carries the suspended state that `auth` refuses sign-ins on from story 3.1

**Given** an existing account
**When** the Administrator renames it to `alice.smith@example.org`
**Then** the primary address changes while the account id, its Mailboxes and every UIDVALIDITY stay the same
**And** the old address stops resolving unless the Administrator creates an Alias for it [ASSUMPTION: rename does not keep the old address implicitly]

**Given** an existing account
**When** the Administrator deletes it
**Then** the account is closed at once and resolution returns it as closed, which SMTP answers with a permanent "mailbox disabled" reply (story 2.10)
**And** `tabellarius admin account undelete` reopens it during the grace period, while the destruction after the grace period is left to epic 12 (FR-61)

**Given** an existing account
**When** the Administrator sets its quota
**Then** the quota is stored as an account attribute owned by `directory` and shown by `account show`, with admission and notifications left to epic 12 (FR-15)

**Given** an existing account
**When** the Administrator grants it a Send-as address
**Then** an address within a Hosted domain is stored for epic 8 submission, and an address outside the Hosted domains is refused

**Given** any of these actions
**When** it commits
**Then** its audit entry names the account by pseudonym, and the account store file contains no plaintext Mailbox name when scanned in the test (FR-60 through the epic 1 `vfs`)
**And** the account creation intent is the first production intent kind: this story adds the `directory` range to `IntentKind::RANGES` in `types` (AD-27 Binds) and registers the kind with its handler in the binary's intent registry
**And** its intent handler returns quickly and never blocks: handlers run synchronously with no timeout, during the store open among other places (from story 1.16)

**Given** a Hosted domain (from story 2.4, which refuses `postmaster` and `abuse` for now)
**When** the Administrator names an account with `tabellarius admin domain add --postmaster-account` or `domain set-postmaster`
**Then** `postmaster` and `abuse` of the domain resolve to that account, which may be in another Hosted domain; without a choice it is the first account created in the domain, and until then they keep refusing temporarily (rule set in story 2.4)
**And** the accounts of a domain, closed ones included, its Send-as addresses and that account count among its uses, so `domain remove` is refused and lists them, within a bound

### Story 2.6: Resolve Aliases, Catch-all and plus-addresses

As an Administrator,
I want Aliases, one Catch-all per domain and plus-addressing to resolve recipients in a fixed order,
So that every address the server accepts maps predictably to the right accounts.

**Covers:** FR-12 (local targets, Catch-all, resolution order; external targets and the Masked alias bullet as stated below), FR-13, AD-12, AD-28

**Acceptance Criteria:**

**Given** accounts `alice@example.org` and `bob@example.org`
**When** the Administrator runs `tabellarius admin alias create team@example.org alice@example.org bob@example.org`
**Then** a `CreateAlias` op and its audit entry commit together, and `team@example.org` resolves to both accounts
**And** an Alias whose address is already an account or an Alias, or whose target is not a Mailbox account, is refused
**And** the Aliases and the Catch-all of a domain count among its uses, so `domain remove` is refused and lists them (story 2.4)

**Given** an Alias target that is an external address
**When** the Administrator creates it
**Then** the command is refused with a message stating that external targets are enabled with Forwarding and SRS in epic 9, while the directory model already stores target kinds for local and external targets so no migration is needed then [ASSUMPTION: external targets wait for SRS (FR-16) and outbound delivery (epic 5)]

**Given** a Hosted domain
**When** the Administrator sets its Catch-all to an account and later sets it again to another account
**Then** the domain has exactly one Catch-all rule, the second replaces the first, and `domain clear-catch-all` removes it

**Given** a table of recipient addresses covering every rule
**When** each is resolved
**Then** the order is exact address, Alias, plus-address, Masked alias, Catch-all, so an exact or Alias match always wins over a plus-address and every match wins over the Catch-all
**And** the Masked alias step exists with no entries until epic 15, where the rule that the Catch-all never matches a disabled or deleted Masked alias becomes testable

**Given** `alice+shop@example.org`
**When** it is resolved
**Then** it resolves to `alice@example.org` through the fixed `+` separator, and the tag `shop` is carried in the recipient context handed to `delivery::deliver`, where the epic 9 Sieve step reads it through `subaddress`
**And** the base address resolves through the exact and Alias steps, and only the first `+` splits the tag [ASSUMPTION: `alice+a+b` carries the tag `a+b`]

**Given** `ALICE@Example.ORG`
**When** it is resolved
**Then** it resolves like `alice@example.org` [ASSUMPTION: local parts match case-insensitively]

**Given** an address in a domain that is not hosted, or an unknown local part in a domain without a Catch-all
**When** it is resolved
**Then** the result is `NotLocal` or `Unknown`, which SMTP maps to its refusals in story 2.10

**Given** a directory op committing while resolutions run concurrently
**When** the snapshot is rebuilt
**Then** each resolution sees the snapshot entirely before or entirely after the op, never a mix

### Story 2.7: Obtain certificates for the host set with ACME

As an Operator,
I want the server to obtain certificates for every name in its host set from an ACME CA with the challenge my host can answer,
So that STARTTLS, IMAP and HTTPS present valid certificates without manual steps.

**Covers:** FR-6 (issuance for the mail host, client host names, Web host, Content origin, MTA-STS and autoconfig hosts; TLS-ALPN and HTTP challenges; ECDSA P-256 default and key type as a setting), FR-60 (ACME keys encrypted), AD-10, AD-14 (CA client and egress registry), AD-16, NFR-18, NFR-22

**Acceptance Criteria:**

**Given** the `tls` crate
**When** any listener or client needs a rustls configuration
**Then** `tls` alone builds it from the protocol-version floor, groups and cipher suites held as audited runtime settings: TLS 1.2 minimum, 1.3 preferred, X25519MLKEM768 offered first, and the SMTP configuration never offering post-quantum groups alone
**And** building a rustls configuration outside `tls` fails clippy in the PR tier, and a change to the groups or suites applies to new handshakes without a restart and is audited (NFR-18)

**Given** a setting that holds a personal address, the ACME contact being the first (from story 2.2)
**When** it is registered and changed
**Then** its registration says so, its audit entry says that it changed without the old or new value (AD-18), the lifecycle registry gives the settings table that category, and the log never holds the address

**Given** the ACME contact set with `tabellarius admin config set` (setup sets it from epic 7)
**When** the `acme` crate first runs
**Then** it creates the ACME account, whose key is sealed under the server DEK and held only as an opaque `crypto` handle, in the op-logged `acme` tables of `global.db`
**And** the CA is declared in the egress registry with what it discloses, and the CA client is built from a `tls` client configuration (AD-14)

**Given** the host set of story 2.4
**When** certificates are requested
**Then** names are grouped into certificates from the host set, and issuance succeeds against pebble in the e2e Docker harness with TLS-ALPN-01 answered by `tls` on port 443 and, separately, with HTTP-01 answered on port 80
**And** with port 80 unbound, TLS-ALPN-01 alone completes issuance, so a host without port 80 is covered

**Given** port 80 is bound
**When** a request arrives on it
**Then** only `/.well-known/acme-challenge/` paths are answered, and every other request is redirected to HTTPS

**Given** default settings
**When** a certificate is issued
**Then** its key is ECDSA P-256, and changing the key-type setting applies at the next issuance without a release

**Given** a certificate is issued or replaced
**When** the next TLS handshake for one of its names starts on any listener
**Then** the SNI resolver in `tls` serves the new certificate without a restart

**Given** a stored certificate private key
**When** the data directory and logs are scanned in the test
**Then** no key bytes appear in plaintext, and the key handle has no `Debug` output

**Given** the Administrator adds a client host name with story 2.4
**When** the host set changes
**Then** a certificate covering the new name is requested without a restart

### Story 2.8: Renew certificates, answer DNS challenges and serve the MTA-STS policy

As an Operator,
I want certificates renewed ahead of expiry with an alert when renewal keeps failing, a DNS challenge for names my host cannot answer otherwise, and the MTA-STS policy served by the server itself,
So that TLS never lapses silently and sending servers can learn the domain's policy.

**Covers:** FR-6 (renewal, DNS challenge, 14-day expiry warning raised as an alert, MTA-STS policy served by the server; the console display is epic 11, dispatch is epic 13, the `MVP-A+` TLSA rollover is epic 15), AD-16, AD-32

**Acceptance Criteria:**

**Given** a certificate
**When** a third of its lifetime remains [ASSUMPTION: renewal threshold]
**Then** renewal starts, a failure is retried with backoff, and a renewed certificate is served without a restart

**Given** a certificate that has not been renewed successfully and expires within 14 days
**When** the renewal job runs
**Then** one deduplicated alert names the certificate, its names and the last error, and `tabellarius admin alerts list` shows it until a renewal succeeds

**Given** a name configured for the DNS challenge
**When** issuance or renewal needs it
**Then** the CLI shows the TXT record to publish, `acme` waits until `dns` sees the record on every authoritative server of the zone, then completes the DNS-01 challenge against pebble in the e2e harness; DNS-01 is manual at `MVP-A` and automated by the DNS provider APIs of FR-4 at `MVP-A+` (AD-16 Challenges)
**And** TLS-ALPN-01 or HTTP-01 is used whenever the host is reachable for them, so DNS-01 applies only to names configured for it
**And** a renewal that needs DNS-01 raises a deduplicated alert ahead of the 14-day expiry warning above, since it needs the Operator `[ASSUMPTION: alert lead time of 30 days]`

**Given** a Hosted domain `example.org`
**When** a client fetches `https://mta-sts.example.org/.well-known/mta-sts.txt`
**Then** the minimal `http` crate, routing by SNI from the host set, answers the policy as `text/plain` with `version: STSv1`, the `mode` from the per-domain setting (default `testing`, as FR-4 requires), an `mx` line naming the mail host, and `max_age` from a setting [ASSUMPTION: the `mx` lines list the mail host only; `max_age` default of one week]
**And** any other path on that host answers 404, and a handshake for a name outside the host set is refused

**Given** the per-domain MTA-STS mode setting changes
**When** the policy is next fetched
**Then** it reflects the new mode without a restart, and the change is audited

### Story 2.9: Deliver a message durably into one account

As a User,
I want a message addressed to me stored in my Inbox in a way no crash can half-complete,
So that every message the server accepts survives and later appears in my mail client.

**Covers:** FR-24 (stable storage before acknowledgement, at the pipeline level), FR-60, AD-5, AD-6, AD-7, AD-8, AD-28, NFR-4, NFR-11, NFR-15, NFR-17 (MIME limits and fuzzing)

**Acceptance Criteria:**

**Given** the `delivery` crate
**When** a message is handed to `delivery::deliver(message, recipients)`, with the origin its constructor gave it
**Then** it is the only code that can build the `DeliverMessage` op (the constructor is not public outside `delivery`), it runs recipient resolution through `directory`, and it runs only the steps that exist so far, with `origin` selecting which steps apply
**And** the slots for Sieve and vacation (epic 9), the spam verdict (epic 4), quota admission (epic 12) and index rows (story 3.9) are named in the pipeline so later stories add steps without a second builder

**Given** a message for one account
**When** it is delivered
**Then** the blob is sealed in 64 KiB AES-256-GCM chunks, written to a temporary file, fsynced, renamed, its directory fsynced, and only then is the `account.db` batch committed with `synchronous = FULL`; `deliver` returns success only after that commit
**And** the blob id is the HMAC-SHA-256 of the plaintext under the account's blob-id key, so delivering identical bytes again reuses the blob and records the new reference in the same writer step

**Given** the account writer's `prepare` step
**When** the `DeliverMessage` op is prepared
**Then** the UID in Inbox, the `seq` that becomes the membership's MODSEQ and the mailbox `highestmodseq`, and the thread choice are resolved there, and `apply` reads nothing outside its transaction (AD-5)
**And** the thread is chosen from `References`, `In-Reply-To` and the normalized subject and is never merged later (AD-7)

**Given** the `mime` crate created by this story
**When** a message is parsed for delivery
**Then** traversal enforces the `types::limits` defaults of 32 nesting levels and 1,000 parts, a cyclic `message/rfc822` regression test passes, and a fuzz target runs as a PR smoke test and longer nightly
**And** a message that exceeds a parse limit is still stored byte for byte, with only the parsed metadata truncated (owner, 2026-12-22: parse limits bound the work, they do not refuse mail), and the stored metadata say that they are partial

**Given** a delivered message
**When** its stored bytes are read back
**Then** they equal the received bytes with the trace headers prepended, including a `Return-Path` built from the envelope sender (RFC 5321 section 4.4)

**Given** a closed account or a suspended account as the only recipient
**When** `deliver` is called
**Then** the closed account yields a refusal result and nothing is stored, and the suspended account receives the message

**Given** the nightly forced-kill loop running deliveries
**When** the process is killed at random points
**Then** every delivery that returned success is present after restart, no message row exists without its blob, and the store passes its integrity check (NFR-11)

**Given** the PR tier
**When** the replay property test runs
**Then** it covers `DeliverMessage` and the mail tables of `account.db`, and the new tables are registered in the AD-17 registry

**Given** the nightly throughput benchmark with DNS from a local fixture and a 75 KB median message mix
**When** it runs on 2 cores
**Then** the pipeline as it exists sustains 10 messages per second without backlog growth, and the same benchmark is re-run as later epics add their steps (NFR-4)
**And** a delivery whose account blob write found the blob stored already, then failed with `StoreError::BlobRefused` (`BlobRefusal::Missing`) because collection deleted that blob before the op committed, writes the blob again and submits the op again (from story 1.15)
**And** the data set of the nightly startup gate, whose 50 accounts story 2.1 leaves empty, holds messages written through `deliver` at the per-account count of the reference load, and the gate still passes (NFR-7) `[ASSUMPTION: 10,000 messages in most accounts and 50,000 in one, built once per run]`

### Story 2.10: Accept mail on port 25 and acknowledge it only once stored

As an Operator,
I want port 25 to speak standard SMTP with the size, pipelining, 8-bit, UTF-8, chunking and DSN extensions and to answer `250` only after the message is on stable storage,
So that real MTAs deliver to Hosted domains and no acknowledged message can be lost.

**Covers:** FR-24 (extensions, `250` after stable storage, 50 MB default maximum size), FR-10 ("mailbox disabled" refusal), AD-8, AD-15 (spool and in-flight budget), NFR-2, NFR-11, NFR-12, NFR-14, NFR-20, CR-1

**Acceptance Criteria:**

**Given** a peer connecting to port 25
**When** it sends `EHLO`
**Then** the reply advertises `SIZE` with the current maximum, `PIPELINING`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`, `DSN` and `ENHANCEDSTATUSCODES` [ASSUMPTION: enhanced status codes are offered], and never `AUTH` [ASSUMPTION: authentication is offered only on submission ports, epic 8]
**And** the SMTP command parser comes from the `smtp-proto-tab` fork, vendored under `third_party/` with its provenance header and `THIRD_PARTY.md` row (AD-24)

**Given** `RCPT TO:<postmaster>` without a domain, which every server must take (RFC 5321, section 4.5.1)
**When** it is sent
**Then** it is resolved as the `postmaster` of a Hosted domain the story chooses, and answered as that address is: `directory` resolves an address with a domain only (from story 2.6)

**Given** `RCPT TO` for a domain that is not hosted
**When** the server answers
**Then** it refuses with a permanent relaying-denied reply, and no setting, empty directory or invalid configuration makes port 25 relay (NFR-20)
**And** an unknown local recipient gets `550 5.1.1`, a closed account gets a permanent "mailbox disabled" reply (`550 5.2.1`), and a suspended account is accepted

**Given** a transaction that exceeds the per-transaction recipient limit in `types::limits` [ASSUMPTION: default 100, the RFC 5321 minimum]
**When** one more `RCPT TO` arrives
**Then** it gets `452 4.5.3` and the accepted recipients stay valid

**Given** the setting `smtp.inbound.max_message_size` at its 50 MB default
**When** `MAIL FROM` declares a larger `SIZE`, or the received data grows past the limit
**Then** the first case is refused at `MAIL FROM` and the second at the end of data with `552`, and nothing is stored

**Given** a message sent with `DATA` or with `BDAT` chunks ending in `BDAT LAST`
**When** the data is complete
**Then** the message is handed to `delivery::deliver`, and `250` is sent only after the account commit of story 2.9; with `BDAT`, chunk sizes are honored exactly and a `DATA` command after `BDAT` in the same transaction is refused
**And** the chunk of a `BDAT` the server refuses is still read to its end, `BODY=BINARYMIME` is neither offered nor accepted since every chunk is checked as text, and an aborted transaction leaves nothing to the next one

**Given** a message using `SMTPUTF8` or 8-bit content
**When** it is received
**Then** UTF-8 envelope addresses are accepted only with the `SMTPUTF8` parameter, and the stored message keeps its bytes unchanged

**Given** `DSN` parameters (`RET`, `ENVID`, `NOTIFY`, `ORCPT`)
**When** they are received
**Then** they are parsed under size limits and kept with the delivery context for the epics that emit reports, and no report is generated on port 25 in this epic

**Given** an in-flight message larger than the in-memory byte budget
**When** it is received
**Then** it spills to `spool/` encrypted under the ephemeral per-process key, the spool entry is gone once `250` is sent or the transaction fails, and leftover spool files are deleted at startup

**Given** a delivered message
**When** it is stored
**Then** a `Received` header records the peer, the HELO name and the transport, which is plaintext until story 2.11 adds STARTTLS

**Given** the nightly forced-kill loop with a peer sending through port 25 at the same time
**When** the process is killed at random points
**Then** every message that received `250` is present after restart and no store is corrupted (NFR-11)
**And** the release-tier power-loss test (virtual machine hard reset or fault-injecting block device) shows every message that received `250` present afterwards (NFR-12)

**Given** the nightly burst test of 50 messages per second for one minute
**When** it runs
**Then** anonymous resident memory stays under 1 GB (NFR-2)

**Given** a panic injected while one message is processed
**When** it occurs
**Then** that connection ends with a temporary error reply when possible, other sessions continue, and the failure counter increments (NFR-14)
**And** the startup deletion of spool leftovers is the `DeletionHook::StartupSweep` that the `spool/**` file kind declares in the lifecycle registry (from story 1.13)

### Story 2.11: Harden port 25: STARTTLS, strict framing and connection limits

As an Operator,
I want port 25 to offer STARTTLS, reject every ambiguous framing and cap connections,
So that mail arrives encrypted whenever the peer can, SMTP smuggling cannot inject messages, and a flood cannot exhaust the server.

**Covers:** FR-24 (STARTTLS), FR-25 (port 25; port 143 is story 3.5, port 587 is epic 8), AD-10, AD-15, NFR-9, NFR-17 (SMTP parser), NFR-18, CR-3 (SMTP smuggling vectors)

**Acceptance Criteria:**

**Given** a certificate for the mail host from story 2.7
**When** a peer sends `EHLO` on port 25
**Then** `STARTTLS` is advertised, the handshake uses the `tls` SMTP configuration (TLS 1.2 floor, X25519MLKEM768 first, never post-quantum groups alone), and after the handshake the session state is reset so the peer must send `EHLO` again
**And** a peer that names no host, or a host the server has no certificate for, gets the certificate of the mail host: many mail servers send no server name, and refusing them would make them deliver in plaintext

**Given** no certificate has been issued yet for the mail host
**When** a peer sends `EHLO` on port 25
**Then** `STARTTLS` is not advertised and mail is accepted in plaintext and recorded as such [ASSUMPTION: behavior before the first certificate; port 25 accepts plaintext per NFR-18, TLS-only listeners fail closed per NFR-20]

**Given** a TLS session on port 25
**When** its message is stored
**Then** the `Received` header records the TLS version and cipher (AD-10)

**Given** a peer that pipelines bytes after the `STARTTLS` command
**When** the server reads them before the handshake
**Then** the connection is closed without starting TLS, and no byte received before the handshake is ever processed after it (FR-25)

**Given** a peer that does not use STARTTLS, or that only supports TLS older than 1.2 and retries in plaintext
**When** its message is delivered
**Then** the message is accepted and the stored message records the plaintext transport, as NFR-18 allows on port 25 only, and TLS 1.0 and 1.1 are never negotiated even here (AD-10 keeps the TLS floor at 1.2)

**Given** a command line or message data containing a bare LF or a bare CR
**When** the server parses it
**Then** it is rejected with a permanent reply and nothing is stored; only `CRLF.CRLF` ends `DATA`
**And** the connection is closed after that reply, and after a `BDAT` line that is refused, since what follows could be read as commands; the server does not wait for the end of a message it refuses already, which a malformed end would keep from coming

**Given** the published SMTP smuggling vectors
**When** the e2e Docker harness sends each one directly, and through a peer MTA those that are one message for it
**Then** every one this server receives is rejected, one the peer MTA made harmless is stored as the one message it is, and no second message is ever stored (nightly tier, CR-3)

**Given** the SMTP command parser and the DATA framing code
**When** CI runs
**Then** their fuzz targets run as a PR smoke test and longer nightly, and command lines and text lines beyond the `types::limits` lengths are refused (NFR-17)
**And** the longest command line leaves room for what the offered extensions add to `MAIL` and `RCPT` (RFC 3461, RFC 6531), and one line refused for its length or characters leaves the other recipients of the transaction valid

**Given** the NFR-9 defaults (20 concurrent connections per address, a global cap, a 5-minute command timeout)
**When** a peer exceeds a cap or idles past the timeout
**Then** the server answers `421` and closes, and a metric counts each limit hit without per-account labels
**And** the recipients refused as unknown are counted for each address across its sessions: past a limit in `types::limits`, the refusal of each further one comes after a wait, so that guessing addresses costs more than a new connection; known recipients are served as before, since many senders share the address of a large provider (from story 2.10)

**Given** the server is stopping
**When** a session is open
**Then** new commands get `421` and an in-flight `DATA` reaches its durable commit within the drain deadline before the connection closes (AD-30)

### Story 2.12: Fan out mail for several accounts from one durable inbound record

As a User,
I want a message sent to several of the server's accounts, or to an Alias with several members, delivered once into each account,
So that multi-recipient mail is acknowledged quickly and never lost or duplicated by a crash.

**Covers:** FR-24 (`250` after stable storage for multi-target mail), FR-12 (Aliases with several local targets), AD-8, AD-9 (queued and in-transit bodies in `queue/blobs/` under the server DEK, as the owner confirmed), AD-27, AD-28, NFR-11

**Acceptance Criteria:**

**Given** a transaction whose recipients resolve to two or more accounts
**When** the data is complete
**Then** `250` is sent only after one `queue.db` inbound record and its body in `queue/blobs/` (sealed under the server DEK) are durable, and the spool holds nothing after the reply
**And** the `queue` crate is created with the op-logged inbound records table and registered in the AD-17 registry and the replay property test

**Given** a durable inbound record
**When** fan-out runs
**Then** each target account gets its copy through `delivery::deliver` under an intent with a deterministic id, and each account commit is idempotent on that id

**Given** a forced kill after the inbound record and after some, but not all, account commits
**When** `serve` restarts
**Then** the startup sweep completes the open intent and every target account holds exactly one copy (nightly forced-kill loop, NFR-11)

**Given** one account reached through several recipients of the same transaction (directly and through an Alias)
**When** the message fans out
**Then** the account receives one copy [ASSUMPTION: one copy per account per transaction]

**Given** a target account closed between the `250` and its fan-out commit
**When** fan-out reaches it
**Then** the copy is dropped with a recorded outcome on the inbound record and no report is sent to the sender (AD-8 "after `250`")

**Given** every target of an inbound record has committed
**When** the record is completed
**Then** the record is closed and its body in `queue/blobs/` is deleted

**Given** a transaction whose recipients resolve to exactly one account
**When** it completes
**Then** it still takes the direct path of story 2.10 with no inbound record
**And** the fan-out intent kind is registered in `tabellarius_types::intent` within the `delivery` range, with its handler in `crates/tabellarius/src/registry.rs::handlers` and its authoritative store documented, the pattern every later production kind (`queue`, `migrate`, the AD-6 changelog entries) follows (from story 1.16)
**And** a queue blob write that fails with `StoreError::QueueBlobKeyRetired`, because a server DEK retirement ran while it was sealed, is sealed and written again before the inbound record commits (from story 1.15)

### Story 2.13: Accept mail from a Trusted relay with the original client data

As an Operator,
I want the previous server, listed as a Trusted relay, to relay mail to Tabellarius while passing on the original client data,
So that Shadow mode and the Cutover window evaluate senders against the real client, not against the relay.

**Covers:** FR-24 (Trusted relay bullet; the sender checks themselves are epic 4), AD-16 (client address), AD-23, NFR-20

**Acceptance Criteria:**

**Given** the server-wide setting listing Trusted relay addresses, registered as weakening security
**When** the Administrator adds an address with `tabellarius admin config set`
**Then** the change is validated, audited as a security-weakening change, and applies to new connections without a restart

**Given** a connection from a listed Trusted relay
**When** it passes the original client data with `XCLIENT` (AD-16)
**Then** the session's `types` peer value carries the original client address and HELO name, separately from the relay's own address, and the delivery context hands it to `delivery::deliver` for the epic 4 sender checks
**And** the same data passed with Postfix's `XFORWARD` is accepted too [ASSUMPTION: a Postfix relay sends `XFORWARD` with `smtp_send_xforward_command`; to confirm against the owner's Modoboa setup]

**Given** a connection from an address that is not a Trusted relay
**When** it sends `XCLIENT` or `XFORWARD`
**Then** the command is refused, the peer data stays the connection's own, and the attempt is counted in a metric

**Given** a Trusted relay
**When** it sends to a domain that is not hosted
**Then** the recipient is refused as for any other peer, so a Trusted relay never turns port 25 into a relay (NFR-20)

**Given** a message relayed by a Trusted relay
**When** it is stored
**Then** its `Received` header names the relay as the connecting peer and the stored delivery metadata records the original client data

### Story 2.14: Run an interim host

As the owner,
I want my own host to run the server under the final systemd unit and credential layout, with the Master key created by a minimal command and a Preflight run before the first start,
So that slices 1 and 2 run on live traffic and the same host, key and data directory become the Cutover host without a reinstall.

**Covers:** FR-3 (Master key created and stored outside the data directory as an encrypted system credential; the Recovery bundle is story 7.1), FR-2 (outbound port 25, forward-confirmed reverse DNS, blocklists named by the Operator, clock and DNSSEC checks from the command line; the FR-36 default set, setup gating and background re-runs are story 7.3), FR-7 (resolver checked by the Preflight), AD-9 (Hierarchy), AD-10, AD-14, AD-24 (systemd unit copied from Lorica), AD-29, AD-30, NFR-21, NFR-22, NFR-24, spine Deployment and environments (interim host)
**Prerequisites:** Story 2.1, Story 2.3, Story 2.7

**Acceptance Criteria:**

**Given** a host where no Master key credential exists under the name the bootstrap TOML declares
**When** root runs `tabellarius keys init`
**Then** a 256-bit KEK generation 1 is created from aws-lc-rs randomness and written only as a systemd encrypted credential under that name, in the credential format story 1.7 reads, never under `/var/lib/tabellarius/` `[ASSUMPTION: created through systemd-creds under /etc/credstore.encrypted/, bound to the TPM2 when one is present and to the host key otherwise]`
**And** the command states that no Recovery bundle exists yet for this key, so the data directory cannot be restored on another host until one is exported
**And** at every log level up to `trace`, a scan of the standard output, the journal and every file other than the encrypted credential finds no KEK bytes

**Given** a caller whose `LocalPeer { uid }` is not 0
**When** it runs `tabellarius keys init`
**Then** the command is refused before any file or credential is written (AD-30)

**Given** a Master key credential already exists
**When** root runs `tabellarius keys init` again
**Then** the command refuses, names the existing credential and changes nothing

**Given** Lorica's `dist/lorica.service`
**When** this story copies it to `dist/` as the Tabellarius unit, with a provenance header and a `THIRD_PARTY.md` row (AD-24)
**Then** the unit sets `Type=notify`, `NotifyAccess=main`, `WatchdogSec=`, `LoadCredentialEncrypted=` for the Master key credential, `User=tabellarius`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `MemoryMax=`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/tabellarius`, `NoNewPrivileges=yes`, `Restart=on-failure`, `RestartPreventExitStatus=` with the non-restartable exit status of story 1.11, `LogNamespace=tabellarius`, and Lorica's other hardening directives `[ASSUMPTION: WatchdogSec=30s, MemoryMax=1536M]`
**And** its `TimeoutStopSec=` is above the upper bound of the `server.drain_deadline` setting (from story 2.2)
**And** `dist/` also holds the sysusers and tmpfiles entries that create the `tabellarius` system user and `/var/lib/tabellarius` with mode 0700, and the journald namespace configuration whose `MaxRetentionSec=` matches the NFR-23 retention of the data the logs carry (NFR-24) `[ASSUMPTION: 30 days; bootstrap file at /etc/tabellarius/tabellarius.toml]`
**And** `systemd-analyze security` rates the unit no worse than Lorica's `[ASSUMPTION: Lorica's score as the threshold]`

**Given** a host before its first start
**When** the Operator runs `tabellarius preflight`, which reads only the bootstrap file and opens no store `[ASSUMPTION: an offline command, like keys]`
**Then** it checks that outbound port 25 reaches the MX hosts of a shipped probe list within a bounded timeout, only reading the banner and sending `QUIT`, with the probe's destination class declared in the egress registry with what it discloses (AD-14, NFR-22) `[ASSUMPTION: 10 seconds per probe]`
**And** every public IPv4 and IPv6 source address passes only when its PTR name resolves back to the same address through `dns`
**And** the clock passes only when the kernel reports it synchronized, read without executing any command (NFR-21) `[ASSUMPTION: kernel adjtimex status]`
**And** the DNSSEC check passes only when the `dns` self-check of story 2.3 reports validation working (FR-7)
**And** each source address is looked up through `dns` on every IP blocklist the Operator names with `--blocklist <zone>`: a listing fails, an answer outside the documented codes counts as `Unavailable`, and with no list named the check reports not run, never passed `[ASSUMPTION: the owner names the lists whose terms cover his use until the FR-36 default set exists]`
**And** each check prints pass, fail, warning or not run with the fix for a failure, and the command exits non-zero when any check fails

**Given** the e2e harness with outbound port 25 blocked by a firewall rule, a source address without forward-confirmed reverse DNS, a clock reported unsynchronized and the resolver pointed at the local signed zone
**When** the Preflight runs
**Then** the port 25, reverse DNS and clock checks each fail naming the cause and the fix, and the DNSSEC check passes

**Given** the interim-host procedure in the operator documentation `[ASSUMPTION: docs/operations/interim-host.md]`
**When** it is run in the e2e harness's systemd container: install the binary at `/usr/bin/tabellarius` and the `dist/` files, run `tabellarius keys init`, write the bootstrap file, run `tabellarius preflight`, then enable and start the service
**Then** the service reaches `READY=1` under the unit, loads the KEK from `$CREDENTIALS_DIRECTORY` through the key hierarchy of story 1.7, runs as the `tabellarius` user once its ports are bound (the harness checks its uid), and the CLI reaches it over the admin socket as in story 2.1
**And** the procedure does not start the service while the Preflight reports a failed check

**Given** an interim host holding Hosted domains, accounts and delivered mail
**When** its binary is replaced by a newer build and the service restarted
**Then** the same credential and data directory are opened, no key or credential is created, and every stored message is still read
**And** the procedure states that this host becomes the Cutover host: packaging, setup and the Recovery bundle later adopt its credential and data directory as they are, never through a reinstall
**And** `MALLOC_ARENA_MAX` is set in the unit and the e2e image, from `types::limits::GLIBC_MALLOC_ARENAS`, after a benchmark under load on the real binary against a run without it, whose cost the owner accepted on 2026-12-23: about 8% of the flat-out throughput with files in memory, and about 0.4 ms on a median latency of 14 ms on disk (from story 1.6)
**And** the S3 live cells the development PC could not reach are measured from this host and recorded in `spikes/s3-tls/VERDICT.md`: inbound TLS from Gmail, Outlook.com, Yahoo, iCloud, Proton, GMX, Orange, Free and the owner's Modoboa, and outbound to Orange, Free and the owner's Modoboa, each with its negotiated version, key exchange and cipher (from story 1.3; owner decision 2026-12-21)

## Epic 3: Read mail in Thunderbird

A User reads, flags, moves and searches their mail from Thunderbird and K-9 Mail over IMAP with a password or an App password, through one authentication service protected by one rate limiter. This epic closes the week 8 checkpoint: mail received on port 25 is read in Thunderbird. Story 3.11 is not part of that checkpoint criterion. Story 3.2 moved to story 15.26, and its number is not used again.

**Estimate:** 2 to 2.5 weeks

### Story 3.1: Sign in with a password stored as an argon2id hash

As a User,
I want my password stored as a memory-hard hash and checked by one authentication service for every protocol,
So that a stolen database does not reveal my password and no protocol accepts a credential another refuses.

**Covers:** FR-17 (argon2id at no less than the OWASP baseline, upgrade of weak parameters on sign-in, concurrency cap, NFKC normalization and length bounds of the password rules; the common and breached list is story 3.11), FR-10 (Activation link at creation and on Administrator password reset, a reset link on a 2FA account setting the password only, link retention; the Administrator never sets or sees the password; sign-in with a second factor after such a reset, and the 2FA reset, are stories 11.2 and 11.4), AD-1 (hash semaphore), AD-10 (argon2id as non-aws-lc cryptography, as the owner confirmed), AD-12, AD-17, NFR-2, NFR-20, NFR-23, NFR-26

**Acceptance Criteria:**

**Given** the `auth` crate created by this story
**When** a password is set
**Then** it is first normalized to Unicode NFKC (FR-17), and the normalized form is stored in the op-logged credentials table of `global.db` as a self-describing PHC string of argon2id with parameters at or above the OWASP baseline (m = 19 MiB, t = 2, p = 1), with the salt drawn before the op is built (AD-5)

**Given** a running server
**When** the Administrator creates an account, or runs `tabellarius admin account reset-password alice@example.org`
**Then** `auth` issues an Activation link: a random single-use token of at least 128 bits, valid 72 hours (FR-10 assumption), printed once and stored only as a keyed hash with its key generation (AD-9), in one batch with its audit entry; for `account create` the `directory` and `auth` ops of the new account commit in that one batch (AD-12)
**And** issuing a link invalidates any earlier link of the account, and `account show` reports the pending link's expiry, never the link
**And** the keyed hash is computed under the closed HKDF label `activation-link` (AD-9), the pending link sits in the op-logged `auth` credentials group of `global.db` (AD-4), and the record is bound to the principal type it was issued for (User or Administrator) (AD-12)
**And** an Activation link is never a protocol credential: `auth::authenticate` refuses it on every protocol, tested on each acceptance matrix entry, and only the redemption path of the matching principal's surface accepts it; the other surface answers as for an unknown link (AD-12)
**And** no command or route lets an Administrator set or read a User's password (FR-10)
**And** a reset with `--revoke-password` (`revoke_password` on the admin route) deletes the current password hash in the batch of the new link, with an audit entry of its own, on a suspended account too; without it the current password works until the link is redeemed (FR-10)

**Given** an unused, unexpired Activation link
**When** its holder redeems it with a chosen password, through `auth::activate` and, until the activation page of story 11.7 exists, through `tabellarius account activate`, which reads the link and the password from the terminal or standard input, never from the command line arguments
**Then** a password shorter than 15 or longer than 128 characters after NFKC normalization is refused (FR-17), otherwise it is stored as above, the link record is deleted in the same batch and any earlier password stops working
**And** a used, expired or replaced link is refused with one answer that says neither which case applies nor whether the account exists, and each failed redemption counts in the one FR-20 rate limiter once story 3.4 lands (AD-12)
**And** the printed link carries its token in the URL fragment, so the later web redemption posts it and no request log or `Referer` carries it (AD-12); `tabellarius account activate` is transitional and is removed when the portal activation page lands (AD-31)
**And** an expired link record is purged by a prune with an explicit cutoff, so no record of a link outlives its use or its expiry (NFR-23)

**Given** a fixture account with 2FA on (a TOTP seed and recovery codes written by the test into the `auth` credentials group), one bound to the User principal and one to the Administrator principal, each with an Activation link issued by a password reset
**When** its holder redeems the link through `auth::activate`
**Then** only the password is set: the TOTP seed and the recovery codes stay byte for byte as they were, the account still reads as 2FA on, and no session or other credential is created (test for both principals)

**Given** the same password typed once with composed accents (`é` as one code point) and once decomposed (`e` followed by a combining accent)
**When** the account's password is set with one form and the User signs in with the other
**Then** the sign-in succeeds, and both forms count the same number of characters against the length rule (FR-17)

**Given** a front-end authenticating a User
**When** it calls `auth::authenticate(credential, protocol, peer, transport)`
**Then** `transport` is a proof type that only a TLS-established connection can construct, and a compile-fail test shows that a plaintext path cannot call `authenticate` (NFR-20)
**And** the acceptance matrix is an allow-list per protocol with default deny: the account password is accepted on IMAP while 2FA is off, a suspended or closed account is refused, and there is no IMAP entry for Administrator principals, so the Administrator accounts of epic 11 are refused by default

**Given** a stored hash whose parameters are below the current defaults
**When** the User signs in successfully
**Then** the hash is replaced with one at the current parameters in the same sign-in flow (FR-17)

**Given** argon2id verifications
**When** many arrive at once
**Then** they run on the blocking pool behind a semaphore sized by AD-1 as amended by S4 (initially 2 concurrent), and waiting attempts beyond a bounded queue are refused with the same answer as a wrong password (FR-17, NFR-2)

**Given** a sign-in attempt
**When** it succeeds or fails
**Then** an authentication event is written to the `auth` journal table with the protocol and the pseudonymized peer, the failure counter metric increments on failure without per-account labels (NFR-26), and the events follow the NFR-23 retention of 6 months with IP addresses pseudonymized after 30 days, through a prune with an explicit cutoff

### Story 3.3: Create, scope and revoke App passwords

As a User,
I want App passwords labeled per device and scoped to the protocols each device needs, which I can revoke,
So that a lost phone loses only its own access and a mail client never holds my account password.

**Covers:** FR-19 (all bullets; the Account portal screen is epic 11), AD-9 (key handles), AD-12, AD-18

**Acceptance Criteria:**

**Given** an account
**When** an App password is created with `tabellarius admin account app-password create alice@example.org --label "Pixel" --scope imap` [ASSUMPTION: CLI path on the User's behalf until the Account portal of epic 11]
**Then** a password carrying at least 128 bits of entropy from the aws-lc-rs generator is shown once, and only its HMAC-SHA-256 under a key derived from the server DEK through an opaque `crypto` handle is stored, with the key generation it was computed under (AD-9)
**And** the creation and its audit entry commit in one batch

**Given** an App password
**When** it is verified
**Then** verification uses the keyed hash and never takes the argon2id semaphore, so a sign-in flood on passwords does not delay App password sign-ins (FR-19)
**And** after a server DEK rotation it is still accepted, the lookup trying every live generation newest first (the story 1.11 keyed-lookup test with this label)

**Given** an account with App passwords
**When** the Administrator lists them
**Then** each shows its label, scopes, creation date, last use time and last use protocol, with last use kept in the `auth` journal table

**Given** an App password scoped to `imap`
**When** it is presented to `auth::authenticate` with the protocol `SmtpSubmit`, `Dav` or `Jmap`
**Then** it is refused like a wrong password, while it is accepted on IMAP (the end-to-end submission check follows in epic 8)

**Given** an App password in use by an open IMAP session
**When** it is revoked
**Then** the next authentication with it fails, and the open sessions it authenticated are closed [ASSUMPTION: revocation ends live sessions]

**Given** an account with 2FA on (epic 11)
**When** a client signs in on IMAP
**Then** App passwords keep working because the acceptance matrix accepts them independently of 2FA

### Story 3.4: Rate-limit authentication with one limiter for every protocol

As a User,
I want failed sign-ins on any protocol to count against one limiter that spares my own devices,
So that password spraying is slowed down everywhere without locking me out.

**Covers:** FR-20 (all bullets), AD-12, AD-4 (rate-limit state ephemeral), NFR-2, NFR-3, NFR-26

**Acceptance Criteria:**

**Given** the one rate limiter of `auth` (code of its own: `governor` cannot look at a limit without using it up, cannot give an attempt back, and keeps its keys without a bound)
**When** failures arrive
**Then** they are counted by the address typed and by source network prefix (/24 for IPv4, /64 for IPv6), with limits from the settings `auth.limits.*`, whose defaults and reasons live in `types::limits` [ASSUMPTION: default limit values are chosen and documented in this story; the PRD gives none]

**Given** failures sent through `auth::authenticate` with every protocol it knows from one source network
**When** their sum reaches the source limit
**Then** the next attempt on any of these protocols is limited, so IMAP failures count toward the same limits as submission; the web sign-in and the redemption of a link over the web join it with their surface, the latter by the source alone

**Given** a password-spraying run against `alice@example.org` from many networks
**When** the account-keyed limit is reached
**Then** sources without a recent successful sign-in to that account are slowed down, while a source with a recent successful sign-in to it, and every App password, keeps signing in normally [ASSUMPTION: "recent" means within 30 days, as a setting]

**Given** an address with no account and an existing account with a wrong password
**When** each is tried on every protocol
**Then** the responses are identical, and the nightly timing test finds no statistically significant difference between the two response-time distributions, because an unknown account runs a dummy argon2id verification at the same parameters

**Given** the nightly sign-in flood of 1,000 attempts per second for one minute on 2 cores
**When** it runs
**Then** anonymous resident memory stays under 1 GB, the limiter's tracked keys stay within its `types::limits` budget, and IMAP commands of an already signed-in session keep answering within 1 second (NFR-2, NFR-3)

**Given** the limiter state
**When** the server restarts
**Then** the per-attempt state is ephemeral and may be lost, only security events and aggregates are persisted, and limiter hits are exported as metrics without per-account labels (NFR-26)

### Story 3.5: Connect over IMAP on ports 993 and 143 and sign in

As a User,
I want my mail client to connect over implicit TLS on 993 or STARTTLS on 143 and sign in,
So that every IMAP session is encrypted and authenticated before it can touch my mail.

**Covers:** FR-53 (ports, IMAP4rev1, ID, ENABLE, NAMESPACE, LITERAL+), FR-25 (port 143, no authentication before TLS, no `PREAUTH`), AD-12, AD-15, AD-24 (exact pins), AD-30 (drain), NFR-9, NFR-14, NFR-17 (IMAP parser), NFR-18

**Acceptance Criteria:**

**Given** the `imap` crate with `imap-codec` and `imap-types` at their exact `=` pins
**When** a client connects to port 993
**Then** TLS is negotiated through the `tls` configuration (TLS 1.2 minimum, 1.3 preferred) before the greeting, and the capability list includes `IMAP4rev1`, `ID`, `ENABLE`, `NAMESPACE`, `LITERAL+` and `SASL-IR` with `AUTH=PLAIN`; `IMAP4rev2` waits for story 3.9, since it promises `ESEARCH` and `SEARCHRES`

**Given** a client on port 143 before STARTTLS
**When** it asks for capabilities or tries `LOGIN` or `AUTHENTICATE`
**Then** the capabilities advertise `STARTTLS` and `LOGINDISABLED`, every authentication command is refused, and the greeting is never `PREAUTH`

**Given** a client on port 143 that pipelines bytes after `STARTTLS`
**When** the server reads them before the handshake
**Then** the connection is closed, and no byte received before the handshake is processed after it

**Given** a TLS session
**When** the client signs in with `LOGIN` or `AUTHENTICATE PLAIN`
**Then** the credential goes through `auth::authenticate` with the `Imap` protocol and the transport proof, and failures return the same tagged `NO` whatever the cause; a server that cannot tell answers `NO [UNAVAILABLE]`, which is no failure
**And** `ID` stores the client identification on the session for later ops and logs, `ENABLE` records the enabled extensions, and `NAMESPACE` answers the personal namespace only

**Given** literals and command lines
**When** a client sends them
**Then** sizes beyond the `types::limits` values are refused cleanly, and the IMAP command parser has a fuzz target run as a PR smoke test and longer nightly (NFR-17)

**Given** the NFR-9 defaults (per-address and global connection caps, 20 sessions per account, a 30-minute idle timeout)
**When** a client exceeds a cap or idles past the timeout
**Then** it receives `BYE` and is disconnected, and each limit hit is counted in a metric; past a connection cap, port 993 closes without a handshake, so without a word

**Given** a panic while one IMAP command runs
**When** it occurs
**Then** only that session ends, other sessions continue, and the failure counter increments (NFR-14)

**Given** the server is stopping
**When** IMAP sessions are open
**Then** each receives `BYE` after its in-flight command reaches its durable commit within the drain deadline

### Story 3.6: Browse Mailboxes and read messages in Thunderbird

As a User,
I want my client to list my Mailboxes with their roles and fetch my messages,
So that I read the mail the server received in Thunderbird, K-9 Mail and the Gmail app.

**Covers:** FR-53 (LIST-EXTENDED, LIST-STATUS, SPECIAL-USE, QUOTA reporting, UIDVALIDITY stability, LIST patterns without backtracking, Gmail app folder mapping), FR-55, FR-60, AD-3, AD-7, NFR-9, CR-2, CR-3

**Acceptance Criteria:**

**Given** a signed-in session
**When** the client sends `LIST "" "*"` with and without the `LIST-EXTENDED` and `RETURN (SPECIAL-USE STATUS (...))` options
**Then** the account's Mailboxes are listed with `\Junk`, `\Sent`, `\Drafts`, `\Trash` and `\Archive` on the role Mailboxes and the status items for each Mailbox (FR-55)
**And** no `\All` Mailbox is listed (PRD §13 Q4)

**Given** a pathological pattern such as `*%*%*%*%*%*%*%*%a`
**When** it is matched against a large Mailbox list
**Then** matching uses no backtracking and the command finishes within its complexity budget, or fails cleanly with a tagged `NO` when over budget

**Given** a Mailbox
**When** the client sends `SELECT` or `EXAMINE`, then `FETCH` or `UID FETCH` for `FLAGS`, `INTERNALDATE`, `RFC822.SIZE`, `ENVELOPE`, `BODYSTRUCTURE`, `BODY[...]` with partial ranges and `BINARY[...]`
**Then** the answers follow RFC 3501 and RFC 9051, body parts are decrypted from the sealed blob as streamed chunks, and `BODYSTRUCTURE` comes from `mime` under its traversal limits

**Given** keywords on messages
**When** the client reads `FLAGS` and `PERMANENTFLAGS`
**Then** keywords use the RFC 9979 registered names (for example `$muted`, `$canunsubscribe`, `$unsubscribed`, `$new`, `$memo`), and Mailboxes created by a User under a registered name (`Scheduled`, `Snoozed`, `Memos`) carry the matching registered attribute [ASSUMPTION: registered attributes are applied when such a Mailbox exists, without creating them by default]

**Given** a client managing folders
**When** it sends `CREATE`, `RENAME`, `DELETE`, `SUBSCRIBE` and `UNSUBSCRIBE`
**Then** the Mailbox ops commit through `store`, a new Mailbox gets a fresh UIDVALIDITY, a renamed Mailbox keeps its UIDVALIDITY and UIDs, and deleting a role Mailbox is refused [ASSUMPTION: role Mailboxes cannot be deleted over IMAP]

**Given** an account with a quota set in story 2.5
**When** the client sends `GETQUOTAROOT INBOX` and `GETQUOTA`
**Then** the `STORAGE` resource reports usage from the quota counters and the account's limit, and `SETQUOTA` from a User is refused (enforcement is epic 12); an account without a limit has no quota root, since RFC 9208 has no form for a root without a resource

**Given** a Mailbox with messages
**When** `serve` restarts
**Then** every Mailbox keeps the same UIDVALIDITY and every message the same UID (FR-53)

**Given** the e2e Docker harness
**When** a peer MTA sends a message to port 25 and a scripted IMAP client signs in with an App password
**Then** the client fetches the message with bytes identical to those stored, which is the week 8 checkpoint (nightly tier)
**And** once the project is public (owner, 2026-12-23: the checks with real clients wait for it), the release-tier CR-2 check records that Thunderbird desktop, Thunderbird for Android (K-9 Mail) and the Gmail app on Android (set up manually as a personal IMAP account with an App password) show the message, and that the Gmail app maps Sent, Drafts, Trash and Junk to its folders with a folder list that stays stable across syncs

**Given** an account idle for 5 minutes
**When** its last session ends
**Then** its account handle closes, and the next session reopens it lazily (AD-3)

### Story 3.7: Flag, copy, move and delete messages across Mailboxes

As a User,
I want to flag, copy, move, append and delete messages, with copies sharing one message,
So that my folders behave the same in every client and later work as labels.

**Covers:** FR-54 (all bullets), FR-53 (MOVE, UIDPLUS), FR-55, AD-5, AD-7 (superseded-draft and Import exceptions), AD-8, AD-20 (ops carry `origin` and client identification for the epic 4 learner), CR-3

**Acceptance Criteria:**

**Given** a selected Mailbox
**When** the client sends `STORE` or `UID STORE` with `+FLAGS`, `-FLAGS`, `FLAGS` and `.SILENT`
**Then** `\Seen`, `\Flagged`, `\Answered`, `\Draft` and keywords change on the message, so every membership shows them, while `\Deleted` changes on that membership only

**Given** a message in Inbox
**When** the client sends `UID COPY` to Archive
**Then** a membership is added in Archive with a new UID and no new blob, and the answer carries `COPYUID` (UIDPLUS)

**Given** a message in Inbox
**When** the client sends `UID MOVE` to Junk
**Then** the membership moves in one op, the answer carries `COPYUID` and the expunge for the source, and the op records `origin = User` and the client identification from `ID` so the epic 4 learner can classify the Junk move (AD-20)

**Given** a message copied to Archive
**When** it is marked `\Deleted` and expunged in Inbox
**Then** the Archive copy survives and is not marked deleted (FR-54 testable)

**Given** a message whose only membership is outside Trash
**When** that membership is expunged with `EXPUNGE` or `UID EXPUNGE`
**Then** the message moves to Trash with a new UID there instead of being destroyed

**Given** a client saving a new version of a draft: it appends the new version to the Drafts-role Mailbox, then marks the old one `\Deleted` and expunges it
**When** the old message carries `\Draft` as the op finds it, its last membership is in the Drafts-role Mailbox, it is the only draft the op removes, and the expunge comes within 60 seconds of the append of the new version, measured by op `at` and resolved in the writer's `prepare` step
**And** the new version is the latest draft saved there, has replaced no other, and has the same Message-ID, or the same `In-Reply-To` and base subject
**Then** it is destroyed rather than moved to Trash, its size leaves the quota counters, and Trash gains nothing, as JMAP does for a superseded draft in story 17.6 (AD-7 superseded-draft rule, owner decision)
**And** the same expunge more than 60 seconds after the last save of a draft in Drafts moves the message to Trash like any other message
**And** a draft the User deletes (the client moves it to Trash with `MOVE`, or `COPY` then `EXPUNGE`) goes to Trash like any other message
**And** an integration test with the manual `Clock` replays a Thunderbird draft autosave sequence ten times and finds one draft in Drafts and nothing added to Trash, then expunges the remaining draft 61 seconds after the last save and finds it in Trash `[ASSUMPTION: within the window an IMAP expunge cannot tell a draft save from a client set to delete without Trash; both destroy the old draft]`

**Given** a removal op with origin `Import` (the `migrate` delta of story 6.2 mirroring a message gone from the source)
**When** it removes the last membership of a message, in or outside Trash
**Then** the message is destroyed, never moved to Trash, on every protocol view (AD-7 Import exception), and IMAP sessions see the expunge like any other

**Given** a message whose only membership is in Trash
**When** it is expunged
**Then** the message is destroyed, its size leaves the quota counters, and its blob is collected after the 24-hour grace unless another message references it (AD-8)

**Given** a client saving a draft or a sent copy
**When** it sends `APPEND` with flags, keywords, an internal date and a literal
**Then** the message is stored by a `store` op (not `delivery::deliver`, AD-28) with the AD-8 write order, the answer carries `APPENDUID`, and a message above `smtp.inbound.max_message_size` is refused

**Given** two sessions on the same Mailbox
**When** one changes flags or expunges
**Then** the other sees the changes as untagged responses on its next command, and expunges are reported only where RFC 9051 allows

**Given** the Dovecot imaptest suite in the nightly tier
**When** it runs the scripts for COPY, MOVE, UIDPLUS, STORE, EXPUNGE and APPEND
**Then** they pass, and every place where imaptest assumes independent copies is listed with its reason in the test configuration (FR-54, CR-3)
**And** the nightly forced-kill loop (NFR-11) runs moves, expunges and message destructions beside deliveries, so deletes in the mail tables, and in the full-text index once story 3.9 adds it, are covered across kills (from story 1.5)

### Story 3.8: Stay in sync with IDLE, CONDSTORE and QRESYNC

As a User,
I want new mail and changes made on another device to appear quickly, and my clients to resynchronize without downloading everything again,
So that my phone and my desktop always show the same state at low cost.

**Covers:** FR-53 (IDLE, CONDSTORE, QRESYNC, 30-day change retention, new mail within 1 minute in the Gmail app), FR-73 (no full resync after import, IMAP side), AD-3, AD-6 (`import_modseq`), AD-11, NFR-1, NFR-6, CR-2, CR-3

**Acceptance Criteria:**

**Given** the account registry
**When** an `account.db` batch commits
**Then** the account's event channel publishes the new `seq` after the commit, and the channel entry outlives the writer handle while a subscriber exists (AD-11)

**Given** a session in `IDLE`
**When** a message is delivered or another session changes flags
**Then** the session re-reads the store by `seq` and sends `EXISTS`, `FETCH` or `EXPUNGE` (or `VANISHED`) within seconds, keeping only a read connection while idle (AD-3)
**And** a receiver that lags or sees its channel close resubscribes and resyncs from `changelog` without missing a change

**Given** `ENABLE CONDSTORE` or a `CONDSTORE` parameter
**When** the client fetches with `CHANGEDSINCE` or stores with `UNCHANGEDSINCE`
**Then** each membership's MODSEQ comes from the account `seq`, `HIGHESTMODSEQ` is monotonic per Mailbox, and a conditional store on a message changed since the given MODSEQ fails with `MODIFIED`

**Given** `ENABLE QRESYNC`
**When** the client selects with `QRESYNC (uidvalidity modseq known-uids)`
**Then** the server returns the changed messages and `VANISHED (EARLIER)` for removed UIDs, reading `changelog` and the vanished records

**Given** change and deletion records older than 30 days
**When** the retention job runs
**Then** an op with an explicit cutoff prunes them and raises the Mailbox's `vanished_floor`, and a QRESYNC from a MODSEQ below the floor is answered `VANISHED (EARLIER)` for every UID below `UIDNEXT` that has no membership, which is right without the records and spares the client a full resynchronization (AD-6)

**Given** each Mailbox stores `import_modseq`, 0 for a native Mailbox and set by the `migrate` import op of story 6.2 for an imported one, and an imported Mailbox starts with `vanished_floor` 0
**When** a client sends `SELECT ... (QRESYNC (uidvalidity modseq ...))` or `FETCH ... (CHANGEDSINCE modseq VANISHED)` with a modseq below `import_modseq`
**Then** the server answers with the changed messages and `VANISHED (EARLIER)` for every UID below `UIDNEXT` that has no membership, so a client that cached state from Dovecot drops the messages deleted at the source without a full resynchronization (AD-6, FR-73)
**And** a `CONDSTORE` client whose cached `HIGHESTMODSEQ` came from Dovecot sees a higher `HIGHESTMODSEQ` on its first `SELECT`, since the import pass raised the account `seq` above the source value (story 6.2), and `CHANGEDSINCE` its cached value returns the flags of every membership the import wrote, never the bodies
**And** a native Mailbox (`import_modseq` 0) takes this path only below its `vanished_floor`
**And** an integration test sets `import_modseq` on a test Mailbox through a store test op, removes some UIDs, and checks the `VANISHED` set from a modseq below and above `import_modseq`

**Given** a 50,000-message account in the nightly latency gate
**When** an incremental resynchronization runs
**Then** its server-side 99th percentile is under 50 ms (NFR-6)

**Given** the reference load of 50 accounts and 150 open IDLE sessions
**When** the nightly memory gate runs
**Then** anonymous resident memory stays under 256 MB (NFR-1)

**Given** the Gmail app on Android with push on
**When** a message arrives
**Then** the release-tier CR-2 check records it visible in the app within 1 minute

**Given** the Dovecot imaptest suite in the nightly tier
**When** it runs the IDLE, CONDSTORE and QRESYNC scripts
**Then** they pass (CR-3)
**And** the nightly memory gate measures with the method of `scripts/rssanon.sh` (anonymous resident memory of the whole process tree, failing past `RSSANON_LIMIT_KIB`) and its `gate-selftest.sh`, moved out of `spikes/` and run against the real binary (from story 1.6)

### Story 3.9: Search mail through the full-text index

As a User,
I want my client's search to find messages by subject, people, body text and attachment names regardless of case and accents,
So that I find any message quickly from any IMAP client.

**Covers:** FR-62 (IMAP part; the Webmail is MVP-B), FR-53 (IMAP4rev2, SEARCH through the index, ESEARCH, SEARCHRES, complexity budgets), FR-60 (index encrypted), AD-17 (derived rows), AD-21, AD-28, NFR-6, NFR-17

**Acceptance Criteria:**

**Given** the `search` crate
**When** a message is delivered or appended
**Then** `search` computes its index rows from the parsed message before submission (subject, sender and recipient names and addresses, body text, attachment names), and the writer stores them in the same transaction as the message, so the message is searchable as soon as it is committed
**And** `delivery::deliver` gains its index step in the slot story 2.9 named, and the IMAP `APPEND` path of story 3.7 computes rows the same way

**Given** body text beyond 1 MB in one message
**When** it is indexed
**Then** only the first 1 MB is indexed, and the limit is stated in the operator documentation (FR-62)

**Given** messages delivered before this story landed
**When** the index builder version is new
**Then** the derived rows are rebuilt in the background, never as ops, and the replay property test excludes them (AD-17)

**Given** messages containing `Réunion`, `REUNION` and `réunion`
**When** the client searches `SUBJECT reunion` or `TEXT réunion` with `CHARSET UTF-8`
**Then** all three match, because matching is insensitive to case and diacritics

**Given** the `query` crate created by this story
**When** an IMAP `SEARCH` or `UID SEARCH` arrives
**Then** its keys (flags, dates, sizes, UID and sequence sets, `FROM`, `TO`, `CC`, `BCC`, `SUBJECT`, `BODY`, `TEXT`, `HEADER`, `OR`, `NOT`) map to the `query` AST, and `search` alone turns the AST into SQL and FTS5
**And** `query` is pure (no I/O, no clock) and has a fuzz target run as a PR smoke test

**Given** `ESEARCH`
**When** the client sends `SEARCH RETURN (MIN MAX COUNT ALL)`
**Then** the answer is an `ESEARCH` response with those items

**Given** `SEARCHRES` (RFC 5182)
**When** the client sends `SEARCH RETURN (SAVE)`, then names `$` in a sequence set
**Then** the saved result is used, and `IMAP4rev2` joins the capabilities now that all it promises is served

**Given** a search whose cost exceeds its complexity budget
**When** it runs
**Then** it stops and fails cleanly with a tagged `NO [LIMIT]`, and other sessions are not slowed

**Given** a 50,000-message account in the nightly latency gate
**When** full-text `SEARCH` runs
**Then** its server-side 99th percentile is under 200 ms with the account in use and under 500 ms on first access after an hour idle (NFR-6)

**Given** the encrypted `account.db`
**When** the test scans the database and WAL files for a distinctive word from an indexed body
**Then** the word is not found in plaintext (FR-60)
**And** the latency gate runs on the target host with a cold OS page cache and concurrent readers, and shows that the 512 KiB SQLite page cache per connection (`types::limits::SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION`) holds the NFR-6 targets, since spike S4 measured one connection on a warm OS cache (from story 1.6)
**And** the store's schema scope, which refuses `CREATE VIRTUAL TABLE` today, admits the `search` family's FTS5 table, and that table is registered once in the lifecycle registry with its shadow tables covered by the registration (from story 1.13)
**And** a background rebuild of index rows that cannot open a blob because collection deleted it (a later op removed the last row naming it and the grace passed) treats the message as gone, never as an error to retry (from story 1.15)
**And** the nightly forced-kill loop runs index writes, index deletes and the background rebuild of index rows from parsed blobs, with no acknowledged write lost and every database passing its integrity check after each kill (from story 1.5)

### Story 3.10: Sort and thread messages, and pass the IMAP conformance gate

As a User,
I want my client to sort and thread my messages on the server,
So that large Mailboxes stay fast to browse and conversations look the same in every client.

**Covers:** FR-53 (SORT, THREAD, complexity budgets, Dovecot imaptest for the supported extensions), AD-7 (stored threads), AD-21, CR-2, CR-3

**Acceptance Criteria:**

**Given** a selected Mailbox
**When** the client sends `SORT` or `UID SORT` with `ARRIVAL`, `CC`, `DATE`, `FROM`, `SIZE`, `SUBJECT`, `TO` and `REVERSE`, combined with search keys
**Then** the result follows RFC 5256, the search part goes through the `query` AST, and the command runs under its complexity budget, failing with `NO [LIMIT]` when over it

**Given** messages whose threads were assigned at delivery
**When** the client sends `THREAD REFERENCES`
**Then** the server returns the stored threads (AD-7) rather than recomputing them, so a thread never changes between two calls without a new message [ASSUMPTION: `THREAD=REFERENCES` is the advertised algorithm]

**Given** the capability list
**When** a client reads it
**Then** every FR-53 extension is advertised: `IDLE`, `CONDSTORE`, `QRESYNC`, `MOVE`, `UIDPLUS`, `SPECIAL-USE`, `LIST-EXTENDED`, `LIST-STATUS`, `ESEARCH`, `LITERAL+`, `NAMESPACE`, `ID`, `ENABLE`, `QUOTA`, `SORT` and `THREAD`

**Given** the Dovecot imaptest suite in the nightly tier
**When** it runs for every supported extension
**Then** it passes, with the FR-54 divergences listed with their reasons in the test configuration, and a failure blocks the nightly result (CR-3)

**Given** the release-tier CR-2 client matrix
**When** Thunderbird desktop, Thunderbird for Android (K-9 Mail) and the Gmail app on Android are run against the server
**Then** each reads, flags, moves to Junk and back, deletes and searches without a full resynchronization between sessions, and the results are recorded with the release
**And** nobody has to use a client for a week: the owner withdrew that part of the S5 exit rule (2026-12-23), so this story rests on imaptest and scripted clients, and the CR-2 runs of this epic wait for the release tier, at the public release at the latest (story 16.11)

### Story 3.11: Refuse common and breached passwords from an embedded list

As a User or an Administrator,
I want every password I choose checked against breached passwords and against words tied to my account, with no composition rules and no forced changes,
So that the passwords people choose resist guessing and credential stuffing without pushing them to predictable patterns.

**Covers:** FR-17 (password rules after NIST SP 800-63B rev 4, the same for Administrator passwords, breached-password list derived from Have I Been Pwned, context-specific words, exact match, no outside contact), NFR-1, NFR-7, NFR-8, NFR-22, NFR-31, NFR-32, AD-24 (Embedded data), conventions (Memory budget)
**Prerequisites:** story 3.1 (new-password check), the story 1.2 PR-tier check for embedded data sets (AD-24); this story is outside the week 8 checkpoint criterion (epic 3)

**Acceptance Criteria:**

**Given** the maintainer-run vendoring script in the repository
**When** a maintainer refreshes the list
**Then** the script, which is not part of the normal build, downloads the Have I Been Pwned Pwned Passwords SHA-1 corpus once, keeps the 1,000,000 most prevalent hashes, truncates each SHA-1 to its first 64 bits, sorts the prefixes and writes them as the vendored data file of fixed-width 8-byte entries (AD-24 Embedded data)
**And** it records the corpus version it pinned and the SHA-256 digest of the vendored file next to it, and refuses to write a file above the bounds below
**And** no plaintext password, breach file or other source (RockYou, SecLists) is downloaded, vendored or distributed
**And** refreshing the list is an item of the release checklist `[ASSUMPTION: once per minor release]`
**And** the script header states once the known limit: the list mostly holds short passwords the 15-character rule already refuses, so its effective coverage of long passwords is limited, as with any breach-derived source

**Given** the build
**When** the binary embeds the list
**Then** it uses only the vendored file, so no build step reaches the network; a build with the network disabled produces the same embedded data, and a CI check fails when the vendored file's digest differs from the recorded one
**And** the list is recorded with its provenance (Have I Been Pwned Pwned Passwords), pinned corpus version, digest and a statement that the source sets no licensing or attribution terms, credited anyway, in a `THIRD_PARTY.md` row and as an entry of the CycloneDX SBOM (NFR-31, NFR-32)
**And** a build check fails when the file holds more than 1,000,000 entries, exceeds 8 MB, has a size that is not a multiple of 8 bytes or is not sorted in strictly ascending order, the bounds of its `types::limits` row (AD-24), and the release size check still passes under 80 MB (NFR-8)

**Given** the embedded list at run time
**When** the server starts and when a password is checked
**Then** the sorted prefixes are read in place from the binary's read-only data, never parsed, decompressed or copied to the heap at startup, so they add no anonymous memory and no startup time (NFR-1, NFR-7)
**And** its row in the `types::limits` budget table (embedded data sets, conventions Memory budget) states zero heap bytes at rest and a bounded heap use per lookup `[ASSUMPTION: under 64 KB per lookup]`
**And** the NFR-1 idle memory and NFR-7 startup gates of the nightly tier still pass with the list embedded

**Given** the new-password check of story 3.1
**When** a password is chosen or changed through any path (Activation link, password change, the first Administrator at setup, Administrator activation)
**Then** it is normalized to NFKC (story 3.1), then accepted from 15 to 128 characters, each Unicode code point of the normalized form counted as one character, with spaces and any Unicode character allowed, and no rule on character classes
**And** the SHA-1 of the normalized form is computed, and its 64-bit prefix is looked up by binary search in the embedded list; a match refuses the password with a catalog reason code that the interfaces render as a rule not met, and the check never logs the password or its hash
**And** the lookup is an exact match on the prefix only, with no fuzzy, substring, case-folded or edit-distance matching and no probabilistic structure such as a Bloom filter; the 64-bit truncation makes a false refusal negligible, and a test password one character away from a listed one is accepted
**And** a password that contains or equals the account address, its local part of at least 4 characters, the Hosted domain or the product name, compared case-insensitively after NFKC normalization, is refused with its own catalog reason code (NIST SP 800-63B context-specific words)
**And** the same rules apply to Mailbox account and Administrator account passwords (test per account type)

**Given** the check
**When** it runs in a test with networking disabled
**Then** it succeeds, and no request leaves the process (NFR-22)

**Given** a password stored before it was chosen under these rules, such as an imported Modoboa hash (story 15.26)
**When** its owner signs in
**Then** it is accepted whatever its length, its presence in the list or the words it contains, since the rules apply only when a password is chosen
**And** no setting or code path expires a password after a period of time

## Epic 4: Spam filtering and Shadow mode

Inbound mail is checked (SPF, DKIM, DMARC, ARC), filtered through every layer including image spam, learned from Junk moves and explained; Shadow mode runs on live traffic with a minimal labeling view so the SM-3 measurement window starts. The epic also lands the HTML sanitizer and the Content origin that every later web surface renders message content through. It builds on the `store`, `delivery::deliver`, `directory`, `auth`, `dns`, `tls`, `http`, `config`, `alert` and `audit` crates delivered by slice 1 [ASSUMPTION: `config`, `alert` and `audit` exist from epic 2, which already needs settings, the FR-7 blocklist alert and audited directory changes].

**Estimate:** 3.5 weeks

### Story 4.1: Score every message and decide Inbox, Junk or refusal

As a User,
I want each inbound message scored by additive layers and filed or refused by thresholds, with the reasons kept,
So that junk is kept out without tuning and every decision can be explained and measured.

**Covers:** FR-27 (refusal set, accept and file, rejection log, no backscatter, `NOTIFY=SUCCESS`, the testable bullet for the paths that exist now), FR-30 (thresholds bullet), FR-33 (stored verdict, Administrator view through the CLI), FR-9 (`postmaster` and `abuse` exempt from content refusal), NFR-4, NFR-14, NFR-23 (rejection log), NFR-26 (spam verdicts), AD-2, AD-17, AD-20, AD-28

**Acceptance Criteria:**

**Given** the `spam` crate does not exist yet
**When** this story lands
**Then** `crates/spam` is created as `tabellarius-spam` with exactly its `layers.toml` row (AD-2), and `delivery::deliver` asks it for a per-recipient verdict

**Given** the `spam` crate
**When** a layer evaluates a message
**Then** it emits `Signal { layer, name, score, detail }` values, the verdict is their sum, and each signal is marked server-wide or per-account
**And** the default thresholds are Junk at 6 and refusal at 15 [ASSUMPTION: values from the architecture research], held as audited settings (AD-23)

**Given** `delivery::deliver` building a `DeliverMessage` for a recipient
**When** the per-recipient verdict is computed
**Then** it is computed before the op is built, and the score, the signals that fired and the decision are stored on the message as part of the op payload (AD-20, AD-28)
**And** a decision of Junk adds the membership in the account's Junk-role Mailbox instead of the Inbox

**Given** a message whose server-wide signals alone exceed the refusal threshold
**When** the end of DATA is received
**Then** it is refused with a permanent error, and per-account signals never contribute to a refusal
**And** the only other SMTP-time refusals are the FR-27 set: DMARC `reject` (added by Story 4.2), a high-confidence blocklist listing (Story 4.5), a known-malicious attachment hash or a forbidden attachment type (Story 4.8), each writing to the same rejection log

**Given** a refusal of any kind at SMTP time
**When** it happens
**Then** a rejection log entry is written (time, pseudonymized peer, envelope sender, recipients, reason, signals) in a `spam`-owned journal table of `global.db`, registered in the AD-17 lifecycle registry with a 30-day retention (NFR-23)
**And** the Administrator can search it from the CLI by time range, sender domain, recipient and reason

**Given** a transaction in which `postmaster@` or `abuse@` of a Hosted domain is a recipient
**When** content layers would refuse the message
**Then** it is accepted and scored for those recipients instead (FR-9)
**And** a transaction mixing them with other recipients receives `452 4.5.3` on the later RCPT so each class gets its own transaction and the exemption cannot be borrowed by other recipients [ASSUMPTION]

**Given** a message accepted from an external sender
**When** filing, scoring or any later step happens
**Then** nothing is sent back to that sender; an unauthenticated session's `NOTIFY=SUCCESS` produces no delivery notification
**And** an end-to-end test in the Docker harness sends forged-sender spam through every path that exists at this point (SMTP-time refusal, Junk filing, success notification request) and observes no message to the forged sender; later epics add their paths (Sieve reject, forwarding, vacation, queue deletion) to the same suite [ASSUMPTION]

**Given** the Administrator investigating a filed message
**When** they run the CLI explain command for an account and message
**Then** they see the score, every signal with its layer and detail, and the decision
**And** the lookup is recorded through `audit::record` before the result is shown [ASSUMPTION: verdict details name senders and link domains, so the read is audited]

**Given** a layer that panics or exceeds its time budget on one message
**When** the message is scored
**Then** that layer is recorded as not evaluated, the message is still scored by the other layers, the process keeps running and `tabellarius_spam_layer_failures` is incremented (NFR-14)

**Given** the nightly tier
**When** the inbound pipeline runs with filtering on, DNS answered by a local fixture and a 75 KB median message mix on 2 cores
**Then** it sustains 10 messages per second without queue growth (NFR-4), and verdict counters by decision are exported without per-account labels (NFR-26)

### Story 4.2: Evaluate SPF, DKIM, DMARC and ARC on every inbound message

As a User,
I want every inbound message checked for SPF, DKIM, DMARC and ARC,
So that forged senders are refused or filed to Junk and the results travel with the message.

**Covers:** FR-26 (all bullets), FR-27 (DMARC `reject` refusal), NFR-17 (SPF, DKIM, DMARC, ARC fuzz targets), NFR-18 (inbound downgrade recorded), CR-1, CR-3 (DMARC tree-walk vectors), AD-15, AD-29

**Acceptance Criteria:**

**Given** the one resolver of `dns` (story 2.3) and `mail-auth`, whose constructors build their own
**When** this story lands
**Then** `mail-auth` is the fork `mail-auth-tab`, which takes its lookups from outside, and `dns` gives them, with the cache budget, the replacement of a full resolver and the validation state of story 2.3 kept, and the signed zone of the harness, whose trust anchor no `mail-auth` constructor accepts, still tested

**Given** the `spam` crate of Story 4.1
**When** this story lands
**Then** the authentication layer lives in it, and `smtp` has SPF start at the first accepted recipient, so that nobody makes the server ask the DNS for a message it will not take, and the rest at end of DATA (DKIM, DMARC, ARC)
**And** every DNS query goes through `dns` as fixed by the S6 exit; a `Bogus` or `Unavailable` answer yields `temperror`, never `pass`

**Given** a message on port 25 from a domain publishing SPF, a valid aligned DKIM signature and a DMARC record
**When** it is accepted
**Then** an `Authentication-Results` header with the mail host as authserv-id is prepended, recording the SPF, DKIM, DMARC and ARC results and the inbound TLS version or plaintext (NFR-18)
**And** the same results are kept with the message's verdict record (Story 4.1) so they survive header loss
**And** any incoming `Authentication-Results` header that claims the mail host's authserv-id is removed before the new one is added [ASSUMPTION: RFC 8601 practice, not stated in the PRD]

**Given** the DMARC tree-walk vectors and RFC 9989 test cases, including a non-existent subdomain of a domain that publishes the `np` tag
**When** the nightly tier runs (CR-3)
**Then** every vector yields the expected policy and result
**And** a policy discovered through the tree walk is applied with its `np` value for non-existent subdomains
**And** the vectors of spike S6 run first against the fork, which holds upstream commit `a71e8be17c29` (2026-12-23, not in 0.17.3) that corrects the four divergences the spike found (stalwartlabs/mail-auth issues 81 and 82): when all of them pass, the own DMARC policy layer of the spike's verdict is not built, and `mail-auth` decides (from story 1.18)

**Given** a message that fails DMARC under a `p=reject` policy, with no trusted ARC chain and no `List-Id` exception
**When** the end of DATA is received
**Then** the server answers a permanent `550 5.7.1` refusal before acceptance, and nothing is stored or sent to the sender
**And** when nothing passes and the DNS gives no answer about what would align, the message is deferred with `451 4.7.1` instead, or goes to Junk under `p=quarantine`: whoever forges a sender could otherwise have the policy set aside
**And** a message whose authentication does not end in time is deferred as well, so that a flood of costly messages has no forged one accepted

**Given** a message that fails DMARC `reject` but carries an ARC chain sealed by a host on the trusted-forwarder list whose ARC-Authentication-Results show authentication passed before forwarding
**When** it is evaluated
**Then** it is accepted and scored instead of refused
**And** a message carrying a `List-Id` header and a valid DKIM signature from the domain of that `List-Id` goes to Junk instead of being refused, and is scored only when that domain is on the trusted-forwarder list: anybody can sign for a list of their own
**And** an ARC chain sealed by a host not on the list is ignored and recorded as ignored

**Given** the trusted-forwarder list
**When** the Operator inspects or changes it through the CLI
**Then** it shows the entries held in a registered setting (AD-23), of which none is shipped, and every change is an audited setting change

**Given** a message that fails DMARC under a `p=quarantine` policy
**When** it is accepted
**Then** its decision is Junk regardless of its score, filed through Story 4.1's Junk filing

**Given** mail relayed by a Trusted relay (FR-24, epic 2)
**When** SPF and DMARC are evaluated
**Then** they use the original client address and HELO the relay passed on, never the relay's own address

**Given** the first layer of the released server
**When** this story lands
**Then** the Docker harness has a refusal of the filter and a filing to Junk for a forged sender, who gets no message, and the throughput tier runs this layer against a local DNS fixture (from story 4.1, whose server has no layer)

**Given** the SPF, DKIM, DMARC and ARC parsers
**When** the PR tier runs
**Then** each has a fuzz target in `fuzz/` with a smoke run, and the limits it enforces (SPF DNS-lookup cap of RFC 7208, DKIM signatures evaluated per message, header sizes) come from `types::limits`

### Story 4.3: Keep Known correspondents and protect their mail

As a User,
I want the people I write to and keep in my contacts recognized,
So that their authenticated mail is never refused and never lands in Junk.

**Covers:** FR-32 (both bullets: sources and exclusions; the Junk-move demotion is wired in Story 4.12), FR-27 (Known correspondent bullet), AD-4, AD-5, AD-17, AD-28

**Acceptance Criteria:**

**Given** the `pim` crate does not exist yet
**When** this story lands
**Then** `crates/pim` is created with its AD-2 row, an op family registered in `types`, and one `pim`-owned op-logged table group in `account.db` holding a system Collected recipients address book [ASSUMPTION: the smallest piece of epic 10's storage; epic 10 extends it rather than creating it]
**And** the replay property test covers the new family

**Given** a caller recording composed recipients with a `delivery` origin
**When** the origin is a submission by the User
**Then** the addresses are added to the Collected recipients book
**And** for automatic replies, redirects, delivery reports and vacation replies nothing is added, decided by one pure function tested against every origin; the submission call sites arrive with `delivery::submit` (epic 5) and User submission (epic 8)

**Given** a sender address
**When** `spam` asks whether it is a Known correspondent of an account
**Then** `pim` answers from every address book the account holds (only Collected recipients until epic 6 imports contacts), and `spam` keeps no copy of its own (AD-28)

**Given** a message from a Known correspondent that passes aligned SPF or DKIM authentication
**When** it is scored
**Then** it is never refused and its decision is capped below Junk, unless a hard signal fires: DMARC `reject` failure, high-confidence blocklist listing, known-malicious attachment hash or forbidden attachment type
**And** the verdict records that the sender was a Known correspondent at delivery (used by the Spam metric)

**Given** a message from a Known correspondent address that fails alignment
**When** it is scored
**Then** the Known correspondent protection does not apply

**Given** the new table
**When** the lifecycle registry CI test runs
**Then** it is registered with its personal-data category, retention (until the User deletes the entry or the account) and deletion hook

### Story 4.4: Enable only reputation services whose terms allow the deployment

As an Operator,
I want the blocklists, hash lists and shared fuzzy-hash services chosen by their terms for my Install type, with what each discloses,
So that filtering works at install time without breaking any service's terms or leaking content.

**Covers:** FR-36 (all bullets; the Admin console screen is part of FR-68 in epic 11), FR-7 (undocumented answers are `Unavailable`), FR-27 (high-confidence classification documented per list), NFR-22, AD-14, AD-23, AD-29, AD-32

**Acceptance Criteria:**

**Given** the egress registry in `types` (AD-14)
**When** this story lands
**Then** it declares one catalog entry per DNS blocklist, hash list and shared fuzzy-hash service, with the query form, what each query discloses, its terms (summary and reference), the Install types and uses the terms allow, its documented listing codes, its test entries and, for blocklists, its confidence class (high or low) with the reason

**Given** a server whose Install type is Personal or Organization
**When** no reputation setting was changed
**Then** exactly the catalog entries whose terms allow that Install type are enabled
**And** the Install type is read from a registered setting whose default is Personal until guided setup (epic 7) sets it [ASSUMPTION: the setting is registered here if no earlier story did]

**Given** an Administrator with a key for a commercial tier of a listed service
**When** they supply it through the CLI
**Then** the key is stored as an encrypted setting value, never logged or echoed, the change is audited, and that service switches to its commercial query form

**Given** the Operator
**When** they list reputation services from the CLI
**Then** each enabled service is shown with what each query discloses and its terms, and the documentation states the Operator remains responsible for the final choice (FR-36 note)

**Given** an enabled blocklist
**When** its self-test runs at startup or on demand from the CLI
**Then** its documented listed entry must answer listed and its clean entry clean; a list that answers otherwise is disabled and an alert is raised through the `AlertSink` (AD-32)
**And** the self-test is one function that epic 7's Preflight calls

**Given** a blocklist that is disabled while it has an open alert
**When** the change applies
**Then** the alert about its codes is cleared, since no later lookup would do it (from story 2.3)

**Given** a blocklist answer outside the list's documented listing codes, for example a "query refused" code
**When** it is read
**Then** it counts as `Unavailable`, never as listed, and raises an alert (FR-7, AD-29)

**Given** a shared hash or fuzzy-hash service
**When** a message is checked against it
**Then** the wire payload contains only the digest, verified by a test that captures the request in a fixture server

### Story 4.5: Score connection and envelope, greylisting only suspicious senders

As a User,
I want connections and envelopes judged on reputation, reverse DNS and blocklists, with greylisting reserved for suspicious senders,
So that bulk spam is stopped early while first-contact codes from well-configured senders arrive at once.

**Covers:** FR-30 (connection reputation and blocklists, envelope checks and greylisting bullet), FR-27 (high-confidence listing refusal), NFR-23, AD-4, AD-16, AD-17

**Acceptance Criteria:**

**Given** a connecting client whose address is on an enabled high-confidence IP blocklist
**When** it reaches RCPT
**Then** it is refused with a permanent error naming the list, and a rejection log entry is written, one for a transaction with all the recipients it was refused: a session may name many, and the log has a budget
**And** a low-confidence listing adds a score instead
**And** the list says shortly before that it does not hold the entry no list may hold: one that lists everything refuses nobody
**And** the reply waits 2 seconds at most for the list, not at all once half of the places of port 25 are taken or while the list is silent; a list that answers later refuses at the end of DATA, and one that does not answer refuses nobody
**And** `postmaster` and `abuse` are never refused, and nothing is refused at RCPT behind a Trusted relay, which would have to send the refusal to a sender that may be forged: the end of DATA decides there

**Given** the catalog of story 4.4, where Spamhaus ZEN alone is a high-confidence list
**When** an Organization has no key of Spamhaus
**Then** no list refuses, the others add their score, and the documentation says so (from story 4.4)

**Given** a layer that asks the reputation services
**When** it judges a message
**Then** the address of the client is asked about from RCPT on, and the sender domains, in one call of `spam::reputation::Reputation::ask`, once the author of the message is known: the second call never waits for the first, so both fit the time of one layer
**And** only `Opinion::against` counts against the message: `Noted` is no bad sign, and `Unavailable` and `NotAsked` are neither clean nor bad (from story 4.4)

**Given** the running server
**When** a message is judged
**Then** a test finds each lookup in the metric `reputation_answers`, by service and answer: story 4.4 has no layer that makes one (from story 4.4)

**Given** a client with no reverse DNS, a reverse name that does not resolve back, or a dynamic-address reverse name, or one that talks before the greeting
**When** it is scored
**Then** each condition emits its own connection signal, and the sender-domain blocklists and recipient count emit envelope signals

**Given** a connection already suspicious at the envelope stage (missing or mismatched reverse DNS, dynamic-address name, low-confidence listing, talk before the greeting: no server does the last)
**When** its triplet (sender address, recipient, client) is new, the client being its confirmed reverse name without the first label, or without such a name its network grouped by IPv4 /24 or IPv6 /64: large senders retry from another network, under the same name
**Then** the message is deferred with `451 4.7.1`, and a retry of the same triplet after the minimum delay of 4 minutes is accepted: Postfix first retries after 5, and with as long a wait a second of difference costs a whole round
**And** a client that waited is not asked to wait again, for any sender or recipient, until 30 days after its last message: it showed that it retries, and asking again only delays its mail (RFC 6647)
**And** the greylisting decision is taken at end of DATA so DKIM alignment is known [ASSUMPTION]

**Given** a Known correspondent with aligned authentication, or a first-contact sender with valid forward-confirmed reverse DNS and aligned authentication, such as one sending a verification code: every such sender, since nothing tells a code from its text in every language, and spam would write one
**When** it connects
**Then** it is never greylisted, verified by an end-to-end test

**Given** the greylist table
**When** it is created
**Then** it is a `spam`-owned journal table in `global.db`, registered in the AD-17 registry with its retention (30 days for a client that waited, 2 days for a triplet nobody came back for: under a flood nearly all are of these) and pruned by that retention
**And** it has a bounded number of rows, holds keyed hashes in place of addresses, and when it is full, or a network has its share of it, a new message is judged without it: a row that waits never leaves for a new one, or a sender with a long queue would wait for ever

**Given** a Trusted relay or trusted proxy peer
**When** connection signals are computed
**Then** they use the original client address from the one `types` peer type (AD-16), never the relay's address
**And** a message that came through a Trusted relay is never greylisted: the relay retries whoever wrote it, so the wait tells nothing

### Story 4.6: Sanitize message HTML and CSS

As a User,
I want message HTML stripped of anything that can run, track or exfiltrate before any web interface shows it,
So that opening hostile mail in a browser is safe.

**Covers:** FR-67 (sanitizer and single URL-rewriting bullets), NFR-17 (HTML and CSS fuzz targets), AD-2, AD-15, AD-16

**Acceptance Criteria:**

**Given** message HTML passed to the `mime` sanitizer (built on `html5ever`, with a filter of our own: owner decision of 2026-12-24)
**When** it is sanitized
**Then** scripts, event-handler attributes, SVG, MathML, forms and form controls, `<base>` and `<meta http-equiv>` are removed, attributes are allow-listed per tag, URL schemes are allow-listed, and links carry `rel="noopener noreferrer"`

**Given** CSS in `style` attributes and `<style>` blocks
**When** it is sanitized
**Then** only properties on the allow list survive, `:has()`, attribute selectors on form-like elements, `position: fixed`, `@import` and `@font-face` are removed, and selectors are scoped to the message container
**And** the CSS tokenizer is written in `mime` without a new dependency [ASSUMPTION] and is reused by Story 4.7 for hidden-text detection

**Given** any URL-bearing construct (`src`, `href`, `srcset`, `background`, `url()`, `image-set()`, `cross-fade()` and the like)
**When** the sanitizer meets it
**Then** it goes through one rewriting trait supplied by the caller (AD-16), with no second code path, or is removed: `srcset`, `image-set()`, `cross-fade()` and the other rare constructs are never written (owner decision of 2026-12-24), and an image that has only a `srcset` is counted among those that are not shown; a test fails if any construct in the corpus reaches the output without passing through it
**And** the MVP-A rewriter blocks every remote resource

**Given** a corpus of known webmail XSS and CSS-exfiltration payloads
**When** the unit tier runs
**Then** no sanitized output contains a script-capable construct or a URL the rewriter did not produce (the browser-level check is in Story 4.14)

**Given** HTML and CSS input
**When** the PR tier runs
**Then** the HTML and CSS parsers have fuzz targets with a smoke run, the crate stays pure (no I/O, clock or randomness) and input size and nesting are capped from `types::limits`

### Story 4.7: Score message content: links, hidden text, image-heavy and bulk mail

As a User,
I want the content of each message judged on its links, hidden text, image-to-text shape and missing unsubscribe header,
So that the image-heavy junk I receive daily is caught without decoding images in the server process.

**Covers:** FR-30 (content layer: links, hidden text, image-heavy mail, bulk mail without unsubscribe; image-heavy bullet), NFR-17, AD-15, AD-19

**Acceptance Criteria:**

**Given** a message with links in text and HTML
**When** the content layer runs
**Then** link domains are checked against the enabled domain blocklists (Story 4.4), a link whose visible text names a different domain than its target emits a signal, and known redirector patterns are unwrapped by parsing only, never by fetching, up to a cap from `types::limits` [ASSUMPTION: no network access to unwrap redirectors]

**Given** the names of the hosts the links lead to
**When** the domain blocklists are asked
**Then** the layer gives the names as they are, those that say the most first, to one call of `Reputation::ask`, which knows the form each service holds a domain in, asks once about each and leaves out the domains of this server
**And** the domain of the sender and that of the author are asked about by the layer `connection` already: this layer leaves both out, or one listing would count twice (from story 4.5)
**And** a message with more domains than are asked about (`left_out`) emits a signal of its own, since its author chose their number (from story 4.4)
**And** the lists are asked about names alone: a link to an IP address has a signal of its own, since a list of domains holds none (from story 4.7)

**Given** HTML with text hidden by a font size, a colour close to its background, `display:none` or another way Story 4.6 works out
**When** the content layer runs
**Then** a hidden-text signal fires with a strong score on its own, computed with the Story 4.6 CSS tokenizer, unless the text is one that honest mail hides: a short start before any text that shows, a few words, or what the page also shows (from story 4.7: nearly every newsletter has `display:none`, for its preheader and for its version for phones, and a colour one step off is as hidden as the same one)

**Given** a message with a large image share, a single large image, remote-only images and little text, and no `List-Unsubscribe` header
**When** the content layer runs
**Then** image-count, image-bytes-to-text and remote-only signals fire from MIME structure, headers and image magic bytes only; no image is decoded in the main process (AD-19)
**And** a picture written into the HTML as a `data:` address counts as an image of the message, and is told to the later layers as such: Story 4.9 hashes the parts of a message alone, and says nothing of these
**And** they fire whether the header is there or not, and its absence adds points of its own (from story 4.7: the header says nothing of the shape, and anybody can write one)
**And** a bulk-shaped message (bulk headers or sending-platform markers) without `List-Unsubscribe` emits the bulk-without-unsubscribe signal

**Given** the image header and magic-byte readers
**When** the PR tier runs
**Then** they have a fuzz target, which comes with the reader of image headers of Stories 4.9 and 4.14 (from story 4.7: this layer reads no image header itself), and MIME traversal keeps the 32-level and 1,000-part limits with the cyclic `message/rfc822` regression test passing (NFR-17)

**Given** a synthetic corpus of image-heavy spam and of legitimate newsletters in the repository, and a script the owner runs on an export of their own mail, kept outside of it, that prints shares only (from story 4.7: a decision of the owner, since no redaction makes real mail safe to publish)
**When** the nightly tier runs, and the owner runs the script
**Then** the share of image-heavy spam scored at or above the Junk threshold and the share of newsletters below it are reported, as the baseline SM-3 starts from

### Story 4.8: Enforce the dangerous-attachment policy and hash lists

As a User,
I want executables and other dangerous attachments refused or flagged, known-bad files refused, and near-duplicate spam recognized by fuzzy hashes,
So that the malware the policy and the lists recognize never reaches my Mailbox, even without signature scanning.

**Covers:** FR-30 (dangerous attachments, fuzzy content hashes, malware bullet, fuzzy-hash bullet), FR-27 (malicious hash and forbidden type refusal), FR-36 (digest only), NFR-17, NFR-22

**Acceptance Criteria:**

**Given** the dangerous-attachment policy documented as a table
**When** a message carries an executable or a macro-enabled office document (by magic bytes and by every name the headers give it, and by its declared type when it has no name)
**Then** it is a forbidden type and is refused at SMTP time with a permanent error naming the policy, and a rejection log entry is written
**And** the declared type of a file that has a name only adds a small score when the two disagree, since mail clients open a file by its name and many senders declare a wrong type (from story 4.8)
**And** HTML attachments and password-protected archives emit strong signals instead of a refusal; the policy table of story 4.8 has the split

**Given** the settings `spam.programs` and `spam.macros` of the Operator
**When** one of them is changed from `refuse`, the default, to `score`
**Then** what it covers scores enough for Junk instead of being refused, live and audited: accountants exchange documents with macros, and a refusal without a way out would cost them mail (from story 4.8)

**Given** an archive attachment
**When** the policy checks it
**Then** only the archive directory is read (entry names and encryption flags), never decompressed content, by a reader in `mime` with a fuzz target and size caps, in-house and without a new dependency
**And** a program named in it is refused, while scripts and documents with macros named in it score, since developers send each other projects (from story 4.8)
**And** an archive whose directory is not read is scored as unread and never taken for clean: 7z compresses its directory, others are damaged, pass a cap, or may be read in two ways (from story 4.8)

**Given** an attachment whose hash is on an enabled known-bad hash list
**When** the end of DATA is received
**Then** the message is refused at SMTP time and the rejection log records the list

**Given** the catalog of story 4.4, where Spamhaus HBL alone says that a file is malware, with a paid key
**When** another hash service knows a file
**Then** it adds a score and never refuses, and the digest of empty content is never asked about (from story 4.4)
**And** the text to hash is the shown text of `Mail::content`, which is read once for all layers, without what the message hides (from story 4.7)
**And** the digests go to one call of `Reputation::ask`, those of the most dangerous types first, and files past the number that is asked about (`left_out`) are never taken for clean (from story 4.4)
**And** no digest of a picture, a sound, a film, a plain text, a calendar, a contact or a signature leaves the host: malware is not sent as one, and the digest of a personal file tells a service who else has it (from story 4.8)

**Given** a message body
**When** fuzzy hashes are computed
**Then** they are computed locally, compared with local lists, since no shared fuzzy-hash service has terms that fit (story 4.4), and nothing leaves the host: TLSH, through the crate `tlsh2` the owner approved
**And** the local list is filled by the Operator with `tabellarius admin spam texts`, and by moves to Junk from story 4.12 on, since nothing else would fill it (from story 4.8)

**Given** there is no antivirus signature scanning in MVP-A
**When** the documentation describes malware handling
**Then** it states the attachment policy and hash lists are the whole of it

### Story 4.9: Run image perceptual hashing in the sandbox

As an Operator,
I want image decoding confined to a sandboxed child process,
So that image spam is recognized by its pictures without exposing keys or stores to image-decoder bugs.

**Covers:** FR-30 (image-heavy bullet), NFR-1, NFR-14, NFR-16, AD-1, AD-15, AD-19

**Acceptance Criteria:**

**Given** the `sandbox` crate does not exist yet
**When** this story lands
**Then** `crates/sandbox` alone spawns, pools and talks to children through `tabellarius sandbox --role image`: fork and exec of the same binary, a socketpair with length-prefixed frames, and the frame schema owned by `sandbox`
**And** the child sets `NO_NEW_PRIVS`, `RLIMIT_AS` and `RLIMIT_CPU` itself right after exec through `rustix` and installs a `seccompiler` filter without `socket` or `open` after init; no `unsafe` `pre_exec` is used and `#![forbid(unsafe_code)]` holds

**Given** an image attachment or inline image
**When** the `image` role decodes it
**Then** it returns a perceptual hash that `spam` adds to the message's features within the per-message time budget, so a slow decode never delays the SMTP answer past that budget
**And** the decoder crate is chosen in this story with the owner's approval of the new dependency [ASSUMPTION], and runs only in the child

**Given** a decompression bomb, a truncated image and an image that crashes the decoder
**When** each is submitted
**Then** the child hits its limit or dies, the answer is `unknown`, the message is still scored, the main process keeps running and the failure is counted (NFR-14)

**Given** a child that tries to open a file or a socket after init
**When** it does
**Then** seccomp kills it and the parent records `unknown`

**Given** the child pool
**When** the NFR-1 idle memory gate runs in the nightly tier
**Then** the pool's memory is counted against the `sandbox` budget in `types::limits` and the whole stays under 256 MB

### Story 4.10: Flag first contacts, display-name impersonation and lookalike domains

As a User,
I want mail that pretends to be someone I know, or comes from a lookalike of a domain I trust, flagged,
So that phishing written to look legitimate is caught even when its wording is clean.

**Covers:** FR-30 (relationship layer: first contact, display-name impersonation, lookalike domains), SM-10 (baseline), AD-28

**Acceptance Criteria:**

**Given** a sender address that is not a Known correspondent and has never sent to the account before [ASSUMPTION: "never sent before" is read from the account's stored messages through a `store` read API]
**When** it is scored
**Then** a mild first-contact signal fires, separately for the address and for its domain

**Given** a message whose display name matches a Known correspondent's name or a local User's display name while its address is external
**When** it is scored
**Then** a display-name impersonation signal fires

**Given** a `From` domain or link domain whose UTS #39 skeleton equals that of a Hosted domain or a Known correspondent's domain without being identical, or that mixes scripts outside the Highly Restrictive profile
**When** it is scored
**Then** a lookalike-domain signal fires
**And** the hosts come from `Mail::content` and from the link domains among the facts, past the redirectors the links name; a punycode name has no points before this story (from story 4.7)
**And** the confusables table is generated from the Unicode data files at build time without a new runtime dependency [ASSUMPTION]

**Given** a maintained corpus of rewritten phishing, lookalike-domain and impersonation messages
**When** the nightly tier runs
**Then** the share filed to Junk or flagged is reported, giving SM-10 its first-run baseline

### Story 4.11: Classify with per-account statistics and a server-wide supplement

As a User,
I want a statistical filter trained on my own Junk decisions, supplemented by server-wide statistics while mine are immature,
So that filtering is effective on day one and becomes personal as I correct it.

**Covers:** FR-30 (per-account statistics), FR-31 (200 and 200 supplement bullet), NFR-23, AD-4, AD-17, AD-20, AD-23

**Acceptance Criteria:**

**Given** a message and a recipient account
**When** the statistical layer runs
**Then** it tokenizes the message into OSB tokens and structural tokens (image count, text length, unsubscribe header present, link domains, hidden text, HTML only, perceptual hashes from Story 4.9 [ASSUMPTION: perceptual hashes reach the score as statistical tokens, so image spam the User trains on is recognized when it recurs]) and combines them with Robinson-Fisher into a per-account signal
**And** the words are those of the shown text of `Mail::content`, never the hidden ones, and the structural tokens and link domains are the facts of the content layer: a closed vocabulary, with counts in steps (from story 4.7)

**Given** the token tables
**When** they are created
**Then** they live in `account.db` as `spam`-owned derived tables (AD-4, AD-17), hashed, rebuilt from op-logged per-message training state by a versioned builder, excluded from replay equality and never written as ops
**And** `train` and `untrain` functions update them idempotently; the learner of Story 4.12 is their only caller outside tests

**Given** an account with fewer than 200 spam or fewer than 200 non-spam training examples
**When** it is scored
**Then** server-wide statistics supplement it, for the share of the 200 it lacks; this is on by default for every Install type and the Administrator can turn it off through an audited setting
**And** below 200 of each label the layer has less than a point for spam, whatever it learned, and its full weight from 400 on: no honest message of the corpus, without any proof of its author, reaches Junk by what a small account learned (as built)
**And** past that the points need words that several examples of spam have and a language the account wants mail in, are fewer for a proved author it has wanted mail of, and never come from the sizes of the two labels (as built)
**And** the server-wide statistics are a `spam`-owned derived table in `global.db`, rebuilt from per-account training state (AD-4 row: server-wide spam statistics, derived, owned by `spam`)

**Given** per-account spam statistics
**When** the lifecycle registry test runs
**Then** they are registered with retention "while the account exists" (NFR-23) and a deletion hook that removes them with the account

### Story 4.12: Learn from Junk moves made in any client

As a User,
I want moving a message into or out of Junk from any client to train my filter and update sender reputation,
So that the next similar message is filed correctly without any setting.

**Covers:** FR-31 (all bullets except the import bootstrap, which is epic 6), FR-32 (Junk move removes Known correspondent status), NFR-11, NFR-15, NFR-23 (sender reputation), AD-5, AD-11, AD-17, AD-20

**Acceptance Criteria:**

**Given** the `spam` learner
**When** an account's op log moves past its watermark
**Then** the learner reads the new ops behind its watermark (AD-11), trains with `statistics::train` and `untrain`, planning again when `is_outdated` says so (from story 4.11; `train` is given the time, by which old examples leave before later ones of a weaker source), keeps one watermark per store it writes (`account.db` for training state, `global.db` for reputation votes), advances each in the transaction of the last of its effects there, since one op may name a thousand messages and a batch learns from fifty, and doing the ones before it again changes nothing
**And** a forced-kill test between the two stores' commits replays only the missing half (nightly, NFR-11)

**Given** one pure classification function
**When** it is tested against IMAP MOVE, COPY then EXPUNGE, STORE `\Deleted` then EXPUNGE, and the op sequences a JMAP `mailboxIds` patch will produce
**Then** a Junk-role membership added by an op with `origin = User` trains as spam; a message copied or moved out of Junk to a Mailbox that is neither Trash, nor below it, nor Junk, nor one with a name clients give to Junk, trains as not spam, at once; so does one that comes back out of Trash after it was called spam; one that only leaves Junk, by an EXPUNGE or the mark `\Deleted`, while it is elsewhere takes back the spam training and trains nothing: nobody said it was wanted; removal into Trash, destruction and system moves never train

**Given** a message already trained as spam
**When** the User moves it back out of Junk to the Inbox
**Then** its spam training is undone and it is trained as not spam, recorded in per-message training state (op-logged, `spam` family in `account.db`), so repeating either move changes nothing further

**Given** a message the filter put in the Inbox, which the User answered, flagged, filed by hand in a Mailbox of their own, or read and still has after some weeks
**When** the learner looks at it, once it has the age for that
**Then** it is trained as wanted, with the source `Kept`, within a bound for each day, account and author: without it, an account that imported nothing almost never has enough wanted examples (owner, 2026-12-25)
**And** a later move into Junk has the last word, and mail that was sent, appended or imported never counts

**Given** a COPY into Junk
**When** the Junk membership is added
**Then** training happens then, the Inbox membership stays until the client expunges it, and the event is counted once

**Given** delivery, filtering rules, imports or system moves that add or remove Junk memberships
**When** the learner reads them
**Then** they never train (the exceptions are the import bootstrap of epic 6 and obvious spam, below)

**Given** a message the filter filed in Junk with 10 points or more, without those of the statistics and of the votes
**When** it is still in Junk, and nowhere else, 30 days after it was received
**Then** it is trained as spam with a source of its own, `Obvious`, within a share of the examples that leaves room for those of the User: at one missed message a week, the User alone would take years to teach enough spam (owner, 2026-12-25)
**And** it never is when it was answered or flagged, when its author is a Known correspondent, or when its author is proved and the account has a wanted example of them
**And** a later move out of Junk undoes it, and it gives no vote, no text of spam and no row of the Spam metric
**And** whatever purges Junk one day takes only messages the learner has looked at

**Given** a keyword-only `$Junk` or `$NotJunk` change
**When** the learner reads it
**Then** it is recorded with the client identification and does not train (§13 Q5 open)
**And** every training event records the client identification (IMAP `ID`)

**Given** a training event
**When** it is applied
**Then** sender reputation (address, domain) gets a per-account vote row in `global.db` (op-logged, `spam`), by a keyed hash and only when authentication proves the author; there is none on the client network, where a sender would pay for its neighbours; on an Organization install a sender's server-wide reputation changes only when at least 2 accounts agree, on a Personal install one account suffices
**And** votes are pruned after 180 days by an op with an absolute cutoff (NFR-23), and deleting an account removes its votes through the registered deletion hook

**Given** a message with a fuzzy hash of its text in its verdict
**When** a User moves it to Junk, and later back out
**Then** the hash joins the local list of texts, under the same rule as reputation (two accounts on an Organization install, one on a Personal install) and once two messages of two domains have it, and leaves it with the move back: without this only the Operator fills the list (from story 4.8)
**And** what other accounts said of a sender or a text counts within the one bound that all signs of honest mail share with learned words and doubts about the author, so it never takes a message to Junk by adding to them
**And** an entry the Operator added stays whatever Users move (from story 4.8)

**Given** a User who moves mail from a Known correspondent address to Junk
**When** the learner applies it
**Then** that address loses Known correspondent status for that account through a `pim` op (FR-32), only when the verdict says that the message was aligned with its `From` domain: a message that was forged, or that nothing proved, must not cost the real correspondent their status (from story 4.3)

**Given** the replay property test (PR tier)
**When** it runs with the new op variants
**Then** random sequences and corpus replay give identical logical dumps, and a learner lagging past the threshold raises an alert (AD-5)

### Story 4.13: Compute the Spam metric per account and week

As an Administrator,
I want missed spam and false positives counted per Mailbox account and ISO week from Junk moves,
So that the filter's quality is measured rather than guessed.

**Covers:** FR-34 (computation and both bullets; display in the Account portal and Admin console is FR-68 and FR-71 in epic 11), AD-20

**Acceptance Criteria:**

**Given** training events from Story 4.12
**When** a User moves into Junk a message the filter had delivered to the Inbox
**Then** missed spam for that account's ISO week is incremented [ASSUMPTION: ISO weeks counted in UTC]

**Given** a User moving a message out of Junk to a Mailbox that is neither Trash nor Junk
**When** the event is counted
**Then** a false positive is counted, and counted separately as a Known correspondent false positive when the verdict recorded the sender as a Known correspondent at delivery

**Given** spam deleted from the Inbox without a Junk move, or a COPY into Junk followed by an expunge from the Inbox
**When** the metric is computed
**Then** the deletion is not counted and the COPY is counted once

**Given** the Administrator
**When** they query the metric from the CLI for one account or all accounts and a week range
**Then** they get missed spam, false positives and Known correspondent false positives per account and week, through the same admin API handler the console will use

_Readings of story 4.13._ A move out of Junk is a false positive when the filter itself had put the message there; a User who takes back their own move, or takes out what was imported, corrected no verdict. A mistake is a row that goes when the User takes the move back, and not a counter. It counts in the week the message was received in, whenever it was moved: SM-4 speaks of the spam that reaches the Inbox in a week, so a past week can still change. A false positive of a Known correspondent is among the false positives, too.

### Story 4.14: Serve message content from the cookieless Content origin

As a User,
I want message bodies and attachments served only from a separate, cookieless origin through short-lived signed URLs,
So that hostile mail rendered in any web interface can neither run script nor reach my session.

**Covers:** FR-67 (signed URLs, attachments as downloads, XSS corpus, separate registrable domain bullets; the frames inside the console and portal are epic 11), NFR-19 (no remote fetch), AD-9, AD-16, AD-31

**Acceptance Criteria:**

**Given** the `content` crate does not exist yet
**When** this story lands
**Then** `crates/content` implements the `mime` rewriting trait and owns the Content origin routes that `http` mounts for the Content origin host from the host set (AD-16)

**Given** a body, attachment or download of an account or of the Shadow sample
**When** a URL for it is issued
**Then** it is signed with a key derived from the server DEK under an HKDF label from `crypto`, bound to the principal (account or Shadow sample) and the object, and expires after 10 minutes at the most
**And** an expired or altered URL is refused with no content, and so is one in which another principal is named: whoever has a URL reads what it names, since the origin has no cookie to know them by
**And** the Shadow sample is a principal of the format; nothing issues or opens such a URL before stories 4.15 and 4.16

**Given** a request to the Content origin
**When** it is served
**Then** no cookie is set or read, the message frame carries its own CSP (`default-src 'none'`, images only from the Content origin, inline styles only, framing only by the web host; story 4.16 adds the origin of the admin listener) and a sandbox without `allow-scripts`, and it opens in a frame alone

**Given** an attachment
**When** it is requested
**Then** it is served with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and a sandboxing CSP, and is never rendered as active content in an application origin

**Given** the XSS and CSS-exfiltration corpus of Story 4.6
**When** each payload is rendered through the Content origin in Chromium, Firefox and WebKit in the e2e Docker harness
**Then** no script executes and no request or DNS query leaves for any host other than the Content origin and the web host that frames it
**And** the same holds of the cleaned page without the headers, no script executes in the message as it came under the headers, and a script and a request are seen in it without either

**Given** an Operator who wants full site isolation
**When** they set the Content origin to a separate registrable domain
**Then** the host set, certificates and routing follow it, and the documentation describes the default `content.<mail-host>` subdomain and its limits

### Story 4.15: Run Shadow mode on live traffic from a Trusted relay

As an Operator,
I want the server to classify a copy of my live inbound mail without delivering any of it, and keep an encrypted sample to label,
So that I can prove the filter meets SM-3 before Cutover.

**Covers:** FR-35 (all bullets; labeling and report display in Story 4.16), NFR-9, NFR-23 (Shadow sample retention), AD-4, AD-9, AD-16, AD-17, AD-28

**Acceptance Criteria:**

**Given** a Trusted relay designated as the Shadow source through a registered setting
**When** that relay sends a message to its original recipients, each with the mark of a copy (`user01@example.org.shadow.invalid`)
**Then** recipient resolution and every spam layer run, with one verdict for each account the recipients lead to and one for those that lead to none, and no account op, Sieve action, vacation, Forwarding, learning or outbound message results
**And** an unmarked message of the same relay is delivered as any other, and a marked one from anybody else, or while the mode is off, is refused with `550`
**And** the path of a copy is a function of its own, whose message has no conversion to one that can be delivered, which a `compile_fail` test holds

_Readings of story 4.15._ The mark makes a copy, and not the relay: at the Cutover the same relay brings real mail, and a setting forgotten then would answer `250` for mail nobody gets. The setting names who may bring marked copies. There is no origin `Shadow` of `delivery::deliver`: one `match` would stand between a copy and a Mailbox. The recipients of one account share a verdict, since they share its layers.

**Given** the relay's connection data and headers
**When** the original client address, HELO name and envelope are recovered
**Then** they come from the Trusted relay client data that epic 2 accepts (`XCLIENT` or `XFORWARD`), only from that relay (AD-16)
**And** for each layer, the share of messages for which it could not be evaluated is counted

**Given** a Shadow message that would be refused or greylisted
**When** it is classified
**Then** the server answers `250` once the copy is counted and its sample row, if it has one, is committed, never refuses or defers a copy that was judged, and records the would-be refusal in the verdict
**And** a message that the sample cannot take (full, too long, no room on the disk, a failed write) is counted by cause and answered with `250` too; `451` is only for a copy that was not judged

_Reading of story 4.15._ A copy is worth nothing to its sender, and one that is sent again fills the queue of a live mail server: the documented relay drops a copy that fails at its first try.

**And** its client gets the same points as any other and never has to wait, since it comes through a Trusted relay: that it would have been told to come back is a fact of the verdict, and nothing is written in the greylist (from story 4.5)

**Given** the Shadow sample
**When** a message is classified
**Then** it is stored under `shadow/` with its own DEK (AD-9), as a `spam`-owned journal store registered as excluded from backups, with its verdicts, up to 5,000 messages, 2 GiB, and 10 MiB for one message
**And** once it is full, the sample stays an even draw of all that came, whatever the day: 1,500 places for the messages that would go to Junk or be refused and 3,500 for the rest, either kind using the room the other leaves; every message is classified and counted, and a labeled one never leaves
**And** the Content origin reads a message of the sample for a URL whose principal is the Shadow sample, which it answers with 404 until then (from story 4.14)

_Reading of story 4.15._ The first 5,000 messages may be those of a few days, and SM-3 asks for two weeks: a sample that takes the first ones says nothing of the others.

**Given** the setting is emptied
**When** a copy arrives
**Then** it is refused, and the sample and its labels stay

**Given** Shadow mode is on
**When** the Operator ends it with `tabellarius admin shadow end`, which tells how many labels go and asks to confirm, or 90 days pass after the first copy, 14 days after an alert that says so
**Then** the Shadow DEK is destroyed and `shadow/` is removed, the aggregate report without message content is kept, and the end is audited (NFR-23)
**And** the report, the audit entry and the destruction of the key are one commit; a process killed after it leaves files that no key opens, and the next start removes them

_Reading of story 4.15._ Stopping and destroying are two acts: with one, a setting emptied to repair the relay would destroy weeks of labels. The bound of 90 days is there because the sample holds the mail of people who did not ask for it.

**Given** the documentation
**When** the Operator prepares the relay
**Then** it gives a Postfix configuration that copies live mail with the original envelope (not `always_bcc`), verified in the e2e harness against a Postfix peer
**And** there is one recipe for a filter behind the queue (amavis, as older Modoboa installs it) and one for a milter (rspamd, as newer ones do), each verified against a Postfix with a stand-in for its filter: the copy is taken before the filter drops anything, or the page says what the sample lacks
**And** the page starts with a check that only reads the configuration of the live server and says which recipe is theirs
**And** a server that is down, silent or answers `451` leaves the queue of the live one empty and its mail delivered

_Reading of story 4.15._ What the live server refuses during SMTP never comes: the copy is made from its queue. The page and the report say so, since the spam that is easiest to recognize is then missing from both sides of the measure.

### Story 4.16: Label the Shadow sample in a minimal admin view

As an Operator,
I want a minimal authenticated web view on the admin listener to label the Shadow sample and read the report,
So that the SM-3 window starts at week 16 without waiting for the full Admin console.

**Covers:** FR-35 (labeling proposals, sample view through FR-67, report), FR-33 (Administrator view of the verdict for sample messages), FR-67 (Shadow mode labeling surface), FR-69 (loopback default, every request authenticated), FR-22 (cookie attributes and state-change guard, for this view), NFR-28, SM-3, AD-16, AD-18, AD-24, AD-25, AD-31

This view ships before the bmad-ux contract exists, on purpose: it states behavior only and gets restyled once bmad-ux produces `DESIGN.md` and `EXPERIENCE.md`.

**Acceptance Criteria:**

**Given** no frontend code exists yet
**When** this story lands
**Then** it creates the `frontend/` pnpm workspace with the `ui` and `admin` packages (Svelte 5, Vite, TypeScript), `build.rs` with `SKIP_FRONTEND_BUILD`, embedding by `build.rs`, the per-request CSP nonce, and the npm gates of AD-24 (frozen lockfile, `pnpm audit --prod`, license check, SBOM entries) [ASSUMPTION: no earlier story creates the workspace]

**Given** the Operator on the host
**When** they run the CLI command that opens labeling
**Then** a single-use link valid for a short time is printed; opening it on the admin listener (loopback by default) creates an `auth`-issued session scoped to Shadow labeling, with a `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict` cookie and the FR-22 Administrator timeouts [ASSUMPTION: a CLI-minted link stands in for Administrator sign-in until epic 11]
**And** every request without that session is refused, including from loopback

**Given** a state-changing request to the view
**When** it lacks the custom header or an `Origin` equal to the admin listener
**Then** it is refused by the AD-31 guard layer in `http`, added here and reused by epic 11, and a router test asserts every non-GET route carries it
**And** the guard checks every state-changing request whether or not it carries a session cookie, except a request authenticated by an `Authorization` header and the RFC 8058 one-click unsubscribe POST, and each route of the view declares its authenticator class (the labeling link as a one-time token, the view as a session), which story 11.3 generalizes (AD-31)

**Given** the labeling page
**When** the Operator opens it
**Then** it proposes every message that is caught (one of its verdicts is Junk or a refusal) plus a random share of the rest [ASSUMPTION: 10 percent], both in the order of the draw of the sample, shows each message's score, signals and decision, and renders the message in a sandboxed iframe from the Content origin bound to the Shadow sample principal
**And** opening a sample message is recorded through `audit::record` before it is served [ASSUMPTION]: `content` gets a form that issues a URL for an actor and records it before it gives the URL out, the only form for the sample (from story 4.14)
_Readings of story 4.16._ Score, signals and decision have a route of their own, which refuses until the message has a label: shown before, they are confirmed by a tired reader, and SM-3 measures agreement. Both kinds come in one mixed queue in the order of the draw, or the place in it would tell the decision. One audit entry covers up to 50 messages: 300 entries for one afternoon hide the rest of the log.

**And** the origin of the admin listener is the one of the `frame-ancestors` of the pages of the sample, which the web host has no use for, and the iframe has `sandbox="allow-popups allow-popups-to-escape-sandbox"` and `referrerpolicy="no-referrer"` (from story 4.14)

**Given** a proposed message
**When** the Operator labels it spam or not spam
**Then** the label is stored in the Shadow sample and can be changed until Shadow mode ends, and the message stays in the sample as long as it has one

_Reading of story 4.15._ In the order of the draw, however many messages are labeled, they are an even draw of their kind.

**Given** labeled messages
**When** the Operator opens the report, in the view or from the CLI
**Then** it shows, per ISO week, missed spam, false positives and Known correspondent false positives on the labeled sample, the per-layer not-evaluated shares, and progress against the SM-3 minimum of 300 labeled messages including 50 spam
**And** it gives, beside the missed spam, the share of the messages that reached the Inbox that is labeled, and the view has a quick way to label all of them

_Readings of story 4.15, for SM-3._ A message is missed spam when it is labeled spam and one of its verdicts is the Inbox, and a false positive when it is labeled wanted and one of its verdicts is Junk or a refusal. "At most one missed spam a week" is about all the mail of a week: with one message in ten labeled, six that were missed leave no trace more often than not, so the count means little without the share. The target is met on weeks whose messages in the Inbox are all labeled, or it is told as the estimate it is.
**And** it says that no Known correspondent exists before the import of epic 6 when that is so, since a count of zero then proves nothing (from story 4.3)
**And** the view works in the current and previous major versions of Firefox, Chrome, Edge and Safari (NFR-28), in English
**And** at 320 CSS pixels wide the view reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

## Epic 5: Applications send mail through Sending identities

The owner's tools send through Sending identities with their own credentials and rate limits; mail leaves DKIM-signed over DANE or MTA-STS, bounces are attributed and classified, suppressed addresses are skipped, and the Delivery history is searchable. The epic builds the `queue` crate with `queue.db`, `delivery::submit`, the outbound worker in `smtp` and the `fetch` crate. User submission (FR-38 for Users), outbound abuse control (FR-39) and queue management (FR-43) are epic 8. Administrator actions are CLI commands over the admin socket, through the admin API handlers the console of epic 11 reuses.

**Estimate:** 3 weeks

### Story 5.1: Manage Sending identities and their credentials

As an Administrator,
I want to create, suspend and delete Sending identities with their own credentials, allowed senders, source allowlist, type and limits,
So that each application sends under its own identity without owning a Mailbox.

**Covers:** FR-47 (all bullets), FR-48 (limits as identity attributes and their defaults), NFR-15, AD-4, AD-5, AD-12, AD-17, AD-18

**Acceptance Criteria:**

**Given** the `identity` crate does not exist yet
**When** this story lands
**Then** `crates/identity` is created with its AD-2 row and an op family registered in `types`, owning the Sending identities table group of `global.db` (op-logged)
**And** the replay property test covers the new family

**Given** an Administrator on the CLI
**When** they create a Sending identity with a name, a type (Transactional identity or List identity), allowed sender addresses or patterns, an optional source IP allowlist and optional limits
**Then** it is created with an `audit::entry` in the same batch (AD-18), and limits default to 50 recipients per minute, 300 per hour, 1,000 per day and 50 per message (FR-48)
**And** an allowed sender or pattern outside the Hosted domains is refused with a clear reason [ASSUMPTION: patterns are wildcards on the local part within one Hosted domain]

**Given** a Sending identity
**When** the Administrator adds a credential
**Then** `identity` requests it from `auth` (the only writer of credentials, AD-12); it is a generated secret of at least 128 bits shown once and stored with a fast keyed hash and its key generation (AD-9) [ASSUMPTION: same scheme as App passwords], and the identity may hold several credentials, each revocable

**Given** a Sending identity credential
**When** it is presented on IMAP, DAV or JMAP
**Then** `auth::authenticate` refuses it through the acceptance matrix, with the same answer and timing as a wrong password (FR-20)

**Given** a suspended Sending identity
**When** one of its credentials authenticates on submission
**Then** authentication fails and a security event is recorded, while mail already queued keeps being delivered [ASSUMPTION]

**Given** a deleted Sending identity
**When** the deletion commits
**Then** its credentials are revoked in the same batch, its Suppression list is removed, its Delivery history stays until its retention, and later bounces for its mail are discarded and counted [ASSUMPTION]
**And** removing a Hosted domain still used by a Sending identity is refused (FR-9)

### Story 5.2: Queue outbound mail durably through `delivery::submit`

As a Sending identity owner,
I want every accepted message stored durably in the outbound queue before the server says it accepted it,
So that a crash or restart never loses or duplicates mail my application sent.

**Covers:** FR-41 (TLS requirement recorded per message, retry schedule and expiry), FR-51 (Delivery history events recorded), NFR-11, NFR-12, NFR-15, NFR-23, AD-4, AD-5, AD-8, AD-9 (queued and in-transit bodies in `queue/blobs/` under the server DEK, as the owner confirmed), AD-13, AD-17, AD-27

**Acceptance Criteria:**

**Given** the `queue` crate does not exist yet
**When** this story lands
**Then** `crates/queue` owns `queue.db` (queue entries, holds and Delivery history op-logged; attempts, transport fallback memory and outbound limit counters journal) and `queue/blobs/`, sealed under the server DEK, with its op family registered and every table in the AD-17 registry

**Given** `delivery::submit` called with origin `Identity`
**When** a message has external recipients
**Then** its body is copied into `queue/blobs/` (never referencing account blobs) and one queue entry per message is committed with the DSN parameters, identity, TLS requirement, retry state and expiry, following the AD-8 order (blob fsync, rename, directory fsync, commit with `synchronous = FULL`) before the caller may answer
**And** a `submitted` and a `queued` Delivery record event are written in the same batch, one Delivery record per message and recipient

**Given** a message with local recipients in a Hosted domain
**When** it is submitted
**Then** local recipients are handed to `delivery::deliver` through an idempotent intent (AD-27) after the queue commit, and external ones stay in the queue

**Given** a queue entry
**When** a delivery attempt fails temporarily
**Then** the next attempt is scheduled at 5 minutes, 15 minutes, 30 minutes, 1 hour, then every 2 hours, and the entry expires after 5 days by default or the expiry set on its Sending identity

**Given** the forced-kill loop with disk full (nightly, NFR-11) and the power-loss test (release, NFR-12)
**When** they run during mixed submissions
**Then** every message whose submission received `250` is present in the queue afterwards and none is enqueued twice

**Given** the replay property test (PR tier)
**When** `queue.db` ops are replayed onto an empty store
**Then** the logical dump of its op-logged tables matches, including the outbound queue (NFR-15)

**Given** Delivery history
**When** it is registered
**Then** its retention defaults to 30 days, configurable up to 90 [ASSUMPTION: FR-51 ceiling], pruned by an op with an absolute cutoff (NFR-23)

### Story 5.3: Accept submissions from Sending identities on ports 465 and 587

As a Sending identity owner,
I want my application to submit over implicit TLS on 465 or STARTTLS on 587 with its credential, within its allowed senders and rate limits,
So that it sends mail the way any SMTP client does and cannot impersonate other senders or flood the server.

**Covers:** FR-38 (the Sending identity part: listeners, sender check, malformed refusal, `Date` and `Message-ID`, `Bcc`, CRLF, client IP removal), FR-47 (allowed senders and source allowlist enforced), FR-48 (all bullets), FR-25, NFR-3, NFR-9, NFR-20, AD-12, AD-13, AD-15

**Acceptance Criteria:**

**Given** the submission listeners on 465 (implicit TLS) and 587 (STARTTLS mandatory)
**When** a client sends AUTH before TLS on 587, or pipelines data after STARTTLS
**Then** authentication is impossible before TLS (the `transport` proof of AD-12), bytes buffered before the handshake are discarded and a pipelining connection is closed (FR-25)

**Given** an authenticated Sending identity
**When** its envelope sender or `From` address is not one of its allowed senders or patterns
**Then** the transaction is refused with a permanent error naming the reason

**Given** a Sending identity with a source IP allowlist
**When** it authenticates from an address outside the list
**Then** authentication fails like a wrong credential and a security event is recorded [ASSUMPTION]

**Given** a message with no `From` header or several
**When** it is submitted
**Then** it is refused with a clear reason; a message missing `Date` or `Message-ID` gets them added; the `Bcc` header is removed; the submitting client's IP is not written in the outgoing headers
**And** a bare CR or LF is refused and closes the session, as on port 25 (FR-25), so only CRLF line endings leave (decision of 2026-12-31: refused, not converted)

**Given** outbound mail that is off (story 5.4)
**When** a Sending identity submits to a recipient outside the Hosted domains
**Then** that recipient gets a temporary refusal, since mail accepted then could only expire

**Given** a Sending identity at 50 recipients in the current minute
**When** it submits one more recipient, or a message with more recipients than its per-message maximum
**Then** the submission is refused with a temporary error naming the limit; limits count recipients and use the journal counters of `queue.db`, so a restart does not reset them
**And** a message with more recipients than a minute, an hour or a day allows can never pass, so it is refused for good, naming the limit
**And** no suspension results from limits alone; suspension follows FR-39 in epic 8

**Given** the NFR-2 inbound burst and sign-in flood on 2 cores
**When** a Sending identity submits during them
**Then** each submission is answered within 1 second (NFR-3, nightly)

**Given** a listener whose configuration is missing or invalid
**When** the server starts
**Then** that listener refuses service rather than opening (NFR-20, AD-23)

### Story 5.4: Deliver queued mail to remote servers with retries

As a Sending identity owner,
I want queued mail delivered to each recipient's MX with retries, recording every attempt,
So that my mail arrives and every attempt can be traced.

**Covers:** FR-41 (retries, opportunistic TLS, source address per family, IPv6 excluded while its reverse DNS fails, TLS outcome per attempt), FR-51 (attempt data recorded), NFR-14, NFR-18, NFR-26 (queue sizes, delivery outcomes), AD-10, AD-13, AD-29, AD-30
**Built in two parts:** 5.4a (outbound stays off until the Preflight passed or its failures were overridden; the watch of the IPv6 reverse DNS), 5.4b (the worker)

**Acceptance Criteria:**

**Given** the outbound worker in `smtp`
**When** it claims a released queue entry
**Then** it resolves MX records through `dns`, connects with bounded concurrency globally and per destination, reuses connections per MX, offers STARTTLS with a client config built only by `tls`, and delivers each recipient

**Given** an attempt
**When** it ends
**Then** an `attempt` journal row for each recipient, try and address tried records the MX host, its address, the source address used, the TLS version and group, the policy used (none in this story), and the remote reply; the Delivery record gets `delivered` (with the remote queue id when given), `deferred`, `bounced_sync` or, at expiry, `expired`

**Given** an opportunistic destination that offers no STARTTLS, or offers only TLS 1.0 or 1.1
**When** it is delivered
**Then** TLS 1.0 and 1.1 are never negotiated: a destination without STARTTLS gets the message in plaintext SMTP with the downgrade recorded in the Delivery history (NFR-18), and one offering only TLS 1.0 or 1.1 fails the handshake, the attempt is recorded as a TLS failure with the versions offered, and the entry stays queued for its next attempt (the plaintext retry for that case is story 5.8)

**Given** a configured outbound source address per address family
**When** the IPv6 source address fails a forward-confirmed reverse DNS check
**Then** IPv6 is not used for delivery until the check passes, re-run periodically [ASSUMPTION: the outbound worker runs the check itself so it does not wait for the Preflight of epic 7], and the Delivery record shows the source address used

**Given** a remote server that drops the connection mid-transaction or sends a malformed reply
**When** the attempt fails
**Then** the entry is retried on schedule, the worker keeps running, and the failure is counted (NFR-14)

**Given** a service stop
**When** the drain runs (AD-30)
**Then** queue workers stop between attempts, never mid-transaction, and no entry is lost or delivered twice locally

**Given** the metrics registry
**When** the queue changes
**Then** queue sizes and delivery outcomes are exported without per-account labels (NFR-26)

### Story 5.5: Sign outgoing mail with Ed25519 and RSA DKIM keys

As an Administrator,
I want every outgoing message of a Hosted domain signed with an Ed25519 and a 2048-bit RSA key, and the DKIM records printed for me,
So that receivers authenticate my mail and DMARC aligns.

**Covers:** FR-40 (signing, rotation from the CLI and admin API, imported-key flags; the console control is FR-68 in epic 11), CR-5, NFR-17, AD-9, AD-10, AD-13
**Built in two parts:** 5.5a (the keys, their records, rotation and import), 5.5b (the signature at release)

**Acceptance Criteria:**

**Given** a Hosted domain without DKIM keys
**When** the Administrator generates them from the CLI
**Then** one Ed25519 and one 2048-bit RSA key are created with dated selectors, stored encrypted under `identity` and usable only through opaque `crypto` signer handles (AD-9)
**And** the CLI prints the DKIM TXT record of each selector, split into strings as DNS requires; the full record set is epic 7

**Given** a queue entry from a Hosted domain sender
**When** it is released for delivery
**Then** it is signed at release with both keys, and a test verifies both signatures with an independent verifier and through the receiving peer MTA in the e2e harness

**Given** the Administrator rotates a domain's keys
**When** rotation runs
**Then** new keys with new selectors are created and printed, the old keys keep signing until the Administrator confirms the new records are published [ASSUMPTION], and the rotation is audited

**Given** a DKIM key handed in by an importer with its selector
**When** `identity` validates it
**Then** its selector is kept; an RSA key shorter than 2048 bits is reported with its size and not kept, since the cryptographic library cannot sign with it, and the report asks for new keys and says of one shorter than 1,024 bits that Gmail rejects it (decision of 2026-12-31); epic 6 calls this function

**Given** mail from a domain without keys
**When** it is released
**Then** it is delivered unsigned and an alert is raised through the `AlertSink` [ASSUMPTION]

### Story 5.6: Enforce MTA-STS through the one fetcher

As a Sending identity owner,
I want delivery to honor a receiver's MTA-STS policy, fetched safely,
So that my mail is never sent in plaintext or to an impostor when the receiver requires TLS.

**Covers:** FR-41 (MTA-STS `enforce`, `testing` does not block, never plaintext or below TLS 1.2 under policy), NFR-18, NFR-19, NFR-22, CR-1, CR-3 (signed DNS zone for MTA-STS), AD-10, AD-14
**Built in two parts:** 5.6a (the `fetch` crate and the policies), 5.6b (their enforcement in the worker)

**Acceptance Criteria:**

**Given** the `fetch` crate does not exist yet
**When** this story lands
**Then** `crates/fetch` is the only client for externally supplied URLs (AD-14): it resolves through `dns` and pins the address, refuses loopback, private, link-local, unique-local, IPv4-mapped, NAT64 and cloud-metadata ranges on every redirect, caps redirects, response size and time, sends no cookies, and builds its TLS config through `tls`
**And** direct HTTP client construction elsewhere is a `clippy::disallowed_methods` error, and the MTA-STS policy fetch is declared in the egress registry with what it discloses (NFR-22)

**Given** DNS-rebinding and redirect-to-metadata test vectors
**When** `fetch` follows them
**Then** each is refused (NFR-19 testable bullet)

**Given** a destination publishing an MTA-STS policy in `enforce` mode
**When** an MX does not match the policy, the certificate does not validate, or TLS 1.2 cannot be negotiated
**Then** the attempt fails without sending in plaintext and is retried on schedule, and the Delivery record names MTA-STS as the policy used

**Given** a destination in `testing` mode with a failing MX
**When** it is delivered
**Then** delivery proceeds and the failure is recorded in the attempt data in the form the TLS-RPT reports of FR-44 will need (epic 15 sends them)

**Given** cached policies
**When** a policy's `max_age` expires or its TXT id changes
**Then** it is refetched, and the policy parser has a fuzz target with size limits [ASSUMPTION: fuzzed now, ahead of the `MVP-A+` NFR-17 bullet, because it is fed by the network]

**Given** the local signed DNS zone in the e2e harness
**When** the nightly tier runs (CR-3)
**Then** `enforce`, `testing`, missing policy and mismatched MX cases pass

### Story 5.7: Authenticate receivers with DANE

As a Sending identity owner,
I want delivery to use DANE whenever the receiver publishes DNSSEC-validated TLSA records,
So that my mail reaches the right server even against a forged certificate.

**Covers:** FR-41 (DANE first, never plaintext or below TLS 1.2 under DANE), FR-7 (DANE disabled with an alert when validation is unavailable), NFR-18, CR-1, CR-3, AD-10, AD-29
**Built in two parts:** 5.7a (TLSA lookup and certificate check), 5.7b (DANE in the worker)

**Acceptance Criteria:**

**Given** an MX whose TLSA records resolve as `Secure`
**When** it is delivered
**Then** DANE applies before MTA-STS: the server certificate must match a usable TLSA record (DANE-EE and DANE-TA per RFC 7672), verified by a rustls verifier built in `tls`, and the Delivery record names DANE as the policy used

**Given** a DANE destination whose certificate matches no TLSA record, or that offers no STARTTLS
**When** it is attempted
**Then** the attempt fails without plaintext and is retried on schedule

**Given** TLSA answers that are `Insecure`, `Bogus` or `Unavailable`
**When** the destination is evaluated
**Then** DANE does not apply from an `Insecure` answer; a `Bogus` answer fails the attempt; and when validation is unavailable DANE is disabled with an alert, never treating an unvalidated answer as authenticated (FR-7, AD-29)

**Given** the local signed DNS zone in the e2e harness
**When** the nightly tier runs (CR-3)
**Then** DANE-EE, DANE-TA, mismatched and bogus cases pass, and a destination with both DANE and MTA-STS uses DANE

### Story 5.8: Offer post-quantum TLS with a classical fallback and an opportunistic plaintext retry

As a Sending identity owner,
I want outbound TLS to offer hybrid post-quantum key exchange and recover from peers that cannot handle it,
So that my mail is protected against future decryption without losing deliverability to older servers.

**Covers:** FR-41 (post-quantum bullet and 7-day memory), NFR-18, CR-2 (Postfix peers including post-quantum fallback), AD-10
**Prerequisites:** none; the owner confirmed the plaintext retry in NFR-18 (on port 25, a peer that cannot negotiate TLS 1.2 or later gets plaintext SMTP unless MTA-STS or DANE requires TLS for it)

**Acceptance Criteria:**

**Given** any outbound TLS handshake
**When** it starts
**Then** X25519MLKEM768 is offered first alongside classical groups, never post-quantum groups alone

**Given** a destination whose handshake fails with the hybrid offer
**When** the failure is classified as a handshake failure
**Then** one retry uses an explicit classical group list, the result is remembered for that destination for 7 days in the transport fallback memory (journal), and the Delivery history records it
**And** this fallback still uses TLS, so it applies under DANE and MTA-STS too

**Given** an opportunistic destination (no DANE, no MTA-STS `enforce`, no TLS requirement on the message) whose TLS handshake fails after the classical retry, including one that offers only TLS 1.0 or 1.1
**When** it is retried
**Then** one plaintext retry is made and recorded in the Delivery history, and TLS 1.0 and 1.1 are never negotiated (NFR-18)
**And** it is remembered like the classical fallback only when the peer refused the protocol version; after any other failure the next attempt begins with TLS again, so a handshake that somebody disturbs once does not expose a week of mail (decision of 2026-12-31)
**And** it never happens under DANE, MTA-STS `enforce` or a TLS requirement, verified by tests for each case

**Given** groups and cipher suites
**When** an interop incident requires a change
**Then** they are audited runtime settings read through `tls`, so no release is needed (NFR-18)

**Given** the CR-2 client matrix in the release tier
**When** delivery runs against current and older Postfix versions in the e2e harness
**Then** each delivers with TLS, including through the classical fallback

### Story 5.9: Attribute every bounce to its message and recipient

As a Sending identity owner,
I want every bounce of my identity's mail matched to the exact message and recipient, and forged bounces dropped,
So that the Delivery history is truthful and nobody can poison it.

**Covers:** FR-49 (both bullets), NFR-17 (DSN parser fuzz target), CR-1 (RFC 3464), AD-13
**Built in two parts:** 5.9a (tokens and the reader of reports), 5.9b (keys, return path, the path on port 25 and the Delivery history)

**Acceptance Criteria:**

**Given** a message from a Sending identity
**When** it is released
**Then** its envelope sender is `b+<token>@` a domain within the `From` domain's organization, the token carrying the queue entry, the recipient and a MAC under a versioned key owned by `identity`, so SPF aligns

**Given** an inbound RCPT to a bounce address
**When** it is received on port 25
**Then** bounce addresses are checked before recipient resolution (AD-13); a token whose MAC verifies under a current or recently rotated key [ASSUMPTION: 7-day acceptance window] is accepted for bounce processing
**And** one whose MAC fails, or that names no message the system sent, is refused at RCPT and counted, which is how forged bounces are discarded [ASSUMPTION: refusal at RCPT rather than accept-then-drop]
**And** only a local part that parses as a structurally valid token takes this path, so plus-addressed mail to a real `b` account still resolves normally [ASSUMPTION]

**Given** a valid bounce carrying an RFC 3464 report, or a non-standard report recognized by documented heuristics
**When** it is parsed
**Then** the failure is attached to the exact Delivery record as `bounced_async` with the remote answer
**And** a synchronous refusal during delivery is recorded as `bounced_sync` on the same record

**Given** the DSN parser
**When** the PR tier runs
**Then** it has a fuzz target with size and depth limits from `types::limits`

**Given** the end-to-end suite
**When** forged bounces (bad MAC, expired key, unknown message, replayed token for another recipient) are sent
**Then** none changes any Delivery record and each is counted

### Story 5.10: Classify bounces and keep a Suppression list per identity

As a Sending identity owner,
I want only invalid-address answers to suppress a recipient, and policy refusals to alert instead,
So that my application stops mailing dead addresses without losing good recipients to a reputation block.

**Covers:** FR-50 (all bullets), NFR-23 (Suppression list retention), AD-4, AD-17, AD-32

**Acceptance Criteria:**

**Given** a documented table of enhanced status codes
**When** a bounce or synchronous refusal carries 5.1.1, 5.1.10, 5.2.1 or another code the table marks as an invalid address, and no row of the decode table of story 5.11 (receiver and words) says that the answer is about a rate, as Gmail's 5.2.1 may be
**Then** the recipient is added to the Sending identity's Suppression list (`identity`-owned, op-logged, in `queue.db`) with the answer that created it
**And** the words of an answer can only prevent a suppression, never cause one (decision of 2026-12-31)

**Given** a policy or reputation refusal
**When** it is classified
**Then** the attempt is marked failed, the recipient is not suppressed, and an alert is raised through the `AlertSink` for the Administrator

**Given** a Suppression list entry made by a bounce
**When** its configurable period passes [ASSUMPTION: 180 days by default]
**Then** it is removed by a prune op with an absolute cutoff (NFR-23)

**Given** the Administrator
**When** they list, search or remove entries from the CLI
**Then** they see each entry's recipient, cause, creating answer and expiry if it has one, removal is audited, and a removed recipient can be submitted to again

**Given** a submission from a Sending identity to a recipient on its Suppression list
**When** RCPT is received
**Then** that recipient is refused with a permanent error naming the suppression, the other recipients proceed, and a `suppressed` Delivery record event records the reason, its cause and its expiry if it has one

### Story 5.11: Search the Delivery history and read a decoded Delivery record

As an Administrator,
I want to search any Sending identity's Delivery history and open a record that explains the remote answer in plain language,
So that I can tell why an automated message never arrived.

**Covers:** FR-51 (all bullets; the console screens of UJ-4 are FR-68 in epic 11), NFR-24, AD-18, AD-25

**Acceptance Criteria:**

**Given** Delivery history for several identities
**When** the Administrator searches from the CLI by identity, recipient, time range and status
**Then** matching Delivery records are listed, through the admin API handler the console will use

**Given** one Delivery record
**When** it is opened
**Then** it shows each event and attempt with the receiving host, the source address, the TLS version and group, the policy used (DANE, MTA-STS or none), any classical or plaintext fallback, and the remote answer
**And** whether the recipient is on the Suppression list, which answer or unsubscribe put it there, when the entry expires if it does, and how to remove it (UJ-4 edge case)

**Given** remote answers from Gmail and Microsoft with common codes (rate limiting, policy blocks, unauthenticated sender, TLS required)
**When** a record is shown
**Then** each answer carries a plain-language cause from a documented decode table stored as message codes in the EN catalog (AD-25), reused by epic 8 for User delivery reports
**And** an answer outside the table shows the raw answer with no invented cause

**Given** default logging
**When** searches and deliveries run
**Then** logs carry no full addresses (NFR-24)

### Story 5.12: Add one-click unsubscribe for List identities

As a Sending identity owner,
I want List identity mail to carry signed one-click unsubscribe headers and the server to honor unsubscribes at once,
So that my newsletters meet the bulk-sender rules of large receivers.

**Covers:** FR-52 (all bullets), CR-5, CR-1 (RFC 8058), AD-13, AD-16, AD-31

**Acceptance Criteria:**

**Given** a message from a List identity
**When** it is released
**Then** `List-Unsubscribe` (an HTTPS URL on the Web host and a `mailto:` address) and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` are added, both covered by the DKIM signature of Story 5.5, with a token signed per message and recipient under a versioned `identity` key
**And** they replace those the application wrote itself, while a Transactional identity's mail gets no such headers

**Given** an RFC 8058 one-click POST to the endpoint on the Web host with a valid token
**When** it is received
**Then** the recipient is added to that identity's Suppression list at once and the Delivery history records the unsubscribe; a repeated request is idempotent
**And** the entry does not expire: the application has to ask the person anew, and an Administrator then removes it (decision of 2026-12-31)
**And** an altered token, or one for another recipient, changes nothing

**Given** the AD-31 state-change guard requires a custom header and a matching `Origin`
**When** the unsubscribe route is mounted
**Then** it declares the signed-URL authenticator class, carries no session and no cookie, is authorized only by its token, and is the one route besides `Authorization` requests that the guard does not check, as AD-31 records; the router test checks its declaration

**Given** a GET on the unsubscribe URL
**When** a person opens it
**Then** a minimal page from the shared catalog asks for confirmation and posts the same token, changing nothing on GET [ASSUMPTION: restyled once bmad-ux exists]

**Given** mail to the `mailto:` unsubscribe address
**When** its token verifies
**Then** it is honored the same way and nothing is sent back

**Given** the documentation of List identities
**When** the owner reads it
**Then** it states that complaint rates and unsubscribe links in the message body remain the sending application's responsibility (CR-5)

## Epic 6: Rehearse the Modoboa migration

The owner imports their Modoboa directory, mail, filters, calendars and contacts in a dry run, bootstraps the spam filter from the imported Junk, and repeats delta imports until the Cutover. The importer lives in the `migrate` crate, runs from the command line against the running server through the admin socket (AD-30), and keeps its reports in `global.db` for the Admin console of epic 11 (FR-68 import reports).

**Estimate:** 1.5 weeks

### Story 6.1: Import the Modoboa directory with a dry run and delta re-runs

As an Operator,
I want to import Hosted domains, Mailbox accounts, Aliases, quotas and DKIM keys from Modoboa, first as a dry run and then as often as needed,
So that each User only has to choose a new password and DNS keeps its DKIM selectors at Cutover.

**Covers:** FR-72 (its `MVP-A` bullets; the console view of the report is FR-68 in epic 11), FR-75 (dry run and delta for the directory), FR-10 (links for several accounts delivered as one list), FR-40 (imported keys keep their selectors), NFR-3, AD-2, AD-12, AD-17, AD-18, AD-30

**Acceptance Criteria:**

**Given** the `migrate` crate does not exist yet
**When** this story lands
**Then** `crates/migrate` is created with its AD-2 row, `tabellarius import modoboa` runs through the admin socket while `serve` runs, and import jobs and reports are `migrate`-owned journal tables in `global.db` registered in the AD-17 registry
**And** a second import started while one runs is refused

**Given** a Modoboa source given as CSV files produced by documented read-only SQL queries on the Modoboa database, plus the DKIM key directory [ASSUMPTION: CSV from documented queries avoids a database driver dependency; the queries are written against the owner's Modoboa version]
**When** a file is malformed, oversized or of an unexpected column layout
**Then** the import stops before any change with the file and line named, under size limits from `types::limits`

**Given** a valid source
**When** the directory import runs
**Then** Hosted domains, Mailbox accounts with their quotas and Aliases (local and external targets) are created, each account by one batch of `directory` and `auth` ops (AD-12), with one `audit::entry` naming the invoking system user
**And** imported accounts are created without Mailboxes, which the mail import creates with their source UIDVALIDITY (Story 6.2) [ASSUMPTION]

**Given** password hashes in the source
**When** they are imported
**Then** none of it is stored, and the report says so: each account is imported without a password
**And** the links are issued by an explicit command, not by the import, so that a delta import repeated before the Cutover neither issues nor replaces one: `tabellarius admin account issue-links` issues an Activation link to every account that has no password and prints them once as one list (FR-10)

**Given** a domain with DKIM enabled in Modoboa
**When** it is imported
**Then** its private key and selector go through the `identity` key validation of epic 5, and the selector is kept; an RSA key shorter than 2048 bits is not imported, and the report names it with its size, says of one shorter than 1024 bits that Gmail rejects it, and asks for new keys whose records are published before the Cutover (FR-40)

**Given** Hosted domains need `postmaster` and `abuse` routing (FR-9)
**When** the source has no Alias for them
**Then** they are routed to an account the Operator names on the command line, and the import refuses to start without one [ASSUMPTION]

**Given** Modoboa items Tabellarius does not import (Modoboa administrator accounts, domain aliases, relay domains)
**When** they are found
**Then** the report lists them as skipped with the reason [ASSUMPTION: the list is confirmed against the owner's install]

**Given** the `--dry-run` option
**When** the directory import runs
**Then** only the job and its report are written; a test compares logical dumps of every op-logged table before and after and finds them equal

**Given** a directory already imported
**When** the import runs again
**Then** only new or changed items produce ops (new accounts, changed quotas, hashes and Alias targets), an unchanged source produces no op, and items removed from Modoboa are reported and left in place [ASSUMPTION: directory removals stay an Administrator decision]

### Story 6.2: Import stored mail with its flags, keywords, UIDVALIDITY and UIDs

As a User,
I want my mail imported with the same UIDVALIDITY and UIDs it had on Modoboa,
So that my IMAP clients reconnect without downloading everything again.

**Covers:** FR-73 (stored mail with flags, keywords, UIDVALIDITY and UIDs; both bullets), FR-75 (dry run, delta, the UID bullet), FR-53 (UIDVALIDITY never changes), FR-55 (roles), NFR-2, NFR-3, NFR-11, AD-4 (import mapping in `account.db`), AD-6 (import raise, `import_modseq`), AD-7 (Import exception), AD-8, AD-17, AD-28

**Acceptance Criteria:**

**Given** an account's Dovecot Maildir tree in the source
**When** the mail import reads it
**Then** it reads each folder's `dovecot-uidlist` (UIDVALIDITY, next UID, UID per file), `dovecot-keywords`, the flags in file names and the subscriptions, under size limits
**And** a mail store that is not Maildir stops that account's import with a clear report entry [ASSUMPTION: the owner's Modoboa uses Maildir]

**Given** a source folder
**When** it is imported
**Then** its Mailbox is created with the source UIDVALIDITY and UIDNEXT, and Sent, Drafts, Junk (or Spam), Trash and Archive get their roles from their folder names, with a command-line override [ASSUMPTION]
**And** the `migrate` import op records the Mailbox's `import_modseq` and the Mailbox starts with `vanished_floor` 0, so a QRESYNC client whose modseq came from Dovecot gets `VANISHED` for every UID below `UIDNEXT` without a membership instead of a full resynchronization (AD-6, story 3.8)

**Given** a source message
**When** it is imported
**Then** it goes through `delivery::deliver` with origin `Import`: no Sieve, no spam verdict, no vacation and no training; its body is sealed under the account keys like delivered mail; `\Seen`, `\Flagged`, `\Answered`, `\Draft` and keywords are set on the message and `\Deleted` on the membership (AD-7)
**And** it keeps its source UID when that UID is at or above the Mailbox's UIDNEXT, and gets a new UID in the same UIDVALIDITY otherwise (FR-75), decided in the writer's `prepare` step
**And** each Maildir file stays its own message, identical bodies sharing one blob [ASSUMPTION]

**Given** an IMAP client with CONDSTORE and QRESYNC state synchronized against the Dovecot fixture
**When** it is pointed at Tabellarius after the import
**Then** it keeps every UID and cached body and at most refetches flags (FR-73)

**Given** any import pass on an account: the first, every delta and the final delta of the Cutover
**When** the pass starts
**Then** before writing any membership of that pass, `migrate` raises the account `seq` above the highest source HIGHESTMODSEQ read in that pass, by a `store` op carrying that value, so every MODSEQ the pass writes exceeds what Dovecot clients cached (AD-6, FR-73)
**And** a pass that reads a source HIGHESTMODSEQ at or below the account `seq` raises nothing
**And** an integration test raises the fixture's HIGHESTMODSEQ through flag changes between two passes, syncs a CONDSTORE and QRESYNC client against Dovecot after the second change, then points it at Tabellarius after the delta: the client sees every flag change and never a HIGHESTMODSEQ below its cached value

**Given** an account already imported
**When** the import runs again
**Then** only new messages are added, flag and keyword changes are applied with origin `Import` (never training), messages gone from the source are removed with origin `Import` and listed in the report [ASSUMPTION: before Cutover the import mirrors the source], and an unchanged source produces no op
**And** a removal with origin `Import` that takes a message's last membership destroys the message instead of moving it to Trash, mirroring the source (AD-7 Import exception, story 3.7), so Trash gains nothing from a delta
**And** the mapping from source message to imported membership is an op-logged `migrate` table in `account.db`, written in the same writer batch as the imported message (`delivery::deliver` with origin `Import` carries the caller's mapping op), registered in the AD-17 registry and pruned by an op with an explicit cutoff when the Operator closes the migration (AD-4, AD-28)

**Given** a message found on Modoboa after the final delta, whose source UID is already assigned on Tabellarius
**When** it is imported
**Then** it gets a new UID in the same UIDVALIDITY and the existing message is untouched

**Given** a forced kill during an import (nightly, NFR-11)
**When** the import is re-run
**Then** it completes with no duplicate and no missing message, since no imported message can commit without its mapping row

**Given** a synthetic Mailbox account of 100,000 messages and 10 GB
**When** it is imported in the nightly tier
**Then** memory stays under 1 GB (NFR-2), the importer uses at most one core by default, and IMAP commands and submissions keep answering within 1 second (NFR-3)
**And** an account whose imported mail exceeds its quota is imported in full and reported [ASSUMPTION]

### Story 6.3: Import Sieve scripts, auto-replies and forwards

As a User,
I want my Sieve scripts, auto-replies and forwards brought over from Modoboa,
So that my filtering keeps working after Cutover without retyping anything.

**Covers:** FR-73 (Sieve scripts), FR-21 (imported external redirects stay inactive until confirmed), NFR-17, AD-2, AD-4, AD-17, AD-31
**Prerequisites:** owner answer to PRD §13 Q6 (whether Modoboa forwards, auto-replies and per-user Rspamd settings need importing), from the spine's Deferred list

**Acceptance Criteria:**

**Given** the `filters` crate does not exist yet
**When** this story lands
**Then** `crates/filters` is created with its AD-2 row and a `filters`-owned op-logged table group in `account.db` for Sieve scripts, vacation and User Forwarding (AD-4), with its op family registered and its tables in the AD-17 registry [ASSUMPTION: epic 9 extends this crate with the interpreter rather than creating it]

**Given** an account's Sieve scripts in the source
**When** they are imported
**Then** each is stored verbatim with its active flag, under a size limit from `types::limits`
**And** each script is parsed by the `sieve` crate, whose parser and FR-29 extension list are created here (L1, pure, with a fuzz target and size and depth limits) [ASSUMPTION: epic 9 adds the interpreter to this crate]; the report lists the extensions each script requires against the supported list, and a script that fails to parse or needs an unsupported extension is stored inactive and reported

**Given** a script containing a redirect to an external address, or a redirect whose target is not a literal
**When** it is imported
**Then** it stays inactive until the User confirms it on the web with re-authentication (FR-21, AD-31); the confirmation surface is epic 9 and epic 11

**Given** a Modoboa auto-reply with its message and dates, or a Modoboa forward
**When** it is imported
**Then** the auto-reply becomes the account's vacation state and the forward becomes User Forwarding, inactive until confirmed when its target is external
**And** per-user Rspamd settings are listed in the report and not imported [ASSUMPTION: pending the Q6 answer]

**Given** that no Sieve interpreter exists before epic 9
**When** mail is delivered after the import
**Then** imported scripts are stored but do not run yet, and the report says so

**Given** a re-run
**When** a script changed on the source
**Then** the new version replaces the old one, a newly added external redirect makes it inactive again, and unchanged scripts produce no op; a dry run changes nothing

### Story 6.4: Import Radicale calendars and contacts into minimal PIM storage

As a User,
I want my Radicale calendars and address books imported before Radicale stops with Modoboa,
So that nothing is lost at Cutover and my contacts count as Known correspondents at once.

**Covers:** FR-73 (Radicale calendars and contacts), FR-32 (addresses in contacts are Known correspondents), AD-4, AD-6, AD-17

**Acceptance Criteria:**

**Given** the storage calendars and contacts need before CalDAV and CardDAV exist (epic 10)
**When** this story lands
**Then** `pim` gains op-logged tables in `account.db` for calendar and address-book collections (display name, colour, description) and their resources (UID, original iCalendar or vCard text sealed as an account blob), and the ops that write a contact carry its email addresses into the `contact_addresses` table of story 4.3 for the Known correspondent lookup, so no builder has to read each vCard
**And** this is the schema epic 10 serves over DAV, its sync tokens coming from the account `seq` (AD-6), so epic 10 adds the protocol and no storage migration [ASSUMPTION: the smallest storage that keeps the original text and lets epic 10 build on it unchanged]

**Given** a Radicale collection root with one directory per user and per collection and its `.Radicale.props`
**When** it is imported
**Then** each collection becomes a calendar or address book of the Mailbox account whose address matches the Radicale user [ASSUMPTION: Radicale users are the Modoboa account addresses], and each `.ics` or `.vcf` item becomes a resource validated through `dav-proto`
**And** an item that does not parse, or exceeds the size limit, is skipped and reported

**Given** an imported address book holding a sender's address
**When** mail from that address with aligned authentication is scored
**Then** the sender is a Known correspondent (FR-32)

**Given** a contact whose mail the User moved to Junk after it was imported
**When** the same card is imported again, changed or not
**Then** its address is not vouched for again and stays without the status, since only an act of the User gives it back (from story 4.3)

**Given** a re-run
**When** items were added, changed or removed in Radicale
**Then** only those produce ops, removed items are removed and reported, and a dry run changes nothing

### Story 6.5: Bootstrap the spam filter from the imported mail

As a User,
I want my filter trained from my existing Junk, Inbox and Archive, and my Sent recipients known, on the day of the import,
So that filtering is personal from day one instead of after months of corrections.

**Covers:** FR-74, FR-31 (the import bootstrap exception), FR-32 (Sent seeds Known correspondents; automatic replies never add), AD-20, AD-28

**Acceptance Criteria:**

**Given** an account whose mail was imported
**When** the bootstrap runs
**Then** `migrate` emits an `ImportBootstrap` op with an explicit labeled list: messages in the Junk-role Mailbox as spam, recent messages in the Inbox and Archive as not spam [ASSUMPTION: the last 180 days, at most 5,000 messages per account]
**And** the `spam` learner trains from it behind its watermark like any other training, recording origin `ImportBootstrap` in per-message training state

**Given** a bootstrap already applied
**When** the import runs again
**Then** already trained messages are not trained twice, newly imported ones are, and a later Junk move by the User reverses a bootstrap label like any other training
**And** of each label the newest are given alone, no more than an account keeps (`SPAM_EXAMPLES_PER_LABEL_MAX`), in batches of `SPAM_EXAMPLES_PER_BATCH`, the oldest first (from story 4.11)

**Given** the bootstrap
**When** it trains
**Then** it updates per-account statistics only and adds no sender reputation votes [ASSUMPTION: Modoboa's Junk holds automatic filing nobody confirmed]

**Given** the Sent-role Mailbox
**When** Known correspondents are seeded
**Then** the `To`, `Cc` and `Bcc` recipients of sent messages are added to the Collected recipients book through `pim`, except for messages marked `Auto-Submitted` or recognized as vacation replies, delivery reports or redirects (FR-32), with an op of its own that never restores the status of an address that a Junk move took it from, so a second import changes nothing (from story 4.3)

**Given** the import report
**When** the bootstrap completes or runs as a dry run
**Then** it shows, per account, the spam and not-spam counts trained (or that would be trained), whether the 200 and 200 threshold is reached so the server-wide supplement stops applying, and the number of Known correspondents seeded

### Story 6.6: Rehearse the full migration against a Modoboa fixture and the owner's copy

As an Operator,
I want one import command that runs every stage, as a dry run or for real, as often as needed, with one report,
So that I can rehearse the Cutover until the import is clean.

**Covers:** FR-75 (dry run without change, repeated re-runs importing only what changed), FR-73 (reconnect without full resynchronization, end to end), FR-72 (report), PRD §12 week-16 checkpoint, NFR-2, NFR-3, NFR-11, AD-27

**Acceptance Criteria:**

**Given** the import command
**When** the Operator runs it without a stage option
**Then** it runs directory, mail, filters, calendars and contacts, then the bootstrap, in that order, as one job with one report in human-readable and JSON form; each stage can also run alone

**Given** the Modoboa fixture in the e2e Docker harness (Postfix, Dovecot with Maildir and `dovecot-uidlist`, Sieve scripts, DKIM keys, Radicale)
**When** a dry run, a full run, a run after mutating the source (new mail, flag changes, deleted mail, a new contact, a changed Alias) and a run with no change follow each other
**Then** the dry run leaves every op-logged table unchanged, the mutation run imports exactly the mutations, and the last run produces no op

**Given** Tabellarius has already delivered mail into an imported Mailbox
**When** a final delta finds a later message on the fixture
**Then** that message gets a new UID in the same UIDVALIDITY and a scripted IMAP client that had synchronized against Dovecot keeps its UIDs and cached bodies

**Given** a forced kill at a random point of a full run (nightly, NFR-11)
**When** the run is repeated
**Then** the result equals an uninterrupted run

**Given** a copy of the owner's Modoboa server
**When** the dry run completes
**Then** its report is reviewed by the owner, which meets the "dry-run import completes" half of the week-16 checkpoint (PRD §12)

## Epic 7: Install a healthy host

An Operator installs the server through a guided setup, from the command line or a first-run page, with a host Preflight that blocks a broken host; gets the Master key as a systemd encrypted credential and proves the Recovery bundle works; publishes generated DNS records shown as a diff against what each Hosted domain already publishes; verifies them and the setup test message; and can run the web interfaces behind a reverse proxy. Daily DNS drift re-checks and their notifications are `MVP-A+` (FR-5, FR-90) and land in epic 15.

**Estimate:** 1 to 2 weeks

### Story 7.1: Hand over a Recovery bundle for the Master key

As an Operator,
I want the root-only `tabellarius keys init` of story 2.14 to hand me a Recovery bundle, and a way to export one for a Master key that already exists,
So that the server's keys never sit in the data directory and I hold the offline copy needed to restore on another host.

**Covers:** FR-3 (Recovery bundle, never in data directory, logs or backups, protection statement; credential creation outside the data directory extended from story 2.14), FR-89 (Recovery bundle export command), AD-9, AD-10 (argon2id for the passphrase form, as the owner confirmed), AD-30, NFR-21, NFR-24
**Prerequisites:** Story 2.14

**Acceptance Criteria:**

**Given** a host where no Master key credential exists
**When** root runs `tabellarius keys init`
**Then** the credential is created exactly as in story 2.14 (same mechanism, name and location, root-only, refused when a credential exists), and the command now names `tabellarius keys rotate` as the way to a new generation when it refuses
**And** the command emits the Recovery bundle once, to standard output or to a file path the Operator names (created mode `0600`, owned by root), as a versioned, checksummed text encoding that names each KEK generation it carries `[ASSUMPTION: text encoding with checksum]`

**Given** a host whose credential was created before this story, such as the interim host of story 2.14
**When** root runs `tabellarius keys export-recovery`
**Then** the Recovery bundle for every KEK generation in the credential is emitted in the same encoding and to the same outputs, the credential and the data directory are unchanged, and the command is refused for any uid other than 0 (AD-30)

**Given** the Operator passes `--passphrase`
**When** the bundle is produced by `keys init` or `keys export-recovery`
**Then** it is sealed under an argon2id-derived key whose parameters are recorded in the bundle and meet the FR-17 baseline, and no public-key envelope is used (AD-10)

**Given** `serve` has created `global.db` with a server DEK wrapped by KEK generation 1
**When** root or the setup flow runs `tabellarius keys verify-recovery` with the bundle as the Operator provides it back
**Then** verification succeeds only if the bundle's KEK generation unwraps the server DEK in `server.keys` (the server DEK lives only there, never in the `global.db` keyring, AD-9) and decrypts the test object sealed at store creation `[ASSUMPTION: a random test object sealed under the server DEK when server.keys is created]`
**And** a bundle with a bad checksum, a wrong passphrase or a different key fails with a message that distinguishes "damaged bundle" from "bundle for another key"

**Given** any log level up to `trace`, a full run of `keys init`, `keys export-recovery`, `serve` start-up and `keys verify-recovery`
**When** a PR-tier integration test scans the journal output, every file under the data directory and the settings tables for the KEK and bundle bytes (raw and encoded)
**Then** no match is found, and the `crypto` handle types used do not implement `Debug` (AD-9)

**Given** a configured host
**When** the Operator runs `tabellarius keys status` or calls `/api/v1/admin/keys/status` over the CLI socket
**Then** the answer states whether the credential is bound to a TPM or to the host key only, with the FR-3 statement for that case (with a TPM, a disk copy alone does not reveal mail; without one, encryption at rest protects backups and deleted accounts but not a full disk copy), so the setup flows (stories 7.7, 7.8) and the epic 11 console show the same text from the EN catalog (AD-25)

### Story 7.2: Rotate the Master key and verify the new Recovery bundle

As an Operator,
I want to rotate the Master key and have the rotation stay incomplete until I verify a new Recovery bundle,
So that I never hold a bundle that cannot decrypt my current data or my retained backups.

**Covers:** FR-3 (rotation bullet, bundle covers every needed generation, Master key never in the data directory, logs or backups), FR-89 (key rotation command; the bundle export of story 7.1 extended to several generations), AD-9, AD-18, AD-30, AD-32

**Acceptance Criteria:**

**Given** a running server whose KEK is generation N
**When** root runs `tabellarius keys rotate`
**Then** a credential for generation N+1 is created beside generation N, both are loaded at the next restart (AD-30), and the command states that the rotation takes effect at restart
**And** a caller whose uid is not 0 is refused

**Given** the restart after `keys rotate`
**When** `serve` opens the stores
**Then** the server DEK generations and the server lookup key are re-wrapped under generation N+1 only by `store` replacing `server.keys` atomically (temporary file, fsync, rename), outside the op log; the `shadow/` DEK and every account DEK generation in the `global.db` keyring are re-wrapped by `store` keyring ops (the epic 1 rotation mechanism); the server DEK is never written as a keyring op; and no database page or blob is rewritten (AD-9)
**And** the KEK rotation counts as complete only when `server.keys` and the keyring both name generation N+1, and the retirement of generation N reads both
**And** a forced kill during the re-wrap, repeated 100 times in a PR-tier integration test, always leaves every DEK unwrappable from `server.keys` or the keyring, and the re-wrap completes on the next start

**Given** a rotation whose new bundle has not been verified
**When** the Operator runs `tabellarius keys status`
**Then** the rotation is reported incomplete, and the `AlertSink` records a deduplicated `KeyRotationIncomplete` event for the Administrator channels (AD-32) `[ASSUMPTION: alert event name and deduplication]`

**Given** the Operator runs `tabellarius keys export-recovery` then `tabellarius keys verify-recovery` with that bundle
**When** the bundle carries every KEK generation not yet retired
**Then** the rotation is marked complete and the alert is resolved
**And** a bundle that lacks a generation still needed is refused with the missing generation id named, as UJ-7 requires

**Given** generation N is still needed by a retained backup or an unverified rotation
**When** any command would remove its credential
**Then** the removal is refused; generations are retired only by a recorded retirement step that epic 12's backup retention drives `[ASSUMPTION: retirement mechanism owned by epic 12]`

**Given** `keys rotate`, `keys export-recovery` and `keys verify-recovery`
**When** each runs
**Then** an audit entry names the action and the `LocalPeer { uid }` actor through `audit::record` before the action takes effect (AD-18)

**Given** the release tier
**When** it scans the data directory, the journal, a backup set and the CLI output after a rotation and an export
**Then** no KEK bytes and no bundle encoding are found, and the audit entries for rotation, export and verification carry `LocalPeer { uid: 0 }` and no key material
**And** retiring a KEK generation rewrites `server.keys` without it and drops that generation's copies from the keyring, and the KEK retirement runbook states the residue: keyring op payloads in the op log keep copies wrapped under the retired KEK until op log truncation at the next verified backup, and backups keep them until backup retention removes them, so a compromised retired KEK plus an old backup still opens those DEKs (from story 1.10)

### Story 7.3: Run the host Preflight

As an Operator,
I want the Preflight of story 2.14 to use the default blocklist set, gate setup, keep re-checking while the server runs, and tell me the exact fix for each failure,
So that I do not discover after Cutover that my host cannot deliver mail.

**Covers:** FR-2 (all bullets, extending the checks of story 2.14), FR-7 (resolver checked by the Preflight), FR-36 (Preflight test-entry check, reused from epic 4), AD-14, AD-18, AD-23, AD-29, AD-32, NFR-21, NFR-22
**Prerequisites:** Story 2.14

**Acceptance Criteria:**

**Given** the `tabellarius preflight` command of story 2.14 and a running server
**When** the Operator runs it or calls `/api/v1/admin/preflight`
**Then** it runs the same port 25, reverse DNS, clock and DNSSEC checks with the same results, read from settings now that the store is available: the probe list becomes a setting with the shipped list as its default `[ASSUMPTION: probe list as a setting with shipped defaults]`
**And** a failing port 25 check also prints the request text to send to the hosting provider
**And** a failing reverse DNS check is reported with its PTR answer and the fix (set the PTR at the provider), and a PTR name that epic 4's dynamic-address heuristic classifies as generic is reported as a warning `[ASSUMPTION: generic names warn, not fail, since FR-2 tests forward confirmation only]`

**Given** an IPv6 source address whose reverse DNS fails
**When** the Preflight result is published
**Then** that address is excluded from outbound delivery through a live handle read by outbound source selection, and it is re-checked periodically `[ASSUMPTION: hourly]` and re-enabled, with a journal entry, once it passes (FR-41)

**Given** the IP blocklists enabled by FR-36
**When** the blocklist check runs
**Then** it checks every enabled list, with the lists named through `--blocklist` (story 2.14) added to them, and no longer reports not run
**And** the epic 4 test-entry check runs first and disables a list that does not answer as documented
**And** each source address listed on an enabled list fails with the list name and its delisting page
**And** an answer outside the documented codes counts as `Unavailable`, never as listed (AD-29)

**Given** the kernel reports the clock as unsynchronized, injected through the sync-state source in an integration test
**When** the clock check runs
**Then** it fails and names the fix (enable a time synchronization service)
**And** while `serve` runs, the clock state is re-checked continuously `[ASSUMPTION: every 10 minutes]` and an unsynchronized clock is raised through the `AlertSink` with deduplication (FR-90 event)

**Given** the local signed DNS zone fixture of the e2e harness (CR-3)
**When** the DNSSEC check queries a correctly signed name and a deliberately broken one
**Then** it passes only when `dns` returns `Secure` for the first and `Bogus` for the second; otherwise it fails and states that DANE stays disabled (FR-7)

**Given** the Operator has not enabled the inbound reachability check
**When** the Preflight runs
**Then** that check does not run and makes no outside contact; enabling it requires naming a probe endpoint in its setting, declared in the egress registry `[ASSUMPTION: no default endpoint]`

**Given** a failed check
**When** setup (stories 7.7, 7.8) consumes the Preflight result
**Then** setup cannot complete unless the Operator overrides that named check explicitly; the override is stored as a security-weakening setting through a `config` op with an `audit::entry` in the same batch (AD-18, AD-23), and the failed check stays listed by `/api/v1/admin/preflight` for the epic 11 console
**And** every failure message and fix comes from the EN catalog as a message code with parameters (AD-25)

**Given** `serve` starts
**When** stores are open
**Then** the Preflight re-runs in the background and its results replace the `dnscheck` ephemeral rows
**And** on an interim host started before this story (story 2.14), the first background run records its results the same way, so the host needs no reinstall to be gated

### Story 7.4: Generate the DNS record set for each Hosted domain

As an Operator,
I want the exact record set each Hosted domain needs, with DKIM keys generated and SPF, DKIM and DMARC aligned,
So that I can publish correct DNS without reading five manuals.

**Covers:** FR-4 (record set, DKIM key generation, DMARC start, MTA-STS `testing`, alignment, SPF covering both families), AD-16 (host set), AD-29, CR-5

**Acceptance Criteria:**

**Given** a Hosted domain without DKIM keys
**When** its record set is generated
**Then** `identity` creates one Ed25519 key and one 2048-bit RSA key for it (the FR-40 key store from epic 5) and each gets a `<selector>._domainkey` TXT record with `k=ed25519` or `k=rsa`
**And** a domain with keys imported from Modoboa keeps their selectors and records

**Given** a Hosted domain and the configured outbound source addresses of both families
**When** the record set is generated
**Then** it contains: `MX` pointing to the mail host `[ASSUMPTION: preference 10]`; one SPF TXT with `ip4:` and `ip6:` for every outbound address and `-all` `[ASSUMPTION: -all for a domain with no existing SPF]`; the DKIM records; `_dmarc` with `v=DMARC1; p=none`, an `rua` address, the `np` tag and no tag RFC 9989 deprecates (no `pct`, `rf`, `ri`) `[ASSUMPTION: np=reject; rua is the domain's postmaster address until FR-28's report Mailbox exists]`; `_mta-sts` TXT with a policy id and the served policy in `mode: testing` naming the mail host; `_smtp._tls` TXT with a TLS-RPT `rua`; address records for the mail host, `mta-sts.<domain>`, the Web host and the Content origin `[ASSUMPTION: A and AAAA, or CNAME to the mail host]`; and CAA `issue` for the configured ACME CA
**And** SPF and DKIM align with the domain in `From` by default (relaxed alignment)

**Given** the AD-16 host set
**When** a PR-tier test compares the names in the generated records, the `acme` certificate groups and the `http` SNI routes
**Then** the three sets are equal

**Given** the same directory, settings and keys
**When** the record set is generated twice
**Then** the output is identical and sorted, so diffs are stable

**Given** a Hosted domain
**When** the Operator runs `tabellarius admin dns records <domain>` or calls `/api/v1/admin/domains/{id}/dns/records` over the CLI socket
**Then** the records are returned as zone-file lines and as JSON with name, type, value and purpose
**And** the MTA-STS policy served by FR-6 (epic 2) matches the generated policy and changes its id whenever its content changes

### Story 7.5: Show the DNS records as a diff against what the domain publishes

As an Operator,
I want the generated records compared with what my domain already publishes, merging instead of replacing,
So that I never lower an existing policy or break mail from my other senders.

**Covers:** FR-4 (diff, stricter policy kept, SPF merge), AD-29

**Acceptance Criteria:**

**Given** a Hosted domain whose zone is served by the local DNS fixture
**When** the Operator runs `tabellarius admin dns diff <domain>` or calls `/api/v1/admin/domains/{id}/dns/diff`
**Then** each record is marked as matching, missing, different (current and proposed values shown) or not ours (left as published)
**And** a lookup answered `Unavailable` is marked unknown, never missing, and a `Bogus` answer is marked as a DNSSEC failure

**Given** an existing DMARC record with `p=reject` or `p=quarantine`
**When** the diff is computed
**Then** the proposal keeps that policy and its other tags, adds the `np` tag only when absent and adds the system's `rua` address to the existing list
**And** a table-driven unit test proves no input ever yields a proposal with a weaker `p` or `sp` than published

**Given** an existing SPF record with mechanisms for other senders (`include:`, `a`, `mx`, `ip4:`, `ip6:`)
**When** the diff is computed
**Then** the proposal keeps every existing mechanism, adds the missing outbound addresses of both families and keeps an existing `all` qualifier when it is stricter
**And** two published SPF records are flagged as a `permerror` with one merged record proposed, and a proposal that exceeds 10 DNS lookups (RFC 7208) is flagged

**Given** an existing CAA set that does not authorize the configured ACME CA
**When** the diff is computed
**Then** the proposal adds an `issue` property for that CA and keeps every existing one, and the diff flags that issuance is blocked until it is published

**Given** an existing DKIM record under the same selector with a different key
**When** the diff is computed
**Then** it is marked different and the Operator is told that publishing the new key breaks verification of mail signed with the old one

**Given** the diff output
**When** it is shown
**Then** the changes needed for SPF, DKIM and DMARC alignment are marked as required and the others as recommended

### Story 7.6: Verify DNS records on demand and send the setup test message

As an Operator,
I want to verify every record after setup or whenever I ask, and to send a test message to an external address,
So that I know the domain is ready and that a large receiver sees SPF, DKIM and DMARC passing.

**Covers:** FR-5 (`MVP-A`: verify after setup and on demand, test message), FR-9 (verification means the FR-4 records resolve as expected), AD-13, AD-18, AD-29, NFR-17

**Acceptance Criteria:**

**Given** a Hosted domain
**When** the Operator runs `tabellarius admin domain verify <domain>` (the epic 2 command, now extended to the full record set) or calls `/api/v1/admin/domains/{id}/dns/check`
**Then** every record of story 7.4 is resolved through `dns` and reported pass, fail or unknown with the observed value, the results are stored in the `dnscheck` ephemeral table with their time, and the domain's verified state (FR-9) is true only when every required record passes
**And** the MTA-STS check also fetches the served policy through `fetch` and compares it with the generated one `[ASSUMPTION: verification fetches the served policy]`

**Given** an external address the Operator gives
**When** the Operator runs `tabellarius admin dns test-message --domain <domain> --to <address>`
**Then** a message from the domain's `postmaster` address carrying a unique token is sent through `delivery::send_system` `[ASSUMPTION: From address and entry point]`, DKIM-signed with both keys at release and delivered by the outbound worker, and its Delivery record is shown
**And** the send is recorded through `audit::record` with the actor

**Given** the Operator pastes or passes the headers of the received copy
**When** the system parses the receiver's `Authentication-Results` for the message carrying the token
**Then** it reports pass or fail for SPF, DKIM and DMARC with the receiver's reason
**And** when the headers carry no `Authentication-Results`, it reports that the receiver does not expose results, not a failure `[ASSUMPTION: the receiver's results come back through pasted headers]`
**And** the header input is capped `[ASSUMPTION: 256 KB]`, parsed under `types::limits` and has a fuzz target in the PR smoke tier (NFR-17)

**Given** the e2e harness with a peer Postfix receiver that adds `Authentication-Results`
**When** the test message is sent and its received headers are passed back
**Then** SPF, DKIM and DMARC are reported as passing, and a fixture with a broken DKIM record is reported as a DKIM failure naming the selector

**Given** the Gmail and Outlook.com receivers of the CR-2 matrix
**When** the release-tier client matrix runs
**Then** the test message to each passes SPF, DKIM and DMARC as reported from their headers

### Story 7.7: Run the guided setup from the command line

As an Operator,
I want one guided command that configures the host name, Install type, first Hosted domain, first Administrator with TOTP, ACME contact, notification address and backup target, behind the Preflight and the Recovery bundle proof,
So that a correct installation is the easy one.

**Covers:** FR-1 (every setting, idempotency, first Administrator cannot complete without TOTP), FR-17 (password rules for the first Administrator), FR-2 (setup blocked unless overridden), FR-3 (setup does not finish without the bundle proof), AD-12, AD-18, AD-23, AD-30

**Acceptance Criteria:**

**Given** the data-directory lock is free and the Master key credential exists
**When** the Operator runs `tabellarius setup`
**Then** setup asks, validates and records in order: the server host name (bootstrap TOML, AD-23), the Install type (Personal or Organization), the first Hosted domain (a `directory` op), the first Administrator account, the ACME contact, the notification address (FR-90: a Mailbox address in a Hosted domain, an external address or a webhook URL), and the backup target (an existing directory writable by the service user `[ASSUMPTION: same-filesystem refusal arrives with FR-63 in epic 12]`)
**And** setup reads the Master key only from the systemd encrypted credential, as `serve` does (AD-9)
**And** when the credential is missing, setup stops and names `tabellarius keys init`; when `serve` holds the lock, setup refuses (AD-30)

**Given** the first Administrator step
**When** the Operator enters a name and password
**Then** the password must pass the FR-17 rules of stories 3.1 and 3.11, the same as any other password
**And** setup shows a TOTP secret once (otpauth URI and base32) and the account is created only after a valid code is entered, as one `global.db` batch of `directory` and `auth` ops with an `audit::entry` (AD-12, AD-18)
**And** no option exists to skip TOTP, and the created Administrator is refused on IMAP and SMTP submission by the AD-12 acceptance matrix
**And** TOTP (RFC 6238) is computed in `crypto` on aws-lc-rs HMAC (AD-10), the seed is stored by `auth` encrypted under the server DEK (FR-60), and a code is accepted within one 30-second step of drift `[ASSUMPTION: plus or minus one step]`; this is the TOTP primitive that epic 11's 2FA stories reuse

**Given** a webhook URL as notification address
**When** it is validated
**Then** it goes through the `fetch` address rules (NFR-19), and a private address is refused unless the Operator lists it explicitly, which is audited

**Given** the Preflight of story 7.3 reports a failed check
**When** setup reaches its Preflight step
**Then** setup cannot complete until the check passes or the Operator overrides that check by name with a typed confirmation, recorded as in story 7.3

**Given** the Recovery bundle step
**When** the Operator provides the bundle back (file or paste)
**Then** setup completes only after `keys verify-recovery` succeeds on it (story 7.1); there is no flag that skips it

**Given** the configuration steps are done
**When** setup ends
**Then** it shows the DNS diff of the first Hosted domain (story 7.5), records its completion time (read by FR-39's warm-up cap in epic 8), and states that certificates are issued at the next `serve` start (FR-6) and that `tabellarius admin setup verify` then runs the DNS check and test message of story 7.6 `[ASSUMPTION: verification is a post-start step because setup runs only while the lock is free, AD-30]`

**Given** a setup interrupted at any step
**When** the Operator runs `tabellarius setup` again
**Then** it resumes at the first incomplete step without duplicating the domain or the Administrator `[ASSUMPTION: resumable setup state]`

**Given** a configured server
**When** the Operator runs `tabellarius setup` again
**Then** it shows the current values and changes nothing unless the Operator confirms each change; each confirmed change is a `config` or `directory` op with an `audit::entry` under the invoking system user

**Given** the data directory of an interim host (story 2.14), which holds Hosted domains, accounts and settings but no recorded setup completion
**When** the Operator stops the service and runs `tabellarius setup`
**Then** setup adopts the existing Master key credential, data directory, host name, Hosted domains and settings as they are, shows them as current values, and asks only for the steps not yet recorded (Install type, first Administrator, notification address, backup target, any missing ACME contact), then the Preflight and the Recovery bundle proof, the bundle coming from `tabellarius keys export-recovery` (story 7.1)
**And** no credential, KEK generation, server DEK, account or Mailbox is created again, and every message stored before setup is still read afterwards (e2e test on a data directory built by the story 2.14 procedure)

**Given** an answers file passed with `--answers <file>` `[ASSUMPTION: non-interactive mode for the e2e harness]`
**When** the e2e harness runs setup on a fresh container
**Then** setup completes with the same ops as the interactive run, and a missing answer fails with the step named instead of a default being taken

### Story 7.8: Complete setup from the first-run page

As an Operator,
I want to run the same guided setup from a first-run page protected by loopback or a one-time token,
So that I can set up the server from a browser without exposing an unauthenticated page.

**Covers:** FR-1 (first-run page on loopback or behind a one-time token valid one use and one hour, printed to the console and the journal; passkey enrollment refused on a `localhost` origin), FR-3 (setup page states the protection), AD-16 (first run), AD-25, AD-31 (state-change guard), NFR-20, NFR-28
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** `serve` starts on a data directory where setup has not completed and that holds no Hosted domain
**When** it starts
**Then** it runs in first-run mode: only the first-run page listener opens, no mail listener opens `[ASSUMPTION: first-run mode of serve]`
**And** the page binds to loopback by default

**Given** `serve` starts on the data directory of an interim host (story 2.14): setup not completed, Hosted domains present
**When** it starts
**Then** it opens its normal listeners as before, never first-run mode, and raises one deduplicated alert that setup is incomplete, naming `tabellarius setup`, until setup completes `[ASSUMPTION: alert rather than refusal, so the interim host keeps receiving mail]`

**Given** the first-run listener is configured to bind beyond loopback
**When** `serve` starts
**Then** it prints a one-time setup token of at least 128 bits to the console and the system journal, and the page refuses every request without it
**And** the token is compared in constant time, is valid for one use and one hour, and a second use or an expired token is refused with a message telling the Operator to restart the service for a new token
**And** the page is served over TLS with an ephemeral self-signed certificate whose SHA-256 fingerprint is printed beside the token, never in plaintext `[ASSUMPTION: self-signed certificate before ACME, NFR-20]`

**Given** the first-run page and the command line of story 7.7
**When** the same scenario is run through each in a PR-tier test
**Then** both produce the same sequence of `directory`, `auth` and `config` ops and audit entries, since they drive one setup engine
**And** every rule of story 7.7 holds on the page: Preflight block and audited override, TOTP before the first Administrator exists, the Recovery bundle proof by upload or paste with no checkbox alternative

**Given** the page
**When** it shows the Master key step
**Then** it states the protection the configuration gives, from `keys status` (story 7.1)

**Given** the first-run page on any origin, including `localhost`
**When** a passkey enrollment is attempted
**Then** it is refused: setup offers TOTP only, and no WebAuthn registration route is mounted in first-run mode (passkeys arrive at `MVP-A+`)

**Given** a state-changing request to the first-run page
**When** it lacks the custom request header or its `Origin` differs from the serving host
**Then** the `http` state-change guard refuses it (AD-31) although the request carries no session cookie, and the app shell carries a per-request CSP nonce (AD-16)
**And** the first-run routes declare the one-time token authenticator class, so the router test accepts them without an exemption (AD-31)

**Given** the configuration steps complete on the page
**When** setup commits
**Then** `serve` leaves first-run mode and opens its normal listeners `[ASSUMPTION: without a process restart]`, and the page shows certificate issuance (FR-6) and the DNS check and test message of story 7.6 until they finish

**Given** the browsers of NFR-28
**When** the frontend browser end-to-end test runs the page
**Then** the flow completes in the current and previous major versions of Firefox, Chrome, Edge and Safari, in English (NFR-29 allows French at `MVP-A+`)
**And** at a viewport 320 CSS pixels wide every step still completes, laid out as a single column (NFR-28)
**And** the first Administrator's password field accepts paste and shows the FR-17 rules as a live checklist (EXPERIENCE.md, Password field)

### Story 7.9: Serve the web interfaces behind a reverse proxy

As an Operator,
I want to run the web interfaces behind a reverse proxy such as Lorica when another server owns port 443,
So that Tabellarius fits on a host I already run, without trusting spoofed client addresses.

**Covers:** FR-8 (all bullets), AD-12, AD-16 (client address, `acme-tls/1` outside reverse proxy mode), AD-23, NFR-17, NFR-20

**Acceptance Criteria:**

**Given** a fresh install
**When** no trusted proxy is configured
**Then** reverse proxy mode is off: a PROXY protocol header is refused by closing the connection and `Forwarded` and `X-Forwarded-For` headers are ignored on every web listener

**Given** the Operator sets the trusted proxy list (addresses or prefixes) and the web host and Content origin bind addresses
**When** the setting is saved through a `config` op
**Then** the change is audited as a security-sensitive setting (AD-23) and takes effect as the setting's registration states (live or at restart)

**Given** a connection from a trusted proxy
**When** it starts with a PROXY protocol v1 or v2 header, or carries `Forwarded` (RFC 7239) or `X-Forwarded-For`
**Then** the client address is taken from it (for forwarding headers, the nearest address not in the trusted list) and passed as the `types` peer to `auth`, `audit` and Delivery history (AD-16)
**And** a connection from any other address that sends the same headers keeps its socket address as the client address

**Given** the e2e harness with a proxy container in front of the web host
**When** a client fails web sign-in, triggers an audited action and requests the List identity unsubscribe endpoint through the proxy
**Then** the rate limiter keys the failures on the client's /24 or /64, not the proxy's (FR-20), the audit entry and the Delivery history event carry the client address, and a direct client spoofing `X-Forwarded-For` does not change its rate-limit key

**Given** reverse proxy mode
**When** the web listener runs
**Then** it still serves TLS (the proxy connects over TLS or passes TLS through with PROXY protocol), and no plaintext web listener can be configured, so the AD-12 transport proof still holds `[ASSUMPTION: no plaintext upstream between proxy and server]`

**Given** reverse proxy mode
**When** certificates are issued or renewed with pebble in the e2e harness
**Then** `tls` does not answer `acme-tls/1`, and issuance succeeds through HTTP-01 forwarded by the proxy or through DNS-01 (FR-6)

**Given** the PROXY protocol parser
**When** it receives a v1 header longer than 107 bytes, a v2 header over its length cap, or truncated input
**Then** it closes the connection without allocation beyond `types::limits`, and it has a fuzz target in the PR smoke tier (NFR-17)

## Epic 8: Users send mail

A User sends mail from their client through authenticated submission on ports 465 and 587, under Send-as rules and message hygiene; outbound abuse control limits recipients per account and for the server and suspends a bursting sender before it burns the IP; the submitting User gets non-delivery reports and delay notices; and an Administrator manages the outbound queue from the CLI and `/api/v1/admin` (console screens come in epic 11). The queue, the outbound worker, DKIM signing and the Sending identity submission path exist from epic 5.

**Estimate:** 1 to 1.5 weeks

### Story 8.1: Submit mail as a User with Send-as rules and message hygiene

As a User,
I want to send mail from Thunderbird or the Gmail app on port 465 or 587 with my App password,
So that my mail leaves through my own server under addresses I am allowed to use.

**Covers:** FR-38 (all bullets, for Users; epic 5 applied the hygiene bullets to Sending identities and this story reuses them), FR-59 (recipients a User composes to are added), FR-32 (submission as a source), FR-10 (Send-as addresses granted by an Administrator), FR-19 (App password scope), AD-8, AD-12, AD-13, AD-15, AD-27, NFR-3, NFR-18, NFR-20, CR-1 (RFC 8314), CR-2

**Acceptance Criteria:**

**Given** a User with an App password scoped `smtp-submit`
**When** the client connects on 465 (implicit TLS) or on 587 and issues `STARTTLS`, then `AUTH PLAIN` or `AUTH LOGIN`
**Then** authentication goes through `auth::authenticate` with the TLS transport proof and succeeds
**And** on 587, `AUTH` is neither advertised nor accepted before `STARTTLS` (FR-25)
**And** the answers to an `AUTH` challenge are read by a receiver this story adds to the `smtp-proto-tab` fork, under the framing rules and the longest line of its command receiver

**Given** the AD-12 acceptance matrix
**When** a client authenticates on submission with an App password scoped only `imap`, with the account password while 2FA is on, or as an Administrator account
**Then** each is refused with the same answer and timing as a wrong password (FR-20)
**And** the account password is accepted while 2FA is off

**Given** an authenticated User
**When** `MAIL FROM` or the `From` header is not one of their Send-as addresses (primary address, its plus-addresses, Aliases that deliver to them, addresses an Administrator granted)
**Then** the message is refused with a permanent error naming the address `[ASSUMPTION: 550 5.7.1]`, and nothing is queued
**And** an empty `MAIL FROM` from a User is refused `[ASSUMPTION]`

**Given** a message with no `From` header or with several
**When** it is submitted
**Then** it is refused with a permanent error whose text names the reason `[ASSUMPTION: 550 5.6.0]`

**Given** an accepted message without `Date` or `Message-ID`
**When** it is processed
**Then** the missing header is added (`Message-ID` with the Send-as domain `[ASSUMPTION]`), the `Bcc` header is removed, and the submitting client's IP address appears in no outgoing header `[ASSUMPTION: the Received header added names the submission host without the client address]`
**And** a bare CR or LF is refused, as for Sending identities (story 5.3): a PR-tier test feeds a `BDAT` body with each and checks that nothing is queued

**Given** an accepted message with local and external recipients
**When** it is committed
**Then** it enters through `delivery::submit` with origin `Submission` and the account as principal; local recipients go through `delivery::deliver` and external ones are enqueued in `queue.db` with the body in `queue/blobs/`, and `250` is answered only after that commit (AD-8, AD-13)
**And** the DKIM signature is added at release by the epic 5 outbound worker

**Given** an accepted User submission
**When** `delivery::submit` commits it
**Then** every envelope recipient is recorded in the User's Collected recipients book through the epic 4 `pim` recording function with origin `Submission`, by an idempotent intent keyed by the submission so a crash between the `queue.db` and `account.db` commits records each address exactly once (AD-13, AD-27)
**And** the User's own addresses are not recorded `[ASSUMPTION]`

**Given** the NFR-2 sign-in flood on 2 cores
**When** the nightly resource gate submits messages through 587
**Then** each submission is answered within 1 second (NFR-3)

**Given** the CR-2 release matrix
**When** Thunderbird desktop and Android and the Gmail app on Android send through 465 and 587 with an App password
**Then** each message reaches the peer test MTA with DKIM, SPF and DMARC passing

### Story 8.2: Limit outbound recipients per Mailbox account and for the whole server

As an Operator,
I want per-account and server-wide recipient limits, with a warm-up cap during the first two weeks,
So that one leaked password or one busy User cannot burn the server's IP reputation.

**Covers:** FR-39 (per-account limits in recipients, server-wide ceiling, warm-up cap), FR-48 (Sending identity limits sit within the server ceiling), AD-13, AD-23, NFR-26

**Acceptance Criteria:**

**Given** the default limits `[ASSUMPTION: 30 recipients per minute, 300 per hour, 1,000 per day, 100 per message]`
**When** a Mailbox account submits
**Then** its recipients are counted per minute, hour and day, and the per-account values come from `directory` account attributes when set, otherwise from the `config` defaults (AD-23) `[ASSUMPTION: per-account override as a directory attribute]`

**Given** a message whose recipient count exceeds the per-message maximum
**When** the RCPT past the maximum arrives
**Then** that RCPT gets a temporary error naming the per-message limit `[ASSUMPTION: 452 4.5.3]`, and the recipients already accepted stay accepted

**Given** a Mailbox account that has reached its per-hour limit
**When** it submits again
**Then** the submission is refused with a temporary error whose text names the limit and its window `[ASSUMPTION: 451 4.7.1]`, and nothing is queued

**Given** the server-wide ceiling `[ASSUMPTION: 2,000 recipients per hour]`
**When** submissions from all Mailbox accounts and Sending identities together reach it
**Then** further submissions get a temporary error naming the server limit
**And** the check sits in `delivery::submit` for every origin, so the forwarding, redirect and vacation origins of epic 9 inherit it (AD-13)
**And** system messages from `delivery::send_system` count toward the ceiling and wait in the queue until it has room instead of being dropped `[ASSUMPTION: system messages are delayed, not refused]`
**And** only external recipients count toward the server ceiling, since local delivery does not touch the IP's reputation `[ASSUMPTION]`

**Given** a server whose setup completed less than 14 days ago (story 7.7 records the time)
**When** outbound mail is submitted
**Then** an additional server-wide cap applies `[ASSUMPTION: 500 recipients per day]`, and it lifts by itself on day 15 with a journal entry

**Given** limit counters in the `queue.db` journal tables (AD-13)
**When** `serve` restarts in the middle of a window
**Then** the counts already spent in that window still apply after the restart (PR-tier integration test)

**Given** any limit refusal
**When** it happens
**Then** `tabellarius_outbound_limit_refusals` is incremented with a label for the limit kind and none for the account (conventions, NFR-26)
**And** Sending identity limits from epic 5 keep applying on top of the ceiling and warm-up cap

### Story 8.3: Suspend a bursting sender and release it

As an Administrator,
I want a sender whose mail looks like spam or keeps hitting limits to have submission suspended and to be told about it,
So that a burst from a stolen App password stops before it damages the server's reputation.

**Covers:** FR-39 (suspension, notification, one-action release, burst-only refusals never suspend, testable stolen App password), FR-48 (suspension of Sending identities follows FR-39), AD-13, AD-18, AD-32

**Acceptance Criteria:**

**Given** a submission from a Mailbox account or a Sending identity
**When** `delivery::submit` runs the outbound spam check with the server-wide content layers of epic 4
**Then** a message at or above the reject threshold is refused with a permanent error `[ASSUMPTION: the scoring message itself is refused]` and counted toward suspension

**Given** a sender that within one hour has `[ASSUMPTION: 5]` messages at the reject threshold or `[ASSUMPTION: 50]` submissions refused by its limits
**When** the threshold is crossed
**Then** submission for that sender is suspended through an op on its owning entity (`directory` for a Mailbox account, `identity` for a Sending identity) `[ASSUMPTION: suspension is an attribute of the entity]`
**And** further submissions are refused with an error saying submission is suspended and to contact the Administrator, while IMAP and DAV sign-in keep working
**And** the `AlertSink` records a `SubmissionSuspended` event naming the sender and the cause for the Administrator channels (AD-32, FR-90)
**And** that sender's external queue entries not yet delivered are held so the Administrator can review them `[ASSUMPTION]`

**Given** a short burst that only hits a rate limit, below the refusal threshold
**When** it ends
**Then** the sender received temporary errors only and is not suspended

**Given** a suspended sender
**When** the Administrator runs `tabellarius admin submission release <sender>` or calls the matching `/api/v1/admin` route over the CLI socket
**Then** one action lifts the suspension, with an `audit::entry` in the same batch (AD-18), and the held entries stay held until released through story 8.5 `[ASSUMPTION]`

**Given** the e2e Docker harness
**When** a script submits as fast as it can with a stolen App password to many external recipients
**Then** fewer than 100 messages reach the peer MTA, the sender ends suspended, and the alert is recorded (nightly tier)

### Story 8.4: Send delivery reports to the submitting User

As a User,
I want a non-delivery report when my mail fails or expires, and a delay notice after four hours, with the remote answer in plain language,
So that I know when a message I sent did not arrive and why.

**Covers:** FR-42 (all bullets), FR-27 (`NOTIFY=SUCCESS` honored for authenticated senders; no report to anyone but the authenticated local sender), AD-13, AD-25, AD-28, CR-1 (RFC 3461, 3464)

**Acceptance Criteria:**

**Given** a User's message to an external recipient
**When** the receiver answers with a permanent failure
**Then** the outbound worker emits a non-delivery report through `delivery::send_system` to the submitting User: `multipart/report` with a `message/delivery-status` part (RFC 3464), the original headers, and a human-readable part with the remote answer decoded by the FR-51 decoder from epic 5
**And** the report reaches the User's Inbox through `delivery::deliver`, never the outbound queue

**Given** a User's message still undelivered when it expires (5 days by default)
**When** expiry is reached
**Then** a non-delivery report is sent for each expired recipient with the last remote answer decoded

**Given** a User's message still undelivered 4 hours after submission
**When** the worker passes that age
**Then** one delay notice is sent per message `[ASSUMPTION: once per message]` with the last answer decoded and the next retry time

**Given** a submission with DSN parameters
**When** `NOTIFY=NEVER` was given, or `NOTIFY` omits `DELAY`
**Then** the matching reports are not sent (RFC 3461) `[ASSUMPTION: RFC 3461 parameters override FR-42's defaults]`
**And** `NOTIFY=SUCCESS` from an authenticated User produces a success report on delivery

**Given** a Sending identity's message
**When** it fails permanently, expires or is delayed
**Then** no report is sent to anyone; its failure follows FR-49 and FR-50 (epic 5)

**Given** a report to a User whose Mailbox account is over quota
**When** it is delivered
**Then** it is delivered anyway, as notifications are (AD-28) `[ASSUMPTION: reports to the submitting User use the notification exception]`
**And** a report is never generated for a message with an empty envelope sender

**Given** the report text
**When** it is built
**Then** its human-readable part comes from the EN/FR catalog as message codes rendered in the User's language (AD-25)

### Story 8.5: Manage the outbound queue from the CLI and the admin API

As an Administrator,
I want to see the outbound queue by destination domain, hold and release a destination or a message, and retry now,
So that I can handle a receiver outage or a suspect burst without editing files.

**Covers:** FR-43 (view by destination domain, hold and release, retry now), AD-13, AD-18, AD-30, AD-31, NFR-26

**Acceptance Criteria:**

**Given** a queue with entries for several destination domains
**When** the Administrator runs `tabellarius admin queue list` or calls `GET /api/v1/admin/queue` over the CLI socket
**Then** the answer groups entries by destination domain with the count, the oldest entry's age, the last remote answer decoded and the next attempt time, and `tabellarius admin queue show <domain>` lists that domain's messages with sender, recipients, size, attempts and hold state
**And** the routes live in `admin` under `/api/v1/admin`, reachable now through the CLI socket by `LocalPeer`, and by Administrator sessions and FR-23 tokens once epic 11 mounts them on the admin listener (AD-31)

**Given** a destination domain
**When** the Administrator holds it
**Then** a `queue` op records the hold, the outbound worker claims no entry for that domain, new entries for it wait, the hold survives a restart, and releasing it lets the worker resume at once

**Given** a single message
**When** the Administrator holds or releases it
**Then** only that message's entries change state, through `queue` ops

**Given** a held destination or message
**When** an attempt to it is already in flight
**Then** that attempt completes and records its outcome, and no further attempt starts until release

**Given** a held entry
**When** its expiry time passes
**Then** it expires as an unheld entry would, with the story 8.4 report `[ASSUMPTION: a hold does not stop the expiry clock]`

**Given** an unheld entry or domain waiting for its next retry
**When** the Administrator runs retry now
**Then** its next attempt is set to now and the attempt follows the usual TLS policy and limits; retry now on a held entry is refused with the reason

**Given** every hold, release and retry action
**When** it commits
**Then** it carries an `audit::entry` in the same batch, naming the actor (AD-18)
**And** the queue size gauges by state are exported (NFR-26)

### Story 8.6: Delete queued messages and search every Delivery record

As an Administrator,
I want to delete queued messages with or without a non-delivery report and search every outbound Delivery record,
So that I can clean up after an incident and answer "did my mail leave?" for Users as well as Sending identities.

**Covers:** FR-43 (delete with or without report, report only to authenticated local senders, search of every outbound Delivery record, searching a User's mail audited), FR-27 (no backscatter), AD-13, AD-18

**Acceptance Criteria:**

**Given** a queued message
**When** the Administrator deletes it without a report through `tabellarius admin queue delete <id>` or the matching `/api/v1/admin` route
**Then** its queue entries are removed by a `queue` op, its body in `queue/blobs/` is released, and each Delivery record ends with status `canceled`
**And** a bulk delete by destination domain requires an explicit confirmation flag on the CLI `[ASSUMPTION: --yes]`

**Given** a queued message submitted by an authenticated local User
**When** the Administrator deletes it with a report
**Then** that User receives a non-delivery report through the story 8.4 path stating the message was deleted by the Administrator

**Given** a queued message from a Sending identity, a system message or any origin other than an authenticated local User
**When** the Administrator deletes it with a report
**Then** no report is sent to anyone and the Delivery record notes that the report was suppressed `[ASSUMPTION: forwarded mail gets the FR-16 rule in epic 9]`

**Given** Delivery records of Users and of Sending identities
**When** the Administrator searches by recipient, sender, time range and status through `tabellarius admin delivery search` or `/api/v1/admin/delivery-records`
**Then** both kinds are returned, and each record opens with its attempts, receiving host, source address, TLS details, policy used and decoded answer (FR-51)
**And** a search or open that returns or shows a User's Delivery record is written through `audit::record` before the results are served ("audit before act", AD-18)

## Epic 9: Filtering rules and forwarding

A User's Sieve rules and vacation replies run at delivery; mail is forwarded through User Forwarding, Sieve redirects and Aliases or Catch-all rules with external targets, with SRS, never forwarding spam and never producing backscatter; and an external redirect target, from any channel, stays inactive until the User confirms it with re-authentication. Forwarded mail is made durable in `queue.db` before the `250` (AD-8 inbound record, AD-27 intents). The web pages that upload scripts, set vacation and Forwarding and confirm redirects are Account portal screens (FR-71) built on web sessions (FR-22) in epic 11; this epic ships the engine and the step-up-gated service calls they use.

**Estimate:** 1 to 1.5 weeks

### Story 9.1: Interpret Sieve scripts in the `sieve` crate

As a User,
I want my Sieve scripts, including those imported from Modoboa, to be understood by the server with the extensions they use,
So that my rules keep working after the move.

**Covers:** FR-29 (supported extensions, CPU and step limits, imported scripts run unchanged when they use only supported extensions), FR-13 (tag available through `subaddress`), NFR-17, AD-2, AD-15, CR-1 (RFC 5228, 5230, 5429 and the extension RFCs)

**Acceptance Criteria:**

**Given** a script that requires only `fileinto`, `envelope`, `imap4flags`, `vacation`, `copy`, `body`, `variables`, `subaddress`, `relational`, `date`, `mailbox`, `reject` and `ereject`
**When** `sieve::compile` parses it
**Then** it returns a compiled script
**And** a `require` of any other extension (for example `regex`, `editheader`, `enotify`) fails compilation with the extension and line named

**Given** the parser epic 6 uses to report unsupported imported scripts `[ASSUMPTION: epic 6 created the parser and extension list in the sieve crate for its report]`
**When** this story extends it into an interpreter
**Then** the importer report and `sieve::compile` read one extension list, and a PR-tier test asserts they agree

**Given** a compiled script and a message view (envelope with the plus-address detail, headers, decoded body parts, the evaluation time and zone, and a mailbox-existence answer, all passed in)
**When** `sieve::evaluate` runs
**Then** it returns an ordered list of actions (keep, `fileinto` with `:create`, `:flags` and `:copy`, `redirect` with `:copy`, `discard`, `reject`, `ereject`, `vacation` with its parameters, flag changes) and performs no I/O, reads no clock and uses no randomness (AD-2 L1 purity)
**And** `envelope :detail "to"` returns the plus-address tag of FR-13, with `+` as separator

**Given** the RFC examples for each supported extension `[ASSUMPTION: an own corpus written from the RFC examples, since Pigeonhole's test suite is copyleft]`
**When** the PR-tier test suite runs them
**Then** every expected action list matches, including `relational` comparisons with `i;ascii-numeric`, `variables` modifiers, `date` and `currentdate` with zones, and runtime errors falling back to implicit keep (RFC 5228)

**Given** the limits in `types::limits` for script size `[ASSUMPTION: 64 KB]`, nesting depth, evaluation steps, variable size and `body` text `[ASSUMPTION: 1 MB of decoded text, as FR-62]`
**When** a script or a message exceeds one of them
**Then** evaluation stops with `LimitExceeded` and returns no partial action list
**And** `:matches` patterns are matched in time linear in input size, with a PR-tier test on adversarial `*?*?*` patterns

**Given** the `sieve` crate
**When** the PR tier runs
**Then** a fuzz target for `compile` and `evaluate` runs in the fuzz smoke step (AD-2)

### Story 9.2: Store a User's script and run it at delivery

As a User,
I want my active Sieve script to file, flag, keep, discard or reject my incoming mail at delivery,
So that my mail is sorted before any client sees it.

**Covers:** FR-29 (rules run at delivery, `reject` and `ereject` semantics, limit fallback, imported scripts run unchanged), FR-13 (tag available to rules), FR-31 (filtering rules never train), AD-4, AD-5, AD-8, AD-17, AD-20, AD-28, NFR-4

**Acceptance Criteria:**

**Given** the `filters` crate
**When** this story lands
**Then** it registers the `filters` op family in `account.db` with `PutSieveScript`, `ActivateSieveScript` and `DeleteSieveScript`, one active script per account `[ASSUMPTION: a single active script, as ManageSieve semantics]`, and registers the tables in the AD-17 lifecycle registry (kept until the User deletes them)
**And** `filters::put_script(actor, account, name, source)` compiles the script before building the op and refuses an invalid one with line and reason; the Account portal route that calls it comes with epic 11

**Given** scripts the epic 6 importer stored
**When** the account's next delivery runs
**Then** each script is compiled; one that compiles runs unchanged, and one that does not is reported in the import report and not run `[ASSUMPTION: compiled lazily on first use]`

**Given** an inbound message for an account with an active script
**When** `delivery::deliver` runs for an origin that applies Sieve (inbound SMTP and the outbound worker's local recipients, not import and not notification, AD-28)
**Then** the script is evaluated after the spam verdict is computed and before the reply (AD-8, AD-20), and its outcome is resolved before the delivery op is built (AD-5)
**And** `fileinto` adds the membership, `fileinto :create` creates a missing Mailbox in the same account batch, `fileinto` into a missing Mailbox without `:create` falls back to implicit keep with the error recorded, flags from `imap4flags` become message keywords with RFC 9979 names, and `discard` stores nothing and records the outcome
**And** implicit keep files to the Inbox, or to Junk when the verdict says Junk; an explicit `fileinto` overrides a Junk verdict `[ASSUMPTION: explicit fileinto wins, as with Pigeonhole when the spam filter runs first]`

**Given** a membership added by Sieve, including `fileinto "Junk"`
**When** the spam learner reads the op log
**Then** it does not train, since the op's origin is not `User` (FR-31, AD-20)

**Given** a `reject` or `ereject` action and a transaction with one RCPT that resolves to one target
**When** the end of data is reached
**Then** the message is refused at SMTP time with the script's reason, stripped of CR and LF and capped in length `[ASSUMPTION: 550 5.7.1 and a 200-character cap]`

**Given** a `reject` or `ereject` action for one target of a transaction with several targets, or for a local recipient reached after `250` through the outbound worker
**When** the action runs
**Then** the message is discarded for that target and a Delivery record notes it, and no rejection message is ever sent after acceptance (AD-8)

**Given** a script that exceeds a limit of story 9.1
**When** it runs at delivery
**Then** the message is filed as if no rule had run (Inbox, or Junk per its verdict), and `tabellarius_sieve_limit_exceeded` is incremented

**Given** a `redirect` to an address that resolves to a local Mailbox account
**When** the action runs
**Then** the message is answered `250` only after the `queue.db` inbound record and its body are durable, then delivered through `delivery::deliver` by an idempotent intent (AD-8, AD-27)
**And** a `redirect` to an external address is not executed until stories 9.4 and 9.5, and the message follows implicit keep

**Given** the NFR-4 inbound throughput gate with an active script of typical size on every account
**When** the nightly tier runs it
**Then** the pipeline still sustains 10 messages per second on 2 cores without queue growth

### Story 9.3: Send vacation replies within RFC 5230 limits

As a User,
I want a vacation responder, set simply or from Sieve, that answers real correspondents once a week at most,
So that people know I am away without my server replying to spam, lists or robots.

**Covers:** FR-29 (vacation responder, RFC 5230 rules, once per sender per 7 days), FR-27 (vacation reply is the only reply to an external sender, within FR-29's limits), FR-32 (vacation replies never add an address), AD-5, AD-8, AD-13, AD-17, AD-28

**Acceptance Criteria:**

**Given** `filters::set_vacation(actor, account, subject, body, start, end, active)` `[ASSUMPTION: optional start and end dates]`
**When** it is called
**Then** a `SetVacation` op stores the responder, and the responder runs as a `vacation` action after the User's active script, sharing its once-per-sender state `[ASSUMPTION: evaluation order]`; the Account portal route comes with epic 11

**Given** an inbound message to an account whose responder or script triggers `vacation`
**When** the sender is the null sender, the message carries `Auto-Submitted` with any value other than `no`, a `List-Id`, `List-Unsubscribe` or `Precedence` of `bulk`, `list` or `junk`, or its verdict files it to Junk
**Then** no reply is sent `[ASSUMPTION: the list headers that mark mailing-list mail]`
**And** no reply is sent when none of the User's addresses (or the `:addresses` list) appears in `To`, `Cc` or `Bcc`, or when the sender is one of the User's own addresses or a `MAILER-DAEMON` or `owner-` address (RFC 5230)

**Given** a sender who already received a reply under the same handle
**When** they write again within 7 days
**Then** no second reply is sent, and a `:days` value below 7 is raised to 7
**And** the once-per-sender state is op-logged in `filters`, written in the same account batch as the delivery (AD-28), and pruned by an op with an absolute cutoff (AD-17)

**Given** a reply is due
**When** the message that triggers it is accepted
**Then** `250` is answered only after the `queue.db` inbound record and its body are durable (AD-8)
**And** the reply goes through `delivery::submit` with origin `Vacation` so the account's outbound limits apply (AD-13), with `From` set to the addressed User address, `Auto-Submitted: auto-replied`, `In-Reply-To` and `References`, an empty envelope sender, and a DKIM signature at release

**Given** a vacation reply
**When** it is sent
**Then** its recipient is not added to Known correspondents or Collected recipients (FR-32)

**Given** one message to two local accounts that both have a responder
**When** it is delivered
**Then** each account replies once, and a forced kill after `250` in a PR-tier integration test still yields exactly one reply per account (idempotent intents, AD-27)

**Given** forged-sender spam that the filter files to Junk
**When** it reaches an account on vacation
**Then** the forged sender receives nothing (FR-27)

### Story 9.4: Keep external redirect targets inactive until the User confirms them

As a User,
I want any rule that sends my mail to an outside address to stay inactive until I confirm it myself with re-authentication,
So that an attacker who uploads a script or imports a rule cannot silently copy my mail.

**Covers:** FR-21 (redirect confirmation bullet, whatever channel; notification and audit of Forwarding and redirect changes from the first bullet), AD-12, AD-18, AD-31 (step-up, inactive in `filters` until confirmed), AD-32

**Acceptance Criteria:**

**Given** a script stored through any channel (the `filters` service call used by the portal upload, the epic 6 importer, and later JMAP and ManageSieve)
**When** it contains a `redirect` to an address that does not resolve to a local Mailbox account through `directory`
**Then** that target is recorded in `filters` as pending with the channel that introduced it, through a `RecordRedirectTarget` op, unless the same target is already confirmed for the account
**And** a `redirect` whose address is not a literal string (for example built from `variables`) is refused at upload, since it cannot be confirmed in advance `[ASSUMPTION]`

**Given** a pending target
**When** a message reaches the `redirect` at delivery
**Then** the redirect is not executed and the message follows implicit keep, and the User is notified once per target that a redirect awaits confirmation `[ASSUMPTION: one notification per pending target]`

**Given** a `StepUpProof`, a type only `auth` can construct after re-verifying the User's password and, when 2FA is on, a second factor within a recent window `[ASSUMPTION: 5 minutes]`; epic 11 builds it from the session's `reauthenticated_at` (AD-31)
**When** `filters::confirm_redirect(actor, account, target, proof)` is called
**Then** a `ConfirmRedirectTarget` op activates the target, and later deliveries execute the redirect
**And** no Administrator actor, CLI principal or token can construct the proof, so no one but the User can confirm (PR-tier test)
**And** the `/api/v1/account` route and the Security page that call it are mounted with web sessions in epic 11 (FR-22, AD-31)

**Given** a script edit that changes a confirmed target's address
**When** the script is stored
**Then** the new address is pending, and a confirmed target no longer referenced by any script or Forwarding is removed `[ASSUMPTION]`

**Given** a User Forwarding target set through `filters::set_forwarding(actor, account, target, keep_copy, proof)` `[ASSUMPTION: keep_copy option]`
**When** it is called with a valid `StepUpProof`
**Then** the target is confirmed at creation, since the call itself carries the re-authentication

**Given** the creation, change, confirmation or revocation of a Forwarding target or redirect
**When** it commits
**Then** `audit::record` writes the entry before the change takes effect (AD-18), and the `AlertSink` records an event targeted at the User (AD-32)

**Given** an account
**When** `filters::list_forwarding(account)` is called
**Then** it returns User Forwarding and redirect targets with their state, channel and creation time, and `filters::revoke_forwarding` removes one the User created, for the epic 11 Security page

### Story 9.5: Forward mail with SRS without forwarding spam

As a User,
I want mail sent to my address, an Alias or a Catch-all to be forwarded to an external address so that the receiving provider accepts it,
So that forwarding keeps working with Gmail and Outlook.com and never relays spam.

**Covers:** FR-16 (SRS, spam not forwarded, filed to Junk or dropped with a Delivery record, SM-5 bullet), FR-12 (Aliases and Catch-all with external targets), FR-29 (simple Forwarding target), AD-8, AD-13 (`AliasForward` origin, per-Alias limit, SRS checked at RCPT, inbound authentication results and per-hop envelope chain on the queue entry), AD-27, CR-2, SM-5

**Acceptance Criteria:**

**Given** an inbound message for an account with a confirmed User Forwarding target, a Sieve `redirect` to a confirmed external target, or an Alias or Catch-all with an external target
**When** the message is accepted
**Then** `250` is answered only after the `queue.db` inbound record and its body in `queue/blobs/` are durable, and the forward is enqueued by an idempotent intent (AD-8, AD-27)
**And** 100 forced kills after `250` in a nightly-tier test yield exactly one queued forward per target each time

**Given** a forward
**When** it is enqueued
**Then** User Forwarding and Sieve redirects go through `delivery::submit` with their origin and the account's limits, and Alias or Catch-all targets with origin `AliasForward`, the server ceiling, the warm-up cap and a per-Alias limit `[ASSUMPTION: per-Alias default equal to the per-account hourly limit]` (AD-13)
**And** the queue entry carries the inbound authentication results and the per-hop envelope chain

**Given** a forward with a non-empty envelope sender
**When** it is released
**Then** the envelope sender is rewritten to an SRS address under the forwarding domain, with a MAC from a versioned SRS key ring owned by `identity` and a timestamp, and the null sender stays null
**And** the body and existing headers are sent unchanged apart from added trace headers, so the original DKIM signature still verifies

**Given** a stored Alias target that is an external address, which the server refuses to start with until this story
**When** the server starts
**Then** the target is loaded and forwarded to, and `alias create`, `add-target` and `remove-target` take such an address (from story 2.6)

**Given** an RCPT to an SRS address
**When** it arrives on port 25
**Then** it is checked before recipient resolution: a valid MAC within its age limit `[ASSUMPTION: 21 days]` is accepted as a bounce for story 9.6, anything else is refused at RCPT

**Given** a message whose verdict is at or above the Junk threshold
**When** it would be forwarded
**Then** it is not forwarded: it is filed in the forwarding User's Junk Mailbox, or, for an Alias or Catch-all with no local Mailbox target, dropped with a Delivery record

**Given** a message whose `Received` headers exceed the hop limit `[ASSUMPTION: 30]`
**When** it would be forwarded
**Then** it is not forwarded and the loop is recorded

**Given** the e2e harness with a peer MTA that checks SPF and DKIM
**When** a DKIM-signed message is forwarded to it through each of the three forwarding paths
**Then** SPF passes on the SRS envelope domain and the original DKIM signature verifies

**Given** the CR-2 release matrix
**When** messages are forwarded to Gmail and Outlook.com addresses
**Then** they arrive with SPF passing through SRS and the original DKIM signature intact, and a placement failure while authentication passes is recorded as IP reputation (SM-5)

### Story 9.6: Handle forwarding failures without backscatter

As a User,
I want a failed forward to be reported to the original sender only when that sender is authenticated, and recorded where I can see it otherwise,
So that forwarding never sends mail to a forged address.

**Covers:** FR-16 (refusal and expiry bullet), FR-43 (forwarded mail follows FR-16 when deleted with a report), FR-27 (testable bullet across every path), AD-13, AD-32

**Acceptance Criteria:**

**Given** a forwarded entry refused permanently by the external server, or expired
**When** its inbound authentication results show aligned SPF or aligned DKIM passing
**Then** a non-delivery report goes to the original envelope sender from the envelope chain (never the SRS address) through `delivery::send_system`

**Given** the same failure when the original passed neither aligned SPF nor aligned DKIM
**When** it is handled
**Then** nothing is sent, the refusal is recorded in the Delivery history of the forward, and the `AlertSink` records an event targeted at the forwarding User `[ASSUMPTION: a User notification makes the record visible before FR-46's Delivery history page]`
**And** `queue::forwarding_failures(account)` returns these records for the epic 11 Account portal

**Given** a bounce accepted at a valid SRS address (story 9.5)
**When** it is processed
**Then** it is matched to the forwarded entry through the reference the SRS address carries `[ASSUMPTION: SRS local part carries the entry reference]` and follows the same rule; an unmatched bounce is recorded and discarded
**And** no delay notice is ever sent for forwarded mail `[ASSUMPTION]`

**Given** a forwarded entry in the queue
**When** the Administrator deletes it with a report (story 8.6)
**Then** the report follows the same rule: to the original sender only when aligned SPF or DKIM passed, otherwise recorded only

**Given** the FR-27 end-to-end suite in the e2e Docker harness
**When** forged-sender spam is sent through Sieve `reject` with one and with several recipients, a forwarding refusal, a forwarding expiry, a vacation responder, a queue deletion with report and a delivery-notification request
**Then** the forged sender's peer MTA receives no message on any path

## Epic 10: Calendars and contacts

A User syncs calendars and address books with DAVx5, iOS, Thunderbird and Apple Calendar over CalDAV and CardDAV with incremental sync, so Radicale can stop with Modoboa; and the server collects the recipients the User writes to into an editable system address book that feeds the Known correspondent signal. The work builds the `dav-proto` codec on the vendored `calcard-tab` fork, the `pim` storage and the `dav` front-end, and extends whatever minimal `pim` storage the epic 6 Radicale import left `[ASSUMPTION]`.

**Estimate:** 1 to 2 weeks

### Story 10.1: Vendor calcard and build the `dav-proto` codec

As a contributor,
I want one pure codec for WebDAV, CalDAV and CardDAV requests and for iCalendar and vCard data, with hard limits and fuzz targets,
So that every DAV byte from a client is parsed once, safely, before any service sees it.

**Covers:** FR-58 (recurrence expansion limited to 1,000 instances and a 10-year window per request), NFR-17, AD-2, AD-15, AD-24, CR-1 (RFC 4918, 4791, 6352, 6578)

**Acceptance Criteria:**

**Given** the `calcard` 0.3.14 sources
**When** they are vendored
**Then** they live in `third_party/calcard-tab` with the upstream license, a provenance header and a `THIRD_PARTY.md` row, `layers.toml` lets only `dav-proto` use them, and `cargo deny` passes (AD-24)

**Given** the `dav-proto` crate
**When** it is built
**Then** it depends only on `types` and `calcard-tab`, performs no I/O, reads no clock and uses no randomness (AD-2)
**And** it parses PROPFIND, PROPPATCH, MKCOL with a body, MKCALENDAR and the REPORT bodies `sync-collection`, `calendar-query`, `calendar-multiget`, `free-busy-query`, `addressbook-query` and `addressbook-multiget` into typed requests, and builds `multistatus` responses

**Given** an XML body with a DTD, an external entity, depth beyond the limit, more elements than the limit or more bytes than the limit in `types::limits`
**When** it is parsed
**Then** it is refused with a typed error before allocation beyond the limit, and no entity is ever resolved

**Given** iCalendar 2.0 and vCard 3.0 or 4.0 data
**When** it is validated through `calcard-tab`
**Then** a resource over the size limit `[ASSUMPTION: 1 MB]`, with more components or properties than the limits, or malformed, is refused with the RFC 4791 or 6352 precondition that names the reason

**Given** a recurring event and a requested range
**When** `dav-proto` expands it
**Then** it produces at most 1,000 instances and none beyond 10 years from the range start
**And** a `calendar-query` with `expand` that would exceed the limit fails with the RFC 4791 `max-instances` precondition, while a time-range filter that would need instances beyond the limit treats the event as matching, so a client never misses an event `[ASSUMPTION: inclusive answer at the limit]`

**Given** the crate
**When** the PR tier runs
**Then** fuzz targets for the XML request parser, the iCalendar parser and the vCard parser run in the fuzz smoke step, and a round-trip property test (parse, serialize, parse) holds

### Story 10.2: Store calendars and address books with change tracking

As a User,
I want my calendars and contacts stored encrypted in my account with every change counted,
So that any client can sync incrementally and my imported Radicale data stays mine.

**Covers:** FR-58 (incremental sync foundation), FR-60, AD-4, AD-5, AD-6, AD-8, AD-17, NFR-15, NFR-23

**Acceptance Criteria:**

**Given** the `pim` crate that epic 4 created for the Collected recipients book, and the storage the epic 6 importer added for Radicale data
**When** this story extends it with the calendar, calendar object, address book and contact tables in `account.db`
**Then** the `pim` op family has `CreateCalendar`, `UpdateCalendar`, `DeleteCalendar`, `PutCalendarObject`, `DeleteCalendarObject`, `CreateAddressBook`, `UpdateAddressBook`, `DeleteAddressBook`, `PutContact` and `DeleteContact`, and each op is applied and logged in one transaction (AD-5), with new variants added to the existing family without renumbering (AD-5 registry test)
**And** collections the epic 6 importer stored are kept with their resource names, and their data passes the story 10.1 validation or is listed in a report `[ASSUMPTION: epic 6 stored raw resources per collection]`

**Given** any `pim` op
**When** it commits
**Then** it advances the account `seq` and writes `changelog` entries, with deletion records kept 30 days and pruned by an op with an absolute cutoff (AD-6, NFR-23)
**And** the resource's ETag changes on every content change and is stable otherwise `[ASSUMPTION: ETag derived from the seq of the last change]`

**Given** a sync token made of the restore epoch and the account `seq` (AD-6)
**When** `pim::changes_since(collection, token)` is called
**Then** it returns the resources changed and deleted since that `seq`
**And** a token below the 30-day changelog floor, or from another restore epoch, is reported invalid so the client performs a full sync

**Given** two calendar objects with the same iCalendar `UID` in one calendar
**When** the second is stored under a different resource name
**Then** it is refused with the RFC 4791 `no-uid-conflict` precondition naming the existing resource

**Given** an account with no calendar or address book
**When** it first reaches CalDAV or CardDAV
**Then** a default calendar and a default address book are created by `pim` ops `[ASSUMPTION: created lazily at first DAV access]`

**Given** `pim` ops that add data
**When** they are declared
**Then** they are marked as growing storage (AD-8), so the disk reserve of FR-64 applies to them in epic 12, and resource sizes count toward the account's quota counters `[ASSUMPTION: DAV data counts toward the Mailbox account quota]`

**Given** the AD-5 replay property test and the AD-17 registry test
**When** the PR tier runs
**Then** random `pim` op sequences on two empty stores give identical logical dumps, and every `pim` table is registered with its personal-data category and retention (until the User deletes it)

### Story 10.3: Sync address books over CardDAV

As a User,
I want DAVx5, Thunderbird and iOS to sync my address books with incremental sync and an App password,
So that my contacts stay the same on every device.

**Covers:** FR-58 (CardDAV, incremental sync, hostile text fields), FR-47 (Sending identity credentials fail on DAV), FR-20, AD-12, AD-15, AD-16, AD-31, NFR-9, NFR-18, CR-1 (RFC 4918, 5397, 6352, 6578)

**Acceptance Criteria:**

**Given** the `dav` crate mounted by the binary on the web host (AD-16) `[ASSUMPTION: under /dav/]`
**When** a request arrives without credentials
**Then** it gets `401` with a `Basic` challenge, and credentials are checked by `auth::authenticate` with protocol `dav` and the TLS transport proof (AD-12, AD-31)
**And** an App password scoped `dav` is accepted, the account password only while 2FA is off, and a Sending identity credential, an Administrator account or an App password without the `dav` scope is refused with the same answer and timing as a wrong password, counted by the shared rate limiter (FR-20)

**Given** an authenticated User
**When** the client sends PROPFIND for `current-user-principal` at `/` or at the DAV root
**Then** it gets its principal URL, and the principal's `addressbook-home-set` (RFC 5397, 6352), so a manually entered server URL works before `.well-known` discovery arrives with FR-56 at `MVP-A+` `[ASSUMPTION: the principal is answered at / too]`

**Given** the User's address book home
**When** the client uses PROPFIND (depth 0 or 1), extended MKCOL, PROPPATCH on `displayname` and DELETE
**Then** each maps to `pim` ops and answers per RFC 4918 and 6352, and a `Depth: infinity` PROPFIND is refused with `propfind-finite-depth`

**Given** a contact resource
**When** the client sends GET, PUT with `If-Match` or `If-None-Match: *`, or DELETE
**Then** a stale `If-Match` or an existing resource under `If-None-Match: *` gets `412`, a valid PUT returns the new ETag, and vCard 3.0 and 4.0 are both accepted and served back as stored with `text/vcard`

**Given** `addressbook-multiget`, `addressbook-query` with `text-match`, and `sync-collection` REPORTs
**When** they run
**Then** they answer per RFC 6352 and 6578, `sync-collection` uses the story 10.2 token, an invalid token gets the `valid-sync-token` precondition, and a result larger than the page limit is truncated with `number-of-matches-within-limits` `[ASSUMPTION: page limit in types::limits]`

**Given** a request for another User's principal or collection
**When** it arrives
**Then** it gets `404`, so collection names of other accounts cannot be probed `[ASSUMPTION: 404 rather than 403]`

**Given** contact text fields, which are hostile content (FR-58)
**When** any DAV response serves a resource
**Then** it is never served as `text/html` and carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` `[ASSUMPTION: headers chosen for DAV GET]`, and no server-rendered view of contact fields exists outside the FR-67 path

**Given** the web listener limits of NFR-9
**When** a client exceeds the request body size, the per-account session cap or the idle timeout
**Then** the request or connection is refused or closed and the limit metric is incremented

### Story 10.4: Sync calendars over CalDAV

As a User,
I want DAVx5, iOS, Thunderbird and Apple Calendar to sync my calendars, including recurring events, with incremental sync,
So that my agenda keeps working when Radicale is gone.

**Covers:** FR-58 (CalDAV, incremental sync, recurrence limit, hostile text fields, no server-side scheduling), CR-1 (RFC 4791, 6578)

**Acceptance Criteria:**

**Given** an authenticated User (story 10.3 rules)
**When** the client reads the principal
**Then** it gets `calendar-home-set`, and each calendar advertises `supported-calendar-component-set` `[ASSUMPTION: VEVENT and VTODO]`, `supported-calendar-data`, `max-resource-size` and `max-instances` (1,000)

**Given** MKCALENDAR, PROPPATCH on `displayname`, `calendar-description`, `calendar-timezone` and color, and DELETE on a calendar
**When** the client sends them
**Then** each maps to `pim` ops and answers per RFC 4791

**Given** a PUT of a calendar object
**When** it holds several `UID` values, a `METHOD` property, an unsupported component or invalid data
**Then** it is refused with the matching RFC 4791 precondition (`valid-calendar-object-resource`, `supported-calendar-component`, `valid-calendar-data`), and a valid object returns its ETag and keeps its `VTIMEZONE` definitions

**Given** `calendar-multiget`, `calendar-query` with `comp-filter`, `prop-filter` and `time-range`, `free-busy-query` on the User's own calendars, and `sync-collection` REPORTs
**When** they run
**Then** they answer per RFC 4791 and 6578, with recurrence evaluated through the story 10.1 expansion and its limits

**Given** server-side scheduling, out of the MVP
**When** a client inspects the server
**Then** `calendar-auto-schedule` is not advertised, no scheduling inbox or outbox exists, and an iTIP message is never sent or processed on behalf of the User

**Given** event text fields, which are hostile content
**When** a calendar object is served
**Then** the story 10.3 response rules apply (never `text/html`, `nosniff`, sandbox CSP)

### Story 10.5: Pass CalDAVTester and the client matrix

As an Operator,
I want the CalDAV and CardDAV server checked by CalDAVTester in CI and by the real clients before each release,
So that switching off Radicale does not break a phone or a desktop calendar.

**Covers:** FR-58 (DAVx5, iOS, Thunderbird and Apple Calendar with incremental sync), CR-2, CR-3, NFR-1

**Acceptance Criteria:**

**Given** CalDAVTester in the e2e Docker harness
**When** the nightly tier runs it against the CalDAV and CardDAV features the server supports
**Then** every selected test passes, and each excluded test (scheduling, unsupported components, other out-of-scope features) is listed with its reason in the test configuration, so CR-3 stays a real gate `[ASSUMPTION: exclusion list kept in the harness, as FR-54 does for imaptest]`

**Given** the CR-2 release matrix with DAVx5 on Android, Thunderbird desktop and Android, iOS Calendar and Contacts, and Apple Calendar
**When** a recurring event with one modified instance, a plain event and a contact are created, edited and deleted on one client
**Then** each change appears on every other client after its next sync, and the server's request log shows that sync is a `sync-collection` REPORT with a token, not a full collection listing

**Given** an account imported from Radicale by epic 6
**When** DAVx5 and iOS are set up against it with an App password scoped `dav`
**Then** every imported calendar and address book appears with its events and contacts intact

**Given** the operator documentation
**When** an Operator sets up each client of the matrix
**Then** it gives the server URL to enter manually for each one, since `.well-known` and SRV discovery come with FR-56 at `MVP-A+`

**Given** the NFR-1 nightly memory gate with DAV enabled and each reference-load account holding a calendar and an address book `[ASSUMPTION: DAV data added to the reference load]`
**When** it runs
**Then** memory stays under 256 MB, and the `dav` and `pim` caches are sized only from `types::limits` with their usage exported as metrics

### Story 10.6: Edit the Collected recipients address book

As a User,
I want the system address book of everyone I wrote to visible and editable in my contacts client,
So that autocomplete offers my correspondents and I control who counts as a Known correspondent.

**Covers:** FR-59 (system address book the User can edit, used for autocomplete and the Known correspondent signal; the recording at submission landed in epic 8), FR-32 (a Junk move removes Known correspondent status; editing the book changes the signal), AD-6, AD-17, AD-28

**Acceptance Criteria:**

**Given** the Collected recipients book epic 4 created and epic 8 fills at User submission
**When** a CardDAV client lists the User's address book home (story 10.3)
**Then** Collected recipients appears as an address book whose entries are vCards with the collected address `[ASSUMPTION: one vCard per address, with the display name from the submitted header when present]`
**And** it is flagged as system: DELETE on the collection is refused with `403`, while its entries can be added, edited and deleted like those of any address book

**Given** a recipient recorded at submission
**When** the next `sync-collection` runs
**Then** the new entry is returned as a change, since the recording `pim` op advanced the account `seq` (AD-6)

**Given** a User who wrote to an external address
**When** mail from that address arrives with aligned authentication
**Then** the epic 4 relationship layer, reading `pim` address books (AD-28), treats it as a Known correspondent

**Given** the User deletes that entry over CardDAV
**When** the next message from that address arrives
**Then** it is no longer a Known correspondent unless it is in another of the User's address books

**Given** the User added an address to Collected recipients by hand over CardDAV
**When** mail from it arrives with aligned authentication
**Then** it is a Known correspondent, since FR-32 counts every address in the User's contacts

**Given** an address demoted by the epic 4 Junk-move `pim` op
**When** the User writes to it again
**Then** it regains Known correspondent status (glossary: "has not moved to Junk since"), and the CardDAV view of the book stays consistent with that status through the whole sequence `[ASSUMPTION: the demotion keeps or restores the entry per epic 4's op, and this story only exposes it]`

**Given** messages sent with origins other than a User submission (vacation, Sieve redirect, Forwarding, Alias forward, notification, `delivery::send_system`)
**When** the e2e suite inspects Collected recipients after each
**Then** no entry was added (FR-32)

**Given** the AD-17 registry
**When** the PR-tier registry test runs
**Then** Collected recipients stays registered as personal contact data kept until the User deletes it, with account deletion (FR-61, epic 12) as its other deletion path

## Epic 11: Account security, admin console and portal

Administrators and Users manage accounts and their security from the Admin console and the Account portal: Administrator accounts, 2FA, the Security page, web sessions, the Admin API and CLI tokens, and safe rendering of message content. Every console or portal screen story needs the `bmad-ux` contract; the API-first stories do not.

**Estimate:** 2 to 3 weeks

### Story 11.1: Complete the frontend workspace with the portal and the shared catalog

As a contributor,
I want one pnpm workspace with a shared UI package and one EN/FR catalog, built and embedded into the binary,
So that the Admin console and the Account portal ship inside the single binary with one toolchain, one set of strings and gated npm dependencies.

**Covers:** AD-25, AD-24 (npm policy, Lorica dashboard embedding and CSP nonce), AD-16 (app shell CSP nonce), NFR-8, NFR-28, NFR-29, NFR-31, NFR-32

**Acceptance Criteria:**

**Given** the `frontend/` workspace story 4.16 created with the `ui` and `admin` packages, Node 26.14.0 and pnpm 12.26.0 pinned through `packageManager` and `.nvmrc`
**When** this story lands and `pnpm install --frozen-lockfile` and the workspace build run
**Then** `frontend/` also holds the `portal` and `webmail` packages, all built with Svelte 5.60.2, Vite 8.4.1 and TypeScript 6.0.3
**And** `admin` and `portal` build a signed-out app shell that imports its components and strings from `ui`, and `webmail` is a workspace member with its build and typecheck wired and no views yet `[ASSUMPTION: the empty webmail package fixes the workspace shape now; its views arrive with the Webmail]`
**And** `svelte-check` and the frontend unit tests run in the PR tier and fail the build on any error

**Given** `cargo build` with `SKIP_FRONTEND_BUILD` unset and the `build.rs` of story 4.16
**When** `build.rs` runs
**Then** it builds every SPA, the new ones included, and `build.rs` embeds hashed, precompressed files into the binary
**And** with `SKIP_FRONTEND_BUILD` set, the Rust build succeeds on a machine without Node and the SPA routes answer `404` instead of failing at startup

**Given** a request for a hashed asset and a request for an app shell
**When** the server answers
**Then** the hashed asset carries `Cache-Control: immutable` and the precompressed variant matching `Accept-Encoding`
**And** the app shell carries a CSP with a per-request nonce, two consecutive requests get different nonces, and an inline script without the nonce does not run (browser test)
**And** the embedding and nonce code copied from Lorica carries a provenance header and a `THIRD_PARTY.md` row, ported to aws-lc-rs where it uses crypto

**Given** the shared catalog
**When** a string key is used in an SPA or in a Rust crate
**Then** both read it from the one EN/FR catalog [ASSUMPTION: the Rust side reads the compiled catalog through `types`, the only crate every layer may depend on]
**And** a PR-tier check fails on a key used but missing in EN, on a parameter set that differs between the EN and FR entries of one key, and on a user-facing literal string outside the catalog in `admin`, `portal` or `ui` `[ASSUMPTION: literal check by lint]`
**And** a missing FR entry falls back to EN, as NFR-29 allows for MVP-A surfaces
**And** a server-generated text stored as a message code with parameters renders in French for an account whose language is French and in English otherwise

**Given** the npm supply-chain gates story 4.16 added
**When** the PR tier runs over the extended workspace
**Then** `pnpm install --frozen-lockfile`, `pnpm audit --prod` and a license check against the same allow list as `deny.toml` all pass, and the frontend dependencies appear in the CycloneDX SBOM next to the Rust ones
**And** the shipped bundles have no runtime dependency other than `svelte` `[ASSUMPTION: the AD-24 preference for zero runtime dependencies is enforced as an allow list of one]`

**Given** the Deferred choice of a component library
**When** this story closes
**Then** the decision is recorded in the operator and contributor docs with its WCAG 2.2 AA support and maintenance check, or the decision to build the components in `ui`

**Given** a release build with every asset embedded
**When** the size check runs in CI
**Then** the binary is under 80 MB (NFR-8)
**And** a browser smoke test loads both app shells in the current and previous Firefox, Chromium and WebKit `[ASSUMPTION: Chromium stands for Chrome and Edge, WebKit for Safari]` in the e2e Docker harness

### Story 11.2: Turn on TOTP two-factor authentication with recovery codes

As a User,
I want to enable TOTP and receive recovery codes,
So that a stolen account password alone no longer opens my account on any protocol.

**Covers:** FR-18 (MVP-A bullets), FR-10 (2FA reset bullet; sign-in after a reset link on a 2FA account), FR-20, FR-60 (TOTP seeds), AD-10, AD-12, AD-18, AD-5

**Acceptance Criteria:**

**Given** the TOTP primitive story 7.7 added to `crypto` for the first Administrator
**When** a User's TOTP code is computed or verified
**Then** that same primitive is used, on aws-lc-rs HMAC, and passes the RFC 6238 test vectors `[ASSUMPTION: SHA-1, 6 digits, 30-second step, one step of clock drift accepted]`
**And** no other TOTP or HMAC crate appears in `cargo deny` output

**Given** a User with 2FA off
**When** `auth` starts an enrollment
**Then** it generates a random seed, keeps it sealed behind an opaque `crypto` handle and returns the provisioning URI once
**And** 2FA becomes active only when a valid code for that seed is confirmed, in one `auth` op batch that carries an `audit::entry`
**And** confirmation issues recovery codes, shown once, stored with the fast keyed hash and key generation used for App passwords (AD-9) and each usable once `[ASSUMPTION: 10 codes]`
**And** the seed never appears in logs, problem details or an op payload in clear

**Given** a TOTP code that was just accepted
**When** the same code is presented again within its window
**Then** it is refused `[ASSUMPTION: RFC 6238 replay protection]`
**And** every failed code counts toward the FR-20 rate limiter keyed by account and IP prefix, and a wrong code costs the same time as a wrong password

**Given** a User with 2FA on
**When** a client presents the account password on IMAP, SMTP submission or DAV
**Then** `auth::authenticate` refuses it with the same reply and timing as a wrong password
**And** an App password scoped to that protocol still succeeds
**And** the integration test covers all three protocols before and after enabling 2FA
**And** the sessions of these protocols that the account password had opened before 2FA was turned on end with the commit, through their grants (story 3.3), and those of App passwords go on

**Given** an Administrator resets a User's 2FA (FR-10)
**When** the reset op commits
**Then** the TOTP seed and every recovery code of that account are removed, the action is audited with the Administrator as actor, and a User-targeted event is raised through the `AlertSink` (AD-32)

**Given** a Mailbox account with 2FA enabled through this story, whose password an Administrator then reset with an Activation link redeemed through `auth::activate` (story 3.1)
**When** its User next signs in
**Then** `auth` accepts the new password only together with a TOTP or recovery code of the untouched seed, refuses the old password, and IMAP, SMTP submission and DAV still refuse the account password
**And** when an Administrator also reset the account's 2FA before the next sign-in, the new password alone is accepted, the account reads as 2FA off, and a new enrollment starts as for a new account (test for both cases)

**Given** the new `auth` op variants (enable, disable, regenerate recovery codes, reset)
**When** the PR-tier registry and replay property tests run
**Then** no `(family, variant)` collides and replay onto an empty store gives the same logical dump

### Story 11.3: Sign in to the web host with protected sessions

As a User,
I want to sign in on the Web host with a session that other sites and the Content origin cannot use,
So that my session cannot be stolen by script or ridden by a forged request.

**Covers:** FR-22, FR-20, FR-18 (web sign-in with 2FA), AD-31, AD-12, AD-16, NFR-20

**Acceptance Criteria:**

**Given** the `auth` crate
**When** this story lands
**Then** `auth` generalizes the labeling-scoped sessions of story 4.16 into User and Administrator sessions that carry `reauthenticated_at`, and owns the principal type and the only session extractor
**And** session creation and idle renewal are journal class in `global.db`, while every revocation (sign-out, password change, reset, suspension, disable, delete, re-sign-in ending the old session) is an op-logged `auth` op committed before the reply, deleting by session id or raising a per-account session epoch that every session is checked against (AD-31)
**And** the binary applies the `http` guard layer of story 4.16 to every router it mounts on the Web host and the admin listener

**Given** a User with 2FA off, then on
**When** they post their address and password to the `/api/v1/account` sign-in route, plus a TOTP or recovery code when 2FA is on
**Then** the route authenticates through `auth::authenticate` with the web protocol and the TLS transport proof
**And** it sets a session cookie that is `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/` and has no `Domain` attribute
**And** the cookie value is random and only a keyed hash of it is stored, with its key generation (AD-9) `[ASSUMPTION: 256-bit value]`

**Given** a wrong password, an unknown address, a wrong code, an App password or a Sending identity credential
**When** it is posted to the sign-in route
**Then** the answer and its timing are the same in every case, and the attempt counts toward the FR-20 limiter
**And** a limited source gets a wait, never a CAPTCHA, puzzle or cognitive test (FR-20)

**Given** a User session
**When** it stays unused for 7 days, or 30 days pass since sign-in
**Then** the next request answers `401` and clears the cookie (FR-22 assumed timeouts, registered as settings with those defaults)
**And** a suspended or closed account's sessions stop working on their next request

**Given** a User session
**When** requests arrive on it
**Then** the idle timer is renewed only by the activity route (at most once a minute per session, called by the Account portal and later the Webmail on key and pointer input) and by state-changing requests that pass the guard; `GET` requests, requests carrying the polling header, push connections and their reconnects never renew it (AD-31, FR-22)

**Given** a state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`), with or without a session cookie, pre-session sign-in and Activation link redemption routes included
**When** it lacks the custom request header, or its `Origin` differs from the serving host, or its `Origin` is the Content origin
**Then** the guard refuses it with `403` before the handler runs
**And** the only requests the guard does not check are those authenticated by an `Authorization` header and carrying no session cookie, and the RFC 8058 one-click unsubscribe POST (AD-31)
**And** a request carrying both a session cookie and an `Authorization` header is refused, and a request authenticated by `Authorization` is never also authenticated by a cookie
**And** a cross-site sign-in POST without the header is refused, so a forged form cannot sign a browser into another account (login CSRF test)
**And** a CORS preflight never receives `Access-Control-Allow-Credentials`
**And** the guard offers an `Origin` check for push routes, tested on a fixture `GET` upgrade route, for the push endpoints that later protocols add

**Given** every router the binary mounts
**When** the PR-tier router test runs
**Then** it fails on any route that does not declare exactly one authenticator class from the closed enum in `http` (AD-31: `Session`, `PreSession`, `Authorization`, `SignedUrl`, `Public`, `LoopbackOps`, `Port80`), on a `Public`, `SignedUrl`, `LoopbackOps` or `Port80` route that answers anything but `GET` or `HEAD` other than the RFC 8058 POST, on any state-changing route outside the guard other than `Authorization` routes and the RFC 8058 POST, on a `Session` route not using the `auth` extractor, and on a class mounted outside its listener (`LoopbackOps` only on the admin listener, `Port80` only on port 80)
**And** later stories that add a route without a session (content origin, MTA-STS, autoconfig, first-run, labeling link, health and metrics, ACME HTTP-01, JMAP, DAV) declare its class instead of adding an exemption
**Given** a signed-in User
**When** they post their password (and a code when 2FA is on) to the step-up route
**Then** the session's `reauthenticated_at` is set
**And** a route marked sensitive answers `403` with a step-up problem code when `reauthenticated_at` is older than the step-up window `[ASSUMPTION: 5 minutes]`

**Given** an Activation link redemption through `auth::activate` after which `auth` opens a session, for a User or an Administrator
**When** the redemption has set the password and completed every second factor the account requires at that moment (none for an account with 2FA off, the TOTP enrollment confirmation for a new Administrator)
**Then** the session `auth` creates carries `reauthenticated_at` set to the redemption time, so the step-up check passes within the step-up window without a separate step-up (AD-31)
**And** a redemption that opens no session (a reset link on an account with 2FA on, story 3.1) sets nothing, and a session opened by redemption is otherwise an ordinary session for timeouts and revocation
**And** an `auth` integration test with the manual `Clock` checks the step-up decision on such a session right after redemption and again after the step-up window, expecting a pass then the step-up problem code

**Given** a signed-in User
**When** they sign out
**Then** the session is revoked server-side by an op-logged `auth` op before the reply, and replaying the old cookie answers `401`
**And** a forced kill right after the sign-out reply, repeated in a PR-tier integration test, never brings the session back after restart

### Story 11.4: Administrator accounts on the loopback admin listener

As an Administrator,
I want to create further Administrator accounts that always use 2FA and can sign in only to the admin listener,
So that the server is managed by named, strongly authenticated people and a lost device never locks it out.

**Covers:** FR-11 (onboarding through the Activation link, the link through the SSH tunnel, own password change, password reset by another Administrator or root, reset link on a 2FA account), FR-17 (rules for Administrator passwords), FR-69 (pre-session routes authenticated by their credential or token), FR-22 (Administrator timeouts, activity reporting, re-sign-in before the absolute limit, password change under step-up), FR-89 (root password reset command), AD-12, AD-16 (admin listener origin), AD-18, AD-30, AD-31, NFR-20, NFR-23, NFR-25

**Acceptance Criteria:**

**Given** a default bootstrap file
**When** `serve` starts
**Then** the admin listener binds the loopback interface only
**And** a non-loopback admin address without the explicit exposure setting makes the admin listener refuse to start with a journal message naming the setting, while the other listeners run (fail closed) `[ASSUMPTION: exposure is a separate bootstrap key next to the listener address]`
**And** an exposed admin listener serves only TLS built by `tls`, or plain HTTP from a configured trusted proxy (FR-8) `[ASSUMPTION]`
**And** the operator documentation describes remote access through an SSH tunnel or a reverse proxy

**Given** the routers the binary mounts
**When** the PR-tier CI test runs
**Then** `/api/v1/admin` is mounted only on the admin listener and the CLI socket, and every admin route requested on the Web host answers `404`
**And** a route test enumerates every admin listener route and fails on any route that answers without authentication, including from loopback, unless its declared authenticator class (story 11.3, AD-31) is `PreSession` (Administrator sign-in and Activation link redemption, each authenticated by the credential or token it carries and under the state-change guard, FR-69), `Public` (app shell, hashed assets and `GET /api/v1/public/presentation`) or `LoopbackOps` (`/health/live` and `/health/ready` with component status only, and metrics behind their scoped token), whose responses must contain no account identifier

**Given** an Administrator signed in with 2FA, or a `LocalPeer` on the CLI socket
**When** they create an Administrator account
**Then** `directory` records an account of type Administrator with no address, no Mailbox and no `account.db`, and `auth` issues its Activation link (story 3.1: single-use, 72 hours, shown once to the creating Administrator, a new link invalidating the previous one), in one batch with an `audit::entry`
**And** the link is built from the admin listener's one configured origin (bootstrap key, default `http://127.0.0.1:<port>`), the same origin the state-change guard expects, and the console activation path; the route also returns an `ssh -L` tunnel command that maps that same local port to the listener, so the creating Administrator hands over both (FR-11, AD-16) `[ASSUMPTION: the command names the server host name as the SSH target]`
**And** when a setting exposes the admin listener, the link uses the configured origin and no tunnel command is returned
**And** no password is generated or shown: the link is redeemed only through the Activation link redemption route of `/api/v1/admin` on the admin listener, where the new Administrator chooses a password under the FR-17 rules (stories 3.1 and 3.11), then must enroll TOTP before any other admin route answers

**Given** an Administrator account
**When** it signs in on the admin listener
**Then** the sign-in always requires a TOTP or recovery code, and its session expires after 15 minutes idle or 8 hours absolute (FR-22 assumed timeouts)
**And** the idle timer is renewed only by the activity route and by state-changing requests that pass the guard; `GET` requests, background polling and push connections never renew it, and a session-status route reports the remaining idle and absolute time for the console warnings of story 11.10 (FR-22, AD-31)
**And** the activity route, distinct from polling, renews the idle timer when the console reports key presses or pointer input, and accepts at most one report a minute per session; a second report within the minute renews nothing `[ASSUMPTION: once a minute]`
**And** before the absolute limit, a re-sign-in route that takes the password and a TOTP or recovery code within the signed-in session issues a new session id with a new absolute limit and ends the old session (FR-22)
**And** its credentials are refused on IMAP, SMTP submission, DAV and the Web host sign-in by the acceptance matrix, with the same answer as a wrong password (integration test per protocol)
**And** a Mailbox account credential is refused on the admin listener sign-in

**Given** a signed-in Administrator
**When** they post their password and a TOTP or recovery code to the admin step-up route
**Then** the session's `reauthenticated_at` is set, as for a User (story 11.3), and the admin routes marked sensitive, password change included, answer `403` with the step-up problem code outside the step-up window

**Given** a signed-in Administrator within the step-up window
**When** they change their own password with the current password and a new one
**Then** the new password follows the FR-17 rules (stories 3.1 and 3.11), their other sessions end, and the change is audited and notified to them (FR-11, FR-22)

**Given** an Administrator account whose password is forgotten
**When** another Administrator signed in with 2FA resets it, or root runs `tabellarius admin administrator reset-password <name>` on the host
**Then** `auth` issues a new Activation link with the tunnel command as above, invalidating any earlier link, the target's sessions end at once, and an audit entry names the actor; the CLI command is accepted only from `LocalPeer { uid: 0 }` and refuses the service user
**And** redeeming that link on an Administrator account with 2FA on only sets the password: the TOTP seed and recovery codes stay, no session opens, and the next sign-in on the admin listener asks for the new password and a TOTP or recovery code, unless root also ran the 2FA reset below, in which case the sign-in forces a new enrollment (integration test for both cases)

**Given** the single Administrator role (FR-11 assumption)
**When** one Administrator disables or deletes another
**Then** the change is audited and its sessions end at once
**And** disabling or deleting the last active Administrator account is refused `[ASSUMPTION]`

**Given** any session ending in this story (own password change, reset by another Administrator or root, disable, delete, 2FA reset, re-sign-in ending the old session)
**When** it is acknowledged
**Then** it is an op-logged `auth` revocation committed before the reply (story 11.3, AD-31), and a forced kill right after the reply never brings an ended session back after restart

**Given** every mutating `/api/v1/admin` handler
**When** the PR-tier audit test drives each one
**Then** each takes an `Actor { principal, reason, client }` and produces exactly one audit entry naming that actor: in the same batch for a `global.db` op, through `audit::record` before the effect otherwise (AD-18)

**Given** a lost TOTP device
**When** root runs the Administrator 2FA reset command on the host
**Then** the CLI socket accepts it only from `LocalPeer { uid: 0 }` and refuses the service user
**And** the Administrator's TOTP seed, recovery codes and sessions are removed, an audit entry names `LocalPeer { uid: 0 }`, and the next sign-in forces a new enrollment

### Story 11.5: Admin API tokens and local command-line access

As an Administrator,
I want scoped, expiring, revocable API tokens, and a command line that only the service user and root can reach,
So that automation can manage the server without a shared password and every use leaves a trace.

**Covers:** FR-23, AD-30, AD-31, AD-18, NFR-25

**Acceptance Criteria:**

**Given** an Administrator session with 2FA
**When** they create a token with a label, one or more scopes and an expiry
**Then** the token is shown once, stored with a fast keyed hash and its key generation (AD-9) and owned by that Administrator, with an audit entry
**And** scopes come from a closed list and an expiry is mandatory `[ASSUMPTION: scopes per admin API area plus read-only; 90-day maximum expiry]`
**And** a token or a `LocalPeer` cannot create a token `[ASSUMPTION: FR-23 "created by an Administrator signed in with 2FA" read as a session only]`

**Given** a token in the `Authorization` header on the admin listener
**When** it calls a route outside its scopes
**Then** the answer is `403`
**And** an expired or revoked token answers `401` on the first request after revocation
**And** disabling or deleting the owning Administrator revokes all their tokens `[ASSUMPTION]`

**Given** a token holding every scope
**When** it calls any route that creates, changes or deletes an Administrator account, the Administrator password reset included, or changes any 2FA setting of any account
**Then** the answer is `403` whatever its scopes (PR-tier test over every such route), so no API token can issue an Administrator Activation link (FR-11)

**Given** any request authenticated by a token
**When** it completes
**Then** the token's last use time and source are updated, each mutating request writes an audit entry naming the token and its owner, and each read is logged in the journal with the token id `[ASSUMPTION: reads go to the journal, not the audit log]`

**Given** the admin Unix socket
**When** `serve` creates it
**Then** it is owned by the service user with mode `0600`
**And** a connecting peer whose uid, read from the socket's peer credentials, is neither the service user nor 0 is closed before any request is read, even if the file mode was loosened
**And** every mutating CLI action is audited under `LocalPeer { uid }` of the invoking system user, and root-only actions refuse any uid other than 0

**Given** an Administrator session
**When** they list tokens
**Then** each shows its label, scopes, expiry, creation date and last use, and can be revoked

### Story 11.6: Render message content safely in the web interfaces

As a User or an Administrator,
I want every piece of message content the console or the portal shows to render sanitized in a sandboxed frame served from the Content origin,
So that a hostile message cannot run script, read my session or reach the network.

**Covers:** FR-67 (remainder after epic 4: account-bound rendering, attachments, corpus, Content origin domain), FR-22 (Content origin refusal), AD-16, AD-31

**Acceptance Criteria:**

**Given** the `ui` package
**When** a screen shows message content
**Then** it uses the one message frame component: an iframe on a signed Content origin URL whose `sandbox` attribute omits `allow-scripts`
**And** no screen renders message HTML in an application origin (a PR-tier check fails on any other use of raw HTML insertion in `admin`, `portal` or `ui`) `[ASSUMPTION: enforced by lint]`

**Given** `content`
**When** it signs a URL for an object
**Then** the URL is bound to a principal (an account, or the Shadow sample as in epic 4) and the object, and expires after 10 minutes (FR-67 assumption)
**And** an expired URL, a URL with any byte altered, and a URL of another account's object answer `403` (integration test)
**And** `/api/v1/account` issues URLs only for the signed-in account's own objects, and `/api/v1/admin` only for objects an MVP-A console screen shows (the Shadow sample)

**Given** a response from the Content origin
**When** the browser loads it
**Then** its CSP allows no script source and no destination other than signed URLs of the Content origin, and remote resources stay blocked by the URL rewriting function
**And** the Content origin sets no cookie, and no request to it carries a session cookie (browser test)
**And** a credentialed state-changing request from the Content origin to the Web host or to the admin listener is refused by the guard

**Given** an attachment
**When** it is opened
**Then** it is served from the Content origin with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, active types (HTML, SVG, XML) served as `application/octet-stream` `[ASSUMPTION]`, and never rendered as active content in an application origin

**Given** the corpus of known webmail XSS and CSS-exfiltration payloads
**When** each payload is rendered through the frame in Firefox, Chromium and WebKit in the e2e Docker harness (nightly tier)
**Then** a script sentinel never fires and the network log shows no request to any host other than the Content origin

**Given** the Content origin setting
**When** the Operator sets it to a separate registrable domain
**Then** the host set (AD-16) uses it for certificates, routing and expected DNS records
**And** the documentation explains the default subdomain choice and its limits

### Story 11.7: Manage password, 2FA and App passwords in the Account portal

As a User,
I want to sign in to the Account portal and manage my password, 2FA and App passwords there,
So that I can secure my account and connect my devices without asking the Administrator.

**Covers:** FR-71 (password, 2FA, App passwords), FR-10 (Activation link page), FR-18, FR-19, FR-21 (re-authentication for web changes), FR-17 (password rules in every password field), FR-22 (activity reporting), AD-31, NFR-28, NFR-29
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Account portal on the Web host
**When** a User signs in
**Then** the portal asks for the password, then for a TOTP or recovery code when 2FA is on, and a failure never says whether the account exists
**And** every string comes from the catalog, with English complete

**Given** an unused, unexpired Activation link (story 3.1)
**When** its holder opens it on the Web host
**Then** the activation page, an auth card, names the address only, takes a new password under the FR-17 rules with a live checklist, a Show toggle and paste allowed, states that the Administrator never sees the password, then offers 2FA and lands the User, signed in, on Connect a device (EXPERIENCE.md, Activation flow)
**And** the session opened by the activation, once the password is set and any 2FA enrollment the User chose is confirmed, counts as a fresh re-authentication (story 11.3), so creating the first App password on Connect a device within the step-up window asks for no step-up, while the same action after the window asks for it (browser test for both)
**And** a used, expired or replaced link shows the expired-link page with its cause and next step and no detail of the invited account, and the page and its answers are identical whether or not the account exists (FR-20)
**And** the expired-link page never names the Administrator who issued the link: link records do not outlive their use or expiry (story 3.1, NFR-23), so the page always shows the "Ask your administrator for a new invitation link." variant of EXPERIENCE.md and cannot tell a once-valid token from a forged one

**Given** an account with 2FA on and an Activation link issued by a password reset
**When** its holder opens the link and chooses a new password
**Then** the activation page sets the password only and sends the User to sign in with the new password and a TOTP or recovery code before the portal opens, unless an Administrator also reset the account's 2FA, in which case it offers 2FA as for a new account (FR-10)
**And** a browser test covers a reset link on an account with 2FA off and on an account with 2FA on

**Given** a signed-in User
**When** they change their password
**Then** the portal requires step-up and the current password, checks the new one against the FR-17 rules, stores it through the FR-17 hash, and ends the account's other web sessions through the durable revocation of story 11.3 `[ASSUMPTION]`

**Given** a signed-in User in the portal
**When** they press keys or move the pointer
**Then** the portal reports activity through the story 11.3 activity route at most once a minute, since background fetches never renew the session (FR-22, AD-31)

**Given** a User with 2FA off
**When** they open the portal
**Then** it encourages enabling 2FA with a dismissible prompt `[ASSUMPTION: prompt on the overview at each sign-in]`
**And** enrollment shows the QR code and the manual key, confirms a code, then shows the recovery codes once with a way to save them

**Given** a User with 2FA on
**When** they disable 2FA or regenerate recovery codes
**Then** the portal requires step-up, regeneration invalidates every previous code, and disabling restores password acceptance on IMAP, SMTP and DAV

**Given** a signed-in User after step-up
**When** they create an App password with a device label and one or more protocol scopes among those the server serves
**Then** the App password is shown once with at least 128 bits of entropy
**And** the list shows each App password's label, scopes, creation date, last use time and last use protocol
**And** revoking one makes its next authentication fail

**Given** the portal flows above
**When** the browser end-to-end suite runs in the e2e Docker harness
**Then** activation, sign-in, 2FA enrollment, App password creation and revocation pass in Firefox, Chromium and WebKit
**And** they pass on the phone layout at 360 CSS pixels wide and still complete at 320 CSS pixels without loss of function (NFR-28)

### Story 11.8: See and revoke persistence on the Security page

As a User,
I want one Security page that lists my web sessions, App passwords, Forwarding and filtering-rule redirects, and to be told of every change to them,
So that an attacker who got in once cannot keep access without me seeing it.

**Covers:** FR-21 (MVP-A bullets except redirect confirmation, done in epic 9), FR-71 (Security page), NFR-25, NFR-28, AD-18, AD-31, AD-32
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User
**When** they open the Security page
**Then** it lists their web sessions (device summary, creation, last activity, current session marked), App passwords, the Forwarding they created, each filtering-rule redirect with its state (active or awaiting confirmation), and every Alias or Catch-all whose targets include both their account and an external address
**And** each Administrator-created entry is read-only and names the Administrator who created it [ASSUMPTION: `directory` keeps the creating principal on Aliases and Catch-all rules]

**Given** an entry the User created
**When** they revoke it after step-up
**Then** a session ends at once through the durable revocation of story 11.3 (a crash after the reply never brings it back), an App password fails its next authentication, User Forwarding stops, and a redirect is deactivated while the rest of the script keeps running `[ASSUMPTION]`
**And** the `/api/v1/account` route refuses with `403` any attempt to revoke an Administrator-created entry

**Given** any of these events, from any channel (portal, CLI, Sieve upload, import): Forwarding or a redirect created or changed, an App password created, the password changed, 2FA changed or disabled, recovery codes regenerated, a web sign-in from a new device
**When** the event commits
**Then** a User-targeted event is raised through the `AlertSink` (AD-32) and an audit entry naming the account by pseudonym is written (AD-18)
**And** an integration test per event asserts both, and that the notification text renders from the catalog in the account's language
**And** "new device" means a web sign-in from a browser without the account's known-device marker [ASSUMPTION: a long-lived `__Host-` device cookie; protocol clients show through App password last use]

**Given** the Security page in the browser end-to-end suite
**When** it runs at 360 and at 320 CSS pixels wide
**Then** listing and revoking each kind of entry passes on the 360-pixel phone layout and completes at 320 pixels without loss of function (NFR-28)

### Story 11.9: Manage vacation, Forwarding, filtering rules and the Spam metric in the Account portal

As a User,
I want to set my vacation reply, my Forwarding and my filtering rules, and see my Spam metric with the reasons behind each verdict,
So that I manage my mail flow and see the filter working without a desktop client.

**Covers:** FR-71 (vacation responder, Forwarding, filtering rules, Spam metric), FR-29 (Account portal part), FR-33 (Account portal display), FR-34 (Account portal display), FR-21 (re-authentication), FR-67, NFR-28
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User
**When** they set or clear a vacation responder with its text and optional dates
**Then** the change goes through `filters` and the RFC 5230 limits of FR-29 apply to the replies

**Given** a signed-in User after step-up
**When** they set a Forwarding target to an external address
**Then** the target is active at once, because the step-up is the confirmation (FR-21: changes made on the web require re-authentication; story 9.4), and the change is notified and audited
**And** removing the target stops Forwarding at once

**Given** a signed-in User
**When** they upload a Sieve script
**Then** a script that does not parse is refused with the line and reason, a script using an extension outside the FR-29 list is refused naming the extension, and a script over the size limit in `types::limits` is refused with `413`
**And** an accepted script with an external redirect is active except for that redirect, which awaits confirmation

**Given** a signed-in User
**When** they open the Spam metric page
**Then** it shows, per ISO week, missed spam and false positives, with Known correspondent false positives counted separately (FR-34)
**And** each counted message opens its stored score, the layers that fired and the decision (FR-33), and its content renders through the story 11.6 frame `[ASSUMPTION: the counted messages are the portal's only message-content surface in MVP-A]`

**Given** the vacation, Forwarding, filtering rules and Spam metric pages in the browser end-to-end suite
**When** they run at 360 and at 320 CSS pixels wide
**Then** each page's tasks pass on the 360-pixel phone layout and complete at 320 pixels without loss of function (NFR-28)

### Story 11.10: Admin console shell, Administrator accounts, settings and the audit log

As an Administrator,
I want to sign in to the Admin console, manage Administrator accounts and API tokens, edit settings and read the audit log,
So that I run the server from one place and can prove who changed what.

**Covers:** FR-68 (Administrator accounts, settings, audit log, settings-audit bullet), FR-11 (Administrator activation page, link handed over with the tunnel command, own password change on the console Security page, reset by another Administrator), FR-17 (password rules), FR-22 (Administrator idle and absolute-limit warnings, activity reporting), FR-23 (token screen), PRD §7 (console direction and status colors), FR-2 (console keeps showing an overridden check), FR-3 (protection statement), NFR-25, NFR-28, AD-18, AD-23
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the console on the admin listener
**When** an Administrator signs in
**Then** TOTP is always asked, and an expired session returns to sign-in
**And** status uses the uniform colors of PRD §7 (green passing, orange warning, red failing, neutral grey for unknown or not yet checked; unknown is never orange), always with the state word, and every destructive action asks for confirmation
**And** the console follows the calm-contemporary direction of DESIGN.md, with the compact table density on long operational lists
**And** at 320 CSS pixels wide every view of this story reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28), tested in the browser end-to-end suite

**Given** a new Administrator's Activation link (story 11.4)
**When** they open it through the SSH tunnel to the admin listener
**Then** an auth card takes a password under the FR-17 rules (Password field), then TOTP enrollment comes before any other page
**And** for a reset link on an Administrator account with 2FA on, the card sets the password only and returns to sign-in, which asks for the password and a TOTP or recovery code (stories 3.1 and 11.4)

**Given** a signed-in Administrator
**When** their session is 2 minutes from the 15-minute idle limit
**Then** a dialog takes focus on "Stay signed in", is announced assertively, and renews the session when chosen; background polling never renews it (FR-22)
**And** key presses and pointer input in the page are reported through the story 11.4 activity route at most once a minute, so an Administrator typing in a long form is never shown the idle warning

**Given** a signed-in Administrator
**When** their session is 2 minutes from the 8-hour absolute limit
**Then** the same dialog, announced assertively, offers "Sign in again" in place with the password and a code, through the story 11.4 re-sign-in route
**And** after a successful re-sign-in the page stays as it was, with unsaved form input kept in memory, never in browser storage and never for secret fields; where input cannot be kept, the warning names what would be lost (EXPERIENCE.md, Time limits)
**And** a browser test fills a form, crosses the absolute-limit warning, signs in again and submits the form with its input intact

**Given** the console Security page
**When** a signed-in Administrator changes their own password
**Then** the page asks for step-up when the window has passed, then the current password and a new one in the Password field under the FR-17 rules, and their other sessions end (story 11.4)

**Given** the overview
**When** it loads
**Then** it shows every Preflight check that failed and was overridden (FR-2) and the Master key protection statement for this host, with or without a TPM (FR-3)

**Given** the Administrator accounts and API tokens screens
**When** an Administrator creates, disables or deletes an Administrator, or creates or revokes a token
**Then** each action calls the story 11.4 and 11.5 routes, tokens are shown once, and the last-Administrator refusal is explained
**And** a new Administrator's Activation link appears once in the Invitation link panel as for a Mailbox account (story 11.11), together with the SSH tunnel command to hand over with it, and the row shows the pending link's expiry with a New link action
**And** a Reset password action on another Administrator's row issues a new Activation link the same way and states that their sessions end (story 11.4)
**And** an optional send to an external address goes out as in story 11.11, from the `postmaster` address of the oldest Hosted domain by creation, since Administrator accounts have no Hosted domain of their own; with no Hosted domain yet, the send option is absent and the link is only shown (AD-13)

**Given** the settings screen
**When** it loads
**Then** it lists each registered setting with its reason, safe default, bounds, whether a change needs a restart, and whether it weakens security (AD-23)
**And** an edit is validated by `config` before the op is built, a value out of bounds is refused with the bound named, and a security-weakening change needs explicit confirmation and stays marked in the list
**And** a setting change from the console, the admin API or the command line produces one audit entry naming its actor (integration test over the three channels)

**Given** the audit log screen
**When** an Administrator filters by time, actor, action or target
**Then** matching entries show, accounts named by pseudonym and resolved to an address only while the pseudonym map still holds it
**And** the screen shows the result of verifying the MAC chain over the retained entries, as `tabellarius admin audit verify` of story 2.2 computes it
**And** without a webhook or external notification address configured, the screen warns that checkpoints are not anchored off the host, and states that tamper evidence does not resist root on the host

### Story 11.11: Manage domains, accounts, Aliases and Catch-all in the Admin console

As an Administrator,
I want to manage Hosted domains, Mailbox accounts, quotas, Aliases and Catch-all rules from the console,
So that day-to-day directory work needs no command line.

**Covers:** FR-68 (Hosted domains, Mailbox accounts, Aliases, Catch-all rules, quotas), FR-9, FR-10 (Activation links in the console), FR-12, FR-15 (setting the quota), AD-12 (link in the URL fragment), AD-13 (Activation link mail through `delivery::send_system`), AD-18 (pseudonymized target address), NFR-24, NFR-28
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the domains screen
**When** an Administrator adds, verifies or removes a Hosted domain
**Then** verification runs the FR-4 record checks and shows each record's result
**And** a removal while Mailbox accounts, Aliases or Sending identities use the domain is refused with the blocking items listed
**And** the `postmaster` and `abuse` routing is shown and cannot be removed

**Given** the accounts screen
**When** an Administrator creates, suspends, renames or deletes a Mailbox account, resets its password or 2FA, sets its quota or grants a Send-as address
**Then** each action goes through the existing `/api/v1/admin` handlers [ASSUMPTION: earlier epics exposed their Administrator operations as `/api/v1/admin` handlers on the CLI socket, per AD-31]
**And** deletion states that the account closes at once and refuses inbound mail with a permanent answer
**And** the quota is shown with current usage

**Given** an account creation or a password reset
**When** it commits
**Then** no password field exists for the Administrator: the Activation link of story 3.1 appears once in the Invitation link panel with Copy, a QR code and an optional send to an external address the Administrator types, stating its expiry and that the Administrator never sees the password (FR-10)
**And** the account row shows the pending link and its expiry until it is used, and its New link action invalidates the previous link
**And** the optional send goes through `delivery::send_system` from the `postmaster` address of the account's Hosted domain (AD-13); the link travels in the URL fragment (AD-12)

**Given** an optional send of an Activation link to an external address
**When** `admin` sends it
**Then** the message is enqueued only after the link commit and is not an intent, since the plaintext link is never stored; a crash between the two leaves a pending link without mail, shown pending on the account row for the Administrator to issue a New link (AD-13)
**And** it is submitted with `NOTIFY=NEVER` and `RET=HDRS`, and its body in `queue/blobs/` is deleted at delivery or at expiry, so no bounce or later queue read returns the link
**And** the link never enters a log at any level, a Delivery record or the audit entry; the audit entry names the target address only by its keyed pseudonym, and the pseudonym map row of that external address is linked to the account and deleted with it (AD-18, FR-10, NFR-24)
**And** an integration test sends a link to a test peer, then scans the journal output, the Delivery record, the audit entry and `queue/blobs/` after delivery and finds the token in none of them

**Given** the Aliases and Catch-all screens
**When** an Administrator creates an Alias with local or external targets, or a Catch-all rule
**Then** an Alias with an external target is marked as Forwarding, and a second Catch-all rule for one domain is refused

**Given** several selected accounts
**When** the Administrator resets their passwords
**Then** the action is audited and the console shows the issued Activation links once: one panel for one account, one list for several accounts with Copy per row and a download of the list (FR-10)

**Given** every screen of this story in the browser end-to-end suite
**When** it is rendered at 320 CSS pixels wide
**Then** it reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

### Story 11.12: Manage Sending identities, Delivery history, the queue and DKIM keys in the Admin console

As an Administrator,
I want to manage Sending identities, search Delivery history, handle Suppression lists and the outbound queue, rotate DKIM keys and search the rejection log from the console,
So that I can answer "why did this mail not arrive" in a few clicks.

**Covers:** FR-68 (Sending identities with Delivery history and Suppression lists, outbound queue, DKIM keys, rejection log), FR-27, FR-39 (release a suspension), FR-40, FR-43, FR-47, FR-48, FR-50, FR-51, NFR-28
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Sending identities screen
**When** an Administrator creates, suspends or deletes an identity, or edits its credentials, allowed senders, source IP allowlist, type and limits
**Then** each change is applied and audited, a new credential is shown once, and a suspended submission (FR-39) is released with one action

**Given** the Delivery history screen of an identity
**When** an Administrator searches by recipient, time and status and opens a Delivery record
**Then** the record shows each attempt with the receiving host, source address, TLS details, policy used and the decoded remote answer (FR-51)
**And** for a suppressed recipient it shows the answer or unsubscribe that created the entry and its expiry if it has one

**Given** the Suppression list screen
**When** an Administrator searches and removes an entry
**Then** the removal is audited and the next submission to that recipient is accepted

**Given** the queue screen
**When** an Administrator views the queue by destination domain, holds or releases a destination or a message, retries now, or deletes a message with or without a non-delivery report
**Then** each action follows FR-43, the report goes only to authenticated local senders, and every action is audited
**And** a search of Delivery records of a User's mail writes an audit entry before results are returned

**Given** the DKIM keys screen
**When** an Administrator rotates a domain's keys
**Then** the new selectors and their DNS records are shown, and a domain whose imported RSA key was too short to be kept is shown without an RSA key, with the action that creates one (FR-40)

**Given** the rejection log screen
**When** an Administrator searches it by time, sender, recipient or reason
**Then** every SMTP-time refusal of the retention window is found (FR-27)

**Given** every screen of this story in the browser end-to-end suite
**When** it is rendered at 320 CSS pixels wide
**Then** it reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

### Story 11.13: Watch DNS, certificates, reputation services, spam and imports in the Admin console

As an Administrator,
I want to see DNS check results, certificates, reputation services and trust lists, each account's Spam metric, the Shadow mode report with labeling, and import reports in the console,
So that I can follow the Cutover gate and the filter's health without the command line.

**Covers:** FR-68 (DNS check results, certificates, reputation services, trusted-forwarder and Trusted relay lists, Spam metric of each account, Shadow mode report and labeling, import reports), FR-5, FR-6 (expiry warning), FR-26, FR-34, FR-35, FR-36, FR-67, FR-72, NFR-22, NFR-28, AD-14
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the DNS and certificates screens
**When** they load
**Then** each Hosted domain shows each record's last check result with the expected and published values, and a check can be run on demand (FR-5)
**And** each certificate shows its host names, key type and expiry, with a warning 14 days before expiry without a successful renewal (FR-6)

**Given** the reputation services screen
**When** it loads
**Then** it lists each enabled service and every other outside contact from the egress registry with what each query discloses and its terms (FR-36, NFR-22)
**And** an Administrator can enter a commercial-tier key, and the change is audited

**Given** the trust lists screen
**When** an Administrator adds or removes a trusted-forwarder sealer or a Trusted relay address
**Then** the shipped defaults are marked as such and every change is audited

**Given** the Spam metric screen
**When** it loads
**Then** it shows each account's missed spam and false positives per ISO week, with Known correspondent false positives separate (FR-34)

**Given** the Shadow mode screen
**When** the Operator opens the report and the labeling queue
**Then** the report shows missed spam per week, false positives, Known correspondent false positives and, per layer, the share of messages it could not evaluate (FR-35)
**And** proposed messages render through the story 11.6 frame and a label is saved per message, replacing the epic 4 minimal labeling view

**Given** the import reports screen
**When** it loads
**Then** each import job shows its report, including the accounts that still have no password (FR-72)

**Given** every screen of this story in the browser end-to-end suite
**When** it is rendered at 320 CSS pixels wide
**Then** it reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

## Epic 12: Data stays safe

Quotas are enforced, the disk never fills silently, consistency is checked and repaired, backups run, accounts are deleted and destroyed cleanly, the audit log gets signed checkpoints and is pruned past retention, a restore onto a fresh host passes a drill, and a User or the Administrator can export an account. Story 12.8 was added after the breakdown and sits before story 12.6, which depends on it.

**Estimate:** 1 to 2 weeks

### Story 12.1: Enforce quotas at delivery and report them over IMAP

As a User,
I want my storage quota enforced with temporary errors and reported to my mail client, with a warning before I reach it,
So that a full account never loses mail and I know when to clean up.

**Covers:** FR-15 (MVP-A bullets, IMAP side), FR-54 (quota freed on destruction), AD-5 (quota admission in `prepare`), AD-8, AD-28, AD-32, CR-1 (RFC 9208)

**Acceptance Criteria:**

**Given** an account with a quota and its quota counter in `account.db`
**When** `delivery::deliver` builds the delivery op
**Then** quota admission is resolved inside the account writer's `prepare` step, serialized with `apply`, against the counter `[ASSUMPTION: usage counts each message's RFC 5322 size once, whatever its number of memberships]`

**Given** an inbound SMTP transaction with `SIZE` declared above a recipient's remaining quota
**When** the client sends `RCPT TO` for that recipient
**Then** the server answers `452 4.2.2` for that recipient and accepts the others

**Given** an account already at or over its quota
**When** the client sends `RCPT TO` for it, with or without `SIZE`
**Then** the server answers `452 4.2.2` for that recipient and accepts the others, so after one delivery that pushed the account over quota the next message is refused at `RCPT`

**Given** an inbound message without `SIZE`, whose only target is one over-quota account
**When** the end of data is reached
**Then** the server answers `452 4.2.2` and nothing is stored

**Given** a message accepted through a `queue.db` inbound record (several targets, AD-8)
**When** one target account is over quota at fan-out after the `250`
**Then** the message is still delivered to that account, overshooting the quota by at most the maximum message size (owner-confirmed reading of FR-15, AD-8), the event is recorded, and the User and the Administrator are notified through the `AlertSink`; nothing is sent back to the sender

**Given** an IMAP `APPEND` that would exceed the quota
**When** the server processes it
**Then** it answers `NO [OVERQUOTA]` and stores nothing

**Given** an account crossing 80 percent, then 95 percent of its quota
**When** the crossing delivery commits
**Then** one User-targeted event is raised per threshold `[ASSUMPTION: re-armed when usage falls back below the threshold]`
**And** the notification is delivered by `delivery::deliver` with origin `Notification`, which skips quota admission, so it arrives even when the account is over quota

**Given** an IMAP client
**When** it sends `GETQUOTAROOT INBOX` and `GETQUOTA`
**Then** the `STORAGE` usage and limit match the counter used by admission
**And** after a message is destroyed from Trash the reported usage drops by its size

**Given** an Administrator lowering a quota below current usage
**When** the change commits
**Then** no stored mail is removed and new mail is refused as above

### Story 12.2: Protect the store when the disk runs low

As an Operator,
I want the server to refuse new mail with temporary errors before the data volume fills, while reads and Administrator actions keep working,
So that a full disk never corrupts the store or loses an acknowledged message.

**Covers:** FR-64, FR-90 (disk threshold events), NFR-11, AD-8 (disk reserve), AD-32

**Acceptance Criteria:**

**Given** the data volume with free space below the reserve (setting, default 10 percent or 2 GB whichever is larger, FR-64 assumption)
**When** an SMTP client starts a transaction on port 25
**Then** the server answers a temporary `452 4.3.1` `[ASSUMPTION: at MAIL FROM, so no data is transferred]`
**And** IMAP `APPEND` answers `NO` with a temporary response code `[ASSUMPTION: [UNAVAILABLE]]`, an Account portal upload answers `507`, and an import pauses with a report line

**Given** free space below the reserve
**When** a User reads, flags, moves or expunges mail, or an Administrator acts, or an audit or notification op runs
**Then** it succeeds, because each op declares whether it grows storage and only growing ops from external input are refused

**Given** a message already acknowledged with `250` through a `queue.db` inbound record
**When** its fan-out meets the reserve
**Then** the inbound record is held and retried for a bounded time with a Delivery record, and never bounced to the sender

**Given** free space below the hard floor (registered in `types::limits`)
**When** any write is attempted
**Then** every writer stops writing, reads keep serving, and `notify` dispatches the fatal alert from memory to the webhook and the journal (AD-32)
**And** writes resume without a restart once space is freed above the floor

**Given** free space falling past 20 percent, then 15 percent (FR-64 assumption)
**When** the free-space monitor samples the volume
**Then** one deduplicated alert per threshold is raised through the `AlertSink` to the Administrator channels

**Given** the nightly forced-kill loop (NFR-11)
**When** it runs mixed writes while the test volume reaches the reserve and then the hard floor
**Then** no acknowledged message or committed change is lost, no store is corrupted, and recovery time is reported

### Story 12.3: Check and repair store consistency

As an Operator,
I want a consistency check that verifies message files against metadata, the search index, quota counters and a decryption sample, and repairs what can be rebuilt,
So that I know the store is sound after a crash, a disk incident or a restore.

**Covers:** FR-65, FR-68 (last consistency check result), AD-26 (check), AD-30 (lock and socket), AD-17, NFR-28 (console view)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md) for the Admin console view only

**Acceptance Criteria:**

**Given** `serve` running
**When** the Operator runs `tabellarius check`
**Then** the command goes through the admin Unix socket, reads through the read pools, and applies repairs as ops through the writers while the server keeps serving
**And** with the lock free, `tabellarius check` runs offline against the data directory

**Given** fixtures with a deleted blob, a blob with one flipped byte, message rows missing their index rows, an unreferenced blob and a wrong quota counter
**When** the check runs
**Then** it reports each: the missing blob and the failed authentication as unrepairable with the account and message named, the index rows rebuilt, the unreferenced blob left to the 24-hour blob collection, the counter corrected by an op [ASSUMPTION: a `store` repair op]
**And** a second run reports the store clean apart from the unrepairable items

**Given** an inbound record that is open and whose body or envelope is damaged or missing, so that its accounts can never get their copies (from story 2.12)
**When** the check runs
**Then** it reports the record as unrepairable, with the accounts that still wait
**And** a command of the Operator ends it, with an audit entry: the accounts that wait get the outcome of a copy that was lost, the intent is completed, the alert ends, and the record no longer makes a replay refused

**Given** the decryption sample
**When** the check runs
**Then** it decrypts a random sample of blobs and pages per account through `crypto` handles and reports any authentication failure `[ASSUMPTION: sample size is a setting; a full mode decrypts every blob]`

**Given** derived tables (search index, Bayes tokens and spam statistics)
**When** the check finds a builder version mismatch or a divergence
**Then** it rebuilds them with their versioned builder; the server-wide spam statistics, made of the accounts, are emptied and made again by their daily job (from story 4.11)

**Given** a finished run
**When** its result is recorded in the `global.db` consistency check results (journal)
**Then** the command exits non-zero when an unrepairable item remains
**And** the Admin console shows the last result with its date, the items found, the repairs made and the remaining failures

**Given** the console view of the last result in the browser end-to-end suite
**When** it is rendered at 320 CSS pixels wide
**Then** it reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

### Story 12.4: Back up the server to an off-host target

As an Operator,
I want encrypted full and incremental backups, daily by default, to a directory that common backup tools can copy,
So that a lost host or a bad upgrade never loses my mail.

**Covers:** FR-63 (MVP-A bullets except restore), FR-3 (Master key never in backups), FR-87 (snapshot before migration), FR-90 (backup failure event), AD-26 (manifest), AD-5 (retention), AD-9, AD-22, NFR-23

**Acceptance Criteria:**

**Given** `serve` running with mail arriving
**When** a backup starts
**Then** every writer pauses between transactions while the manifest records every store's `seq`, the open intents and the referenced blob set, then writers resume, and the pause is measured and reported
**And** encrypted store snapshots and op-log tails are copied from those positions, and each blob is copied once by content address before the manifest is sealed
**And** a message acknowledged after the barrier is absent from this backup and present in the next

**Given** the backup sets
**When** they are written
**Then** account sets are sealed under keys derived from the account DEK and server sets under the server DEK, through `crypto` handles
**And** `server.keys` is copied into the set as the KEK-sealed file it is, outside the server-DEK seal, and the manifest lists it with its digest and the server DEK generations it holds, so a restore can unwrap the server DEK before opening the server set (AD-9, AD-26)
**And** `shadow/` and `spool/` are excluded, and a test asserts that no KEK material appears anywhere in the target
**And** every file is written to a temporary name and renamed, and never changes after the manifest is sealed, so `rsync` or a backup tool copies a consistent set

**Given** a previous full backup
**When** an incremental backup runs
**Then** it copies the op-log tails since the previous manifest, the blobs not yet in the target and the current `server.keys`, outside the server-DEK seal as in a full set

**Given** a set being made and a message in transit whose body its manifest names
**When** the record of the message closes, which deletes its body at once (story 2.12)
**Then** the set still gets the body: while a set is made, the deletions of queue blobs are held, or left to the blob collection and its grace
**And** a test closes a record between the manifest and the copy of the blobs, and no manifest names a body that its set lacks

**Given** a server DEK rotation between a full backup and an incremental one
**When** the chain is restored
**Then** the `server.keys` copy of the incremental set holds every server DEK generation that the chain's sets are sealed under, and a server DEK rotation never runs during a backup barrier

**Given** a finished backup
**When** the manifest and blob set are read back and verified
**Then** the backup is marked verified, op-log retention (AD-5) may advance to it, and a verification failure raises a backup-failure alert through the `AlertSink`

**Given** the default schedule
**When** days pass
**Then** a backup runs daily and 14 daily copies are kept, and a copy is never pruned while a retained incremental depends on it `[ASSUMPTION]`
**And** the Operator can run `tabellarius backup` through the admin socket at any time

**Given** a backup target on the same filesystem as the data directory
**When** it is configured or a backup starts
**Then** the backup is refused, naming the reason, unless the Operator set the explicit override, which is an audited setting change

**Given** a schema migration about to run on any store kind, including lazily migrated account databases
**When** the migration runner starts
**Then** it takes a backup in this format first, and refuses to migrate when the target is unavailable (AD-22)
**And** marking a backup verified records its snapshot position for each store it covers through `Store::record_verified_snapshot` (from story 1.14)
**And** the initial `OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT` and `CONSUMER_LAG_ALERT_ENTRIES` thresholds in `types::limits` are revisited once backups run on their schedule (from story 1.14)

### Story 12.5: Delete and destroy a Mailbox account

As an Administrator,
I want a deleted Mailbox account to close at once, stay recoverable for a grace period, then be destroyed everywhere outside backups,
So that deleted Users' data is really gone and I can tell when it is gone from backups too.

**Covers:** FR-61, FR-10 (deletion bullet), AD-26 (destruction), AD-9 (shredding), AD-12 (destruction job in `admin`), AD-17, AD-18 (tombstones, pseudonym map), AD-27, NFR-23, NFR-28 (console view)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md) for the Admin console view only

**Acceptance Criteria:**

**Given** an Administrator deleting a Mailbox account
**When** the deletion commits
**Then** the account is closed at once (sign-in refused, inbound mail refused with a permanent "mailbox disabled" answer) and a destruction intent is registered in `global.db` with a date after the grace period (setting, default 7 days, FR-61 assumption)
**And** the Admin console shows the destruction date and the date by which the deletion is complete in backups, which is the expiry of the last retained backup that will contain the account

**Given** an account in its grace period
**When** an Administrator cancels the deletion
**Then** the account returns to its previous state with all its data, the intent is closed, and the cancellation is audited

**Given** the grace period has ended
**When** the destruction job in `admin` runs
**Then** one `global.db` batch removes the account's `directory` and `auth` rows (addresses, credentials, sessions, App passwords, TOTP material) with an audit entry carrying a destroyed-account tombstone, and the account's DEK generations and blob-id key are destroyed in the keyring
**And** `accounts/<id>/` is removed, the account's Delivery history is removed from `queue.db`, and its spam vote rows are removed so server-wide reputation no longer counts them
**And** its hosted addresses are removed from other accounts' Collected recipients through per-account intents, idempotent on the intent id
**And** its pseudonym mapping is deleted, so audit entries keep only the pseudonym
**And** so are the mappings of its addresses, those included that entries about another account hold because that account was granted one of them to send as (from story 2.5)
**And** queued outbound mail the account submitted is deleted without a report `[ASSUMPTION]`
**And** the open alerts about its database are cleared, since nothing checks that database again (from story 2.3)
**And** it is no longer the target of an Alias nor a Catch-all, and an Alias it was the last target of goes with it, since the server does not start with an Alias that has no target (from story 2.6)

**Given** a destroyed account
**When** the PR-tier test dumps every store and lists the data directory
**Then** no row, file or live key names the account, except audit entries under its pseudonym
**And** every table registered with a personal-data category in the AD-17 registry has a deletion hook exercised by this test
**And** the account of the test had contacts in its address books, Collected recipients included, and none of `address_books`, `contacts` and `contact_addresses` is left of it (from story 4.3)

**Given** the purge has committed
**When** the next verified backup snapshot of `global.db` and `queue.db` completes
**Then** their op logs are truncated below the older of that snapshot and every consumer watermark, and only then is the destruction marked complete
**And** a consumer whose watermark stays behind raises an alert

**Given** a forced kill at each step of destruction
**When** the server restarts
**Then** the open intent completes at startup without repeating a done step (integration test)
**And** an id allocated afterwards never equals the destroyed account's id

**Given** the console view of a deleted account, with its destruction dates and the cancel action, in the browser end-to-end suite
**When** it is rendered at 320 CSS pixels wide
**Then** it reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)
**And** the consumer watermark rows naming the account as a source (`account/<id>` in `global.db` and `queue.db`) are deleted with the account (from story 1.14)
**And** an open intent targeting the account, which can only fail from then on (`StoreError::UnknownAccount`), is settled with the account, together with the account's applied-intent records (from story 1.16)

### Story 12.8: Sign audit checkpoints and prune the audit log past retention

As an Operator,
I want the audit log sealed by periodic signed checkpoints that list destroyed accounts, and pruned past retention without breaking verification,
So that tampering is detectable, old entries do not outlive their retention, and a restore can re-apply deletions from checkpoints kept off the host.

**Covers:** NFR-25 (periodic signed checkpoints, pruning past retention without breaking verification), NFR-23 (audit entries kept to their retention), NFR-11, AD-18 (Checkpoints, Signing key, Pruning), AD-9 (signer handle, `server.keys`), AD-10 (Ed25519 through aws-lc-rs), AD-5, AD-17, AD-26 (checkpoints kept for restore), AD-30 (root-only key rotation), AD-32
**Prerequisites:** Story 12.4, Story 12.5

**Acceptance Criteria:**

**Given** a `server.keys` with no audit checkpoint signing key generation, as on every data directory created before this story, the interim host's of story 2.14 included
**When** `serve` starts
**Then** `crypto` generates a random Ed25519 key pair through aws-lc-rs, not derived from any DEK, and `store` adds it to `server.keys` as generation 1, the private key sealed under the current KEK generation and the public key beside it, by the atomic replace (temporary file, fsync, rename) (AD-9, AD-18)
**And** a data directory created from now on gets generation 1 when `server.keys` is created
**And** the private key is held only as an opaque `crypto` signer handle with no byte access and no `Debug` (compile-fail tests), and a scan of the journal, `global.db` and a backup set finds no private key bytes outside the KEK-sealed `server.keys`

**Given** the setting `audit.checkpoint.interval`, registered with its reason, bounds and a 24-hour default `[ASSUMPTION: bounds of 1 hour to 7 days]`
**When** the interval elapses, changed live without a restart
**Then** the `audit` background job reads the committed chain head, signs a checkpoint naming the chain position and head MAC it covers, the MAC key generation, the destroyed-account tombstones since the previous checkpoint and its signing key generation, then submits a `RecordCheckpoint` op carrying the signature, so `apply` reads nothing outside its transaction (AD-5)
**And** each checkpoint is raised through the `AlertSink` as a checkpoint event (AD-32), shown by `tabellarius admin alerts list`
**And** a checkpoint carries entity ids, positions and key generations only: no pseudonym mapping, no address and no message content

**Given** accounts destroyed by story 12.5 between two checkpoints
**When** the next checkpoint is produced
**Then** it lists each destroyed account's tombstone by entity id, and a checkpoint with no destruction since the previous one lists none

**Given** checkpoints and the chain
**When** the Operator runs `tabellarius admin audit verify`
**Then** every retained checkpoint's signature is verified with the public key of its generation in `server.keys`, and the MAC chain is verified from the oldest retained checkpoint to the head
**And** a checkpoint with any byte altered, or signed by a generation `server.keys` does not hold, fails verification naming that checkpoint
**And** the Admin console audit log screen shows the latest checkpoint's time and the verification result from it

**Given** an audit log whose end was altered, so that the server refuses every audited change (story 2.2)
**When** the Operator runs the root-only command that starts a new chain, with a reason
**Then** the broken entries stay as they are, a signed checkpoint names the break and what verified before it, the new chain starts from that checkpoint, and audited changes work again
**And** `tabellarius admin audit verify` keeps reporting the break

**Given** the Operator runs `tabellarius admin audit checkpoints export <dir>` `[ASSUMPTION: subcommand name]`
**When** it completes
**Then** every retained checkpoint is written to the directory as one self-contained file holding the checkpoint, its signature and its signing key generation, which is the input `tabellarius restore` takes as off-host checkpoints, and an existing file is never overwritten with different content

**Given** audit entries past their NFR-23 retention, declared per entry category in the AD-17 registry
**When** the prune job runs
**Then** one `audit` op with an absolute cutoff removes entries only up to the latest checkpoint position at or before the cutoff, so the retained chain verifies from that checkpoint (NFR-25)
**And** entries older than their retention but after the last checkpoint stay until a checkpoint covers them, and `audit verify` passes after every prune (test with the manual `Clock`)

**Given** checkpoints older than every retained audit entry
**When** the prune job runs
**Then** a checkpoint is kept while a retained audit entry or a retained backup set (story 12.4) predates it, so a restore of the oldest retained backup can still verify the checkpoints after it (AD-26), and is pruned afterwards

**Given** root runs `tabellarius keys rotate-checkpoint-key` `[ASSUMPTION: subcommand name]`
**When** it completes
**Then** a new signing key generation is added to `server.keys` by the atomic replace, a checkpoint is produced at once, signed by the outgoing generation and naming the new public key, later checkpoints are signed by the new generation, and every earlier public key stays in `server.keys` for verification
**And** the action is audited before it takes effect (AD-18), and a caller whose uid is not 0 is refused (AD-30)

**Given** a forced kill between signing a checkpoint and the `RecordCheckpoint` commit, or during a prune
**When** `serve` restarts
**Then** the job signs again from the committed head, no chain position is covered by two recorded checkpoints, and `audit verify` passes (nightly forced-kill loop, NFR-11)

**Given** the checkpoint table and the `RecordCheckpoint` and prune ops
**When** the PR tier runs
**Then** the table is registered in the AD-17 registry with its class and retention, and the replay property test covers the new op variants
**And** `crypto` gains the `KeyKind` of the checkpoint signing key and its signer handle, and `store` accepts the `server.keys` entry of code 3, reserved and refused until this story, carrying the public key after the wrapped private key (from story 1.7)

### Story 12.6: Restore onto a fresh host with a new restore epoch

As an Operator,
I want to restore my backups onto a fresh host with the Recovery bundle and my off-host audit checkpoints,
So that a dead host costs me hours, not my mail, and deleted accounts never come back.

**Covers:** FR-63 (restore, SM-2 verification), SM-2, UJ-7, FR-3, FR-53 (UIDVALIDITY exception), NFR-25 (checkpoints verified at restore), AD-18, AD-26 (restore, epoch, deletions), AD-6, AD-27, AD-30
**Prerequisites:** Story 12.8 (signed audit checkpoints and their export); owner confirmation of the AD-26 UIDVALIDITY change at a full restore epoch, an exception to FR-53 (spine Deferred)

**Acceptance Criteria:**

**Given** a fresh host with the package installed, an empty data directory and the lock free
**When** the Operator runs `tabellarius restore` with the backup set, the Recovery bundle and the directory of off-host audit checkpoints
**Then** it verifies every manifest and blob set of the chain (full plus incrementals) before writing, and refuses a set that does not verify, naming the file
**And** it refuses a non-empty data directory or a held lock `[ASSUMPTION: restore targets an empty data directory]`

**Given** a Recovery bundle missing a KEK generation the backup needs
**When** restore starts
**Then** it stops before writing anything and names the missing key generation

**Given** a verified chain
**When** restore applies it
**Then** the server DEK is unwrapped from the `server.keys` copy carried outside the seal of the latest set, with a KEK generation from the Recovery bundle, before any server set is opened, and the manifest MAC is checked under that server DEK (AD-9, AD-26)
**And** each store snapshot is applied with its op-log tail up to the manifest position, and the open intents recorded in the manifest are re-applied

**Given** the restore completes
**When** the new restore epoch starts
**Then** every Mailbox gets a new UIDVALIDITY and every DAV sync token changes, so clients resynchronize, and no UID is reused under an unchanged UIDVALIDITY
**And** every session and every reauthentication timestamp from before the restore is invalid, so every web, Webmail and admin session signs in again (AD-26)

**Given** audit checkpoints newer than the manifest listing destroyed-account tombstones
**When** restore processes them
**Then** their signatures are verified with the checkpoint public keys of the `server.keys` copy carried in the backup set, or, for a generation added after the backup, with the public key named by the rotation checkpoint that an already verified generation signed (story 12.8); an unknown generation or a bad signature stops the restore naming the checkpoint file, and the tombstoned accounts are destroyed again before any listener opens
**And** without checkpoints restore refuses to open listeners unless the Operator passes the explicit override, which is written to the audit log
**And** ids allocated after restore never equal an id that a restored row or a tombstone holds
**And** the ids of deliveries and of known recipients (`queue.db`) go on above every id given before the restore, those given after the backup included, so that no return path and no link to unsubscribe in mail sent before is of a delivery or a recipient that comes after (stories 5.9 and 5.12)

**Given** the restore drill in the e2e Docker harness `[ASSUMPTION: nightly tier, and a release gate]`
**When** host A with seeded accounts, messages, a Sending identity, DKIM keys, settings and App passwords is backed up, the target is copied to a fresh container B, and B is restored and checked with `tabellarius check`
**Then** the check passes, every message is present, an IMAP client signs in with its existing App password and resynchronizes, the Sending identity submits mail signed with the same DKIM selector, and the settings match
**And** an account destroyed on A after the backup, followed by a checkpoint exported from A, stays destroyed on B
**And** a web session cookie issued on A is refused on B
**And** a drill whose chain spans a server DEK rotation between the full set and an incremental restores the same way
**And** a drill with a Recovery bundle missing a generation fails with the generation named
**And** restore writes one new restore epoch, above every epoch any restored database records, into every database it restores before the store serves them, and never lowers it, so the restored set opens without `StaleCopy` while an older copy put back later is still refused (story 1.20 contract, `tabellarius_store` crate docs "Stale copies")
**And** each store is restored from its snapshot plus the op log above it, never rebuilt by replay alone (replay only fills an empty database and sets only the watermarks a database holds for its own `oplog`), and the watermarks a database holds for another database's `oplog` (`queue.db` for `global.db`, `global.db` for an account) are set from the positions the restored source databases reach (from story 1.14)

### Story 12.7: Export a Mailbox account

As a User or an Administrator,
I want to export a Mailbox account as Maildir or mbox, with calendars as iCalendar and contacts as vCard,
So that I can leave, keep a copy, or roll back to Dovecot without a client resynchronization.

**Covers:** FR-66 (MVP-A bullets), FR-76 (rollback export), AD-18 (audited reads), AD-17, NFR-24, NFR-28 (portal view)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md) for the Account portal view only

**Acceptance Criteria:**

**Given** an account with Mailboxes, a message with memberships in two Mailboxes, flags, keywords, calendars, address books and Collected recipients
**When** a Maildir export runs
**Then** each Mailbox becomes a Maildir folder with each membership's message file, flags mapped to Maildir flags, keywords listed in `dovecot-keywords`, and a `dovecot-uidlist` holding the Mailbox's UIDVALIDITY, next UID and each membership's UID `[ASSUMPTION: Maildir++ folder naming]`
**And** each calendar is written as one iCalendar file and each address book, Collected recipients included, as one vCard file

**Given** an mbox export
**When** it runs
**Then** each Mailbox becomes one mbox file with every message present and `From ` lines quoted `[ASSUMPTION: mboxrd]`

**Given** a Maildir export served by Dovecot in the e2e Docker harness
**When** an IMAP client that was synchronized with Tabellarius connects to Dovecot
**Then** every Mailbox reports the same UIDVALIDITY, every message the same UID, flags and keywords, and the client performs no full resynchronization

**Given** an Administrator exporting another User's account through the CLI or `/api/v1/admin`
**When** the request has no reason
**Then** it is refused
**And** with a reason, the audit entry is written through `audit::record` before any content is read

**Given** a User in the Account portal
**When** they request an export of their own account
**Then** the archive is produced and offered as a download through a signed Content origin URL bound to their account and the export object `[ASSUMPTION]`
**And** the export page passes on the phone layout at 360 CSS pixels wide and completes at 320 CSS pixels without loss of function (NFR-28)

**Given** an account of 100,000 messages and 10 GB
**When** it is exported
**Then** messages are decrypted and written as a stream, and memory stays within the export component budget in `types::limits`

## Epic 13: Operate the server

The Operator installs a signed `.deb` under the hardened systemd unit, upgrades with a drain and a pre-migration snapshot, keeps every setting but the bootstrap file in the store, runs every operation from the command line, and watches health, metrics and notifications that survive an outbound outage.

**Estimate:** 1 to 1.5 weeks

### Story 13.1: Start from a bootstrap file and keep every other setting in the store

As an Operator,
I want the server to start from a minimal bootstrap file and keep every other setting in its store, editable from the command line and the admin API,
So that configuration lives in one audited place and no configuration, valid or not, opens the server.

**Covers:** FR-88, NFR-20, NFR-25, NFR-31, AD-23, AD-18, AD-31

**Acceptance Criteria:**

**Given** a bootstrap TOML holding the data directory, host name, listeners, log level and the credential name of the Master key
**When** `tabellarius serve` starts
**Then** it reads those keys only, and every other setting comes from `config` handles backed by the `global.db` settings tables
**And** a bootstrap file carrying any other key (for example `smtp.inbound.max_message_size`) makes `serve` refuse to start with a journal message naming the key and stating that it is a store setting `[ASSUMPTION: unknown bootstrap keys refuse start rather than being ignored]`

**Given** a bootstrap file that is missing or does not parse
**When** `serve` starts
**Then** it exits non-zero before opening any store or listener, and the journal names the file, the line and the key at fault

**Given** a bootstrap file whose entry for one listener is invalid (unknown address, missing TLS material reference, unknown protocol)
**When** `serve` starts
**Then** that listener refuses service instead of opening, the other listeners open, and no listener ever accepts authentication before TLS or relays for an unauthenticated client (NFR-20)

**Given** the `config` settings registry
**When** the PR tier runs
**Then** a registry test fails on any setting without a stated reason, a safe default, bounds that contain the default, a restart flag and a weakens-security flag, on a key that is not dotted snake_case, and on a duplicate key
**And** a workspace test fails on any Cargo feature outside the allow-list of test and platform features, so no feature enables a product capability (AD-23, NFR-31)

**Given** an Administrator session, an FR-23 token with a settings scope, or the CLI as `LocalPeer { uid }`
**When** they list, read or change a setting through `/api/v1/admin/settings` or `tabellarius admin config list|get|set|reset` (`list`, `get` and `set` exist since story 2.2)
**Then** each setting is returned with its value, default, bounds, reason, restart flag and weakens-security flag
**And** a value outside its bounds is refused with a problem-details error naming the bound, and no op is written

**Given** a valid setting change
**When** it is applied
**Then** it is one `config` op in `global.db` with an `audit::entry(action, target)` in the same batch, the typed handle of its section publishes the new value after commit, and no service queries the settings tables directly
**And** a change to a weakens-security setting (for example exposing the admin listener beyond loopback, FR-69) is marked as such in its audit entry and in the API listing of weakened settings

**Given** a setting flagged as needing a restart
**When** it is changed
**Then** the API and CLI report it as pending restart with both the running and the stored value, and the running value stays in force until the next start

**Given** a per-domain policy setting
**When** it is set for a domain that is not a Hosted domain
**Then** it is refused, and entity attributes (quota, limits, type) are not accepted as settings (AD-4 owners keep them)

**Given** the AD-5 replay property test
**When** it replays a `global.db` op log containing `config` ops onto an empty store
**Then** every setting value matches the original store

### Story 13.2: Supervise the process: readiness, watchdog and drain on stop

As an Operator,
I want the service to tell systemd when it is really ready, to be restarted when a store writer hangs or dies, and to drain cleanly on stop,
So that restarts and upgrades lose no acknowledged mail and a dead writer never hides behind a healthy-looking process.

**Covers:** FR-87 (drain bullet, interruption bullet), NFR-7, NFR-11, NFR-14, AD-30, AD-15, AD-27

**Acceptance Criteria:**

**Given** `serve` started with a test `NOTIFY_SOCKET`
**When** it starts on the reference load
**Then** it sends `READY=1` only after `global.db`, `queue.db` and the keyring are open, the open intents in `global.db` and `queue.db` are completed (AD-27) and every configured listener is bound
**And** a listener bind failure prevents `READY=1` and is named in the journal
**And** the nightly tier measures under 3 seconds from exec to the first accepted connection (NFR-7)

**Given** a running service with `WATCHDOG_USEC` set
**When** the watchdog probe runs
**Then** `WATCHDOG=1` is sent only after a no-op round trip through every writer task (`global.db`, `queue.db` and every open account writer) completes within half the watchdog interval `[ASSUMPTION: half the interval]`
**And** a test that blocks one account writer observes the watchdog pings stop

**Given** a store writer task that exits or panics outside the per-op unwind guard of AD-15
**When** the binary's cancellation tree observes it
**Then** the process exits non-zero, the journal names the store (an account by pseudonym), and systemd restarts it

**Given** a running service with open SMTP, IMAP and HTTP connections
**When** it receives `SIGTERM`
**Then** it stops accepting new work in this order: a new SMTP connection receives `421` and is closed, every IMAP session receives an untagged `BYE` and is closed, HTTP connections are closed after their in-flight response
**And** SMTP transactions and submissions in DATA reach their durable commit and receive `250` if they complete within the drain deadline, queue workers stop between attempts, writers flush, and the process exits 0
**And** a transaction that cannot reach its commit by the deadline is aborted without a `250`, so its sender retries and no acknowledged message is lost (NFR-11)

**Given** the drain deadline setting (`server.drain_deadline` since story 2.2, default 1.5 seconds, bounds of 1 to 30 seconds, FR-87)
**When** a transaction outlives it
**Then** the transaction is aborted as above with a temporary error, so its sender retries the transfer, and the drain, writer flush included, completes within the deadline, so the default drain plus the 3-second startup of NFR-7 keeps the worst-case interruption under 5 seconds (FR-87) `[ASSUMPTION: in-flight transactions are cut early enough to leave the writer flush inside the deadline]`

**Given** a background job (backup, account schema sweep, `notify` dispatch) running at stop
**When** the drain runs
**Then** the job is cancelled through the one cancellation tree, an unsealed backup set is left unsealed and is not listed as a backup (AD-26), and no task of the process survives exit

**Given** the reference load in the nightly e2e Docker harness
**When** the service is restarted with `systemctl restart`
**Then** the gap between the last connection accepted by the old process and the first accepted by the new one stays under 5 seconds (FR-87), every SMTP sender that received `421` retries and delivers, and no message that received `250` is missing
**And** the nightly forced-kill loop (NFR-11) includes kills during the drain

### Story 13.3: Evolve store schemas expand-then-contract

As an Operator,
I want each store to carry its schema version and the oldest binary that can read it, and migrations that only add within a minor,
So that a binary never misreads a store and an upgrade never strands the data.

**Covers:** FR-87 (applies migrations, refuses a schema newer than the binary), AD-22, AD-5 (evolution), NFR-11, NFR-15
**Prerequisites:** owner confirmation of the AD-22 refinement of FR-87 (spine Deferred: the previous minor opening a store migrated by the next one)

**Acceptance Criteria:**

**Given** the store kinds `global.db`, `queue.db` and `account.db`
**When** the binary opens one
**Then** `store` applies its numbered forward migrations in order, each migration and its `schema_version` bump in one transaction, and records `schema_version` and `min_reader_version` in the store's bookkeeping tables

**Given** a store whose `min_reader_version` is above the binary's reader version
**When** `serve` opens it
**Then** it refuses to start with a journal message naming the store (an account by pseudonym), the store's versions and the binary's version
**And** it exits with the non-restartable exit status of story 1.11, which the unit of story 2.14 lists in `RestartPreventExitStatus=`, so systemd does not restart-loop (AD-5)

**Given** a store whose `schema_version` is newer than the binary but whose `min_reader_version` is not above it
**When** `serve` opens it
**Then** it opens and serves the store without migrating it backwards

**Given** a migration declared `expand`
**When** the PR tier runs
**Then** a migration lint fails on any `DROP`, `RENAME`, column type change or changed meaning inside it, and fails on a `contract` migration shipped in the same minor as the expand it depends on `[ASSUMPTION: enforced by a lint over the migration source]`

**Given** a contracting minor
**When** it starts while any store, including an `account.db` not yet swept, reports a schema older than the contract requires
**Then** it refuses to start with the refusal exit code and a journal message giving the number of lagging stores
**And** the per-account schema versions it checks are kept in a `global.db` bookkeeping table updated by the account migration, so startup scans no `account.db` (AD-27) `[ASSUMPTION: per-account schema version recorded in global.db]`

**Given** account stores left on an older schema after an upgrade
**When** an account is opened, and in the background otherwise
**Then** it migrates on open, and a background sweep migrates idle accounts one at a time on the blocking pool
**And** during the sweep on the reference load, IMAP commands and submissions keep answering within 1 second (NFR-3), and sweep progress is reported in the journal and as a gauge

**Given** an op variant added in minor N
**When** the PR tier runs the op registry test
**Then** the variant is decodable in minor N and the test fails if minor N code emits it before minor N+1 (AD-5) `[ASSUMPTION: variants carry the first minor allowed to emit them]`

**Given** the nightly forced-kill loop (NFR-11)
**When** kills land during a migration of `global.db` and of an `account.db`
**Then** after restart each store is at its old or its new version, never in between, no committed change is lost, and the AD-5 replay test on the migrated store matches the original logical dump

### Story 13.4: Install a signed `.deb` with an SBOM and the hardened unit

As an Operator,
I want to install Tabellarius from a signed Debian package that runs it under a hardened systemd unit,
So that I can verify what I install and the process runs with the least privilege the host allows.

**Covers:** FR-86 (MVP-A bullets), FR-1 (setup token printed by the package), NFR-8, NFR-21, NFR-24, NFR-30, NFR-32, AD-24, AD-30, AD-9

**Acceptance Criteria:**

**Given** a release build made with `--locked` and `cargo-auditable`
**When** `dist/` builds the package with `cargo-deb` 3.8.0 for x86_64
**Then** the `.deb` installs `/usr/bin/tabellarius`, and the systemd unit, sysusers, tmpfiles and journald namespace files that story 2.14 placed in `dist/`, byte for byte (a release-tier check compares them)
**And** the release tier fails when the binary, assets included, exceeds 80 MB (NFR-8)

**Given** the hardened unit of story 2.14
**When** it is installed by the package
**Then** `RestartPreventExitStatus=` lists the non-restartable exit status that story 13.3 also uses for schema refusals, and `systemd-analyze security` still rates the unit no worse than Lorica's
**And** the process never runs as root: the e2e harness checks its uid after start, and the AD-19 `image` sandbox role starts and answers under the installed unit

**Given** an interim host set up by the story 2.14 procedure, with its binary, unit and credential installed by hand
**When** the Operator installs the `.deb` on it
**Then** the package takes over the same paths, no credential is created, the data directory is untouched, no setup token is printed, and the service restarts on the same data with every stored message still read

**Given** a backup target outside the data directory
**When** `tabellarius setup` sets it
**Then** setup writes a unit drop-in adding the target to `ReadWritePaths=`, and a backup under the installed unit succeeds `[ASSUMPTION: drop-in written by setup]`

**Given** the installed package
**When** the service logs
**Then** it logs to its own journal namespace with the retention configuration of story 2.14 applied, and `journalctl --namespace=tabellarius` shows its entries (NFR-24)

**Given** a fresh Debian host in the e2e Docker harness (systemd container) `[ASSUMPTION: Debian 12 and 13 images until FR-86's MVP-A+ list applies]`
**When** the Operator installs the `.deb`
**Then** `postinst` creates the Master key credential when none exists, through the same `tabellarius keys init` as stories 2.14 and 7.1 (AD-30), enables and starts the service, which reaches `READY=1`, and prints the one-time setup token to the console and the journal (FR-1)

**Given** a configured server installed from the previous package
**When** the Operator installs a newer `.deb`
**Then** the data directory and the Master key credential are preserved, no new credential is created and no new setup token is printed
**And** `apt remove` and `apt purge` leave the data directory and the credential in place and print their paths `[ASSUMPTION: purge never deletes mail data or keys]`

**Given** the release workflow
**When** it publishes a package
**Then** the `.deb` carries a detached GPG signature from the project key, the public key is published under `docs/`, and CI verifies it with `gpgv` against a keyring holding only that key, following Lorica's `dist/` (spine Deferred: release pipeline details); an unsigned or wrongly signed package fails the job
**And** a CycloneDX JSON SBOM from `cargo-cyclonedx` 0.5.10, covering the binary crate, the frontend dependencies of the pnpm lockfile and every embedded data set with its pinned source and digest (AD-24), is published with it, and the job fails on an SBOM with no components
**And** the package and SBOM carry a build attestation (NFR-32) `[ASSUMPTION: GitHub artifact attestations]`

### Story 13.5: Upgrade with a snapshot taken before any migration

As an Operator,
I want a package upgrade to snapshot my stores in the background before any schema migration, then restart and migrate,
So that I can always get back to the pre-upgrade state, and my users see an interruption of a few seconds at most.

**Covers:** FR-87 (snapshot, restart, migrations, interruption), FR-63 (snapshot before every schema migration), FR-86 (upgrade preserves data), AD-22, AD-26, AD-30

**Acceptance Criteria:**

**Given** a package whose metadata records the schema versions of its binary `[ASSUMPTION: versions embedded at build time]`
**When** `apt` upgrades a running server and `preinst` finds, through the admin Unix socket of the running `serve`, that the new binary will migrate at least one store
**Then** `preinst` requests a backup in the AD-26 format to the configured backup target, tagged pre-upgrade, and waits until its manifest is sealed and verified while the old service keeps serving
**And** the snapshot covers every store, including every `account.db` that will only migrate lazily later (AD-22)

**Given** a backup target that is unavailable, unwritable, or on the data filesystem without the Operator's override (FR-63)
**When** `preinst` runs
**Then** it aborts the upgrade before unpacking, the old version keeps running, the message names the cause, and an alert is raised through the `AlertSink`

**Given** an upgrade that carries no migration
**When** it runs
**Then** no snapshot is taken and the upgrade is a restart

**Given** a new binary started with pending migrations and no verified pre-upgrade snapshot for the schema versions on disk (for example a binary replaced by hand)
**When** `serve` starts
**Then** it takes the snapshot itself before opening any listener and before migrating, and refuses to migrate, with the refusal exit code of Story 13.3, when the target is unavailable

**Given** the snapshot is sealed
**When** `postinst` restarts the service
**Then** the old process drains as in Story 13.2, the new one migrates `global.db` and `queue.db` before `READY=1`, and account stores migrate on open and through the sweep (Story 13.3)
**And** an audit entry records the upgrade with the old and new versions under `LocalPeer { uid: 0 }`

**Given** the e2e Docker harness running the reference load on the previous release's package
**When** it upgrades to the candidate package carrying a test migration
**Then** the service interruption, not counting the snapshot, stays under 5 seconds (FR-87), SMTP senders retry after `421`, every message that received `250` is present, and IMAP clients resynchronize incrementally with unchanged UIDVALIDITY (FR-53)
**And** restoring the pre-upgrade snapshot with `tabellarius restore` and the Recovery bundle on a fresh host (Epic 12) yields the pre-upgrade stores at their old schema versions

**Given** a candidate package older than the store's `min_reader_version`
**When** it is installed over a newer one
**Then** the service refuses to start as in Story 13.3, and `preinst` warns before unpacking that the downgrade cannot open the store `[ASSUMPTION: preinst warns on a known downgrade]`

### Story 13.6: Run every operation from the command line

As an Operator,
I want one `tabellarius` command that serves, sets up, imports, backs up, restores, checks and administers the server, and that only the service user and root can use,
So that every operation is scriptable and every command action is attributed in the audit log.

**Covers:** FR-89, FR-23 (command-line bullets), FR-11 (root 2FA reset and Administrator password reset link), NFR-25, AD-30, AD-31, AD-18

**Acceptance Criteria:**

**Given** the installed binary
**When** the Operator runs `tabellarius --help`
**Then** it lists `serve`, `setup`, `import`, `backup`, `restore`, `check`, `admin` and `keys`, with `sandbox` hidden as internal, and a CLI acceptance test in the e2e harness exercises each of them against an installed server

**Given** `serve` holding the exclusive `.lock` on the data directory
**When** the Operator runs `setup`, `restore` or an offline `check`
**Then** the command refuses with a non-zero exit code and a message naming the running PID
**And** `import`, `backup`, the online `check` and every `admin` command go through the admin Unix socket, and the CLI process opens no file under the data directory other than that socket

**Given** `serve` not running
**When** the Operator runs an `admin` command
**Then** it refuses with a message that the service must run, and `setup`, `restore`, offline `check` and `keys` take the lock themselves `[ASSUMPTION: admin commands need the running service]`

**Given** the admin Unix socket owned by the service user with mode 0600 `[ASSUMPTION: socket mode]`
**When** a process connects
**Then** `serve` reads the peer credentials and accepts only uid 0 and the service uid, even if the socket mode was loosened, and the principal is `LocalPeer { uid }`

**Given** an `admin` command
**When** it runs
**Then** it is a client of `/api/v1/admin` mounted on the socket (AD-31), with the same validation and problem-details errors as the API, and every action is written to the audit log under the invoking uid (FR-23), audit before act for actions outside `global.db` (AD-18)
**And** a parity test fails when an `/api/v1/admin` route has no `admin` subcommand `[ASSUMPTION: full CLI parity with the admin API]`

**Given** a root-only action (the Administrator 2FA reset and password reset link of FR-11, key rotation)
**When** it is invoked by the service uid
**Then** it is refused with a non-zero exit code, and as uid 0 it succeeds with an audit entry

**Given** any command
**When** it finishes
**Then** it exits 0 on success and with documented distinct codes for refused, service not running and invalid input, and `--json` prints machine-readable output `[ASSUMPTION: exit code set and --json flag]`
**And** no command prints a secret except once at creation (App passwords, tokens, Activation links), and nothing secret reaches the journal (NFR-24)
**And** an Operator who knowingly lost or rolled back a database accepts the copy on disk with a root-only command that calls `Store::open_accepting` (story 1.20): it names each accepted database and the new restore epoch, refuses without an explicit confirmation flag, and writes its audit entry before the store serves
**And** when it accepts `queue.db`, the ids of deliveries and of known recipients go on above every id given before, as after a restore (story 12.6)
**And** accepting an older `global.db` raises the next account id above every id that has a directory under `accounts/`, since a new account given one of them would meet a store sealed under other keys and never get its own (from story 2.5)
**And** accepting an older `account.db` gives each of its Mailboxes a new UIDVALIDITY, since the UIDs it would give next were given already, to messages the copy does not have: a client would show one for the other (from story 2.9)
**And** `tabellarius admin intents list` shows every open intent with its kind, id, age and last failure, flagging those past `INTENT_RUN_WINDOW`, and an Administrator settles one by abandoning it or by running it once after checking that no target applied it, the settlement recorded as `LifecycleEvent::IntentSettled` `[ASSUMPTION: subcommand name]` (from story 1.16)

### Story 13.7: Watch health and Prometheus metrics

As an Operator,
I want health endpoints and Prometheus metrics on the admin listener,
So that my monitoring sees a stuck writer, a growing queue or a memory budget overrun without seeing anyone's mail.

**Covers:** FR-90 (health endpoint, Prometheus metrics), FR-69 (health and metrics bullet), NFR-1, NFR-9, NFR-14, NFR-26 (MVP-A part), AD-30, conventions (Health, Metrics, Memory budget)

**Acceptance Criteria:**

**Given** the admin listener
**When** a client requests `/health/live`
**Then** it answers 200 while the runtime responds
**And** `/health/ready` answers 200 only when the stores are open, every writer passes the Story 13.2 probe and every configured listener is bound, otherwise 503 with the failing component class
**And** neither body contains an account, an address or a host name of a User, and both answer without a token `[ASSUMPTION: health is unauthenticated and outside the admin API that FR-69 authenticates]`

**Given** the web host listener
**When** the router test runs in the PR tier
**Then** no health or metrics route is reachable on it

**Given** an FR-23 token whose only scope is metrics read
**When** a scraper requests `/metrics` on the admin listener
**Then** it receives the single `prometheus-client` registry in the text exposition format
**And** a request without a token, with an expired or revoked token, or with a token of another scope is refused, and token use is logged (FR-23) `[ASSUMPTION: a dedicated metrics read scope]`

**Given** the registry
**When** the PR tier scrapes it
**Then** a test fails on a metric name outside `tabellarius_<area>_<name>`, on a duplicate registration, and on any label that names an account, an address or a User
**And** the metric families of NFR-26 for `MVP-A` exist: queue sizes, delivery outcomes, spam verdicts, authentication failures, every NFR-9 connection and session limit, resource use, and internal failures counting contained panics and failed writer ops (NFR-14); the Spam metric is not exported before `MVP-A+`

**Given** the per-component memory budget in `types::limits`
**When** the PR tier runs
**Then** a test fails when a budget component (SQLite caches, read pools, `moka` caches, channel depths, in-flight bytes, sandbox children) has no usage gauge beside its limit
**And** the nightly NFR-1 gate reports the per-component usage with its result

**Given** the reference load
**When** the metrics endpoint is scraped every 15 seconds
**Then** a scrape answers within 100 ms and opens no account store handle `[ASSUMPTION: 100 ms, 15-second interval]`

### Story 13.8: Receive notifications through channels that survive an outbound outage

As an Administrator,
I want server notifications sent to a local Mailbox account, an external address or a webhook,
So that I learn about certificate, queue, backup, blocklist, disk and clock problems even when outbound mail is down.

**Covers:** FR-90 (channels, required channel, notified events), FR-1 (notification address), NFR-19, NFR-21, NFR-22, NFR-24, NFR-25 (checkpoints sent off the host), AD-32, AD-11, AD-13, AD-14, AD-18, AD-28

**Acceptance Criteria:**

**Given** the Administrator configuring notification channels through the settings of Story 13.1, the admin API or the CLI
**When** they set any combination of a local Mailbox account, an external address and a webhook URL
**Then** each change is an audited `config` op
**And** a configuration without a local Mailbox account or a webhook is refused with a message that one channel must not depend on outbound mail, and removing the last such channel is refused

**Given** an existing install whose configuration lacks such a channel
**When** `serve` starts
**Then** it logs a warning at every start and raises an alert until one is configured `[ASSUMPTION: warn rather than refuse to start]`

**Given** an alert raised through the `AlertSink`
**When** `notify` consumes it behind its watermark (AD-11)
**Then** the local Mailbox channel delivers through `delivery::deliver` with origin `Notification`, never through the queue, and delivers even over quota
**And** the external address goes through `delivery::send_system`
**And** the webhook goes through `fetch`, which refuses loopback, private, link-local, unique-local, IPv4-mapped, NAT64 and cloud-metadata targets on the first request and on every redirect unless the Administrator listed that exact address, a listing that is audited (NFR-19)
**And** DNS-rebinding and redirect-to-metadata vectors against the webhook are refused in the PR tier

**Given** the e2e Docker harness with outbound port 25 blocked and more than 100 queued messages older than 1 hour
**When** the queue backlog alert fires
**Then** it reaches the local Mailbox account and the webhook while the external address notification waits in the queue

**Given** the `global.db` writer unavailable below the disk hard floor (AD-8)
**When** a fatal alert of the fixed set occurs
**Then** `notify` dispatches it from memory to the webhook and the journal

**Given** each event kind of FR-90: certificate renewal failure, outbound queue backlog (over 100 messages older than 1 hour), backup failure, blocklisting of a server address, a blocklist answering "query refused", suspended submission (FR-39), disk thresholds (FR-64) and clock drift
**When** the PR tier raises each one through its producer
**Then** it arrives on every configured channel with its event kind, severity, time and message code, and without message content or full addresses (NFR-22, NFR-24)
**And** the producers not delivered by earlier epics, the queue backlog check and the periodic blocklist check of the server's own addresses, are added here `[ASSUMPTION: these two producers do not exist yet; the own-address check runs hourly]`

**Given** a condition that persists across checks
**When** its producer raises it again
**Then** deduplication yields one notification until the condition clears and returns

**Given** a crash between a dispatch and the `notify` watermark commit
**When** `notify` restarts
**Then** the local Mailbox notification is not delivered twice (idempotent on the source `(store, seq)`), and the webhook payload carries the alert id so a repeat can be recognized `[ASSUMPTION: at-least-once webhook with an alert id]`

**Given** a signed audit checkpoint (AD-18, story 12.8)
**When** it is produced
**Then** it leaves the host through the webhook or the external address as an alert event
**And** without either channel, the admin API reports checkpoints as not anchored off the host so the Admin console warns (NFR-25)

**Given** the egress registry in `types` (AD-14)
**When** a webhook is configured
**Then** its destination class is listed with what it discloses, so the Admin console list of outside contacts includes it (NFR-22), and no notification setting executes a command (NFR-21)
**And** `notify` keeps its watermark in `global.db` and makes its deliveries into local Mailbox accounts idempotent through intents (AD-27) targeting their account databases, since the op registry refuses a consumer that reads a server database and writes account databases; otherwise that registry rule is revisited in this story (from story 1.14)
**And** `notify`, the first consumer added to a server whose op log verified backups may already have truncated, starts from a snapshot (bootstrap) or from an explicit operator decision to start at the truncation floor, never part way, and every later consumer starts the same way (from story 1.14)

### Story 13.9: Read untrusted pages and files in a process that can be killed

As an Operator,
I want the HTML, the style sheets and the attachments of a message read outside of the server process, under a deadline that holds,
So that a message made to hang or exhaust a parser costs that one reading, and never a thread or the memory of the server I put into service.

**Covers:** NFR-17, FR-67

_Why it is here._ Until this story, pages and files are read on threads of the server, under limits the parsers check themselves. A thread cannot be ended from outside, so a parser that stops checking keeps it. Pictures already are read in the sandbox role. The owner asked for this before the Cutover (2026-12-27, from epic 4).

**Acceptance Criteria:**

**Given** the HTML, a style sheet or an attachment of a message
**When** the server parses it, for a verdict or for a page it serves
**Then** the parsing runs in the sandbox role, as that of pictures does, and the server process only takes its bounded result

**Given** a reading that passes its deadline or its memory
**When** the limit is reached
**Then** the process is killed, its memory is back, and the server goes on; mail is still delivered, with that reading recorded as not done, and a page is refused with a message rather than served uncleaned

**Given** a parser made to loop, to allocate without end and to abort, in a test build
**When** the PR tier sends each one a message
**Then** the message is delivered, the next one is judged by every layer, and no thread or process is left

**Given** the throughput, latency, memory and cost tiers
**When** they run with the reading outside of the server
**Then** the limits they hold today still pass, and the cost of the change is recorded in `docs/testing.md`

## Epic 14: Run the Cutover

The owner moves their real domain from Modoboa within a bounded window: a Cutover checklist computed from the server's own evidence says when the gate holds (Preflight, imports, certificates, no refusal for a score, restore drill SM-2, relay switch, DNS), the sequence never delivers a message on both servers, and a rollback path stays open until the post-Cutover spam measurement (SM-4) completes.

**Estimate:** 0.5 week

### Story 14.1: Evaluate the Cutover checklist from the command line and the admin API

As an Operator,
I want the server to compute each Cutover checklist item from its own evidence,
So that I switch the MX records only when every gate condition holds, without trusting my memory.

**Covers:** FR-77, SM-2, SM-3, FR-2, FR-4, FR-6, FR-63, FR-65, FR-72, FR-75, AD-31, AD-9, AD-18

**Acceptance Criteria:**

**Given** a server with data from Epics 4 to 13
**When** the Operator runs `tabellarius admin cutover status` or requests `GET /api/v1/admin/cutover/checklist` `[ASSUMPTION: command and route names]`
**Then** the answer lists the nine FR-77 items in order, each with a status `pass`, `fail` or `unknown`, the evidence used (source and timestamp) and, when not passing, the fix
**And** an item whose source does not exist yet is `unknown`, never `pass`, and the command exits 0 only when every item passes

**Given** the item "Preflight passed"
**When** it is evaluated
**Then** it passes only when the latest Preflight run (FR-2) passed every check, and a check passed by an explicit override counts as failing

**Given** the item "directory and DKIM keys imported and SPF updated"
**When** it is evaluated
**Then** it passes only when the latest non-dry-run import report (FR-72) shows every Hosted domain, Mailbox account, Alias and DKIM key with its selector imported without error, and the DNS check shows each Hosted domain's SPF record covering every outbound address of both families (FR-4)

**Given** the item "Sending identities relaying through Tabellarius"
**When** it is evaluated
**Then** it passes only when every active Sending identity has at least one Delivery record in the last 7 days, and lists the identities that have none `[ASSUMPTION: 7-day window as evidence of relaying]`

**Given** the item "client host names covered by certificates"
**When** it is evaluated
**Then** it passes only when every host of the host set (AD-16), including the additional client host names of each Hosted domain (FR-6), has a valid certificate that is not within 14 days of expiry

**Given** the item "no mail refused for its score"
**When** it is evaluated
**Then** it passes only when `spam.refusal_threshold` is at the highest value its bounds allow, so that in the first weeks mail the filter is wrong about is in Junk, where its User finds it; refusals for a hard signal go on (SM-3)

**Given** a Shadow mode report (FR-35)
**When** the checklist is shown
**Then** it is there for information, with what it shows of SM-3 and what it does not show yet, and neither the report nor its absence fails the checklist: a server with little mail cannot gather 50 spam messages in the 90 days the mode lasts (decided by the owner, 2026-12-27)

**Given** the item "dry-run import clean"
**When** it is evaluated
**Then** it passes only when the latest dry-run report (FR-75) has no error; warnings such as unsupported Sieve scripts are listed without failing the item `[ASSUMPTION: clean means no error]`

**Given** the item "off-host backup present and restore verified on a fresh host"
**When** it is evaluated
**Then** it requires a sealed backup on a target outside the data filesystem (FR-63) and a restore verification report produced on the fresh host by `tabellarius restore` followed by a passing `tabellarius check` (FR-65), naming the backup manifest it restored (SM-2)
**And** the Operator records that report on the production server with `tabellarius admin cutover record-restore <file>`, which verifies its MAC under a key derived from the server DEK through a new HKDF label in `crypto` and checks that the manifest is one of this server's backups; a forged, altered or foreign report is refused, and the recording is audited `[ASSUMPTION: report format and MAC mechanism]`

**Given** the item "Modoboa relaying to Tabellarius"
**When** it is evaluated
**Then** it passes only when Shadow mode is off and, in the last 24 hours, mail accepted from a Trusted relay address was delivered to Mailbox accounts with sender checks evaluated against the original client data (FR-24) `[ASSUMPTION: 24-hour observation window]`

**Given** the item "DNS records ready to switch"
**When** it is evaluated
**Then** it passes only when the DNS check shows every expected record of every Hosted domain resolving as expected except MX, and the answer includes the MX records to publish as a diff against the current ones (FR-4)

**Given** any checklist state, including all items passing
**When** the checklist is evaluated
**Then** nothing changes DNS records, contacts Modoboa or stops a service: the Cutover itself stays an Operator action (FR-77), and no route of `/api/v1/admin/cutover` performs it

### Story 14.2: Run the Cutover window with a rollback path

As an Operator,
I want the server to enforce the relay-then-final-delta sequence, track the post-Cutover measurement and keep a rollback export ready until it completes,
So that no message is delivered on both servers and I can return to Modoboa without client resynchronization if something goes wrong.

**Covers:** FR-76, FR-24 (Trusted relay bullet), FR-66 (Dovecot-compatible UID lists), FR-75 (final delta, UID bullet), FR-73 (MODSEQ across passes), FR-34, SM-1, SM-4, AD-3 (`migrate` owns its tables), AD-4 (Cutover record), AD-6, AD-27, AD-32, AD-18

**Acceptance Criteria:**

**Given** the Cutover window state
**When** it is stored
**Then** it is the Cutover record of AD-4: an op-logged `migrate` table in `global.db`, holding the relay start, the final delta, the MX switch date, the weekly SM-4 results and the close date, changed only by `migrate` ops through the `store::Tx` AD-3 grants it for its own tables, and registered in the AD-17 registry
**And** replay rebuilds it like any op-logged table, so a restore or a replayed log keeps the Cutover state

**Given** the "Modoboa relaying to Tabellarius" item of Story 14.1 not passing, or Shadow mode still on
**When** the Operator runs the final delta import (`tabellarius import --final`) `[ASSUMPTION: flag name]`
**Then** it refuses and names the failing condition
**And** once the item passes, the final delta imports only what changed (FR-75), and a message found on Modoboa after it is imported later with a new UID in the same UIDVALIDITY
**And** the final delta, like every pass, first raises the account MODSEQ above the source HIGHESTMODSEQ read in that pass, and writes each import mapping row in the same batch as its message (story 6.2, AD-6)

**Given** the e2e Docker harness with a Postfix and Dovecot pair standing in for Modoboa `[ASSUMPTION: stand-in for Modoboa in the harness]`
**When** a sender delivers a continuous stream of messages before, during and after the relay switch, the final delta and the MX switch
**Then** every message is delivered exactly once, in exactly one of the two stores, none is delivered on the stand-in after the relay switch, and none is lost
**And** an IMAP client that was synchronized against the stand-in resynchronizes incrementally against Tabellarius, with unchanged UIDVALIDITY and UIDs (FR-73)
**And** when Users change flags on the stand-in between the first import and the final delta, so its HIGHESTMODSEQ grows between passes, a CONDSTORE and QRESYNC client synchronized against the stand-in after those changes sees every flag change on Tabellarius and never a HIGHESTMODSEQ below its cached value
**And** a forced kill during the final delta, followed by a re-run, leaves no duplicate and no missing message

**Given** the Operator has switched the MX records
**When** they record it with `tabellarius admin cutover switched` `[ASSUMPTION: the switch is recorded by the Operator, not detected]`
**Then** the rollback window opens with that date, the action is audited, and the window stays open until SM-4 completes

**Given** an open rollback window
**When** the Operator runs `tabellarius admin cutover rollback-export --target <dir>` as uid 0
**Then** every Mailbox account is exported to Maildir with Dovecot-compatible UID lists (FR-66), the export is audited, and the command prints the documented rollback runbook: switch MX back to Modoboa, wait until Tabellarius receives no more inbound mail, run the export, then restart Modoboa on it `[ASSUMPTION: runbook order]`
**And** in the e2e harness, the Dovecot stand-in serves the export with the same UIDVALIDITY and UIDs, and an IMAP client resynchronizes without a full resynchronization
**And** the documentation states that Modoboa is stopped, not removed, until the window closes

**Given** the rollback window open
**When** each ISO week ends
**Then** the window records, for the Mailbox accounts imported at Cutover, the missed spam and Known correspondent false positives from the Spam metric (FR-34), and the Operator confirms the weekly review of Junk and of the rejection log with `tabellarius admin cutover review-week <week>` `[ASSUMPTION: weekly review confirmed by the Operator]`
**And** the figures of the week are read again at that moment, since the moves that the look at Junk led to change them (from story 4.13)
**And** a week passes when missed spam is at most one and Known correspondent false positives are zero (SM-4), and a failing week restarts the count of consecutive weeks

**Given** four consecutive passing weeks
**When** the fourth is confirmed
**Then** the window closes, SM-1 is recorded as met if no rollback export was used to restart Modoboa, `rollback-export` reports the window closed, and an alert raised through the `AlertSink` prompts the Administrator to remove Modoboa from the Trusted relay list
**And** the alert stays until that entry is removed, and the removal is audited
**And** it says that `spam.refusal_threshold` may go back to its default, which stays a decision of the Administrator

### Story 14.3: Follow the Cutover from the Admin console

As an Administrator,
I want the Cutover checklist, the window state and the post-Cutover prompts in the Admin console,
So that I run the Cutover gate from one screen, as FR-68 promises.

**Covers:** FR-77, FR-76 (console prompt), FR-68 (Cutover checklist), NFR-28, NFR-29, AD-25, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** an Administrator signed in with 2FA
**When** they open the Cutover checklist view
**Then** it shows the nine FR-77 items with their status, evidence and fix as returned by `/api/v1/admin/cutover/checklist`, with the uniform status colors of PRD §7 (green passing, orange warning, red failing, neutral grey for unknown or not yet checked; unknown is never orange), each with its state word
**And** the view calls only `/api/v1/admin` routes, with no private endpoint (AD-25)

**Given** any checklist state
**When** the view is shown
**Then** it offers no control that switches DNS records, contacts Modoboa or stops a service, and states that the Cutover is an Operator action (FR-77)
**And** it shows the MX records to publish and the CLI commands that record a restore verification and the MX switch

**Given** an open rollback window
**When** the Administrator opens the Cutover view
**Then** it shows the switch date, each week's SM-4 result, the count of consecutive passing weeks and that a rollback export is available from the command line
**And** confirming a weekly review from the console calls the same API as Story 14.2, requires confirmation, carries the AD-31 request guard and is audited

**Given** a closed window with Modoboa still on the Trusted relay list
**When** the Administrator opens the console
**Then** the prompt to remove Modoboa from the Trusted relay list is shown with a link to that list (FR-76), and disappears once the entry is removed

**Given** the router test of AD-31
**When** the PR tier runs
**Then** every non-GET Cutover route carries the state-change guard, and the view works in the current and previous major versions of Firefox, Chrome, Edge and Safari (NFR-28), in English first (NFR-29)
**And** at 320 CSS pixels wide the view reflows to a single column with every action available, its tables scrolling inside their own container (NFR-28)

### Story 14.4: Qualify the Cutover release and move the owner's domain

As an Operator,
I want the release I install for Cutover to have passed the MVP-A gate, and the Cutover itself to follow the checklist and the window,
So that my real domain moves only on a build that meets the PRD's success metrics, and SM-1 is measured, not assumed.

**Covers:** SM-1, SM-2, SM-3, SM-4, SM-5, SM-7, SM-8, CR-2 (MVP-A rows), CR-3, NFR-1 to NFR-4, NFR-11, NFR-12, NFR-16, NFR-17 (internet-facing parsers), NFR-33, FR-76, FR-77

**Acceptance Criteria:**

**Given** the release candidate for Cutover
**When** the release tier runs
**Then** it is a signed `.deb` with its SBOM (Story 13.4), and the run records: no `unsafe` outside the reviewed `vfs` exceptions (NFR-16), a fuzz target in CI for every internet-facing parser (NFR-17), no open high-severity finding (SM-7), the NFR-1 to NFR-4 gates green (SM-8), the NFR-11 forced-kill and NFR-12 power-loss tests passed, the CR-3 suites green and a security review of the release (NFR-33)
**And** a candidate missing any of these is not installed for Cutover

**Given** the CR-2 rows tagged `MVP-A`
**When** the candidate is checked
**Then** Thunderbird desktop and Android, the Gmail app on Android with an App password (FR-53 acceptance), DAVx5, iOS Mail, Calendar and Contacts and Apple Calendar, and Postfix peers with the post-quantum fallback each pass, with the result recorded per client

**Given** the candidate installed on the owner's server
**When** it has run the owner's traffic before the MX switch
**Then** NFR-1 to NFR-4 hold on that server as measured by the Story 13.7 metrics (SM-8) over at least 24 hours `[ASSUMPTION: 24-hour measurement]`
**And** a test message from each Sending identity passes SPF, DKIM and DMARC at Gmail and Outlook.com, with its Delivery record showing the decoded answer (SM-5); placement failures with passing authentication are recorded as IP reputation and do not block `[ASSUMPTION: SM-5 evidence taken before the MX switch]`

**Given** every checklist item of Story 14.1 passing on the owner's server
**When** the owner switches the MX records, records the switch (Story 14.2) and stops Modoboa once its queue drains
**Then** Modoboa stays installed, and the rollback window and the SM-4 weekly tracking run as in Story 14.2

**Given** the window closes after four consecutive passing weeks without a rollback, with the owner reading mail on the phone through the Gmail app over IMAP
**When** the epic is reviewed
**Then** SM-1 is met, Modoboa is removed from the Trusted relay list and from the host, and the result is recorded with the weekly SM-4 figures
**And** if a rollback is used instead, the runbook of Story 14.2 is followed and the epic stays open
**And** the NFR-12 evidence includes a virtual machine hard reset or a fault-injecting block device during mixed writes, since the LazyFS power cuts do not drop unsynced directory entries and so do not exercise the directory fsyncs of AD-8 (from story 1.15)

## Epic 15: Complete for other users

Masked aliases, received and sent aggregate reports, Delivery history for Users, client autoconfiguration, local mail injection, audited Administrator access to mail content, passkeys and every remaining `MVP-A+` bullet of earlier FRs (Master key TPM binding, DNS ramp guidance, provider API, TLSA and daily drift checks, per-domain quotas, ARC sealing, the rule editor, the Spam metric export, per-account restore, configuration export and import, and a complete Admin console), so that a server installed by someone other than the author is complete for its Users and Administrators.

**Estimate:** 4 to 6 weeks

### Story 15.1: Create, disable, re-enable and delete Masked aliases

As a User,
I want to create a Masked alias with a label and later disable, re-enable or delete it,
So that I can give each correspondent its own address and take it back when it starts receiving spam.

**Covers:** FR-14 (create, label, disable, re-enable, delete; refusal of disabled and deleted aliases; never reissued; dedicated Hosted domain), FR-12 (resolution order and Catch-all bullets as they apply to Masked aliases), FR-61 (keyed-hash refusal records), UJ-5, NFR-23, AD-4, AD-5, AD-9, AD-17, AD-23, AD-31

**Acceptance Criteria:**

**Given** a signed-in User on the Web host
**When** they call `POST /api/v1/account/masked-aliases` with a label
**Then** `directory` creates the Masked alias through a `CreateMaskedAlias` op in `global.db` whose random local part is drawn before the op is built (AD-5) `[ASSUMPTION: 12 lowercase base32 characters]`
**And** the address never matches an existing address, Alias, Masked alias or refusal record, and the response returns the address, label and creation date

**Given** the Administrator has set the server-wide setting naming a dedicated Hosted domain for Masked aliases `[ASSUMPTION: one server-wide key registered in `config`, AD-23]`
**When** a User creates a Masked alias
**Then** it is created in that Hosted domain; without the setting it is created in the User's primary domain
**And** removing the dedicated Hosted domain is refused while any Masked alias, active or deleted, uses it (FR-9 removal rule)

**Given** mail for an enabled Masked alias arrives on port 25
**When** recipient resolution runs
**Then** resolution follows exact address, Alias, plus-address, Masked alias, Catch-all, and the message is delivered to the owning User through `delivery::deliver`

**Given** a Masked alias that the User disabled, or deleted
**When** a remote MTA sends `RCPT TO` for it
**Then** the server answers a permanent "no such user" (`550 5.1.1`) at RCPT time, before and after deletion, and the Catch-all of the domain never matches it
**And** an e2e Docker harness test sends to an enabled, a disabled and a deleted Masked alias and observes delivery, refusal and refusal

**Given** a deleted Masked alias
**When** the deletion op commits
**Then** the alias row is replaced by a refusal record holding only a keyed hash of the address under the server lookup key: random, sealed under the KEK in `server.keys`, never rotated and never derived from the server DEK, used through an opaque `crypto` handle (AD-9 Keyed lookups)
**And** the same address can never be issued again to any User, and the refusal record survives the destruction of the owning Mailbox account (FR-61), registered in the AD-17 lifecycle registry with an indefinite retention and its reason

**Given** refusal records for deleted Masked aliases
**When** the server DEK is rotated and every generation the AD-9 rules allow is retired
**Then** `RCPT TO` for each deleted Masked alias is still refused with `550 5.1.1`, the Catch-all still never matches it, and creating a Masked alias still never reissues it (the story 1.11 permanent lookup row test)
**And** the same holds after a KEK rotation, which re-wraps the server lookup key in `server.keys` and never changes it

**Given** a disabled Masked alias
**When** the User re-enables it
**Then** mail to it is accepted again; re-enabling a deleted Masked alias returns a problem-details error and changes nothing

**Given** a User calls the endpoints for a Masked alias owned by another User
**When** the request reaches the handler
**Then** it is answered as not found, and every state-changing route carries the AD-31 state-change guard (router test)

### Story 15.2: Send and reply from a Masked alias

As a User,
I want to send and reply from a Masked alias,
So that I can correspond with a website or person without revealing my primary address.

**Covers:** FR-14 (send or reply; never reveals the primary address; last message received), FR-38, glossary Send-as address, AD-13, AD-28

**Acceptance Criteria:**

**Given** a User authenticated on submission (465 or 587) with an App password
**When** they submit a message whose `From` and envelope sender are one of their enabled Masked aliases
**Then** the submission is accepted as a Send-as address and enters through `delivery::submit` with the User's account limits (FR-39)

**Given** a message submitted from a Masked alias
**When** it is released for delivery
**Then** it is DKIM-signed for the Masked alias's domain, its envelope sender is the Masked alias, any `Message-ID` the server adds uses the Masked alias's domain, and no `Sender`, `Return-Path`, `Received` or other header contains the User's primary address, another Send-as address or the client IP
**And** an integration test submits from a Masked alias through a client that sets `Sender` to the primary address and asserts that no header of the delivered copy contains the primary address `[ASSUMPTION: the server removes a `Sender` header naming another address of the same User rather than refusing the message]`

**Given** a disabled or deleted Masked alias
**When** the User submits with it as `From` or envelope sender
**Then** submission is refused with a clear reason naming the disabled or deleted alias `[ASSUMPTION: a disabled Masked alias cannot send]`

**Given** mail is delivered to a Masked alias
**When** the delivery commits
**Then** the Masked alias's "last message received" time is updated `[ASSUMPTION: kept in a `directory`-owned journal table in `global.db`, written with group commit, registered in the AD-17 registry, so a delivery does not add an op-logged change per message]`

### Story 15.3: Manage Masked aliases in the Account portal

As a User,
I want a Masked aliases page in the Account portal,
So that I can create, label, copy, disable and delete aliases without technical knowledge.

**Covers:** FR-14 (Account portal list with label, creation date and last message received), FR-71 (`MVP-A+` Masked aliases), UJ-5, NFR-28, AD-25
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User with Masked aliases
**When** they open the Masked aliases page
**Then** it lists each alias with its label, creation date, state (enabled, disabled) and last message received, from `/api/v1/account/masked-aliases` only

**Given** the User creates a Masked alias from the page
**When** creation succeeds
**Then** the new address is shown with a copy action, and the list updates without reload

**Given** the User deletes a Masked alias
**When** they confirm the destructive action
**Then** the page states that the address will refuse mail forever and can never be reused, and the alias moves out of the active list
**And** all text comes from the shared EN/FR catalog (AD-25), and browser end-to-end tests cover create, disable, re-enable and delete

### Story 15.4: Enforce storage quotas per Hosted domain

As an Administrator,
I want to set a storage quota on a Hosted domain,
So that one organization's domain cannot fill the host, and I know which account is responsible when it fills up.

**Covers:** FR-15 (`MVP-A+` per-domain quotas and naming the account), AD-4, AD-8, AD-23, AD-28, AD-32

**Acceptance Criteria:**

**Given** the Administrator sets a quota on a Hosted domain through `/api/v1/admin`, the CLI or the Admin console domain view
**When** the `directory` op commits
**Then** the quota is stored as an attribute of the domain owned by `directory` (AD-23: entity attributes belong to their owner) and the change is written to the audit log

**Given** a Hosted domain whose summed account usage plus an incoming message exceeds its quota
**When** mail for one of its Mailbox accounts arrives
**Then** the server answers a temporary error at RCPT time when `SIZE` declares more than the remaining domain quota, and at end of data otherwise; IMAP APPEND fails with the standard quota error, exactly as for the account quota (FR-15)
**And** the domain usage used for admission is computed from per-account quota counters and may lag by at most the messages in flight `[ASSUMPTION: an in-memory domain usage total refreshed after each account commit, no cross-store transaction]`

**Given** a domain reaches its quota
**When** admission first refuses mail for it
**Then** the `AlertSink` emits a deduplicated event to the Administrator channels naming the Hosted domain and the Mailbox account using the largest share of its quota `[ASSUMPTION: the largest account is the one "filling" the domain]`
**And** User notifications at 80 and 95 percent of the account quota keep working unchanged

**Given** an IMAP client issues `GETQUOTAROOT`
**When** the mailbox belongs to a domain with a quota
**Then** the response lists both the account quota root and the domain quota root (RFC 9208) `[ASSUMPTION: the domain quota is exposed as a second quota root]`

### Story 15.5: Export the Spam metric to Prometheus

As an Operator,
I want the Spam metric exported as Prometheus metrics,
So that I can graph and alert on missed spam and false positives with my existing monitoring.

**Covers:** FR-34 (`MVP-A+` Prometheus export), NFR-26 (Spam metric), Conventions (Metrics)

**Acceptance Criteria:**

**Given** the spam learner records Junk moves (AD-20)
**When** `/metrics` is scraped on the admin listener with the scoped read-only token
**Then** it exposes gauges over the last whole weeks, since a User can take a move back and a counter may not go down (from story 4.13): `tabellarius_spam_missed`, `tabellarius_spam_false_positives` and `tabellarius_spam_known_correspondent_false_positives`, server-wide, without per-account labels as the metrics convention requires; per-account, per-week values stay in the Admin console and Account portal (FR-34 reading, conventions Metrics)
**And** spam deleted from the Inbox without a Junk move is not counted (FR-34)

**Given** a COPY into Junk followed later by an EXPUNGE of the Inbox membership
**When** the metric is scraped
**Then** the message is counted once (FR-31)

**Given** the metrics endpoint
**When** it is scraped without the token, or from the web host
**Then** it refuses the request, and no metric exposes account data (FR-69)

### Story 15.6: Seal forwarded mail with ARC

As a User who forwards mail to Gmail or Outlook.com,
I want forwarded mail to carry an ARC seal,
So that receivers that trust the server's seal keep accepting mail whose DMARC breaks in transit.

**Covers:** FR-16 (`MVP-A+` ARC seal), CR-1 (RFC 8617), SM-5, AD-13, AD-24 (exact pin), Stack (`mail-auth` `arc` feature)

**Acceptance Criteria:**

**Given** a message forwarded by User Forwarding, an Alias with an external target or a Sieve redirect
**When** the outbound worker in `smtp` releases it
**Then** it adds an ARC set (`ARC-Authentication-Results` from the inbound authentication results carried on the queue entry, `ARC-Message-Signature`, `ARC-Seal`) signed at release with the forwarding Hosted domain's DKIM key through a `crypto` signer handle, after SRS rewriting (AD-13)
**And** mail submitted by Users or Sending identities is never ARC-sealed

**Given** an inbound message that already carries a valid ARC chain of instance n
**When** it is forwarded
**Then** the new set has instance n+1 and `cv=pass`; with an invalid chain the seal says `cv=fail`; at the RFC 8617 instance limit no seal is added and the message is still forwarded

**Given** the e2e Docker harness with a peer MTA that verifies ARC
**When** a DKIM-signed message is forwarded through an Alias with an external target
**Then** the peer validates the chain, SPF passes through SRS and the original DKIM signature is intact (SM-5)
**And** `mail-auth` resolves through `dns` for its seal verification (AD-29)

**Given** the Stack row for `mail-auth` (exact pin `=0.17.0`, `default-features = false`, `features = ["aws-lc-rs", "arc"]`)
**When** this story lands
**Then** sealing uses the `arc` feature of that pinned row, no other `mail-auth` feature or version is added, and `cargo deny` still finds one `aws-lc-sys` version in the graph (AD-24)
**And** before the story starts, the status of draft-ietf-dmarc-arc-to-historic is re-checked and recorded in the story; inbound ARC results stay trusted only for the configured trusted-forwarder list whatever the outcome (spine watch item) `[ASSUMPTION: a move of ARC to historic before this story is an owner call on dropping the seal, not a silent change]`

### Story 15.7: File received DMARC and TLS-RPT reports in a dedicated Mailbox

As an Administrator,
I want aggregate reports sent to my Hosted domains collected in one Mailbox,
So that I can review them before tightening DMARC and MTA-STS, until the P4 report dashboard exists.

**Covers:** FR-28, FR-4 (report address of the generated DMARC and TLS-RPT records), AD-28

**Acceptance Criteria:**

**Given** a Hosted domain whose generated DMARC `rua` and TLS-RPT `rua` name its report address `[ASSUMPTION: one report address per Hosted domain for both report types, created with the domain]`
**When** an aggregate report arrives for that address
**Then** `delivery::deliver` files it into a dedicated Mailbox of the Mailbox account that receives the domain's `postmaster` mail `[ASSUMPTION: that account, in a Mailbox named "Reports" created on first use]`
**And** the report address cannot be removed while the domain's published records name it

**Given** a report message
**When** it is filed
**Then** it is not parsed, it does not trigger vacation replies or Forwarding, and it is not filed to Junk unless a server-wide refusal applies at SMTP time `[ASSUMPTION: report mail bypasses Junk filing]`
**And** a compressed report attachment (gzip or zip) is not treated as a dangerous attachment

**Given** a Hosted domain whose `rua` names an address in another Hosted domain
**When** the DNS records of FR-4 are generated
**Then** they include the RFC 9990 external destination authorization record for that pair `[ASSUMPTION]`

**Given** the e2e harness sends a DMARC aggregate report and a TLS-RPT report to the report address
**When** delivery completes
**Then** both are visible over IMAP in the Reports Mailbox

### Story 15.8: Send daily DMARC aggregate reports

As an Operator,
I want the server to send DMARC aggregate reports to domains that request them,
So that other domain owners see how their mail fares at my server, as a good citizen of the mail ecosystem.

**Covers:** FR-44 (DMARC aggregate reports, RFC 9990), CR-1, NFR-22, NFR-23, AD-2 (`smtp` row lists the fork), AD-4 (DMARC evaluation rows), AD-13, AD-14, AD-17, AD-24 (fork ported to the pinned `mail-auth` API)

**Acceptance Criteria:**

**Given** the forked report module `mail-auth-reports-tab`: the `mail-auth` 0.13.3 report module, already RFC 9990 conformant, which `mail-auth` removed in 0.14 while closing the types it used (AD-24)
**When** this story starts
**Then** the fork is vendored in `third_party/mail-auth-reports-tab` with the upstream license, a provenance header and its `THIRD_PARTY.md` row, and ported to the API of the pinned `mail-auth` `=0.17.0`, with no second `mail-auth` version in the graph; the port is sized and done in this story
**And** its output is still checked against the RFC 9990 aggregate report schema with test vectors after the port, and any gap is fixed in the fork with its provenance kept
**And** only `smtp` depends on it, as its AD-2 row lists

**Given** inbound messages evaluated by DMARC (FR-26)
**When** each evaluation completes
**Then** one row per message records the source IP, the header `From` domain, the SPF and DKIM identifiers and results, the policy evaluated and the disposition, and no local recipient address
**And** the rows live in the `queue`-owned journal table of `queue.db` that AD-4 lists for DMARC evaluation rows, registered in the AD-17 registry `[ASSUMPTION: retained 7 days]`; Shadow mode traffic is not recorded `[ASSUMPTION]`

**Given** a domain whose DMARC record publishes `rua` targets
**When** the daily report job runs `[ASSUMPTION: once per UTC day]`
**Then** `smtp` builds one gzip-compressed RFC 9990 report per domain and target and sends it through `delivery::send_system`, DKIM-signed for the mail host's domain, under the server ceiling only (AD-13)
**And** a `rua` in a domain other than the policy domain receives a report only when the external destination authorization record resolves through `dns`

**Given** NFR-22 lists every outside contact
**When** this story ships
**Then** outbound DMARC aggregate reports are added to the egress registry in `types` and to the Admin console's outside-contacts list, stating that they disclose sending IP addresses and message counts per sending domain (NFR-22 names them in its closed list)
**And** a setting turns DMARC report sending off, with its reason registered (AD-23), and once off no report is built or sent `[ASSUMPTION: on by default, as FR-44 states]`

**Given** a report whose delivery fails
**When** the target bounces
**Then** no report about the failure is generated and nothing loops; the failure is visible in the server's Delivery history

### Story 15.9: Send daily TLS-RPT reports

As an Operator,
I want the server to send TLS-RPT reports to domains that request them,
So that receivers learn about TLS failures on mail sent to them, including MTA-STS `testing` failures.

**Covers:** FR-44 (TLS-RPT reports, RFC 8460, off switch), FR-41 (`testing` failures reported through TLS-RPT), NFR-19, NFR-22, AD-13, AD-14, AD-23

**Acceptance Criteria:**

**Given** outbound delivery attempts recorded in the `queue` attempt journal with their policy (DANE, MTA-STS, none) and TLS outcome
**When** the daily report job runs
**Then** for each recipient domain publishing a `_smtp._tls` TXT record, `smtp` builds an RFC 8460 report with success and failure session counts per policy and failure details (for example `sts-policy-fetch-error`, `validation-failure`, `tlsa-invalid`, `certificate-expired`, `starttls-not-supported`)
**And** an MTA-STS `testing` failure and a handshake that needed the classical or plaintext fallback are reported as failures without having blocked delivery

**Given** a `mailto:` report URI
**When** the report is sent
**Then** it goes through `delivery::send_system` as a gzip `application/tlsrpt+gzip` attachment, DKIM-signed

**Given** an `https:` report URI
**When** the report is posted
**Then** the POST goes through `fetch` only (AD-14), so a URI resolving to a loopback, private or metadata address is refused (NFR-19) and the refusal is logged
**And** TLS-RPT reports, by mail and by upload, are listed in the egress registry and the Admin console's outside-contacts list with what they disclose (NFR-22 names them in its closed list)

**Given** the TLS-RPT sending setting
**When** the Administrator turns it off
**Then** no TLS-RPT report is built, mailed or posted, the change is audited with its reason (AD-23), and the outside-contacts list shows the contact as off `[ASSUMPTION: on by default, as FR-44 states]`

**Given** the attempt journal retention
**When** the report covers a day
**Then** every attempt of that day is still present `[ASSUMPTION: attempt journal kept at least 48 hours, within the Delivery history retention]`, verified by an integration test with a local signed DNS zone (CR-3)

### Story 15.10: Re-check DNS records daily and notify drift

As an Administrator,
I want every Hosted domain's records re-checked daily,
So that I am told when a record disappears or drifts before mail starts failing.

**Covers:** FR-5 (`MVP-A+` daily re-check), FR-90 (`MVP-A+` DNS drift notified), AD-29, AD-32

**Acceptance Criteria:**

**Given** a configured server
**When** the daily `dnscheck` job runs `[ASSUMPTION: at a randomized time within the day to spread queries]`
**Then** it re-resolves the full expected record set of every Hosted domain (FR-4) through `dns` and compares it with what the domain publishes

**Given** a record missing, changed to a weaker value, or diverging from the expected set
**When** the job finishes
**Then** the `AlertSink` emits one deduplicated DNS drift event per domain naming each failing record, its expected and observed values, and `notify` dispatches it on the configured channels (FR-90)
**And** when the record is fixed, the next check clears the alert and the Admin console DNS view returns to green

**Given** the resolver returns `Unavailable` or `Bogus` for a record
**When** the check runs
**Then** the result is reported as "could not verify", not as drift, and is retried at the next run

**Given** a stricter policy the Operator published (for example DMARC `p=reject` where the expected record says `p=none`)
**When** the check compares
**Then** it is not reported as drift (FR-4: a stricter existing policy is kept)

### Story 15.11: Apply the DNS diff through a DNS provider API

As an Operator,
I want the server to apply its DNS record diff through my DNS provider's API,
So that setting up and maintaining a Hosted domain does not require copying records by hand.

**Covers:** FR-4 (`MVP-A+` DNS provider API), NFR-22 (DNS provider APIs opt-in), AD-14, AD-18, AD-9

**Acceptance Criteria:**

**Given** the DNS provider API clients built for FR-6 DNS challenges `[ASSUMPTION: the provider set fixed in Epic 2 is reused, no new provider is added here]`
**When** the Administrator stores provider credentials for a Hosted domain
**Then** the credentials are stored as encrypted secrets (FR-60), never logged, and the change is audited; the feature is off until credentials are given

**Given** a domain with a record diff (FR-4)
**When** the Administrator chooses to apply it
**Then** `admin` takes the diff from `dnscheck` and applies it through `acme`'s provider client, creating or changing only the records the diff names, and an audit entry lists every change with the Administrator's reason

**Given** a record the system did not create (for example an SPF mechanism of another sender or an unrelated TXT record)
**When** a diff is applied
**Then** it is never deleted; SPF is merged, not replaced, and a stricter existing DMARC policy is never lowered (FR-4)
**And** the system records the provider identifiers of records it created, so later changes touch only those

**Given** the provider API returns an error or times out
**When** applying
**Then** the operation stops at the first failure, reports which records were applied and which were not, and the next daily check (Story 15.10) reflects the real state

### Story 15.12: Guide the DMARC and MTA-STS ramp in the Admin console

As an Administrator,
I want the Admin console to tell me when it is time to tighten DMARC and MTA-STS,
So that my domains reach `p=reject` and `enforce` without breaking legitimate mail.

**Covers:** FR-4 (`MVP-A+` DMARC and MTA-STS ramp guidance), FR-6 (MTA-STS policy served by the server), FR-28
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a Hosted domain published with DMARC `p=none`
**When** 4 weeks have passed since the record was first verified at `p=none` `[ASSUMPTION: the start date is recorded as a per-domain policy key in `config`, since DNS check results are ephemeral]`
**Then** the Admin console domain view proposes moving to `quarantine`, and after a further period to `reject` `[ASSUMPTION: 4 weeks again]`, each time linking to the Reports Mailbox (Story 15.7) to review first

**Given** a Hosted domain whose MTA-STS policy is in `testing`
**When** 2 weeks have passed in `testing`
**Then** the console proposes `enforce`, pointing to the received TLS-RPT reports first

**Given** the Administrator accepts a proposed step
**When** they confirm it
**Then** the generated record changes in the domain's diff, the served MTA-STS policy and its `_mta-sts` `id` change together for an `enforce` step, the change is audited, and with a DNS provider configured (Story 15.11) the console offers to apply the diff
**And** nothing changes without the Administrator's confirmation

**Given** a domain whose published policy is already stricter than the proposed step
**When** the view renders
**Then** no step is proposed and the stricter policy is never lowered

### Story 15.13: Publish TLSA records and roll the MX key without breaking DANE

As an Operator with a DNSSEC-signed zone,
I want the server to publish TLSA records and rotate its MX key safely,
So that senders using DANE can authenticate my server and never see a TLSA mismatch.

**Covers:** FR-4 (`MVP-A+` TLSA records), FR-6 (`MVP-A+` key kept on renewal, staged rotation), AD-2 (`dnscheck -> acme` edge), AD-16 (MX key kept once TLSA is published, expected TLSA set), AD-29

**Acceptance Criteria:**

**Given** a Hosted domain whose MX host zone validates as `Secure` through `dns`
**When** the record set is generated
**Then** it includes a `_25._tcp.<mx-host>` TLSA record `3 1 1` for the current MX key `[ASSUMPTION: DANE-EE SPKI SHA-256]`; for an `Insecure` zone no TLSA record is proposed
**And** `dnscheck` reads the expected TLSA set from `acme` through the `dnscheck -> acme` edge of AD-2 (AD-16 Host set), with no injected handle

**Given** a published TLSA record
**When** the MX certificate renews
**Then** `acme` keeps the same key, so the TLSA record stays valid

**Given** a key rotation (Administrator action or key-type setting change)
**When** it starts
**Then** the next key's TLSA record is added alongside the current one (through the DNS provider API when configured, otherwise shown to the Operator), and `acme` switches to the new key only after the record is visible on every authoritative server of the zone and two TTLs have passed; the old record is then proposed for removal
**And** a rotation stuck waiting more than a bound raises an alert and never switches early `[ASSUMPTION: alert after 7 days]`

**Given** the CR-3 local signed DNS zone in CI
**When** a rotation runs end to end with a DANE-validating peer MTA in the e2e harness
**Then** every delivery to the server during the rotation succeeds under DANE

### Story 15.14: Publish client autoconfiguration

As a User,
I want my mail client to find the server settings from my address,
So that setting up Thunderbird, Outlook or an iOS device needs only my address and an App password.

**Covers:** FR-56 (Mozilla autoconfig, SRV records, Autodiscover for IMAP clients, `.well-known` CalDAV and CardDAV), FR-4 (`MVP-A+` autoconfig host and SRV records), FR-6 (autoconfig host certificate), NFR-17 (autoconfig parser), CR-1 (RFC 6186), AD-15, AD-16

**Acceptance Criteria:**

**Given** a Hosted domain
**When** its record set is generated
**Then** it includes the `autoconfig.<domain>` host and SRV records with implicit TLS first: `_imaps._tcp` and `_submissions._tcp` at a higher priority than `_imap._tcp` and `_submission._tcp`, plus `_caldavs._tcp` and `_carddavs._tcp`, and `_autodiscover._tcp` pointing to the Web host `[ASSUMPTION: Autodiscover is reached through SRV so no `autodiscover.<domain>` certificate host is added to the AD-16 host set]`

**Given** Thunderbird queries `https://autoconfig.<domain>/mail/config-v1.1.xml?emailaddress=<address>` or the `.well-known/autoconfig` path
**When** `http` answers
**Then** it returns the IMAP 993 and 143, submission 465 and 587 settings with the full address as user name, and an identical answer for any address in a Hosted domain, so the endpoint does not reveal whether an account exists
**And** a domain that is not hosted gets `404`

**Given** classic Outlook POSTs an Autodiscover request
**When** the request body is parsed
**Then** the parser enforces size, depth and element-count limits from `types::limits`, has a fuzz target in `fuzz/` run in the PR fuzz smoke and nightly, and answers with the IMAP and SMTP settings (best effort, CR-2)

**Given** a DAV client requests `/.well-known/caldav` or `/.well-known/carddav` on the Web host
**When** it follows the answer
**Then** it is redirected to the DAV root and discovers the User's calendars and address books after authentication (Epic 10)

**Given** the e2e harness
**When** Thunderbird's autoconfig lookup is replayed against a test domain
**Then** the returned settings let the harness client sign in with an App password over IMAP and submission

### Story 15.15: Set up an iOS device from a configuration profile

As a User with an iPhone,
I want to download a configuration profile from the Account portal,
So that mail, calendars and contacts are set up in one step with a dedicated App password.

**Covers:** FR-56 (iOS configuration profile, single-use link, App password listed for revocation), FR-71 (`MVP-A+` iOS profile), FR-19, FR-21, CR-2 (iOS through the configuration profile; sync on a device is checked by the release-tier client matrix), AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User who re-authenticated recently (step-up, AD-31)
**When** they request a device profile
**Then** the server creates an App password scoped to `imap`, `smtp-submit` and `dav`, labeled with the device name they give, and returns a single-use download link valid 10 minutes
**And** creating the App password sends the FR-21 notification and writes the audit entry

**Given** the download link
**When** it is fetched once
**Then** it returns a `.mobileconfig` with mail (IMAP 993, submission 465), CalDAV and CardDAV payloads carrying the App password, with `Cache-Control: no-store`, served from the Web host `[ASSUMPTION: the profile is unsigned in `MVP-A+`]`
**And** a second fetch, or a fetch after 10 minutes, returns `410 Gone` and serves no secret

**Given** the User later revokes that App password on the Security page
**When** the device next connects
**Then** IMAP, submission and DAV refuse it

**Given** a downloaded profile
**When** a PR-tier test parses it
**Then** it is a well-formed configuration profile whose mail, CalDAV and CardDAV payloads name the mail host, ports 993 and 465 and the DAV discovery URLs of the host set, each with a unique payload identifier, and the App password appears only in those payloads

### Story 15.16: Send local mail through `tabellarius sendmail`

As an Operator,
I want cron, unattended upgrades and system services to send mail through a `sendmail`-compatible command,
So that system notices keep arriving once Postfix is removed.

**Covers:** FR-57, FR-38 to FR-41 (as applied to injected mail), FR-48, AD-13, AD-30, NFR-21

**Acceptance Criteria:**

**Given** the package is installed
**When** a program runs `sendmail -t`, `sendmail -f <sender> <recipients>` or `sendmail -i`/`-oi`
**Then** `tabellarius sendmail` reads the message from standard input and submits it over the dedicated Unix socket (AD-30), and the package registers it as the system `sendmail` through the distribution's alternatives mechanism `[ASSUMPTION]`
**And** common no-op flags (for example `-odi`, `-oem`) are accepted and ignored; an unknown flag exits with code 64 (`EX_USAGE`) `[ASSUMPTION: exit codes follow `sysexits.h`]`

**Given** the socket receives a connection
**When** the peer UID (from the socket credentials) is mapped to a configured Sending identity
**Then** the message enters through `delivery::submit` with origin `LocalSubmission` as that identity, with its limits (FR-48), DKIM signing, TLS policy and Delivery history (FR-38 to FR-41)
**And** a UID with no mapping is refused with exit code 77 (`EX_NOPERM`) and nothing is queued

**Given** cron mail with a bare `From: root (Cron Daemon)` and a bare `root` recipient
**When** it is submitted
**Then** the `From` is qualified with the identity's configured sender address and unqualified recipients go to a configured local recipient address, by default the FR-90 notification address `[ASSUMPTION: rewrite rather than refuse, so cron output keeps arriving]`
**And** a fully qualified `From` outside the identity's allowed senders is refused as FR-38 requires

**Given** `serve` is not running
**When** `sendmail` is invoked
**Then** it exits with code 75 (`EX_TEMPFAIL`) and a message on standard error; it never opens a store itself (AD-30 lock)

**Given** a loop in which a cron job sends 1,000 messages in a minute
**When** they are submitted
**Then** the identity's per-minute limit refuses the excess with a temporary error naming the limit, and suspension follows FR-39 only

### Story 15.17: Show Users the Delivery history of their sent mail

As a User,
I want to see what happened to the mail I sent in the last 30 days,
So that I know whether a message was delivered, delayed or refused, and why.

**Covers:** FR-46, FR-71 (`MVP-A+` Delivery history), FR-51 (decoded remote answer), FR-16 (forwarding refusals visible to the forwarding User), NFR-23, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User
**When** they call `GET /api/v1/account/delivery` with optional recipient, date range and status filters
**Then** they receive the Delivery records of messages submitted by their own Mailbox account in the last 30 days, including mail sent from their Masked aliases and forwards refused on their behalf, each with attempts, status and the remote answer decoded in plain language

**Given** a Delivery record of another account or of a Sending identity
**When** the User requests it by id
**Then** the answer is not found, and no source IP of another User appears in any record

**Given** the Account portal
**When** the User opens the sent-mail Delivery history page
**Then** it lists records newest first with status, recipient and decoded cause, and opens a record showing each attempt
**And** a record older than 30 days is not shown even when the server retains Delivery history longer (FR-51 up to 90 days)

**Given** a User's own view
**When** they read their Delivery history
**Then** no audit entry is written (only an Administrator's search of a User's records is audited, FR-43)

### Story 15.18: Build filtering rules in the rule editor

As a User,
I want a simple rule editor in the Account portal,
So that I can sort my mail without writing Sieve.

**Covers:** FR-29 (`MVP-A+` rule editor generating Sieve), FR-71 (`MVP-A+` rule editor), FR-21 (redirect confirmation), AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User
**When** they build a rule from conditions (sender, recipient, subject or a named header contains, is or matches; size above or below; plus-address tag) and actions (file into a Mailbox, mark read, flag, discard, redirect, stop)
**Then** the portal sends a structured rule set to `/api/v1/account`, `filters` generates a Sieve script using only the supported extensions (FR-29), compiles it with the `sieve` crate before saving, and stores it through a `filters` op
**And** a rule that would need an unsupported extension cannot be built

**Given** a rule with a redirect to an external address
**When** it is saved
**Then** the redirect stays inactive until the User confirms it with re-authentication (FR-21), and the notification and audit entry are emitted

**Given** a script generated by the editor
**When** the User reopens the editor
**Then** the rules are shown as they were built (round trip)
**And** a hand-uploaded script that the editor cannot represent is shown read-only with an option to replace it, never silently rewritten `[ASSUMPTION]`

**Given** browser end-to-end tests
**When** they create, edit, reorder and delete rules
**Then** a delivered test message is filed according to the saved rules

### Story 15.19: Open or export a User's mail only with a stated, audited reason

As an Administrator,
I want to open, export or preview a User's mail only through an explicit action that records my reason,
So that every access to mail content is accountable.

**Covers:** FR-70 (explicit action with reason; Admin console and command line; audit log; procedural control), FR-66 (Administrator export audited), NFR-25, AD-18, AD-16, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md) for the Admin console dialog

**Acceptance Criteria:**

**Given** an Administrator in the Admin console or the CLI
**When** they request access to a User's mail content (message list with subjects, a message body, an attachment, an export, or a preview during a restore)
**Then** the request is refused unless it carries a non-empty reason `[ASSUMPTION: at most 500 characters]`, and on acceptance an access grant bound to the Administrator, the account and the reason is recorded through `audit::record` before any content is served ("audit before act", AD-18) `[ASSUMPTION: a grant covers one account for at most the Administrator session idle timeout]`

**Given** a granted access
**When** the Administrator opens a message
**Then** `content` serves the body only from the Content origin through a signed URL bound to the Administrator principal and the object (AD-16), and writes one audit entry per message opened, referencing the grant
**And** a signed URL used after the grant expires, or for another account, is refused

**Given** the CLI over the admin Unix socket
**When** `tabellarius admin mail show` or `tabellarius admin export` targets a User's account with `--reason`
**Then** the same grant and audit entries are written under the invoking system user (FR-23), and without `--reason` the command exits with an error and serves nothing

**Given** the Admin console
**When** the access dialog is shown
**Then** it states that this is a procedural control, not a cryptographic one, and on an Organization install it documents the duty to inform staff

**Given** an integration test
**When** an Administrator session tries every content route without a grant
**Then** every route is refused and no content byte is returned

### Story 15.20: Show Administrator access on the User's Security page

As a User,
I want my Security page to show every time an Administrator accessed my mail and why,
So that access to my mail is never invisible to me.

**Covers:** FR-70 (shown on the User's Security page; Organization install switch audited), FR-21 (`MVP-A+` Administrator access on the Security page), FR-66 (`MVP-A+` export on the Security page), NFR-23, NFR-25
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** audit entries of Administrator access to a User's content (Story 15.19)
**When** the User opens the Security page
**Then** `/api/v1/account` returns, and the portal lists, each access with its date, the kind of access (opened, exported, previewed during restore), the Administrator's display name and the reason, within the audit retention (NFR-23, 6 months)

**Given** a Personal install
**When** any setting change is attempted to hide these entries
**Then** no such setting exists for a Personal install; the display is always on

**Given** an Organization install
**When** the Operator turns off the Security page display
**Then** the change is a `config` op written to the audit log with the actor and reason, the Admin console shows the display as off, and access entries remain in the audit log
**And** turning it back on shows past entries again

**Given** the audit log is pseudonymized (AD-18)
**When** the account is later destroyed (FR-61)
**Then** the access entries remain only in the audit log with the account pseudonymized, and no Security page data survives the account

### Story 15.21: Bind the Master key to the TPM when one exists

As an Operator,
I want the Master key credential bound to the host's TPM,
So that a copy of the disk alone does not reveal mail.

**Covers:** FR-3 (`MVP-A+` TPM binding; protection statement), AD-9, AD-30

**Acceptance Criteria:**

**Given** a host with a usable TPM 2.0
**When** the root step `tabellarius keys` creates or re-wraps the Master key credential
**Then** the systemd encrypted credential is sealed with the TPM `[ASSUMPTION: `systemd-creds` with a TPM2-bound key, host key combined]`, and the setup page and the Admin console state that a copy of the disk alone does not reveal mail
**And** on a host without a TPM, the credential is created as in MVP-A and the console keeps the weaker statement (FR-3)

**Given** an existing MVP-A installation on a TPM host
**When** the Operator runs the re-wrap command
**Then** the credential is re-sealed to the TPM, takes effect at the next restart (AD-30), and the action is audited under `LocalPeer { uid: 0 }`; a non-root caller is refused

**Given** a host whose TPM is lost (board replaced)
**When** the Operator restores onto a new host with the Recovery bundle
**Then** the restore succeeds, because the Recovery bundle never depends on the TPM; verified in the e2e harness with a software TPM `[ASSUMPTION: swtpm in the Docker harness]`

### Story 15.22: Sign in with a passkey

As a User or an Administrator,
I want to register a passkey as my second factor,
So that I sign in without typing TOTP codes and resist phishing, on the Account portal now and the Webmail later.

**Covers:** FR-18 (`MVP-A+` passkeys; relying party identifier), FR-1 (passkey enrollment refused on a `localhost` origin), FR-11, FR-21, glossary 2FA, AD-4 (WebAuthn material owned by `auth`), AD-10, AD-12, AD-24, AD-31
**Prerequisites:** owner decision on AD-24 MPL-2.0 for `webauthn-rs`, or the permissive `passkey` crate as relying party (spine Deferred), taken before this story starts; bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the owner decision and the `deny.toml` of story 1.2, which carries no MPL-2.0 exception
**When** the WebAuthn crate is added
**Then** if the owner accepted MPL-2.0 for `webauthn-rs`, this story adds the first crate-scoped `exceptions` entry for that crate alone, unmodified, with a comment naming the crate and the owner decision, while `[licenses] allow` still omits `MPL-2.0`; if the owner chose the `passkey` crate, `deny.toml` keeps no exception
**And** a `cargo deny` wrapper restricts the crate to `auth`, `THIRD_PARTY.md` records it, and no other crate can depend on it
**And** the WebAuthn verifier is the only non-aws-lc cryptography this story adds, as the owner confirmed for AD-10

**Given** a signed-in User or Administrator who re-authenticated recently (step-up)
**When** they register a passkey from the Account portal or the Admin console
**Then** `auth` stores the credential as WebAuthn material in `global.db` through an op, with the relying party identifier set to the registrable domain of the mail host `[ASSUMPTION: derived with an embedded public suffix list, overridable by a setting]`, and sends the FR-21 notification and audit entry

**Given** a registered passkey
**When** the owner signs in with the account password then the passkey
**Then** the passkey satisfies 2FA as TOTP does `[ASSUMPTION: passkeys are a second factor, per the glossary; passwordless sign-in is not in scope]`, the sign counter update is an op, and a passkey registered on the Account portal also works on a host behind the reverse proxy (FR-8) because the relying party identifier and expected origins come from configuration, never from request headers of an untrusted peer

**Given** a request whose origin is `localhost` or an IP literal (for example the Admin console through an SSH tunnel)
**When** passkey enrollment is attempted
**Then** it is refused with a message that TOTP remains available (FR-1)

**Given** an Administrator whose only 2FA method is a passkey
**When** they try to remove it
**Then** removal is refused, since Administrator accounts always require 2FA (FR-11); recovery codes keep working for Users

**Given** passkeys exist
**When** the User opens the Security page
**Then** each passkey is listed with its label, creation and last use, and can be revoked with step-up

### Story 15.23: Restore one Mailbox account or one Mailbox into the live server

As an Operator,
I want to restore one Mailbox account, or one Mailbox, from a backup into the running server,
So that a User who deleted mail by mistake gets it back without touching anyone else.

**Covers:** FR-63 (`MVP-A+` per-account and per-Mailbox restore), FR-70 (preview during a restore), AD-8, AD-20, AD-26

**Acceptance Criteria:**

**Given** a verified backup in the backup target and `serve` running
**When** the Operator runs `tabellarius restore --account <id> [--mailbox <name>] --from <backup>` over the admin socket, or calls the same `/api/v1/admin` operation
**Then** the account set is decrypted with the account DEK generation it names, verified against the manifest (AD-26), and its messages are written through `store` ops into a new Mailbox named after the backup date `[ASSUMPTION: "Restored <YYYY-MM-DD>", with child Mailboxes mirroring the restored Mailboxes for an account restore]`
**And** no other Mailbox, account, UIDVALIDITY or JMAP and DAV token changes (AD-26: per-account restore creates new Mailboxes and changes nothing else)

**Given** restored Junk memberships
**When** the spam learner reads the op log
**Then** it does not train on them, because their origin is not `User` (AD-20)

**Given** the restore would exceed the account quota, or the data volume is below the free-space reserve
**When** it runs
**Then** it is refused before writing, naming the size needed `[ASSUMPTION: refused unless the Administrator raises the quota first]`, and the reserve refusal follows AD-8

**Given** a backup whose account DEK generation has been destroyed (account deleted and destroyed, FR-61)
**When** a restore of that account is requested
**Then** it is refused with a message naming the missing key generation, and nothing is written

**Given** the Administrator wants to preview a message before restoring
**When** they open it from the backup
**Then** the preview requires a reason and is audited as Story 15.19 defines, and appears on the User's Security page (Story 15.20)

**Given** an IMAP client connected to the account during the restore
**When** the restore commits
**Then** the client sees the new Mailboxes through LIST and IDLE updates without a full resynchronization of existing Mailboxes

### Story 15.24: Export and import the configuration as versioned TOML

As an Operator,
I want to export the server configuration to a versioned TOML file and import it with a diff preview,
So that I can review, back up, version and move my configuration, and any later release can read it.

**Covers:** CR-4, FR-68 (`MVP-A+` TOML export and import with diff preview), FR-88, FR-3 (Master key never in the configuration export), AD-23, NFR-17, NFR-20

**Acceptance Criteria:**

**Given** a configured server
**When** the Operator runs `tabellarius config export` or calls the `/api/v1/admin` export
**Then** a TOML file with a `format_version` and every registered setting (server-wide and per-domain policy keys) is produced `[ASSUMPTION: the export holds settings as AD-23 defines them; domains, accounts and other entities are not part of it]`
**And** it never contains the Master key, and secret-valued settings (for example commercial blocklist keys, webhook tokens, DNS provider credentials) are exported as redacted references, never in clear `[ASSUMPTION]`

**Given** a TOML file
**When** the Operator imports it with a dry run
**Then** the system shows a diff of every setting that would change, marks the changes that weaken security and those that need a restart, and changes nothing

**Given** the Operator confirms the import
**When** it applies
**Then** every change is validated first and applied as one batch of `config` ops, each audited; one invalid value or unknown key refuses the whole import and nothing changes (NFR-20 fail closed)

**Given** export files of every earlier `format_version`
**When** CI runs
**Then** a fixture per earlier version imports successfully into the current release (CR-4), and adding a new format version without a fixture fails the test

**Given** the TOML import parser reads Operator-supplied input
**When** it parses
**Then** it enforces size and nesting limits from `types::limits` and has a fuzz target in `fuzz/` (NFR-17)

### Story 15.25: Complete the Admin console with backups, restores, configuration and every server feature

As an Administrator,
I want every server feature in the Admin console,
So that I never need the command line for day-to-day administration.

**Covers:** FR-68 (`MVP-A+` every server feature, backups and restores, TOML export and import with diff preview), PRD §7 (Admin console completed), FR-63, CR-4, AD-25, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Admin console backups view
**When** the Administrator opens it
**Then** it lists backups with date, size, verification status and the off-host warning, starts a backup now, and starts a per-account or per-Mailbox restore (Story 15.23) with each destructive or content-revealing step confirmed and reasoned

**Given** the configuration view
**When** the Administrator exports or imports TOML
**Then** the import shows the diff preview of Story 15.24 with security-weakening and restart-needing changes highlighted, and applies only on confirmation

**Given** the `MVP-A+` features of this epic (Masked alias domain, per-domain quotas, report settings, DNS provider credentials and diff application, TLSA rotation status, local `sendmail` identity mapping, passkeys for Administrators, Administrator content access and the Organization display switch)
**When** the Administrator looks for them
**Then** each has a console view backed only by `/api/v1/admin`

**Given** a CI parity test
**When** it enumerates every `/api/v1/admin` operation
**Then** each one is reachable from a console view, except a listed set of root-only or offline actions that stay on the command line by design `[ASSUMPTION: Administrator 2FA reset (FR-11), Master key creation, rotation and TPM binding (AD-30), setup, full restore and offline check (AD-30 lock)]`, and adding an operation without a view or an exception fails the test

### Story 15.26: Accept imported Modoboa hashes and upgrade them on sign-in

As a User moving from Modoboa,
I want my existing password to keep working after import and be upgraded silently,
So that the Cutover does not force me to reset my password, and weak legacy hashes disappear as I sign in.

**Covers:** FR-17 (imported Modoboa hashes, replacement on next sign-in, weak schemes flagged with a count and a forced reset that issues Activation links; the Admin console view included), FR-10 (links for several accounts delivered as one list), AD-12 (typed imported hashes)
Moved here from story 3.2 (owner, 2026-12-23): until it lands, an imported account chooses a new password through an Activation link (story 6.1).

**Acceptance Criteria:**

**Given** the schemes the supported Modoboa versions can write, taken from their source when this story starts
**When** the epic 6 importer imports a credential
**Then** each hash is stored typed by its scheme and the account gets no Activation link; for an unsupported scheme nothing is stored and the account gets its link as before
**And** the import report lists every scheme found, how many accounts use it and which are weak (FR-72)

**Given** an account holding an imported hash
**When** the User signs in successfully on IMAP
**Then** the password is verified with the legacy verifier against the input as typed, not normalized, since Modoboa hashed it that way, and the stored credential is replaced by an argon2id hash of its NFKC-normalized form in the same flow (FR-17), so the next sign-in no longer uses the legacy verifier
**And** a test with an accented password imported in decomposed form signs in, then signs in again with the composed form after the upgrade

**Given** an imported hash in a scheme the project classifies as weak
**When** it is stored
**Then** it is flagged, and `tabellarius admin auth legacy-hashes` reports the number of accounts per legacy scheme and which accounts they are, and the Admin console shows the same, with a forced reset for one or all of them, audited, whose links are shown once as one list (FR-10)

**Given** an account with a legacy hash
**When** the Administrator forces a reset with `tabellarius admin account force-password-reset`, for one account or for every account with a legacy hash
**Then** the legacy hash is no longer accepted on any protocol, each account gets an Activation link (story 3.1) through which its User chooses a new password, and the action is audited [ASSUMPTION: forcing a reset disables the legacy hash at once]
**And** a reset of several accounts prints their links as one list, once (FR-10)

**Given** a sign-in against a legacy hash
**When** its verification runs
**Then** it goes through the same `auth::authenticate` path, rate limiter and acceptance matrix as any password

## Epic 16: Ready for public release

The project can be installed by anyone from signed `.deb` and `.rpm` packages through signed APT and DNF repositories, upgraded and rolled back one minor version without losing mail, and trusted at the public-release bar: the 7-day soak and the NFR-5 scale test pass, every remaining parser is fuzzed and differentially tested, the Admin console, Account portal and setup page meet WCAG 2.2 AA and ship in French, the CR-2 client matrix is checked, and the first public release is cut with an annotated, GPG-signed tag.

**Estimate:** 2 to 4 weeks

### Story 16.1: Build and sign the `.rpm` package

As an Operator on a RHEL-compatible host,
I want a signed `.rpm` package,
So that I can install Tabellarius on RHEL-compatible 9 and 10 the same way as on Debian.

**Covers:** FR-86 (`MVP-A+` signed `.rpm`; upgrades preserve the data directory and the Master key credential; journal retention), NFR-21, NFR-24, NFR-30, NFR-32, AD-30

**Acceptance Criteria:**

**Given** the release build in Docker
**When** the packaging step runs
**Then** `cargo-generate-rpm` 0.21.1 produces an x86_64 `.rpm` with the binary, the hardened systemd unit (`Type=notify`, `WatchdogSec=`, `LoadCredentialEncrypted`, `CAP_NET_BIND_SERVICE`, `MemoryMax=`), the service user, the journal retention drop-in matching NFR-23, and the `tabellarius sendmail` alternative (Story 15.16)
**And** the package is signed with the project's release key and ships with its CycloneDX SBOM

**Given** a fresh RHEL-compatible 9 and 10 container in the e2e harness `[ASSUMPTION: Rocky Linux or AlmaLinux images, with systemd]`
**When** the package is installed
**Then** the post-install root step creates the Master key credential as the `.deb` does (AD-30), the service starts, signals `READY=1`, and never runs as root after binding its ports
**And** it runs with SELinux enforcing `[ASSUMPTION: under the default service domain; a dedicated SELinux policy is not in scope]`

**Given** an installed `.rpm` with mail stored
**When** a newer `.rpm` is installed over it
**Then** the data directory and the Master key credential are preserved and mail received before the upgrade is readable over IMAP after it

**Given** the package is removed without purge
**When** the Operator lists the data directory and the credential
**Then** both remain

### Story 16.2: Publish signed APT and DNF repositories

As an Operator,
I want signed APT and DNF repositories,
So that I install and upgrade with my distribution's package manager and verified signatures.

**Covers:** FR-86 (`MVP-A+` signed APT and DNF repositories for the supported distributions: Debian 12 and 13, Ubuntu 24.04 LTS, RHEL-compatible 9 and 10, on x86_64), NFR-32, spine Deployment (repositories on GitHub Pages, following Lorica's `dist/`)

**Acceptance Criteria:**

**Given** a release build
**When** the repository job runs
**Then** it publishes an APT repository with signed `InRelease` and `Release.gpg` for Debian 12, Debian 13 and Ubuntu 24.04, and a DNF repository with signed packages and a signed `repomd.xml` for RHEL-compatible 9 and 10, on GitHub Pages, following Lorica's `dist/` tooling
**And** the documentation gives the signing key fingerprint and the repository setup for each distribution

**Given** a fresh container of each supported distribution in the e2e harness
**When** the Operator adds the repository and installs `tabellarius`
**Then** the install verifies the repository signature and the service starts; a tampered package or index fails verification

**Given** a host installed from the repository
**When** a newer release is published and the Operator upgrades through the package manager
**Then** the upgrade follows FR-87 (snapshot, drain, migration) and mail is preserved

**Given** the repository contents
**When** a new minor is published
**Then** the previous minor's packages stay available in the repository `[ASSUMPTION: at least the previous minor is kept, so Story 16.3 rollbacks can install it]`

### Story 16.3: Roll back to the previous minor version without losing mail

As an Operator,
I want to go back to the previous minor version after an upgrade,
So that a bad release never forces me to choose between a bug and the mail received since the upgrade.

**Covers:** FR-87 (`MVP-A+` previous minor runs on the migrated store), AD-5 (evolution), AD-22
**Prerequisites:** owner confirmation of the AD-22 reading (the previous minor opening a store migrated by the next one, refining FR-87's "refuses a schema newer than the binary"), spine Deferred

**Acceptance Criteria:**

**Given** a store migrated by minor N+1
**When** minor N starts on it
**Then** N opens every store kind (`global.db`, `queue.db`, each `account.db`) because each records a `min_reader_version` not above N, and a binary refuses only a store whose `min_reader_version` exceeds it, with a journal message naming the store (AD-22)

**Given** CI on every change
**When** a migration added in the current minor drops, renames or changes the meaning of a column or table, or when an op variant introduced in this minor is emitted
**Then** the check fails: within a minor, migrations only add, and new variants are decodable in N and emitted only from N+1 (AD-5)

**Given** the release-tier rollback test in the e2e harness
**When** it installs the previous minor from the repository, loads mail, upgrades to the candidate, receives mail, sets flags and moves messages over IMAP, then downgrades the package to the previous minor
**Then** every message acknowledged with `250` after the upgrade is present, flags and memberships match, UIDVALIDITY is unchanged and an IMAP client resynchronizes incrementally
**And** the package scripts allow the downgrade without re-running migrations or deleting data

**Given** a contracting minor (one that drops what the previous minor added)
**When** the Operator tries to roll back across it
**Then** the older binary refuses to start with a message pointing to the pre-upgrade snapshot restore (FR-87, AD-22), and the release notes of that minor say so

### Story 16.4: Fuzz the Sieve, search syntax, MTA-STS policy and autoconfig parsers

As a contributor,
I want fuzz targets for the remaining mail-side parsers,
So that hostile scripts, queries and policies cannot crash or exhaust the server.

**Covers:** NFR-17 (`MVP-A+`: Sieve, search syntax, autoconfig and MTA-STS policies), AD-2 (each L1 crate has a fuzz target), AD-15, Conventions (Tests, Test tiers)

**Acceptance Criteria:**

**Given** the `sieve` crate, the `query` crate (IMAP SEARCH criteria into the AST) and the MTA-STS policy parser
**When** the fuzz targets are added in `fuzz/`
**Then** each runs in the PR fuzz smoke and the nightly long fuzzing, with a seed corpus from the test fixtures and the author's imported scripts `[ASSUMPTION: imported scripts are redacted before entering the corpus]`
**And** each parser has explicit size, depth and cost limits in `types::limits` (for example Sieve script size, nesting and step count; search AST depth and term count; MTA-STS policy size and `mx` entries)

**Given** the Autodiscover target added in Story 15.14 and the configuration TOML target added in Story 15.24
**When** this story completes
**Then** they run in the same nightly schedule and are listed with the others in the fuzz inventory

**Given** a fuzz run finds a crash, a timeout over the cost limit or a memory growth over the limit
**When** the finding is reproduced
**Then** it is fixed, its input is added to the regression corpus, and the release is blocked while any such finding is open

### Story 16.5: Fuzz the WebDAV, iCalendar, vCard and importer parsers

As a contributor,
I want fuzz targets for the calendar, contacts and import parsers,
So that hostile events, contacts and import data cannot crash or exhaust the server.

**Covers:** NFR-17 (`MVP-A+`: WebDAV, iCalendar, vCard, importers), FR-58 (recurrence expansion limits), AD-2, AD-15

**Acceptance Criteria:**

**Given** `dav-proto` (WebDAV request bodies, REPORT and PROPFIND XML), `calcard-tab` (iCalendar and vCard) and the `migrate` input parsers (Modoboa export rows, Maildir file names, Dovecot UID lists, Radicale collections)
**When** fuzz targets are added in `fuzz/`
**Then** each runs in the PR fuzz smoke and nightly, with size, depth and count limits from `types::limits`

**Given** an iCalendar input with a recurrence rule
**When** the fuzz target expands it
**Then** expansion never exceeds 1,000 instances or a 10-year window per request (FR-58), and the target asserts the cap

**Given** a fuzz finding
**When** it is reproduced
**Then** it is fixed upstream-compatible in the fork when it lies in `calcard-tab`, recorded in `THIRD_PARTY.md`, and added to the regression corpus

**Given** NFR-17 also lists JMAP
**When** this epic closes
**Then** the JMAP parser fuzz target is recorded as owned by Epic 17, where the `jmap-proto` crate is built `[ASSUMPTION: JMAP does not exist before MVP-B, so it cannot be fuzzed in this slice]`

### Story 16.6: Differential tests of SMTP framing, MIME and IMAP parsing against Postfix and Dovecot

As a contributor,
I want the server's parsers compared with Postfix and Dovecot on the same inputs,
So that framing and parsing differences that enable smuggling or client confusion are found before users find them.

**Covers:** NFR-17 (`MVP-A+` differential tests), FR-25, CR-3, Conventions (Release tier)

**Acceptance Criteria:**

**Given** the e2e harness with Postfix and Dovecot containers
**When** the differential SMTP suite sends generated and known smuggling inputs (end-of-data variants, dot-stuffing, `BDAT` chunks, bare LF and CR, pipelining across STARTTLS) to both servers
**Then** every input either produces the same accept or reject outcome and the same message boundaries, or is listed in a reviewed divergence file with its reason, where Tabellarius is the stricter side

**Given** a MIME corpus (including the cyclic `message/rfc822` case and deep nesting)
**When** it is parsed by Tabellarius and by Dovecot (body structure)
**Then** part boundaries, content types and decoded sizes agree, or the divergence is listed with its reason

**Given** generated IMAP command sequences
**When** they are run against both servers
**Then** response structure and state changes agree for the supported extensions, or the divergence is listed (including the shared-flags COPY semantics already documented for CR-3)

**Given** the release tier
**When** a release is prepared
**Then** the differential suites run and any new unlisted divergence blocks the release

### Story 16.7: Verify the 500-account scale target

As an Operator,
I want the 500-account design target verified,
So that I know the server holds a small organization's load on one host.

**Covers:** NFR-5, NFR-6, NFR-2, Conventions (Release tier: NFR-5 scale test)

**Acceptance Criteria:**

**Given** a synthetic data set of 500 Mailbox accounts, including one of 50,000 messages for NFR-6 `[ASSUMPTION: the other accounts are sized to fit the test host, not 20 GB each]`
**When** the release-tier scale test opens 1,000 sessions (IMAP IDLE and DAV mix) and runs a steady inbound and IMAP workload
**Then** anonymous resident memory stays under 1 GB and the NFR-6 latencies hold at the 99th percentile (incremental resync under 50 ms, full-text SEARCH under 200 ms in use and 500 ms cold)

**Given** the test result
**When** it passes
**Then** the result and the data set parameters are published with the release, and the documentation states NFR-5 as verified; until it passes, the documentation states it as unverified

**Given** the test fails
**When** the release is prepared
**Then** the public release is blocked and the failing measure is reported with the per-component memory budget metrics

### Story 16.8: Pass the 7-day soak test

As an Operator,
I want the server proven stable over a week,
So that it can run unattended for months without leaking memory.

**Covers:** NFR-13, NFR-14, Conventions (Release tier: soak)

**Acceptance Criteria:**

**Given** the reference load (50 Mailbox accounts of 10,000 to 50,000 messages, 150 IDLE sessions) with a steady generator of inbound mail, submissions, IMAP and DAV traffic
**When** the soak runs for 7 days on a dedicated host or VM `[ASSUMPTION: outside GitHub-hosted runners, whose job time limit is shorter than 7 days; results attached to the release]`
**Then** anonymous resident memory grows by less than 5 percent between the first and the seventh day

**Given** the soak
**When** it ends
**Then** the process never restarted, the watchdog never fired, every handled failure is visible in the NFR-14 metric, and no acknowledged message is missing

**Given** the soak fails
**When** the release is prepared
**Then** the release is blocked and the per-component memory metrics over time are attached to the issue

### Story 16.9: Meet WCAG 2.2 AA on the Admin console, Account portal and setup page

As a User or Administrator relying on assistive technology,
I want the web interfaces to meet WCAG 2.2 level AA,
So that I can manage my account and the server with a keyboard and a screen reader.

**Covers:** NFR-27 (`MVP-A+` Admin console, Account portal and setup page, accessibility statement URL), NFR-28 (reflow to 320 CSS pixels), PRD §7 (status colors), AD-23 (public settings), AD-25, AD-31 (`Public` presentation route), Conventions (automated accessibility checks, release accessibility audit)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** every view of the setup page, the Admin console and the Account portal
**When** the browser end-to-end suite runs
**Then** an automated accessibility check runs on each view and any WCAG 2.2 A or AA violation fails the PR tier

**Given** the status colors (green passing, orange warning, red failing, neutral grey for unknown or not yet checked)
**When** a status is shown
**Then** it is also conveyed by text or an icon with a text alternative, and every color pair meets the AA contrast ratio

**Given** every view of the setup page, the Admin console and the Account portal
**When** the browser end-to-end suite renders it at 320 CSS pixels wide and at 400 percent zoom of a 1280-pixel window
**Then** every task completes without loss of content or function and without two-dimensional scrolling, except data tables scrolling inside their own container (WCAG 2.2 success criterion 1.4.10, NFR-28)

**Given** the accessibility statement URL setting (AD-23), empty by default
**When** an Administrator sets it
**Then** the footer of the setup page, the Admin console, the Account portal and the sign-in and activation pages links to that URL, and an empty setting shows no link (NFR-27, Directive (EU) 2016/2102)
**And** a value that is not an absolute `http` or `https` URL is refused with the reason named, so the footer link never carries a script URL
**And** signed-out pages (setup, sign-in, activation) read it through `GET /api/v1/public/presentation` on each surface: one unauthenticated read-only route of the `Public` class, outside both API surfaces, serving only the settings flagged public in the config registry (this URL and the default language), and listed in the router test of story 11.3 (AD-31, AD-23)

**Given** keyboard-only use
**When** a tester completes the main tasks (sign in with 2FA, create an App password, create a Masked alias, confirm a redirect, run a backup, import configuration)
**Then** every control is reachable and operable with a visible focus indicator, no keyboard trap exists, and target sizes meet WCAG 2.2

**Given** the release tier
**When** a release is prepared
**Then** a manual audit with a screen reader `[ASSUMPTION: NVDA on Firefox and VoiceOver on Safari]` is recorded against the WCAG 2.2 AA criteria, and every failure is fixed before release

### Story 16.10: Ship the French catalog for the MVP-A surfaces and server-generated text

As a French-speaking User or Administrator,
I want the setup page, Admin console, Account portal and server-generated messages in French,
So that I can use the server in my language.

**Covers:** NFR-29 (`MVP-A+` French for the MVP-A surfaces), AD-25 (one EN/FR catalog; message codes rendered in the recipient account's language)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the shared EN/FR catalog
**When** CI runs
**Then** a check fails on any key present in English and missing in French, on any hard-coded user-facing string in the SPAs or the Rust crates, and on a French entry whose parameters differ from the English one
**And** every French entry addresses the reader with the formal "vous", checked in the catalog review (NFR-29)

**Given** a Mailbox account whose language attribute is French
**When** the server generates a non-delivery report, a delay notice, a quota notification, a security notification (FR-21) or a Masked alias or Delivery history label
**Then** the text is rendered in French from the stored message code and parameters

**Given** a browser with French as its preferred language and no saved preference
**When** a User opens the Account portal
**Then** it renders in French, and the User or Administrator can switch language, stored as the account's language attribute `[ASSUMPTION: browser language is the default until a choice is saved]`

**Given** dates, numbers and plurals
**When** they are rendered in French
**Then** they use French formats and plural rules

### Story 16.11: Check the client matrix

As the owner,
I want every release checked against the CR-2 client matrix,
So that a release never breaks the clients Users rely on.

**Covers:** CR-2 (`MVP-A+` rows: iOS Mail, Calendar and Contacts through the configuration profile; classic Outlook through Autodiscover, best effort), FR-56, §13 Q3, Conventions (Release tier: CR-2 client matrix)

**Acceptance Criteria:**

**Given** a release candidate
**When** the client matrix is run
**Then** Thunderbird desktop and Android (IMAP, SMTP, CalDAV, CardDAV), the Gmail app on Android (IMAP and SMTP with an App password), DAVx5, iOS Mail, Calendar and Contacts and Apple Calendar (set up through the configuration profile, Story 15.15), Postfix current and older (TLS including the post-quantum fallback), and Gmail and Outlook.com as receivers (SPF, DKIM and DMARC passing) each pass a recorded checklist
**And** the automatable rows run in the e2e harness; the device rows are recorded manually with client versions

**Given** classic Outlook desktop
**When** it is set up through Autodiscover
**Then** the result is recorded as best effort and does not block the release

**Given** the Gmail app on Android
**When** it is set up with only an address
**Then** whether it read any autoconfiguration source is recorded, answering §13 Q3

**Given** any gating row fails
**When** the release is prepared
**Then** the release is blocked until it passes or the owner records an explicit exception in the release notes `[ASSUMPTION: owner exception allowed for a client regression outside the server's control]`

### Story 16.12: Cut the first public release with a signed tag

As the owner,
I want the first public release produced by the release workflow and tagged with an annotated, GPG-signed tag,
So that users can verify where every artifact came from.

**Covers:** NFR-32 (SBOM, signed packages, build attestations), NFR-33 (security review per release, supported line), PRD §10.1 (`MVP-A+` gate complete), project release rules (annotated, GPG-signed tags; no tag before the release workflow exists), spine Deferred (release pipeline details follow Lorica's `dist/`)

**Acceptance Criteria:**

**Given** the release workflow built on Lorica's `dist/` `[ASSUMPTION: Epic 13 provides the signed `.deb` build; this story completes the workflow end to end]`
**When** a release is triggered
**Then** it builds with `--locked` in Docker, embeds dependency data with `cargo-auditable`, produces a CycloneDX SBOM covering Rust and npm dependencies, signs the `.deb` and `.rpm`, publishes them to the repositories (Story 16.2) and attaches build attestations `[ASSUMPTION: GitHub artifact attestations]`

**Given** the release tag
**When** it is created
**Then** it is an annotated tag signed with the owner's GPG key; the workflow verifies the signature and refuses a lightweight or unsigned tag

**Given** the public-release gate
**When** the release is prepared
**Then** a recorded checklist shows green for: every `MVP-A+` FR bullet shipped (Epics 15 and 16), the release tier (NFR-12 power loss, NFR-13 soak, NFR-5 scale, CR-2 matrix, differential tests, accessibility audit), `cargo deny`, `cargo audit` and `pnpm audit --prod` clean, no open high-severity finding, and a security review of the release recorded (NFR-33)

**Given** the release notes and repository documents
**When** they are published
**Then** `CHANGELOG.md` moves `[Unreleased]` to the release version, `SECURITY.md` states that only the current minor line is supported and the NFR-33 deadlines, and the README gives the repository install instructions for each supported distribution

## Epic 17: JMAP server

The Webmail and third-party JMAP clients read, search, change and send mail over JMAP (Core, Mail, Submission, VacationResponse, Quota, Sieve, Contacts, Blob and the masked-email extension) with live push over EventSource and WebSocket, and the Hold queue delays submitted mail for undo send and scheduled send, from JMAP and from SMTP future release.

**Estimate:** 3 to 4 weeks

### Story 17.1: Serve the JMAP session and Core API to authenticated clients

As a User,
I want my JMAP client to discover the server and authenticate with an App password,
So that any standard JMAP client can talk to my Mailbox account.

**Covers:** FR-78 (Core; App password bullet; CR-3 bullet), FR-11 (no JMAP for Administrator accounts), FR-19, FR-20, FR-47 (Sending identity refused on JMAP), NFR-9, NFR-14, NFR-17, NFR-24, CR-1, CR-3, AD-2, AD-12, AD-15, AD-24, AD-31

**Acceptance Criteria:**

**Given** the workspace before this story
**When** the story lands
**Then** `third_party/jmap-tools-tab` holds jmap-tools 0.1.8 with its upstream license, a provenance header and a `THIRD_PARTY.md` row
**And** the new crates are `jmap-proto` (L1, depending only on `jmap-tools-tab` and `types`) and `jmap` (L3, depending only on the crates of its AD-2 row), and the `layers.toml` check and `cargo deny` pass in the PR tier

**Given** `jmap-proto` parses a JMAP request
**When** the request exceeds a size, nesting depth, method-call count or object count limit from `types::limits`
**Then** parsing stops with the RFC 8620 `limit` request error naming the limit, without allocating past the limit
**And** `jmap-proto` has a fuzz target in `fuzz/` that runs as fuzz smoke in the PR tier and longer in the nightly tier (NFR-17)

**Given** a client authenticated with an App password scoped to `jmap`
**When** it requests `/.well-known/jmap` on the Web host
**Then** the Session object lists `urn:ietf:params:jmap:core` with `maxSizeUpload`, `maxConcurrentUpload`, `maxSizeRequest`, `maxConcurrentRequests`, `maxCallsInRequest`, `maxObjectsInGet`, `maxObjectsInSet` and `collationAlgorithms` taken from `types::limits`, the User's Mailbox account as primary account, `apiUrl`, `downloadUrl`, `uploadUrl`, `eventSourceUrl` and a session `state`
**And** `Core/echo` returns its arguments, result references (`#` arguments) resolve as RFC 8620 defines, an unknown method returns `unknownMethod`, and an unknown capability in `using` returns the `unknownCapability` request error

**Given** credentials presented in `Authorization` to the JMAP API
**When** they are the account password (with 2FA on or off), an App password scoped only to `imap`, a Sending identity credential, an Administrator account or an unknown account
**Then** `auth::authenticate(credential, protocol, peer, transport)` refuses them with HTTP 401, the same body and the same timing as a wrong App password
**And** each failure counts toward the one rate limiter shared with IMAP, SMTP submission and the web sign-in (FR-20), and a successful sign-in records `jmap` as the App password's last use protocol (FR-19)

**Given** the router assembled by the binary
**When** the AD-31 router test runs in the PR tier
**Then** JMAP routes are mounted on the Web host only and never on the admin listener, each declares its authenticator class (session or `Authorization` header), and every non-GET JMAP request not authenticated by `Authorization` passes the state-change guard (AD-31)
**And** a request authenticated by `Authorization` carries no ambient credential and is served without the custom header and `Origin` check, while a request that presents only a session cookie must pass the guard

**Given** a panic inside one method call
**When** the request is processed
**Then** that method call returns `serverFail`, the other calls of the request and the other connections continue, and the failure is counted in a metric (NFR-14)
**And** per-account concurrent requests above `maxConcurrentRequests` are refused with the `limit` request error and counted (NFR-9)

**Given** the e2e Docker harness
**When** the nightly tier runs
**Then** the Fastmail JMAP test suite runs against the server for the capabilities the Session advertises, and the Core tests pass (CR-3)
**And** every excluded test is listed with its reason in the suite configuration, so CR-3 stays a real gate as later stories add capabilities

**Given** any JMAP request
**When** it is logged
**Then** the root span carries `protocol = jmap`, a pseudonymized `peer` and `account`, and no message content, subject, credential or full address at the default level (NFR-24)

### Story 17.2: Sync Mailboxes and Threads over JMAP

As a User,
I want my JMAP client to list, create, rename, nest, reorder and delete my Mailboxes and see my Conversations,
So that JMAP and IMAP clients show the same folders and threads.

**Covers:** FR-78 (Mail: Mailbox, Thread), FR-54, FR-55, FR-79 (Mailbox management bullet, server side), AD-6, AD-7, AD-26

**Acceptance Criteria:**

**Given** an account with the Inbox, Junk, Sent, Drafts, Trash and Archive roles and nested user Mailboxes
**When** the client calls `Mailbox/get`
**Then** each Mailbox carries `id`, `name`, `parentId`, `role` (with RFC 9979 names), `sortOrder`, `totalEmails`, `unreadEmails`, `totalThreads`, `unreadThreads`, `myRights` and `isSubscribed`
**And** `totalEmails` and `unreadEmails` equal the IMAP `STATUS` `MESSAGES` and `UNSEEN` of the same Mailbox at the same `seq`

**Given** a JMAP state string obtained earlier
**When** an IMAP client renames a Mailbox and mail is delivered, then the client calls `Mailbox/changes` and `Thread/changes` from that state
**Then** the state strings are the restore epoch plus the account `seq` (AD-6), and the changed ids come from `changelog`
**And** a state from before the 30-day changelog prune or from an earlier restore epoch (AD-26) returns `cannotCalculateChanges`

**Given** `Mailbox/set`
**When** the client creates a Mailbox under a parent, renames it, moves it under another parent and changes its `sortOrder`
**Then** each change is one store op, and an IMAP `LIST` issued after the response shows the new hierarchy
**And** a duplicate sibling name, an empty name or a name over the `types::limits` length returns `invalidProperties`, and `ifInState` that does not match returns `stateMismatch`

**Given** a Mailbox with a role
**When** the client destroys it or changes its role
**Then** the change is refused with `forbidden` and nothing changes

**Given** a user Mailbox that still holds messages
**When** the client destroys it with `onDestroyRemoveEmails: false`
**Then** the destroy fails with `mailboxHasEmail`
**And** with `onDestroyRemoveEmails: true`, messages whose only membership was that Mailbox move to Trash as AD-7 requires instead of being destroyed, and this divergence from RFC 8621 is listed in the JMAP suite configuration if a suite test asserts destruction

**Given** two messages that IMAP `THREAD` returns in one stored thread
**When** the client calls `Thread/get` for that thread
**Then** it returns the same `emailIds`, sorted by `receivedAt`, and a later message that would bridge two threads never merges them (AD-7)

**Given** `Mailbox/query` and `Mailbox/queryChanges`
**When** the client filters by `parentId`, `role`, `hasAnyRole` or `name` and sorts by `sortOrder` or `name`
**Then** results match the RFC 8621 semantics, and an unsupported sort returns `unsupportedSort`

**Given** the nightly tier
**When** the Fastmail JMAP test suite runs
**Then** its Mailbox and Thread tests pass, apart from listed exclusions

### Story 17.3: Read messages and attachments over JMAP

As a User,
I want my JMAP client to read my messages, their headers, bodies and attachments,
So that I can read my mail from any JMAP client and from the Webmail.

**Covers:** FR-78 (Email/get, Email/changes, Email/parse, downloads), FR-33 (data the Webmail shows), FR-55, FR-67, FR-79 (first-contact, impersonation and dangerous-attachment data), NFR-17, AD-6, AD-7, AD-16

**Acceptance Criteria:**

**Given** a delivered message
**When** the client calls `Email/get` with the RFC 8621 properties (`blobId`, `threadId`, `mailboxIds`, `keywords`, `size`, `receivedAt`, address and date headers, `subject`, `preview`, `hasAttachment`, `bodyStructure`, `textBody`, `htmlBody`, `attachments`, `bodyValues`, `header:<name>:as<Form>`)
**Then** `mime` parses the message within the NFR-17 limits and the values match the stored message
**And** `$seen`, `$flagged`, `$answered` and `$draft` reflect the same state IMAP shows as `\Seen`, `\Flagged`, `\Answered` and `\Draft`, and RFC 9979 keywords keep their registered names

**Given** `fetchHTMLBodyValues` with `maxBodyValueBytes`
**When** a body is longer than the limit
**Then** the value is truncated on a character boundary and `isTruncated` is true

**Given** a message with a cyclic `message/rfc822`, more than 32 nesting levels or more than 1,000 parts
**When** the client calls `Email/get` or `Email/parse`
**Then** the response describes the parts within the limits, flags the problem, and the request does not panic or exceed its memory budget
**And** the cyclic case is a regression test in the PR tier

**Given** `Email/changes` from an earlier state
**When** messages were delivered, flagged over IMAP and expunged
**Then** `created`, `updated` and `destroyed` match the changelog, with `hasMoreChanges` when `maxChanges` is reached

**Given** a third-party client fetching `downloadUrl` with `Authorization`
**When** the blob belongs to the account
**Then** it is served with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`
**And** a blob of another account returns 404, and a request to `downloadUrl` that presents only a session cookie is refused, since the Webmail reads content through Content origin URLs `[ASSUMPTION: keeps attachments from ever rendering in the application origin, FR-67]`

**Given** the Webmail session
**When** it asks for a message body, an attachment or an image attachment preview
**Then** `jmap` returns signed Content origin URLs issued by `content`, bound to the account and the object and expiring after 10 minutes `[ASSUMPTION: exposed as a Tabellarius-private JMAP method, since mail views call JMAP (AD-25)]`
**And** an expired, altered or other-account URL is refused by the Content origin

**Given** a client that declares the Tabellarius-private mail capability `[ASSUMPTION: capability for data with no RFC property]`
**When** it calls `Email/get`
**Then** each message exposes its stored verdict (score, layers that fired, decision; FR-33), the first-contact, display-name impersonation and lookalike-domain signals of the relationship layer, and a dangerous-type flag per attachment from the FR-30 policy
**And** a client that does not declare the capability receives only standard properties

**Given** an attached `message/rfc822` part
**When** the client calls `Email/parse` with its `blobId`
**Then** the embedded message is returned with the same properties and limits as `Email/get`

### Story 17.4: Query and search mail over JMAP with one query language

As a User,
I want my JMAP client to list and search my mail with the same results IMAP SEARCH gives,
So that searches agree across clients and stay fast on a large account.

**Covers:** FR-78 (Email/query, Email/queryChanges, SearchSnippet), FR-62 (MVP-B: Webmail), FR-80 (server-side filters), NFR-6 (MVP-B), NFR-17, AD-21

**Acceptance Criteria:**

**Given** the RFC 8621 filter conditions (`inMailbox`, `inMailboxOtherThan`, `before`, `after`, `minSize`, `maxSize`, `allInThreadHaveKeyword`, `someInThreadHaveKeyword`, `noneInThreadHaveKeyword`, `hasKeyword`, `notKeyword`, `hasAttachment`, `text`, `from`, `to`, `cc`, `bcc`, `subject`, `body`, `header`) and the `AND`, `OR` and `NOT` operators
**When** a client sends them to `Email/query`
**Then** `jmap` maps them into the `query` AST and `search` alone turns the AST into SQL and FTS5
**And** a PR-tier test asserts that each JMAP filter and its IMAP SEARCH equivalent produce the same AST and the same results on a fixture account

**Given** the private `filename` condition (AD-21)
**When** a client searches `filename` for `resume`
**Then** a message with an attachment named `Résumé.pdf` matches, insensitive to case and diacritics (FR-62)

**Given** a `text`, `subject` or `body` value of several words in quotes
**When** the query runs
**Then** it matches the words as a phrase `[ASSUMPTION: phrase semantics for multi-word quoted values, needed by FR-80 quoted phrases]`

**Given** a filter deeper or with more conditions than the `types::limits` budget
**When** it is sent
**Then** the call fails cleanly with `unsupportedFilter` and a description naming the limit, without degrading other sessions `[ASSUMPTION: error type]`

**Given** sorts on `receivedAt`, `sentAt`, `size`, `from`, `to`, `subject` and `hasKeyword`, with `collapseThreads`, `position`, `anchor`, `limit` and `calculateTotal`
**When** the client lists the Inbox
**Then** one message per Conversation is returned in order, and an unknown sort returns `unsupportedSort`
**And** `Email/queryChanges` reports additions and removals for that list, or `cannotCalculateChanges` when it cannot

**Given** a message just committed by `delivery::deliver`
**When** a client queries for one of its words
**Then** the message is found at once, because index rows are written in the same transaction (AD-21), and body text past 1 MB is not indexed (FR-62)

**Given** `SearchSnippet/get` for a text query
**When** results are returned
**Then** subject and preview snippets highlight the matched terms with `<mark>` and HTML-escape every other character

**Given** a 50,000-message account in the nightly tier
**When** the canonical Webmail query set runs (Inbox list with `collapseThreads`, free-text search, `from` plus `hasAttachment` plus date range)
**Then** server-side 99th percentile latency stays under 100 ms with the account in use and under 500 ms on first access after an hour idle (NFR-6), or the nightly run fails

### Story 17.5: Change keywords and Mailbox memberships over JMAP

As a User,
I want my JMAP client to flag, move, archive, delete and report spam,
So that my actions behave exactly as they do over IMAP and train the filter.

**Covers:** FR-78 (Email/set update and destroy), FR-31 (JMAP Junk moves), FR-34, FR-54, FR-79 (actions, server side), AD-7 (the superseded-draft exception is story 17.6, where JMAP creates `$draft` messages), AD-20

**Acceptance Criteria:**

**Given** a message with memberships in the Inbox and a user Mailbox
**When** the client patches `keywords/$flagged` to true
**Then** the keyword is set on the message, both memberships show `\Flagged` over IMAP with a new MODSEQ, and the JMAP state and the MODSEQ come from the same `seq`

**Given** a `mailboxIds` patch
**When** it adds the Archive Mailbox and removes the Inbox
**Then** an IMAP client sees a new UID in Archive and the Inbox membership expunged
**And** a patch that removes the last membership outside Trash moves the message to Trash, and `Email/set` destroy of a message whose only membership is Trash destroys it and frees its quota (AD-7)

**Given** `Email/set` destroy on a message without `$draft` with memberships outside Trash
**When** it runs
**Then** the message moves to Trash, as an IMAP EXPUNGE of its last membership would (AD-7)

**Given** a `mailboxIds` patch made by a User that adds the Junk Mailbox
**When** the `spam` learner reads the account op log
**Then** the message trains as spam once, with the JMAP client identification recorded on the training event (AD-20)
**And** a later patch from Junk to the Inbox trains as not spam and undoes the earlier effect, a patch from Junk to Trash never trains, and the Spam metric counts the message once (FR-34)

**Given** an update of an immutable property, an unknown keyword syntax or more objects than `maxObjectsInSet`
**When** the client sends it
**Then** the call returns `invalidProperties` or the `limit` error and changes nothing

**Given** an IMAP EXPUNGE and a JMAP `mailboxIds` patch on the same message at the same moment
**When** both reach the account writer
**Then** they apply in one order with no lost update, and both clients converge on the final state through their change mechanisms

**Given** the nightly tier
**When** the Fastmail JMAP test suite runs
**Then** its `Email/get`, `Email/changes`, `Email/query`, `Email/queryChanges` and `Email/set` tests pass, apart from listed exclusions

### Story 17.6: Upload blobs, import messages and save drafts over JMAP

As a User,
I want my JMAP client to upload attachments, import messages and save drafts,
So that I can write mail and move messages into my account from any JMAP client.

**Covers:** FR-78 (Blob, uploads, Email/import, Email/set create), FR-15 (JMAP upload quota error), FR-64, AD-7, AD-8, AD-9, AD-17, AD-28

**Acceptance Criteria:**

**Given** a POST to `uploadUrl`
**When** the body is within `maxSizeUpload` and the account quota
**Then** the blob is sealed under the account DEK (AD-9), recorded in the `uploads` table of `account.db` (registered in the AD-17 registry), and the response gives `blobId`, `type` and `size`
**And** an upload over the remaining quota fails with the standard JMAP over-quota error (FR-15), an upload over `maxSizeUpload` fails with the `limit` error, and below the FR-64 free-space reserve it fails with a temporary error (AD-8)

**Given** an upload that no message, draft or submission references
**When** 24 hours pass
**Then** the account writer deletes it after re-checking references in the same step (AD-8)

**Given** `Email/import` of an uploaded RFC 5322 blob into chosen Mailboxes with keywords
**When** it runs
**Then** the message is added by a `store` op, not a delivery: no Sieve, no spam verdict and no vacation reply (AD-28), and it is searchable at once
**And** a blob that is not a parseable message returns `invalidEmail`

**Given** `Email/set` create with headers, a text or HTML body and attachments referenced by `blobId`
**When** it runs
**Then** `mime` builds an RFC 5322 message, stores it as an immutable message (AD-7) with the requested Mailboxes and keywords, and `Email/get` returns the same values
**And** a header value containing CR or LF, or a `blobId` of another account, returns `invalidProperties`

**Given** a draft superseded by a new draft, in one request or in two (create the new `$draft` message in Drafts, then destroy the old one)
**When** the old draft carries `$draft` as the op finds it, its last membership is the Drafts-role Mailbox, it is the only draft the op removes, and the destroy comes within 60 seconds of the creation of the new one, by op `at` resolved in the writer's `prepare` step
**And** the new draft is the latest one saved there, has replaced no other, and has the same Message-ID, or the same `In-Reply-To` and base subject
**Then** it is destroyed rather than moved to Trash, so automatic draft saves never fill Trash (AD-7 superseded-draft rule, owner decision; the same rule as IMAP in story 3.7)
**And** the same holds when the old draft is removed by an `Email/set` update whose `mailboxIds` patch removes its Drafts membership within the window, whatever order the patch lists keyword and membership changes in: the removal is resolved on the flags the draft had before the patch, so its op comes first (AD-7)
**And** the same destroy or patch more than 60 seconds after the last save of a draft in Drafts moves the draft to Trash, tested with the manual `Clock`
**And** a draft the User deletes, which the Webmail and JMAP clients do by moving it to Trash, goes to Trash like any other message (story 18.4)
**And** `Email/import` and `Email/set` ops carry a User origin, never `Import`, so the AD-7 Import exception (destroy on removal) applies only to `migrate` (story 6.2)

**Given** the Blob capability (RFC 9404)
**When** the client calls `Blob/upload` with inline data, `Blob/get` with an offset and length, and `Blob/lookup` for message references
**Then** results follow RFC 9404, and blobs of another account are never visible

### Story 17.7: Push changes to JMAP clients over EventSource and WebSocket

As a User,
I want my JMAP clients to learn about new mail and changes as they happen,
So that every open client stays current without polling.

**Covers:** FR-78 (push over EventSource and WebSocket; Web Push bullet as a boundary), FR-85 (live updates, server side), FR-22 (push endpoints check `Origin`), NFR-1, NFR-9, AD-6, AD-11, AD-30, AD-31

**Acceptance Criteria:**

**Given** a client connected to `eventSourceUrl` with `types`, `closeafter` and `ping`
**When** a delivery commits on the account
**Then** a `StateChange` event carrying the new per-type states is sent after the commit, never before, and `ping` events keep the connection alive at the requested interval

**Given** the WebSocket capability (RFC 8887)
**When** a client opens the socket, sends JMAP requests over it and enables push with `WebSocketPushEnable`
**Then** responses and `StateChange` objects arrive on the socket, and `pushState` lets a reconnecting client learn whether it missed changes

**Given** a burst of 1,000 deliveries while a push session is open
**When** the subscriber lags or the account event channel closes
**Then** the session resubscribes and resynchronizes from `changelog` (AD-11), and its last `StateChange` equals the final account state

**Given** a cookie-authenticated WebSocket upgrade or EventSource request
**When** its `Origin` is not the Web host, or `Origin` is absent and `Sec-Fetch-Site` is not `same-origin`
**Then** it is refused with HTTP 403 `[ASSUMPTION: Sec-Fetch-Site fallback, since browsers omit Origin on same-origin EventSource requests]`
**And** a request authenticated by `Authorization` is accepted without that check

**Given** a cookie-authenticated Webmail session with an open push connection and no User input
**When** the EventSource connection reconnects after `closeafter` or a network drop, the WebSocket is upgraded again, or frames arrive on an open socket
**Then** none of them renews the session idle timer, so the session ends at the FR-22 idle limit; only the activity route and guarded state-changing requests renew it (story 11.3, AD-31)
**And** an integration test keeps a push connection reconnecting past the idle limit with the manual `Clock` and observes `401` on the next request

**Given** per-account and global push session caps from `types::limits`
**When** a client opens a session over a cap
**Then** it is refused with the `limit` error, the refusal is counted in a metric, and existing sessions are unaffected (NFR-9)

**Given** `PushSubscription/set` create
**When** a client sends it
**Then** it is refused with `forbidden`, since Web Push is P3 (FR-93)

**Given** a later story that exposes a type stored in `global.db` or `queue.db`
**When** it lands
**Then** it adds the changelog intent of AD-6 and a test that a change of that type produces a `StateChange`

**Given** the nightly memory gate
**When** the reference load runs with its 150 open IDLE or push sessions, JMAP push sessions included
**Then** memory stays under 256 MB (NFR-1)

**Given** a service stop
**When** the drain runs (AD-30)
**Then** EventSource connections close and WebSocket sessions receive a close frame within the drain deadline

### Story 17.8: Send mail over JMAP with Identities and EmailSubmission

As a User,
I want my JMAP client to send mail from any of my Send-as addresses,
So that sending works from the Webmail and third-party clients with the same rules as SMTP submission.

**Covers:** FR-78 (Submission), FR-14 (send from a Masked alias over JMAP), FR-32, FR-38, FR-39, FR-59, FR-85 (Send-as and signature data, server side), AD-4 (JMAP Identities in `account.db`), AD-6, AD-13, AD-16 (stored User HTML), AD-27

**Acceptance Criteria:**

**Given** a User with a primary address, an Alias delivering to them, an Administrator-granted address and enabled Masked aliases
**When** the client calls `Identity/get`
**Then** each of these Send-as addresses is listed with `name`, `replyTo`, `bcc`, `textSignature`, `htmlSignature` and `mayDelete`, and the primary address has `mayDelete: false`
**And** the display names of the Identities are among the names of the Users that story 4.10 compares an author with, beside the local part it goes by until then
**And** plus-addresses appear only as Identities the User created `[ASSUMPTION: plus-addresses are not enumerable]`

**Given** `Identity/set`
**When** the client creates an Identity for an address that is not a Send-as address of the User
**Then** it is refused with `forbiddenFrom`
**And** an accepted create or update stores the Identity (id, address, display name, reply-to, signatures; plus-address Identities included) as an op-logged row of `account.db` owned by `directory` (AD-4, AD-6), unrelated to Sending identities; the op adds its changelog entry in the same account batch, so `Identity/changes` and push see it
**And** `htmlSignature` is sanitized before storage by the one `content` storage function for User-authored HTML, which keeps or strips URLs by its fixed rule and never signs them (AD-16)

**Given** an Identity whose address the User may no longer use (an Administrator-granted address revoked, an Alias deleted, a Masked alias deleted)
**When** the `global.db` grant, Alias or Masked alias op commits
**Then** an idempotent intent deletes the matching Identity rows in the account's `account.db` and adds their changelog entry, so `Identity/changes` reports them destroyed and a submission with that `identityId` is refused (AD-6, AD-27)
**And** a forced kill between the two commits, in a PR-tier integration test, completes the deletion at the next start

**Given** `EmailSubmission/set` create with an `identityId` and an `emailId` and no hold
**When** it runs
**Then** the message enters `delivery::submit` with a JMAP origin (AD-13): the `From` and the envelope sender must be Send-as addresses matching the Identity (`forbiddenFrom`, `forbiddenMailFrom` otherwise), the outgoing copy drops `Bcc`, gains a missing `Date` and `Message-ID`, and carries no client IP address (FR-38)
**And** `onSuccessUpdateEmail` and `onSuccessDestroyEmail` apply after the submission is created

**Given** account limits in recipients (FR-39)
**When** a submission exceeds a per-minute, per-hour or per-day limit, or the per-message maximum
**Then** it is refused with `forbiddenToSend` naming the limit, or `tooManyRecipients`, and a suspended account is refused with `forbiddenToSend`

**Given** an accepted submission
**When** `delivery::submit` runs
**Then** every recipient is recorded in Collected recipients and as a Known correspondent through `pim` (FR-32, FR-59)
**And** `EmailSubmission/get` reports `deliveryStatus` per recipient from the Delivery records, with the decoded remote answer, and queue changes reach `EmailSubmission/changes` and push through an idempotent intent (AD-6)

**Given** an Identity for a Masked alias
**When** the User sends from it over JMAP
**Then** the envelope sender is the Masked alias and no header of the outgoing message reveals the primary address (FR-14)

**Given** the e2e Docker harness
**When** a JMAP submission goes to a peer MTA
**Then** it arrives DKIM-signed and passes SPF, DKIM and DMARC at the peer
**And** the nightly Fastmail JMAP suite runs its Identity and EmailSubmission tests, apart from listed exclusions

### Story 17.9: Hold submitted mail for undo send and scheduled send

As a User,
I want a submitted message held until a release time that I can cancel or change,
So that I can undo a send within a few seconds or schedule it for later.

**Covers:** FR-45 (server: release time, cancel returns a draft, survives restarts, signed at release, Scheduled Mailbox), FR-78 (Submission future release), FR-42 (timers of held mail), FR-55, NFR-11, AD-9 (queued bodies in `queue/blobs/` under the server DEK, as the owner confirmed, kept by scheduled holds for as long as the maximum hold), AD-13, AD-27

**Acceptance Criteria:**

**Given** the Submission capability
**When** a client reads the Session
**Then** `maxDelayedSend` advertises the maximum hold from `types::limits` `[ASSUMPTION: default 1 year]`

**Given** `EmailSubmission/set` create whose envelope carries `HOLDFOR` or `HOLDUNTIL` (RFC 4865 parameters as RFC 8621 allows)
**When** it is accepted
**Then** `queue.db` records one whole entry with `hold_until`, split into local and external recipients only at release (AD-13), `sendAt` is the release time and `undoStatus` is `pending`
**And** a hold over `maxDelayedSend` returns `invalidProperties`, and limits and the outbound spam check apply at submission as for an unheld message

**Given** a held submission
**When** it is accepted
**Then** its message has its only membership in the Mailbox with the `Scheduled` attribute, created with that role on the first hold if absent and never deletable `[ASSUMPTION: lazy creation]`
**And** the Mailbox part of `onSuccessUpdateEmail` is deferred until release `[ASSUMPTION: deviation from RFC 8621's immediate application, so a canceled message never appears in Sent]`

**Given** `hold_until` has passed
**When** the outbound worker in `smtp` claims the entry
**Then** the message is DKIM-signed at release with the keys current at that moment (a key rotated during the hold signs it), local recipients go through `delivery::deliver` and external ones are delivered
**And** an intent moves the message from Scheduled to Sent (the deferred patch), and the 4-hour delay notice and the expiry period count from release `[ASSUMPTION: timers start at release, so a scheduled message never triggers an early delay notice]`

**Given** `EmailSubmission/set` update of `undoStatus` to `canceled` before the worker claims the entry
**When** it runs
**Then** a `queue` cancel op removes the hold, the Delivery history records `canceled`, and an intent returns the message to Drafts with `$draft`
**And** a cancel after the claim returns `cannotUnsend` and the message is sent

**Given** a User who edits a held message or its release time
**When** the client cancels the submission, saves the changed draft and submits it again in one request
**Then** the queue records one cancel and one new hold, and the message is released once, at the new time `[ASSUMPTION: edit defined as cancel and resubmit]`

**Given** forced kills of the process during an undo window and during a scheduled hold
**When** the service restarts
**Then** every hold is still present, an entry past due is released once and never twice (intent ids), and none is released before its `hold_until`
**And** the nightly forced-kill loop includes held entries (NFR-11)

**Given** a Mailbox account closed by deletion (FR-10, FR-61)
**When** it holds scheduled messages
**Then** they are canceled with a Delivery record and nothing is released `[ASSUMPTION]`

**Given** an IMAP client
**When** it lists Mailboxes and selects the Scheduled Mailbox
**Then** the Mailbox appears with the `\Scheduled` attribute and its held messages, and opens read-only, since cancel and edit are `queue` ops issued only through JMAP and the account API and `imap` has no `queue` edge (AD-2, AD-13)
**And** `SELECT` answers `[READ-ONLY]`, and a `STORE`, `EXPUNGE` or `MOVE` from it or an `APPEND`, `COPY` or `MOVE` into it is refused with `NO` and changes nothing

### Story 17.10: Schedule mail from standard clients with SMTP future release

As a User,
I want my mail client to schedule a message through SMTP submission,
So that scheduled send works without the Webmail.

**Covers:** FR-45 (SMTP future-release bullet; Scheduled Mailbox visible over IMAP), FR-38, FR-39, CR-1 (RFC 4865), AD-13

**Acceptance Criteria:**

**Given** an authenticated session on port 465 or on port 587 after STARTTLS
**When** the client sends EHLO
**Then** the server advertises `FUTURERELEASE` with the maximum interval and date-time derived from the limit of Story 17.9
**And** port 25 does not advertise it

**Given** `MAIL FROM` with `HOLDFOR=<seconds>` or `HOLDUNTIL=<date-time>`
**When** the value is within the maximum
**Then** the message is enqueued whole with `hold_until` through `delivery::submit`, limits apply at submission (FR-39), and the message is DKIM-signed and delivered after release
**And** both parameters together, a malformed value or a value beyond the maximum are refused with the RFC 4865 reply, and nothing is queued

**Given** a held SMTP submission from a User
**When** it is accepted
**Then** an intent adds a copy to the User's Scheduled Mailbox, visible over IMAP and JMAP, and the copy is removed at release, since the client files its own Sent copy `[ASSUMPTION]`
**And** a held submission from a Sending identity has no Mailbox copy and shows as held in its Delivery history

**Given** a User's held SMTP submission
**When** the User lists `EmailSubmission` objects over JMAP and cancels it
**Then** the submission is listed and the cancel removes the hold and the Scheduled copy and records `canceled` `[ASSUMPTION: SMTP holds are exposed as EmailSubmission objects]`

**Given** the e2e Docker harness
**When** a client submits with `HOLDFOR=60` to a peer MTA
**Then** the peer receives the message no earlier than 60 seconds later, with a DKIM signature made at release

### Story 17.11: Manage the vacation responder and Sieve scripts over JMAP

As a User,
I want my JMAP client to set my vacation reply and manage my filtering scripts,
So that rules set from any client apply at delivery.

**Covers:** FR-78 (VacationResponse, Sieve), FR-21 (JMAP redirect bullet), FR-29, CR-1 (RFC 9661), AD-16 (stored User HTML), AD-31

**Acceptance Criteria:**

**Given** `VacationResponse/get` and `VacationResponse/set` on the singleton
**When** the client enables a reply with `fromDate`, `toDate`, `subject` and a text body
**Then** `filters` stores the same vacation the Account portal edits, and delivery applies the FR-29 rules (never to a null sender, `Auto-Submitted` mail, list mail or Junk, at most once per sender per 7 days)
**And** the change advances the account state and is pushed
**And** an `htmlBody` is sanitized before storage by the one `content` storage function for User-authored HTML, the same one the Account portal and Webmail use, which keeps or strips URLs by its fixed rule and never signs them (AD-16)

**Given** the Sieve capability (RFC 9661)
**When** the client uploads a script as a blob, creates it with `SieveScript/set` and activates it with `onSuccessActivateScript`
**Then** exactly one script is active and delivery runs it
**And** `SieveScript/validate` and `SieveScript/set` refuse a script over the size limit, with a syntax error or with an extension outside the FR-29 list with `invalidSieve` and a message naming the problem

**Given** a script uploaded over JMAP that adds or changes an external redirect target
**When** it is activated
**Then** the redirect stays inactive in `filters` until the User confirms it on the account surface after step-up, the User is notified and the change is written to the audit log (FR-21, AD-31)

**Given** a script set over JMAP
**When** the User opens the filtering rules in the Account portal
**Then** the portal shows the same active script

### Story 17.12: Sync contacts and report quotas over JMAP

As a User,
I want my JMAP client to sync my address books and see my storage quota,
So that contacts and quota usage match what my other clients see.

**Covers:** FR-78 (Contacts, Quota), FR-15 (JMAP quota extension), FR-58, FR-59, CR-1 (RFC 9610, RFC 9425), AD-6

**Acceptance Criteria:**

**Given** the Contacts capability (RFC 9610)
**When** the client calls `AddressBook/get` and `ContactCard/get`, `/changes`, `/query` and `/set`
**Then** cards come from `pim`, converted between vCard and JSContact in `pim` through `dav-proto` and `calcard-tab`, since `jmap` has no `calcard-tab` edge (AD-2) `[ASSUMPTION: conversion site]`
**And** a card created over JMAP is readable over CardDAV and the reverse, and the CardDAV sync token and the JMAP state advance from the same `seq`

**Given** the Collected recipients address book
**When** the client lists, edits or deletes its cards
**Then** it is exposed as an address book the User can edit under the FR-32 rules (FR-59)

**Given** `ContactCard/query` with a text filter
**When** the Webmail asks for autocomplete candidates
**Then** matches on name and address return within the `types::limits` result cap, and a filter over the limit fails cleanly

**Given** the Quota capability (RFC 9425)
**When** the client calls `Quota/get`
**Then** the account storage quota is returned with scope `account`, resource type `octets`, `used` and `hardLimit` matching the IMAP `GETQUOTAROOT` answer, and a per-Hosted-domain quota (FR-15 `MVP-A+`) appears with scope `domain`
**And** the 80 and 95 percent notification thresholds are exposed as `warnLimit` and `softLimit` `[ASSUMPTION: mapping]`, and a quota change made by an Administrator adds a changelog entry to the account through an intent, so `Quota/changes` and push see it (AD-6)

**Given** the nightly tier
**When** the Fastmail JMAP test suite runs
**Then** the tests of the Sieve, VacationResponse, Contacts and Quota capabilities pass, apart from listed exclusions

### Story 17.13: Manage Masked aliases over the JMAP masked-email extension

As a User,
I want my JMAP client or password manager to create and manage Masked aliases,
So that I can hand out a new address from wherever I sign up.

**Covers:** FR-78 (masked-email extension), FR-14, AD-6, AD-12

**Acceptance Criteria:**

**Given** a client with an App password scoped to `jmap`
**When** it reads the Session
**Then** the masked-email extension capability is advertised for the User's account

**Given** `MaskedEmail/set` create with a `description` and `forDomain`
**When** it runs
**Then** `directory` allocates a random address in the Hosted domain set for Masked aliases (or the User's domain when none is set), never reusing a deleted address, and `MaskedEmail/get` returns it with `state`, `createdAt`, `lastMessageAt` and `description`
**And** the change adds a changelog entry to the account through an idempotent intent, so `MaskedEmail/changes` and push see it (AD-6)

**Given** a Masked alias
**When** the client sets `state` to `disabled`, back to `enabled`, then to `deleted`
**Then** mail to it is refused at SMTP time with a permanent "no such user" answer while disabled or deleted (FR-14), and a deleted Masked alias cannot return to `enabled` (`invalidProperties`)
**And** the same Masked alias shows the same state in the Account portal

**Given** a Masked alias created in the `pending` state
**When** it receives its first message, or receives none within 24 hours
**Then** it becomes `enabled`, or `deleted` with its refusal record kept, following the extension's lifecycle `[ASSUMPTION: the extension's pending lifecycle is adopted as is]`

**Given** a Masked alias that receives mail
**When** the client reads it
**Then** `lastMessageAt` gives the time of the last message received, as the Account portal list shows (FR-14)

## Epic 18: Webmail

A User reads and writes mail in the browser: Conversations, search with operators, compose and send with undo and scheduled send, keyboard shortcuts, one-click unsubscribe, remote images through the server, and settings that absorb the Account portal. The Webmail ships in English and French, meets WCAG 2.2 AA and supports current browsers.

**Estimate:** 3 to 5 weeks

### Story 18.1: Sign in to the Webmail

As a User,
I want to sign in to the Webmail with my password and my second factor,
So that I can reach my mail in the browser under the same protections as the Account portal.

**Covers:** FR-18 (MVP-B: Webmail), FR-11, FR-20, FR-21 (new-device notification), FR-22, NFR-8, NFR-27, NFR-28, NFR-29, AD-16, AD-24, AD-25, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the pnpm workspace under `frontend/`
**When** the story lands
**Then** a `webmail` package built on the shared `ui` package exists, and the `webmail` crate (L4, depending only on `http`) embeds its build as `admin` does, with hashed, precompressed files served with `Cache-Control: immutable`, built by `build.rs` unless `SKIP_FRONTEND_BUILD` is set
**And** `pnpm install --frozen-lockfile`, `pnpm audit --prod`, the license check and the CycloneDX SBOM cover the package, and any new runtime dependency is approved by the owner first (AD-24)

**Given** a request for the Webmail on the Web host
**When** the app shell is served
**Then** it carries a CSP with a per-request nonce, no inline script without that nonce, `frame-src` limited to the Content origin and `connect-src` limited to the Web host (AD-16)

**Given** a User with TOTP enabled
**When** they sign in with the correct password
**Then** a TOTP code is required, a recovery code is accepted once in its place, and a passkey registered on the Account portal signs them in on the Webmail (FR-18, relying party identifier from `MVP-A+`)
**And** the session cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`, with the User idle and absolute timeouts of FR-22, and a sign-in from a new device notifies the User and is audited (FR-21)

**Given** an Administrator account, a Sending identity credential, a suspended account or an unknown account
**When** it is used to sign in
**Then** the refusal has the same message and timing as a wrong password, and the attempt counts in the shared rate limiter (FR-11, FR-20)

**Given** a signed-in User
**When** they sign out, or their session is revoked from the Security page
**Then** the session ends server-side, the next JMAP call returns 401 and the Webmail returns to the sign-in page

**Given** the account language attribute set to French
**When** the User signs in
**Then** every Webmail string comes from the one EN/FR catalog shared with the Rust crates, and a PR-tier check fails on a key missing in either language (NFR-29)

**Given** the PR tier
**When** the frontend checks run
**Then** `svelte-check`, unit tests, a browser end-to-end test of sign-in and the automated accessibility checks pass with no WCAG 2.2 AA violation reported (NFR-27)
**And** the sign-in page is laid out for phones from 360 CSS pixels wide and reflows to 320 CSS pixels without loss of function (NFR-28)

### Story 18.2: Browse Mailboxes and Conversations with live updates

As a User,
I want to see my Mailboxes and my mail grouped into Conversations, updated as mail arrives,
So that I can find my way through my mail without reloading the page.

**Covers:** FR-79 (Conversations), FR-85 (live updates without reload), FR-22 (activity reporting), NFR-6 (MVP-B), NFR-27, NFR-28, AD-6, AD-11, AD-25, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a signed-in User
**When** the Webmail loads
**Then** the in-house JMAP sync engine (spine Deferred) fetches the Session, caches objects with their state strings, and the Mailbox list shows role Mailboxes and nested user Mailboxes with unread Conversation counts

**Given** a Mailbox selected
**When** its list is shown
**Then** it calls `Email/query` with `collapseThreads` and shows one row per Conversation with senders, subject, preview, date, unread state, star and an attachment indicator
**And** on a 50,000-message account the list scrolls through virtualization that fetches only the visible window, with browser memory bounded independently of the Mailbox size

**Given** an open Webmail
**When** mail is delivered or an IMAP client flags, moves or deletes a message
**Then** the change appears without reload through push (Story 17.7) and `/changes` or `queryChanges`, and every open tab converges on the same state

**Given** an open Webmail tab
**When** the User presses keys or moves the pointer in it
**Then** the Webmail reports activity through the story 11.3 activity route at most once a minute, since push traffic and background fetches never renew the session (FR-22, AD-31)
**And** a tab left open with push connected and no input reaches the FR-22 idle limit and returns to the sign-in page (browser end-to-end test with a shortened idle setting)

**Given** a lost connection or a `cannotCalculateChanges` answer
**When** the connection returns
**Then** the Webmail resubscribes and resynchronizes, refetching the affected lists, with no duplicated or missing row

**Given** the PR tier
**When** the browser end-to-end and accessibility checks run
**Then** the Mailbox and Conversation lists are reachable and operable by keyboard with labels exposed to screen readers, with no WCAG 2.2 AA violation reported, laid out for phones from 360 CSS pixels wide (stacked views) and reflowing to 320 CSS pixels without loss of function (NFR-28)

### Story 18.3: Read a Conversation safely

As a User,
I want to read a Conversation with its attachments and see warnings about suspicious senders,
So that I can read hostile mail without risk and spot impersonation.

**Covers:** FR-79 (banner and warning bullet; attachments bullet), FR-30 (dangerous attachments shown), FR-33 (Webmail), FR-67, AD-16
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a Conversation opened from a list
**When** it is shown
**Then** its messages appear in order, each body rendered in a sandboxed frame without `allow-scripts`, loaded from a signed Content origin URL (Story 17.3), and the frame receives no cookie
**And** headers such as sender names and subjects are inserted as text, never as HTML, in the application origin

**Given** a signed URL that expired while the Conversation stayed open
**When** the frame reloads it
**Then** the Webmail obtains a fresh URL instead of showing an error `[ASSUMPTION]`

**Given** the FR-67 corpus of known webmail XSS and CSS-exfiltration payloads delivered as messages
**When** the browser end-to-end suite opens each in the Webmail in the PR tier
**Then** no script runs and no request leaves for an external host

**Given** a message whose stored warnings (`Facts::warnings` of the verdict, story 4.10) mark a first contact from the address or domain
**When** it is shown
**Then** a first-contact banner appears
**And** a message whose display name matches a Known correspondent or a local User while the address is external or on a lookalike domain shows a warning
**And** the warnings shown are those stored with the verdict: the Webmail computes none (story 4.10)

**Given** a message with attachments
**When** it is shown
**Then** each attachment lists its name and size, a dangerous type under the FR-30 policy is flagged, downloads come from the Content origin as `attachment`, image attachments preview inside the sandboxed frame, and no PDF preview is offered (P3)

**Given** a User who asks why a message was filed where it is
**When** they open the verdict details
**Then** the score, the layers that fired and the decision are shown (FR-33)

**Given** a Conversation with unread messages
**When** the User opens it
**Then** its unread messages are marked read `[ASSUMPTION: Gmail default]`

### Story 18.4: Act on Conversations and messages

As a User,
I want to archive, delete, star, mark read or unread, move and mark as spam or not spam whole Conversations or single messages,
So that I can triage my mail quickly and train the filter.

**Covers:** FR-79 (actions), FR-31, FR-34, FR-54, AD-7, AD-20
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a Conversation selected in the Inbox
**When** the User archives it
**Then** every message of the Conversation with an Inbox membership moves to the Archive Mailbox in one `Email/set` call, and an IMAP client sees the change at once

**Given** a Conversation or a single message
**When** the User deletes it
**Then** its messages move to Trash (AD-7), and deleting from Trash destroys them only after a confirmation

**Given** a Conversation
**When** the User stars it, marks it read or unread, or moves it to a Mailbox
**Then** starring flags its latest message and unstarring clears the flag on all its messages `[ASSUMPTION: Gmail behavior]`, read state and moves apply to all its messages, and the same actions on a single message inside an open Conversation apply only to that message

**Given** a message in the Inbox
**When** the User marks it as spam, then marks it as not spam from Junk
**Then** each action is a Junk move by `mailboxIds` patch, the `spam` learner trains as it does for an IMAP MOVE (AD-20), and the e2e test checks the per-account statistics and the Spam metric count it once (FR-34)

**Given** several Conversations selected in a list
**When** the User applies an action
**Then** it applies to all of them in one request, and a partial failure names the Conversations that did not change while the list reconciles to the server state

**Given** an archive, delete, move or spam action just made
**When** the User activates undo
**Then** the previous memberships and keywords are restored, and undoing a Junk move reverses its training (FR-31)

### Story 18.5: Organize Mailboxes

As a User,
I want to create, rename, nest, reorder and delete Mailboxes from the Webmail,
So that my folders stay organized the same way in every client.

**Covers:** FR-79 (Mailbox management bullet), FR-55, AD-7
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Mailbox list
**When** the User creates a Mailbox, renames it, nests it under another and changes its position
**Then** each change is sent with `Mailbox/set`, the list reflects it, and an IMAP `LIST` shows the same hierarchy

**Given** an empty name, a name already used by a sibling or a name over the length limit
**When** the User submits it
**Then** the Webmail shows the error and nothing changes

**Given** a role Mailbox, including the Scheduled Mailbox
**When** the User looks for a delete action
**Then** none is offered, and a forced request is refused by the server

**Given** a user Mailbox that holds messages
**When** the User deletes it after confirming
**Then** messages whose only membership was that Mailbox move to Trash (AD-7) and other messages keep their other memberships

### Story 18.6: Search with Gmail operators

As a User,
I want to search with free text and Gmail operators,
So that I find any message in a large account in a moment.

**Covers:** FR-80, FR-62 (MVP-B: Webmail), NFR-6 (MVP-B), NFR-17, AD-21
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the operator parser in the `webmail` package
**When** it parses a query
**Then** it produces a JMAP filter (AD-21): `from:`, `to:`, `cc:`, `bcc:` and `subject:` map to their conditions; `has:attachment` to `hasAttachment`; `filename:` to the private `filename` condition; `list:`, `deliveredto:` and `rfc822msgid:` to `header` conditions on `List-Id`, `Delivered-To` and `Message-ID`; `header:` to a `header` condition; `after:` and `before:` to `after` and `before`; `older_than:` and `newer_than:` with `d`, `m` and `y` units to dates computed from the browser clock in the User's time zone; `larger:`, `size:` and `smaller:` with `K` and `M` suffixes to `minSize` and `maxSize`; `in:` to `inMailbox` by role or name; `is:unread`, `is:read` and `is:starred` to `$seen` and `$flagged` keyword conditions
**And** quoted phrases stay one value, `-` produces `NOT`, adjacent terms are joined by `AND`, and `AND`, `OR` and parentheses produce the matching operators

**Given** a query without `in:`
**When** it runs
**Then** Trash and Junk are excluded unless `in:` names them `[ASSUMPTION: Gmail default]`, and `after:` and `before:` accept `YYYY/MM/DD` `[ASSUMPTION: Gmail date format]`

**Given** an unbalanced parenthesis, an empty operator value, or a query over the length or nesting limit
**When** the User submits it
**Then** the Webmail shows an error and sends no request
**And** an unknown operator such as `foo:bar` is searched as free text `[ASSUMPTION: Gmail behavior]`

**Given** the PR tier
**When** the parser's property tests run on random inputs
**Then** the parser never throws and always returns either an error or a JMAP filter within the server's filter limits

**Given** the query `from:bank has:attachment newer_than:30d` from UJ-6
**When** the browser end-to-end test runs it on a fixture account
**Then** the matching Conversations appear with highlighted snippets from `SearchSnippet/get`

**Given** the nightly tier on a 50,000-message account
**When** a query set covering every FR-80 operator runs through `Email/query`
**Then** server-side 99th percentile latency stays under 100 ms in use and under 500 ms on first access after an hour idle (NFR-6)

**Given** label, category, snooze or mute operators
**When** a User types one
**Then** it is searched as free text, since those operators arrive with their features in P3

### Story 18.7: Compose, reply and forward

As a User,
I want to write, reply to and forward mail with rich text, attachments and signatures from any of my Send-as addresses,
So that I can handle all my correspondence in the Webmail.

**Covers:** FR-81 (compose, reply, forward, rich text, attachments, signatures, Send-as, automatic drafts), FR-85 (address autocomplete), FR-14, FR-15, FR-32, FR-59, FR-67
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the rich-text editor choice left open in the spine's Deferred section
**When** this story starts and no editor has been chosen yet
**Then** the editor is chosen after checking its WCAG 2.2 AA support and maintenance, with owner approval of the dependency (AD-24)

**Given** a new message, a reply, a reply all or a forward
**When** the compose view opens
**Then** reply and reply all address the right recipients, reply all leaves out the User's own Send-as addresses, `In-Reply-To` and `References` are set so the reply joins the Conversation, and a forward carries the original attachments by `blobId` without re-upload
**And** the sent message carries an HTML part and a plain-text alternative `[ASSUMPTION: multipart/alternative]`

**Given** a reply to a message with hostile HTML
**When** the original is quoted
**Then** the quote is built from the body as sanitized by `mime` on the server, never from raw message HTML in the application origin `[ASSUMPTION: sanitized body value served by jmap]`, and the FR-67 corpus quoted in a reply runs no script

**Given** files attached in compose
**When** they upload through `uploadUrl`
**Then** progress is shown and an upload can be canceled, a file over `maxSizeUpload` is refused before upload, and an over-quota answer shows the quota error (FR-15)

**Given** several Identities
**When** the User picks the From address
**Then** any Identity can be chosen, a reply defaults to the Send-as address the original was addressed to (for example a Masked alias) `[ASSUMPTION: Gmail behavior]`, and the signature of the chosen Identity is inserted and swapped when the From changes

**Given** a compose view with changes
**When** the User keeps typing, pauses or closes the view
**Then** the draft is saved automatically to Drafts as a `$draft` message, a newer save supersedes the previous one without filling Trash (Story 17.6), the draft is visible over IMAP and reopening it restores content and attachments

**Given** the User types in a recipient field
**When** candidates exist
**Then** autocomplete offers matches from the User's address books and Collected recipients through `ContactCard/query`, shown as text only (FR-58)
**And** after sending, the recipients are Collected recipients and Known correspondents, recorded by `delivery::submit` (FR-32, FR-59)

### Story 18.8: Send with undo and schedule

As a User,
I want every send to wait a few seconds so I can undo it, and to schedule a send for later,
So that I can fix a mistake after clicking send and send at the right moment.

**Covers:** FR-45 (interface: undo window default and range, cancel returns to compose, cancel and edit of held messages), FR-81 (Hold queue bullet), AD-4 (User preferences), AD-13
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a User who sends a message
**When** the Webmail submits it
**Then** the submission carries `HOLDFOR` equal to the User's undo window, 10 seconds by default, and an undo control stays available until the release time

**Given** the undo control during the window
**When** the User activates it
**Then** the submission is canceled and the compose view reopens with the message as a draft, its recipients, body and attachments intact
**And** if the server answers `cannotUnsend` because release already started, the Webmail says the message was sent

**Given** the User closes the tab during the undo window
**When** the release time comes
**Then** the message is still sent, since the hold lives in `queue.db`

**Given** the undo window setting
**When** the User sets a value from 5 to 60 seconds
**Then** it is stored through `/api/v1/account` as a User preference, op-logged in `global.db` with the account attributes and owned by `directory` (AD-4), and applies to every Webmail session of the account
**And** a value outside 5 to 60 is refused by the API before any op is built

**Given** the schedule option
**When** the User picks a date and time in their time zone
**Then** the submission carries `HOLDUNTIL`, a time in the past or beyond `maxDelayedSend` is refused in the view, and the message appears in the Scheduled Mailbox with its release time

**Given** a scheduled message
**When** the User cancels it, or edits its content or its time
**Then** cancel returns it to Drafts, and edit reopens it in compose and resubmits it with the new content or time through the cancel and resubmit flow of Story 17.9
**And** another open tab sees the change through push

### Story 18.9: Drive the Webmail from the keyboard

As a User,
I want the core Gmail keyboard shortcuts,
So that I can work through my mail without the mouse.

**Covers:** FR-82, NFR-27
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** shortcuts on, the default
**When** the User presses the core Gmail keys
**Then** `c` composes, `r` replies, `a` replies all, `f` forwards, `e` archives, `#` deletes, `j` and `k` move to the next and previous item, `o` and Enter open, `/` focuses search, `x` selects, `s` stars, `v` opens Move to [ASSUMPTION: `v` added by EXPERIENCE.md, Shortcuts], `!` marks as spam, `z` undoes, `g` followed by a letter goes to a Mailbox (`i` Inbox, `s` starred, `t` Sent, `d` Drafts) and `?` opens the help

**Given** focus in a text field or the compose editor
**When** the User types a shortcut character
**Then** it is typed, not run

**Given** the undo shortcut
**When** it follows an archive, delete, move or spam action, or a send within the undo window
**Then** it undoes that action as Stories 18.4 and 18.8 define

**Given** the setting that turns shortcuts off
**When** the User turns it off
**Then** no single-character shortcut runs (WCAG 2.2 success criterion 2.1.4), and the choice is kept for the account across browsers as one setting per account (FR-82), stored like the undo window of story 18.8 as a `directory`-owned User preference in `global.db` (AD-4)
**And** Control+Z still undoes and Control+Enter still sends from compose with single-key shortcuts off (EXPERIENCE.md, Shortcuts)

**Given** the help overlay
**When** it is open
**Then** it lists the active shortcuts in the User's language, is reachable and closable by keyboard and is announced to screen readers

**Given** the PR tier
**When** the browser end-to-end suite runs
**Then** each shortcut is exercised once with its expected effect

### Story 18.10: Unsubscribe with one click through the server

As a User,
I want to unsubscribe from a mailing list with one click, performed by the server,
So that I leave lists without exposing my IP address or browser to the sender.

**Covers:** FR-83, FR-32, FR-55, NFR-19, NFR-22, NFR-24, AD-2, AD-13, AD-14, AD-25 (unsubscribe as a Tabellarius JMAP method)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** an inbound message with `List-Unsubscribe` holding an HTTPS URI and `List-Unsubscribe-Post: List-Unsubscribe=One-Click`
**When** `delivery::deliver` stores it
**Then** it sets `$canunsubscribe` only when both headers are covered by a passing DKIM signature aligned with `From`, read from the authentication results stored on the message
**And** a message whose signature does not cover both headers, fails, or is not aligned does not get the keyword, and messages delivered before this story are not back-filled `[ASSUMPTION]`

**Given** a message with `$canunsubscribe` and without `$unsubscribed`
**When** the User views it
**Then** the Webmail shows an unsubscribe button, and no button is shown otherwise

**Given** the User clicks unsubscribe
**When** the Webmail calls the Tabellarius one-click unsubscribe JMAP method in `jmap` (AD-25; `admin` has no `fetch` edge, AD-2)
**Then** the server sends `List-Unsubscribe=One-Click` by POST to the URI through `fetch`, with no cookie, no header naming the User and from the server's address
**And** a 2xx answer sets `$unsubscribed`, any other answer or a timeout leaves the message unmarked and shows an error, and a second click after success sends nothing

**Given** an unsubscribe URI that resolves to a loopback, private, link-local, unique-local, IPv4-mapped, NAT64 or cloud-metadata address, redirects to one, or changes address between resolution and connection
**When** the server performs the request
**Then** `fetch` refuses it, the message is not marked, and these vectors are PR-tier tests (NFR-19)

**Given** a DKIM-covered, aligned `List-Unsubscribe` whose only target is `mailto:`
**When** the User clicks unsubscribe
**Then** the request message is sent through `delivery::submit` and the outbound queue from the address the list mail was delivered to `[ASSUMPTION: origin and From address]`, the list address is not added to Collected recipients or Known correspondents (FR-32), and the message gets `$unsubscribed`

**Given** the egress registry in `types`
**When** the Administrator opens the outside contacts list
**Then** one-click unsubscribe requests are listed with what they disclose (NFR-22)
**And** logs at the default level carry neither the unsubscribe URI nor the User's address (NFR-24)

### Story 18.11: Load remote images through the image proxy

As a User,
I want remote images blocked by default and loaded through the server when I choose,
So that senders cannot track me or learn my IP address.

**Covers:** FR-84, FR-67, NFR-19, NFR-22, AD-4 (image allowances), AD-14, AD-16, AD-17, AD-19 (one image header check in `mime`)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** a message with remote images in `src`, `srcset`, CSS `url()` and `image-set()`
**When** the User opens it
**Then** the one URL-rewriting function in `content` leaves every remote image blocked, the Webmail offers to load them, and the browser end-to-end test observes no request to the remote host

**Given** the User loads images for this message
**When** the body is reloaded
**Then** `content` issues a body URL whose rewriting maps each remote image to a signed Content origin proxy URL bound to the account and the message, expiring after 10 minutes

**Given** a proxy URL requested by the sandboxed frame
**When** `content` serves it
**Then** the image is fetched through `fetch` with no cookie, no `Referer`, no header from the User's browser and from the server's address, and the answer is accepted only with an image content type `[ASSUMPTION: PNG, JPEG, GIF and WebP; SVG refused]` within the size and time limits of `types::limits`
**And** the image is validated by its magic bytes and header fields in process, without a full decode, through the one image header check in `mime` that `spam` also uses, so `content` needs no `sandbox` edge (AD-19, AD-2); a mismatch is refused, and the response carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`

**Given** an image URL that resolves to a refused range, redirects to a cloud-metadata address or rebinds its DNS answer
**When** the proxy fetches it
**Then** `fetch` refuses it and the frame shows a broken image, and these vectors are PR-tier tests (NFR-19)

**Given** the User chooses to always load images from a sender
**When** a later message from that sender passed DMARC with an aligned `From`
**Then** its images load through the proxy without asking `[ASSUMPTION: alignment required, so a forged sender cannot trigger loads]`
**And** the allowance is stored in the op-logged per-sender remote image allowances table of `account.db` owned by `content` (AD-4) and registered in the AD-17 registry, can be removed in settings, and is deleted with the account

**Given** many images in one message
**When** they load
**Then** in-flight proxy fetches per account and server-wide stay within `types::limits` and their memory counts in the component budget

**Given** the egress registry in `types`
**When** the Administrator opens the outside contacts list
**Then** image fetches made on a User's action are listed with what they disclose (NFR-22)

### Story 18.12: Manage account security from the Webmail

As a User,
I want my password, 2FA, App passwords and Security page in the Webmail settings,
So that I manage my account where I read my mail.

**Covers:** FR-71 (MVP-B: Account portal pages become Webmail settings), FR-85 (2FA, App passwords), FR-17 (password rules), FR-18, FR-19, FR-21, AD-25, AD-31
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Webmail settings
**When** the User opens them
**Then** the Account portal pages for password, 2FA (TOTP, passkeys, recovery codes), App passwords and the Security page are available there, calling `/api/v1/account`
**And** the Account portal URLs redirect to the matching Webmail settings pages, and the pages ship once, from the `webmail` and `ui` packages `[ASSUMPTION: no second copy of the portal pages]`

**Given** a change of password, 2FA, recovery codes or App passwords
**When** the User makes it in the Webmail
**Then** it requires a recent `reauthenticated_at` as on the portal, notifies the User and is written to the audit log (FR-21)
**And** a new password follows the FR-17 rules with the same Password field as the portal

**Given** the App passwords page
**When** the User creates an App password
**Then** `jmap` is offered among the scopes, the password is shown once, and its creation date, last use time and last use protocol are listed (FR-19)

**Given** the Security page
**When** the User revokes a Webmail session of another device, or the App password of a JMAP client
**Then** that session's next request, or the client's next JMAP call, returns 401

**Given** the CI router test
**When** it runs after the Webmail mounts its routes
**Then** no `/api/v1/admin` route is reachable on the Web host (AD-31)

### Story 18.13: Manage filtering, Forwarding, Masked aliases and spam results from the Webmail

As a User,
I want my vacation reply, filtering rules, Forwarding, Masked aliases, Spam metric and sent-mail Delivery history in the Webmail settings,
So that every mail setting from the Account portal is in one place.

**Covers:** FR-71 (MVP-B), FR-85 (vacation responder, filtering rules, Forwarding, Masked aliases), FR-14, FR-21, FR-29, FR-34, FR-46 (Webmail)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Webmail settings
**When** the User sets the vacation responder, a Forwarding target, or uploads a Sieve script or edits rules in the rule editor
**Then** the change goes through `/api/v1/account` with the same validation and limits as on the Account portal, and a JMAP client sees the same vacation and active script (Story 17.11)

**Given** an external redirect added by any channel (Webmail, Sieve upload, JMAP, import)
**When** the User opens the settings
**Then** it is shown as pending, and it becomes active only after the User confirms it with step-up (FR-21)

**Given** the Masked aliases page
**When** the User creates, labels, disables, re-enables or deletes a Masked alias
**Then** the list shows label, creation date and last message received, and a new Masked alias is offered as a From address in compose without reload (FR-14)

**Given** the spam page
**When** the User opens it
**Then** it shows the Spam metric per ISO week (missed spam, false positives, and false positives involving a Known correspondent separately; FR-34)

**Given** the Delivery history page
**When** the User opens it
**Then** it lists the Delivery records of messages they sent in the last 30 days, each with its decoded remote answer (FR-46)

### Story 18.14: Manage Send-as addresses, signatures and display preferences

As a User,
I want to set the name and signature of each Send-as address, choose dark mode and see my quota,
So that the Webmail sends as I want and shows what I need.

**Covers:** FR-85 (signatures, Send-as addresses, dark mode, quota display), FR-10 (Administrator-granted Send-as addresses), FR-15, NFR-27, AD-4 (Identities in `account.db`, User preferences in `global.db`), AD-16 (stored User HTML), AD-25
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the Send-as settings
**When** the User opens them
**Then** they list the primary address, Aliases delivering to the User, Administrator-granted addresses, enabled Masked aliases and plus-address Identities, the same set `Identity/get` returns (Story 17.8)
**And** the User can set the display name, reply-to and signature of each, and add a plus-address of their primary address, while an address that is not a Send-as address is refused with a message
**And** these are saved through `Identity/set` as JMAP Identity rows of the account's `account.db`, op-logged and owned by `directory` (AD-4, story 17.8)

**Given** a rich-text signature
**When** the User saves it
**Then** it passes the one `content` storage function for User-authored HTML before storage, which keeps or strips URLs by its fixed rule and never signs them (AD-16), and compose inserts the stored version, its URLs rewritten only at render time

**Given** the display settings
**When** the User picks light, dark or the system setting
**Then** the Webmail follows the choice, kept for the account across browsers as a User preference op-logged in `global.db` with the account attributes and owned by `directory` (AD-4), like the undo window of story 18.8, and both themes meet the WCAG 2.2 AA contrast ratios in the automated checks

**Given** an account with a quota
**When** the Webmail is open
**Then** the used space and the limit from `Quota/get` are shown, with a warning from 80 percent and from 95 percent (FR-15), and the value updates without reload when mail arrives

**Given** the language setting
**When** the User switches between English and French
**Then** the Webmail and the server-generated messages to that account use the chosen language from the one catalog (AD-25) `[ASSUMPTION: the account language attribute is editable by the User]`

### Story 18.15: Pass the Webmail release gates

As the Operator,
I want the Webmail checked against browsers, accessibility, languages and size before MVP-B ships,
So that the first Webmail release meets its compatibility and usability requirements.

**Covers:** NFR-8, NFR-27 (including the accessibility statement link), NFR-28 (phone layout from 360 CSS pixels, reflow to 320), NFR-29, NFR-33, CR-2 (Webmail row), FR-78 to FR-85 and FR-45 (journey UJ-6)
**Prerequisites:** bmad-ux contract (DESIGN.md, EXPERIENCE.md)

**Acceptance Criteria:**

**Given** the release tier
**When** the CR-2 browser matrix runs on the current and previous major versions of Firefox, Chrome, Edge and Safari
**Then** the UJ-6 journey passes on each: sign in with a passkey, search `from:bank has:attachment newer_than:30d`, unsubscribe with one click, archive with keyboard shortcuts, send a reply and cancel it within the undo window

**Given** a phone browser viewport 360 CSS pixels wide
**When** the same journey runs
**Then** every step completes on the phone layout the Webmail is designed for: stacked views, the Mailbox list as a drawer, visible action buttons (NFR-28)

**Given** every Webmail view at 320 CSS pixels wide and at 400 percent zoom of a 1280-pixel window
**When** the release-tier check runs
**Then** every task completes without loss of content or function and without two-dimensional scrolling (WCAG 2.2 success criterion 1.4.10, NFR-28)

**Given** the accessibility statement URL setting of story 16.9
**When** it is set
**Then** the Webmail footer links to it, and shows no link when it is empty (NFR-27)

**Given** every Webmail screen
**When** the release accessibility audit runs, automated and manual
**Then** no WCAG 2.2 AA failure remains open (NFR-27)

**Given** the EN/FR catalog
**When** the release check runs
**Then** every Webmail string and every server-generated message has a French and an English entry (NFR-29)
**And** every French Webmail entry addresses the reader with the formal "vous" (NFR-29), checked in the release catalog review

**Given** the release build
**When** its size is measured
**Then** the binary with the Webmail and Admin console assets stays under 80 MB (NFR-8)

**Given** the MVP-B release
**When** it is prepared
**Then** its security review covers the content origin, the CSP, the sanitizer corpus in the Webmail, the image proxy and the unsubscribe fetcher, with no high-severity finding open (NFR-33)
