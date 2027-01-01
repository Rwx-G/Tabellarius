---
title: "PRD: Tabellarius"
status: final
created: 2026-12-06
updated: 2026-12-06
author: Romain G.
---

# PRD: Tabellarius

## 0. Document Purpose

This PRD turns the final product brief (`docs/briefs/brief-tabellarius-2026-12-06/brief.md`) into testable requirements for the UX, architecture and epic workflows. It builds on the brief, its addendum and the four research reports in that folder, and does not repeat their evidence; `extract-sources.md` in this folder maps each requirement candidate to its source.

Structure: terms are defined once in §3 and used verbatim, capitalized. Features (§4) carry functional requirements numbered FR-1 to FR-98, each tagged with its release: `MVP-A`, `MVP-A+`, `MVP-B`, `P2`, `P3`, `P4`, `MAT` or `Later` (§3). A bullet inside an FR that belongs to a later release starts with that release's tag. Cross-cutting non-functional requirements (§5) and compatibility requirements (§6) follow the numbering style of Lorica's PRD (NFR-n, CR-n). Inferred values are tagged `[ASSUMPTION: ...]` inline and indexed in §14. Technical direction (storage engine, crate choices, process model) lives in `addendum.md` and in the brief's `research/architecture.md`, not here.

## 1. Vision

Tabellarius is a mail server and webmail in Rust, shipped as one binary. It receives, filters, stores, serves and sends mail, with calendars, contacts, a webmail designed after Gmail, an admin console and an account portal built in. It replaces the five daemons a self-hosted mail stack usually needs, and it keeps all its data in embedded storage.

It is built for control. One person can run their own mail properly on a small VPS, with spam filtering that works on day one and learns from every correction, a clear answer when an automated email never arrives, and a phone that just connects. A small company can make it its main mail server instead of Exchange or a hosted suite. Every feature is in the public repository under Apache-2.0, with no paid edition, no license key and no contributor agreement.

There is no technical moat. The advantage is the licensing stance and the quality of execution, so release discipline, security process and good defaults are part of the product, not overhead.

The first milestone is concrete: the author's Modoboa server is shut down and all of the author's mail runs on Tabellarius. Everything after that (the Webmail, native phone sync, the Gmail experience and the organization features) is built on that working base. In two to three years, Tabellarius is a credible main mail server for a small company, on hardware Exchange would not boot on, with every feature in the open.

## 2. Target User

### 2.1 Jobs To Be Done

- **Own my mail without babysitting it.** Run a complete mail service on one small host, with correct DNS, TLS and authentication made easy, and nothing else to install or upgrade separately.
- **Keep junk out without tuning.** Have unwanted mail filtered from the first day, and see the filter learn when I move a message to or from Junk, from any client.
- **Know what happened to a message my tools sent.** When a password reset or an alert sent by one of my services does not arrive, find the message and the receiving server's answer in plain language.
- **Read my mail where I already am.** Use the Gmail app on my phone, a desktop client or a browser, with the same Mailboxes, flags and folders everywhere.
- **Hand out addresses I can take back.** Give each website its own address and switch it off when it starts receiving spam.
- **Keep a Gmail-grade experience on my own domain** (custom-domain users leaving Gmailify, which ends in January 2027). They will have moved elsewhere before MVP-B ships, so the Webmail and the phone experience have to win them back; how they bring their existing mail over is §13 Q10.
- **Leave Exchange or a hosted suite without losing basics** (for an organization): mail, calendars, contacts, phones and webmail for every employee, on modest hardware, under the organization's control.
- **Trust the project.** Rely on software whose license cannot change under me and whose security process matches a serious product.

### 2.2 Non-Users (v1)

- Organizations that require Outlook desktop with full Exchange semantics (EWS, MAPI, shared calendars and delegation in Outlook).
- Hosting providers that need multi-tenancy, per-tenant branding or SSO before phase 4.
- Operators who need high availability or clustering before the maturity phase.
- Users who want mail stored with end-to-end encryption that the server cannot read; server-side search, filtering and the Webmail need readable mail (§4.10).
- Anyone running on Windows or macOS servers.

### 2.3 Key User Journeys

All journeys use the author, Romain, as protagonist except UJ-8. They are derived from the brief and its decision log `[ASSUMPTION: journeys reconstructed by the PM from the brief, not narrated by the author]`.

- **UJ-1. Romain installs Tabellarius on a fresh VPS and gets a green DNS report.** `MVP-A`
  - **Persona + context:** Romain runs his own services on a small VPS and wants mail set up correctly without reading five manuals.
  - **Entry state:** a fresh Debian host with the signed package installed, a domain he controls.
  - **Path:** he opens the first-run page with the one-time setup token the package printed; the Preflight checks outbound port 25, reverse DNS for every public address, blocklist status and the clock; setup creates the Master key and makes him prove the Recovery bundle works by decrypting a test object with it; setup then shows the DNS records as a diff against what is already published; certificates are issued.
  - **Climax:** the DNS check turns green for MX, SPF, DKIM, DMARC, MTA-STS and TLS-RPT, and a test message reaches his Gmail address with SPF, DKIM and DMARC passing.
  - **Resolution:** the server is ready for accounts.
  - **Edge case:** the provider blocks outbound port 25, or the IPv6 address has a generic reverse DNS; Preflight names the cause and the exact request to send to the provider, and disables outbound IPv6 until its reverse DNS is fixed.

- **UJ-2. Romain moves from Modoboa without his clients noticing.** `MVP-A`
  - **Entry state:** Modoboa still serves his two Mailbox accounts and his automated senders.
  - **Path:** he imports the directory and DKIM keys, updates SPF and relays his Sending identities through Tabellarius; he has the filter judge his own mail offline, and sets it to refuse nothing for its score at first; he runs a dry-run import of a copy of the Modoboa server and reads the report; he verifies a restore from an off-host backup on a second host; he makes Modoboa relay all inbound mail to Tabellarius, runs the final delta import and switches the MX records.
  - **Climax:** Thunderbird and the Gmail app keep working without a full resynchronization, because Mailbox UIDs and passwords came across.
  - **Resolution:** Modoboa is stopped but kept installed; the four-week spam measurement starts, and Modoboa is removed only once it ends without a rollback.
  - **Edge case:** a severe bug appears in week one; he exports every account to Maildir with Dovecot-compatible UID lists and restarts Modoboa without a client resynchronization (FR-76).

- **UJ-3. Romain reads his mail on the phone and pushes spam to Junk.** `MVP-A`
  - **Entry state:** the account is added in the Gmail app as a personal IMAP account with an App password created in the Account portal.
  - **Path:** he reads new mail; a junk message reached the Inbox, so he moves it to Junk.
  - **Climax:** the next similar message goes straight to Junk; the Account portal shows this week's missed-spam count.
  - **Resolution:** the Inbox stays clean without any setting changed. Calendars and contacts sync through DAVx5 until phase 2.
  - **Edge case:** the Gmail app's "Report spam" does not move the message to the server's Junk Mailbox (§13 Q2); the move made from another client still trains.

- **UJ-4. Romain finds out why a password-reset email never arrived.** `MVP-A`
  - **Persona + context:** a user of his code forge says the reset email never came.
  - **Entry state:** the forge sends through its own Sending identity.
  - **Path:** in the Admin console he opens the forge's Sending identity, filters the Delivery history by recipient, and opens the Delivery record.
  - **Climax:** the record shows the attempt, the receiving server, the source address used, the TLS details and the remote answer decoded in plain language ("Gmail rate-limited this sender, retry scheduled at 14:05"), then the final delivery.
  - **Resolution:** he knows whether to wait, fix DNS, or tell the user to check spam.
  - **Edge case:** the address had bounced before; the record says whether the recipient is on the Suppression list, which answer or unsubscribe put it there, when the entry expires if it does, and how to remove it.

- **UJ-5. Romain gives a shop its own address, then kills it.** `MVP-A+`
  - **Entry state:** Romain is signed in to the Account portal.
  - **Path:** he creates a Masked alias labeled with the shop's name and pastes it into the shop's form; months later spam arrives on it, and he disables it, then deletes it to tidy the list.
  - **Climax:** further mail to that address is refused at SMTP time, before and after deletion; his primary address was never exposed.

- **UJ-6. Romain clears his inbox in the Webmail.** `MVP-B`
  - **Entry state:** Romain signs in to the Webmail with his passkey.
  - **Path:** he reads Conversations, searches `from:bank has:attachment newer_than:30d`, unsubscribes from a newsletter with one click, archives with keyboard shortcuts, and sends a reply he cancels within the undo window to fix a typo.
  - **Climax:** he no longer opens Thunderbird.

- **UJ-7. Romain recovers from a dead host.** `MVP-A`
  - **Entry state:** the host is gone; he has the Recovery bundle and an off-host backup.
  - **Path:** on a new host he installs the package, provides the Recovery bundle, restores the latest backup and runs the consistency check.
  - **Climax:** all Mailboxes, Sending identities, DKIM keys and settings are back; clients reconnect with their existing App passwords.
  - **Edge case:** the Recovery bundle predates a Master key rotation; the restore names the missing key generation instead of failing on the first message, and FR-3 makes this case impossible unless the Operator ignored the rotation prompt.

- **UJ-8. Claire moves a 25-person firm off a hosted suite.** `P4` orientation
  - **Persona + context:** Claire is the part-time IT lead of a small firm; staff use webmail, phones and a few desktop clients.
  - **Entry state:** a Tabellarius install of type Organization (§3).
  - **Path:** she creates the domain and accounts in the Admin console and sends each employee their Activation link; each employee chooses a password in the Account portal, then installs the iOS configuration profile or follows the Android setup they are given.
  - **Climax:** mail, calendars and contacts work on every device; she has Delivery history for the firm's automated senders.
  - **Resolution:** shared Mailboxes and SSO arrive in phase 4; until then she knows exactly what is missing.

## 3. Glossary

- **Operator** - the person who installs and runs the host. On a Personal install, also the Administrator and a User.
- **Install type** - chosen at setup (FR-1): **Personal** (one owner, possibly a few Mailbox accounts for family members) or **Organization**. It sets the defaults and the few behaviors that depend on who the Users are (FR-31, FR-36, FR-70); the Administrator can change it.
- **Administrator account** - an account that manages the server through the Admin console. Separate from Mailbox accounts; never receives mail.
- **Mailbox account** - an account that owns Mailboxes, calendars and contacts. Belongs to one User. Has one primary address in a Hosted domain.
- **User** - the person owning a Mailbox account.
- **Activation link** - a single-use, expiring link through which the owner of a new Mailbox account or Administrator account, or of an account whose password was reset, chooses their own password (FR-10, FR-11).
- **Sending identity** - a credential that may submit mail for allowed sender addresses but owns no Mailbox and cannot use IMAP, JMAP or DAV. Its type is **Transactional identity** or **List identity**.
- **Hosted domain** - a domain whose mail the server receives.
- **Alias** - an address that delivers to one or more Mailbox accounts or external addresses.
- **Masked alias** - a random address created by a User for one correspondent (typically a website), revocable at any time.
- **Catch-all** - the per-domain rule that delivers mail for unknown local parts.
- **Forwarding** - anything that sends a copy of a User's incoming mail to an external address: an Alias or Catch-all with an external target, or a filtering-rule redirect.
- **Send-as address** - an address a User may put in `From`: their primary address, their plus-addresses, their Masked aliases, Aliases that deliver to them, and addresses an Administrator granted them.
- **App password** - a generated password scoped to protocols (`imap`, `smtp-submit`, `dav`, `jmap`, later `eas`), created per device, revocable, with last use shown.
- **Two-factor authentication (2FA)** - TOTP or passkey in addition to the account password, for the Webmail, Account portal and Admin console.
- **Admin console** - the web interface for Administrator accounts.
- **Account portal** - the web interface where a User manages their own account in MVP-A. In MVP-B its pages become the Webmail settings.
- **Webmail** - the browser mail client, served over JMAP (MVP-B).
- **Mailbox** - a folder in IMAP terms. A message can belong to several Mailboxes at once (a membership in each), which is how labels work later.
- **Conversation** - the set of messages the system groups as one thread when a message arrives, from its reference headers and subject. A message joins one Conversation at delivery and Conversations never merge afterwards.
- **Archive** - moving a message from the Inbox to the Mailbox with the Archive role.
- **Junk move** - a User action that adds or removes a membership in the Junk Mailbox from any client: IMAP MOVE, COPY, or COPY then EXPUNGE, and the JMAP and EAS equivalents. With the mail a User keeps and obvious spam left in Junk, the only training signal of the spam filter after import (FR-31, FR-74).
- **Spam metric** - per Mailbox account and ISO week: **missed spam** (Junk moves of filter-delivered Inbox mail into Junk) and **false positives** (Junk moves out of Junk, of a message the filter itself had put there).
- **Known correspondent** - for one Mailbox account, an address its User composed mail to or holds in their contacts, and has not moved to Junk since (FR-32).
- **Trusted relay** - a sending host the Administrator lists by address, whose added headers and connection data about the original client are believed: the previous server during Shadow mode and the Cutover window. The same data from any other host is ignored.
- **Shadow mode** - a pre-Cutover mode where the server classifies a copy of live inbound traffic without delivering it, and keeps an encrypted sample for labeling.
- **Delivery history** - the per-recipient sequence of events for each outgoing message (submitted, queued, attempts, delivered, bounced, expired, canceled, suppressed). One **Delivery record** per message and recipient.
- **Suppression list** - per Sending identity, the recipients it may no longer send to (invalid addresses, unsubscribes).
- **Hold queue** - outgoing messages held until a release time: undo send and scheduled send.
- **Master key** - the server key that wraps every per-account data key and every stored secret.
- **Recovery bundle** - the offline copy of the Master key material needed to restore on another host.
- **Preflight** - the setup checks of the host: outbound port 25, forward-confirmed reverse DNS, blocklist status, clock, DNS resolver.
- **Web host** - the public HTTPS host name serving the Account portal, the List identity unsubscribe endpoint and, from MVP-B, the Webmail.
- **Content origin** - the separate host name (by default a subdomain of the mail host, optionally a separate registrable domain) from which message bodies and attachments are served to the web interfaces.
- **Cutover** - the moment MX records point to Tabellarius and Modoboa stops receiving mail.
- **Release tags** - `MVP-A` (required for Cutover), `MVP-A+` (required before the first public release; may follow Cutover), `MVP-B` (Webmail), `P2` (phone), `P3` (Gmail experience), `P4` (organization), `MAT` (maturity: replication and HA), `Later` (recorded, not yet assigned to a phase).

## 4. Features

### 4.1 Installation and host setup

**Description:** The Operator installs a signed package and runs one guided setup, from the command line or a first-run page. Setup checks the host, creates the keys, shows every DNS record, obtains certificates and verifies the result. A correct installation is the easy one; the defaults are the secure ones. Realizes UJ-1, UJ-7.

#### FR-1: Guided setup `MVP-A`

The Operator can run a guided setup that sets the server host name, the Install type, the first Hosted domain, the first Administrator account with 2FA enrollment, the ACME contact, the notification address (FR-90) and the backup target (FR-63).

- The first-run page listens on the loopback interface only, or requires a one-time setup token that the package prints to the console and the system journal, valid for one use and one hour.
- Setup is idempotent: re-running it on a configured server changes nothing unless the Operator confirms a change.
- The first Administrator account cannot be completed without TOTP. Passkey enrollment is refused on a `localhost` origin (FR-18).

#### FR-2: Host preflight `MVP-A`

The system checks, before accepting the configuration: outbound port 25 is reachable; every public IPv4 and IPv6 address the server will send from has forward-confirmed reverse DNS; none of these addresses is listed on any IP blocklist enabled by FR-36; the clock is synchronized; the DNS resolver validates DNSSEC (FR-7).

- Each failed check names the cause and the fix (for example, the request to send to the hosting provider to open port 25).
- A failed check blocks completion of setup unless the Operator explicitly overrides it; the override is recorded in the audit log and the Admin console keeps showing the failed check. `[ASSUMPTION: block with explicit override; sources leave the failure behavior open]`
- An IPv6 address whose reverse DNS fails is excluded from outbound delivery until it passes (FR-41).
- Inbound reachability from outside is an optional check, off by default.
- Clock drift is re-checked continuously and raised by FR-90.

#### FR-3: Master key and Recovery bundle `MVP-A`

The system creates the Master key at setup, stores it outside the data directory as an encrypted system credential, and produces a Recovery bundle.

- Setup does not finish until the Operator proves the Recovery bundle works: setup decrypts a test object with the bundle as the Operator provides it back. A checkbox is not enough.
- The Master key never appears in the data directory, the configuration export, logs or backups.
- The setup page and the Admin console state the protection the configuration gives: with a TPM, a copy of the disk alone does not reveal mail; without a TPM, the credential's unlocking secret sits on the same host, so encryption at rest protects backups and deleted accounts but not a full copy of the disk.
- A Master key rotation is not complete until the Operator has produced and verified a new Recovery bundle; the bundle covers every key generation still needed to decrypt retained backups.
- `MVP-A+`: binding to the TPM when one exists.

#### FR-4: DNS records `MVP-A`

The system generates DKIM keys and the record set for each Hosted domain: MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, the Web host, the Content origin host and CAA.

- Records are shown as a diff against what the domain already publishes. A stricter existing policy is kept (an existing DMARC `p=reject` is never lowered); existing SPF mechanisms for other senders are merged, not replaced; SPF includes every outbound address of both families.
- For a domain with no DMARC record, the generated record starts at `p=none` with an aggregate report address, sets the `np` tag and uses no tag that RFC 9989 deprecates.
- The MTA-STS policy starts in `testing` mode.
- SPF, DKIM and DMARC are aligned by default for every Hosted domain.
- `MVP-A+`: the Admin console guides the DMARC move to `quarantine` then `reject` after 4 weeks at `p=none`, and the MTA-STS move to `enforce` after 2 weeks in `testing`, each time pointing the Operator to the received reports (FR-28) to review first. `[ASSUMPTION: 4 and 2 weeks]`
- `MVP-A+`: client autoconfiguration records (autoconfig host and SRV records) for FR-56.
- `MVP-A+`: with a supported DNS provider API, the system offers to apply the diff, never deleting records it did not create.
- `MVP-A+`: TLSA records when the zone is DNSSEC-signed (rollover in FR-6).

#### FR-5: DNS verification and drift alerts `MVP-A`

The system verifies every record after setup and on demand.

- At the end of setup, the system sends a test message to an external address the Operator gives and reports whether SPF, DKIM and DMARC passed at the receiver, when the receiver exposes the results in headers.
- `MVP-A+`: the system re-checks daily and notifies through FR-90 when a record is missing or drifts.

#### FR-6: Certificates `MVP-A`

The system obtains and renews ACME certificates for the mail host, the additional client host names of each Hosted domain (for example `mail.<domain>` kept from the previous server), the Web host, the Content origin, and the MTA-STS and autoconfig hosts of each Hosted domain, and serves the MTA-STS policy itself.

- Issuance works with TLS-ALPN, HTTP or DNS challenges, so it works on hosts without port 80 and behind a reverse proxy (FR-8).
- Certificates use ECDSA P-256 by default; the key type is a setting, so a later key type needs no release.
- The Admin console warns 14 days before a certificate expires without a successful renewal. `[ASSUMPTION: 14 days]`
- `MVP-A+`: when TLSA records are published, renewals keep the same key; a key rotation publishes the next key's TLSA record and switches only after the record is visible on every authoritative server and two TTLs have passed, so DANE never breaks.

#### FR-7: DNS resolution `MVP-A`

The system resolves DNS through a DNSSEC-validating resolver, built in or local to the host and checked by the Preflight.

- When validation is unavailable, DANE is disabled with a visible warning; the system never treats an unvalidated answer as authenticated.
- A blocklist answer outside the list's documented listing codes (for example a "query refused" code) counts as "unavailable", never as "listed", and raises an alert through FR-90.

#### FR-8: Reverse proxy mode `MVP-A`

The Operator can run the web interfaces behind a reverse proxy (such as Lorica) on a host where another server owns port 443.

- Client addresses are taken from PROXY protocol or forwarding headers only when the connection comes from a configured trusted proxy; forwarding headers from anyone else are ignored. This mode is off by default.
- Rate limiting (FR-20), the audit log and Delivery history keep per-client addresses behind the proxy.

### 4.2 Domains, accounts and addresses

**Description:** The Administrator manages Hosted domains, Mailbox accounts, Aliases, Catch-all rules and quotas. Users manage their own Masked aliases. Plus-addressing always works. Forwarded mail is rewritten so receiving providers accept it, and spam is never forwarded. Realizes UJ-5, UJ-8.

#### FR-9: Hosted domains `MVP-A`

The Administrator can add, verify and remove Hosted domains. Verification means the records of FR-4 resolve as expected.

- Every Hosted domain has `postmaster` and `abuse` addresses routed to a configured Mailbox account; they cannot be removed, survive Catch-all changes, and are exempt from SMTP-time content refusal.
- A domain removal is refused while Mailbox accounts, Aliases or Sending identities still use it.

#### FR-10: Mailbox accounts `MVP-A`

The Administrator can create, suspend, rename and delete Mailbox accounts, set their quota, reset their password, and reset their 2FA (the User is notified). The Administrator never sets or sees a User's password.

- Creating a Mailbox account, or resetting its password, issues an Activation link instead of a password: single-use, valid 72 hours `[ASSUMPTION: 72 hours]`, shown once to the Administrator, who can also have it sent to an external address they type. The User opens it, chooses a password (FR-17), is offered 2FA (FR-18), and is signed in to the Account portal.
- When the Administrator has the link sent to an external address, the server sends it as system mail from the `postmaster` address of the account's Hosted domain; the audit log records the target address, never the link.
- Issuing a new Activation link for an account invalidates the previous one; until the link is used, the Admin console shows the account as pending with the link's expiry.
- A password reset leaves the current password working until the link is used, unless the Administrator chooses to revoke it at once, which the audit log records.
- When links are issued for several accounts at once (an import, FR-72, or a forced reset of legacy hashes, FR-17), they are delivered as one list, shown once.
- When the account has 2FA on, the Activation link only sets the password: the User then signs in with the password and the second factor, unless an Administrator also reset the account's 2FA. A reset link never opens a session on its own.
- An Activation link is deleted when it is redeemed and purged when it expires (NFR-23), so the server keeps no record of who issued a spent link.
- A Mailbox account imported from Modoboa has no password until its User redeems an Activation link (FR-72). `MVP-A+`: it keeps its imported hash and receives no link, unless the system cannot verify the hash scheme.
- A suspended account refuses every sign-in and keeps receiving mail.
- Deletion follows FR-61: the account is closed at once and destroyed after a grace period, during which the deletion can be canceled. Unlike a suspended account, a closed account refuses inbound mail with a permanent "mailbox disabled" answer, so senders are told and nothing accepted is destroyed later.
- The Administrator can grant a Mailbox account additional Send-as addresses within Hosted domains.

#### FR-11: Administrator accounts `MVP-A`

The Administrator can create further Administrator accounts. Administrator accounts are distinct from Mailbox accounts and always require 2FA.

- A new Administrator account is onboarded through the same Activation link as a Mailbox account (FR-10). The link points at the admin listener address (loopback by default, FR-69), so the creating Administrator hands it over together with the SSH tunnel command that reaches that listener; the new Administrator opens it through the tunnel, chooses a password (FR-17), then enrolls TOTP before any other page. The server never generates a password for the creating Administrator to hand over.
- An Administrator changes their own password from the Admin console Security page, after re-authentication. Another Administrator can issue them a reset Activation link, which ends their sessions; root on the host can too, through a root-only command, so that a sole Administrator who forgot their password is not locked out. As for a Mailbox account (FR-10), a reset link only sets the password: signing in still asks for the second factor unless the Administrator's 2FA was also reset.
- A root-only command on the host resets an Administrator's 2FA, with an audit entry, so a lost device never locks the server out.
- An Administrator account cannot sign in to IMAP, SMTP, DAV or JMAP.
- Every Administrator action is written to the audit log (NFR-25).
- `[ASSUMPTION: a single administrator role in MVP-A; scoped roles arrive with multi-tenancy in P4]`

#### FR-12: Aliases and Catch-all `MVP-A`

The Administrator can create Aliases delivering to local Mailbox accounts or external addresses, and one Catch-all rule per Hosted domain.

- Recipient resolution order is exact address, Alias, plus-address, Masked alias, Catch-all.
- The Catch-all never matches a disabled or deleted Masked alias (FR-14).

#### FR-13: Plus-addressing `MVP-A`

Mail to `user+tag@domain` is delivered to `user@domain`, and the tag is available to filtering rules.

- `[ASSUMPTION: the separator is a fixed +, not configurable]`

#### FR-14: Masked aliases `MVP-A+`

A User can create a Masked alias with a label, disable it, re-enable it and delete it from the Account portal, and send or reply from it.

- Mail to a disabled or deleted Masked alias is refused at SMTP time with a permanent "no such user" answer; a deleted Masked alias leaves a record that keeps refusing mail and is never reissued.
- A Masked alias never reveals the User's primary address in mail sent from it.
- The Administrator can set a dedicated Hosted domain for Masked aliases, since a Masked alias in a personal domain reveals its owner through the domain.
- The Account portal lists Masked aliases with their label, creation date and last message received.

#### FR-15: Quotas `MVP-A`

The Administrator can set a storage quota per Mailbox account.

- Over-quota mail is refused with a temporary error at RCPT time when the sender declared a size above the remaining quota, and at end of data otherwise; IMAP APPEND and JMAP uploads fail with the standard quota error.
- The User is notified at 80 and 95 percent; these notifications are delivered even when the Mailbox account is over quota.
- Quotas are visible to clients through the IMAP and JMAP quota extensions.
- `MVP-A+`: quotas per Hosted domain; one Mailbox account filling the domain quota is reported to the Administrator by name.

#### FR-16: Forwarding `MVP-A`

Forwarding rewrites the envelope sender with SRS, and does not forward what the filter judged to be spam.

- A message scored at or above the Junk threshold (FR-30) is filed in the forwarding User's Junk Mailbox, or dropped with a Delivery record when the target has no local Mailbox account, and is not forwarded.
- When the external server refuses a forwarded message, or its delivery expires, the system sends a non-delivery report to the original sender only if the original passed aligned SPF or DKIM; otherwise it records the refusal in the Delivery history, visible to the forwarding User, and sends nothing.
- Mail forwarded to Gmail and Outlook.com addresses arrives with SPF passing (through SRS) and the original DKIM signature intact when it had one (SM-5).
- `MVP-A+`: forwarded mail carries an ARC seal.

### 4.3 Authentication and account security

**Description:** One authentication service covers every protocol. Every password is chosen by its owner, never by an Administrator; from `MVP-A+`, passwords imported from Modoboa keep working and are upgraded silently. Users can turn on 2FA; once on, legacy protocols only accept App passwords. Every way an attacker could keep access (sessions, App passwords, Forwarding, filtering redirects) is visible and revocable in one place, whatever channel created it. Realizes UJ-3, UJ-7.

#### FR-17: Password storage and rules `MVP-A`

The system stores passwords as self-describing hashes with a memory-hard algorithm at no less than the OWASP baseline parameters. `MVP-A+`: it accepts imported Modoboa hashes (owner, 2026-12-23: the author's own Cutover does not need them).

- A hash with parameters below the current defaults and, from `MVP-A+`, an imported hash, is replaced on the next successful sign-in.
- Hash computations run under a concurrency cap so a sign-in flood cannot exhaust memory (NFR-2).
- `MVP-A+` Imported hashes in weak schemes are accepted but flagged; the Admin console shows how many accounts still use legacy hashes and can force a reset, which issues Activation links (FR-10).
- Password rules follow NIST SP 800-63B revision 4 and apply whenever a User or an Administrator chooses or changes a password: at least 15 and at most 128 characters; no composition rules; no periodic change; spaces and any Unicode character allowed. A password found in a list of breached passwords embedded in the binary is refused: the list is derived from Have I Been Pwned Pwned Passwords and holds only hashes of the most prevalent breached passwords, never plaintext breach data; the check makes no outside contact (NFR-22) and matches exactly (no fuzzy matching). A password that contains or equals the account address, its local part of at least 4 characters, the Hosted domain or the product name, compared case-insensitively after normalization, is also refused; a shorter local part is ignored, since it occurs by chance in most passphrases. Most listed passwords are short ones the length rule already refuses, so the list's coverage of long passwords is limited.
- Passwords are normalized to Unicode NFKC, as NIST SP 800-63B recommends, before the length check, the list lookup and hashing, so a password typed with composed or decomposed accents signs in alike. `MVP-A+`: a Modoboa-imported hash (FR-72) is verified against the password as typed, and the password is rehashed in its normalized form after the first successful sign-in.
- Passwords already stored, imported ones included (FR-72), keep working at sign-in; the rules apply when a password is chosen.
- Password and code fields accept paste and support password managers; no sign-in or password page uses a CAPTCHA or cognitive test (FR-20).

#### FR-18: 2FA `MVP-A`

A User can enable TOTP for the Account portal and, in MVP-B, the Webmail. 2FA is offered to every User, encouraged, and mandatory for Administrator accounts.

- Once 2FA is on, the account password is refused on IMAP, SMTP and DAV; only App passwords work there.
- Recovery codes are issued when 2FA is enabled.
- `MVP-A+`: passkeys. The relying party identifier is the registrable domain of the mail host, so a passkey registered on the Account portal keeps working on the Webmail and behind a reverse proxy.

#### FR-19: App passwords `MVP-A`

A User can create App passwords, each scoped to one or more protocols and labeled by device, and revoke them.

- An App password carries at least 128 bits of entropy, is shown once, and is stored with a fast keyed hash, so verifying it does not use the memory-hard hash of FR-17.
- Each App password shows its creation date, last use time and last use protocol.
- An App password scoped to `imap` fails on SMTP submission.

#### FR-20: Authentication rate limiting `MVP-A`

The system applies one rate limiter to authentication across every protocol, keyed by source network and by account.

- Failures on IMAP count toward the same limits as failures on SMTP submission and the web sign-in.
- Account-keyed limits slow down only sources without a recent successful sign-in to that account; a password-spraying attack against an address never locks its owner's known devices or App passwords out.
- For an unknown account, both the response and its timing are indistinguishable from a wrong password on an existing account, on every protocol.
- On the web, the limiter answers with a wait, never with a CAPTCHA, puzzle or cognitive test.

#### FR-21: Security page and persistence controls `MVP-A`

A User can see and revoke, on one Security page of the Account portal, their web sessions, App passwords, Forwarding and filtering-rule redirects.

- Creating or changing Forwarding or a redirect, creating an App password, changing the password, changing or disabling 2FA, regenerating recovery codes, and a sign-in from a new device send a notification to the User and are written to the audit log. Changes made on the web require re-authentication.
- Forwarding an Administrator created (an Alias or Catch-all with an external target that receives the User's mail) is listed read-only, with who created it; the User can revoke only Forwarding they created.
- A filtering rule that adds or changes an external redirect target, whatever channel uploaded it (Account portal, raw Sieve upload, JMAP, ManageSieve), stays inactive until the User confirms it on the web with re-authentication.
- `MVP-A+`: Administrator access to the User's mail content (FR-70) appears on this page.

#### FR-22: Web sessions and request protection `MVP-A`

Web sessions for the Admin console, Account portal and Webmail use host-only (`__Host-` prefixed), secure, HTTP-only, same-site-strict cookies with idle and absolute timeouts.

- Every state-changing request requires a custom request header and an `Origin` matching the serving host; a credentialed request from the Content origin or any other origin is refused.
- Cross-origin requests with credentials are denied by default; push endpoints check `Origin`.
- Two minutes before an Administrator session reaches its idle timeout `[ASSUMPTION: 2 minutes]`, the Admin console warns and offers to stay signed in, which renews the session; background polling never renews a session.
- Key presses and pointer input in the Admin console count as activity and renew the idle timeout; the console reports them to the server at most once a minute `[ASSUMPTION: once a minute]`.
- Two minutes before an Administrator session reaches its absolute timeout `[ASSUMPTION: 2 minutes]`, the Admin console warns and offers to sign in again in place (password and code), keeping the page and unsaved input, except secret fields; signing in again starts a new session.
- Changing a password, for a User or an Administrator, requires re-authentication on the web, like the other changes of FR-21.
- `[ASSUMPTION: Administrator sessions expire after 15 minutes idle and 8 hours absolute; User sessions after 7 days idle and 30 days absolute]`

#### FR-23: Admin API and command-line access `MVP-A`

The admin API accepts only per-Administrator tokens created by an Administrator signed in with 2FA; tokens are scoped, expire, can be revoked and are logged on use. The local command line is reachable only by the service user and root.

- No token can create Administrator accounts or change 2FA settings.
- Command-line actions are written to the audit log under the invoking system user.

### 4.4 Inbound mail and filtering rules

**Description:** The server receives mail on port 25, checks it strictly, refuses what it is sure of at SMTP time, and files the rest. It never produces backscatter: after it accepts a message, it only sends a report to a sender it has authenticated. Users filter their mail with Sieve-based rules. Realizes UJ-1, UJ-3.

#### FR-24: SMTP reception `MVP-A`

The system receives mail over SMTP with STARTTLS and the standard extensions for size, pipelining, 8-bit and UTF-8 mail, chunking and delivery status notifications.

- The system answers `250` to the end of data only after every recipient's copy is written to stable storage (synced to disk, NFR-12).
- `[ASSUMPTION: maximum message size defaults to 50 MB, configurable]`
- The system accepts mail relayed by a Trusted relay (FR-35, FR-76) and evaluates the sender checks against the original client data the relay passes on, not against the relay itself.

#### FR-25: Protocol strictness `MVP-A`

The system accepts only the standard SMTP end-of-data sequence, rejects bare line feeds and bare carriage returns, and on every listener that offers STARTTLS (25, 587, 143) discards any input buffered before the TLS switch and closes connections that pipeline data after the command.

- No listener accepts authentication before TLS; the IMAP server never sends `PREAUTH`.
- Every published SMTP smuggling vector is rejected in the end-to-end test suite.

#### FR-26: Sender authentication checks `MVP-A`

The system evaluates SPF, DKIM and DMARC on every inbound message following RFC 9989 (including the `np` tag), and evaluates ARC chains.

- An ARC chain counts only when its sealer is on the trusted-forwarder list, which is empty until the Administrator adds a domain; other seals are ignored.
- A DMARC `reject` failure is refused at SMTP time, except in two cases. When a trusted ARC chain shows the message passed authentication before forwarding, it is accepted and scored. When the message carries a `List-Id` header and a valid DKIM signature from the domain of that `List-Id`, it goes to Junk, or is accepted and scored when that domain is on the trusted-forwarder list.
- A DMARC `quarantine` failure goes to Junk.
- When nothing proves the author and the DNS gives no answer about what could, a `reject` policy has the message deferred and a `quarantine` policy has it filed in Junk. A policy that cannot be read is not applied, but that of the organization above it is. The same deferral waits for a message whose checks could not end in time.
- Authentication results are recorded on the message.

#### FR-27: Refuse or file, never backscatter `MVP-A`

The system refuses a message at SMTP time only on server-wide verdicts: DMARC `reject` (as qualified in FR-26), a listing on a blocklist the default set marks high-confidence (the classification is documented per list), a known-malicious attachment hash or a forbidden attachment type (FR-30), or a total score above the reject threshold from server-wide layers. Otherwise it accepts and files the message.

- After accepting a message from an external sender, the system sends nothing back to that sender except: a vacation reply within FR-29's limits, and a forwarding failure report within FR-16's limits.
- Mail from a Known correspondent that passes aligned authentication is never refused and is not filed to Junk unless one of the hard signals above fires.
- Every SMTP-time refusal is recorded in a rejection log the Administrator can search, so false refusals are measurable.
- `NOTIFY=SUCCESS` delivery notifications are honored only for mail from authenticated senders.
- Testable: the end-to-end suite sends forged-sender spam through every path (Sieve reject with one and several recipients, forwarding refusal and expiry, vacation, queue deletion, delivery notifications) and observes no message to the forged sender.

#### FR-28: Received reports `MVP-A+`

The system files incoming DMARC and TLS-RPT aggregate reports addressed to a Hosted domain's report address into a dedicated Mailbox until the P4 report dashboard exists.

#### FR-29: Filtering rules (Sieve) `MVP-A`

A User can upload a Sieve script and set a vacation responder and a simple Forwarding target in the Account portal. Rules run at delivery.

- Supported extensions: `fileinto`, `envelope`, `imap4flags`, `vacation`, `copy`, `body`, `variables`, `subaddress`, `relational`, `date`, `mailbox`, `reject` and `ereject`. `[ASSUMPTION: list checked against the scripts in the author's Modoboa installation before the importer is built]`
- `reject` and `ereject` refuse the message at SMTP time when the transaction has a single recipient; with several recipients, the message is discarded for that recipient and a Delivery record notes it; no rejection message is ever sent after acceptance.
- Vacation replies follow RFC 5230: never to a null sender, to mail marked `Auto-Submitted`, to mailing-list mail or to mail filed to Junk, and at most once per sender per 7 days.
- Rule execution has CPU and step limits; a rule that exceeds them stops and the message is filed as if no rule had run (Inbox, or Junk per its verdict).
- Scripts imported from Modoboa run unchanged when they use only supported extensions; unsupported scripts are reported by the importer.
- `MVP-A+`: a simple rule editor that generates Sieve.

### 4.5 Antispam

**Description:** Filtering is layered and on by default: connection, envelope, authentication, content, relationship and statistics. It is effective with no tuning, learns from what the User does with their mail (Junk moves, and the mail they keep) and from obvious spam they leave in Junk, explains every verdict, and measures itself. Before Cutover it runs in Shadow mode on real traffic. Realizes UJ-2, UJ-3.

#### FR-30: Layered filtering `MVP-A`

The system scores every inbound message with layers covering connection reputation and blocklists, envelope checks and greylisting, sender authentication, content (links, hidden text, image-heavy mail, dangerous attachments, fuzzy content hashes, bulk mail without unsubscribe), relationship (Known correspondent, first contact, display-name impersonation, lookalike domains) and per-account statistics.

- Default thresholds file a message to Junk above a junk score and refuse it at SMTP time above a reject score computed from server-wide layers only.
- Greylisting applies only to connections already suspicious at the envelope stage (missing or mismatched reverse DNS, dynamic-address names, low-confidence listings), never to Known correspondents with aligned authentication; a first-contact verification code from a well-configured sender is not delayed. Triplets group sender addresses by IPv4 /24 and IPv6 /64.
- Image-heavy spam with little text and no unsubscribe header is detected without decoding images in the main process.
- Malware handling in MVP-A is a dangerous-attachment policy (executables, macros, HTML attachments, password-protected archives) and known-bad hash lists; there is no signature scanning.
- Fuzzy hashes are computed locally; they are compared with local lists and with the shared hash services allowed by FR-36.

#### FR-31: Learning from Junk moves `MVP-A`

A Junk move from any client trains that Mailbox account's statistics and updates sender reputation.

- Training is idempotent and reversible: moving a message back undoes its effect.
- Mail the User keeps trains as wanted: what they answered, flagged, filed by hand in a Mailbox of their own, or read and still have after some weeks. Without it, an account that imported nothing almost never has enough wanted examples, since a good filter leaves few moves out of Junk. A later move into Junk has the last word (owner, 2026-12-25).
- Obvious spam trains by itself: a message filed in Junk with a score far above the threshold, without the points of what was learned, that is still in Junk after 30 days. It never does when the User answered, flagged or copied it, nor when they know or want its author. It leaves room for the examples of the User, whose move out of Junk undoes it, and it counts neither for sender reputation nor in the Spam metric (owner, 2026-12-25).
- Otherwise delivery, filtering rules, imports and system moves never train, except the import bootstrap (FR-74).
- A COPY into Junk trains when the Junk membership is added; the Inbox membership stays until the client expunges it, and the Spam metric counts the message once.
- Setting the `$Junk` or `$NotJunk` keyword without a Mailbox change is recorded but does not train until interop testing shows which clients set it only on a human action (§13 Q5). Each training event records the client identification, so automatic client actions can be excluded.
- While a Mailbox account has fewer than 200 spam and 200 non-spam examples, server-wide statistics supplement it. This is on by default for every Install type, and the Administrator can turn it off. `[ASSUMPTION: 200/200 threshold from the architecture research]`
- On an Organization install, a sender's server-wide reputation changes only when Junk moves from at least 2 Mailbox accounts agree, so one User cannot push a sender into Junk for everyone. `[ASSUMPTION: 2 accounts]`

#### FR-32: Known correspondents `MVP-A`

The system keeps, per Mailbox account, the addresses its User composed mail to (through submission or the Webmail) and the addresses in their contacts.

- Automatic replies, redirects, delivery reports and vacation replies never add an address.
- An address the User moves to Junk loses Known correspondent status for that Mailbox account.

#### FR-33: Verdict explanation `MVP-A`

The system stores, for every message, the score, the layers that fired and the decision, and shows them to the User (Account portal, then Webmail) and the Administrator.

#### FR-34: Spam metric `MVP-A`

The system computes the Spam metric per Mailbox account and ISO week and shows it in the Account portal and the Admin console.

- Spam deleted from the Inbox without a Junk move is not counted.
- False positives involving a Known correspondent are counted separately.
- `MVP-A+`: the metric is exported to Prometheus (NFR-26).

#### FR-35: Shadow mode `MVP-A`

The Operator can run Shadow mode: the system receives a copy of live inbound traffic from a Trusted relay, with the original envelope recipients, classifies it and delivers nothing.

- The copy must keep the original envelope; the documentation gives the Postfix configuration that does (an automatic copy for each recipient, whose address is marked, not `always_bcc`, which replaces the envelope recipients). The mark, and not the relay, makes a message a copy, so that real mail from the same relay is delivered.
- The original client address, HELO name and envelope are recovered from the Trusted relay's headers or connection data; for each layer, the report gives the share of messages for which it could not be evaluated.
- The system keeps an encrypted sample of the classified messages (every message of the period up to `[ASSUMPTION: 5,000 messages]`, and beyond that a uniform draw of those it would keep out of the Inbox and one of the rest, while every message is counted), viewable in the Admin console through FR-67. The Admin console proposes messages to label (every message scored as spam plus a random share of the rest) and the Operator labels at least the SM-3 minimum. The sample is destroyed when Shadow mode ends, by a command of its own or 90 days after the first copy, once an alert has said so for 14 days; to stop the copies does not destroy it.
- The report gives missed spam per week, false positives, and Known correspondent false positives on the labeled sample (SM-3).

#### FR-36: Reputation services and their terms `MVP-A`

The default configuration enables only the blocklists, hash lists and shared fuzzy-hash services whose terms allow the deployment's use, taking the Install type into account, and the Administrator can supply a key for a commercial tier.

- Shared hash services receive only a digest of the content, never the message.
- The Admin console lists each enabled service, what each query discloses, and its terms.
- Preflight queries each enabled blocklist for its documented test entries (one listed, one clean) and disables a list that does not answer as documented.
- `[NOTE FOR PM]` The terms of the main free blocklists depend on query volume and commercial use; the Install type is a proxy, and the Operator remains responsible for the final choice.

#### FR-37: Local AI spam model `P4`

The Operator can enable an optional local spam classifier. It is off by default, runs isolated from the main process with no network access (enforced by the sandbox, not by configuration) and no tools, receives only the sanitized visible text with hidden text stripped, sends nothing to any third party, and returns only a label from a fixed set.

### 4.6 Outbound mail

**Description:** Users submit mail through authenticated submission; the system validates it, limits it, signs it, queues it and delivers it with the strongest transport security the receiver supports, recording every step. A leaked password cannot burn the server's reputation. Realizes UJ-1, UJ-4.

#### FR-38: Submission `MVP-A`

Users and Sending identities submit mail on implicit-TLS port 465 and on port 587 with mandatory STARTTLS, after authentication.

- The envelope sender and the `From` address must be a Send-as address of the authenticated User, or a configured sender of the Sending identity.
- Malformed messages (no or several `From` headers) are refused with a clear reason; missing `Date` and `Message-ID` are added.
- The `Bcc` header is removed; a submission with a bare CR or LF is refused (FR-25), so the server never sends one.
- The submitting client's IP address is removed from the outgoing headers by default.

#### FR-39: Outbound abuse control `MVP-A`

The system limits outbound mail per Mailbox account and for the whole server, and stops a burst before it damages the server's reputation.

- Limits count recipients, not messages. Each Mailbox account has limits per minute, per hour and per day and a maximum number of recipients per message; a submission over a limit is refused with a temporary error naming the limit. `[ASSUMPTION: 30 per minute, 300 per hour, 1,000 per day, 100 recipients per message]`
- A server-wide ceiling applies to all outbound mail. `[ASSUMPTION: 2,000 recipients per hour]`
- The system suspends submission (not sign-in) for a Mailbox account or a Sending identity when its submitted mail scores at or above the reject threshold of the server-wide content layers, or when its limits refuse submissions repeatedly within an hour; the Administrator is notified through FR-90 and one action releases it. A short burst that only hits a limit is refused temporarily, never suspended. `[ASSUMPTION: 5 messages at the reject threshold, or 50 refused submissions, within an hour]`
- During the first 14 days after setup, an additional server-wide cap lets the host IP warm up. `[ASSUMPTION: 500 recipients per day]`
- Testable: a burst submitted with a stolen App password is stopped before 100 messages leave the server.

#### FR-40: DKIM signing `MVP-A`

The system signs outgoing mail of every Hosted domain with an Ed25519 key and a 2048-bit RSA key, and the Administrator can rotate keys from the Admin console.

- Keys imported from Modoboa keep their selectors, so DNS does not change at Cutover; imported RSA keys shorter than 2048 bits are reported and not kept, since the cryptographic library cannot sign with them, and the report asks for new keys; it says of keys shorter than 1024 bits that Gmail rejects them.

#### FR-41: Delivery and transport security `MVP-A`

The system delivers queued mail with retries, using DANE when the receiver publishes DNSSEC-validated TLSA records, otherwise MTA-STS when the receiver's policy is in `enforce` mode, otherwise opportunistic TLS.

- Mail is never sent in plaintext, or with TLS below 1.2, to a receiver whose policy requires TLS. MTA-STS `testing` failures are reported through TLS-RPT and do not block delivery.
- Outbound TLS offers post-quantum hybrid key exchange; when a handshake fails, one retry uses classical key exchange, the result is remembered for that destination for 7 days `[ASSUMPTION: 7 days]`, and the Delivery history records it. The fallback still uses TLS, so it applies under DANE and MTA-STS too.
- The outbound source address is configurable per address family; outbound IPv6 is disabled while its reverse DNS fails (FR-2). Delivery records show the source address used.
- Each queued message records its TLS requirement and each attempt's TLS outcome, so REQUIRETLS (FR-95) needs no queue change.
- Retry schedule: 5 min, 15 min, 30 min, 1 h, then every 2 h; expiry after 5 days by default, configurable per Sending identity.

#### FR-42: Delivery reports to Users `MVP-A`

The system sends the submitting User a non-delivery report on every permanent failure and on expiry, and a delay notice after 4 hours, each with the remote answer decoded as in FR-51.

- Sending identities do not receive these reports; their failures follow FR-49 and FR-50.

#### FR-43: Queue management `MVP-A`

The Administrator can view the outbound queue by destination domain, hold and release a destination or a message, retry now, and delete messages with or without a non-delivery report; the report goes only to authenticated local senders, and forwarded mail follows FR-16.

- The Administrator can search every outbound Delivery record, Users' and Sending identities' alike; searching a User's mail is logged in the audit log.

#### FR-44: Outbound aggregate reports `MVP-A+`

The system sends daily TLS-RPT reports and DMARC aggregate reports in the RFC 9990 format to domains that request them.

- Each report kind is an outside contact listed under NFR-22 with what it discloses, and the Administrator can turn it off.

#### FR-45: Hold queue: undo send and scheduled send `MVP-B`

A User can delay a submitted message until a release time: a short undo window by default, or a chosen date for scheduled send. Held messages can be canceled or edited until release.

- The undo window defaults to 10 seconds, configurable from 5 to 60 seconds by the User.
- Canceling during the undo window returns the message to the compose view as a draft.
- Held messages survive restarts and are signed at release time.
- Scheduled messages appear in a Mailbox with the `Scheduled` attribute, visible over IMAP.
- Standard clients can schedule through the SMTP future-release extension.

#### FR-46: Delivery history for Users `MVP-A+`

A User can see the Delivery history of messages they sent in the last 30 days, in the Account portal and later the Webmail.

### 4.7 Sending identities

**Description:** Each automated sender gets its own Sending identity: a credential without a Mailbox, allowed sender addresses, rate limits, bounces attributed to the exact message, and a Delivery history the Administrator can search. List identities add what bulk-sender rules require from the server. Realizes UJ-4.

#### FR-47: Identity management `MVP-A`

The Administrator can create, suspend and delete Sending identities, each with one or more credentials, allowed sender addresses or patterns within Hosted domains, an optional source IP allowlist, and a type (Transactional identity or List identity).

- A Sending identity credential fails on IMAP, JMAP and DAV.

#### FR-48: Identity rate limits `MVP-A`

Each Sending identity has limits per minute, per hour and per day and a maximum number of recipients per message, within the server-wide ceiling of FR-39.

- A submission over a limit is refused with a temporary error naming the limit; suspension follows FR-39 only.
- Default limits, in recipients, editable per identity: 50 per minute, 300 per hour, 1,000 per day, 50 per message (owner, 2027-01-01).

#### FR-49: Bounce attribution `MVP-A`

The system attributes every bounce of a Sending identity's message to that message and recipient, and discards forged bounces.

- The envelope sender of identity mail is a per-message signed address within the `From` domain's organization, so SPF aligns.
- A bounce whose envelope address does not carry a valid signature for a message the system sent is discarded and counted; testable with forged bounces in the end-to-end suite.

#### FR-50: Bounce classification and Suppression list `MVP-A`

Only answers that say the recipient address is invalid (enhanced status codes 5.1.1, 5.1.10, 5.2.1 and the others in a documented table) add the recipient to the Sending identity's Suppression list, unless a documented answer says that the code is about a rate. Policy and reputation refusals mark the attempt failed and alert the Administrator without suppressing.

- Each Suppression list entry made by a bounce records the answer that created it and expires after a configurable period. `[ASSUMPTION: 180 days]` One made by an unsubscribe does not expire (FR-52).
- The Administrator can view, search and remove entries. A submission to a suppressed recipient is refused with the reason recorded in the Delivery history.

#### FR-51: Delivery history search `MVP-A`

The Administrator can search the Delivery history of any Sending identity by recipient, time and status, and open a Delivery record.

- A Delivery record shows each attempt with the receiving host, the source address, TLS details, the policy used (DANE, MTA-STS, none) and the remote answer, decoded into a plain-language cause for common Gmail and Microsoft codes.
- Delivery history is kept 30 days by default, configurable up to 90. `[ASSUMPTION: 90-day ceiling]`

#### FR-52: List identities `MVP-A`

For a List identity, the system adds one-click unsubscribe headers covered by the DKIM signature, serves the unsubscribe endpoint, honors unsubscribes immediately, and adds unsubscribed recipients to the Suppression list.

- The endpoint is served on the Web host from MVP-A, before the Webmail exists.
- Unsubscribe tokens are signed per message and recipient, so a third party cannot unsubscribe someone else; repeated requests are idempotent.
- An unsubscribe does not expire: the application has to ask the person anew, and an Administrator then removes the entry.
- The headers replace those the application wrote itself.
- `mailto:` unsubscribe requests are honored the same way.
- Complaint rates and unsubscribe links in the message body remain the sending application's responsibility (CR-5).

### 4.8 Mail access and client setup

**Description:** Standard clients connect over IMAP with the same Mailboxes, flags and keywords everywhere, and configure themselves where the client supports discovery. A message can live in several Mailboxes at once, as in Gmail over IMAP, so labels need no migration later. Realizes UJ-2, UJ-3, UJ-8.

#### FR-53: IMAP access `MVP-A`

Users access their mail over IMAP on implicit-TLS port 993 and on port 143 with mandatory STARTTLS (FR-25), with IMAP4rev1 and IMAP4rev2 and the extensions modern clients rely on: IDLE, CONDSTORE, QRESYNC, MOVE, UIDPLUS, SPECIAL-USE, LIST-EXTENDED, LIST-STATUS, ESEARCH, LITERAL+, NAMESPACE, ID, ENABLE, QUOTA, SORT and THREAD.

- UIDVALIDITY of a Mailbox never changes, including across restarts, upgrades and imports.
- SEARCH uses the full-text index (FR-62); SEARCH, SORT, THREAD and LIST patterns run under complexity budgets, and LIST patterns are matched without backtracking. An over-budget command fails cleanly instead of degrading the server.
- Changes are kept 30 days for incremental resynchronization; a client offline longer is told every UID below `UIDNEXT` that has no message any more (`VANISHED (EARLIER)`), which spares it a full resynchronization.
- The Gmail app on Android connects as a personal IMAP account, set up manually with the address and an App password (SM-1). With it: Sent, Drafts, Trash and Junk map to the app's folders, a sent message appears once in Sent, the folder list stays stable across syncs, and new mail appears within 1 minute when the app's push is on. `[ASSUMPTION: 1 minute]`
- The Dovecot imaptest suite passes for the supported extensions (CR-3).

#### FR-54: Multi-Mailbox membership `MVP-A`

A message can belong to several Mailboxes. Copying adds a membership, moving changes it, and expunging removes one membership.

- `\Seen`, `\Flagged`, `\Answered`, `\Draft` and keywords are shared by all memberships of a message; `\Deleted` belongs to one membership only.
- When a User expunges a message's last membership outside Trash, the message moves to Trash; expunging it from Trash destroys it and frees its quota.
- A draft superseded by a save of the same draft is destroyed, not moved to Trash, so automatic draft saves never fill Trash; a draft the User deletes still goes to Trash.
- Testable: copy a message to Archive, delete and expunge it in the Inbox; the Archive copy survives and is not marked deleted.
- Where imaptest assumes independent copies, the divergence is listed with its reason in the test configuration, so CR-3 stays a real gate.

#### FR-55: Standard keywords and Mailbox roles `MVP-A`

The system uses the registered names for keywords and Mailbox attributes (RFC 9979: `$muted`, `$canunsubscribe`, `$unsubscribed`, `$new`, `$memo` and others; `Scheduled`, `Snoozed`, `Memos`) and the standard roles Inbox, Junk, Sent, Drafts, Trash and Archive.

- No virtual `\All` Mailbox is offered (§13 Q4).

#### FR-56: Client autoconfiguration `MVP-A+`

The system publishes client configuration through Mozilla autoconfig, SRV records (implicit TLS listed first), Microsoft Autodiscover for IMAP clients, and `.well-known` discovery for CalDAV and CardDAV.

- A User can download an iOS configuration profile from the Account portal that sets up mail, calendars and contacts with a newly generated App password; the download link is single-use and expires after 10 minutes `[ASSUMPTION: 10 minutes]`, and the App password appears in the User's list for revocation.
- Whether the Gmail app reads any autoconfiguration source is §13 Q3; until then it is set up manually (FR-53).

#### FR-57: Local mail injection `MVP-A+`

Programs on the host can send mail through a `sendmail`-compatible command, so cron, unattended upgrades and system notices keep working once Postfix is gone.

- Injected mail is submitted as a configured local Sending identity and follows FR-38 to FR-41.

### 4.9 Calendars and contacts

**Description:** Calendars and address books sync to standard clients over CalDAV and CardDAV. Realizes UJ-3, UJ-8.

#### FR-58: CalDAV and CardDAV `MVP-A`

Users sync calendars and address books with DAVx5, iOS, Thunderbird and Apple Calendar over CalDAV and CardDAV, with incremental sync.

- Recurrence expansion is limited to 1,000 instances and a 10-year window per request. `[ASSUMPTION: 1,000 instances, 10 years]`
- Text fields of events and contacts are treated as hostile content wherever they are rendered (FR-67).
- Server-side scheduling (processing invitations between users) is out of the MVP.

#### FR-59: Collected recipients `MVP-A`

The system adds every address a User composes mail to into a system address book that the User can edit (FR-32 rules), used for autocomplete and the Known correspondent signal.

### 4.10 Storage, search and data lifecycle

**Description:** All data lives in embedded storage on the host. Mail and secrets are encrypted per account: stolen disks (with a TPM), leaked backups and deleted accounts are protected; the server's operator and a compromised host are not. The server itself can still read mail to search, filter and serve it. Backups are encrypted, kept off the data disk, and restorable on a fresh host. Every kind of personal data has a retention rule and a deletion path. Realizes UJ-2, UJ-7.

#### FR-60: Encryption at rest `MVP-A`

The system encrypts every stored message body and attachment, mail metadata, the search index, and every stored secret (DKIM keys, TOTP seeds, ACME keys, signing keys), with 256-bit symmetric keys per account wrapped by the Master key.

- Every encrypted item records its algorithm, version and key identifier, so keys rotate and algorithms migrate in the background without downtime.
- Stored identifiers do not reveal whether a given content exists on disk.
- Any asymmetric key wrapping introduced later uses a hybrid post-quantum key exchange.
- `[NOTE FOR PM]` If the architecture's storage spike shows that encrypting metadata and the search index per account cannot meet NFR-1 and NFR-6, the author decides the fallback explicitly (full-disk encryption checked by setup and warned about in the Admin console); it is not the architect's default.

#### FR-61: Account deletion `MVP-A`

When a Mailbox account is deleted, the system closes it at once (FR-10) and, after a grace period `[ASSUMPTION: 7 days]` during which the Administrator can cancel, destroys its data key and removes its data from live storage. The Admin console states the date by which the deletion is complete in backups.

- After destruction, no row, file or live key of the account remains outside backups, except audit log entries, which follow their own retention (NFR-23) with the account pseudonymized, and the refusal records of deleted Masked aliases (FR-14), kept as a keyed hash of the address only.
- The deletion also removes the account's addresses from other accounts' collected recipients when they are hosted addresses, its Delivery history, and its per-account spam statistics.

#### FR-62: Full-text search `MVP-A`

The system indexes subject, sender and recipient names and addresses, body text and attachment names, insensitive to case and diacritics, for IMAP SEARCH and, in MVP-B, the Webmail.

- Body text beyond 1 MB per message is not indexed; the limit is documented.

#### FR-63: Backup and restore `MVP-A`

The Operator can run encrypted full and incremental backups to a target that common backup tools can copy, and restore them onto a fresh host with the Recovery bundle.

- Backups run daily by default and keep 14 daily copies. `[ASSUMPTION: the target is a directory; moving copies off the host is the Operator's tooling]`
- The system refuses a backup target on the same filesystem as the data directory unless the Operator explicitly overrides it; the Cutover checklist requires an off-host copy (FR-77).
- The system takes an automatic snapshot before every schema migration (FR-87).
- A restore onto a fresh host is verified before Cutover (SM-2).
- `MVP-A+`: the Operator can restore one Mailbox account, or one Mailbox, from a backup into the live server, as a new Mailbox named after the backup date, without touching other accounts.

#### FR-64: Disk space protection `MVP-A`

Below a free-space reserve on the data volume `[ASSUMPTION: 10 percent or 2 GB, whichever is larger]`, the system answers temporary errors to inbound SMTP, IMAP APPEND and uploads, keeps the store consistent, and keeps serving reads and Administrator actions.

- The Administrator is warned through FR-90 at two earlier thresholds. `[ASSUMPTION: 20 and 15 percent]`
- The disk-full case is part of the crash-safety test (NFR-11).

#### FR-65: Consistency check `MVP-A`

The Operator can run a consistency check that verifies message files against metadata, the search index, quota counters and a decryption sample, and repairs what can be rebuilt.

#### FR-66: Account export `MVP-A`

A User or the Administrator can export a Mailbox account: mail as mbox or Maildir, calendars as iCalendar, contacts as vCard.

- The Maildir export carries Dovecot-compatible UID lists, so a Dovecot server serves it with the same UIDVALIDITY and UIDs (Cutover rollback, FR-76).
- An Administrator export of another User's account requires a reason and is written to the audit log; from `MVP-A+` it also appears on the User's Security page (FR-70).

### 4.11 Admin console and Account portal

**Description:** MVP-A has two web interfaces. The Admin console manages the server; the Account portal lets each User manage their own account before the Webmail exists. Both render untrusted content with the same safety rules as the Webmail. Realizes UJ-1, UJ-4, UJ-5, UJ-8.

#### FR-67: Safe message rendering `MVP-A`

Every web interface that shows message content (Admin console, Shadow mode labeling, Account portal, Webmail) renders it sanitized, in a sandboxed frame served from the Content origin that never runs script and receives no cookies, under a restrictive content security policy.

- The sanitizer removes at least scripts, SVG, MathML, forms, `<base>` and `<meta http-equiv>`, and allows CSS properties from a list that excludes `:has()`, attribute selectors on form-like elements, `position: fixed`, `@import` and `@font-face`.
- Every URL-bearing HTML and CSS construct (`src`, `url()`, `image-set()` and the like) goes through one rewriting function; remote resources stay blocked in MVP-A.
- Bodies, attachments and downloads on the Content origin are reachable only through signed URLs bound to the account and the object, expiring after 10 minutes `[ASSUMPTION: 10 minutes]`; an expired, altered or other-account URL is refused.
- Attachments are served as downloads, never rendered as active content in an application origin.
- A corpus of known webmail XSS and CSS-exfiltration payloads produces no script execution and no external request.
- The Content origin can be set to a separate registrable domain; the default subdomain choice and its limits are documented.

#### FR-68: Admin console scope `MVP-A`

The Administrator can manage, from the Admin console: Hosted domains, Mailbox accounts, Administrator accounts, Aliases, Catch-all rules, quotas, Sending identities with their Delivery history and Suppression lists, the outbound queue, DKIM keys, DNS check results, certificates, reputation services and the trusted-forwarder and Trusted relay lists, the rejection log, the Spam metric of each account, legacy-hash status, the last consistency check result, the Shadow mode report and labeling, the import reports, the Cutover checklist, settings and the audit log.

- Settings changed in the Admin console, the API or the command line are recorded in the audit log (NFR-25).
- `MVP-A+`: every server feature, so the Administrator never needs the command line: also backups and restores, and the full configuration exported to and imported from a versioned TOML file with a diff preview (CR-4).

#### FR-69: Admin console exposure `MVP-A`

The Admin console listens on the loopback interface only by default; exposing it elsewhere requires an explicit setting, and remote access is documented through an SSH tunnel or a reverse proxy (FR-8).

- Every request to the Admin console and the admin API is authenticated, including from loopback; loopback is defense in depth, not authorization. A sign-in or Activation link request, made before any session exists, is authenticated by the credential or token it carries.
- The health and metrics endpoints on that listener expose no account data.

#### FR-70: Administrator access to mail content `MVP-A+`

An Administrator can open the content of a User's mail, export it, or preview it during a restore only through an explicit action that states its reason; every such action, from the Admin console or the command line, is written to the audit log and shown on the User's Security page.

- The Operator can turn off the Security page display on an Organization install; that setting change is itself audited.
- This is a procedural control, not a cryptographic one: the server's operator can read mail (§4.10).
- `[NOTE FOR PM]` On an Organization install, legal rules on employer access to mail vary; the Admin console documents the duty to inform staff.

#### FR-71: Account portal scope `MVP-A`

A User can manage, in the Account portal: password, 2FA, App passwords, the Security page (FR-21), vacation responder, Forwarding, filtering rules and their Spam metric.

- `MVP-A+`: Masked aliases (FR-14), the iOS configuration profile (FR-56), the rule editor (FR-29) and the Delivery history of their sent mail (FR-46).
- In MVP-B the Account portal's pages become the Webmail settings.

### 4.12 Modoboa migration and Cutover

**Description:** The importer moves a Modoboa installation without forcing clients to resynchronize or DNS to change; each User chooses a new password once, until imported hashes are accepted (`MVP-A+`). The Cutover follows a checked sequence with no window where a message can be lost or numbered twice, and it can be rolled back until the post-Cutover measurement ends. Realizes UJ-2.

#### FR-72: Directory import `MVP-A`

The Operator can import Hosted domains, Mailbox accounts, Aliases, quotas and DKIM keys with their selectors from a Modoboa installation, from the command line, with the report viewable in the Admin console.

- Imported accounts have no password; one command issues their Activation links as one list (FR-10).
- `MVP-A+` The importer also imports password hashes, and reports every hash scheme it found and which ones are weak.
- `MVP-A+` An account whose hash scheme the system cannot verify is imported without a usable password and flagged for a forced reset, which issues its Activation link (FR-10, FR-17).

#### FR-73: Mail, filters, calendars and contacts import `MVP-A`

The Operator can import stored mail with flags, keywords, UIDVALIDITY and UIDs, Sieve scripts, and Radicale calendars and contacts.

- After import, an IMAP client that was connected to Modoboa reconnects without a full resynchronization.
- Imported mail is encrypted under the account keys like any delivered mail.

#### FR-74: Spam bootstrap from import `MVP-A`

The importer trains each Mailbox account's statistics from its Junk Mailbox (spam) and recent Inbox and Archive (not spam), and seeds Known correspondents from Sent.

#### FR-75: Dry run and delta import `MVP-A`

The Operator can run the import as a dry run that writes a report without changing anything, and re-run it as many times as needed; each re-run imports only what changed.

- A delta import never reuses a UID already assigned on Tabellarius: a message found on Modoboa after the final delta is imported with a new UID in the same UIDVALIDITY.

#### FR-76: Cutover window and rollback `MVP-A`

The Cutover follows a sequence in which no message is delivered on both servers, and it can be undone until SM-4 completes.

- Before the final delta import, Modoboa relays all inbound mail to Tabellarius as a Trusted relay instead of delivering it locally (FR-24); the final delta runs after that switch, then MX records change.
- Once the rollback window closes, the Admin console prompts the Administrator to remove Modoboa from the Trusted relay list.
- Until SM-4 completes, the Operator can export every account with Dovecot-compatible UID lists (FR-66) and restart Modoboa on it without a client resynchronization; Modoboa is stopped, not removed.

#### FR-77: Cutover checklist `MVP-A`

The Admin console shows a Cutover checklist and its status: Preflight passed; directory and DKIM keys imported and SPF updated; Sending identities relaying through Tabellarius; client host names covered by certificates (FR-6); no mail refused for its score in the first weeks (SM-3); dry-run import clean; off-host backup present and restore verified on a fresh host (SM-2); Modoboa relaying to Tabellarius; DNS records ready to switch.

- Cutover itself (switching MX records and stopping Modoboa) stays an Operator action.

### 4.13 JMAP and Webmail

**Description:** The Webmail is a single-page client over JMAP, designed after Gmail: Conversations, fast search with operators, undo and scheduled send, keyboard shortcuts, one-click unsubscribe. Hostile mail is rendered in an isolated origin, remote content loads through the server, and nothing about the User leaks to senders. Realizes UJ-6.

#### FR-78: JMAP server `MVP-B`

The system serves JMAP Core, Mail, Submission, VacationResponse, Quota, Sieve, Contacts, Blob, the masked-email extension, and push over EventSource and WebSocket, to the Webmail and to third-party JMAP clients.

- Third-party JMAP clients authenticate with App passwords; the Webmail follows FR-22.
- The Fastmail JMAP test suite passes for the supported capabilities (CR-3).
- Web Push notifications are P3 (FR-93).

#### FR-79: Conversation view `MVP-B`

A User reads mail grouped into Conversations, and can Archive, delete, star, mark read or unread, move, and mark as spam or not spam (a Junk move) whole Conversations or single messages.

- A User can create, rename, nest, reorder and delete Mailboxes; role Mailboxes cannot be deleted; changes are visible over IMAP.
- The view shows a banner on first contact from an address or domain, and a warning when a display name matches a Known correspondent or a local User while the address is external or a lookalike domain.
- Dangerous attachment types (FR-30) are flagged; images preview in the sandboxed frame. PDF preview is P3.

#### FR-80: Search with operators `MVP-B`

A User can search with free text and the operators `from:`, `to:`, `cc:`, `bcc:`, `subject:`, `has:attachment`, `filename:`, `list:`, `header:`, `deliveredto:`, `rfc822msgid:`, `after:`, `before:`, `older_than:`, `newer_than:`, `larger:`, `smaller:`, `size:`, `in:`, `is:unread`, `is:read`, `is:starred`, quoted phrases, `-` exclusion, `AND`, `OR` and parentheses.

- Results for a 50,000-message account appear within the latency of NFR-6.
- Label, category, snooze and mute operators arrive with their features in P3.

#### FR-81: Compose and send `MVP-B`

A User can compose, reply and forward with rich text, attachments and signatures, choose any of their Send-as addresses, and save drafts automatically.

- Sending goes through the Hold queue (FR-45), with an undo control during the undo window and a schedule option.

#### FR-82: Keyboard shortcuts `MVP-B`

A User can drive the Webmail with the core Gmail shortcuts (compose, reply, reply all, forward, archive, delete, next, previous, open, search, select, star, mark as spam, undo, go to, help), on by default; one setting per account turns every single-key shortcut off.

#### FR-83: One-click unsubscribe `MVP-B`

When a message carries a one-click unsubscribe header pair covered by a passing DKIM signature aligned with `From`, the Webmail shows an unsubscribe button; the server performs the request through the outbound fetcher (NFR-19) and marks the message unsubscribed, so the User's address and IP are not exposed to the sender's web server.

- `mailto:` unsubscribe targets are sent through the outbound queue.

#### FR-84: Remote images `MVP-B`

Remote images are blocked by default; a User can load them for one message or always for a sender, and they are then fetched through the server's image proxy, built on the outbound fetcher (NFR-19).

- The proxy strips cookies and referrer, hides the User's IP, accepts only image content types within a size limit, and validates the image before serving it.

#### FR-85: Webmail settings and basics `MVP-B`

A User can manage signatures, Send-as addresses, the vacation responder, filtering rules, Forwarding, Masked aliases, 2FA and App passwords from the Webmail, with address autocomplete, dark mode, live updates without reload, and quota display.

### 4.14 Operations

**Description:** The server runs as one unprivileged process under a hardened service unit, upgrades by restart with automatic snapshots and a way back, keeps its settings in its own store, and reports health and problems through a channel that does not depend on its own outbound mail. Realizes UJ-1, UJ-7.

#### FR-86: Packages and repositories `MVP-A`

The project publishes a signed `.deb` package for Debian, with an SBOM.

- Package upgrades preserve the data directory and the Master key credential.
- The package configures the system journal retention for the service's logs (NFR-24).
- `MVP-A+`: signed `.deb` and `.rpm` packages through signed APT and DNF repositories for the supported distributions. `[ASSUMPTION: Debian 12 and 13, Ubuntu 24.04 LTS, and RHEL-compatible 9 and 10, on x86_64]`

#### FR-87: Upgrades `MVP-A`

An upgrade takes a snapshot in the background before any schema migration, then restarts the service, applies migrations and refuses to start on a schema newer than the binary.

- The restart drains gracefully: IMAP sessions receive `BYE`, new SMTP connections receive `421`, and submissions in progress complete when they finish within the drain deadline, 1.5 seconds by default. A transfer cut at stop gets a temporary error and is retried by its sender, and no acknowledged message is lost.
- Service interruption stays under 5 seconds, not counting the snapshot taken beforehand: the 1.5-second drain plus the NFR-7 startup leaves the worst case under 5 seconds. SMTP senders retry. `[ASSUMPTION: 5 seconds]`
- `MVP-A+`: the previous minor version still runs on the migrated store, so a rollback keeps the mail received since the upgrade.

#### FR-88: Configuration `MVP-A`

The system starts from a minimal bootstrap file (data directory, host name, listeners, log level) and keeps every other setting in its store, editable from the Admin console, the admin API (FR-23) or the command line.

#### FR-89: Command line `MVP-A`

The Operator can run, from the command line: serve, setup, import, backup, restore, check, administrative commands, the Administrator 2FA reset and password reset link (FR-11), key rotation and Recovery bundle export.

#### FR-90: Health, metrics and notifications `MVP-A`

The system exposes a health endpoint and Prometheus metrics on the administration listener, and sends notifications through the channels the Administrator configures: a local Mailbox account, an external address, a webhook.

- At least one channel that does not depend on outbound mail (a local Mailbox account or a webhook) is required; notifications to a local Mailbox account are delivered locally, without the outbound queue, so an outbound outage cannot silence its own alert.
- Notified events: certificate renewal failures, an outbound queue backlog `[ASSUMPTION: over 100 messages older than 1 hour]`, backup failures, blocklisting of a server address, a blocklist answering "query refused", suspended submission (FR-39), disk thresholds (FR-64) and clock drift.
- `MVP-A+`: DNS drift (FR-5) is also notified.

### 4.15 Later phases

**Description:** Requirements below are recorded so the architecture keeps room for them; they are not part of the MVP. Bundled FRs are split into individual requirements when their phase is planned.

#### FR-91: Exchange ActiveSync `P2`

Users add their account to the Gmail app on Android or to iOS Mail as an Exchange account, with only an address and a password (an App password once 2FA is on), and get mail, calendars and contacts.

- The server supports EAS 14.1 and 16.1; Junk moves over EAS train the filter; Administrators see and revoke devices.
- An automated regression suite runs against each new Gmail app release.
- DAVx5 onboarding stays documented and supported after EAS ships.
- Gated on the patent and IP review (§13 Q7). If it fails, P2 delivers polished DAVx5 and configuration-profile onboarding instead.

#### FR-92: ManageSieve `P2`

Users manage filtering rules from clients that speak ManageSieve, under the redirect rule of FR-21.

#### FR-93: Gmail experience `P3`

Users get labels, filters created from a message, snooze, reply templates, automatic category tabs, subscription management, mute (with muted Conversations skipping the Inbox at delivery), nudges, saved searches, Web Push notifications and an installable web app, PDF preview, and the full shortcut set, as listed in the brief addendum's Gmail feature table.

#### FR-94: Organization features `P4`

Administrators get multi-tenancy, SSO and LDAP, OAuth for clients (with grants listed on the Security page under FR-21's rules), shared Mailboxes and calendars, mail undelete, a delivery dashboard, DMARC and TLS-RPT report dashboards, feedback-loop report processing for List identities, audit log export to a SIEM, and the optional local AI spam model (FR-37).

#### FR-95: Later-phase security `P2`

REQUIRETLS, reviewed dependency audits (`cargo-vet`), reproducible builds, a funded external audit and OSS-Fuzz, from the brief addendum's security roadmap. OAuth and SSO are in FR-94, opt-in encryption in FR-96.

#### FR-96: After phase 3, optional `Later`

Webmail calendar (once JMAP Calendars is an RFC), offline mode, delegation, S/MIME and OpenPGP in the Webmail and opt-in on delivery (with hybrid post-quantum keys), and local AI summaries and replies bound by the same constraints as FR-37.

#### FR-97: Unphased additions `Later`

Recorded from the research, not yet assigned to a phase: Sending identity webhooks for bounces and unsubscribes and an HTTP send API; indexing of attachment content (PDF, office documents) in an isolated process; a generic IMAP import from another provider (§13 Q10).

#### FR-98: Replication and high availability `MAT`

Operators run a warm standby fed by the encrypted operation log (NFR-15), then automatic failover.

## 5. Cross-Cutting Non-Functional Requirements

Measured on the reference load unless stated: 50 Mailbox accounts of 10,000 to 50,000 messages each, 150 open IDLE or push sessions, local AI spam model off. **Memory** means anonymous resident memory of the process (resident pages not backed by a file), measured separately from the page cache. Each NFR applies from `MVP-A` unless tagged otherwise.

### 5.1 Resources and performance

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

### 5.2 Reliability

- **NFR-11: Crash consistency.** No acknowledged message or committed change is lost and no store is corrupted over 1,000 forced kills during mixed writes, including writes on a full disk; recovery time on a 5 GB account is measured and reported.
- **NFR-12: Durability.** Every acknowledged message and committed change survives a power loss: tested by hard resets of a virtual machine (or a fault-injecting block device) during mixed writes, with every message that received `250` present afterwards.
- **NFR-13: Stability.** `MVP-A+` Memory grows by less than 5 percent between the first and the seventh day of a soak test on the reference load.
- **NFR-14: Containment.** A failure while handling one connection or one message never takes down the process; such failures are counted in a metric.
- **NFR-15: Replication-ready storage.** Every committed change is recorded, in the same transaction, as an ordered and deterministic operation sufficient to rebuild the server on an empty store: accounts, and server-wide state (domains, Sending identities, settings, the outbound queue); verified by replaying the log onto an empty store and comparing. This keeps FR-98 possible without a storage redesign.

### 5.3 Security

- **NFR-16: Memory safety.** Project code contains no `unsafe` blocks except reviewed, documented exceptions.
- **NFR-17: Parser hardening.** Every parser of external input has explicit size, depth and cost limits and a fuzz target run in CI. MIME traversal is cycle-safe, with default limits of 32 nesting levels and 1,000 parts, and a cyclic `message/rfc822` regression test. Internet-facing parsers (SMTP, MIME, DKIM, SPF, DMARC, ARC, DSN, IMAP, HTML and CSS) are fuzzed from MVP-A. `MVP-A+`: the other parsers (Sieve, search syntax, JMAP, WebDAV, iCalendar, vCard, importers, autoconfig and MTA-STS policies), and differential tests of SMTP framing, MIME and IMAP parsing against Postfix and Dovecot.
- **NFR-18: Transport security.** TLS 1.2 is the minimum and 1.3 preferred on submission, IMAP, DAV, HTTPS and policy-required outbound delivery. TLS 1.0 and 1.1 are never negotiated. On port 25 only, inbound and in opportunistic outbound delivery, a peer that cannot negotiate TLS 1.2 or later gets plaintext SMTP unless MTA-STS or DANE requires TLS for that peer, and the downgrade is recorded in authentication results and Delivery history. Post-quantum hybrid key exchange is on by default; SMTP never offers post-quantum groups alone. TLS groups and cipher suites are audited runtime settings, so an interop incident needs no release. One cryptographic provider serves the whole binary.
- **NFR-19: Server-side fetching.** Every request the server makes to an externally supplied URL (MTA-STS policies, one-click unsubscribe, the image proxy, webhooks) goes through one fetcher that resolves the name, pins the address, refuses loopback, private, link-local, unique-local, IPv4-mapped, NAT64 and cloud-metadata ranges, applies the same check on every redirect, caps redirects, response size and time, and sends no cookies. A webhook target on a private address is allowed only when the Administrator lists that address explicitly, and the listing is audited; URLs from messages are never exempt. Testable: DNS-rebinding and redirect-to-metadata vectors are refused.
- **NFR-20: Fail closed.** No configuration, including an invalid or partial one, results in an open relay, unauthenticated access or plaintext authentication.
- **NFR-21: Least privilege.** The process never runs as root after binding its ports, runs under a hardened service unit, and offers no setting that executes commands.

### 5.4 Privacy

- **NFR-22: Third parties.** No mail content, address book or metadata is sent to a third party. The only outside contacts are listed in the Admin console with what each discloses: DNS reputation queries, content digests to shared hash services (FR-36), the ACME certificate authority, DNS provider APIs (opt-in), MTA-STS policy fetches, unsubscribe requests and image fetches made on a User's action, Administrator-configured webhooks, outbound DMARC and TLS-RPT aggregate reports (FR-44), which the Administrator can turn off, and outbound mail delivery itself. No cloud AI, ever.
- **NFR-23: Retention.** Every store of personal data declares its retention and its deletion path. Defaults: Delivery history 30 days; change log and deletion records 30 days; authentication and security events 6 months with IP addresses pseudonymized after 30 days; rejection log 30 days; sender reputation 180 days, counted from the vote of each account; Suppression list entries made by a bounce 180 days, those made by an unsubscribe until an Administrator removes them or the identity is deleted; recipients of a List identity 180 days after its last message to them; Shadow mode sample until Shadow mode ends; pending Activation links until used or expired, then purged; backups 14 daily copies; mail, calendars and contacts until the User deletes them; per-account spam statistics while the account exists; the Spam metric 400 days.
- **NFR-24: Logs.** Logs are structured, carry no message content and no full addresses at the default level, carry pseudonymized client identifiers, and go to the system journal with a retention the package sets to match NFR-23.

### 5.5 Observability and audit

- **NFR-25: Audit log.** Administrator actions, setting changes, Administrator access to mail content and account security events (FR-21) are written to an append-only audit log viewable in the Admin console. It is tamper-evident through a hash chain with periodic signed checkpoints, so segments past retention can be pruned or pseudonymized without breaking verification. Each checkpoint is also sent to the webhook or external notification address (FR-90), outside the host; without either, the Admin console warns that checkpoints are not anchored off the host. Tamper evidence does not resist root on the host, and the documentation says so. `[ASSUMPTION: hash chain as in Lorica]`
- **NFR-26: Metrics.** Queue sizes, delivery outcomes, spam verdicts, the Spam metric (`MVP-A+`), authentication failures, connection limits, resource use and internal failures are exported as Prometheus metrics.

### 5.6 Usability

- **NFR-27: Accessibility.** The web interfaces meet WCAG 2.2 level AA: the Webmail from `MVP-B`, the Admin console, Account portal and setup page from `MVP-A+`. With the same timing, a setting holds the URL of an accessibility statement, for public-sector deployments under Directive (EU) 2016/2102; when it is set, the footer of every surface links to it.
- **NFR-28: Browsers and screen sizes.** From their first release, the web interfaces support the current and previous major versions of Firefox, Chrome, Edge and Safari. Over plain HTTP on the loopback address, where Safari takes a `Secure` cookie from version 27 alone, Safari 27 or later is supported, or an earlier one through the TLS origin of `admin_origin`. The Account portal and the Webmail are designed for phones from 360 CSS pixels wide as well as for tablets and desktops; the setup page and the Admin console are designed for desktop and tablet. Every surface reflows to 320 CSS pixels wide without loss of function (WCAG 2.2 success criterion 1.4.10); in the Admin console, tables may scroll inside their own container. `[ASSUMPTION: browser set and 360-pixel phone design width]`
- **NFR-29: Languages.** The interfaces ship in English and French and are built for translation; the MVP-A surfaces may ship in English first and gain French in `MVP-A+`; the Webmail ships in both from `MVP-B`. The French interface addresses the reader with the formal "vous". `[ASSUMPTION: English and French]`

### 5.7 Platform, licensing and process

- **NFR-30: Platform.** Linux on x86_64. `[ASSUMPTION: aarch64 added after MVP-B]`
- **NFR-31: Licensing.** Apache-2.0; every dependency carries a permissive license accepted by the project's license policy; no feature requires a license key or a separate edition.
- **NFR-32: Supply chain.** Releases ship with an SBOM, signed packages and build attestations; dependency audits and license checks gate every change; forked upstream code is kept in-tree with its provenance.
- **NFR-33: Vulnerability handling.** Vulnerabilities are reported privately, acknowledged within 48 hours, assessed within 7 days and fixed or mitigated within 30 days for critical issues; only the current minor release line is supported; each release carries a security review. `[ASSUMPTION: 48 hours, 7 days, 30 days]`

## 6. Compatibility Requirements

- **CR-1: Standards.** The system implements the standards behind its features, among them SMTP and message format (RFC 5321, 5322), the SMTP extensions of FR-24, delivery status notifications (RFC 3461, 3464), submission over TLS (RFC 8314), IMAP4rev1 and rev2 (RFC 3501, 9051) and the extensions of FR-53, IMAP and JMAP quota (RFC 9208, 9425), JMAP (RFC 8620, 8621 and the extensions of FR-78), CalDAV (RFC 4791), CardDAV (RFC 6352), WebDAV sync (RFC 6578), SRV discovery (RFC 6186), DKIM (RFC 6376, 8463), SPF (RFC 7208), DMARC (RFC 9989) and its aggregate reports (RFC 9990), ARC (RFC 8617), MTA-STS (RFC 8461), DANE for SMTP (RFC 7672), TLS-RPT (RFC 8460), one-click unsubscribe (RFC 8058), future release (RFC 4865), Sieve (RFC 5228, vacation RFC 5230, reject RFC 5429, and the extensions of FR-29), and IMAP and JMAP keyword names (RFC 9979).
- **CR-2: Clients.** Each release is checked against this matrix:

  | Client or peer | Protocols | From |
  |---|---|---|
  | Thunderbird desktop and Android | IMAP, SMTP, CalDAV, CardDAV | MVP-A |
  | Gmail app on Android | IMAP and SMTP with an App password (FR-53 acceptance) | MVP-A |
  | DAVx5 | CalDAV, CardDAV | MVP-A |
  | iOS Mail, Calendar, Contacts; Apple Calendar | IMAP, SMTP, DAV | MVP-A; through the configuration profile from MVP-A+ |
  | Gmail and Outlook.com as receivers | SPF, DKIM, DMARC passing; inbox placement observed (SM-5) | MVP-A |
  | Postfix (current and older), common MTAs | SMTP with TLS, including post-quantum fallback | MVP-A |
  | Classic Outlook desktop | IMAP and SMTP through Autodiscover, best effort, not a release gate | MVP-A+ |
  | Firefox, Chrome, Edge, Safari | Webmail | MVP-B |
  | Gmail app, iOS Mail | Exchange ActiveSync | P2 |

- **CR-3: Conformance suites.** Dovecot imaptest, the Fastmail JMAP test suite, CalDAVTester, SMTP smuggling vectors, DMARC tree-walk vectors and a local signed DNS zone for DANE, MTA-STS and TLS-RPT run in CI for the features they cover. CalDAVTester is old and costly to run in CI; it is kept because no maintained alternative covers CalDAV.
- **CR-4: Configuration format.** `MVP-A+` The configuration export is versioned, and a release imports every earlier format version.
- **CR-5: Receiver requirements.** The server-controllable part of the Gmail, Yahoo and Microsoft sender requirements is met by default: aligned SPF, DKIM and DMARC; DKIM keys of at least 1,024 bits; forward-confirmed reverse DNS (FR-2); TLS; RFC 5322 conformance (FR-38); one-click unsubscribe headers for List identities (FR-52). Complaint rates and body unsubscribe links are the sending application's responsibility and are documented as such.

## 7. User Interface Goals

One calm, contemporary identity covers the setup page, the Admin console, the Account portal and the Webmail; problems are written as a cause and a fix in plain sentences.

**Admin console.** For an Operator who never asked to run a mail server: it opens on what needs attention, one item per problem with its cause and fix, before anything healthy; long operational lists (queue, Delivery history, audit log, Suppression list, rejection log) use a compact table density, the only density difference between surfaces; uniform status colors (green passing, orange warning, red failing, neutral grey for unknown or not yet checked), never color alone; every destructive action confirmed; every server feature represented by `MVP-A+`. Designed for desktop and tablet (NFR-28).

**Account portal.** A small set of plain pages, designed for phones first (NFR-28), reached through the Activation link the Administrator sends (FR-10); written for non-technical Users (UJ-8).

**Webmail.** Designed after Gmail: a familiar layout (Mailbox list, Conversation list, reading pane or full view), keyboard-first, fast, on phones as on desktops (NFR-28). It must feel at home to a daily Gmail user on day one.

| Surface | Main views | Release |
|---|---|---|
| Setup | first-run page with setup token, Preflight, DNS diff, Recovery bundle test | MVP-A |
| Admin console | overview, domains, accounts, Administrator accounts, Security (own password), aliases, Sending identities and Delivery history, outbound queue, Suppression lists, DNS and certificates, reputation services and trust lists, rejection log, Spam metric per account, legacy-hash status, consistency check result, Shadow mode report and labeling, import reports, Cutover checklist, settings, audit log | MVP-A |
| Admin console, completed | backups and restores, TOML import and export with diff preview | MVP-A+ |
| Account portal | Activation link page, sign-in, password and 2FA, App passwords, Security page, vacation, Forwarding, filtering rules (Sieve upload), Spam metric | MVP-A |
| Account portal, completed | Masked aliases, rule editor, device setup (iOS profile), sent-mail Delivery history | MVP-A+ |
| Webmail | Mailbox list, Conversation list, Conversation view, compose, search, settings (absorbing the Account portal) | MVP-B |

The Modoboa import runs from the command line; its reports are viewed in the Admin console. Detailed design lives in the UX spines, `docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md` (look) and `EXPERIENCE.md` (behavior).

## 8. Constraints and Guardrails

- **Licensing.** Every feature lives in the public repository under Apache-2.0. No feature is gated by configuration that only a paid build can set. Contributions under DCO, never a CLA. Copyleft code is never copied in; AGPL projects serve as references only.
- **One binary, embedded storage.** A working server needs no external database, cache or daemon. Optional external services (DNS provider APIs, blocklists, backup tooling) stay optional.
- **Good defaults over configurability.** Spam filtering, TLS, ACME, DNS checks and authentication alignment work at install time without tuning. A setting that weakens security is never the default. A new setting needs a stated reason a single default cannot serve, and every setting has a safe default that needs no action.
- **Privacy.** See NFR-22 to NFR-24. Unsubscribe requests and remote images are fetched by the server so Users' addresses and IPs do not leak to senders.
- **Cost.** No paid third-party service is required. Commercial blocklist tiers are optional keys (FR-36).
- **Regulation.** No paid edition, support or hosting is planned, which should keep the project outside the EU Cyber Resilience Act's manufacturer duties; this rests on secondary summaries (§13 Q9). The release and disclosure process follows the Act's practices anyway (NFR-32, NFR-33). Any donation, sponsorship or support offer triggers a re-check.

## 9. Non-Goals

- Outlook desktop protocols (EWS, MAPI): never.
- Chat, video, file sharing beyond what JMAP and WebDAV give for free: never.
- Cloud AI of any kind, and any processing of mail by a third party: never.
- Confidential mode, AMP email, tracking pixels and automatic read receipts: never.
- Mail stored so that the server cannot read it, as the default. Opt-in OpenPGP or S/MIME encryption on delivery may come after P3 (FR-96).
- Windows or macOS servers.
- POP3. `[ASSUMPTION: reconsidered only if a user asks]`
- Antivirus signature scanning in the MVP (FR-30 covers attachment policy and hash lists).
- Guaranteed inbox placement: the product makes authentication correct; the host's reputation is the Operator's.
- A commercial edition, a license key, or a CLA: never.

## 10. MVP Scope

### 10.1 In Scope

MVP-A is the brief's Cutover release. The PRD splits it into two gates so epics can be ordered; both are MVP-A scope and both ship before MVP-B.

**MVP-A, Cutover gate** (tag `MVP-A`): FR-1 to FR-13, FR-15 to FR-27, FR-29 to FR-36, FR-38 to FR-43, FR-47 to FR-55, FR-58 to FR-69, FR-71 to FR-77, FR-86 to FR-90, without their `MVP-A+` bullets; with NFR-1 to NFR-9, NFR-11, NFR-12, NFR-14 to NFR-26 (NFR-17 for internet-facing parsers), NFR-28, NFR-30 to NFR-33.

**MVP-A, public-release gate** (tag `MVP-A+`): FR-14, FR-28, FR-44, FR-46, FR-56, FR-57, FR-70, every `MVP-A+` bullet in other FRs, NFR-13, the rest of NFR-17, NFR-27 and NFR-29 for the MVP-A surfaces, CR-4, and the NFR-5 synthetic scale test. It may follow Cutover; the first public release requires it.

**MVP-B, Webmail:** FR-45, FR-78 to FR-85, with NFR-27 to NFR-29 for the Webmail.

### 10.2 Out of Scope for the MVP

- Exchange ActiveSync (FR-91) and ManageSieve (FR-92): P2. Phones use IMAP plus DAVx5 until then.
- The Gmail feature set beyond FR-79 to FR-85, including labels UI, snooze, mute and category tabs (FR-93): P3. Storage supports labels from MVP-A (FR-54).
- Organization features (FR-94), including multi-tenancy, SSO, shared Mailboxes, undelete and report dashboards: P4.
- Local AI spam model (FR-37): P4.
- Later-phase security items (FR-95), optional post-P3 features (FR-96) and unphased additions (FR-97).
- Replication and high availability (FR-98): maturity.
- CalDAV server-side scheduling.
- Pace lever: if the pace checkpoint (§12) is missed, the plan is redone against the architecture estimate, or CalDAV and CardDAV (FR-58) and List identities (FR-52) move out of MVP-A, with Radicale kept running until FR-58 ships.

### 10.3 Added by the PRD

These MVP-A and MVP-B requirements are not in the brief's lists. They come from the security and architecture research or from review of this PRD. They are kept for the reason given; those marked as levers move first if the pace checkpoint is missed.

| Requirement | Gate | Reason |
|---|---|---|
| Outbound abuse control (FR-39), queue management (FR-43), User delivery reports (FR-42) | MVP-A | A first-month operator incident without them; one leaked password burns the shared IP |
| Disk space protection (FR-64), off-host backup rule (FR-63), Cutover rollback (FR-76) | MVP-A | Mail loss otherwise |
| DNS resolution (FR-7), reverse proxy mode (FR-8) | MVP-A | DANE and blocklists break silently without a validating resolver; the author's host may already run Lorica |
| Security page across channels (FR-21), request protection (FR-22), API tokens (FR-23), safe rendering in MVP-A (FR-67), root 2FA reset (FR-11) | MVP-A | Security baseline of the brief addendum; no lock-out of a single Administrator |
| `postmaster` and `abuse` addresses (FR-9), notification webhook (FR-90), Admin console views needed by the Cutover gate (FR-68) | MVP-A | RFC 5321 and blocklist operators; alerts that survive an outbound outage; the Cutover gate is run from the console |
| Account export (FR-66) | MVP-A | Needed for the Cutover rollback; GDPR portability |
| Collected recipients (FR-59), spam bootstrap (FR-74) | MVP-A | The Known correspondent signal and day-one filtering depend on them |
| Activation links with their activation page, external sending and the Administrator link through the SSH tunnel (FR-10, FR-11); Administrator password change and reset (FR-11); password rules with Unicode normalization and an embedded common and breached list (FR-17); phone-first Account portal layouts and reflow of every surface to 320 CSS pixels (NFR-28); idle and absolute-limit warnings with activity reporting (FR-22) | MVP-A | From the UX contract, through owner decisions in the UX memlog and the UX sync review; unsized. Levers: the embedded list and the phone-first portal layouts can move to `MVP-A+` if the pace checkpoint is missed; the 320-pixel reflow stays at `MVP-A` (UX memlog decision on reflow) |
| DNS provider API (FR-4), per-domain quotas (FR-15), User Delivery history (FR-46), Administrator access to content (FR-70), local mail injection (FR-57), per-account restore (FR-63), WCAG and French for MVP-A surfaces (NFR-27, NFR-29), TOML import and export (CR-4) | MVP-A+ | Levers: product quality for the public release, not needed by the author at Cutover |
| JMAP Sieve, Contacts, masked email and WebSocket push (FR-78); dark mode, folder management and first-contact banner (FR-79, FR-85) | MVP-B | Table stakes of a Gmail-like webmail per the Gmail research |

These items of the brief's MVP-A list are placed in the public-release gate, still before MVP-B: Masked aliases (FR-14), passkeys (FR-18), ARC sealing (FR-16), the received-reports Mailbox (FR-28), outbound DMARC and TLS-RPT reports (FR-44), autoconfiguration and iOS profiles (FR-56), the `.rpm` package and repositories (FR-86), and the rule editor (FR-29). The author's Cutover needs none of them.

The author confirmed this section and the gate split on 2026-12-06. The UX-derived row was added after that confirmation, from owner decisions taken in the UX workflow; it awaits the same confirmation and is re-estimated with the other additions (§12).

## 11. Success Metrics

### 11.1 Primary

- **SM-1: Cutover.** All the author's mail (two personal Mailbox accounts plus the Sending identities) runs on Tabellarius, read on the phone through the Gmail app over IMAP, and Modoboa stays stopped for four weeks without a rollback (FR-76). Validates the MVP-A Cutover gate (§10.1).
- **SM-2: Recoverability.** Before Cutover, a restore from an off-host backup onto a fresh host with the Recovery bundle is verified, and the consistency check passes. Validates FR-3, FR-63, FR-65.
- **SM-3: Spam before Cutover.** Of the author's own wanted mail, judged offline as the server would without what it learns, none goes to Junk or is refused, and the server starts without refusing any mail for its score. How much spam is caught is measured after Cutover on real mail (SM-4). Where a server has enough traffic, Shadow mode measures it before: over at least two weeks and a labeled sample of at least 300 messages including at least 50 spam, at most one missed spam message per week and no Known correspondent mail classified as spam. It is optional since 2026-12-27: the author's traffic has too little spam for it. Validates FR-30, FR-35. `[ASSUMPTION: 300 and 50]`
- **SM-4: Spam after Cutover.** Over four consecutive weeks, at most one spam message per week reaches the author's Inbox, counted from Junk moves, and no mail from a Known correspondent is classified as spam, counted from Junk moves out of Junk, a weekly review of Junk and the rejection log. Validates FR-27, FR-30 to FR-34.
- **SM-5: Deliverability.** Every message a Sending identity sends has a Delivery record with the receiving server's decoded answer. Test messages from each Sending identity, and mail forwarded to Gmail and Outlook.com addresses, pass SPF, DKIM and DMARC there (forwards: SPF through SRS, original DKIM intact) and reach the inbox. When placement fails while authentication passes, the cause is recorded as IP reputation, an Operator matter, and does not fail the software. Validates FR-16, FR-40, FR-41, FR-47 to FR-52.
- **SM-6: Webmail adoption.** After MVP-B, the author uses the Webmail as their only desktop mail client and does not open Thunderbird for four consecutive weeks. Validates FR-45, FR-78 to FR-85.
- **SM-7: Security gate.** NFR-16 holds, every parser in NFR-17's scope for the gate is fuzzed in CI, and no high-severity finding is open at Cutover. Validates NFR-16, NFR-17.
- **SM-8: Resources.** NFR-1 to NFR-4 hold in CI and on the author's server. Validates NFR-1 to NFR-4.
- **SM-9: Licensing.** No feature, at any release, requires a license key or a separate edition. Validates NFR-31.

### 11.2 Secondary

- **SM-10: Phishing.** On a maintained corpus of rewritten phishing, lookalike-domain and display-name-impersonation messages, the filter files a target share to Junk or flags it. `[ASSUMPTION: target share set after the first corpus run]` Validates FR-30.
- **SM-11: Phone (P2).** Adding the account in the Gmail app on Android with only an address and a password (an App password once 2FA is on) syncs mail, calendars and contacts. If the IP review closes EAS, the DAVx5 path sets up mail, calendars and contacts on Android in at most 10 steps from a link in the Account portal. `[ASSUMPTION: 10 steps]` Validates FR-91.
- **SM-12: Organization (P4).** An organization of a few dozen Mailbox accounts can run Tabellarius as its main mail server with the P4 features, verified on a test deployment. External adoption is welcome, not a target. Validates FR-94, NFR-10.

### 11.3 Counter-metrics (do not optimize)

- **SM-C1: Junk volume.** Do not lower missed spam by filing more mail to Junk or refusing more at SMTP time; Known correspondent false positives stay at zero. Counterbalances SM-3, SM-4.
- **SM-C2: Hidden Junk.** Do not make Junk moves harder to perform or to count (for example by discouraging the Junk Mailbox in clients); the metric depends on them. Counterbalances SM-4.
- **SM-C3: Memory at any cost.** Do not meet NFR-1 by dropping caches until NFR-6 latency breaks or by disabling filtering layers. Counterbalances SM-8.
- **SM-C4: Delivery at any cost.** Do not raise inbox placement by weakening policy (relaxed DMARC, plaintext fallback, disabled DANE). Counterbalances SM-5.

## 12. Risks

The brief's risks stand (ActiveSync patents and client churn, upstream relicensing, IMAP foundation and client interop, hosting and deliverability, blocklist terms, attack surface, data loss, scope and pace). Requirements-level consequences:

- **Pace checkpoints.** The plan uses the brief addendum's Lorica-calibrated estimate, which sized the brief's MVP-A list; the additions of §10.3 are not sized and are re-estimated in the architecture workflow. First checkpoint, after eight weeks of active work: inbound SMTP stores mail durably (NFR-11, NFR-12) and Thunderbird reads it over IMAP. If not, the §10.2 pace lever applies. Second checkpoint, after sixteen weeks of active work: the filter judges the author's own mail (SM-3) and a dry-run import completes. If not, the remaining Cutover gate is re-planned with the author, and every Cutover-gate requirement without a data-loss, security or reputation role (§10.3 gives those roles) is reviewed for a move to `MVP-A+`. `[ASSUMPTION: sixteen weeks]`
- **Phone training signal.** If the Gmail app's "Report spam" on an IMAP account does not move the message to the server's Junk Mailbox, phone Users cannot train the filter from the phone and SM-4 depends on Junk moves made elsewhere (§13 Q2).
- **Encryption of metadata.** If per-account encryption of metadata and the search index cannot meet the resource targets, FR-60 escalates to the author for a decision instead of falling back silently.
- **IP reputation.** A fresh VPS address can be distrusted by large receivers for weeks whatever the software does; FR-39 warm-up limits and SM-5's split between authentication and placement keep that from blocking Cutover.

## 13. Open Questions

1. **Modoboa hash schemes.** Settled by the owner on 2026-12-23: the author's Cutover does not import password hashes, each User gets an Activation link (FR-10, FR-72). The verifiers move to `MVP-A+` (story 15.26), which takes the list of schemes from the source of the Modoboa versions it supports.
2. **Gmail app Junk behavior.** Does "Report spam" in the Gmail app on an IMAP account move the message to the server's Junk Mailbox? To verify on a device during MVP-A interop testing (FR-31, SM-4).
3. **Gmail app autoconfiguration.** Does the Gmail app read Mozilla autoconfig, SRV records or Autodiscover for personal accounts? To verify on a device (FR-56).
4. **Gmail app All Mail.** Settled on 2026-12-23: no virtual `\All` Mailbox ships. The client week that was to inform it is withdrawn by the owner, and a client that lacks the Mailbox still sees every message in its folders. A public-release client run that shows a need reopens it (FR-55).
5. **Client junk keywords.** Which clients set `$Junk` or `$NotJunk` without a human action (Thunderbird's adaptive filter is the usual suspect)? Decides whether keyword-only changes train (FR-31).
6. **Modoboa extras.** Do Modoboa forwards, auto-replies and per-user Rspamd settings need importing? The sources do not mention them (FR-72, FR-73).
7. **ActiveSync IP review.** Outcome of the MS-AS* IP review and patent expiry check, before P2 commits (FR-91).
8. **Gmail app and EAS 16.1.** Does the Gmail app speak EAS 16.1, and how does its consumer EAS flow handle a non-Microsoft server? (FR-91).
9. **CRA classification.** Treatment of donations and third-party support, and whether a mail server falls under the CRA's important-product annex; re-checked before any funding offer (§8).
10. **Gmailify win-back.** Do custom-domain users leaving Gmailify need a way to bring their mail over (a generic IMAP import, FR-97), and in which phase?
11. **Password list source.** Answered (owner, 2026-12-06): Have I Been Pwned Pwned Passwords, its 1,000,000 most prevalent hashes vendored as sorted 64-bit SHA-1 prefixes with no plaintext breach data, plus a context-specific words check (FR-17, NFR-31).

## 14. Assumptions Index

- §2.3 - user journeys reconstructed by the PM from the brief, not narrated by the author.
- FR-2 - failed Preflight blocks setup unless explicitly overridden.
- FR-4 - DMARC ramp offered after 4 weeks at `p=none`, MTA-STS `enforce` after 2 weeks in `testing`.
- FR-6 - certificate expiry warning 14 days ahead.
- FR-10 - Activation link valid 72 hours.
- FR-11 - a single administrator role in MVP-A.
- FR-13 - plus-address separator fixed to `+`.
- FR-22 - session timeouts: Administrator 15 minutes idle and 8 hours absolute; User 7 days idle and 30 days absolute; warnings 2 minutes before the Administrator idle and absolute limits; console activity reported at most once a minute.
- FR-24 - maximum message size 50 MB by default.
- FR-29 - Sieve extension list, checked against the author's scripts.
- FR-31 - 200 spam and 200 non-spam examples before per-account statistics stand alone; 2 accounts must agree to change server-wide reputation.
- FR-35 - Shadow mode sample up to 5,000 messages.
- FR-39 - limits in recipients: Mailbox account 30 per minute, 300 per hour, 1,000 per day, 100 per message; server ceiling 2,000 per hour; 500 per day during the first 14 days; suspension after 5 messages at the reject threshold or 50 refused submissions within an hour.
- FR-41 - post-quantum fallback remembered 7 days per destination.
- FR-48 - Sending identity limits in recipients: 50 per minute, 300 per hour, 1,000 per day, 50 per message.
- FR-50 - Suppression list entries made by a bounce expire after 180 days.
- FR-51 - Delivery history retention configurable up to 90 days.
- FR-53 - new mail visible in the Gmail app within 1 minute.
- FR-56 - iOS profile download link valid 10 minutes.
- FR-58 - recurrence expansion capped at 1,000 instances and 10 years.
- FR-61 - 7-day grace period before account destruction.
- FR-63 - backup target is a directory; off-host copies are the Operator's tooling.
- FR-64 - free-space reserve 10 percent or 2 GB; warnings at 20 and 15 percent.
- FR-67 - signed URLs expire after 10 minutes.
- FR-86 - supported distributions: Debian 12 and 13, Ubuntu 24.04 LTS, RHEL-compatible 9 and 10, x86_64.
- FR-87 - upgrade interruption under 5 seconds.
- FR-90 - queue backlog alert at 100 messages older than 1 hour.
- NFR-3 - idle CPU under 2 percent of one core; importer limited to one core; 1-second responsiveness during bursts.
- NFR-4 - 10 messages per second on 2 cores, 75 KB median message.
- NFR-5 - 500 Mailbox accounts, 20 GB per account and 1,000 sessions as a design target.
- NFR-6 - 200 ms IMAP full-text SEARCH; 500 ms cold-query latency.
- NFR-7 - startup within 3 seconds.
- NFR-8 - binary under 80 MB.
- NFR-9 - connection and session limits.
- NFR-10 - phase 4 scale of 500 accounts, 2,000 sessions, 20 GB largest account, 20 messages per second, 1.5 GB memory.
- NFR-25 - hash-chained audit log, as in Lorica.
- NFR-28 - browser support and the 360-pixel phone design width of the Account portal and the Webmail.
- NFR-29 - English and French interfaces.
- NFR-30 - aarch64 after MVP-B.
- NFR-33 - vulnerability handling deadlines.
- SM-3 - labeled sample of 300 messages with 50 spam.
- SM-10 - phishing target share set after the first corpus run.
- SM-11 - DAVx5 fallback in at most 10 steps.
- §9 - POP3 reconsidered only on demand.
- §12 - second pace checkpoint at sixteen weeks.
