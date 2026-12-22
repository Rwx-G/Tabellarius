---
title: "Product Brief: Tabellarius"
status: final
created: 2026-12-06
updated: 2026-12-06
author: Romain G.
---

# Product Brief: Tabellarius

## Executive Summary

Tabellarius is a mail server and webmail written in Rust and shipped as a single binary. It does what usually takes five daemons (an MTA, an IMAP server, a spam filter, a CalDAV/CardDAV server and a PHP or Python webmail). It is built so that one person can run their own mail properly, and so that a company can adopt it as its main mail server instead of Exchange or a hosted provider.

It starts as a replacement for the author's Modoboa installation and grows into a public product held to the quality bar of Lorica, the author's Rust reverse proxy.

The guiding principle is control. Every feature lives in the public repository under Apache-2.0. Nothing sits behind a commercial edition, a license key or a contributor agreement that would allow later relicensing. The closest Rust alternative keeps key operator features behind a paid edition and has moved several of its libraries to AGPL. Tabellarius exists partly to prove that a complete mail server does not need a paywall.

The delivery ladder: MVP-A replaces Modoboa, MVP-B adds the webmail, phase 2 brings native phone sync, phase 3 the Gmail experience, phase 4 the features an organization needs.

## The Problem

Self-hosting mail today means choosing between two bad options.

- **Assemble a stack.** Modoboa, Mailcow and similar tools glue Postfix, Dovecot, Rspamd, Radicale and a webmail together. They work, but each piece has its own configuration, upgrade cycle and failure mode, and a good result depends on tuning them. In the author's Modoboa installation, image-based spam with no unsubscribe link reaches the inbox daily, and moving it to Junk teaches the system nothing.
- **Adopt an open-core server.** Stalwart is modern and complete at the protocol level, but its Community edition is AGPL-3.0, and multi-tenancy, mail undelete, delivery history and its AI spam classifier are paid features. It ships no webmail of its own, and in October 2026 it moved several formerly permissive libraries (SMTP protocol parsing, calendar and contact parsing, DMARC and TLS-RPT reporting) to AGPL.

The client side is no better. Thunderbird is the fallback on desktop. On the phone, the Gmail app adds a self-hosted account as plain IMAP: mail only, with calendar and contacts left to a separate sync app.

Google is also closing a bridge. From January 2027, Gmail stops fetching mail from other accounts and ends Gmailify, which applied Gmail's spam filter, categories and search to a linked outside account. What remains is forwarding everything to Google, which gives up the privacy and control a custom domain was meant to keep.

Companies face the same choice at a larger scale, plus either the RAM and licensing cost of Exchange or a dependency on Microsoft 365 or Google Workspace.

## Who This Serves

- **The self-hoster** with a few real mailboxes and several automated senders, who wants their mail to work without babysitting five services. The author is the first user. Custom-domain users leaving Gmailify belong here too, but they will have moved once before MVP-B ships, so the product has to win them back.
- **Small and mid-sized organizations** that want to leave Exchange, Microsoft 365 or Google Workspace and run their own mail on modest hardware, using webmail, phones and standard desktop clients. Outlook desktop reaches the mail over IMAP but gets no shared calendars or delegation; organizations that require Outlook desktop with full Exchange semantics are not the target.

## The Solution

One binary that receives, filters, stores, serves and sends mail, with a modern webmail and an admin console built in.

- **Spam handled out of the box.** Layered filtering is on by default and learns when a message is moved to or from Junk, in any client. No tuning is required to get a clean inbox.
- **Addresses under control.** Masked aliases (one random, revocable address per website), plus-addressing, aliases, catch-all and multi-domain, with forwarding that Gmail and Outlook accept.
- **Sending identities.** Automated senders (a monitoring system, a code forge, a password reset flow) get a credential without a mailbox, a rate limit, a per-message delivery history, and their bounces attributed back to them. "Why did that reset email never arrive?" gets an answer.
- **A webmail designed after Gmail**, served over JMAP, starting with conversation threads, search with operators, undo send and scheduled send.
- **Standard clients keep working** over IMAP, SMTP submission, CalDAV and CardDAV, configured automatically where the client supports discovery and through a configuration profile on iOS, with one app password per client.
- **Secure by default.** Two-factor authentication, post-quantum hybrid TLS, hostile mail rendered in an isolated origin, and stored mail encrypted per account. The encryption protects stolen disks, backups and deleted accounts; it does not protect mail from the server's own operator.
- **Migration from Modoboa** is a product feature: domains, mailboxes, aliases, password hashes, DKIM keys, Sieve scripts, calendars and contacts, and stored mail with its IMAP UIDs, so clients do not resynchronize from scratch.

## What Makes This Different

- **Everything free, permanently.** Apache-2.0, no open core, no CLA (contributions under DCO). This is a stated commitment, verifiable in the repository, not a pricing decision that can change.
- **Truly one binary.** Embedded storage, no external database or cache to install. The Go server mox shares this property but has a basic webmail and no ActiveSync; Stalwart is in Rust but needs a third-party webmail and keeps some features behind a paid edition.
- **Good defaults over configurability.** The spam filter, TLS, ACME certificates and DNS checks work at install time. The bar is that a correct installation is the easy one.
- **Lorica's track record.** The packaging, signing, security review and release discipline already exist for Lorica and carry over.

There is no technical moat. The advantage is the licensing stance and the quality of execution.

## Scope

The MVP is delivered in two steps. The webmail is the largest single piece and is not needed to shut Modoboa down, so the cutover comes first.

**MVP-A, cutover (replaces the author's Modoboa):**

- SMTP inbound and outbound with DKIM signing, SPF, DMARC (RFC 9989), MTA-STS, DANE, SRS and ARC
- DMARC and TLS-RPT aggregate reports sent to other domains; reports received are kept in a dedicated mailbox until the phase 4 dashboard
- IMAP, SMTP submission, full-text search
- Storage encrypted per account, able to hold one message in several mailboxes so that labels need no migration later
- Encrypted backup and restore, with a recovery bundle for the master key
- Multi-domain, aliases, plus-addressing, catch-all, quotas
- Layered antispam with learning from Junk moves, and a shadow mode that classifies a copy of live traffic before cutover; masked aliases
- Sieve filtering (in-house interpreter)
- Sending identities with delivery history, including a mailing-list type with one-click unsubscribe headers and a suppression list
- CalDAV and CardDAV
- Authentication: TOTP, passkeys, app passwords, one rate limiter across protocols; administrator accounts separate from mailboxes, with two-factor mandatory
- ACME certificates, post-quantum hybrid TLS, DNS checks, client autoconfiguration and iOS configuration profiles
- Installer preflight: outbound port 25, forward-confirmed reverse DNS and blocklist status of the host
- Admin console (delivery history, identities, domains) and a self-service account portal (app passwords, two-factor, masked aliases, vacation responder, simple filters)
- Modoboa import
- Single node, with storage designed so replication remains possible
- Signed `.deb` and `.rpm` with an SBOM, Linux only

**MVP-B, webmail:** JMAP server and webmail with conversation threads, search with operators, undo send, scheduled send, core keyboard shortcuts and a server-side one-click unsubscribe, plus the basics any webmail has: signatures, send-as, vacation responder, address autocomplete, remote images blocked by default and loaded through an image proxy on request.

**Explicitly out of the MVP:** Exchange ActiveSync, ManageSieve, high availability, the local AI spam model, a DMARC and TLS-RPT report dashboard, labels and the rest of the Gmail feature set, multi-tenancy, SSO.

**Out of scope entirely:** Outlook desktop protocols (EWS, MAPI), chat, video, file sharing beyond what JMAP and WebDAV give for free, cloud AI of any kind, Windows.

## Success Criteria

- **Cutover (MVP-A):** the author's Modoboa is shut down and all mail (two personal mailboxes plus the sending identities) runs on Tabellarius, read on the phone through the Gmail app over IMAP. Before cutover, a restore from backup onto a fresh host is verified.
- **Webmail (MVP-B):** the author uses the webmail as their only desktop mail client and no longer opens Thunderbird.
- **Spam:** the aspiration is zero. Before cutover, shadow mode on the author's live traffic misses at most one spam a week on a hand-labeled sample. After cutover, at most one spam message per week reaches the inbox over four consecutive weeks, counted from Inbox-to-Junk moves; spam deleted from the inbox is not counted, so the measure relies on moving spam to Junk, which also trains the filter. No mail from a known correspondent (an address the mailbox has written to or holds in its contacts) is classified as spam, counted from Junk-to-Inbox moves and a weekly look at Junk.
- **Sending identities and deliverability:** every message an identity sends has a delivery record with the remote server's decoded answer. Test messages from each identity, and mail forwarded to a Gmail address, reach the inbox at Gmail and Outlook.com with SPF, DKIM and DMARC passing.
- **Security:** every parser is fuzzed in CI, and no high-severity finding is open at cutover.
- **Resources:** under 256 MB of RAM for 50 accounts with 150 open IDLE or push sessions and the local AI spam model off; under 1 GB at peak while importing the largest mailbox or absorbing a burst of inbound mail; comfortable on a 2 GB VPS. The CPU budget is set in the PRD.
- **Organization (phase 4):** an organization of a few dozen mailboxes can run Tabellarius as its main mail server with the phase 4 features, verified on a test deployment. External adoption is welcome, not a target.
- **Phone (phase 2):** adding the account in the Gmail app on Android with only an address and a password (an app password once two-factor is on) syncs mail, calendar and contacts.
- **Licensing:** no feature, at any point, requires a license key or a separate edition.

## Risks and Open Questions

Evidence for each risk is in the addendum.

- **Exchange ActiveSync patents and client churn.** Microsoft has historically licensed EAS patents separately; the MS-AS* IP notices, and whether the 2009-era patents have expired, must be checked before phase 2 commits to EAS. The Gmail app's EAS support breaks often, and its support for EAS 16.1 is unverified. Phase 2 needs a regression suite run against each Gmail release. If the IP check fails, phase 2 becomes polished DAVx5 and configuration-profile onboarding instead.
- **Upstream relicensing.** Stalwart moved several permissive crates to AGPL in October 2026. Tabellarius forks the last permissive versions and pins the remaining Stalwart crates, ready to fork them too.
- **IMAP foundation and client interop.** The upstream IMAP codec Tabellarius builds on is in alpha with one maintainer, and Thunderbird, iOS Mail and Android clients each read IMAP differently. Tabellarius contributes upstream, forks if review stalls, and treats interop testing as ongoing work.
- **Hosting and deliverability.** Outbound port 25, a forward-confirmed reverse DNS and a clean IP are preconditions for cutover, and the installer checks them. Beyond that, acceptance by Gmail and Outlook depends on the host's reputation, and both tightened their sender requirements in 2025. The product makes correct DNS and authentication easy; it cannot guarantee inbox placement.
- **Blocklist terms.** The free tiers of the main DNS blocklists exclude commercial use. Defaults enable the lists whose terms allow it, and an organization may need its own key to get the strongest layers.
- **Attack surface.** A mail server parses hostile content all day and stores sensitive personal data, and AI-assisted bug hunting now finds flaws faster. Every parser is bounded and fuzzed, to at least Lorica's standard of rigor.
- **Data loss.** One node and encrypted storage mean that losing both the master key and its recovery bundle loses the mail. Backup, restore and the recovery bundle are MVP-A features for that reason.
- **Scope and pace.** A Gmail-class webmail plus an Exchange replacement is a large build for one developer working with AI agents. The plan uses the Lorica-calibrated estimate; if the foundations and store milestones take more than eight weeks of active work, the plan is redone against the larger estimate or scope moves out of MVP-A.
- **Open for the PRD:** the supported scale for MVP-A and phase 4 (accounts, mailbox size, inbound rate); whether "Report spam" in the Gmail app moves an IMAP message to the server's Junk folder; the password hash schemes actually present in the author's Modoboa database.

## Vision

- **Phase 2, the phone:** Exchange ActiveSync 14.1 and 16.1, so the Gmail app and iOS pick up mail, calendar and contacts in one step, plus ManageSieve.
- **Phase 3, the Gmail experience:** labels and the Gmail features listed for phase 3 in the addendum.
- **Phase 4, the organization:** multi-tenancy, SSO and LDAP, shared mailboxes and calendars, mail undelete, delivery dashboard, DMARC and TLS-RPT report dashboard, optional local AI spam model running isolated on the server.
- **Maturity:** replication and high availability, following the path Lorica took to clustering.

In two to three years, Tabellarius is a credible main mail server for a small company, on hardware Exchange would not boot on, with every feature in the open.
