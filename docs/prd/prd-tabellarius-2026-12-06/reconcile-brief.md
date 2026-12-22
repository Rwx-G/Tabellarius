---
title: "PRD Reconciliation against the Brief: Tabellarius"
created: 2026-12-06
author: Romain G.
---

# PRD Reconciliation against the Brief

Target: `prd.md` and `addendum.md` in this folder.
Inputs: `docs/briefs/brief-tabellarius-2026-12-06/brief.md`, its `addendum.md` and `.memlog.md` (later memlog lines override earlier ones). The brief is the authority on scope, phases and success criteria.

Items the PRD covers adequately are not listed. 19 gaps found: 4 high, 7 medium, 8 low. No PRD addition contradicts an alternative the brief or memlog explicitly rejected (section C).

## A. Dropped, contradicted, weakened or re-phased

### G-1 (high) Encryption at rest weakened by the FR-54 fallback, threat model not stated

- **Input:** brief Solution and Scope ("stored mail encrypted per account"; "protects stolen disks, backups and deleted accounts; it does not protect mail from the server's own operator"); brief addendum Security baseline ("Per-account envelope encryption of stored mail and secrets ... crypto-shredding on account deletion. Threat model: ... not a compromised host or the operator").
- **PRD:** FR-54 encrypts bodies, attachments and secrets, but lets mail metadata and the search index stay unencrypted, replaced by a full-disk encryption check, if the spike finds per-account encryption impractical. A full-text index holds body text, so the fallback leaves message content readable on a stolen disk or in a deleted account's leftovers, which the brief's threat model says are protected. §12 admits it "protects less". The threat model's negative side (no protection against the operator or a compromised host) is not stated anywhere; §4.10 only says the server can read mail, and FR-62's audit-logged access may read as a protection the brief disclaims.
- **Fix:** make per-account encryption of metadata and the index the requirement and the full-disk check an escalation to the author, not a silent fallback (or record the fallback as an owner decision). Add to §4.10 a one-line threat model copied from the brief: protects stolen disks, leaked backups and deleted accounts; does not protect against the operator or a compromised host. State in FR-62 that the audit is a procedural control, not a cryptographic one.

### G-2 (high) Replication-ready storage missing from MVP-A

- **Input:** brief Scope MVP-A ("Single node, with storage designed so replication remains possible"); memlog line 26; brief addendum Architecture direction (deterministic operation log written in the same transaction as the basis for replication and spam learning); Rejected alternatives (HA in the MVP rejected because storage stays replication-ready).
- **PRD:** absent from MVP-A. Only FR-87 (`MAT`) mentions an "encrypted operation log". No MVP-A FR or NFR obliges the MVP-A store to keep replication possible, so nothing stops an architecture that forecloses it.
- **Fix:** add an MVP-A NFR (Reliability): every committed change is recorded as a deterministic, ordered operation in the same transaction, sufficient to rebuild a standby; verified by replaying the log onto an empty store and comparing. Reference it from FR-87.

### G-3 (high) Security, Resources and Licensing demoted to secondary success metrics

- **Input:** brief Success Criteria lists Security, Resources and Licensing at the same level as Cutover and Spam; brief Executive Summary ("The guiding principle is control ... nothing sits behind a commercial edition"); project principle "Memory and CPU budgets are part of the success criteria, not an afterthought"; brief Resources ("The CPU budget is set in the PRD").
- **PRD:** §11 moves SM-7 (security gate), SM-8 (resources) and SM-11 (licensing) to "Secondary". SM-8 text checks only NFR-1 and NFR-2 while claiming to validate NFR-1 to NFR-4; the CPU budget (NFR-3) is an unmeasured assumption, with no peak CPU budget for imports or bursts.
- **Fix:** make SM-7, SM-8 and SM-11 primary (cutover gates for SM-7 and SM-8, a standing gate for SM-11). Rewrite SM-8 to name NFR-3 and NFR-4 explicitly, and add a peak CPU budget alongside NFR-2's peak memory.

### G-4 (high) Phase 4 supported scale not set

- **Input:** brief Risks, "Open for the PRD: the supported scale for MVP-A and phase 4 (accounts, mailbox size, inbound rate)"; brief Who This Serves ("Small and mid-sized organizations").
- **PRD:** MVP-A scale is set as an assumption (NFR-4, NFR-5). Phase 4 scale is absent; SM-10 says only "a few dozen Mailbox accounts", which does not cover "mid-sized". NFR-5 also claims 500 accounts while every resource budget is measured at 50.
- **Fix:** add a P4 scale NFR (accounts, largest mailbox, inbound rate, memory at that scale) and reconcile with "mid-sized" or narrow the brief's wording with the author. Either attach a memory budget to the 500-account claim in NFR-5 or lower it to the tested load.

### G-5 (medium) Part of mute pulled into MVP-A

- **Input:** brief Scope ("Explicitly out of the MVP: ... labels and the rest of the Gmail feature set"); brief addendum Gmail table ("Subscription management, mute, nudges, saved searches | 3").
- **PRD:** FR-27 (Muted conversations) is tagged `MVP-A`: the delivery rule ships before cutover, the control in P3.
- **Fix:** retag FR-27 as P3 (merge into FR-85), or keep it and record it as an owner decision with its reason. In MVP-A, honoring `$muted` from other clients is not needed for cutover.

### G-6 (medium) MVP-A and MVP-B scope added beyond the brief, unmarked, against the pace risk

- **Input:** brief Risks "Scope and pace" (one developer; checkpoint at eight weeks for foundations and store; scope moves out of MVP-A if missed); brief Scope MVP-A and MVP-B lists.
- **PRD:** requirements not in the brief are tagged MVP-A without being flagged as additions: DNS record creation through provider APIs (FR-4), per-domain quotas (FR-13), user-side Delivery history (FR-40, FR-63), account export (FR-59), Administrator access to mail content (FR-62), spam bootstrap from import (FR-66), webhook notifications (FR-82), versioned TOML configuration import and export (FR-60, CR-4). WCAG 2.2 AA and two interface languages (NFR-22, NFR-24) apply to the MVP-A Admin console and Account portal, but §10.1 assigns them to MVP-B, which leaves their MVP-A status ambiguous. In MVP-B, dark mode (FR-77) and JMAP Sieve, Contacts, masked-email and WebSocket (FR-69) go beyond the brief's MVP-B list.
- **Fix:** add a short "Added by the PRD" list in §10 naming these, each marked keep, defer or drop-first-at-checkpoint, and have the author confirm it. Resolve whether NFR-22 to NFR-24 bind the MVP-A surfaces.

### G-7 (medium) Phase 2 scope widened beyond "the phone"

- **Input:** brief Vision ("Phase 2, the phone: Exchange ActiveSync 14.1 and 16.1 ... plus ManageSieve"); Glossary release tag `P2` (phone).
- **PRD:** P2 also carries identity webhooks and an HTTP send API (FR-47), attachment content indexing (FR-56) and a POP3 reconsideration (§9). None is in the brief.
- **Fix:** move FR-47 and attachment indexing to an untagged "later" bucket, or record them as owner-approved P2 additions. Keep P2 focused on EAS, its fallback and ManageSieve.

### G-8 (medium) ActiveSync risk consequences dropped

- **Input:** brief Risks ("The Gmail app's EAS support breaks often, and its support for EAS 16.1 is unverified. Phase 2 needs a regression suite run against each Gmail release"; fallback to polished DAVx5 and configuration-profile onboarding); brief addendum EAS research.
- **PRD:** FR-83 keeps the IP gate and the fallback, but the regression suite against each Gmail app release is absent (CR-2 checks per Tabellarius release only). The EAS 16.1 question is missing from §13. SM-9 has no criterion for the fallback branch.
- **Fix:** add to FR-83 an acceptance criterion for a regression suite run against each new Gmail app release. Add the open question "Does the Gmail app speak EAS 16.1?" to §13. Add a fallback criterion to SM-9 (for example, mail, calendars and contacts set up on Android through the documented DAVx5 path in under N steps).

### G-9 (medium) Gmailify users dropped as a segment

- **Input:** brief Who This Serves ("Custom-domain users leaving Gmailify belong here too, but they will have moved once before MVP-B ships, so the product has to win them back"); brief Problem (Gmailify and POP fetch end in January 2027); memlog line 42.
- **PRD:** absent. §2 has no Gmailify segment, no job to be done, no journey; the word does not appear.
- **Fix:** add the segment to §2.1 with its job (keep a Gmail-grade experience on a custom domain without forwarding everything to Google) and state what MVP-B offers them. If winning them back implies an onboarding path (for example, importing from a Gmail account or a forwarding setup), record it as an open question rather than silently omitting it.

### G-10 (medium) Later-phase security roadmap dropped

- **Input:** brief addendum Security baseline, "Phases 2 to 4: REQUIRETLS, EAS device controls, `cargo-vet`, reproducible builds, external audit and OSS-Fuzz, OAuth and SSO, opt-in OpenPGP and S/MIME with post-quantum keys (RFC 9980), audit-log export", plus the watch list (DKIM2 with ML-DSA, ARC moving to Historic, post-quantum certificates, ML-DSA in rustls, CRA implementing acts, NIS2 in France).
- **PRD:** EAS device revocation (FR-83), SSO (FR-86), OpenPGP and S/MIME (§9) and SIEM export (PRD addendum) remain. REQUIRETLS, `cargo-vet`, reproducible builds, external audit, OSS-Fuzz, OAuth and the watch list are absent.
- **Fix:** add a "Later-phase security" entry to §4.15 with these items and their phases, and copy the watch list into the PRD addendum.

### G-11 (medium) "After phase 3, optional" Gmail items dropped

- **Input:** brief addendum Gmail table ("Webmail calendar (once JMAP Calendars becomes an RFC), offline mode, delegation, S/MIME and OpenPGP, local AI summaries and replies | After phase 3, optional"); memlog line 35 (owner wants every listed Gmail feature eventually; all go in vision).
- **PRD:** only OpenPGP and S/MIME (§9) and the webmail calendar (PRD addendum conflict table) survive. Offline mode, delegation and local AI summaries and replies are absent.
- **Fix:** add a post-P3 optional line to §4.15 listing all five items, with local AI summaries bound by the same constraints as FR-34 (local, isolated, off by default).

## B. Qualitative intent and principles

### G-12 (low) Server-wide spam baseline opt-in for organizations conflicts with "no tuning"

- **Input:** brief Solution ("No tuning is required to get a clean inbox"); What Makes This Different ("Good defaults over configurability"); brief addendum Antispam notes (Junk moves train "the per-mailbox model").
- **PRD:** FR-29 assumes the server-wide baseline is on for single-owner installs and opt-in on multi-user installs, so a new account in an organization starts with no statistics unless an Administrator changes a setting. The glossary also calls Junk moves "the only training signal" while FR-66 trains from import.
- **Fix:** pick a default that holds the no-tuning promise for organizations (for example, a baseline built only from server-wide, non-personal signals, on by default) and record the privacy trade-off. Align the glossary with FR-66.

### G-13 (low) Forwarding acceptance names Gmail only

- **Input:** brief Solution ("forwarding that Gmail and Outlook accept").
- **PRD:** FR-14's acceptance criterion names Gmail only; SM-5 includes Outlook.com for identity tests, not for forwards.
- **Fix:** extend FR-14 and SM-5 to forwards that reach Outlook.com.

### G-14 (low) IMAP-side protocol strictness omitted

- **Input:** brief addendum Security baseline ("SMTP and IMAP: ... input buffer cleared at STARTTLS, no PREAUTH").
- **PRD:** FR-22 covers SMTP only. FR-48 mentions neither STARTTLS buffer discard on port 143 nor the ban on PREAUTH; NFR-15 covers this only implicitly.
- **Fix:** add both as acceptance criteria to FR-48.

### G-15 (low) Content origin options and webmail hardening details dropped

- **Input:** brief addendum Security baseline ("CSS allowlist ... cookieless content origin with signed URLs") and owner decision (subdomain by default, separate registrable domain "stays a documented option"); memlog line 65.
- **PRD:** FR-75 omits the CSS allowlist and signed URLs. The separate registrable domain option is absent; the glossary says only "by default a subdomain".
- **Fix:** add the CSS allowlist and signed URLs to FR-75, and a criterion that the Content origin can be set to a separate registrable domain, documented.

### G-16 (low) Pace checkpoint restated inconsistently; draft marker left in

- **Input:** brief Risks and addendum Delivery estimate (if missed: "the plan is redone against the architecture estimate, or CalDAV, CardDAV and the mailing-list identity type move out of MVP-A"); memlog lines 62 and 63.
- **PRD:** §12 matches. §10.2 says CalDAV and CardDAV "move after Cutover if the pace checkpoint is missed", dropping the replan alternative and List identities, and still carries a `[NOTE FOR PM]` marker.
- **Fix:** reword §10.2 to quote §12 and remove the marker.

### G-17 (low) "Good defaults over configurability" reduced to "defaults work"

- **Input:** brief What Makes This Different ("Good defaults over configurability ... The bar is that a correct installation is the easy one"); project principle of the same name.
- **PRD:** §4.1 keeps "a correct installation is the easy one" and §8 keeps defaults working at install time, but the "over configurability" half, a bias against adding settings, is gone. Several FRs add user or operator knobs (FR-21, FR-29, FR-39, FR-44).
- **Fix:** add to §8 a guardrail that a new setting needs a stated reason a single default cannot serve, and that every setting has a safe default needing no action.

### G-18 (low) Positioning and horizon dropped from the Vision

- **Input:** brief What Makes This Different ("There is no technical moat. The advantage is the licensing stance and the quality of execution"); brief Vision ("In two to three years, Tabellarius is a credible main mail server for a small company, on hardware Exchange would not boot on, with every feature in the open").
- **PRD:** §1 keeps the small-company ambition but drops the explicit no-moat stance (which makes execution quality and release discipline the product) and the two-to-three-year horizon with its hardware contrast.
- **Fix:** add both sentences to §1.

### G-19 (low) Owner's phone pain has no quality bar in MVP-A

- **Input:** memlog line 17 (the Gmail app connected to the current server "was chaotic"); brief Success Criteria (mail read on the phone through the Gmail app over IMAP at cutover).
- **PRD:** CR-2 checks that the Gmail app connects over IMAP, and UJ-3 shows the happy path, but nothing defines what "not chaotic" means for MVP-A, the phone experience the author lives with until P2.
- **Fix:** add to CR-2 or UJ-3 concrete acceptance for the Gmail app over IMAP: special-use Mailboxes (Sent, Junk, Trash, Drafts) map correctly, sent mail is not duplicated, folder list stays stable, new mail shows within a stated delay.

## C. Additions the inputs explicitly rejected

None found. Checked against every rejected alternative (brief addendum) and every memlog decision:

- Installable web app (FR-85, P3) and phone-browser usability (NFR-23) do not make a progressive web app the main phone experience, which the author rejected in favor of ActiveSync. They stay compatible as long as no requirement presents them as the phone path.
- Opt-in OpenPGP and S/MIME (§9) is consistent with the rejection of per-user public-key encryption as the default.
- CalDAV and CardDAV stay in MVP-A as the author decided; the conditional move in §10.2 is covered by G-16.
- Shadow mode classifies without delivering, as decided; the spam metric counts Junk moves only, as decided.
