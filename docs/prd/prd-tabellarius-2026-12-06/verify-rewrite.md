---
title: "Verification of the PRD rewrite: Tabellarius"
created: 2026-12-06
author: Romain G.
reviewed: prd.md (FR-1 to FR-98, NFR-1 to NFR-33), addendum.md, against review-rubric.md, review-adversarial.md, reconcile-brief.md, reconcile-research.md
---

# Verification of the PRD rewrite

The four review files cite the first draft's numbering. Findings are matched by content. Status scale: CLOSED (an implementer and a tester can act on the new text), PARTIAL (what is missing is named), OPEN (not addressed), REJECTED-WITH-REASON (the PRD takes another position and says why).

## Summary

| Source | Findings | CLOSED | PARTIAL | OPEN | REJECTED |
|---|---|---|---|---|---|
| review-rubric.md (21 findings + 7 mechanical notes) | 28 | 23 | 5 | 0 | 0 |
| reconcile-brief.md (G-1 to G-19) | 19 | 15 | 4 | 0 | 0 |
| review-adversarial.md (C, H, M, L) | 56 | 50 | 6 | 0 | 0 |
| reconcile-research.md (R-01 to R-45) | 45 | 44 | 1 | 0 | 0 |
| **Total** | **148** | **132** | **16** | **0** | **0** |

Mechanical checks run on the rewrite: the 73 FRs tagged `MVP-A` match the §10.1 Cutover gate ranges exactly; the 7 `MVP-A+` FRs (FR-14, FR-28, FR-44, FR-46, FR-56, FR-57, FR-70) match the public-release gate list; all 46 inline `[ASSUMPTION]` tags carry their content and are indexed in §14, and every index entry has an inline tag; no U+2014 or U+2013 in either file; every FR, NFR, SM, UJ and §13 question reference resolves to the intended item. The first draft is not on disk, so the "dropped from the first draft" check is limited to what the four reviews quote from it.

## Findings table

### review-rubric.md

| ID | Sev | Finding | Status | New location / what is missing |
|---|---|---|---|---|
| RB-1 | high | Shadow mode labeling needs a stored sample | CLOSED | FR-35 (encrypted sample, up to 5,000, deleted at end), NFR-23, §7 Admin console row, addendum "Shadow mode" row reworded |
| RB-2 | medium | Unsized items (outbound DMARC reports) not among pace levers | CLOSED | FR-44 moved to `MVP-A+`; addendum keeps "not yet sized" |
| RB-3 | low | Immediate key destruction, no grace | CLOSED | FR-61 (7-day grace, cancel), FR-10 |
| RB-4 | medium | NFR-2 private dataset, NFR-5 untested 500-account claim | CLOSED | NFR-2 (synthetic 100,000 messages, 10 GB), NFR-5 (design target, unverified until the MVP-A+ test) |
| RB-5 | low | Adjective residue ("comfortable", "without bound") | PARTIAL | NFR-13 now 5 percent. NFR-2 still ends "leaves the host responsive on a 2 GB VPS", with no measure |
| RB-6 | high | No Cutover-critical tier in MVP-A | CLOSED | §10.1 two gates, §3 release tags, addendum "Why MVP-A has two gates" |
| RB-7 | medium | SM-3 sample size and false-positive bound | CLOSED | SM-3 (300 messages, 50 spam, zero Known correspondent FP) |
| RB-8 | low | SM "Validates" lists claim more than measured | CLOSED | SM-7, SM-8 aligned |
| RB-9 | high | "Never bounce" vs Sieve reject and failed forwarding | PARTIAL | FR-27, FR-29, FR-16 settle reject and remote refusal. Missing: outcome of a forwarded message that expires (5-day rule, FR-41) without a remote refusal; FR-43 "delete with a non-delivery report" can send to an unauthenticated external sender |
| RB-10 | medium | MVP-A FR depends on MVP-B sanitizer | CLOSED | FR-67 `MVP-A` |
| RB-11 | medium | Undefined thresholds: Preflight blocklists, SMTP-time verdicts, 200/200 | PARTIAL | FR-27 lists the verdicts, FR-31 carries 200/200. Blocklists are still unnamed (FR-2 points to FR-36, which names none), and "high-confidence blocklist listing" in FR-27 has no definition |
| RB-12 | medium | Last-membership rule loops on Trash | CLOSED | FR-54 (expunge from Trash destroys and frees quota) |
| RB-13 | low | Undefined verbs and bounds (verify, recurrence, backlog, forged bounces) | CLOSED | FR-9, FR-58, FR-90, FR-49 |
| RB-14 | medium | MVP-A widened beyond the brief without record | CLOSED | §10.3 "Added by the PRD" (completeness gaps tracked under G-6) |
| RB-15 | medium | MVP-A web surfaces lack accessibility, browser, language requirements | PARTIAL | NFR-27 and NFR-29 assigned to `MVP-A+`. NFR-28 (browsers) is assigned to no gate for the MVP-A surfaces (§10.1 lists it for the Webmail only) |
| RB-16 | low | Too few `[NOTE FOR PM]` callouts | CLOSED | FR-36, FR-60, FR-70 |
| RB-17 | medium | Undefined terms (Conversation, forwarding rule, quarantined, install type, send-as) | CLOSED | §3 Conversation, Forwarding, Install type, Send-as address; FR-1 asks Install type; "quarantined" removed |
| RB-18 | medium | §7 omits views required by MVP-A FRs | PARTIAL | §7 now lists Shadow mode, import reports, Cutover checklist, Administrator accounts; import surface stated. Missing: consistency check result (FR-65). §7 and FR-68 now defer to `MVP-A+` several views that `MVP-A` FRs require (new problem N-1) |
| RB-19 | low | Glossary case drift in UJs | CLOSED | §2.3 capitalized (§1 keeps generic lowercase, acceptable) |
| RB-20 | low | Later-phase FRs are bundles | CLOSED | §4.15 description |
| RB-21 | low | Uneven UJ structure, UJ-7 edge case | CLOSED | Entry states and release tags on all UJs; UJ-7 edge case |
| RB-M1 | mech | Six bare `[ASSUMPTION]` tags | CLOSED | None left |
| RB-M2 | mech | FR-57 index entry broader than inline | CLOSED | FR-63 inline and index match |
| RB-M3 | mech | FR-83 cites §12 for the IP review | CLOSED | FR-91 cites §13 Q7 |
| RB-M4 | mech | §0 omits `MAT` | CLOSED | §0 lists all eight tags |
| RB-M5 | mech | SM-6 omits Hold queue | CLOSED | SM-6 validates FR-45 |
| RB-M6 | mech | CR-2 Outlook mobile vs FR-83 | CLOSED | CR-2 and FR-91 both Gmail app and iOS Mail |
| RB-M7 | mech | FR-62 points to an MVP-B FR | CLOSED | FR-67 |

### reconcile-brief.md

| ID | Sev | Finding | Status | New location / what is missing |
|---|---|---|---|---|
| G-1 | high | Encryption fallback weakens the brief; threat model unstated | CLOSED | FR-60 (metadata and index required, fallback escalated to the author), §4.10 threat model, FR-70 "procedural control", §12 |
| G-2 | high | Replication-ready storage missing from MVP-A | PARTIAL | NFR-15 in the Cutover gate, FR-98 references it. Its verification rebuilds "the account" only; server-wide state (domains, identities, settings, queue, Suppression lists) is not covered by the replay test |
| G-3 | high | Security, Resources, Licensing demoted; CPU budget | PARTIAL | SM-7, SM-8, SM-9 primary; SM-8 names NFR-1 to NFR-4. The peak CPU budget covers the importer only (NFR-3); none for an inbound burst or sign-in flood, alongside NFR-2's peak memory |
| G-4 | high | Phase 4 scale unset; NFR-5 500-account claim | PARTIAL | NFR-10 (200 accounts, 1,000 sessions, 1 GB). Missing: P4 mailbox size and inbound rate; NFR-5's synthetic test has no pass criterion, and NFR-5's 500 accounts exceeds NFR-10's 200 (N-8) |
| G-5 | medium | Mute delivery rule in MVP-A | CLOSED | FR-93 (P3), addendum "Muted delivery rule" row |
| G-6 | medium | Additions beyond the brief unmarked | PARTIAL | §10.3 table with levers; NFR-27 and NFR-29 bound. Not listed: webhook notifications (FR-90), full Admin console coverage (FR-68 `MVP-A+` bullet), root 2FA reset (FR-11), postmaster and abuse routing (FR-9). No record that the author confirmed the table |
| G-7 | medium | P2 widened beyond the phone | CLOSED | FR-97 `Later`, §9 POP3, addendum rows. FR-95 re-widens P2 (N-13) |
| G-8 | medium | ActiveSync risk consequences dropped | CLOSED | FR-91 (regression suite per Gmail app release, DAVx5 kept), §13 Q8, SM-11 fallback |
| G-9 | medium | Gmailify segment dropped | CLOSED | §2.1 job, §13 Q10, FR-97 |
| G-10 | medium | Later-phase security roadmap dropped | CLOSED | FR-95, FR-94 (SIEM, OAuth), addendum "Watch list" |
| G-11 | medium | "After phase 3, optional" items dropped | CLOSED | FR-96 |
| G-12 | low | Organization baseline opt-in vs "no tuning" | CLOSED | FR-31 (on for every Install type, 2-account rule), addendum row, glossary aligned with FR-74 |
| G-13 | low | Forwarding acceptance names Gmail only | CLOSED | FR-16, SM-5 |
| G-14 | low | IMAP STARTTLS buffer and PREAUTH | CLOSED | FR-25 |
| G-15 | low | CSS allowlist, signed URLs, separate domain option | CLOSED | FR-67, §3 Content origin |
| G-16 | low | Pace lever restated inconsistently, marker left | CLOSED | §10.2 pace lever, §12 |
| G-17 | low | "Over configurability" half lost | CLOSED | §8 guardrail |
| G-18 | low | No-moat stance and horizon | CLOSED | §1 |
| G-19 | low | Gmail app over IMAP quality bar | CLOSED | FR-53 Gmail app bullet |

### review-adversarial.md

| ID | Sev | Finding | Status | New location / what is missing |
|---|---|---|---|---|
| C-1 | critical | Multi-Mailbox membership breaks IMAP deletion | CLOSED | FR-54 (`\Deleted` per membership, Trash destroys, test, imaptest divergence list). `\Recent` is not named; it falls outside the shared list, acceptable |
| C-2 | critical | No outbound abuse control | CLOSED | FR-39, FR-16 (spam not forwarded), FR-48. Semantics conflict with FR-48 (N-3) and counting by message (N-12) |
| C-3 | critical | Never bounce vs reject, forwarding, DSN, vacation | PARTIAL | FR-27, FR-29, FR-16, `NOTIFY=SUCCESS` rule. Missing: the backscatter test in the end-to-end suite; forwarded-mail expiry path; FR-43 delete-with-NDR (N-5) |
| C-4 | critical | Disk-full behavior; backups on same disk | CLOSED | FR-64, FR-63, FR-1 backup target, FR-77, NFR-11 |
| C-5 | critical | Cutover UID collision, no catch-up, no rollback | CLOSED | FR-75, FR-76, FR-66, SM-1, addendum sequence |
| H-1 | high | MVP-A too large; checkpoint cannot fire | PARTIAL | Gates split (§10.1), checkpoints defined by deliverable with a second one (§12). The Cutover gate now holds 73 FRs, more than the 70 of the whole first-draft MVP-A, and no estimate appears; the pace concern is restructured, not reduced |
| H-2 | high | No outbound queue management | CLOSED | FR-43 |
| H-3 | high | No NDR for local Users | CLOSED | FR-42 |
| H-4 | high | IPv6 and multiple addresses absent | CLOSED | FR-2, FR-4, FR-41, UJ-1 |
| H-5 | high | DNS resolver unspecified | CLOSED | FR-7, FR-36 test entries |
| H-6 | high | Rate limiting lockout, proxy collapse, App password storage | CLOSED | FR-20, FR-19, FR-8 |
| H-7 | high | Persistence controls bypassable through other channels | CLOSED | FR-21 (any channel, inactive until confirmed), FR-92 |
| H-8 | high | Known correspondent poisoning; shared reputation | CLOSED | FR-32, FR-31 (2 accounts) |
| H-9 | high | Client junk keywords corrupt training | CLOSED | Glossary Junk move, FR-31 (keyword recorded not trained, client ID), §13 Q5 |
| H-10 | high | Stolen-disk claim false without TPM; rotation vs bundle | CLOSED | FR-3, §4.10 |
| H-11 | high | Deletion immediate; whole-host restore only | CLOSED | FR-61, FR-63 `MVP-A+` per-account restore |
| H-12 | high | Upgrade rollback loses mail | CLOSED | FR-87 (background snapshot, drain, `MVP-A+` previous minor version) |
| H-13 | high | Bounce classification suppresses valid recipients | CLOSED | FR-50 |
| H-14 | high | Crash test does not test durability | CLOSED | NFR-12, FR-24 |
| H-15 | high | Memory metric undefined; warm vs cold latency | CLOSED | §5 memory definition, NFR-6, addendum spike targets |
| H-16 | high | First-run page claimable | CLOSED | FR-1 |
| H-17 | high | Server-side fetchers reach loopback admin | CLOSED | NFR-19, FR-69 |
| M-1 | medium | Notifications to accounts that cannot receive mail | PARTIAL | FR-90 notification address with local delivery, webhook. Not required: at least one channel independent of outbound SMTP (an external notification address with no webhook is allowed). See N-4 |
| M-2 | medium | postmaster and abuse not required | CLOSED | FR-9 |
| M-3 | medium | Deleted Masked alias falls to Catch-all | CLOSED | FR-12, FR-14 |
| M-4 | medium | Users can send as any Alias | CLOSED | §3 Send-as address, FR-38 (grant action missing, N-18) |
| M-5 | medium | DMARC reject vs mailing lists | CLOSED | FR-26, FR-27 rejection log (exemption is forgeable, N-6) |
| M-6 | medium | Deliverability metrics depend on a non-goal | CLOSED | SM-5, CR-2, CR-5 |
| M-7 | medium | Spam metrics and Shadow mode measure less | PARTIAL | SM-3 sample, FR-35 retention, encryption, per-layer exclusion share. The capture mechanism is not named (FR-35 says only "a copy ... from another server"; addendum step 4 says "copied from Modoboa's Postfix"), so the receiving interface cannot be built or tested from the text |
| M-8 | medium | TLS 1.2 floor on port 25 | CLOSED | NFR-18, FR-41 |
| M-9 | medium | Port 443 sharing, ACME behind proxy | CLOSED | FR-8, FR-6 |
| M-10 | medium | Certificates for legacy client host names | CLOSED | FR-6, FR-77 |
| M-11 | medium | Passkey RP ID breaks across releases | CLOSED | FR-18, FR-1 |
| M-12 | medium | Generated DNS records downgrade or clobber | CLOSED | FR-4, FR-6 |
| M-13 | medium | Retention vs append-only audit; deletion residue | CLOSED | NFR-25 checkpoints, FR-61, NFR-23, NFR-24, FR-86 (tombstone conflict, N-14) |
| M-14 | medium | Unaudited content-access paths; tamper evidence overstated | CLOSED | FR-70, FR-66, NFR-25 (gate dependency, N-10) |
| M-15 | medium | Scale is untested extrapolation | CLOSED | NFR-5 stated unverified until test |
| M-16 | medium | No connection and resource limits | CLOSED | NFR-9 |
| M-17 | medium | Malware detection undefined; fuzzy hash leaves host | CLOSED | FR-30, FR-36, NFR-22, §9 |
| M-18 | medium | Cutover sequence and checklist inconsistent | CLOSED | Addendum sequence steps 2-3, FR-77, §10.2 Radicale fallback |
| M-19 | medium | Admin API authentication unspecified | CLOSED | FR-23 |
| M-20 | medium | No break-glass for lost 2FA | CLOSED | FR-11, FR-10 |
| M-21 | medium | Greylisting delays one-time codes | PARTIAL | FR-30 skip rules, /24 and /64. "Good local reputation" is undefined and empty on a fresh install, so first-contact verification codes are still greylisted in the scenario the finding describes |
| M-22 | medium | List identity requirements stop at headers | PARTIAL | FR-52 signed tokens, endpoint, `mailto:`. ARF feedback ingestion is deferred to P4 (FR-94) with no stated reason; "the public HTTPS host" serving the endpoint is not named in FR-6 |
| L-1 | low | Clock sync not checked | CLOSED | FR-2, FR-90 |
| L-2 | low | No local mail injection | CLOSED | FR-57 |
| L-3 | low | One expiry for all outbound | CLOSED | FR-41 |
| L-4 | low | WCAG and languages bound to MVP-B | CLOSED | NFR-27, NFR-29, §10.1 |
| L-5 | low | Muted rule without control | CLOSED | FR-93 |
| L-6 | low | Throughput test conditions | CLOSED | NFR-4 |
| L-7 | low | Conformance tooling cost | CLOSED | CR-3 reason for CalDAVTester, CR-2 Outlook best effort |
| L-8 | low | Quota edge cases | CLOSED | FR-15 |
| L-9 | low | iOS profile carries plaintext App password | CLOSED | FR-56 (single use, 10 minutes, revocable; profile signing not stated) |
| L-10 | low | Third-party list incomplete | CLOSED | NFR-22 |
| L-11 | low | Single-owner install undefined | CLOSED | §3 Install type, FR-1 |
| L-12 | low | Post-quantum fallback semantics | CLOSED | FR-41 |

### reconcile-research.md

| ID | Sev | Finding | Status | New location / what is missing |
|---|---|---|---|---|
| R-01 | high | CSRF, Origin, JMAP auth model absent | CLOSED | FR-22, FR-78 |
| R-02 | high | No shared SSRF-safe fetcher | CLOSED | NFR-19, FR-67 rewriter, FR-84 |
| R-03 | high | Content origin download authorization | CLOSED | FR-67 signed URLs |
| R-04 | high | Sieve reject vs never bounce | CLOSED | FR-29, FR-27 |
| R-05 | medium | Step-up misses 2FA and password changes | CLOSED | FR-21 |
| R-06 | medium | Timing enumeration | CLOSED | FR-20 |
| R-07 | medium | Admin API and CLI credential model | CLOSED | FR-23 |
| R-08 | medium | STARTTLS rules SMTP-only, PREAUTH | CLOSED | FR-25, FR-56 implicit TLS first |
| R-09 | medium | Outbound CRLF and Bcc | CLOSED | FR-38 |
| R-10 | medium | Connection caps; THREAD/LIST budgets | CLOSED | FR-53, NFR-9 |
| R-11 | medium | ARC trusted for any sealer | CLOSED | FR-26 |
| R-12 | medium | NFR-17 forbids shared fuzzy hashes | CLOSED | FR-36, NFR-22, addendum row |
| R-13 | medium | Deletion vs audit log | CLOSED | FR-61 |
| R-14 | medium | Archive vs last-membership rule | CLOSED | §3 Archive, FR-79 |
| R-15 | medium | COPY and COPY plus EXPUNGE as Junk moves | PARTIAL | §3 Junk move includes COPY and COPY then EXPUNGE. Not defined: what happens to the Inbox membership after a COPY-only into Junk, which the fix asked for |
| R-16 | medium | First-contact and impersonation banner | CLOSED | FR-79 |
| R-17 | medium | Webmail folder management | CLOSED | FR-79 |
| R-18 | medium | List unsubscribe endpoint | CLOSED | FR-52 |
| R-19 | medium | Who validates DNSSEC | CLOSED | FR-7, FR-41 |
| R-20 | medium | Trusted proxy handling | CLOSED | FR-8 |
| R-21 | medium | TLS groups as setting; no PQ-only | CLOSED | NFR-18 |
| R-22 | medium | CR-5 overclaims | CLOSED | CR-5, FR-52 |
| R-23 | medium | No phishing efficacy requirement | CLOSED | SM-10 |
| R-24 | medium | Sieve extension set undefined | CLOSED | FR-29, CR-1 |
| R-25 | low | Hash parameters and rehash | CLOSED | FR-17 |
| R-26 | low | Key strength, hybrid wrapping | CLOSED | FR-60 |
| R-27 | low | Certificate key-type agility | CLOSED | FR-6 |
| R-28 | low | MTA-STS enforce vs testing | CLOSED | FR-41, FR-4 (but see N-2) |
| R-29 | low | RFC citations; RFC 9990 conformance | CLOSED | CR-1, addendum DMARC row |
| R-30 | low | DMARC record per RFC 9989 | CLOSED | FR-4, FR-26 |
| R-31 | low | Parser limits, cyclic MIME, index cap | CLOSED | NFR-17, FR-62 |
| R-32 | low | "Push" ambiguous | CLOSED | FR-78 |
| R-33 | low | Search operator gaps | CLOSED | FR-80 |
| R-34 | low | Local AI boundary | CLOSED | FR-37 |
| R-35 | low | User visibility of Administrator access | CLOSED | FR-70, FR-21 |
| R-36 | low | OAuth grants as persistence | CLOSED | FR-94 |
| R-37 | low | `\All` Mailbox | CLOSED | §13 Q4, FR-55 |
| R-38 | low | DAVx5 fallback, regression suite | CLOSED | FR-91 |
| R-39 | low | CRA stated as fact | CLOSED | §8, §13 Q9 |
| R-40 | low | Dangerous-attachment flag, preview scope | CLOSED | FR-79 |
| R-41 | low | Undo-send cancel state | CLOSED | FR-45 |
| R-42 | low | REQUIRETLS readiness | CLOSED | FR-41, FR-95 |
| R-43 | low | Change-log horizon | CLOSED | NFR-23, FR-53 |
| R-44 | low | DKIM RSA size | CLOSED | FR-40 |
| R-45 | low | Sanitizer rules not named | CLOSED | FR-67 |

## New problems

### High

- **N-1. MVP-A FRs require Admin console views that FR-68 and §7 defer to `MVP-A+`.** FR-27 (`MVP-A`): "a rejection log the Administrator can search", and SM-4 (primary, measured right after Cutover) reads the rejection log weekly; FR-68 and §7 put the rejection log in `MVP-A+`. Same split for the Spam metric in the Admin console (FR-34 vs FR-68), the reputation services list (FR-36 and NFR-22 vs FR-68), the legacy-hash count (FR-17 vs FR-68), and settings editable from the Admin console (FR-88 vs FR-68). FR-68's `MVP-A+` bullet also makes audit of setting changes a public-release item, while FR-11, FR-23 and NFR-25 require it in the Cutover gate. *Fix:* move the rejection log, Spam metric and reputation services list into FR-68's `MVP-A` list and §7's MVP-A row (they are cheap and needed by SM-4 and NFR-22), tag the FR-17 and FR-88 console mentions `MVP-A+` or state the MVP-A path (command line), and delete the audit clause from FR-68's `MVP-A+` bullet.
- **N-3. FR-39 and FR-48 give contradictory behavior when a limit trips.** FR-48: a submission over a Sending identity's limit "is refused with a temporary error naming the limit". FR-39: when an account or a Sending identity "trips a limit", its submission is suspended until an Administrator releases it. Read together, the forge in UJ-4 that sends 31 password resets in a minute is cut off until manual release, and a User sending to a group of 31 people is suspended. *Fix:* separate the two: rate limits refuse temporarily (FR-48 behavior, also for Mailbox accounts); suspension fires only on an abuse signal (outbound content score at the reject threshold, or a sustained multiple of the limit, for example 3 trips in an hour `[ASSUMPTION]`).

### Medium

- **N-2. FR-4 (`MVP-A`) advances DMARC to `quarantine`/`reject` and MTA-STS to `enforce` "once reports are clean", but nothing parses received reports before P4.** FR-28 (`MVP-A+`) only files them in a Mailbox; report dashboards are FR-94 (P4). The bullet is untestable in both MVP-A gates. *Fix:* make the change an Operator decision the Admin console offers with a link to the report Mailbox, or add a minimal aggregate-report summary (pass/fail counts per source) to FR-28.
- **N-4. NFR-25 anchors audit checkpoints "outside the host" through the notification channel, but FR-90 prefers a local Mailbox for that channel.** With a local notification address and no webhook, checkpoints never leave the host. *Fix:* send checkpoints to the webhook or an external address, and have Preflight or the Admin console warn when no off-host channel is configured (this also closes M-1).
- **N-5. FR-43 lets the Administrator delete queued mail "with a non-delivery report to the sender"**, which for a queued forward reaches an unauthenticated external sender and breaks FR-27's no-backscatter list; FR-16 also covers only remote refusal, not expiry. *Fix:* FR-43 sends a report only to local or authenticated submitters, or under FR-16's aligned-authentication rule; FR-16 applies the same rule to expiry.
- **N-6. FR-26's mailing-list exemption to DMARC `reject` is attacker-controlled.** Any spoofer of a `p=reject` domain adds a `List-Id` header and is "accepted and scored", with no rule that it lands in Junk. *Fix:* without a trusted ARC chain, a list-header DMARC `reject` failure is filed to Junk (not refused), or the exemption requires a valid DKIM signature from the list's own domain.
- **N-7. Brief-listed MVP-A items moved behind Cutover without being recorded.** The brief's MVP-A lists Masked aliases, passkeys, received reports kept in a Mailbox, client autoconfiguration and iOS profiles, `.rpm`, and simple filters in the portal. The PRD tags FR-14, the FR-18 passkey bullet, FR-28, FR-56, the FR-86 `.rpm` bullet and the FR-29 rule editor `MVP-A+` ("may follow Cutover"). The addendum says the PRD "keeps the brief's scope", and §10.3 lists only additions. Side effect: FR-4 (`MVP-A`) generates autoconfig and SRV records and FR-6 certifies the autoconfig hosts, and UJ-1 (`MVP-A`) expects autoconfig to check green, while FR-56, which serves them, is `MVP-A+`. *Fix:* add a "Re-phased behind Cutover" block to §10.3 or rows to the addendum conflict table for author confirmation; tag the autoconfig records in FR-4 and UJ-1 `MVP-A+`, or move autoconfig publishing into the Cutover gate.
- **N-8. Scale numbers disagree and lack a pass criterion.** NFR-5 sets 500 Mailbox accounts as a design target verified before the `MVP-A+` release; NFR-10 tests the P4 Organization install at 200 accounts. The earlier release claims 2.5 times the later one's tested scale, and the NFR-5 test has no memory or latency bound. *Fix:* align (for example NFR-5 at 200, or NFR-10 at 500) and give the NFR-5 test the NFR-1, NFR-2 and NFR-6 budgets or stated ones.
- **N-9. §10.1 leaves two NFRs without a gate.** NFR-28 (browsers) is listed only for the Webmail in MVP-B, so the Admin console, Account portal and setup page have no browser requirement, while §5 says untagged NFRs apply from MVP-A. NFR-29 (languages) is not listed for the Webmail in MVP-B at all. *Fix:* add NFR-28 to the Cutover gate for MVP-A surfaces and NFR-29 to the MVP-B line.
- **N-10. FR-66 (`MVP-A`) relies on FR-70 (`MVP-A+`) for the reason-and-audit rule on Administrator exports.** In the Cutover gate the reason requirement for console and command-line content access does not apply, so M-14's unaudited path exists until MVP-A+. *Fix:* move FR-70's reason-and-audit sentence into the Cutover gate (the Security page display can stay `MVP-A+`), or tag FR-66's Administrator export bullet `MVP-A+`.
- **N-11. The "trusted relay" is never defined.** FR-24 and FR-35 take original sender data from a trusted relay, which bypasses sender checks for that source, but no FR says how the relay is configured (address, credential), whether it shows on the Cutover checklist, or when trust ends after Cutover and the rollback window. *Fix:* add a bullet to FR-24: the trusted relay is an explicit Administrator setting by address, listed in FR-77, and the Admin console warns while it stays configured after SM-4.
- **N-12. FR-39 counts messages, not deliveries.** At 30 messages per minute and 100 recipients per message, 3,000 deliveries can leave before a limit trips, and the test ("stopped before 100 messages leave") measures messages. The warm-up cap is also stated per day (500) against an hourly ceiling (2,000). *Fix:* express limits and the test in recipients (deliveries) and state the warm-up cap in the same unit as the ceiling.

### Low

- **N-13. FR-95 is tagged `P2` but holds P4 and after-P3 items**, and puts `cargo-vet`, reproducible builds, an external audit and OSS-Fuzz all in P2, re-widening the phone phase that G-7 narrowed (the brief says "Phases 2 to 4"). *Fix:* tag FR-95 `Later` with a phase per item, or split it.
- **N-14. Masked alias tombstones conflict with FR-61.** FR-14 keeps a record that refuses a deleted Masked alias forever; FR-61 says no row of a deleted account remains except audit entries, and NFR-23 gives tombstones no retention. *Fix:* add tombstones (address hash only) to FR-61's exceptions and to NFR-23.
- **N-15. Mail accepted during the deletion grace period is destroyed.** FR-61 suspends the account at once, and FR-10 says a suspended account keeps receiving mail. *Fix:* an account pending deletion refuses new mail, or FR-61 says the grace period keeps delivering and why.
- **N-16. Glossary "Install type ... sets defaults ... and nothing else" is contradicted** by FR-31's two-account rule (behavior, not a default) and FR-70's Organization-only setting. *Fix:* reword to "sets defaults and a few Organization-only rules (FR-31, FR-36, FR-70)".
- **N-17. FR-29 files a rule that exceeds its limits to the Inbox**, which overrides a Junk verdict from FR-30. *Fix:* "the message is filed as if no rule had run".
- **N-18. Send-as grants have no FR.** §3 Send-as address includes "addresses an Administrator granted them", but neither FR-10, FR-12 nor FR-68 lets an Administrator grant one. *Fix:* add a bullet to FR-12 or FR-10 and to FR-68. The same gap applies to the trusted-forwarder list of FR-26, which no Admin console scope lists.
- **N-19. MVP-A web host names are undefined.** FR-6 certifies a "Webmail host" in MVP-A before the Webmail exists, and neither the Account portal nor the FR-52 unsubscribe endpoint ("the public HTTPS host") has a named host. *Fix:* define one public web host from MVP-A (the future Webmail host) serving the Account portal and the unsubscribe endpoint.
- **N-20. NFR-19 refuses private and loopback destinations for webhooks**, but FR-90 webhooks are Administrator-configured and often local (a LAN notification service). *Fix:* exempt Administrator-configured webhook URLs from the private-range rule, or allow an explicit allowlist, keeping the rule for every URL that comes from mail.
- **N-21. NFR-6 sits in the Cutover gate but measures "a Webmail search or list query"**, which does not exist before MVP-B. *Fix:* state the MVP-A measure at the store or IMAP level and the Webmail measure from MVP-B.
- **N-22. §12's second checkpoint reviews "FR-38 to FR-52" for moves to `MVP-A+`**, a range that includes FR-39, FR-42 and FR-43, which §10.3 keeps in the Cutover gate because they prevent mail loss or a burned IP. *Fix:* name the candidate FRs (for example FR-44 is already out; FR-47 to FR-52 minus FR-49 and FR-50).
- **N-23. FR-35 says the Operator "labels each" sampled message (up to 5,000)**, while SM-3 needs 300. *Fix:* "labels messages from the sample; SM-3 sets the minimum".
- **N-24. FR-56 (`MVP-A+`) holds the Gmail app connection bullet referenced by SM-1 (Cutover).** FR-53 already covers it. *Fix:* drop the SM-1 reference from FR-56 or move the bullet to FR-53.
- **N-25. Forwarding visibility vs revocation.** §3 Forwarding includes Administrator-created Aliases with external targets, and FR-21 lets the User "see and revoke" Forwarding. Whether a User can revoke an Administrator's Alias is undefined. *Fix:* the Security page shows Administrator-created Forwarding as read-only.
- **N-26. Some numeric defaults are not tagged as assumptions** while equivalent ones are: FR-56's 10-minute profile link (FR-67's 10 minutes is tagged), FR-6's 14-day expiry warning, FR-42's 4-hour delay notice. *Fix:* tag them or cite the source.
