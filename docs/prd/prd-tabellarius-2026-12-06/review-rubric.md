# PRD Quality Review - Tabellarius

## Overall verdict

A well-built PRD. It has a clear thesis (cutover first, control always), most NFRs carry numbers, the non-goals are honest, the counter-metrics are real, and the addendum's source-conflict table names the trade-offs. UX and architecture can start from it after targeted fixes. The main risk is scope: MVP-A holds 70 FRs, wider than the brief's own list, with only two named de-scope levers against the brief's top risk (pace). Three internal contradictions or gaps would also turn into story-level arguments: "never bounce" against Sieve `reject` and failed forwarding, Shadow mode labeling without a stored copy, and a last-membership rule that loops on Trash. Several load-bearing terms are undefined (Conversation, forwarding rule, quarantine, install type).

## Decision-readiness - adequate

Decisions are stated as decisions. §9 says "never" five times and means it. The addendum's "Source conflicts settled for the PRD" table records ten positions with their reasons, including choices a reviewer would push back on (2FA not on by default for Users, Shadow mode classifying without delivering, peak memory at 1 GB instead of 2 GB). FR-54 and §12 name a real fallback when metadata encryption proves impractical, and say what it gives up ("protects less against a leaked disk image of a running host"). The Open Questions in §13 are genuinely open, and each names the FR it decides.

The weak spot is one decision whose stated reason undercuts its own success metric, plus scope items that are acknowledged as unsized but never offered as levers.

### Findings

- **[high]** Shadow mode cannot produce SM-3 as specified (FR-32, SM-3, addendum "Shadow mode" row). FR-32 says the system "classifies it and delivers nothing", and the addendum justifies this with "no second copy of the author's mail on a test host". But FR-32 also says "The Operator can label a sample as spam or not spam", and SM-3 counts misses "on a hand-labeled sample". Labeling means storing message content and showing it to the Operator. Nothing says where that sample lives, how long it is kept (NFR-18 has no Shadow mode entry), whether it is encrypted under FR-54, or which surface shows it (§7 has no Shadow mode view). SM-3 is a primary Cutover gate, and FR-68 checks it. *Fix:* state that Shadow mode retains a bounded, encrypted sample (size, retention, deletion at Cutover), add it to NFR-18 and to the §7 Admin console views, and reword the addendum rationale to "no delivered copy".
- **[medium]** Items acknowledged as unsized are missing from the pace levers (§12 "Pace checkpoint", FR-38, FR-76, addendum). The addendum says outbound DMARC aggregate reports are "Not yet sized in the architecture estimate", and the image proxy moved from phase 3 to MVP-B. §12 offers only FR-52 and FR-45 as de-scope candidates. *Fix:* add FR-38 to the §12 lever list, or add a `[NOTE FOR PM]` explaining why it stays.
- **[low]** Immediate key destruction on account deletion is an unstated trade-off (FR-8, FR-55). An accidental deletion becomes unrecoverable once the backups age out, and mail undelete only arrives in P4 (FR-86). The PRD neither offers a grace period nor says it chose not to. *Fix:* state "no grace period in MVP-A; deletion requires confirmation and is irreversible", or add a short delayed-destruction window.

## Substance over theater - strong

There are two personas. Romain drives every MVP-A decision, and Claire (UJ-8) is honestly labelled "phase 4 orientation". The Vision is specific to this product ("the author's Modoboa server is shut down"). The differentiation is the licensing stance, which matches the brief's "There is no technical moat". Most NFRs carry thresholds and test methods (NFR-1 CI gate at 256 MB, NFR-6 p99 values, NFR-9 "1,000 forced kills", NFR-13 named parser list with fuzz targets, NFR-28 disclosure deadlines). Only a little adjective residue is left.

### Findings

- **[medium]** Two resource NFRs cannot be checked as written (NFR-2, NFR-5). NFR-2 benchmarks against "the largest mailbox of the author's Modoboa server", a private dataset of unknown size that CI cannot reproduce. NFR-5 claims MVP-A "supports up to 500 Mailbox accounts and 20 GB per Mailbox account" while saying it "is tested at the reference load" of 50, so nothing checks the 500-account claim. *Fix:* give the NFR-2 import case as a synthetic mailbox size (message count and GB), and either add a 500-account test profile to NFR-5 or reword it as a design target the tests do not cover.
- **[low]** Adjective residue (NFR-2 "comfortable on a 2 GB VPS", NFR-10 "does not grow without bound"). *Fix:* NFR-10 could state a maximum RSS growth over the 7-day soak (for example under 5 percent after warm-up). Drop "comfortable", or define it as the NFR-2 bound plus OS headroom.

## Strategic coherence - adequate

The thesis is explicit and the PRD follows it. MVP-A exists to shut Modoboa down, and MVP-B, P2, P3, P4 and MAT build on that base. The success metrics validate the thesis rather than activity: SM-1 Cutover, SM-3 and SM-4 measure spam quality from Junk moves, SM-6 measures real adoption. The counter-metrics SM-C1 to SM-C4 are well chosen, notably SM-C2 against hiding Junk moves. The MVP kind is clearly "problem-solving: replace the author's stack".

What breaks the arc is the size of MVP-A against that thesis. The brief says the Cutover comes first because it is the smaller step. The PRD then puts 70 FRs in it with no ordering by Cutover-criticality.

### Findings

- **[high]** MVP-A has no Cutover-critical tier (§10.1, §12). The MVP-A list mixes what the Cutover needs (FR-21 to FR-24, FR-35 to FR-37, FR-48, FR-57, FR-64 to FR-68) with features the Cutover does not need: FR-59 account export, FR-40 User Delivery history, FR-60 full Admin console coverage "without the command line", FR-27 muted-conversation delivery, FR-38 outbound aggregate reports, FR-33 commercial blocklist keys. The brief's top delivery risk is pace (eight-week checkpoint), and epics need an order. Without a tier, the epic workflow will sequence by convenience. *Fix:* split §10.1 MVP-A into "Cutover-blocking" and "MVP-A, may follow Cutover", and widen the §12 lever list to the second group.
- **[medium]** SM-3 is under-specified (SM-3, FR-32). "Misses at most one spam message per week on a hand-labeled sample" has no sample size and no false-positive bound. A ten-message sample passes trivially. SM-C1 bounds Known correspondent false positives only after Cutover. *Fix:* set a minimum labeled sample per week, and a false-positive ceiling for the Shadow mode period (Known correspondent false positives at zero, as in SM-4).
- **[low]** Some metrics claim more than they measure (SM-7, SM-8). SM-8 measures "NFR-1 and NFR-2" but "Validates NFR-1 to NFR-4". SM-7 validates NFR-12 (no `unsafe`) but its text covers only fuzzing and open findings. *Fix:* align each "Validates" list with what the metric measures, or extend the metric text.

## Done-ness clarity - adequate

Most FRs carry at least one testable bullet, and many are exemplary: FR-17 "An App password scoped to `imap` fails on SMTP submission", FR-37 retry schedule, FR-39 undo window bounds, FR-48 "UIDVALIDITY ... never changes", FR-75 XSS corpus, FR-22 smuggling vectors. The problems are a few contradictions and some undefined thresholds where the research already had numbers.

### Findings

- **[high]** "Never bounce" contradicts FR-26 and forwarding (FR-24, FR-26, FR-10, FR-14, FR-37). FR-24: "The system never sends a bounce for a message it accepted from an external sender." But FR-26 lists `reject` among the supported Sieve actions, and "Rules run at delivery", after the `250` that FR-21 ties to durable storage, so a Sieve reject after acceptance is a bounce. Likewise, mail accepted for an Alias or Catch-all that forwards externally (FR-10, FR-14) and later expires under FR-37's 5-day rule must either bounce to the external sender or be dropped silently. An engineer cannot satisfy both texts, and the answer shapes whether Sieve runs inside the SMTP transaction. *Fix:* state where Sieve runs (inside DATA, for a per-recipient SMTP refusal, or after acceptance), say what `reject` becomes post-acceptance (discard plus log, or unsupported), and define the failure path for forwarded mail.
- **[medium]** An MVP-A requirement depends on an MVP-B one (FR-62, FR-75). FR-62 (MVP-A) requires Admin console message display to "use the same sanitizing rules as the Webmail (FR-75)", but FR-75 ships in MVP-B. §4.11 also says both MVP-A interfaces "share the Webmail's rendering safety rules". Stories derived per release will put the sanitizer and Content origin rendering in the MVP-B epic. *Fix:* move the sanitizer and Content-origin rendering rules into an MVP-A FR that FR-62 and FR-75 both reference.
- **[medium]** Thresholds left open where the sources have values (FR-2, FR-24, FR-29). FR-2 "the main blocklists": which lists, given FR-33's terms rule? FR-24 "server-wide high-confidence verdicts": which ones, besides DMARC `reject` and malware? FR-29 "too little training data": the brief's `research/architecture.md` sets "fewer than 200 spam and 200 ham examples". *Fix:* name the Preflight lists, list the verdicts allowed to refuse at SMTP time, and carry the 200/200 threshold (tagged `[ASSUMPTION]`).
- **[medium]** The last-membership rule loops on Trash (FR-49). "A message left with no membership goes to Trash" also applies when the removed membership is Trash itself (expunge from Trash). Read literally, the message can never be deleted. *Fix:* add "unless the removed membership was Trash, in which case the message is deleted", and state how this interacts with FR-13 quota accounting.
- **[low]** Undefined verbs and bounds in smaller FRs: FR-7 "verify" Hosted domains (verify what: MX, a TXT challenge?), FR-52 recurrence expansion "bounded in count and time window" (no values), FR-82 "queue backlogs" (no threshold), FR-43 "refuses forged bounces" (by what test). *Fix:* one bullet each with a value or a check.

## Scope honesty - adequate

The omissions are mostly explicit. §2.2 Non-Users, §9 Non-Goals and §10.2 cover the large exclusions, and the single `[NOTE FOR PM]` sits at a real tension (CalDAV and CardDAV kept in MVP-A against the pace risk). There are 23 indexed assumptions, nearly all numeric defaults that are easy to revisit, and six open questions. Two of them (Q1 hash schemes, Q2 Gmail app Junk behavior) are load-bearing for SM-1 and SM-4. That density is acceptable for a chain-top PRD going to architecture. It is not yet acceptable for a green light to build MVP-A stories while Q2 is open, and §12 already says so.

### Findings

- **[medium]** MVP-A widened beyond the brief without being recorded (§10.1, FR-40, FR-53, FR-59, FR-60, FR-62, addendum). The brief's MVP-A lists the Admin console as "(delivery history, identities, domains)" and the Account portal as "(app passwords, two-factor, masked aliases, vacation responder, simple filters)". The PRD adds full Admin console coverage, a Security page, User Delivery history, Spam metric pages, account export, collected recipients and Administrator mail access. These come from the security and architecture research, which is legitimate sourcing. But the addendum's "Source conflicts" table, which exists exactly for brief-versus-PRD deltas, does not list them. *Fix:* add one row per widened item, or a single row "MVP-A web surfaces widened from the security baseline", so the scope growth is a visible decision.
- **[medium]** The MVP-A web surfaces have no accessibility, browser or language requirement (§10.1, NFR-22 to NFR-24). §10.1 attaches NFR-22 to NFR-24 to MVP-B only. Yet the Admin console, Account portal and setup page ship in MVP-A, and NFR-22 and NFR-23 explicitly name them. *Fix:* attach NFR-22 to NFR-24 to MVP-A for the Admin console, Account portal and setup surfaces, or state that MVP-A defers them with a `[NOTE FOR PM]`.
- **[low]** The `[NOTE FOR PM]` count is low for the stakes (§10.2). Other real tensions get no callout: how the system learns "the deployment's use" for blocklist terms (FR-33), and whether Administrator mail access (FR-62) is acceptable for organizations before P4 roles. *Fix:* add callouts where the decision is deferred.

## Downstream usability - adequate

There is a glossary, and §0 promises terms "used verbatim". FR, NFR, CR, SM and UJ IDs are contiguous and unique, every feature section names the UJs it realizes, and each FR carries a release tag, which epics can filter on directly. Cross-references go by ID, not "see above". The gaps are terms that downstream work will need defined and surfaces that UX will not find in §7.

### Findings

- **[medium]** Load-bearing terms are missing from §3. **Conversation** (FR-27, FR-70, UJ-6) has no definition, although the research fixes it as "assign at insert, never merge". **Forwarding rule** (FR-19) is something a User can see and revoke, but no FR lets a User create one: Aliases are Administrator-only (FR-10), and Sieve redirects are named separately. **Quarantined** messages (FR-62) appear nowhere else: the product files to Junk, it does not quarantine. **Install type** ("single-owner installs" versus "multi-user installs" in FR-29, "the deployment's use" in FR-33) is never defined or set by FR-1 setup. **Send-as** addresses (FR-77) are undefined. *Fix:* define Conversation and install type in §3 (and add the setup question to FR-1), define or remove "forwarding rule" and "quarantined", and map send-as to existing address terms.
- **[medium]** The §7 surface table omits views that MVP-A FRs require (§7, FR-32, FR-58, FR-64 to FR-67). The table has no Shadow mode report or sample labeling, no import or dry-run report (and FR-64 to FR-67 never say whether import runs from the console or only from the command line of FR-81), no consistency check result, and no Administrator accounts or legacy-hash status, which FR-60 lists. §7 says UX "should start from these surfaces". *Fix:* complete the Admin console row and state the import surface.
- **[low]** Glossary case drift in the UJs (§2.3). The UJs use "account portal", "admin console", "shadow mode", "master key", "recovery bundle", "masked alias", "sending identity", "delivery history" and "suppression list" in lowercase, against §0's "used verbatim". *Fix:* capitalize to match §3.
- **[low]** Later-phase FRs are bundles (FR-85, FR-86). Each groups ten or more capabilities. That is fine for "keep room in the architecture", but they cannot feed epics as written. *Fix:* note in §4.15 that these FRs are split when their phase is planned.

## Shape fit - strong

This is a chain-top PRD for a self-hosted product with one primary operator and an organizational audience later. The shape fits: eight UJs with named protagonists, a glossary, release-tagged FRs, and a capability-spec register that suits a protocol-heavy server. No consumer-style persona padding, and UJ-8 is scoped honestly as orientation. The NFR and CR sections follow Lorica's conventions, which helps the sibling-project reuse the addendum describes.

### Findings

- **[low]** The UJ structure is uneven (§2.3). UJ-1 and UJ-4 carry persona and context, entry state, path, climax and resolution. UJ-5 to UJ-7 skip the entry state, UJ-6 is the only journey tagged with its release, and UJ-7's edge case (a Recovery bundle that does not match the backup) is missing although it is the riskiest path in the product. *Fix:* add entry states and release tags throughout, plus an edge case for UJ-7.

## Mechanical notes

- **ID continuity:** FR-1 to FR-87, contiguous and unique (checked by script). NFR-1 to NFR-28, CR-1 to CR-5, SM-1 to SM-11 plus SM-C1 to SM-C4, and UJ-1 to UJ-8 are all contiguous.
- **§10.1 coverage:** the MVP-A ranges (FR-1 to FR-33, FR-35 to FR-38, FR-40 to FR-46, FR-48 to FR-68, FR-78 to FR-82) match the 70 FRs tagged `MVP-A` exactly once. The MVP-B ranges (FR-39, FR-69 to FR-77) match the 10 FRs tagged `MVP-B`. No FR is double-counted or missing. FR-34 and FR-86 (P4), FR-47, FR-83 and FR-84 (P2), FR-85 (P3) and FR-87 (MAT) all appear in §10.2.
- **Assumptions Index roundtrip:** all 23 inline `[ASSUMPTION]` tags are indexed in §14, and every index entry appears inline. Six inline tags are bare `[ASSUMPTION]` with no stated inference (FR-21, FR-79, NFR-3, NFR-5, NFR-23, NFR-24); the index supplies the content, but the inline form should carry it too. The FR-57 index entry ("local directory, daily, 14 copies") is broader than its inline tag, which covers only the local directory.
- **Cross-references:** FR-83 cites "the patent and IP review (§12)", but the review is §13 Q5; §12 only mentions the brief's ActiveSync risk. §0 lists the release tags as `MVP-A`, `MVP-B`, `P2`, `P3`, `P4` and omits `MAT`, which FR-87 and §3 use. SM-6 validates FR-69 to FR-77 but leaves out FR-39 (Hold queue, MVP-B), which UJ-6 exercises. CR-2 lists Outlook mobile for ActiveSync, while FR-83 names only the Gmail app and iOS Mail. FR-62 points to FR-75, which ships in a later release (see Done-ness). All other FR, NFR, SM, UJ and section references resolve to the intended meaning.
- **Em dash (U+2014):** none in `prd.md` or `addendum.md`, and no en dashes either.
- **RFC numbers:** RFC 9989 (DMARC) and RFC 9979 (keyword names) match the brief and research. Not verified against the RFC Editor index.
- **Required sections:** all present for a chain-top product PRD (Vision, users, UJs, Glossary, FRs, NFRs, Non-Goals, MVP scope, Success and counter-metrics, Risks, Open Questions, Assumptions Index).
