---
author: 'Romain G.'
date: 2026-12-06
gate: bmad-sprint-planning readiness gate
verdict: CONCERNS
resolution: all findings fixed on 2026-12-06; sprint-status.yaml generated
---

# Implementation Readiness - Tabellarius

## Resolution

Every finding below was fixed on 2026-12-06 in the spine, the UX contract, the PRD and the epics (stories 2.14 and 12.8 added, 202 stories); `docs/stories/sprint-status.yaml` was generated afterwards. The findings are kept as the record of the gate.

## Verdict

**CONCERNS.** The plan is traceable and structurally sound, but a few decisions that stories depend on are recorded nowhere, and some slice-1 stories depend on owner answers whose recorded deadline is later than the story. None needs a re-plan; each is a local edit to the spine, the UX contract or the epics file.

Artifacts read: brief (`docs/briefs/brief-tabellarius-2026-12-06/brief.md`), PRD and addendum (`docs/prd/prd-tabellarius-2026-12-06/`), architecture spine (`docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md`), UX contract (`docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md`, `EXPERIENCE.md`), epics (`docs/prd/epics.md`). Review and reconcile files under those folders were treated as history, not as contract.

## Checks and counts

| Check | Result |
| --- | --- |
| Epics file structure | 18 `## Epic N:` headings, 200 `### Story N.M:` headings, no duplicate id, numbering continuous from 1 in every epic, every story under its own epic, every story has `**Covers:**` and `**Acceptance Criteria:**` (69 have `**Prerequisites:**`). Story counts per epic and per slice match the Epic List table (42, 34, 59, 37, 28). |
| FR traceability | 98 FRs in the PRD. 89 are cited in at least one story's Covers line; the other 9 (FR-37, FR-91 to FR-98) are explicitly deferred after MVP-B. The FR Coverage Map agrees with the stories: every epic the map names for an FR has a story covering it. No `MVP-A+` FR is covered before slice 4, no `MVP-B` FR before slice 5. |
| NFR, CR, AD traceability | 32 of 33 NFRs, all 5 CRs and all 32 ADs are cited by stories. NFR-10 (`P4`) is cited by none (finding L7). |
| Backward traceability | No story cites an FR, NFR, CR or AD id that does not exist. |
| Forward references | 42 references from a story to a later story (8 to a later slice, 26 later in the same epic, 8 to a later epic of the same slice). No `**Prerequisites:**` line names a later story. Most are notes on later extensions; the ones that make an acceptance criterion untestable in its own story are findings M3 and L1. |
| `[ASSUMPTION]` tags | 388 in stories, 65 in slice 1. The slice-1 sample read (file modes, resolver version, credential file format, CLI names) is resolvable inside the story. |

## Findings, by severity

### High

**H1. No story produces the signed audit checkpoints that restore requires.**
- Where: NFR-25 and AD-18 require periodic signed checkpoints that list destroyed-account tombstones and let audit segments past retention be pruned. Story 2.2 Covers defers "signed checkpoints, off-host anchoring and the console view" to epics 11 and 13. Story 11.10 only verifies the chain "up to the latest checkpoint", story 13.8 (notifications) only ships "a signed audit checkpoint ... when it is produced", and story 12.6 verifies checkpoint signatures and refuses to open listeners without them. No story creates a checkpoint, picks its signing key (algorithm, derivation, generation), its cadence, or prunes audit segments.
- Impact: the restore drill of story 12.6, which is the SM-2 item of the Cutover checklist, cannot pass, and a developer must invent the signing scheme.
- Fix: `bmad-create-epics-and-stories` - add the producer (signing key under `crypto` handles, cadence setting, tombstone list, segment pruning with the NFR-23 retention) to an epic 12 or 13 story ahead of 12.6, citing AD-18 and NFR-25. If the signing key is not settled, record it in the spine first with `bmad-architecture`.

**H2. No recorded way to run the live host of slices 1 and 2.**
- Where: Epic 2 ("the owner can point the MX of a test domain at the server"), story 1.3 (handshake matrix against major MX), story 1.17 (one week with real phones), story 4.15 (Shadow mode on live traffic), epic 5 (the owner's tools sending through Sending identities), story 6.6 (rehearsal on the owner's copy). Story 1.7 and story 2.1 refuse to start without the Master key systemd credential, but the command that creates it is story 7.1, the Preflight is 7.3, setup is 7.7 and the hardened unit and `.deb` are epic 13, all slice 3. The spine's Deployment and environments section names only Production, Development (Docker) and CI.
- Impact: undecided how the credential and the unit are provisioned before slice 3, whether outbound mail for Sending identities leaves a host that has not passed the Preflight (FR-2, rDNS, blocklists), and whether the week-16 host becomes the Cutover host (adopted as is, or reinstalled through 7.1 and 7.7, which assumes "a host where no Master key credential exists").
- Fix: `bmad-architecture` - add an interim live-host environment to the spine (credential provisioning, unit, what carries over to Cutover). Then `bmad-create-epics-and-stories` - either an epic 2 story for the interim install, or move the minimal part of 7.1 (credential creation) and 7.3 (Preflight CLI) into slice 1 or 2.

### Medium

**M1. Story 3.2 (slice 1) depends on PRD §13 Q1, whose recorded deadline is later.**
- Where: story 3.2 Prerequisites name the Q1 answer (Modoboa hash schemes). The spine Deferred section says "owner checks before the importer epic", and the plan dates Q1 before epic 6.
- Impact: the slice-1 checkpoint depends on an answer scheduled for slice 2.
- Fix: `bmad-architecture` - move the Q1 deadline to "before story 3.2" in the spine Deferred section (and PRD §13 through `bmad-prd`), or `bmad-create-epics-and-stories` - move 3.2 into epic 6.

**M2. Owner confirmations that block slice 1 carry only a relative deadline.**
- Where: spine Deferred, "Owner confirmations (PRD readings), before the stories they touch". The AD-10 one-provider reading blocks story 1.2 (the second story of the plan), 3.1 and 3.2; the AD-9 `queue/blobs/` reading blocks 1.15 and 2.12. Only Q11 is recorded as "before slice 1 starts". The AD-24 MPL-2.0 reading is dated "before the `MVP-A+` passkey story" in the spine, yet story 1.2 lists it as a prerequisite and the spine's `deny.toml` entry says the crate-scoped exception lands with the first `Cargo.toml`.
- Fix: `bmad-architecture` - list the AD-10 and AD-9 confirmations with Q11 as owner items due before slice 1 starts; for MPL-2.0, either drop it from story 1.2's prerequisites (land `deny.toml` without the exception, add it with story 15.22) or date it before slice 1, and make the spine say one thing.

**M3. Story 3.1 tests behavior that only exists in slice 3.**
- Where: story 3.1, "Given an account with 2FA on, Mailbox or Administrator ... test for both cases", including the case where an Administrator also reset 2FA (story 11.2, or the root command of story 11.4). TOTP verification arrives with stories 7.7 and 11.2, Administrator accounts with 11.4.
- Impact: 3.1 cannot be completed independently in slice 1 as written.
- Fix: `bmad-create-epics-and-stories` - keep in 3.1 only what `auth` can show with fixture state (the reset link sets the password and opens no session), and move the sign-in-with-code and 2FA-reset cases into 11.2 and 11.4.

### Low

**L1. Acceptance criteria that rely on a later story of the same epic.** Story 5.4 (a destination offering only TLS 1.0 or 1.1 "is delivered by the plaintext retry of Story 5.8"); 11.4 ("no API token can issue the link", tokens arrive in 11.5); 15.15 (iOS sync "checked in Story 16.11"); 17.5 (superseded-draft destroy needs the `$draft` creation of 17.6). Fix: `bmad-create-epics-and-stories` - move each criterion to the later story or reorder.

**L2. UX contract still lets the expired-link page name the issuing Administrator.** `EXPERIENCE.md` State Patterns ("Link expired or used"), the Non-enumeration row and the Activation journey failure (names `claire@example.org`) conflict with FR-10 (no record of who issued a spent link), AD-12 (one answer for used, expired or replaced links) and story 11.7, which already resolves it the PRD's way. Fix: `bmad-ux` - drop the named-Administrator variant.

**L3. Whether an Activation link session counts as a fresh re-authentication is unrecorded.** `EXPERIENCE.md` Activation journey step 5 assumes activation sets a fresh re-authentication, so creating the first App password needs no step-up. AD-12, AD-31 and stories 3.1, 11.3, 11.7 do not say whether the redemption session carries `reauthenticated_at`. It is a security decision, not a UI detail. Fix: `bmad-architecture` (AD-31 Step-up) then an acceptance criterion in 11.7.

**L4. Spine Deferred is stale on the plaintext retry.** It still lists "AD-10 plaintext retry" as a pending owner confirmation, while story 5.8 states the owner confirmed it and the epics inventory (line 186) omits it. Fix: `bmad-architecture` - remove it from Deferred.

**L5. Superseded-draft rule wording differs.** AD-7 names removal "by EXPUNGE or JMAP destroy"; story 17.5 also applies it to a `mailboxIds` patch. Fix: align AD-7 (`bmad-architecture`) or story 17.5.

**L6. The e2e Docker harness has no owning story.** It is first used by story 2.3 (signed DNS zone) and 2.7 (pebble); story 1.2 creates the CI tiers but not `tests/e2e/`. Fix: `bmad-create-epics-and-stories` - add its creation to 1.2 or 2.3.

**L7. NFR-10 is neither covered nor listed as deferred.** It is `P4` and "mapped only" in the spine, but the epics "Out of scope for this breakdown" line lists FRs only. Fix: add NFR-10 to that line.

**L8. Epic 1 header omits FR-54 and FR-55**, which story 1.17 (spike S5) covers as interop evidence. Cosmetic.

## Areas sampled with no conflict found

- Sessions and guard: FR-22, AD-31, stories 4.16, 11.3, 11.4, 11.10 agree on cookie attributes, the guard and its two exceptions, authenticator classes, renewal rules, timeouts and durable revocation.
- Activation links: FR-10, FR-11, AD-12, AD-31, stories 3.1, 11.4, 11.10, 11.11 agree on entropy, keyed hash, principal binding, URL fragment, transitional CLI redemption, reset-link behavior on 2FA accounts and mail sending (apart from L2 and L3).
- Keys and backups: AD-9, AD-26, stories 1.10, 1.11, 12.4, 12.6 agree on `server.keys` outside the keyring, the lookup key, backup barrier and its serialization with server DEK rotation, restore epoch and tombstone re-application (apart from H1).
- Import: AD-6, stories 3.8, 6.2, 14.2 agree on the per-pass `seq` raise, `import_modseq`, `vanished_floor` 0 and the Import removal exception.
- Drafts: AD-7, stories 3.7, 17.5, 17.6 agree on the 60-second superseded-draft rule (apart from L5).
