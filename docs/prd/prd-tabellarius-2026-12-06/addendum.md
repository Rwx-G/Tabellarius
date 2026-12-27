---
title: "PRD Addendum: Tabellarius"
created: 2026-12-06
updated: 2026-12-06
author: Romain G.
---

# PRD Addendum: Tabellarius

This addendum holds material that informs the architecture and epic workflows but does not belong in the PRD's requirements. The brief's addendum and `research/` reports remain the primary technical sources; `extract-sources.md` in this folder maps requirement candidates to them.

## Source conflicts settled for the PRD

The research reports predate the final brief on several points. The PRD follows the brief; where the brief was silent, the PRD takes the security or operational best practice.

| Topic | PRD position | Source position | Reason |
|---|---|---|---|
| Image proxy | MVP-B (FR-84) | Phase 3 (architecture, Gmail research), MVP (security research) | Brief decision; built on the outbound fetcher that one-click unsubscribe and MTA-STS also need (NFR-19) |
| ARC sealing | Seal on forwarded mail only, `MVP-A+` (FR-16) | Verify only (security research) | Gmail asks forwarders for ARC; sealing only forwarded mail keeps the surface small; SRS alone keeps forwards working at Cutover |
| ARC trust | Counts only for listed forwarders (FR-26) | Same (architecture) | Anyone can add a valid seal |
| DMARC aggregate reports | Sent, `MVP-A+` (FR-44) | Phase 4 (architecture, crates) | Brief decision; the forked `mail-auth` 0.13.3 report module covers generation, but its conformance to the RFC 9990 aggregate format is still to be verified; not yet sized in the architecture estimate |
| Encryption of metadata and index | Required (FR-60); any fallback is an explicit author decision | Depends on a storage-encryption spike (architecture) | The brief promises stored mail encrypted per account, and the index holds body text |
| 2FA for Users | Offered and encouraged, not on by default (FR-18) | On by default for new portal accounts (architecture) | Brief decision; App passwords already protect legacy protocols |
| Shadow mode | Classify without delivering; an encrypted sample is kept for labeling and deleted at the end (FR-35) | Deliver to a test mailbox (architecture) | Brief decision; no delivered copy, but SM-3 needs a labeled sample |
| Server-wide spam baseline | On by default for every Install type (FR-31) | On for single-owner, opt-in for organizations (architecture) | "No tuning" applies to organizations too; on Organization installs, reputation changes need two accounts to agree |
| Greylisting | Only for connections already suspicious at the envelope stage (FR-30) | On for every first contact (architecture) | One-time codes from first-contact senders must not be delayed |
| Shared fuzzy hashes | Allowed: digest only, listed and disclosed (FR-36, NFR-22) | Listed as a signal (brief addendum); build an in-house client (crates) | The image-spam target depends on it; a digest discloses no content |
| List identity type | MVP-A (FR-52) | "MVP or early phase 3" (Gmail research) | Brief decision; a pace lever |
| Muted delivery rule | P3 with mute (FR-93) | Part of the MVP data model (architecture) | No MVP client sets the muted state; the keyword is stored anyway (FR-55) |
| Feedback-loop (ARF) processing | P4 (FR-94) | Phase 3 or 4 (architecture, Gmail research) | Needs enrollment with each provider's feedback loop, Gmail sends none, and the author's List identities send little volume; unsubscribes and invalid-address bounces already feed the Suppression list |
| Webmail calendar | After phase 3, optional (FR-96) | Phase 4 (architecture) | Brief addendum; waits for JMAP Calendars to become an RFC either way |
| POP3 | Non-goal | Phase 2 (architecture) | Not in the brief; no user asked for it |
| Identity webhooks, HTTP send API, attachment indexing | `Later` (FR-97) | Phase 2 (architecture) | The brief reserves phase 2 for the phone |
| Peak memory | Under 1 GB (NFR-2) | "Under 2 GB with margin" (architecture) | Brief criterion |

## Why MVP-A has two gates

The brief defines MVP-A as the Cutover release and keeps CalDAV, CardDAV and List identities in it. Review of the first draft found 70 unordered MVP-A requirements and a pace checkpoint with only two levers. The PRD keeps the brief's scope and splits it: the `MVP-A` gate holds what the author's Cutover needs and anything whose absence would lose mail or burn the IP; the `MVP-A+` gate holds what a public release needs. Both ship before MVP-B. CalDAV and CardDAV stay in the Cutover gate because Radicale stops with Modoboa.

## Targets the storage spike must measure

The architecture proposal weighs SQLite with FTS5 against `redb` with `tantivy` in a two-week spike. The PRD fixes the targets that spike measures against:

- NFR-1 and NFR-2 memory: anonymous memory, separate from the page cache, on the reference load (NFR-1) and during the import, inbound burst and sign-in flood (NFR-2).
- NFR-6 latency: the canonical query set, warm and cold (first access after an hour idle), with metadata and index encryption on.
- NFR-11 crash consistency (1,000 forced kills, disk-full case included) and NFR-12 durability on power loss.
- NFR-15 replay: the operation log rebuilds an account on an empty store.
- FR-60 feasibility: per-account encryption of metadata and the search index without an external cryptographic library, and its cost on cold queries.
- Code size and maintenance cost of the query layer.

## Comparison with Lorica's PRD

The PRD reuses Lorica's conventions and carries over its operational requirements where they apply:

| Lorica requirement | Tabellarius counterpart |
|---|---|
| NFR5, startup under 2 s | NFR-7, under 3 s (more stores to open) |
| NFR4, binary under 50 MB | NFR-8, under 80 MB (Webmail assets added) |
| NFR9, management port on localhost | FR-69, Admin console on loopback by default, every request authenticated |
| NFR10, structured logs for SIEM | NFR-24, structured logs to the journal; SIEM export in P4 (FR-94) |
| NFR11, no unbounded memory growth | NFR-13, 7-day soak with a 5 percent bound |
| NFR12, crash-safe state | NFR-11 and NFR-12, forced kills and power loss |
| CR4, versioned TOML export | CR-4 |
| Dashboard principles (attention first, cause and fix per problem) | §7, Admin console, in the calm-contemporary direction of the UX spines |
| Hash-chained audit log | NFR-25, with prunable checkpoints |

Differences on purpose: Tabellarius is one process without Lorica's worker model (a single writer per store), keeps per-account encryption that Lorica does not need, and replaces `ring` with `aws-lc-rs` for post-quantum TLS. Lorica is also a likely neighbor on the same host, hence the reverse proxy mode (FR-8).

## Cutover sequence

FR-76 and FR-77 turn this sequence into requirements and a checklist.

1. Preflight green on the target host (outbound port 25, forward-confirmed reverse DNS for every address, clean IPs, clock, validating resolver).
2. Directory and DKIM keys imported with their selectors; SPF updated with the new addresses.
3. Sending identities relay through Tabellarius (lowest-risk traffic, earliest real use).
4. The filter judges the author's own mail offline, and is set to refuse nothing for its score at first (SM-3). Optional since 2026-12-27: Shadow mode for at least two weeks on traffic copied from Modoboa's Postfix with the original envelope recipients, with a labeled sample.
5. Dry-run import on a copy of the Modoboa server, then delta re-runs.
6. Off-host backup taken and restored onto a fresh host (SM-2).
7. Modoboa relays all inbound mail to Tabellarius; final delta import.
8. MX switched to Tabellarius; Modoboa stopped once its queue drains, but kept installed.
9. Four-week post-Cutover spam measurement (SM-4); rollback possible throughout (FR-76). Modoboa is removed afterward.

## Watch list

Carried from the brief addendum; none is a requirement yet.

- DKIM2, with ML-DSA-44 signatures.
- ARC moving to Historic status.
- Post-quantum certificates (Merkle Tree Certificates, 2027 or later); FR-6 keeps the key type a setting.
- ML-DSA support in rustls and aws-lc-rs.
- CRA implementing acts (§13 Q9).
- NIS2 transposition in France.
