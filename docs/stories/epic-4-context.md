# Epic 4 Context: Spam filtering and Shadow mode

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Inbound mail is checked, scored by layers that explain themselves, and filed or refused; the filter learns from Junk moves. Shadow mode runs it on live traffic without delivering, and a labeling view measures it. The epic also lands the HTML sanitizer and the Content origin that every later web surface uses.

## Order

1. 4.1 (the `spam` crate, verdicts, thresholds), 4.6 (sanitizer), 4.9 (sandbox and image hashes, up to its signal): no story of the epic before them.
2. 4.3 (Known correspondents), 4.4 (reputation services), 4.2 (authentication), 4.14 (Content origin, after 4.6).
3. 4.5 (after 4.2 and 4.4), 4.7 (after 4.4 and 4.6), 4.8 (after 4.4), 4.10 (after 4.3), 4.11 (after 4.7 and 4.9).
4. 4.12 (after 4.3 and 4.11), 4.13, 4.15, 4.16 (after 4.14 and 4.15).

## Requirements & Constraints

- **Refusals at SMTP time** are a closed set: server-wide signals above the refusal threshold, DMARC `reject`, a high-confidence listing, a known-malicious hash, a forbidden attachment type. Each writes the rejection log. Per-account signals never refuse.
- **No backscatter:** nothing is ever sent to the sender of external mail once it is accepted.
- **`postmaster` and `abuse`** are exempt from content refusal, in a transaction of their own.
- **Known correspondents** with aligned authentication are never refused nor filed to Junk, but for a hard signal.
- **Failure:** a layer that panics, is late or cannot get its answer is not evaluated and counted, and the others judge the message. One that must judge it (`MUST_JUDGE`: files, authentication) has the message come again instead.
- **Privacy:** only a digest or a queried name leaves the host, as the catalog of each service discloses. No address, subject or link in a metric; the peer in the rejection log is pseudonymized.
- **Throughput:** 10 messages a second on 2 cores with the filter on. **Memory:** idle under 256 MB in all; every table, cache and pool has its row in `types::limits`.
- **Untrusted bytes:** each parser has a fuzz target with seeds and limits from `types::limits`. `mime` stays pure.

## Technical Decisions

- **Verdict:** `spam` gives `delivery::deliver` one verdict for each recipient before the op is built; score, signals and decision are part of the op. Default thresholds: Junk at 6, refusal at 15, audited settings.
- **Ownership:** `spam` owns the rejection log and the greylist (journal, `global.db`), votes and reputation (op-logged, `global.db`), training state (op-logged, `account.db`), statistics (derived), the Shadow sample (journal, own DEK). `pim` alone knows the correspondents.
- **Edges:** `spam` may use `pim`, `sandbox`, `dns`, `fetch`, `alert`, `store`, `mime` and `types`; the binary injects settings.
- **Network:** every lookup goes through `dns` or `fetch`, never by another client. `Bogus` and `Unavailable` are never `pass` nor `listed`.
- **Images:** the server process reads headers and magic bytes only. Decoding is in the `image` sandbox role.
- **Learning:** one pure function classifies ops; only the learner trains, behind one watermark for each store it writes.
- **Owner decisions of 2026-12-24:** `image` with the PNG, JPEG, GIF and WebP decoders alone, linked for the sandbox role; `tlsh2` for fuzzy hashes, once its code and its dependencies are read; the corpora in the repository are synthetic, and a script measures the filter on an export of the owner's mail, kept outside of the repository, and prints shares alone.
- **`mail-auth`:** the fix of its DMARC divergences (upstream commit `a71e8be17c29`) is in no release on 2026-12-24. No git dependency: 4.2 checks again, then vendors or builds the policy layer of spike S6.

## Left to later epics

Sieve and forwarding (8), submission and outbound checks (5, 8), import bootstrap (6), guided setup and Preflight (7), console and portal (11), metrics endpoint (13).
