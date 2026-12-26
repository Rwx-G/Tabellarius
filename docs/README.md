# Documentation

A map of `docs/`. The planning documents are final; user and operator documentation is written as the features land.

| Path | What it holds |
| --- | --- |
| [`briefs/brief-tabellarius-2026-12-06/`](briefs/brief-tabellarius-2026-12-06/brief.md) | The product brief: why Tabellarius exists, who it is for, its principles. `addendum.md` holds the landscape, crate decisions and rejected alternatives; `research/` the four research reports (crates, Gmail feature set, security, first architecture proposal) |
| [`prd/prd-tabellarius-2026-12-06/prd.md`](prd/prd-tabellarius-2026-12-06/prd.md) | The PRD: every functional and non-functional requirement, the release gates (`MVP-A`, `MVP-A+`, `MVP-B`), success metrics, risks and open questions, with its reviews beside it |
| [`prd/architecture/.../ARCHITECTURE-SPINE.md`](prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md) | The architecture spine: the decisions (AD-1 to AD-32) that keep separately built parts consistent, the conventions and test tiers, the stack, and the spike results that amended it; `reviews/` holds its reviews |
| [`prd/ux-designs/ux-tabellarius-2026-12-06/`](prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md) | The UX contract: `DESIGN.md` (visual identity), `EXPERIENCE.md` (behavior of the setup page, Admin console, Account portal and Webmail) and key-screen mockups |
| [`prd/epics.md`](prd/epics.md) | The 18 epics and their stories, in five delivery slices, each story with its acceptance criteria |
| [`prd/implementation-readiness.md`](prd/implementation-readiness.md) | The readiness check run before implementation started |
| [`stories/`](stories/sprint-status.yaml) | Implementation: `sprint-status.yaml` (the state of every story), one `spec-<epic>-<story>-*.md` per story taken into work, the compiled context of each epic, and `deferred-work.md` (open debt found while building, with its evidence) |
| [`operations/interim-host.md`](operations/interim-host.md) | For the Operator: installing the server on a host by hand, with its Master key, its checks and its systemd unit, and replacing its binary, until the setup page and the package exist |
| [`operations/attachments.md`](operations/attachments.md) | For the Operator: which files are refused and which count against a message, the two settings, whose digests go to a service and how to stop it, the list of texts of spam, and what all of this misses |
| [`operations/content-origin.md`](operations/content-origin.md) | For the Operator: the host that serves the content of messages, giving it a domain of its own, and what a proxy in front must not log |
| [`operations/reputation-services.md`](operations/reputation-services.md) | For the Operator: the reputation services the server knows, their terms, what each learns, their keys, and what to do when one does not answer the host; for maintainers, how to check an entry again |
| [`operations/shadow-mode.md`](operations/shadow-mode.md) | For the Operator: having a live Postfix send copies of its mail to be judged here, how to tell which filter it has, reading what was found, and the way back |
| [`operations/spam-learning.md`](operations/spam-learning.md) | For the Operator and the Users: what teaches the spam filter and what does not, what the accounts tell each other, and how to have one forget |
| [`testing.md`](testing.md) | For contributors: the CI tiers and what each runs, seeds, the durability loop, golden fixtures, Miri, fuzzing and coverage |
| [`assets/`](assets/) | The logo |

[`security/threat-model.md`](security/threat-model.md) is the threat model, of the data at rest and of the running server: assets, attackers considered, what is protected and what is not. An `audits/` directory joins for the audit reports.

The spike verdicts are not under `docs/`: each lives with its evidence in `spikes/<spike>/VERDICT.md`, and the architecture spine records what each one decided.
