---
title: 'Story 2.14, second part: allocator arenas, an upgrade that keeps the mail, live TLS'
type: 'feature'
created: '2026-12-23'
status: 'done'
baseline_commit: '7adf4b8'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
  - '{project-root}/docs/stories/spec-2-14a-prepare-the-interim-host.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Three criteria of story 2.14 waited for mail to be received: the memory budget counts two arenas of glibc while nothing sets `MALLOC_ARENA_MAX`, no test shows that a replaced binary still reads the mail stored before, and the TLS of the large providers was never seen from a real host.

**Approach:** Measure the cap of the arenas under load on the shipped binary and set it if it costs nothing, extend the procedure test with mail that survives an upgrade, and give the owner the exact steps and the table for the live measures.

## Boundaries & Constraints

**Always:**
- **Arenas:** the benchmark compares the server or the pipeline with and without `MALLOC_ARENA_MAX`, set to `types::limits::GLIBC_MALLOC_ARENAS`, in alternated runs on the same machine, enough of them to tell a difference from the noise: throughput flat out, latency at the rate of NFR-4 (median and 99th percentile), and the memory under the burst of port 25, which is what the cap is for. The figures, their spread and what else ran on the machine are written down.
- **Set it at the cost the owner accepted** on 2026-12-23, after the benchmark: about 8% of the flat-out throughput with files in memory, and about 0.4 ms on a median latency of 14 ms on disk. This comes before what the Approach and the next rule say of a cost. The unit, the e2e image and every tier that measures the memory of the server have it, each held to the constant by a test, never by a copied number.
- **If it costs something,** nothing is set, and the budget has to hold without it: report the figures before anything else is changed.
- **Upgrade:** in the procedure test (`run.sh host`), mail is delivered through port 25 before the binary is replaced as `docs/operations/interim-host.md` says, by a build that differs, and after it each message is read back whole, byte for byte, with the same credential and data directory, no key and no credential created. What reads it is a test tool of the harness, not a command added to the server.
- **The procedure** says that this host becomes the Cutover host, and that packaging, setup and the Recovery bundle adopt its credential and data directory as they are.
- **Live TLS:** the owner's host is needed. What can be prepared is: the steps, short, in the order they are done; what to read (`Received` for the mail that comes in); and the table of `spikes/s3-tls/VERDICT.md` ready to be filled, each cell marked as not measured.

**Never:** no measure presented that was not made, no new dependency, no step of the procedure the test does not run, no change of a limit to make a budget fit.

</frozen-after-approval>

## Code Map

- `crates/types/src/limits.rs` -- `GLIBC_MALLOC_ARENAS`, `ALLOCATOR_SLACK_BYTES_PER_ARENA`, the memory budget. `spikes/s4-*` -- what was measured idle.
- `crates/delivery/tests/throughput.rs`, `scripts/check.sh` (`throughput`, `burst`, `startup`) -- the benchmarks there are. `crates/tabellarius/src/process_tests/inbound.rs` -- the burst.
- `dist/tabellarius.service`, `crates/tabellarius/src/dist_tests.rs` -- the unit and what holds it to the constants.
- `docs/operations/interim-host.md`, `tests/e2e/host/check.sh`, `tests/e2e/sut/Dockerfile`, `tests/e2e/run.sh` -- the procedure and its test.
- `spikes/s3-tls/VERDICT.md` -- the cells that wait.

## Tasks & Acceptance

- [x] The benchmark, its figures, and the decision on `MALLOC_ARENA_MAX`.
- [x] The unit, the e2e image and the tiers, held to the constant.
- [x] The upgrade with mail in `run.sh host`.
- [x] The procedure, `docs/testing.md`, the spine, the CHANGELOG.
- [x] The steps and the table of the live TLS measures.

**Acceptance Criteria:** the last one of story 2.14 in `docs/prd/epics.md`, and what the first part left.

## Implementation Notes

**The comparison** (`crates/tabellarius/src/process_tests/inbound/arenas.rs`, figures in `docs/testing.md`)
- The shipped binary under the default of glibc, `GLIBC_MALLOC_ARENAS` and twice that, a new server for each trial, in rounds whose order goes through all six. Each round gives the ratio of a variant to the default, and the figure is the median of these ratios with its bootstrap interval. Three ignored tests, about twenty minutes each: load on two processors, load on eight, the burst of NFR-2.
- glibc counts the processors of the machine, also in a process that may run on two of them only. The default of a small host is therefore set as a number, eight for each processor.
- The arenas made follow the threads that allocate, up to the limit: flat out, 15 heaps beside the main arena on two processors, which is its limit, and 18 to 21 of 63 on eight.
- Loss against the default, median of the paired rounds and interval of 95%, a minus being better than the default. The latencies are at the rate of NFR-4.

  | Files, processors, rounds | Arenas | Messages a second | Median time | 99th percentile | Peak memory |
  | --- | --- | --- | --- | --- | --- |
  | in memory, 2, 18 | 2 | 3.8% (1.5 to 6.8) | 0.5% (-5.0 to 4.4) | -4.2% (-8.0 to -2.0) | 77 MB for 146 |
  | in memory, 2, 18 | 4 | -1.1% (-2.7 to 3.1) | 0.0% (-5.1 to 2.7) | -6.2% (-10.2 to 0.4) | 92 MB for 146 |
  | in memory, 8, 18 | 2 | 7.7% (5.2 to 9.2) | 7.3% (1.9 to 9.7) | 0.2% (-4.5 to 5.1) | 88 MB for 205 |
  | in memory, 8, 18 | 4 | 2.4% (1.7 to 4.1) | 4.5% (1.6 to 6.2) | 0.2% (-7.0 to 4.8) | 104 MB for 205 |
  | on disk, 8, 11 of 16 | 2 | -1.1% (-4.3 to 2.9) | 2.6% (0.4 to 5.8) | 7.8% (-6.4 to 23.4) | 61 MB for 102 |
  | on disk, 8, 11 of 16 | 4 | 0.3% (-1.6 to 1.4) | 1.3% (-2.9 to 2.8) | 1.4% (-1.8 to 14.9) | 71 MB for 102 |

- What else ran: other containers during both series in memory. The one on disk had the machine to itself at first. In its sixth round (number 5, from 0) the rate fell from about 190 messages a second to about 95 for every variant and stayed there; another project started its containers in the same minute, but wrote almost nothing, so the cause is not known. The five rounds left out are those where the processors or the writes of the rest of the machine differed between the trials. That rule is weak for the writes, which hold the journal of the files of the server too. All 16 rounds together give -0.5%, 1.9% and 3.2% for two arenas.
- Two statements made while it was measured were wrong and are corrected here. The first runs on two processors took the default of the whole machine for that of a small host, and count for nothing. The burst on eight processors was first given with wrong figures.
- The burst of NFR-2, peak in MB, median of three rounds and their extremes, measured again once one message in seven was for four accounts: 62.8 (62.7 to 71.6) by default, 55.1 (54.3 to 55.8) with two arenas and 57.8 (56.3 to 58.6) with four on two processors; 62.9 (62.9 to 63.1), 54.9 (54.7 to 56.3) and 59.9 (59.1 to 61.7) on eight.
- A test of the pr tier shows that the shipped binary follows the variable. glibc says nothing about one it does not know.

**The upgrade with mail** (`tests/e2e/host/check.sh`, `tests/e2e/host/read-mail.sh`, `process_tests/inbound/kept.rs`)
- Two builds of the same sources under two versions. Mail sent to port 25 before the replacement is the same after it, after a second one and after the rollback, byte for byte and trace headers included, and so is the mail the new version took once the old one is back. The account keys are the same.
- The messages have what a server could alter: lines that begin with a dot, every byte a line may hold, a line of 50,000 bytes, 3 MB. Each sending has a header of its own, so that none hides another. Some go to one account, some to an Alias of it and a second one, and both accounts are compared.
- The reader is the test executable of the binary, not a command of the server. systemd opens the credential for it as for the service, in a unit that runs once. It works on a copy of the data directory while the service is stopped, and gives the service back also when it is interrupted, twice in a row or in its cleanup. It makes the copies that open records still promise before it reads: that mail was acknowledged too.

**Live TLS**
- `Received` names the group of the key exchange after the cipher (`tls <cipher> group <group> (<version>)`): the table asks for it, and no other place shows it for mail that comes in. The clause is the one of RFC 8314, section 4.3.
- The steps and the tables are in `spikes/s3-tls/VERDICT.md`. The cells were measured on 2026-12-23, on a rented host: Gmail, Outlook.com and the owner's Modoboa inbound, Orange and the Modoboa outbound, all in TLS 1.3. The other senders are not measured, for want of an account, and Free refuses `EHLO`.

**The nightly job** of the procedure has 75 minutes instead of 45: the server is built twice there, and its tests once.

**The cap** is in the unit (`dist_tests.rs`), in the image of the server under test (`workspace_policy.rs`) and in every server the process tests start, which take it from the constant. `run.sh host` finds it in the environment of the service.

**Guards**: 18 changes, each made in a copy, and a check failed for each: the name of the variable, a cap missing or with another value in the unit, in the image, in the servers of the process tests and in the environment of the service, another value of the constant, the group not read and not written, and in the mail that is read back a body altered, a trace header altered, a message missing, one there twice, one nobody sent, another number, other account keys. The last seven were made in what the reader gives, not in the server. After the review: a reader that gives way to a second signal, and one that does not make the copies of the open records.

## Spec Change Log

- **"Set it only without a loss" was renegotiated by the owner** on 2026-12-23, who saw the figures and accepted the cost by name; the orchestrator passed the decision on and had the frozen block, the criterion in `docs/prd/epics.md` and the comment of the constant changed.
- **Four arenas** were compared too, at the wish of the orchestrator, and are out: they do not fit the budget, and give back less under the burst.
- **The group of the key exchange in `Received`** is not in the specification. Without it the criterion of the live measures cannot be met for mail that comes in.

## Review Triage Log

Independent review, 2026-12-23. The script of the live measures is handed to the owner and is not in the repository; its bench runs it against servers of the harness, on a host with systemd.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | Script: the size of `/proc/net/if_inet6` is always 0, so a host with IPv6 loses its IPv6 listeners | patch | The file is read. The bench has a host without IPv6 and one with it, whose port 25 answers over IPv6 |
| 2 | `read-mail.sh`: a second signal, or a cleanup command that fails, leaves the service stopped | patch | Signals are ignored first, the service is started next, and no cleanup command stops the rest |
| 3 | Script: names of the owner's Modoboa can reach the results, and its measures outlive a change of domain | patch | Its host, certificate and words are withheld; what was measured is dropped with the domain |
| 4 | Script: a peer whose TLS failed and that took the message in plaintext is shown without either | patch | The row says that TLS failed, and why, then plaintext; it is asked again at the next run |
| 5 | Script: the archive may name a commit that lacks part of what it holds | patch | `build.sh` refuses a clone with anything that is not committed |
| 6 | Script: the provider is taken from `EHLO`, which anyone may write, and plaintext may replace TLS | patch | The name in the DNS has to lead back to the address; plaintext is noted beside TLS. The results say that Microsoft 365 and Google Workspace share the servers of Outlook.com and Gmail |
| 7 | `kept.rs` writes out every message but those whose copies are not made yet | patch | It makes them first, on its copy of the data; a test of the pr tier reads an open record |
| 8 | The upgrade is tested without mail for several accounts | patch | A second account and an Alias of both, compared across the replacement and the rollback |
| 9 | Nothing interrupts the reader | patch | `run.sh host` does, twice in a row at three intervals; the reader of before leaves the service stopped there |
| 10 | The figures of the burst were taken before mail for several accounts, or without the cap | patch | Measured again on the merged code; what no test shows is out |
| 11 | Script: a binary that was copied in part blocks the next run | patch | It is copied again when it is the beginning of ours, the service never started and there are no keys; any other is left alone |
| 12 | The number of arenas is written again in the spine and in the CHANGELOG | patch | Both leave it to the constant, to which a test holds the unit |

## Design Notes

- **Working rules.** The orchestrator owns version control: no git write of any kind and no `rm`. Build and test only in Docker through `scripts/check.sh` and `tests/e2e/run.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash, `TABELLARIUS_TARGET_VOLUME` and `COMPOSE_PROJECT_NAME` as named in the brief. No edit while a container runs on the tree. LF, no U+2014, no emoji. Nothing is deferred: finish it or report it.

## Verification

- `sh scripts/check.sh`, `audit`, `startup`, `burst`, `throughput` -- expected: exit 0
- `sh tests/e2e/run.sh host`, `smoke` -- expected: exit 0
