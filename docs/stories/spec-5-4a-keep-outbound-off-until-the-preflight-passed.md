---
title: 'Story 5.4a: Keep outbound mail off until the Preflight passed'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-2-14a-prepare-the-interim-host.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The architecture keeps outbound mail off until the Preflight passed or the owner overrode its failures on record, and nothing in the server knows either. FR-41 also wants a source address for each family, and no IPv6 while its reverse DNS fails.

**Approach:** One setting says whether mail may leave, and only a Preflight can turn it on. The server watches the reverse DNS of its IPv6 source by itself. Story 5.4b, the worker, obeys both.

## Boundaries & Constraints

**Always:**
- **State.** The setting `outbound.sending`: `off`, the default; `on`; or `on` with the checks that failed and were overridden, by name. It weakens security, so its audit entry is marked. Any other value reads as `off`. A restart keeps it.
- **Turning on.** `tabellarius admin outbound enable` runs the checks of `tabellarius preflight` in its own process, prints them, and sends the verdicts with the source addresses it checked. The server decides, not the command: it refuses when a check failed or could not be made, unless `--override CHECK` names that check. It refuses an override of a check that did not fail, a report that lacks a check, one about another mail host, and one about sources that changed since. It refuses, whatever is overridden, when the host has no route over IPv4 and IPv6 is left out.
- **Names of checks** are stable, one for each kind and family (`port-25-ipv4`), and come from one list in `dnscheck`.
- **IPv6.** A failed reverse DNS of an IPv6 address needs no override and none lifts it: the watch below keeps IPv6 out. Such a report takes the address back before mail may leave.
- **Turning off.** `outbound disable`, or `settings set outbound.sending off`. No other value goes through `settings set`.
- **Sources.** `outbound.source_ipv4` and `outbound.source_ipv6`: empty, the default, leaves the choice to the host. Refused: an address of the other family, or loopback, unspecified, multicast, link-local or IPv4-mapped; for IPv6, any address `reach::unreachable` names. A private IPv4 is allowed, behind address translation. Neither changes while sending is on: the refusal says to turn it off, change, and enable again. A stored one that is refused at the start makes sending count as off, and the status says why.
- **IPv6 watch.** At the start, then every hour, and at once after each `enable`, the server looks up the reverse DNS of its IPv6 source: the one set, or the one the route gives. `Passed` or `Warning`: IPv6 may be used, from that very address. `Failed`: it may not. Without an answer: the state stays, asked again after 5 minutes; before any answer, and without a route, it may not. Each change is one log line.
- **Handles.** The state and the IPv6 address allowed are live handles the binary gives out; `smtp` gets no edge to `dnscheck`.
- **Status.** `outbound status`: the state, what was overridden, both sources, whether IPv6 is used and why not, the time of the last look.

**Never:**
- A Preflight inside the server, its background runs, or a stop because a later check fails: story 7.3.
- A switch for each identity or domain; a way to turn sending on by the bootstrap file, a variable or a build.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| New or upgraded server | nothing set | off | N/A |
| Enable | all pass, or warnings | on, audited | N/A |
| Enable | port 25 fails | off | names the check, its fix and the option |
| Enable | the same, overridden | on, override in the setting and the audit log | N/A |
| Enable | a second check fails, one overridden | off | names the other |
| Enable | only the reverse DNS of IPv6 fails | on, IPv4 alone | says that IPv6 is left out |
| Enable | on already, now all pass | on, no override left | N/A |
| `settings set outbound.sending on` | any | unchanged | points to the command |
| New source | sending on | unchanged | says to turn it off first |
| PTR repaired | IPv6 left out | used after the next look | N/A |
| DNS silent | IPv6 in use | still used | asked again |

</frozen-after-approval>

## Code Map

- `crates/dnscheck/src/preflight.rs` `Report`, `Subject`, `Verdict`, `sources`, `source_towards`; `preflight/reverse.rs` `check`, private and behind `Bounded`
- `crates/tabellarius/src/preflight.rs` `check_host`; `command_line.rs` `PreflightOptions`; `admin_client.rs`; `settings.rs` `content_host_refusal`; `supervisor.rs` `setting_refusal`, `job`
- `crates/admin/src/settings.rs`, `lib.rs` `SettingRefusal`; `crates/config/src/registry.rs` `Setting`, `Handle`, `settings.rs` `set`
- `dist/tabellarius.service` `ProtectClock=yes`
- `tests/e2e/host/check.sh`, `docs/operations/interim-host.md`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits: interval of the watch, pause after no answer
- [x] `crates/dnscheck` -- names of the checks; the decision on a report and its overrides, a pure function; the reverse DNS check public, with its deadline; the watch and its handle
- [x] `crates/admin` -- routes `outbound`: status, enable, disable
- [x] `crates/tabellarius` -- settings with their refusals, `admin outbound status|enable|disable` with the options of `preflight`, wiring of the watch
- [x] tests -- each row of the matrix; every check iterated: failed, not made, overridden; the watch on a paused clock
- [x] `tests/e2e/host` -- enable refused, overridden, seen in the audit log, still on after a restart
- [x] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-13 and Deployment

**Acceptance Criteria:**
- Given any report a client of the admin socket can send, when a check in it failed and is not overridden, then sending stays as it was
- Given each value `outbound.sending` can hold, when it is damaged or unknown, then nothing may leave
- Given the server alone, when it runs for a day, then it contacts no provider on port 25

## Implementation Notes

**Choices**

- `dnscheck::outbound` has the names, the state, the decision and the watch. A report gives one finding under each name, the worst: a host with two IPv4 addresses has one `reverse-dns-ipv4`.
- A check left out because the host is fit without it (no route over a family, no blocklist named) does not hold mail back, as in `tabellarius preflight`. One that could not be made does.
- The reverse DNS of IPv6 that could not be made is treated as one that failed: IPv6 is left out, nothing to override.
- The address that is set takes the place of that of the route in the checks, and the probes of port 25 leave from it: a network may let one address out and not another.
- The server compares the sources as the settings hold them. An address the route chooses is not compared, since it may change at any time.
- The refusals of settings are now asked for in the turn of the change (`Settings::set_unless`), for all of them: a source set while `enable` is judged would otherwise get past both. The route compares the sources in the same turn.
- The watch looks again at once when the set address changes, and never uses for one address what it found of another. Without a route it looks again after 5 minutes, since nothing is sent for it.
- The watch tells its changes to the binary, which logs them: `dnscheck` needs no logging dependency.
- An IPv4 broadcast address is refused as a source too.

**Limits**

- A value cut to another valid one (`on overriding a,b` to `on overriding a`) reads as `on`: nothing tells it from a real one. Anything else that is damaged reads as `off`.
- The address the route chooses for IPv6 may change between two looks, with privacy addresses for instance. Story 5.4b binds to the address the handle gives, so nothing leaves from another; `outbound.source_ipv6` settles it.
- An IPv6 route that comes after `enable` is used once its reverse DNS is right, though port 25 and the blocklists were never checked over IPv6. The operations page says to run `enable` again.
- Without a route in either family, `port-25-ipv4` could not be made and can be overridden: sending is then on, and nothing leaves until a route comes.
- The harness signs no zone under the root keys, so `host` shows `enable` with `dnssec` overridden, never a clean pass. The tests of `admin` and `dnscheck` show that.

## Spec Change Log

Frozen lines, approved with the review of 2026-12-31:

- **Turning on**: a report about another mail host is refused, and so is one after which no family is left for mail.
- **IPv6**: a report in which its reverse DNS did not pass takes the address back before mail may leave.
- **Sources**: a stored address that is refused at the start makes sending count as off.
- **IPv6 watch**: it looks again at once after each `enable`.

## Review Triage Log

Independent review of 2026-12-31.

| Finding | What | Verdict | Severity | What was done |
| --- | --- | --- | --- | --- |
| 1 | `enable` says IPv6 is left out, and the watch allows it for up to an hour | patch | high | the report withdraws the address in the turn of the change, before the state is stored; a look under way does not give it back; each `enable` has the watch look again |
| 2 | with a source set, the watch never asks whether there is a route | patch | medium | the route is asked first, then the set address is preferred |
| 3 | without a route over IPv4 and with IPv6 left out, sending turns on and nothing can leave | patch | medium | `NoFamilyLeft`, which no override lifts |
| 4 | a stored source that is refused at the start reads as none, so mail leaves from an address nobody checked | patch | medium | sending counts as off, the status says why, and no value is taken until sending is turned off |
| 5 | a source the host does not have is blamed on the hosting provider | patch | low | a variant of its own, whose fix names the setting |
| 6 | the report does not say which mail host it is about | patch | medium | it does, and the server compares it |
| 7 | an IPv6 route that comes after `enable` was not checked for port 25 nor the lists | document | low | in the limits and in the operations page |
| 8 | the interval of the watch is transcribed | patch | low | the text of the command is made from the constant; the egress registry says "at intervals" |

## Design Notes

- **Why the command makes the checks.** The unit has `ProtectClock=yes`, which forbids the call that reads the state of the clock, and the server makes no contact on port 25 by itself (egress registry). Whoever may use the admin socket could override every check anyway, so a false report gains nothing.
- **Order.** It needs neither 5.1 nor 5.2, and comes before 5.4b, so no version can send without the gate. Until then the setting only shows in the status.
- **For 5.3:** while sending is off, a submission to a remote recipient should get a temporary refusal, since mail accepted then could only expire.
- **For 7.3:** it takes over the runs and keeps the setting, the names and the watch.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `host` -- expected: exit 0
