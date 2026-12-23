---
title: 'Story 3.4: Rate-limit authentication with one limiter for every protocol'
type: 'feature'
created: '2026-12-23'
status: 'ready-for-dev'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/docs/stories/spec-3-1-sign-in-with-a-password-stored-as-an-argon2id-hash.md'
  - '{project-root}/docs/stories/spec-3-3-create-scope-and-revoke-app-passwords.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nothing slows down whoever guesses passwords, and a flood of guesses takes every turn to hash, so the owners of the accounts are refused as well.

**Approach:** One limiter inside `Auth::authenticate`, asked before any hash, keyed by source network and by the address typed. The acceptance criteria of story 3.4 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Keys.** The source is the /24 of an IPv4 address or the /64 of an IPv6 one, of the client a trusted relay names when there is one. The account key is the address as typed, normalized, whether an account has it or not, so that a limit tells nobody which accounts exist.
- **What counts.** A sign-in is charged to both keys before its password is looked at and given back if it succeeds or if the server could not tell. Sign-ins at the same moment therefore cannot pass a limit together. The same wrong password for the same address from the same source, tried again, is charged once: a device with an old password is no guesser and does not shut its network out.
- **Rate.** A burst, then one more attempt each interval. Defaults in `types::limits`, with their reason: 20 then one a minute for a source; 50 then one a minute for an account. Settings change them within bounds, and are marked as weakening security.
- **Known sources.** A source with a success for the account within 30 days (a setting, no longer than the journal keeps addresses) is spared the limit of the account, not that of the source. They are read back from the journal of sign-ins at start. A success with an App password makes a source known too.
- **App passwords** are looked up before the limiter is asked, and a hit is never limited. A miss is charged like a wrong password.
- **Successes** cost a write each, and an App password costs no hash: a client that signs in again and again could fill the journal and keep the writer busy. The sign-ins that succeed for one account from one source, through one protocol, are one row for each hour, with their number and the time of the last. Past a rate no client needs, they are limited like the others, in a count of their own that no wrong password feeds.
- **Answer.** A limited sign-in is told so, with how long to wait: another error than a refusal, so that a client does not ask its owner for another password. It is given without a hash and without looking at the password, and is the same for an address without an account.
- **Bounded memory.** Tables of a fixed size, in the budget of `types::limits`, under keys made with a random key of the process. A full table drops the key nearest to being forgotten, so many new sources do not free one that is limited.
- **Ephemeral.** Nothing of the limiter is written. A limited attempt is counted by a metric (protocol, source or account; no account label) and as a failure of the journal.
- The clock is the monotonic one.

**Never:**
- `governor`: it cannot look at a limit without using it up, cannot give an attempt back, and its keyed store has no bound. The spine and the epic are corrected with this story.
- A lock that needs an Administrator to lift it, a CAPTCHA, a delay that holds a connection or a turn to hash.
- The web sign-in and the redemption of a link over the web (epic 11): the limiter only has to be usable there by the source alone.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Source over its limit | failures across every protocol | next attempt limited on each protocol, whatever the address | wait given |
| Account over its limit | failures from many sources | new source limited; known source and App password sign in | wait given |
| No such account | same number of failures | the same answers at the same moments | N/A |
| Right password while limited | any | limited; nothing tells it was right | wait given |
| Old password retried | same address, password, source | one charge | refusal |
| Parallel attempts | more than the burst at once | no more than the burst reach a hash | wait given |
| Caller leaves mid-hash | any | charge kept | N/A |
| Server cannot tell | store error, full queue | charge given back | as today |
| After the wait | one interval | one more attempt | N/A |
| Table full | more sources than it holds | limited sources stay limited | N/A |
| Restart | limits reached | forgotten; known sources still known | N/A |
| Setting changed | lower or higher | holds at once | bounds refused |

</frozen-after-approval>

## Code Map

- `crates/auth/src/lib.rs` `authenticate`, `Attempt` (the guard that already counts a caller who leaves); `journal.rs`
- `crates/types/src/peer.rs` network prefixes, `limits.rs` the budget: under 860 KB are left at peak, room for both tables included
- `crates/tabellarius/src/settings.rs` settings; `metrics.rs`; `imap.rs` the answer on IMAP
- `scripts/check.sh` tiers `burst` and `throughput`: the model of the flood and of the timing test; `.github/workflows/` the nightly

## Tasks & Acceptance

**Execution:**
- [ ] `crates/types` -- limits, IPv4 prefix, budget line
- [ ] `crates/auth` -- the journal of the sign-ins that succeed, by the hour (question of 3.3)
- [ ] `crates/auth` -- limiter as a module of its own, known sources, new error, property tests of the rate against a simple model
- [ ] `crates/tabellarius` -- settings, metrics, wiring; `crates/imap` -- the answer, with a response code
- [ ] `crates/tabellarius/src/imap.rs` -- a sign-in that cannot be judged is an error in the log once in a while, not each time: any peer can repeat it while the store fails (review of 3.5)
- [ ] `scripts/check.sh`, nightly workflow -- a tier for the flood (1,000 attempts a second for a minute, 2 cores: memory, answers of a session within a second) and for the timing of an unknown address against a wrong password
- [ ] spine AD-12 and Stack, `docs/prd/epics.md`, threat model, `docs/operations`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given one account and one address without any, when the same sequence of guesses is sent to each, then answers and waits are equal
- Given a flood from one source that keeps the queue of hashes full, when its limit is reached, then other sources sign in at the usual speed

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `burst` and the new tier -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
