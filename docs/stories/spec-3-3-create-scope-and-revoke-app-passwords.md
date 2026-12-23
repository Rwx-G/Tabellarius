---
title: 'Story 3.3: Create, scope and revoke App passwords'
type: 'feature'
created: '2026-12-23'
status: 'ready-for-dev'
baseline_commit: '0246347'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/docs/stories/spec-3-1-sign-in-with-a-password-stored-as-an-argon2id-hash.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A device can only hold the account password, which opens everything, cannot be taken back from one device alone, and stops working on IMAP once 2FA is on. Nothing ends a session that a credential opened.

**Approach:** `auth` gains App passwords: random, labeled, scoped to protocols, stored as a keyed hash, checked before and without argon2id. Every sign-in returns a grant that ends when what it rests on is taken back. The acceptance criteria of story 3.3 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Secret.** At least 128 random bits from `crypto`, as a `RandomToken`-like text without look-alike characters, shown once in groups that are easy to type. What is presented is accepted with or without the separators and spaces, in either case. It is wiped, and no `Debug`, log, error, audit entry or journal row shows it.
- **Stored** as a keyed hash under a new `CredentialLabel`, with its key generation, scoped so that the hash of one account finds nothing for another. The rotation check of story 1.11 runs on it.
- **Lookup first.** What has the shape of an App password is looked up before any argon2id turn is asked for; a hit never waits for one. What misses, for any reason (unknown, revoked, other account, other scope, refused state), goes on through the path of a wrong password and costs the same. An account password that happens to have that shape still works.
- **Matrix.** An App password opens the protocols of its scopes and nothing else, with 2FA on or off; never a web sign-in, never an account that is not active, never an Administrator account. A scope is a `Protocol`; at least one is required. A new protocol belongs to no existing App password.
- **Limits**, in `types::limits`: how many App passwords an account may have, checked in `prepare`; the length of a label, which is one line of visible text. Two may have the same label; each has an id that is never given again, and commands name it by that id.
- **One batch** for a creation or a revocation and its audit entry. The entry names the id and the scopes, not the label, which is personal data.
- **Last use** (time, protocol) is in a journal table, one row for each App password, written at most once in a bounded time while a device signs in again and again. It goes when the App password goes.
- **Grant.** A successful sign-in returns, beside the account, a grant the session holds, and can wait on. It ends when: its App password is revoked; the account password it used is revoked or replaced by another (a rehash of the same password ends nothing); the account is suspended or closed. It is registered before the last read that decides the sign-in, so nothing taken back in between is missed. It is told after the commit. Its memory is counted in `types::limits`.
- Turning the grant into closed connections is the last task, once story 3.5 is on the epic branch.

**Never:**
- The Account portal, the notification of a creation (FR-21), 2FA enrollment, the rate limiter, the submission check end to end: other stories.
- A command that shows an App password again.
- The label or the secret on a command line where another user of the host reads it: the label may be, the secret is only printed.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | label, one scope or more | id and secret printed once | N/A |
| Create, bad input | no scope, unknown scope, empty or long label, control character | nothing stored | the reason |
| Too many | account at its limit | nothing stored | says so, names the limit |
| Closed account | create | refused; a suspended one is allowed, and signs in once resumed | the reason |
| List | several | label, scopes, creation, last use and its protocol, or never; the secret of none | N/A |
| Sign in | right secret, right scope, any grouping or case | signed in with every argon2id turn taken | N/A |
| Sign in | other scope, other account, revoked, suspended | the refusal of a wrong password, at its cost | same refusal |
| 2FA on | App password on IMAP | signed in | N/A |
| Key rotation | server DEK rotated | still signs in; the old generation retires only once no hash needs it | as for links |
| Revoke | in use by sessions | next sign-in refused; those sessions end, no other | N/A |
| Revoke | unknown id, or of another account | nothing changes | says there is none |
| Reset of the password | App passwords exist | they keep working; the command says how many there are | N/A |

</frozen-after-approval>

## Code Map

- `crates/auth/src/lib.rs` `Auth::authenticate`, `check`, `Attempt`; `accounts.rs` `Protocol`, `accepts_password`; `link.rs` the model of a keyed credential; `ops.rs` op family 10, next variant 7; `journal.rs`
- `crates/crypto/src/random.rs` `RandomToken`; `working.rs` `MacLabel`, `CredentialLabel` and their known answers
- `crates/store/src/test_families.rs` `KeyedLookupCase`; `crates/store/tests/fixtures/ops/`
- `crates/directory` suspension and closing: how `auth` learns of them is the choice of this story, along the edges of `layers.toml`
- `crates/admin/src/activation.rs` the routes to follow; `crates/tabellarius/src/{command_line,admin_client,lib}.rs`
- `crates/tabellarius/src/registry.rs`, `replay_tests.rs`, `fuzz/src/lib.rs`: the places an op is registered; `tests/e2e/sut/password.sh`

## Tasks & Acceptance

**Execution:**
- [ ] `crates/crypto` -- label with its known answer; the text form of the secret
- [ ] `crates/types/src/limits.rs` -- the limits above, and the memory of the grants
- [ ] `crates/auth` -- ops to create and revoke, table, lifecycle entries, journal of the last use, lookup, matrix, grant
- [ ] `crates/admin`, `crates/tabellarius` -- routes; `admin account app-password create|list|revoke`; `reset-password` says how many App passwords go on working
- [ ] tests -- each row of the matrix; every protocol iterated, never listed; a sign-in with every argon2id turn held; races of a revocation, a suspension and a new password with a sign-in; replay, golden fixtures, fuzz seeds, kill loop if the ops need it; e2e smoke creates, lists and revokes
- [ ] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-12 -- what is stored, what ends a session
- [ ] `crates/imap`, `crates/tabellarius` -- once 3.5 is merged: a session ends with `BYE` when its grant does

**Acceptance Criteria:**
- Given a flood of wrong passwords that fills the queue, when a device signs in with its App password, then it is answered without waiting for a hash
- Given a session open under each kind of credential, when one credential is taken back, then its sessions end and the others stay
- Given the data directory and the logs after the e2e run, when searched for the secrets created, then none is found

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
