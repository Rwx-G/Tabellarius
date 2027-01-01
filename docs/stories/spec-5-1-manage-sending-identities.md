---
title: 'Story 5.1: Manage Sending identities and their credentials'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-3-3-create-scope-and-revoke-app-passwords.md'
  - '{project-root}/docs/stories/spec-2-6-resolve-aliases-catch-all-and-plus-addresses.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** An application that sends mail needs an account today, with a Mailbox it never reads and a password that opens more than sending.

**Approach:** A new crate `identity` owns the Sending identities. `auth` owns their credentials and signs them in on submission alone. The criteria of story 5.1 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Name.** It is the login: 1 to 64 ASCII letters, digits, `-`, `_`, `.`, a letter or digit at both ends, stored in lowercase; no `@`, so never an address. Unique. Name and type never change. After a deletion the name is free, the id is not.
- **Allowed sender.** `local@domain`, at least one. The domain, typed in Unicode or DNS form, is itself a Hosted domain: a subdomain is not covered by its parent. The local part follows `Address`, with `+` allowed, in lowercase, and at most one `*`, for any run of characters, even empty.
- **Source.** An address or a CIDR network; IPv4 mapped into IPv6 becomes IPv4. Refused: host bits set, a prefix of 0, a mapped network shorter than 96 bits, what no host has. No source means any address.
- **Limits**, in `types::limits`: 128 identities, each with 32 senders, 32 sources, 8 credentials; 1 to 100,000 recipients a minute, hour or day, 1 to 100 a message, with the defaults of FR-48; an expiry in the queue of 1 hour to 7 days, 5 days by default (FR-41). None is unlimited. The snapshot has its line in `MEMORY_BUDGET`.
- **Changes.** Senders, sources, limits and expiry can be replaced, a list as a whole. `prepare` decides: name free, domains hosted, counts. One change at a time, run to its end without its caller and published after the commit, as in `Directory`.
- **Who signed in.** `Authenticated` holds a `Holder`: an account with its `PrincipalType`, or a Sending identity. `PrincipalType` gets no variant: an identity has no password, link or second factor. IMAP refuses a holder that is no account.
- **Sign-in.** `auth` finds a name through a trait of its own, `SendingIdentities`, which `identity` implements: the id of a name, whether it admits a client address, whom to tell when it stops. The secret is that of an App password, under its own `CredentialLabel`, keyed for the identity. Lookup, renewal of the hash, last look and cost of a miss share the code of App passwords.
- **Matrix.** Submission alone, for an active identity, from an allowed source. Everything else ends as a wrong password does.
- **Batches.** `identity` holds its turn and asks `auth`, which commits a new or revoked credential with its audit entry. A deletion is one batch: the identity, all its credentials, one entry.
- **Grants** end when the credential is revoked, the identity suspended or deleted, or its sources changed.
- **Trace.** A right secret that signs in, or is refused for the state, source or protocol, is recorded in a new journal table: identity, credential, outcome, protocol, peer; one row an hour for each, bounded for each identity, kept and pseudonymized as sign-ins are. The last use in the list of credentials is read there.
- **Audit.** Entries name the identity by id and name, a credential by id, with the type, limits and numbers of senders and sources, never an address or a label. Removing the last source weakens security. The help says that the name stays in the log.
- **FR-9.** `identity` gives the `UsageHook` that `directory` has already: the refusal to remove a domain names the identities.

**Never:**
- A submission listener, the check of a sender or the count of recipients (5.3); a Suppression list (5.10); key rings and DKIM keys (5.5, 5.9). No empty function, table or column for them.
- A changed schema of an existing table: `store` creates tables and alters none.
- A command that shows a secret again, or takes one as an argument.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | name, type, one sender | active, default limits, any source | N/A |
| Bad input | no sender, `*@*.example.org`, `a*b*@example.org`, `192.0.2.5/24`, limit 0 | nothing stored | the reason |
| Domain not hosted | also a subdomain of a hosted one | nothing stored | names the domain |
| Name taken | in another case | nothing stored | says so |
| Same source | `::ffff:192.0.2.1` and `192.0.2.1` | one source | N/A |
| Add a credential | active or suspended | id and secret shown once | past the limit, says so |
| Sign in | right secret, submission, allowed source | the identity, no hash waited for | N/A |
| Sign in | IMAP, JMAP or DAV; suspended; other source | recorded | the refusal and cost of a wrong password |
| Sign in | secret of another identity or an account; unknown name | not told apart | same refusal |
| Suspend, resume | sessions open | they end; then the same secret works | suspended twice: nothing changes |
| Delete | credentials in use | sessions end, no credential left | unknown name: says there is none |
| Remove a domain | an identity sends from it | refused, identity named | works once no sender is in it |

</frozen-after-approval>

## Code Map

- `crates/directory/src/service.rs` the model of a service with its turn and snapshot; `ops.rs` `UsageHook`, `Uses`, private `hosted`
- `crates/auth/src/`: `app_password.rs` (`find_by`, `rehash`, `label`), `grant.rs` (keys by account), `accounts.rs` (matrix, trait), `limiter.rs` `succeed`, `journal.rs`, `ops.rs` (family 10, next variant 10)
- `crates/crypto/src/working.rs` `MacLabel`, `CredentialLabel`; `crates/types/src/`: `family.rs` (next code 14), `id.rs`, `lifecycle.rs` `LifecycleEvent`, `address.rs` `check_local_part`, `peer.rs`
- `crates/audit/src/` `Action`, `Target`; `crates/admin/src/app_passwords.rs`, `aliases.rs`
- `crates/tabellarius/src/supervisor.rs` the empty `usage`, `Auth::new`; `imap.rs`, `registry.rs`, `replay_tests.rs`, `fuzz/src/lib.rs`, `crates/store/tests/fixtures/ops/`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- first, in a commit of its own that 5.2 waits for: the id of a Sending identity and the op family
- [x] `crates/types`, `crates/crypto` -- the other ids, limits, lifecycle events, sender and source types, label with its known answer
- [x] `crates/directory` -- a public check, for a `prepare`, that a domain is hosted
- [x] `crates/audit` -- actions and target
- [x] `crates/auth` -- `Holder`, trait, ops (create, revoke, rehash, revoke all of an identity), table, journal table, grants and success counts by holder
- [x] `crates/identity` -- ops, tables, snapshot, service, hook; depends only on the crates of its row that it uses
- [x] `crates/admin`, `crates/tabellarius` -- routes; `admin sending-identity create|list|show|change|suspend|resume|delete` and `credential create|list|revoke`; wiring
- [x] tests -- each row of the matrix; every protocol iterated; races of a revocation, suspension, deletion and domain removal with a sign-in or a creation; key rotation; replay, fixtures, fuzz seeds; e2e smoke
- [x] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4 and AD-12

**Acceptance Criteria:**
- Given an account and an identity with the same number as id, when one signs in, is limited or stopped, then the other is not touched
- Given a store of the version before, when the server starts, then its accounts and App passwords work and identities can be created
- Given the data directory, the logs and the audit log after the e2e run, when searched for the secrets created, then none is found

## Implementation Notes

- **What App passwords and credentials share** is in `crates/auth/src/secret.rs`: label, draw, keyed hash, look-up under each key generation, rehash. A kind differs by its label, table and holder.
- **A login without `@`** is looked for among the identities, whatever the protocol, and only there: the address of an account always has one. `auth` refuses every protocol but submission, so IMAP is never handed such a holder; its front-end refuses it all the same, since the match has to be complete.
- **A right secret that is refused** (other protocol, suspended, other source) goes on as a wrong password, hash included. It waits in memory with those of its interval, and `Auth::run` and `flush` write them as they do the failures, in `SENDING_SIGN_IN_ROWS_PER_HOUR` rows an hour for each identity and as many again at most; the last use is read among the rows that signed in.
- **A commit whose outcome is not known** (`StoreError::nothing_persists` is false) is answered as such. A suspension or a deletion holds in memory all the same, and a change of the sources ends the sessions, until the next start tells what is stored; the database takes no write before that, so nothing can be asked again meanwhile. `Directory` does the same for accounts.
- **Memory.** `SENDING_IDENTITIES_BYTES` is taken out of `PROCESS_BASELINE_BYTES`: the ceiling of NFR-2 has only some 50 KB left, so another line of the budget needs a share of its own to be found.
- **Lists.** At most `SENDING_IDENTITIES_MAX` identities fit one answer of the admin API, which a constant assertion holds, so the list has no pages.
- **Audit.** The removal of the last source is marked as weakening security; the creation of an identity without one is not, since nothing was closed before, and its entry says `sources: any`.
- **Sign-ins through the real services** are tested in `crates/tabellarius/src/sending_tests.rs`: `identity` may not depend on `tls`, whose proof a sign-in needs. The store of the version before is one whose new tables were dropped.
- **Fuzz seeds.** A thirteenth op family moves the choice of a family in every seed of `op_payload`, so all of them change.
- **Limits.** No listener takes submission before 5.2 and 5.3: over the network nothing signs in with a credential yet, and the e2e run creates, lists, revokes and searches them without a sign-in.

## Spec Change Log

- 2026-12-31, review: "published after the commit" (Changes) has one exception. A suspension or a deletion whose commit failed without telling whether it is stored is published too, and the grants end. The frozen lines are as they were approved.

- 2027-01-01, owner: the default is 50 recipients a minute, not 30, so that a message of 50, the other default, can be sent.

## Review Triage Log

2026-12-31, independent review; none of high severity, all fixed:
- **A right secret that is refused waited for the journal**, whose commit a wrong one never makes: the time told that the secret is good. The refusals wait in memory (`SENDING_REFUSALS_PER_INTERVAL`), and all of them are counted, where the limiter let some go unrecorded before. Test: `a_right_secret_that_is_refused_commits_nothing_itself`.
- **The help did not say what the name of an identity is and that it stays in the audit log**: `clap` drops the documentation of the type a variant holds and of a flattened field. Moved to the variants, with a test on `--help`. The same was lost for accounts, App passwords, Aliases and three commands of `spam`, repaired apart.
- **A commit that may be stored was answered "not changed"** and stopped nothing. See the notes. Test: `what_a_commit_may_have_stopped_is_stopped_until_the_next_start`, and for accounts, apart, `an_account_that_may_be_stopped_is_until_the_next_start`.
- **"never used" was said of a credential whose last use was pruned**: it is "no use on record", and the guide says how far back the record goes.
- **The rows past those of an hour rested on a count nobody checked**: asserted in `auth`, where the protocols and the outcomes are seen.

## Design Notes

- **For 5.3:** a sender matches without quotes and case; `*` matches ASCII only. Limits are read at each transaction. Limits that allow more recipients in a message than in a minute let such a message never pass, so 5.3 refuses it for good, and `create`, `change` and `show` say when the limit of a message is above another.
- **For 5.2, 5.9, 5.10:** they keep the id, so a new identity with an old name inherits nothing. Queued mail does not ask for the state of its identity. The Suppression list is in `queue.db`: its removal follows the deletion through an intent.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
