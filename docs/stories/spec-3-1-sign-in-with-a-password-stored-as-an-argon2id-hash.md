---
title: 'Story 3.1: Sign in with a password stored as an argon2id hash'
type: 'feature'
created: '2026-12-23'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** An account can receive mail, but nobody can sign in to it: no credential exists.

**Approach:** A new crate `auth` is the only writer of credentials and the only door for sign-in: argon2id passwords, single-use Activation links issued at account creation and password reset, `auth::authenticate` with a default-deny matrix, and a journal of authentication events. The acceptance criteria of story 3.1 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Password.** NFKC, then 15 to 128 code points, then argon2id at `types::limits::PASSWORD_HASH_MEMORY_BYTES`, t=2, p=1 or above, stored as a PHC string. The rules apply when a password is chosen, never at sign-in. Plaintext passwords and tokens are wiped after use and have no `Debug` that shows them.
- **Same answer, same cost.** Unknown account, wrong password, refused state, refused protocol and full queue give one refusal. Any path that would skip the hash runs a dummy one at the current parameters, except the full queue.
- **Hashing** runs on the store's blocking pool behind `CONCURRENT_PASSWORD_HASHES` permits; a bounded number wait, the rest are refused at once. A caller that goes away does not free its permit before the hash ends.
- **Rehash on sign-in** replaces the hash only if it is still the one that was verified, so it never undoes a concurrent change.
- **Activation link.** 256 random bits; keyed hash under the new label `activation-link` with its generation; bound to a principal type; 72 hours; printed once as `https://<mail host>/activate#<token>`. Issuing replaces the earlier link. Redeeming checks again inside the writer's `prepare` that the record is still there, so two redemptions cannot both win. The link of a suspended or closed account is refused like an unknown one.
- **Password reset** leaves the current password working until the link is redeemed.
- **One batch.** `account create` commits the `directory`, keyring and `auth` ops and the audit entry together.
- **Journal.** Each success is a row. Failures are counted per account (or none), protocol and peer over each journal interval and stored as one row with its count, in a bounded number of rows per interval; past the bound they join one row without account or peer. This reconciles the epic with AD-12, which keeps single attempts out of storage. Rows hold the peer address for 30 days, then a pseudonym, then are deleted at 6 months (NFR-23). Logs carry only the daily pseudonyms (NFR-24).
- **Audit.** Issuing a link and setting a password are audited, without the link or anything derived from the password.
- **NFKC** comes from `icu_normalizer` 2.4, already in the tree through `idna` (owner, 2026-12-23).

**Never:**
- App passwords, the rate limiter, legacy hashes, the breached list, web redemption, TOTP verification, IMAP: other stories.
- A command or route by which an Administrator sets or reads a password.
- A secret in command line arguments, logs, errors, the audit log or the journal.
- A dependency outside the spine Stack table, other than those approved in this spec.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | `admin account create` | id, address and link printed once | N/A |
| Show | link pending | its expiry, never the link | N/A |
| Reset twice | two resets | only the second link works | N/A |
| Redeem | valid link, 15 code points | password set, link gone | N/A |
| Too short or long | 14 or 129 after NFKC | reason given, link still valid | password rule error |
| Bad link | used, expired, replaced, other principal type, garbage | one answer for all | one link error |
| 2FA on | redeemed after a reset | password only, seed and codes byte for byte | N/A |
| Accents | set composed, typed decomposed | signs in | N/A |
| IMAP, 2FA on | right password | refused | same refusal |
| Old parameters | right password | signs in, hash replaced | failure to store is logged, sign-in succeeds |
| Clock steps back | link near expiry | expiry measured on the store's high-water clock | N/A |

</frozen-after-approval>

## Code Map

- `crates/store/src/ops.rs:351` `OpFamily`, `:204` `JournalTable`, `:218` `KeyedHashColumns`; `crates/alert/src/ops.rs:118` a small family to follow
- `crates/store/src/test_families.rs:758` lookup over generations, `:798` reusable rotation test, `:927` and `:1016` journal prune and staged retention
- `crates/store/src/keyed.rs:135` `keyed_hasher` fixes `ServerTokenKey`: takes a label instead
- `crates/store/src/pool.rs:56` the only blocking pool, private: `Store` gains one public method that runs a closure on it
- `crates/crypto/src/working.rs:80` `MacLabel`; `tests.rs:791`, `:933` its closed list and known answers. No public source of random bytes: add one for tokens and salts
- `crates/tls/src/server.rs` `ServerTls::accept`: the proof comes from here. `Negotiated` has public fields and is not a proof
- `crates/directory/src/service.rs:559-588` `create_account`; the batch is open between `:582` and `:588`
- `crates/admin/src/accounts.rs:373`, `crates/tabellarius/src/admin_client.rs:308`, `command_line.rs:296` the create path
- `crates/tabellarius/src/admin_socket.rs:115` root and the service user only: unchanged, so `account activate` runs as one of them
- `crates/tabellarius/src/maintenance.rs:50-56` where prunes run; `metrics.rs:104` counters; `pseudonyms.rs:82` log pseudonyms
- `crates/tabellarius/src/registry.rs:83`, `replay_tests.rs:712`, `fuzz/src/lib.rs:180`, `store/tests/fixtures/ops/` every place a family is registered
- `layers.toml:104`, the AD-2 table of the spine, `deny.toml:102-106`

## Tasks & Acceptance

**Execution:**
- [x] `layers.toml`, spine AD-2 and AD-12 -- add the edge `auth -> tls`; state the journal rule for failures -- the proof type lives where TLS is established
- [x] `crates/tls` -- `TlsProof`, private field, obtained only from an accepted connection, with a `compile_fail` doc test beside a compiling one
- [x] `crates/crypto` -- label `activation-link`; random tokens and salts
- [x] `crates/store` -- label parameter of the keyed hasher; public entry to the blocking pool
- [x] `Cargo.toml`, `deny.toml`, `THIRD_PARTY.md` if it lists crates -- `argon2` 0.6.0 without default features; wrappers corrected if `cargo deny` refuses `argon2 -> password-hash`
- [x] `crates/auth` -- op family (credentials of a principal by kind, second-factor kinds included; pending links), journal table, hashing, matrix, `authenticate`, `activate`, issue, prunes, lifecycle entries with their op log residue
- [x] `crates/directory`, `crates/admin` -- account creation takes a hook that adds ops to its batch; `admin` passes the one of `auth`; reset and activate routes; expiry in `account show`
- [x] `crates/tabellarius` -- registry, prunes, failure counter, CLI: `admin account reset-password`, `account activate` reading link then password from standard input, without echo on a terminal (`termios` feature of `rustix`)
- [x] tests -- every row of the matrix; every protocol of the matrix iterated, never listed; key rotation of links; replay, golden fixtures, fuzz seeds; e2e smoke creates, activates and resets
- [x] `docs/operations`, `CHANGELOG.md` -- the commands and what is stored

**Acceptance Criteria:**
- Given a flood of sign-ins, when more arrive than may wait, then no more than the permitted hashes run and the store still commits
- Given a server stopped during a sign-in or a redemption, when it restarts, then the link is either unused with the old password or spent with the new one
- Given the data directory and the logs after the e2e run, when searched for the passwords and tokens used, then none is found

## Implementation Notes

First pass, what `auth` stands on:

- The public entry to the blocking pool was there since epic 2 (`Store::run_blocking`), contrary to the Code Map; it only gained tests: a panic is `StoreError::BlockingJobPanicked`, and the work goes on when its caller is gone, so a permit moved into the closure is held until the hash ends. The queue of the pool is unbounded: bounding those that wait is up to `auth`.
- `TlsProof::of(&ServerStream)` gives none while rustls says the connection is still in its handshake. It is neither `Clone` nor `Copy`, so a front-end borrows it.
- `keyed_hasher` takes a `crypto::CredentialLabel`, a closed list of its own that maps to `MacLabel`, so the audit, log and URL labels do not compile there.
- The label `activation-link` has the HKDF info `tabellarius activation link v1`, in the form of the others, and requires a scope: the type of principal, so a link for a User hashes to nothing an Administrator surface finds.
- `RandomToken` is text already (52 characters, the 256-bit form of `types`): `auth` hashes what the peer sends as it came and decodes nothing.
- `Directory::create_account` requires its last argument, `join`, so no caller creates an account without saying what goes with it. It runs with the turn held, so the token and its hash are better drawn before the call. A `join` that panics gives `ChangeError::Died`, with nothing committed.
- `KeyedLookupCase` has a `LABEL`, so `auth` runs the shared rotation check on its links.

Second pass, `auth` and what uses it:

- Three tables of `global.db` rather than one of credentials by kind: `auth_passwords`, `auth_second_factors` and `auth_activation_links`. A link has the columns of a keyed hash and an expiry, which the other two must not have; and an op that sets a password then has no statement that touches a second factor.
- The dummy hash has the current parameters, so an account whose hash is weaker than those answers faster until its next sign-in replaces the hash. No such hash exists today. Whoever raises the parameters, or imports hashes of another server (stories 6.x and 15.26), has to solve that difference first: it tells which addresses have an account.
- `authenticate` reads the directory snapshot, and a redemption reads it just before its batch: an account suspended in between gets its password, and cannot sign in with it.
- A full queue refuses a sign-in like a wrong password. For a redemption it is an error of its own, `Busy`: the holder has to know that the link is still good, and it says nothing about the link.
- A sign-in that succeeded stands when its journal row or its new hash could not be stored; the failure is logged.
- The key of the pseudonyms that replace addresses at 30 days is random, one for each day of events and held in memory alone. A restart between two prunes of the same day gives a second pseudonym to one address.
- The counts of the last interval are written at a clean stop, after the listeners ended; a kill loses at most that interval of failures.
- `account activate` redeems links of Users only. The audit entry names the local peer, root or the service user, since the holder has no other identity there.
- Every copy of a password or a link that the crates of this workspace make is wiped: the JSON of a request is written once, in memory of its size, and `SecretText` serializes from the memory it wipes. What hyper, axum and `serde_json` buffer is not: the bodies as they are read and written on both sides, the answer with the link included.
- argon2 and blake2 are optimized in the dev profile: a hash without it takes seconds, and the tests make many.
- Failures have a budget by the hour rather than by the day, 400 rows that name a peer and one for the others: the same bound over six months, and a flood hides the peers of the hour, not of the day. The count is read from the journal when an hour or a process begins, so a restart gives no new budget. The row of the others is dated from the start of the hour and updated in place.
- A sign-in counts as failed until it succeeded, by a guard, so a caller that leaves during the hash is in the metric and in the journal.
- What a sign-in was judged by (the hash, the second factor, the state) is read again before it succeeds, and for each refusal too. When the hash changed meanwhile the password is verified once more, so sign-ins that renew one weak hash together all succeed.
- An op and a row hold when a link was issued. One issued more than `ACTIVATION_LINK_ISSUED_AHEAD_MAX` ahead of the clock is refused, by the read and by `prepare`, is not shown as pending, and is deleted by the prune, whose limit is by the clock links are issued by and not by the mark: a store that does not trust a clock that is in fact right would delete each link at once.
- When the store did record a clock that ran ahead, its time stands still until the real one catches up, and a link lives that much longer, a month at most after a start (`WALL_CLOCK_FIRST_RAISE_MAX_JUMP`), and a day for each hour of a running server the clock was wrong (`WALL_CLOCK_JUMP_FOLLOWED`). That is the high-water clock the matrix asks for.
- The handlers of tokio stay for the life of the process, so the request of `account activate` runs under the same watch of the signals as the prompt; an interruption then says that the outcome is not known.
- Decision of the owner, 2026-12-23: a reset can revoke the current password at once (`--revoke-password`, `revoke_password` on the route); without it nothing changes. It is an op of its own, `RevokePassword`, in the batch of the link, with an audit entry `account.password.revoke` beside the one every link has, so a reader finds both by their action. It works on a suspended account, whose link works once it is resumed.
- A reset and a revocation close no session, for no protocol opens one yet. Story 3.5 (IMAP), then 11.3 (web), which open them, have to end those of an account whose password is revoked.
- The CLI has no JSON output, so the link is in the text alone.
- `password-hash` has `argon2` as its wrapper in both `deny.toml`; `argon2` keeps `auth`. `THIRD_PARTY.md` lists forks and copied code only.

## Spec Change Log

## Review Triage Log

Independent review, 2026-12-23. It found no way to sign in without the password.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A caller that leaves during the hash is neither counted nor in the journal | patch | A guard counts each sign-in as failed until it succeeded |
| 2 | A flood of failures fills the disk over six months, one IPv6 network counts as many peers, and a prune deletes without a bound | patch | A budget of rows by the hour, read again from the journal; peers by /64; bounded deletes. The bound on the disk is checked at compile time |
| 3 | A link issued while the clock was ahead works far longer than its lifetime | patch | The op and the row hold the time of issue; one from ahead is refused, not shown, and pruned |
| 4 | A reset or a second factor that lands during a hash does not stop that sign-in | patch | The hash, the second factor and the state are read again before it succeeds |
| 5 | A secret is copied in memory that nobody wipes when it is serialized | patch | It is serialized from the memory that is wiped. What the libraries buffer is stated in the threat model |
| 6 | Ctrl-C does nothing during the request, and Ctrl-Z leaves a terminal that shows nothing | patch | The request runs under the watch of the prompt; no key suspends while the echo is off |
| 7 | The search for secrets reads encrypted files, and two race tests depend on timing | patch | The decrypted tables and the operation log are searched; the races are ordered |
| 8 | A stored hash can ask for more memory than the budget counts | patch | It counts as one that cannot be read |
| 9 | Nothing says how to stop a stolen password, nor what an imported weaker hash would tell | patch | The procedure, the threat model and the notes say it; the owner chose `--revoke-password` |

## Design Notes

`TlsProof` lives in `tls` because a type any crate can build proves nothing: `types` could not keep its constructor private. `imap` never names `tls`; it passes on the proof the binary gives it, which `auth` re-exports.

Second-factor kinds exist in the format now since the redemption must be shown to leave them alone; nothing in production writes them before epic 11.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `audit`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
