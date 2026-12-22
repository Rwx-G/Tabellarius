---
title: 'Story 2.5: Manage Mailbox accounts from the CLI'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: '2846dc2'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A Hosted domain has no recipient: no account exists, and nothing creates the store of one.

**Approach:** Give `directory` the Mailbox accounts, `store` the mailbox tables of `account.db` with the six role Mailboxes, and join them with the first production intent. `tabellarius admin account` drives it.

## Boundaries & Constraints

**Always:**
- **Creation:** one `global.db` batch holds the `directory` op, the `store` keyring op (first DEK generation and blob-id key, both wrapped), the audit entry and the intent. The command answers once the account store exists with its Mailboxes. When only the batch committed, it says that the account exists and its store will be completed, and the sweep completes it at the next start or at the next run of maintenance, whichever comes first.
- **Intent handler:** idempotent on the intent id, quick, without waiting on anything: it runs synchronously while the store opens. The `directory` range joins `IntentKind::RANGES`, the kind and its handler join the registry of the binary.
- **Mailboxes:** Inbox, Junk, Sent, Drafts, Trash and Archive, each with its role under its RFC 9979 name and a UIDVALIDITY fixed at creation, resolved in `prepare`, never 0 and never reused in the account. The tables follow AD-7 (memberships, UID, MODSEQ, `highestmodseq`) only as far as this story writes them; story 2.9 adds the messages.
- **Addresses:** a local part is an RFC 5321 dot-string in lowercase ASCII [ASSUMPTION: no quoted local part and no internationalized one for an account], compared case-insensitively, without `+` (the separator of plus-addresses), and not a reserved one. An address belongs to one holder: account or, from story 2.6, Alias. Uniqueness is decided in the writer. Primary addresses in a domain that is not hosted are refused.
- **States:** active, suspended (still deliverable), closed (resolved as closed, address kept from reuse until destruction, epic 12). `undelete` gives back the state the account had when it was closed. The time of closing is stored, for the grace period of epic 12. Every impossible transition is refused, naming the state.
- **Rename:** the primary address changes; id, Mailboxes, UIDVALIDITY, quota and grants stay. The old address stops resolving and becomes free.
- **Attributes:** quota in bytes or none, stored and shown, not enforced (epic 12); Send-as grants, each an address refused outside the Hosted domains, stored for the submission of epic 8.
- **Domains:** the accounts, closed ones included, and the grants of a domain are among its uses, so its removal is refused and lists them. `admin domain add --postmaster-account <address>` and `admin domain set-postmaster` name the account, of any Hosted domain, that the reserved addresses of the domain resolve to. Without a choice, it is the first account created in the domain, set in the batch that creates it; until then they keep refusing temporarily. That account counts as a use too, and closing it is refused while a domain it serves so has another account that is not closed: name that one first. The last account of a domain can be closed; the reserved addresses then refuse temporarily again.
- **Audit and logs:** an account appears by pseudonym only, in entries, in log lines and in alerts; an address never does. The CLI shows addresses, since the Administrator asked for them.
- **Resolution:** the snapshot answers `Account { id, state }` for an exact address, beside the results of story 2.4, still rebuilt whole after each commit.

**Never:** no password, prompt or Activation link (3.1), no destruction (epic 12), no Alias, Catch-all or plus-address (2.6), no message table, no table of another crate read, no address in an op field that the audit log or a log line shows.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | valid address in a Hosted domain | account, store, six Mailboxes, id printed | N/A |
| Create twice, or two at once | same address, other case | one account | second refused, nothing committed |
| Create elsewhere | domain not hosted, reserved address, `+`, invalid local part | nothing committed | refused, naming the rule |
| Domain removed while an account is created | concurrent commands | either order, never an account without its domain | the later one is refused |
| Kill after the batch | before the account store exists | the sweep creates it once, with six Mailboxes | N/A |
| Kill during the follow-up commit | partial | the same, UIDVALIDITY unchanged | N/A |
| Account store cannot be created | disk full, permission | account exists, command says so, intent stays open and is retried | alert, by pseudonym |
| Suspend, resume, delete, undelete | every state | the transitions above | impossible ones refused |
| Rename | free address; taken address; same address | renamed; refused; no change | N/A |
| Quota | bytes, none, over the maximum | stored; removed; refused | N/A |
| Send-as | inside; outside; twice | stored; refused; refused | N/A |
| Remove a domain in use | accounts, grants, postmaster account | refused with the list | N/A |
| Restart | accounts stored | same snapshot before any listener opens | a row this build refuses stops the start, naming it by pseudonym |

</frozen-after-approval>

## Code Map

- `crates/directory` -- the domains of story 2.4: ops, snapshot, usage hooks, publication after commit.
- `crates/store/src/{keyring,intents,accounts,registry}.rs` -- `CreateAccountKeys`, `IntentHandler`, `start_intent`, `run_intent`, opening an account database, `DirectoryLayout`.
- `crates/types/src/{id,intent,family,lifecycle,limits}.rs` -- `AccountId`, `MailboxId`, ranges, families.
- `crates/audit` -- `Target` by pseudonym, actions.
- `crates/tabellarius/src/{registry,supervisor,command_line,admin_client,replay_tests}.rs`, `crates/tabellarius/tests/` -- wiring; the forced-kill loop and its harness.
- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md` -- AD-4, AD-5, AD-7, AD-9, AD-27.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- ids, families, the `directory` intent range, limits.
- [x] `crates/store` -- mailbox tables and ops of `account.db`.
- [x] `crates/directory` -- account ops, tables, snapshot, transitions, grants, postmaster account, intent kind and handler.
- [x] `crates/admin`, `crates/tabellarius` -- `admin account create|list|show|suspend|resume|rename|delete|undelete|set-quota|grant-send-as|revoke-send-as`, `admin domain` additions.
- [x] Tests -- one per matrix row, replay of both databases, golden fixtures, a fuzz target for the address parser, account creations in the forced-kill loop, a scan of the account store for the names of its Mailboxes and of the logs for addresses.
- [x] Spine if it differs, `CHANGELOG.md`, `docs/testing.md`.

**Acceptance Criteria:**
- Given the nightly forced-kill loop creating accounts, when the process is killed at random points, then every account whose creation was answered has its store, and each account has exactly one store with six Mailboxes.
- Given `sh scripts/check.sh`, `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` and `sh scripts/check.sh startup`, when they run, then they exit 0.

## Implementation Notes

- **Where.** `types::address` reads an address of a holder. `store::mailbox` holds the op family `mailbox` (code 8, 7 being story 2.7's) with the tables `mailboxes` and `mailbox_uid_validity`. `directory` gained `accounts` (ops 5 to 14, four tables of `global.db`), `account_store` (the intent handler) and `load` (the rows checked at the start). `admin` serves `/accounts`, `/accounts/{address}`, `/accounts/{address}/changes` and `/domains/{domain}/postmaster-account`.
- **Who decides.** A change is decided on the snapshot, which gives the audit entries and the next snapshot before the commit, and checked again in the writer. When the tables say otherwise than the snapshot, the change is refused (`DirectoryError::Outdated`) and nothing is committed. The accounts of a server change through one `Directory`, so that needs a second one over the same store.
- **The id of an account** is read before the batch, since its keys are wrapped for it, and the writer refuses to create it under another. The intent id is a MAC of it under the lookup key: alerts and logs show that id.
- **UIDVALIDITY:** the first one of an account is the time of the command in seconds, or one more than the last one set apart for the account before it when that is higher. It is resolved with the id, under the turn of the directory, checked by the writer and carried in the payload of the intent, so a completion at a later start gives the same values. The last one given in the account is kept in its store too, so a Mailbox destroyed later does not give its value back.
- **The flow that creates a store has no run window** (`IntentHandler::EXPIRES`). Its one op changes nothing on an account that has the Mailboxes it asks for, so it can run again when the record of its application is gone.
- **An account without its store** is told by the open intents and the store itself: `AccountSummary::store_ready`, in the list, in `show` and in the summary of a postmaster account. When the store is there and only the completion of the intent failed, `create` says that the store is ready.
- **Send-as grants:** at most `SEND_AS_GRANTS_MAX` per account. A grant may name a reserved address, one that no account has, or the address of another account, not that of the account itself. An address with a grant is given to no account, by `create` or `rename`, until its grants are revoked, those of the renamed account included.
- **Quota:** 0 is a quota, not the absence of one; the most is `ACCOUNT_QUOTA_MAX_BYTES`.
- **A closed account** takes `undelete` and `revoke-send-as` only: a grant holds back the removal of a domain that may be another's, the rest waits for its destruction.
- **Postmaster account:** an account also becomes the one of its domain when it is undeleted, or renamed into the domain, while that domain has none that is open. A suspended account can be chosen, a closed one cannot. Closing one is refused while another account can serve a domain it serves, and the refusal lists those domains: for its own domain another account of that domain, for any other another account of the server, neither closed.
- **Asking for what is already so** (same address, same quota, same postmaster account) commits nothing, records nothing, and the command says `already`. A transition to the state the account is in is refused, as the matrix asks.
- **`create` exits with 0** when the store is not ready yet, with a note on standard error: the account exists. Standard output is the same line in both cases.
- **`/accounts` is paged** by id, which a rename does not move; the CLI asks for all pages and sorts by address.
- **Alerts:** the maintenance raises one for each flow its own run left open, not only for those of the start, and passes the reason through the filter of the logs, since it holds the path of the account store. The texts of `IntentLeftOpen` and `IntentsLeftOpen` no longer say `at the start`. The text of an open `IntentLeftOpen` follows its reason (op `RewordAlert`). The other alerts keep theirs: some hold a figure that moves at each check, each of which would be stored, and `DnsValidationUnavailable` sends to `admin dns status` for the current reason.
- **Audit:** an entry of a rename, a grant or a revocation names the addresses by pseudonyms made for the account the entry is about, in `audit_address_pseudonyms`, whose rows go in the op that deletes the pseudonym of the account. `RecordEntry` is at version 2 for it: version 1 is released, still decodes and its fixture stays. An address of another account that is granted is linked to the account that gets the grant, so its row goes with that one, not with its holder: epic 12, which destroys accounts, decides whether it must. `domain.postmaster.set` has pseudonyms as values. A closed postmaster account that comes back gets no such entry: the choice did not change.
- **The host set** is published only when it changed, so an account wakes none of its readers.
- **Tests:** the forced-kill loop of accounts is `crates/directory/tests/durability.rs`, in the `kills` tier, because `store` cannot depend on `directory`. The data set of the startup tier now has accounts made by `directory`, with their Mailboxes.

## Spec Change Log

- **RFC 9979 and the roles.** The frozen block gives the roles their RFC 9979 names. The six roles are older entries of the same IANA registry (RFC 6154, RFC 8621); RFC 9979 adds others. The names stored are those of the registry, in lowercase, as JMAP gives them.
- **Removing a domain that has a postmaster account.** Every domain that had an account has one, and it counts as a use, as asked. No command takes the choice back and no account is destroyed before epic 12, so until then such a domain cannot be removed. Naming an account of another domain changes which account, not that there is one.
- **The choice of a postmaster account is no use of its domain** (review of 2026-12-22, in place of the entry above and of `That account counts as a use too` in the frozen block). It goes with the domain, so a domain added by mistake with `--postmaster-account` can be removed. Accounts, closed ones included, and grants still hold a domain back.
- **Closing a postmaster account** (same review). The frozen block refuses it while a domain it serves has another account that is not closed. For a domain other than its own, any other account of the server that is not closed now counts, since any can serve it.

## Review Triage Log

Loop 1 (2026-12-22): Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V).

| Finding | Decision |
| --- | --- |
| E2: the entry of a new account directory is not synced in its parent | patch in `store` |
| B5, E1, V-other: an account store is not tried again after 30 days | patch: this flow has no window |
| E7, E8, E9: what the alert, the answer of `create` and `show` say of a store that is not there | patch |
| B2, E4, E5: a Send-as grant passes to the next holder of the address | patch: refused until the grants are revoked |
| B1: a domain that has a postmaster account can never be removed | patch: the choice goes with its domain and is no use of it (Spec Change Log) |
| B3: closing an account can leave another domain without a postmaster account | patch: refused while another account can be named |
| B4: an entry of a rename or a grant does not say which address | patch: keyed pseudonyms (AD-18) |
| B8, E3: two accounts created in one second share their UIDVALIDITY | patch |
| E6: a quota is removed by a request that names none | patch |
| V1 to V6, B9: behavior no test holds | patch, V6 included |
| B7: the kill loop passes when its name matches no test | patch |
| B10, B11, B12: false or stale sentences | patch |
| B6: plus-addresses | no change of code: story 2.6; the comment says so |
| E10: ids given again after an older `global.db` is accepted | acceptance criterion of story 13.6, the only one that accepts one |

## Design Notes

- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
