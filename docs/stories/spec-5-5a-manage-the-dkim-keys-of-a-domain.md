---
title: 'Story 5.5a: Manage the DKIM keys of a domain'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-1-manage-sending-identities.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A Hosted domain has no DKIM key, so nothing can sign its mail.

**Approach:** `identity` keeps an Ed25519 and a 2048-bit RSA key for each domain, usable only through a handle of `crypto`. Commands create them, print their DNS records and rotate them. The criteria of story 5.5 in `docs/prd/epics.md` on keys, rotation and import apply, as read here; 5.5b signs.

## Boundaries & Constraints

**Always:**
- **Handle.** `DkimKey`, a type of its own: the types of `SigningKey` are offered for certificates. It gives its type, size and public key, and signs a SHA-256 digest: RSASSA-PKCS1-v1_5, or Ed25519 over the digest (RFC 8463). Sealed under the server DEK for its row, and again when the DEK rotates, as the keys of `acme`. Generated on a blocking thread, never in the writer.
- **States**, of one key:
  - *waiting*: made, record to publish, signs nothing;
  - *signing*: confirmed;
  - *retired*: signs nothing, its private key deleted by the op that retires it. Its record stays in the DNS for 7 days more (`types::limits`): what it signed may wait that long in the queue of a relay.
- **One rule.** A key signs once its record is confirmed, the first keys of a domain too. For each type, a domain has at most one key waiting and one signing.
- **Commands**, `tabellarius admin dkim`:
  - `create <domain>` makes a key of each type the domain has neither waiting nor signing, so an Ed25519 key beside an imported RSA one;
  - `rotate <domain>` makes one of each type, while the old ones go on signing; refused while a key waits;
  - `confirm <domain>` has every waiting key sign and retires the signing key of the same type, in one batch;
  - `discard <domain>` deletes the waiting keys;
  - `show [<domain>]` gives selector, type, size, state and record of each key, and of a retired one the date from which its record can go. Without a domain: all of them, by pages.
- **Check of `confirm`.** Each authoritative nameserver is asked, without a cache. A record is right when a signature of a random probe, made by the key, verifies under it, with exactly one record at the name. One missing, wrong or silent refuses the whole command and says which server has what. `--unchecked` passes over that, and the audit entry says so.
- **Selector.** `tab<YYYYMMDD>-<type>`, the UTC date and `ed25519` or `rsa`. When a key of the domain has it, in any state, `tab<YYYYMMDD>-2-<type>` and so on. Each key has its own. A name too long for the DNS refuses the command.
- **Record.** `<selector>._domainkey.<domain>`, domain in DNS form: `v=DKIM1; k=<type>; p=<key>`, the RSA key as SubjectPublicKeyInfo, the Ed25519 one as its 32 bytes. Printed as the line of a zone file, in strings of 255 bytes at most that join without a space, and as one value for the forms of DNS providers. The API gives name, strings and value. Same key, same text.
- **Import.** A function without effect reads one PEM block, `PRIVATE KEY` or `RSA PRIVATE KEY`, of 16 KiB at most, into buffers that are wiped. It returns a key or the reason. A second call stores the key as signing, for its record is published. The selector is kept as given: labels of letters, digits and inner hyphens, compared without case.
- **Short RSA keys.** `aws-lc-rs` signs with 2048 bits or more. Under that, the answer is the flag of FR-40 (rotation prompt; under 1024 bits also "rejected by Gmail") with the size, and the key is not stored. Over 4096 bits it is refused: verifiers need not read it (RFC 8301).
- **Removal of a domain.** Keys do not hold it back. They belong to the id of the domain, count only while it is hosted, and are deleted after its removal, or at the next start. The help of `domain remove` says that adding it again needs new records.
- **Changes** run as those of 5.1. `prepare` checks that the domain is hosted, and the states.
- **Limits.** 8 retired keys for each domain; one past its date is deleted by the next `rotate`, and at the limit `rotate` says from when it works. The open handles have their line in `MEMORY_BUDGET`.
- **Audit.** Create, rotate, confirm, discard and import: domain, selectors, types.
- A key that does not open is shown as unusable, signs nothing, and is replaced by a rotation. It is never deleted silently.

**Never:**
- A signature of a message, the alert for an unsigned domain (5.5b); other DNS records (epic 7); a screen (epic 11); an import command (epic 6).
- A private key in an answer, a log, an argument or an error; an export.
- A rotation by itself, on a schedule or because DNS shows the record.
- A new external dependency, or a new edge in `layers.toml`.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | no key | two keys waiting, two records | N/A |
| Create again | both types there | nothing changes | says so, names `rotate` |
| Confirm | records on every nameserver | both sign | N/A |
| Confirm | one nameserver late, or two records at a name | nothing changes | names server and record |
| Confirm | split DNS, `--unchecked` | both sign | audited as unchecked |
| Rotate | both sign; a second time that day | two more wait, the old ones sign; other selectors | N/A |
| Rotate | a key waits | nothing changes | names `confirm` and `discard` |
| Confirm a rotation | records there | new keys sign, old private keys gone, date shown | N/A |
| Import | RSA of 2048 bits, PKCS#1 or PKCS#8 | selector kept, signs | N/A |
| Import | RSA of 1024 and of 768 bits | flagged with size, not stored | rotation prompt; Gmail |
| Import | `ENCRYPTED PRIVATE KEY`, or `Proc-Type: 4,ENCRYPTED` | not stored | "encrypted: decrypt it first" |
| Import | EC key, two blocks, cut, no PEM, too long | not stored | its own reason, no byte of the key |
| Import again | same selector and key, even retired | nothing changes | N/A |
| Import | same selector with another key, or a key of that type signs | not stored | names the selector |
| Remove a domain | keys sign | removed, keys gone; added again it has none | N/A |

</frozen-after-approval>

## Code Map

- `crates/crypto/src/signing.rs` the model of the handle; `blob.rs` `seal_item`
- `crates/store/src/keyed.rs` `seal_signing_key`, `SealedSigningKey`; `ops.rs` `KeyedHashColumns`, which holds a DEK generation back
- `crates/acme/src/stored.rs` `reseal_accounts`; `job.rs` deletion of what belongs to a removed domain; `dns01.rs` record as a zone line, what servers lack
- `crates/identity` from 5.1: ops, turn, snapshot; the public check of a Hosted domain in `crates/directory`
- `crates/dns/src/authoritative.rs` `published_text`: `DNS_TXT_CHARACTERS_MAX` cuts a record at 64 characters; `mail_auth.rs` the user of the fork
- `third_party/mail-auth-tab/src/crypto/mod.rs` `VerifyingKey::verify_bytes`; `src/dkim/parse.rs` the parser of a key record
- `crates/dnscheck/src/lib.rs` `Verifier`; `crates/admin/src/domains.rs`; `crates/tabellarius/src/command_line.rs` `DomainCommand`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits, selector type
- [x] `crates/crypto` -- `DkimKey`: generate, seal, open, sign a digest, public key; reading of a PEM key with its size, also under 2048 bits
- [x] `crates/store` -- seal and open a `DkimKey`
- [x] `crates/audit` -- actions
- [x] `crates/identity` -- table, ops, service, record text, import, sealing again, deletion after a domain
- [x] `crates/dns` -- whether the record each nameserver has verifies a probe, judged before the text is cut
- [x] `crates/dnscheck` -- the check of `confirm`
- [x] `crates/admin`, `crates/tabellarius` -- routes, commands, wiring
- [x] tests -- each row of the matrix; races of `confirm`, `rotate` and a domain removal; DEK rotation and retirement; replay, op fixtures; signatures against RFC 8463, appendix A, and OpenSSL; fuzz target of the PEM reader
- [x] e2e -- create, publish in the zone of the harness, confirm
- [x] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a printed record in a zone file, when the nameserver of the harness serves it, then its strings join into the value shown
- Given the data directory, logs and answers after the e2e run, when searched for the private keys, then none is found in clear
- Given a kill during `confirm`, when the server starts again, then either the old keys sign or the new ones, never none

## Implementation Notes

Part one, which needs nothing of story 5.1:

- **`types::dkim`.** `DkimKeyType`, `Selector` (kept as written, compared without case; `Selector::of_day` makes the dated ones), `DkimRecord` (name, strings, value, line). The name of a record is checked against the length of the DNS when the record is made.
- **`crypto`.** `DkimKey` signs a digest and never leaves; `DkimPublicKey` is what a table keeps, and gives the text of the record even when the private key is gone or does not open. `DkimKey::from_pem` is the function without effect of the import: its refusals are `DkimKeyRefused`, whose `ShortRsa` is the flag of FR-40 with the size. The size is read by a small reader of DER, since `aws-lc-rs` refuses a short key without it. A sealed key has a label of its own in its context, so no item of another kind opens as one.
- **`store`.** `seal_dkim_key` and `open_dkim_key`, beside those of the other signing keys.
- **`dns` and `dnscheck`.** `DkimKey::probe` signs random bytes; `Dns::published_dkim_record` gives what each authoritative nameserver has, judged on the whole records by the parser and the verifier of the fork; `dkim_records_lacking` says in words what lacks. An alias all nameservers have is followed. The fork got `DomainKey::verify_bytes`.
- **Any TXT record at the name counts** for "exactly one record", one of another kind too.
- `crypto` names `base64`, which the workspace has already.
- **Test keys.** `crates/crypto/tests/fixtures/dkim-keys.txt` has private keys OpenSSL made for the tests alone.

Part two:

- **`identity::DkimKeys` reads the store at each look** and keeps no copy of the table, unlike the Sending identities: a mail server with a thousand domains has no thousand open keys, and a commit whose outcome is not known needs no repair, for what the store says is so. Only the keys of the domains that sent last stay open, `DKIM_OPEN_DOMAINS_MAX` of them; every change of keys empties that, and what was read before a change is not put there after it. The Design Note for 5.5b that says "the snapshot gives" reads: `DkimKeys::signing` gives.
- **Ops of a family that exists.** They join those of the Sending identities. A change is decided under a turn of its own and the `prepare` of its op looks again, by the id of the domain, so a removal in between refuses it.
- **Room for retired keys** is asked for when keys are made or imported, not when they are confirmed: a confirmation is never refused for it.
- **A key that waits and does not open** refuses `confirm`, and `discard` takes it away.
- **Keys of a removed domain** are deleted by the command that removes it, and by a job that runs at the start and after each change of the domains, which also seals the keys again under a new server DEK, one at a time, since a server may have any number of them.
- **The API** gives the line of the zone file too, beside name, strings and value.
- **The e2e scripts** publish over TCP, since the record of an RSA key may not fit in a datagram.

## Spec Change Log

## Review Triage Log

Independent review of part one: nine findings, none high, all fixed.

| Finding | Resolution |
|---------|------------|
| A record that receivers ignore is judged right: `h=` without sha256, `s=` without `*` or `email`, `t=y` | The fork says whether a record allows SHA-256 and mail, and its parser notes a tag that names nothing it knows; `t=y` has a text of its own |
| The check may take longer than the request that waits for it | The nameservers are resolved and asked at once, within `DKIM_RECORD_DEADLINE`, held under `ADMIN_REQUEST_TIMEOUT` by the compiler; those that did not answer by then are named |
| The start of a record tells no RSA key from another | The start and the end of the text are shown |
| A cut loses the reason | The reason comes before what somebody else wrote |
| A key of composite factors is accepted and cannot sign | `from_pem` signs a probe; the fuzz target expects a signature of every key it accepts |
| A byte order mark, or UTF-16, is told as "no PEM" | The mark is skipped, and UTF-16 has its reason |
| One address of a nameserver that answers hides a refusal at another | Only timeouts and failed connections are dropped beside an answer; the check of the certificates, which shares this, has the same rule and its tests |
| An alias is told as missing from some nameserver, which is not known | The text says what is known |
| A `p=` that is not padded base64 is judged right | It is refused |

Independent review of part two, all fixed:

| Finding | Resolution |
|---------|------------|
| The job that deletes the keys of removed domains closes the open ones each time it runs | It does so when a domain went, and the job that seals again never does |
| The line "open DKIM keys" does not hold | A list opens, tests and drops one key after the other; one domain at a time is opened to sign, once for all who ask meanwhile, and the line counts it. Keys that have to make room while a message is signed with them are counted by whoever signs, in 5.5b |
| A domain removed and added again on the same day has new keys under the old selectors | The help of `domain remove` and the operations guide say to replace the old records and to wait for their TTL; selectors stay as they are |
| A row that does not parse stops the sealing of all after it | It is logged and passed over |
| A waiting key that does not open is said to be replaced by a rotation | It is discarded and made again |
| The help of `--unchecked` calls a signature without a record wrong | It counts as none |
| The threat model speaks of an import nobody can run, and of control characters that are stripped | No command reaches the import yet; control characters are escaped |
| A doc line of the audit log went to another function | It is back |
| The search of the e2e run for private keys has a positive control for Ed25519 alone | RSA has one too |

## Design Notes

- **Why first keys wait too.** A signature whose record is missing counts as none, and nobody hears of it. With one rule, a domain signs verifiably or has the alert of 5.5b.
- **Why a probe.** Providers rewrite spaces, order and splits. What counts is whether a receiver can verify, and the fork answers as one would.
- **For 5.5b:** the snapshot gives, for a domain, its signing keys as handles with their selectors, and tells "none" from "none that opens". A release that holds a handle ends with it after a retirement.
- **For epic 6:** the function without effect serves the dry run. A flagged key means that new records have to be published before the Cutover; the report says so.
- **For epic 7:** `dnscheck` gets the records from `identity`, those of waiting keys included.
- **Residue.** The op log keeps the sealed form of a retired key until it is truncated; the lifecycle entry says so.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
