# Threat model: data at rest

Author: Romain G.

This document covers what exists today: the encrypted store of epic 1 (crates `crypto`, `vfs` and `store`). Each protocol epic will add its own sections: SMTP, IMAP, JMAP, the web interfaces and administration. The crate documentation is the authority on the details. This page states the assets, the attackers considered, what is protected, and what is not.

## Assets

- **Mail and metadata.** Message bodies and attachments are stored as sealed blobs. Mailboxes, flags, threads and the search index are rows in each account's `account.db`.
- **Server state.** Accounts, domains, credentials, DKIM private keys and settings live in `global.db`; the outbound queue lives in `queue.db` and `queue/blobs/`.
- **Keys.** The Master key (KEK), the server and account data keys (DEKs) and the keys derived from them.

## Key hierarchy

- **Master key.** It has generations and is read only from the systemd credential `tabellarius-master-key`. It is never written to the data directory, the logs or the backups.
- **Data keys.** Server and account DEKs exist on disk only wrapped under the Master key: the server DEK in `server.keys`, account DEKs in the keyring of `global.db`.
- **Working keys.** Page keys, blob keys, lookup keys and others are derived from a DEK by label. They are opaque handles that are never printed or copied and are erased when dropped. The `crypto` crate docs, section "What zeroization covers", state the limits of that erasure: compiler copies in registers and on the stack are not covered.

## Attackers considered

1. **Someone who obtains a copy of the data directory or of a backup**, without the Master key: a stolen disk, a leaked backup, a decommissioned host.
2. **Someone who can write to the data directory while the server is stopped**, without the Master key: a compromised backup restore path, a shared storage administrator, an attacker with offline access.
3. **A crash, a power cut or a full disk**, which is not an attacker, but the store must survive it without losing an acknowledged write.

Out of scope for this document:
- an attacker who runs code as the service user or as root on the live host, who can read keys from memory;
- an attacker who holds the Master key.

The Recovery bundle and Master key rotation (epic 7) bound the damage of a lost or leaked Master key.

## What is protected

- **Confidentiality against attacker 1.**
  - Every database page and every WAL frame is sealed with AES-256-GCM-SIV. A database file has no SQLite header in clear.
  - Blobs and encrypted items are sealed in authenticated 64 KiB chunks with a self-describing header.
  - Nothing of the content can be read without the Master key.
- **Integrity against attacker 2, page by page and blob by blob.**
  - A changed, swapped, truncated, spliced or moved page, frame, chunk or blob is refused, never read as data.
  - Opening with the wrong key fails before any row is returned.
- **Partial rollback against attacker 2.**
  - Each database records the progress of the others: the restore epoch and the op log head. `global.db` records `queue.db` and every account; `queue.db` records `global.db`; each account records both server databases.
  - A database put back from an older copy, or with an older or cut WAL, is refused at open with `StaleCopy` once it is more than `FRESHNESS_RECORD_POSITIONS` op log positions behind what another database recorded.
  - Restores go through a new restore epoch, so a legitimate restore is not mistaken for a rollback.
  - When a server database is found below what an account recorded of it, its writes stop and the supervisor is told, so the store does not keep serving the older copy.
  - An operator who knowingly lost a database can accept the copy on disk with `Store::open_accepting`; it moves that database to a new restore epoch. The command that calls it, and its audit entry, come with story 13.6.
- **Durability against event 3.**
  - Every write is acknowledged only after it is durable.
  - A nightly loop of forced kills, part of it on a nearly full tmpfs or ext4 volume and part of it with torn page and WAL writes, checks that no acknowledged write is lost and every database opens. The release tier does the same with power cuts through LazyFS.
- **Supply chain.**
  - Cryptography comes from one audited provider: aws-lc-rs, with one `aws-lc-sys`.
  - `ring`, OpenSSL and RustCrypto ciphers are banned by `cargo deny`.
  - `unsafe` code lives only in `vfs`, each site registered, and the pure parts are checked under Miri.
  - Every parser of on-disk bytes has a fuzz target.

## What is not protected

- **Rollback inside the detection window.** A copy fewer than `FRESHNESS_RECORD_POSITIONS` positions behind is not detected. A record lost to a crash, or to a failed recorder write, widens that window.
- **Rollback of the whole data directory.** Every database put back together from one older set opens normally, because nothing outside the directory remembers its progress. Detecting this needs a monotonic counter outside the directory (a TPM NV counter or a remote counter). No story plans one: this residual is accepted (owner decision, 2026-12-21). Story 15.21 binds the Master key to the TPM, which protects confidentiality, not freshness.
- **Changes that log no op.** Seal reservations, retirement marks, journal rows and the freshness records themselves do not move the op log head, so rolling back only those is not seen.
- **Page splice inside one file.** An older data page put back under a current `sqlite_sequence` page is not caught; that would need a per-page version.
- **Metadata visible on disk.** The following stay visible:
  - file sizes, page counts and which pages change on each write;
  - the clear WAL header, and each frame's page number, commit size and salts;
  - the number of accounts and blobs, and each blob's exact plaintext length.

  Within one account, equal blob ids mean equal plaintexts, because ids are keyed and deterministic so that a blob is stored once. Ids of different accounts are unrelated. The `vfs` and `crypto` crate docs list these precisely, including the WAL checksum mask property.
- **Keys in memory.** A process memory dump, swap without encryption, or a core dump can expose key material. Hardening against that (no core dumps, locked memory, a sandboxed service unit) comes with the systemd unit and packaging stories.

## Where the details live

- `crates/crypto/src/lib.rs`: key hierarchy, sealing format, what zeroization covers, what blob ids reveal.
- `crates/vfs/src/lib.rs`: page and WAL sealing, "What is not protected".
- `crates/store/src/lib.rs`: stale copies, restore epoch contract, blob collection, intents, maintenance and wall-clock handling.
- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md`: AD-5, AD-8, AD-9, AD-15, AD-27.
- `SECURITY.md`: how to report a vulnerability.
