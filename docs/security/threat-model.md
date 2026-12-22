# Threat model

Author: Romain G.

This document covers what exists today: the encrypted store of epic 1 (crates `crypto`, `vfs` and `store`), the server process, its logs, its local administration socket and its audit log. Each protocol epic will add its own sections: SMTP, IMAP, JMAP and the web interfaces. Up to "What is not protected", the sections are about data at rest; "Administration socket", "Audit log" and "Logs" are about the running server. The crate documentation is the authority on the details. This page states the assets, the attackers considered, what is protected, and what is not.

## Assets

- **Mail and metadata.** Message bodies and attachments are stored as sealed blobs. Mailboxes, flags, threads and the search index are rows in each account's `account.db`.
- **Server state.** Accounts, domains, credentials, DKIM private keys and settings live in `global.db`; the outbound queue lives in `queue.db` and `queue/blobs/`.
- **Keys.** The Master key (KEK), the server and account data keys (DEKs) and the keys derived from them.

## Key hierarchy

- **Master key.** It has generations and is read only from a systemd credential, `tabellarius-master-key` unless the bootstrap file names another. It is never written to the data directory, the logs or the backups.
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

## Administration socket

`tabellarius serve` answers the administration API on a Unix socket, `admin.sock` in its runtime directory, and nowhere else. The attacker is another local user of the host.

- **Who gets in.** Root and the user the server runs as. The socket file is readable and writable by its owner only. Independently of that mode, the server reads the user on the other end from the socket credentials the kernel fills in, and closes the connection of anyone else before it reads a byte. Such a connection is counted and logged.
- **What a caller is.** A connection that passes acts as the local operator. There is no password on this socket: whoever is root or the service user already controls the process and its data.
- **Bounds.** Connections, header and body sizes, idle time and request time are capped (`crates/types/src/limits.rs`), so one local caller cannot exhaust the server.
- **The server never runs as root.** It refuses to start as uid 0, before it touches the data directory.
- **The bootstrap file** is written by the administrator and trusted. A refusal names the file and the key, never the value.

Not protected: root, or anyone who can run code as the service user.

## Audit log

The audit log in `global.db` records who changed what: today every change of a setting. The attacker is someone who wants an entry changed or gone without it being noticed.

What `tabellarius admin audit verify` shows:

- **An altered entry.** The MAC of an entry covers all its fields and the MAC of the entry before. The first entry that does not match is named by its position.
- **A missing entry**, wherever it was, the last ones included: positions have no gap, and one more row records the last entry under a MAC of its own.
- **An added entry**, before the first or after the last recorded.
- **Nothing is added behind a broken end.** When the record of the last entry is missing, does not match its MAC or has entries after it, the server refuses to append, and so refuses the changes it cannot record. It says so in its log when it starts and to whoever asks for a change, with the advice to run the verification, which exits with a status of its own when the log was altered. There is no command to repair such a log.

What it does not show:

- **A rewrite by a holder of the server data key**: root, the service user, or anyone with the data directory and the Master key. They can compute the whole chain again. Signed checkpoints that leave the host come with stories 12.8 and 13.8; until then the chain is evidence against someone who lacks that key, and against faults and careless edits, not against the host's own administrator.
- **A return to an earlier state.** Putting back an older record of the last entry with exactly the entries it covers gives a shorter log that verifies, as does removing every entry together with that record. The stale copy detection above covers whole databases, within its limits.
- **Which account a pseudonym stands for, if somebody changed it.** The table of pseudonyms is under no MAC. Whoever can write the database can give the pseudonym of one account to another, which attributes its entries to that other account, and the verification still passes.
- **An action the server did not record**, such as one made on the files while it was stopped.

Accounts appear in entries only as pseudonyms, an HMAC under a key derived from the server data key. The table linking a pseudonym to its account is separate, and deleting a row leaves the chain valid. A holder of the server data key can compute the pseudonym of a guessed account id again, so deletion protects against readers of the log, not against that holder. The operation log keeps the id until it is truncated, as the lifecycle registry states.

Each entry keeps the generation of the server data key it names live, since it could not be checked without it. So a rotation does not get rid of the old generations, one rotated away because it may have been exposed included: they stay in `server.keys`, and whoever has one can still compute the MACs of the entries it covers, until entries are pruned (story 12.8).

## Logs

The attacker is someone who reads the journal, or a copy of it, without access to the store.

- **Pseudonyms.** Peers, accounts and addresses appear as an HMAC under a key derived from the server data key for each day. The lines of one day can be linked to each other; without the server data key they cannot be linked to a person or to another day. A rotation of that key followed by a restart starts new pseudonyms within the day.
- **A second barrier.** Each line passes through a filter, at every level, that replaces an address or an account id that reached it inside another text. It recognizes forms: an address without `@`, a name on its own or a bare IP address would pass, so what is logged is still chosen where it is written. The text around an address can change what the filter takes for it, so a pseudonym the filter makes is not promised to be the same on two lines.
- **Panics.** The place of a panic is logged, never its message: the same filter cuts a line after the word that reports one.
- **Retention** is the journal's: the package will set it (story 2.14). Until then the host's journal settings apply.

Not protected: a day's pseudonym can be recomputed for a guessed name by whoever holds the server data key.

## Where the details live

- `crates/crypto/src/lib.rs`: key hierarchy, sealing format, what zeroization covers, what blob ids reveal.
- `crates/vfs/src/lib.rs`: page and WAL sealing, "What is not protected".
- `crates/store/src/lib.rs`: stale copies, restore epoch contract, blob collection, intents, maintenance and wall-clock handling.
- `crates/audit/src/lib.rs`: what an entry covers, the chain and its end, pseudonyms.
- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md`: AD-5, AD-8, AD-9, AD-15, AD-18, AD-27.
- `SECURITY.md`: how to report a vulnerability.
