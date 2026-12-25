# Threat model

Author: Romain G.

This document covers what exists today: the encrypted store of epic 1 (crates `crypto`, `vfs` and `store`), the server process, its logs, its local administration socket, its audit log, its passwords, its DNS resolver, its web listeners, its certificates, the mail it receives on port 25, the sessions of mail clients on ports 993 and 143, the delivery of messages and the decoding of their pictures. Each protocol epic will add its own sections: JMAP and the web interfaces. Up to "What is not protected", the sections are about data at rest; those from "Administration socket" on are about the running server. The crate documentation is the authority on the details. This page states the assets, the attackers considered, what is protected, and what is not.

## Assets

- **Mail and metadata.** Message bodies and attachments are stored as sealed blobs. Mailboxes, flags, threads and the search index are rows in each account's `account.db`.
- **Server state.** Accounts, domains, credentials, DKIM private keys and settings live in `global.db`; the messages in transit live in `queue.db` and `queue/blobs/`: so far the inbound ones that lead to several accounts, and later the outbound queue.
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
- **Rollback of the whole data directory.** Every database put back together from one older set opens normally, because nothing outside the directory remembers its progress. Detecting this needs a monotonic counter outside the directory (a TPM NV counter or a remote counter). No story plans one: this residual is accepted (owner decision, 2026-12-21). Binding the Master key to a TPM2 ([Master key of a host](#master-key-of-a-host)) protects confidentiality, not freshness.
- **Changes that log no op.** Seal reservations, retirement marks, journal rows and the freshness records themselves do not move the op log head, so rolling back only those is not seen.
- **The envelope of a message that is gone.** An inbound record loses its envelope (the sender, the recipients, the address of the peer, the address and the name of the client it spoke for) and its body once every account has its copy. The operation log keeps the envelope, sealed like everything else, until it is truncated, and nothing truncates it before backups exist.
- **What was deleted from a database.** A row that is deleted is overwritten with zeros in the same transaction (`secure_delete`), in the pages that become free too, so whoever has the keys later does not read it back from the database file once a checkpoint has run. This does not cover:
  - a copy of a row that SQLite left in the unused space of a page when it moved the row to another page to make room: it stays until that space is used again or the page becomes free;
  - the operation log, which keeps what its entries say until it is truncated;
  - the WAL, until a checkpoint has run and the file is truncated or written over;
  - the backups made before;
  - the blocks a disk remapped, or that a file system or an SSD wrote elsewhere: they are sealed like the rest.
- **The words of a message that was destroyed.** The full-text index has them, without the message or their author but with their places, so that much of a text could be put together again by whoever has the keys. No search finds them, but they stay in the database until the index of the account is merged: seven days after the oldest deletion that waits (`limits::SEARCH_MERGE_AFTER`), or once the deletions pass a tenth of the messages (`limits::SEARCH_MERGE_FRACTION`). The server looks at each account when it starts and once a day (`limits::SEARCH_UPKEEP_INTERVAL`), so the longest is eight days and the time of the merge, as long as the server runs. A merge that a stop cuts goes on at the next start. What the merge deletes is overwritten as any row is, with the limits of the previous point.
- **Page splice inside one file.** An older data page put back under a current `sqlite_sequence` page is not caught; that would need a per-page version.
- **Metadata visible on disk.** The following stay visible:
  - file sizes, page counts and which pages change on each write;
  - the clear WAL header, and each frame's page number, commit size and salts;
  - the number of accounts and blobs, and each blob's exact plaintext length.

  Within one account, equal blob ids mean equal plaintexts, because ids are keyed and deterministic so that a blob is stored once. Ids of different accounts are unrelated. The `vfs` and `crypto` crate docs list these precisely, including the WAL checksum mask property.
- **Keys in memory.** A process memory dump, swap without encryption, or a core dump can expose key material. The systemd unit keeps the memory of the service out of the swap space and out of core files, and other users out of its process. `tabellarius keys init` runs without that unit: it forbids core files for itself and for `systemd-creds`, but the memory of both may be swapped while they hold the Master key. Memory is not locked, so hibernation writes it to the disk, and root can always read it.

## Master key of a host

`tabellarius keys init` makes the Master key and has `systemd-creds` encrypt it; systemd decrypts the credential for the service at each start. The attacker has a copy of the disk of the host, or of a part of it.

- **What opens the credential.** With a TPM2, that chip and a secret on the disk (`/var/lib/systemd/credential.secret`) together: a copy of the disk alone does not reveal mail. Without one, the secret on the disk alone: encryption at rest then protects backups of the data directory and deleted accounts, but not a full copy of the disk. The command says which it is.
- **The TPM2 does not check what the host started.** The credential is bound to the chip, not to the state of Secure Boot, which an update of the firmware changes: while no Recovery bundle exists, such an update would lose the data. Whoever can start another system on the same host, with its disk, can have the chip open the credential.
- **The debug register of the TPM2.** The credential opens while that register is zero, as a start of the host leaves it. No firmware measures into it, but whoever can open the chip can extend it. The key is not lost by that: the service cannot start again until the host is restarted. The command refuses to bind a key while the register is not zero, since the credential would then open until the next restart and never after.
- **Where the key passes.** In clear, only in the memory of the command and of `systemd-creds` and in the pipes between them, never in an argument, the environment or a file. The buffers of the command are wiped. What `systemd-creds` says while it holds the key is not shown.
- **What cannot be recovered.** No Recovery bundle exists yet: without the credential, the chip or the secret it opens with, the data is lost. An update of the firmware can empty a chip that is a part of it, and a rebuild or a move that of a virtual machine.
- **The machine id.** systemd holds the secret on the disk to `/etc/machine-id` and deletes it when the two no longer agree, whatever the credential is bound to: a changed id loses the data. Only root can change it, but tools that prepare images and clones do.
- **A secret that is not kept.** The command refuses when `/var/lib/systemd` is on a file system that a restart empties.

Not protected: root on the running host, who can have systemd decrypt the credential at any time.

## Checks of a host

`tabellarius preflight` runs before the server and beside it. The attacker controls the answers it gets: a nameserver, a mail server it probes, a blocklist.

- **What is disclosed.** The nameservers of the host see the names asked: those of a few large mail providers, the reverse names of the addresses of the host, and those of the blocklists the Operator names, whose operators learn the address asked about. The mail servers of those providers see a connection that says nothing but `QUIT`. The egress registry (`crates/types/src/egress.rs`) lists both.
- **Bounds.** Each probe has a deadline and a cap on what it reads, and one deadline holds for all the checks together. What a stranger wrote is shown without its control characters.
- **What a wrong answer can do.** Make a check pass or fail. The checks advise the Operator: nothing in the server relies on them. They look at what the host needs to send mail, not at whether it is reached from outside.

## Administration socket

`tabellarius serve` answers the administration API on a Unix socket, `admin.sock` in its runtime directory, and nowhere else. The attacker is another local user of the host.

- **Who gets in.** Root and the user the server runs as. The socket file is readable and writable by its owner only. Independently of that mode, the server reads the user on the other end from the socket credentials the kernel fills in, and closes the connection of anyone else before it reads a byte. Such a connection is counted and logged.
- **What a caller is.** A connection that passes acts as the local operator. There is no password on this socket: whoever is root or the service user already controls the process and its data.
- **Bounds.** Connections, header and body sizes, idle time and request time are capped (`crates/types/src/limits.rs`), so one local caller cannot exhaust the server.
- **The server never runs as root.** It refuses to start as uid 0, before it touches the data directory.
- **The bootstrap file** is written by the administrator and trusted. A refusal names the file and the key, never the value.

Not protected: root, or anyone who can run code as the service user.

## Audit log

The audit log in `global.db` records who changed what: an entry is in the transaction of its change, and a change that is refused has none. What has entries is the closed list `Action` of `crates/audit`. The attacker is someone who wants an entry changed or gone without it being noticed.

What `tabellarius admin audit verify` shows:

- **An altered entry.** The MAC of an entry covers all its fields and the MAC of the entry before. The first entry that does not match is named by its position.
- **A missing entry**, wherever it was, the last ones included: positions have no gap, and one more row records the last entry under a MAC of its own.
- **An added entry**, before the first or after the last recorded.
- **Nothing is added behind a broken end.** When the record of the last entry is missing, does not match its MAC or has entries after it, the server refuses to append, and so refuses the changes it cannot record. It says so in its log when it starts and to whoever asks for a change, with the advice to run the verification, which exits with a status of its own when the log was altered. There is no command to repair such a log.

What it does not show:

- **A rewrite by a holder of the server data key**: root, the service user, or anyone with the data directory and the Master key. They can compute the whole chain again. Signed checkpoints that leave the host come with stories 12.8 and 13.8; until then the chain is evidence against someone who lacks that key, and against faults and careless edits, not against the host's own administrator.
- **A return to an earlier state.** Putting back an older record of the last entry with exactly the entries it covers gives a shorter log that verifies, as does removing every entry together with that record. The stale copy detection above covers whole databases, within its limits.
- **Which account, Alias or address a pseudonym stands for, if somebody changed it.** The tables of pseudonyms are under no MAC. Whoever can write the database can give the pseudonym of one account to another, which attributes its entries to that other account, and the verification still passes.
- **An action the server did not record**, such as one made on the files while it was stopped.

Accounts appear in entries only as pseudonyms, an HMAC under a key derived from the server data key. The table linking a pseudonym to its account is separate, and deleting a row leaves the chain valid. An address an account had, or was granted to send as, appears by a pseudonym made the same way for that account, in a second table whose rows go with the pseudonym of the account. An address granted to several accounts thus has a pseudonym for each, and the log alone does not show that they are one address. An Alias appears by a pseudonym of its id, never of its address, in a third table. The deletion of the Alias deletes its row, in the transaction of its last entry: from then on the entries about it tell that one Alias led to these accounts and when, not which address it had. An entry about a grant or a rename of an account that names the same address is another matter: the second table keeps the address for that entry as long as it keeps the account, and nothing in it tells that an Alias had the address. While the Alias exists, the third table and the table of the Aliases lead to its address. A holder of the server data key can compute the pseudonym of a guessed account id, Alias id or address again, so deletion protects against readers of the log, not against that holder. The operation log keeps the id and the address until it is truncated, as the lifecycle registry states, and nothing truncates it yet: that takes a verified backup, which no version makes so far.

Each entry keeps the generation of the server data key it names live, since it could not be checked without it. So a rotation does not get rid of the old generations, one rotated away because it may have been exposed included: they stay in `server.keys`, and whoever has one can still compute the MACs of the entries it covers, until entries are pruned (story 12.8).

## Passwords and Activation links

The attacker guesses passwords from outside, or reads what the server stores or writes about them.

- **What is stored.** A password is an argon2id hash with a salt of its own, a token of an Activation link and an App password an HMAC under a key derived from the server data key, so none can be read back from the database. The HMAC of an App password also takes the account in, so that of one account finds nothing for another. A password a holder chooses has a least length and contains neither the domain of the address, nor its local part when that has 4 characters or more, nor the name of the server, in any case. It is also refused when it is one of the million passwords seen most often in breaches (Have I Been Pwned), looked up in a list the binary embeds, so nothing about it leaves the server. That lookup is exact: a listed password with one character changed is accepted. The list is as old as the version of the server, most of its passwords are shorter than the least length, and a password set before it grew is not looked up again. A refusal gives every rule that is broken, without the password, before anything is hashed, and leaves the link as it is. Who presents a link that works can tell it from one that does not by the rule on the address, without using it up; a link is 256 random bits, so nobody finds one that way.
- **One refusal.** An unknown address, a wrong password, an account without one, suspended or closed, and one that has a second factor are refused alike, each after a hash of the same cost. What an attacker measures does not tell which it was, as long as every stored hash has the parameters of today: the hash made for an account that has none has those, so an account with a weaker one would answer faster until its next sign-in renews it. No version has stored another. Somebody who knew a password that was replaced during their very sign-in is refused after a second hash.
- **What guessing costs.** Hashes run a few at a time, in memory that is counted (`CONCURRENT_PASSWORD_HASHES`), and a bounded number of attempts wait (`PASSWORD_HASHES_WAITING_MAX`). Beyond it an attempt is refused at once, which reveals the load of the server and nothing about the account. An App password is looked up before any of that and signs in without a hash, so a queue of guesses to hash delays no device that has one. It has more than 128 random bits, so it is not guessed; one that misses, for whatever reason, goes on as a wrong password, at the same cost. The connections that may sign in over IMAP at once are no more than may wait, so none of them is refused for that.
- **How often somebody guesses.** One limiter counts the failures of every protocol, by network (an IPv4 /24, an IPv6 /64) and by the address typed, whether an account has it or not. Each has a burst, then one more attempt each interval (the settings `auth.limits.*`, from the defaults of `crates/types/src/limits.rs`). Past it, an attempt is told how long to wait before its password is looked at, so the answer says neither that the password was right nor that there is an account. An attempt is charged before its hash, so many at once do not pass together, and whoever leaves meanwhile keeps the charge. The same wrong password tried again over the same protocol is refused without a hash and charged once: a device with an old password does not shut its network out.
- **Who is spared.** A network that signed in to an account within `auth.limits.known_source_for` is spared the limit of the address, not its own, and no failure limits an App password. So guesses from elsewhere, however many, keep the owner out of a new network at most. A guesser that shares the network of the owner has the limit of that network with it.
- **What the limiter keeps.** Its tables are in memory alone, of a fixed size (`SIGN_IN_LIMITER_BYTES`), under keys made with a key that is drawn at the start: they hold no address and no password. A full one forgets the entry that would be forgotten first, so new networks take the place of each other before that of one that is limited. An account has `SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX` known networks, and a new one takes the place of its own oldest: whoever signs in from everywhere does not make the networks of the others unknown. A restart forgets the limits, and reads the networks that signed in back from the journal.
- **Sign-ins without end.** Those that succeed are limited too, in counts of their own, since an App password costs its client no hash and the server a write each time: those at one address from one network (`SIGN_IN_SUCCESSES_BURST`), and the App passwords of one account from everywhere (`SIGN_IN_ACCOUNT_SUCCESSES_BURST`), so that a new network does not start afresh. The second one is told only to who has a good App password, since it would tell others that there is an account. An account writes `SIGN_IN_SUCCESS_ROWS_PER_HOUR` rows an hour at most: past it the last row counts the sign-ins of all further networks and shows the last address alone.
- **In clear, nowhere.** The code that verifies a password takes a proof that the connection is encrypted, which only an accepted TLS connection gives. Passwords, App passwords and tokens are arguments of no command, and go into no log, error, audit entry nor journal of sign-ins. An App password is shown by the answer that creates it and by nothing else. The audit log names it by its id and its scopes: its label, which says something of its holder, is in its row and in the operation log alone.
- **An Administrator** has a link issued and never learns the password. One who keeps the link can use it before the holder does: the link of the holder is then refused, and the audit log has both the issue and the use.
- **A stolen password** works until the holder uses the link of a reset, unless the reset revokes it: its hash is then deleted with the commit of the link, and a sign-in or a renewal of the hash that was under way neither succeeds nor brings it back. The App passwords of the account go on working: an Administrator alone creates them, so the stolen password gave none.
- **What ends a session.** Each sign-in gives a grant that rests on the credential it used. It ends once that one is taken back: the App password revoked, the password revoked or replaced by another. All those of an account end when it is suspended or closed. The grant is there before the last look that decides the sign-in, so nothing taken back in between is missed, and it ends after the commit, even when whoever asked for the change left before its end. Turning on a second factor ends none. An IMAP session is told and closed then, and starts none of the commands sent ahead; a client that reads nothing is cut after `IMAP_LINGER`.
- **A stolen App password** opens its protocols until it is revoked, second factor or not, and never an account of an Administrator nor the web. Its last use, late by `APP_PASSWORD_USE_WRITTEN_EVERY` at most, is what tells the holder. One that is never used again keeps an earlier generation of the server data key from being retired until it is revoked.
- **The journal of sign-ins** keeps the address of a peer for `SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER`, then a pseudonym under a key of that day that is held in memory alone, so the address cannot be found again, nor one day linked to another. A restart loses that key, and one address then has two pseudonyms for the same day: less can be told from the journal, never more. A failure keeps the network of 64 bits of an IPv6 address, not the address. So many failures of an hour name their peer (`SIGN_IN_FAILURE_ROWS_PER_HOUR`), however often the server starts; the others are counted in one row, so a flood that lasts as long as the journal keeps it takes `SIGN_IN_FAILURES_DISK_BYTES` at most, and hides from the journal, until the next hour, who else guesses. The sign-ins that succeed for an account from one network over one protocol share a row for each hour, which shows their number and the time and the address of the last one.
- **A clock that is wrong.** An Activation link expires by the clock of the store, which does not go back once the store trusts it, so a clock set back gives a link no more time. One issued while the clock was ahead does not work once the clock is right, and is deleted.

Not protected: a guesser with many networks has the burst of each one before it waits. Until then its guesses take the turns to hash, and whoever signs in with a password, not with an App password, waits with them or is refused. With more networks than the limiter counts at once (`SIGN_IN_SOURCES_MAX`), all of them limited, it is forgotten sooner than it should. The same guesser keeps the owner of an account from signing in with the password from a network the account does not know, for as long as it goes on. A wrong password that is repeated costs no hash until the password or the state of the account changes, then one: whoever repeats it learns from the time of the answer that there is an account, and when it changed. Whoever shares the network of an owner is refused where a stranger is limited, once the address has no attempt left, and so learns that somebody there signed in to it; and a refusal that comes fast tells them that a neighbour tried that same password at that address, and that it was wrong. A stolen App password used from several networks at once can use up the sign-ins of its account, whose other App passwords then wait until it is revoked. The operation log keeps the hashes of earlier passwords, sealed like everything else, until it is truncated. The libraries for HTTP and JSON keep what they read and write in buffers nobody wipes, so a password or a link can stay in the memory of the server, or of the command, after its request.

## Logs

The attacker is someone who reads the journal, or a copy of it, without access to the store.

- **Pseudonyms.** Peers, accounts, Aliases and addresses appear as an HMAC under a key derived from the server data key for each day. The lines of one day can be linked to each other; without the server data key they cannot be linked to a person or to another day. A rotation of that key followed by a restart starts new pseudonyms within the day.
- **A second barrier.** Each line passes through a filter, at every level, that replaces an address or the id of an account or an Alias that reached it inside another text. It recognizes forms: an address without `@`, a name on its own, a large id that no word such as `account` or `Alias` comes before, or a bare IP address would pass, so what is logged is still chosen where it is written. The text around an address can change what the filter takes for it, so a pseudonym the filter makes is not promised to be the same on two lines. What an alert quotes of a failed flow passes through the same filter before it is stored.
- **Keys of reputation services.** They are a part of the names the server asks, and the resolver library names its questions at the `debug` level and below. The same filter replaces each key in use and each one replaced or removed within the time `limits::REPLACED_SECRET_HIDDEN_FOR` gives, which is far longer than a lookup takes, in any case of letters. A key too short to be told from a word is refused when it is set.
- **Panics.** The place of a panic is logged, never its message: the same filter cuts a line after the word that reports one.
- **Retention** is the journal's. The unit writes to a journal of its own, whose configuration in `dist/` keeps a line for the time `limits::SERVICE_LOG_RETENTION` gives and forwards nothing to a syslog daemon. The journal deletes old files when it starts a new one, which writing to it brings about, so the last lines of a service that is stopped stay until it writes again. A server started without that unit is under the settings of the host's journal.

Not protected: a day's pseudonym can be recomputed for a guessed name by whoever holds the server data key.

## DNS answers

The attacker is on the path to the nameservers of the host, or runs one of them, or controls a zone the server asks about.

- **What `Secure` rests on.** The server verifies the signatures itself, from the keys of the root zone down to the record. It never believes the word of a nameserver, such as the AD bit. `Secure` therefore rests on:
  - the root keys compiled into `hickory-resolver`: a new root key arrives with an update of that crate, and nothing follows a rollover by itself;
  - the operators of the root and of each zone above the name, any of whom can sign another delegation;
  - the clock of the host: with a wrong one, valid signatures read as expired, or expired ones as valid;
  - the validation code of `hickory-resolver`, which has had bypass advisories; `cargo audit` runs daily.
- **What an attacker on the path can do.** Withhold answers, or spoil them so that they become `Bogus` or `Unavailable`; both carry no record. A forged answer for a name under a signed zone does not become `Secure`, nor `Insecure` while validation works: a missing DS record needs a signed proof. An absence whose proof rests on an NSEC3 record with opt-out is `Insecure`, since an unsigned delegation may hide there.
- **When validation does not work.** Some nameservers drop the signatures. The self-check, which needs a signed record and a signed proof of absence, then finds out, an alert opens, nothing is `Secure` and DANE stays disabled. Lookups go on without validation, so an answer that would have been `Bogus` comes back as `Insecure`: `Insecure` is never evidence of authenticity. The nameservers can bring this state about at will, and only the alert tells.
- **What is disclosed.** The nameservers of the host see every name asked. The self-check asks about the root zone only. The reputation services that are on are asked about their test entries at the start and every hour (`docs/operations/reputation-services.md`). There is no fallback to a public resolver. The authoritative nameservers of a zone are asked directly in one case, whether the DNS record of a certificate is published, for the names an administrator put in `acme.dns_names` only; whoever controls the zone of such a name chooses the addresses those questions go to, on port 53, and learns nothing but the name of the record and the address of the server.
- **Bounds.** Lookups have a deadline, a number of questions and of aliases, and the caches a budget (`crates/types/src/limits.rs`). A name whose signatures do not hold costs the most work, so its verdict is remembered for a minute. The library's own messages quote answers from outside, so they reach the log at the `debug` level and below only. Text from outside is printed on a terminal with its control characters escaped.

- **Keys in the names asked.** Some reputation services take a key as a label of the name they are asked. The key is stored sealed under the server data key, bound to its row, and no command, alert, audit entry or answer of the server shows it. In use it is in the clear in the memory of the server, its DNS caches included, which are never written to the disk.
- **Reputation services.** A service is asked about nobody until it answered a test as its operator documents: one that refuses the host, that closed and lists everything, or whose domain another host has now says nothing. Its answers are told apart as listed, not listed, unavailable and not asked, and only a documented code is a listing. The author of a message cannot keep a service from being asked about the client that sends it: each service has turns of its own for each kind of thing, and one message a bound on what is asked of it. The answers have caches of their own, so the domains of a message push out neither the keys of DNSSEC nor what DANE rests on. An address that is not public and the domains of this server are told to no service.

Not protected: the hour between two tests, when a service that begins to list everything is believed. Unsigned zones, where an attacker on the path can answer anything. The key of a reputation service, from whoever runs the nameservers of the host or reads its DNS traffic: they see every name asked. A resolver on the host leaves only the path to the service.

## Web listeners

The attacker is anyone on the Internet: the listeners `https` and `http` are the first the server opens to it.

- **What is served.** On port 80, the answer to an ACME challenge the server is waiting for, and otherwise a redirect to `https://` for the names of the server only: the `Host` header of a request never chooses where another host is redirected to. Over HTTPS, the MTA-STS policy of each Hosted domain on its `mta-sts.` name, and nothing else yet. A request is answered for the name of its handshake only, whose certificate the client verified; another `Host` is refused.
- **Handshakes.** Only a name the server has a certificate for gets one. Without a name, or with another one, the handshake is refused, so a scan by address learns no name of the server and no self-signed certificate is ever shown. A client that offers `acme-tls/1` gets the certificate of a TLS-ALPN-01 challenge while one is in progress for the name it asks, is refused otherwise, and that connection carries nothing else.
- **Policy.** The key exchange groups, the suites and the floor are settings, audited like any other. No floor below TLS 1.2 can be set, nor a list the server cannot work with.
- **Bounds.** Connections are capped in all, per address, where an IPv6 address is its /64, and per IPv6 /48, so a subscriber with many /64 of one /48 holds a part of the places only; past a cap a connection is closed and counted. Handshakes, headers and idle connections have deadlines, and so has the whole life of a connection, whatever it asks (`crates/types/src/limits.rs`).

Not protected: a peer with many IPv4 addresses, or with several IPv6 /48, as a hosting provider or a botnet has, can take every place, and take each again when its connection ends.

## Certificates

The attackers are someone on the path to the certification authority, the authority itself when it misbehaves, and whoever reads the store, the logs or the output of the administration commands.

- **Private keys.** The key of the ACME account and those of the certificates are generated by the server, sealed under the server data key before they are stored, and opened only inside `crypto`. No command, log line or error shows one, sealed or not. The operation log holds the sealed form.
- **The authority.** It is reached over HTTPS only, at the addresses the DNS resolver of the server finds, and checked against the certification authorities the operating system trusts. No redirect is followed. Its answers are bounded in size and in time, and so are the wait it may ask for, each step of an order and the whole of an attempt. An answer that breaks the library that reads it ends that attempt, not the server. An answer about a name that was not asked for ends the attempt too. A certificate is used only when it is for the key and the names asked for. What it says of a failure is cut, stripped of control characters, of the contact and of the challenge answers before anyone reads it.
- **What is disclosed.** The authority learns the contact address and every name of the server, those of the Hosted domains included, and publishes the names in the certificate transparency logs: which domains a server hosts is public from then on. Nothing is sent to it before an administrator sets the contact.
- **Attempts** back off after each failure, so a broken setup does not use up the limits of the authority. Each is stored before it is made, so neither does a server that stops and starts again and again. A certificate that could not be stored is used, and an order that was paid for is resumed rather than made again.
- **Certificates in use.** A failed lookup, a DNS that does not answer or an authority that refuses a name does not take a name from the certificate in use before its renewal is half over. From then on the renewal goes without that name, so whoever controls the DNS of one client host name cannot make the certificate of the others expire. An authority that does not say which name it refuses is asked for a bounded number of orders to find it. The old certificate, with its key, is kept until another one has that name, or until the server does not have it any more; it is not served once it expired, but for that of the mail host on SMTP.
- **Dates.** They are read on the clock of the host. A certificate that comes expired is refused, and one that is not valid yet waits until it is. Each handshake looks at the dates, so an expired certificate is not served whatever the server is busy with. On SMTP alone, the mail host without a valid certificate is served with the last one it has, expired or not begun: a sender that checks certificates refuses an expired one as it refuses a server without `STARTTLS`, one that does not check them would otherwise send in plaintext, and one that compares the certificate with a DANE-EE record ignores its dates (RFC 7672, section 3.1.1). A clock that is ahead makes certificates look due, or expired: those are ordered again, one at a time and at least `ACME_RETRY_MIN` apart, over a restart too, so the limits of the authority hold. A date alone never deletes a certificate or its key: a clock that is wrong for a moment costs neither.
- **DNS records.** The value to publish for a name in `acme.dns_names` is public. What it is derived from, which holds the thumbprint of the account key, is neither stored, shown nor logged. The nameservers of the zone are asked less often as the order ages, and an authority that does not answer is asked about one order, not about each.

Not protected: whoever controls the DNS of a name, or the path between the authority and the server, can obtain a certificate for that name. An administrator can point `acme.directory` at any host, which the audit log shows.

## Mail from other servers

The attackers are anyone on the Internet who reaches port 25, whoever writes a message or its envelope, whoever writes or reads on the path between two servers, and a stranger whose mail comes through another server.

- **No relay.** A recipient is taken only when the directory leads its address to an account that is not closed, from a Trusted relay as from anybody. No setting, no error and no empty directory leads to another answer. `VRFY` and `EXPN` tell nothing.
- **Smuggling.** Only CRLF ends a line, and only CRLF `.` CRLF ends a message. A bare CR or LF, in a command or in a message, gets a permanent refusal and the connection closes at once, as it does after a `BDAT` that cannot be read. So a message never ends where the server that sent it did not mean it to, and nothing that follows is read as commands. A NUL in a message is an ordinary byte of it, and never makes an end of one.
- **`STARTTLS`.** No byte written in plaintext after `STARTTLS` is read as a command. The server closes the connection on those it finds before its reply. It may miss some that a socket does not show yet: they go to the handshake, which fails on them. The encrypted session starts with none of what was said before: not the name of the peer, not a transaction, not the client a relay spoke for. A handshake that fails ends the connection.
- **Trusted relays.** `XCLIENT` and `XFORWARD` are believed from the addresses of `smtp.inbound.trusted_relays` alone. Anybody else is answered `502`, as for a command that is not implemented, right or malformed, and is not offered them. The address that connected and the one a relay gives are apart in one type, and the limits, the logs and the `Received` header use the first. A relay gets no other right.
- **The client a message came from.** Its address and the name it gave are kept for the checks of the sender: those a Trusted relay named, or those of the peer when it is no such relay. What a relay did not say is kept as not known. They are personal data. They are in the row of the message in the database of each account that has it, and in the inbound record of a message for several accounts until each has its copy, both encrypted; the op log entries of both keep them until they are truncated. No log line, metric or alert has them.
- **Guessing addresses.** An address nobody has is refused while its sender waits, so whoever asks learns which addresses exist, as on any mail server that sends no reports later. A session is closed after `SMTP_RECIPIENTS_REFUSED_MAX` refused recipients. Those that are unknown are counted for the address over its sessions too, an IPv6 one by its /64 and its /48. Past the limit, and until an hour after the first one, each further refusal of an unknown recipient comes after `SMTP_GUESS_WAIT`. Nobody is turned away for it, and known recipients are answered at once, since many senders share the address of a large provider. The table is bounded, forgets nobody to make room, is in memory alone and is in no log. A Trusted relay never waits for what strangers guess through it: the client it names is counted in its place. For a relay, the refused recipients of a session are counted since its last message, since it may keep one session for the mail of everybody.
- **Bounds.** Commands that bring no message, bytes past the largest message, recipients, the time of a command, of a handshake, of a read and of a session without a message all have limits (`crates/types/src/limits.rs`), counted by kind. `STARTTLS` and `XCLIENT` start none of them again.
- **What a peer holds.** Connections are capped in all, per address, where an IPv6 address is its /64, and per IPv6 /48; past a cap a connection gets a `421` and is counted. A session has a bounded memory. The messages being received share `SPOOL_MEMORY_BYTES` of memory, then `SPOOL_FILES_BYTES` of the disk, past which they get a temporary error; what one network may send at once fits in that share. The sessions and the deliveries that can run at once are part of the memory budget the build checks.
- **The spool.** What does not fit in memory waits in a file of the data directory, sealed under a key made at the start of the process and never stored. The file goes with its message, and those a kill left are removed by the next start, which nobody could open.
- **What is acknowledged.** The `250` comes after the message is on stable storage: in its account, or, when it is for several, in one inbound record from which each account gets its copy. When the server stops, a message no delivery has read by the end of the drain gets a temporary error, and one that is on its way to its commit gets its answer; if the process ends before that commit, the sender hears nothing and brings the message again. A message whose text was not read by a delivery within `SMTP_DELIVERY_TIMEOUT` gets a temporary error, and is not stored afterwards. A fault of the server is a temporary error, never a refusal: the sender keeps the message.
- **Accounts that take no copy.** A message for several accounts keeps its record until each has its copy, so one account whose database or disk fails for days keeps open the record of every message it is a recipient of. At `INBOUND_OPEN_RECORDS_MAX` open records, mail for several accounts gets a temporary error, whoever it is for, and nothing of it is written; mail for one account goes on. The senders keep what was put off, for as long as each of them tries. The Operator is told well before, unless the records came faster than that: a record that waits for 15 minutes (`INBOUND_WAIT_ALERT`) raises an alert, and another one says that the limit is reached. Whoever sends many messages to an Alias can bring the server there too, for as long as the copies take. The memory of the records being made is bounded and part of the budget the build checks, whatever number of accounts the recipients lead to.
- **A failure in one session.** A panic while a message is received or delivered ends that session alone, with a `421` where it can be told, and is counted. The others go on.
- **What is shown.** The logs name peers and accounts by pseudonym, one line for each message, without a subject, an address or content. A message for several accounts has two more, when its record is accepted and when it is done, which name the record and count the accounts. The metrics count by kind of event, never by account or address. The `Received` header tells the recipient the address of the peer, the name the peer gave and that of the server.

Not protected:

- **A path that removes `STARTTLS`.** Mail without TLS is taken, so whoever can change the traffic can have it sent in plaintext, and read it. The `Received` header says how a message came. MTA-STS and DANE, by which a sender refuses that, are for epic 8.
- **A guesser past the limit.** An address still learns of as many unknown recipients in each `SMTP_GUESS_WAIT` as it may have sessions (`SMTP_CONNECTIONS_PER_ADDRESS_MAX`): that number divided by the wait. A known recipient is answered at once, so the silence tells as much as the refusal; leaving then gains nothing, since the place of a peer that left is held until its wait is over.
- **Guessing from many addresses.** Each IPv4 address and each IPv6 /48 has its own count. Whoever fills the table (`SMTP_GUESSERS_MAX`) frees every address that is not in it from the wait until there is room again: only the limit of a session holds for them. The gauge of the table shows it.
- **Neighbours of a guesser.** Whoever shares the address of a guesser past the limit, or its /48 once several networks of it guess, waits as it does for the refusal of an unknown recipient. A stranger who has an account at a large provider can also have the sessions of one of its outgoing addresses wait, up to all it may have at once, and its other mail then finds the cap on connections: a temporary refusal, for as long as the stranger goes on.
- **A Trusted relay that lies.** What it says of its client is believed, so it can have an address of its choice counted as a guesser, or judged as the sender. One that is taken off the list is believed until its session ends, which it can put off as long as it brings messages; a restart of the server ends it.
- Nothing checks the sender: the envelope and the `From` header may name anyone, and no message is refused for what it is.
- A peer with many addresses can take every connection, or fill the share of the spool, and take each again when it ends. Mail then waits at its senders.
- A sender that leaves before the answer, since a commit may take longer than the ten minutes it waits, or whose connection breaks then, does not know that its message was stored and sends it again: the User has it twice.

## Mail clients

The attackers are anyone on the Internet who reaches ports 993 and 143, whoever reads or writes on the path of a client, and a User who tries to take more than their share.

- **No password in plaintext.** On port 143, `LOGIN` and `AUTHENTICATE` are refused before `STARTTLS`, and nothing they hold is read. The greeting never says that a client is signed in already. What verifies a password takes the proof of the handshake of that very connection.
- **`STARTTLS`.** No byte written in plaintext after `STARTTLS` is read as a command: the server closes on those it finds, and those it does not see yet make the handshake fail.
- **Framing.** Only CRLF ends a line. A bare CR or LF, and a command too long whose client does not wait, close the session, since what follows could be taken for commands.
- **One refusal.** Every failed sign-in has the same answer, and a session ends after `IMAP_FAILED_SIGN_INS_MAX` of them. A fault of the server is told as one, `NO [UNAVAILABLE]`, and is no failure: it says nothing about the account, for the server could not look at it. One that came after too many others is told `NO [LIMIT]` with the seconds to wait, whatever the address and the password, and counts towards the end of the session.
- **What leaves during a sign-in.** A client that closes its connection keeps its place until its password was judged, and is counted like any other, so leaving gains no more guesses. One that is cut, by a stop or at the end of its time, counts as failed.
- **What a client holds.** Connections are capped in all, per address and per IPv6 /48; those that did not sign in have far fewer places, so whoever has no account leaves the rest to those who have one. An account has `IMAP_SESSIONS_PER_ACCOUNT_MAX` sessions. A command, its literals, the time to sign in, to send a command and to stay idle are bounded (`crates/types/src/limits.rs`), and the memory of all the sessions is part of the budget the build checks.
- **What a message says.** Its headers, its names and its parts are written by anyone. What goes into an answer goes as a quoted string without a line end, or as a literal whose length was counted first, so that no byte of a message ends an answer or starts one. A part is described and decoded within the limits of `mime`; the bytes themselves are given as they are.
- **What reading takes.** The reads of all the sessions share `IMAP_READS_BYTES`, in turn, and nobody keeps a file, a connection to a database or the place of a job while its client is waited for. A job reads `IMAP_READ_CHUNKS_MAX` chunks of 64 KiB, and a longer read is several. An account has `IMAP_READ_JOBS_PER_ACCOUNT_MAX` jobs, so another one waits for as many short ones, whatever is asked of whatever message. A description ends at `IMAP_DESCRIPTION_MAX_BYTES`. A message whose parts are not all in its row is read whole once for them, one for an account at a time, and what is kept of it is given back after `IMAP_OUTLINE_TIMEOUT`, however slow the client is: the jobs have room of their own that no such outline takes. A session is asked between two of its answers whether its sign-in still holds, so a long command does not outlive a revocation.
- **What changing takes.** The changes of all the sessions share `IMAP_CHANGES_BYTES`, and a command on many messages is made a slice at a time, but for a `COPY`, whose size is bounded. A message that a client adds goes to the spool as it comes. One that needs a file has one of `IMAP_APPENDS_MAX` places, `IMAP_APPENDS_PER_ACCOUNT_MAX` for each account. One that stays in memory takes its room when it is announced, of which an account has `IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES`. Its client may send nothing for `IMAP_APPEND_SILENCE_MAX`, and the message has to come at `IMAP_APPEND_SLOWEST_BYTES_PER_SECOND` at least. A message that is refused although its client sent it at once is read to its end or ends the session, so nothing in it is ever taken for a command.
- **What is shown.** One line of the log at the end of a session names the account by pseudonym, with the name and the version the client gave of itself. No command is logged, at any level. The metrics count by kind of event.

Not protected:

- A peer with many addresses can take every place of those that did not sign in, and take each again when it ends: nobody else then signs in, and the sessions that are open go on.
- Accounts that act together have a share each. Four or more that read all they may make another one wait for the jobs of all of them. Two that ask again and again for the structure of messages with very many parts, and read it slowly, make another one that asks for the same wait `IMAP_OUTLINE_TIMEOUT` for each that is before it; the bodies and the other messages do not wait for it.
- A message whose parts are not all in its row takes a turn of the deliveries each time its parts are asked for: mail waits for that one message to be read, about a tenth of a second for the largest, and an account can ask for it again at once.
- On port 143, whoever can change the traffic can remove `STARTTLS` from what the server offers. The server still takes no password, but a client that is set to go on without TLS sends it all the same, and it is read on the way. Port 993 has no such step.

## Delivery of messages

The attacker is whoever writes a message, or a header of it, to a User of the server.

- **What a message costs.** It is read within the limits of `types::limits`, which cut what is read of it, never what is stored. The deliveries under way share `DELIVERY_MEMORY_BYTES`, and `DELIVERIES_READ_AT_ONCE` of them are read, sealed and synced at once: the others wait and hold nothing but what their caller gave them. Large messages have a share of the memory and of the places of their own (`DELIVERY_LARGE_MEMORY_BYTES`, `DELIVERIES_LARGE_READ_AT_ONCE`), so whoever sends many of them delays the large messages of others, not the small ones.
- **What it leaves in the database.** The row of a message, which its op log entry repeats, holds at most `MESSAGE_METADATA_MAX_BYTES`, whatever its headers and its parts are, beside the address and the name of the client it came from, which the session bounds. What was cut is marked in the row, so a client can tell a list that is not whole.
- **Forged trace headers.** The `Return-Path` that counts is the one the server puts first, from the envelope; one the message brought stays below it. No text of the peer that goes into a trace header can end its line, so it adds no header. A message that begins with a space or a tab would continue the last trace header: an empty line is put between the two.
- **Threads.** Whoever knows the `Message-ID` and the subject of a message can write one that joins its thread, as any reply does. It cannot merge two threads or move a message from one to another.
- **Two Users.** A delivery goes to one account and reads that account alone. Its errors hold no address, subject or file name, and the debug form of what is read of a message has sizes and counts alone.
- **A disk that fails.** A delivery that is answered is on stable storage, the directory entry of a new log of the database included. One failure leaves its outcome unknown until the next start: a commit whose last sync fails may be whole on the disk or not. The account database then takes no more writes and the server stops. A sender that was told of a temporary failure tries again and may leave a second copy; nothing is lost.

Not protected: until the op log is pruned, the entry of a deleted message still says what its row said, the client it came from, its correspondents, its subject and the start of its text among them, encrypted like the rest of the database.

## HTML of messages

The attacker is whoever writes a message that is shown in a web interface. They want to run a script there, to learn that the message was read, or to draw over the page around it.

- **The filter is ours.** `mime` reads the page with `html5ever`, the parser of a browser engine, and writes another one from the tree. The lists of what is kept, the reader of the styles and the writer are code of this project, not of a library that others test too: the owner chose so on 2026-12-24, for the reasons in `docs/stories/spec-4-6-sanitize-message-html-and-css.md`. The rest of this section says what holds it.
- **What is kept is listed**, elements, attributes, properties, functions, media features and pseudo-classes alike. What is not on a list is out, so a new element or property of the browsers is out too.
- **The page reads as it was checked.** It has no comment, no SVG, no MathML, and no element whose content is raw text but one `<style>`, in which no `<` is ever written. No text and no value holds `<` or `>` as such. The attacks that change a page between two readings need one of these. The page is also read again, and written again until it gives the same tree, or its text alone.
- **Addresses have one way out.** Each goes to the caller, read as a browser reads it, and only the answer is written. The caller that stands until story 4.14 blocks every image, those of the message included.
- **The message stays in its place.** It is in two elements. The outer one has `contain: paint`, so a negative margin, a shadow or an outline shows in it alone. No rule of the message reaches it: every selector starts with it and goes on to what is inside. The inner one stands for the body.
- **Its names are its own.** Each id and name starts with `tabellarius-`, in attributes, selectors and links, so a message cannot take the name of something in the page around, nor link to it.
- **A sheet cannot tell the sender what the page says**: no selector reads an address or a title. What an image of a style may tell of the reader once a caller lets it load is said in `UrlUse::StyleImage`.
- **What a page costs** is bounded before it is paid: the attributes of a tag and of all the elements, the elements that are open, the nodes, the rules and the comparisons (`HTML_` and `CSS_` in `crates/types/src/limits.rs`). `check.sh cost` measures the worst pages known.
- **What holds the filter.** A corpus with the techniques of the advisories of `ammonia` and DOMPurify, two fuzz targets, and a check that knows none of the lists (`docs/testing.md`, Message HTML tests). The browser that opens the page is a second line, with story 4.14: another origin, a sandbox without scripts and a content policy.
- **Upkeep.** No tool tells us of an advisory for code that is ours. Before each release, whoever makes it reads the new advisories of `ammonia` and DOMPurify, and adds to `crates/mime/tests/markup/` a payload for each, or the reason why it cannot apply. `cargo audit` covers `html5ever` itself.

Not protected: a text that lies. A message can look like a page to sign in, within its frame.

## Pictures in messages

The attacker is whoever sends a picture made to take over the program that decodes it. The server decodes none: a child process does, the same binary started again. So far the server starts one at its own start, on a picture of its own; the antispam layers will do so for messages.

- **What a child has.** Its picture, and one socket to the server. Its environment is empty, so it does not know where the Master key is, and it goes no further when it finds a descriptor it should not have. It confines itself before it reads a byte: it can then allocate memory, read and write that socket, and end. Any other system call kills it, so it opens no file, makes no connection and starts nothing.
- **What it can say.** An answer of a fixed length, with a hash or the lack of one. A child that was taken over can lie about the pictures of its own message, and about no other: each message has a child of its own. The server ends one that says anything else.
- **What it can take.** `SANDBOX_CHILD_ANON_BYTES` of memory, also when it gives up what it maps of the program, `SANDBOX_MESSAGE_TIME_MAX` for all the pictures of a message, of which `IMAGES_PER_MESSAGE_MAX` are looked at, and `SANDBOX_CHILD_CPU_SECONDS_MAX` of processor should nobody be left to end it. It is killed when the server dies, and is the first process to end when the host or the service has no memory left; the service goes on (`OOMPolicy=continue`).
- **A host that refuses the confinement.** Nothing is decoded there. The server runs, and logs an error.

Not protected:

- **Slow pictures starve the others.** `SANDBOX_CHILDREN_MAX` is one child at a time. A message of pictures that take all their time keeps it for half a second. A layer that waits 5 seconds therefore has no answer for a message behind ten such ones, and whoever sends two of them each second keeps it so. The pictures of the others are then `unknown`: the mail arrives, judged without them. A test holds that figure. The metric `sandbox_pictures` counts them under `busy`.
- **A picture made not to be known again.** The hash finds copies that were scaled, encoded again, given a uniform border or a strip, or cut by a few hundredths; a test names each change and how often it is found. It does not find a picture that is turned, inverted, set twice side by side, laid on a pattern or cut by more. A picture beside its mirror image, or beside its half turn, has no contrast in half of the frequencies the hash is made of, so others take their place: such copies are known among themselves, and nearly always by a mirror image alone, but not by a half turn alone. The hash is one sign among others.
- **A picture that is said to have nothing in it.** `plain` is one that is too small or of one color, but for a few lines. `faint` has pixels enough, and too little contrast in the frequencies that are compared: most gradients, and whatever a sender makes to look so. Neither means that a picture is harmless. The metric counts each, so that a wave of them is seen.
- **Pages of one template** have bands of their hashes in common, and some pass for copies: the letters of one company with another text do. A sender who copies a common logo or layout can teach its bands as spam, or hide behind them. A hash alone is therefore no verdict (story 4.11).
- **A flaw of the kernel** in what a child may still call, or a leak through the timing of the processor.
- **The capability to bind low ports**, which the unit gives the server and a child inherits: the unit refuses the call that would give it up. The filter leaves the child no call that uses it.
- **Until it is confined**, a child has the rights of the server. It has read nothing from outside by then.

## Where the details live

- `crates/crypto/src/lib.rs`: key hierarchy, sealing format, what zeroization covers, what blob ids reveal.
- `crates/vfs/src/lib.rs`: page and WAL sealing, "What is not protected".
- `crates/auth/src/lib.rs`: what a sign-in, a link and the journal promise. `crates/auth/src/limiter.rs`: what is counted, and what is forgotten.
- `crates/mime/src/html/`, `crates/mime/src/css/`: what is kept of a page, and how.
- `crates/dns/src/lib.rs`: what each kind of answer means.
- `crates/smtp/src/lib.rs`: what ends a session, what a reply promises, what is logged.
- `crates/sandbox/src/confinement.rs`: the steps of the confinement and the calls that are left.
- `crates/tls/src/lib.rs`: the policy, how a certificate is chosen, outgoing connections.
- `crates/tabellarius/src/inbound.rs`: the time limit of a delivery, and what a stop does with those under way.
- `crates/acme/src/lib.rs`: how certificates are asked for and what is kept.
- `crates/store/src/lib.rs`: stale copies, restore epoch contract, blob collection, intents, maintenance and wall-clock handling.
- `crates/audit/src/lib.rs`: what an entry covers, the chain and its end, pseudonyms.
- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md`: AD-5, AD-8, AD-9, AD-10, AD-15, AD-18, AD-27, AD-28, AD-29.
- `SECURITY.md`: how to report a vulnerability.
