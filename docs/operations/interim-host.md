# Install the server on the interim host

Author: Romain G.

How to put Tabellarius on a host by hand, before the setup page and the package exist. The host receives the mail of the test domain, and it is the one the real domains move to later: see [What carries over](#what-carries-over).

The end-to-end harness runs every command block below, as it stands and in this order (`sh tests/e2e/run.sh host`). A change here is a change of that test.

## What the host needs

- A Linux x86_64 host with **systemd 251 or later** and glibc 2.36 or later, such as Debian 12, Debian 13 or Ubuntu 24.04. The unit names its credential without a path, which older versions of systemd do not look for. Ubuntu 22.04 is too old.
- An `/etc/machine-id` that is final, and `/var/lib` on a disk: see [step 4](#4-create-the-master-key).
- A public address, IPv4 at least, with outgoing port 25 open and the reverse DNS set to the mail host. Many hosting providers block that port until they are asked.
- Reachable from outside: **Port 25**, where the other mail servers bring the mail, **Port 993** and **Port 143**, where the mail clients of the accounts connect, **Port 465** and **Port 587**, where applications submit mail, and for the certificates **Port 443** and **Port 80**.
- Room on the disk of `/var/lib/tabellarius` for the mail to keep, and up to 4 GiB beside it: the messages being received wait there, in the directory `spool`, until each is stored or refused. When that share or the disk is full, the server answers with a temporary error and the senders come back later.
- A time service that keeps the clock, such as `systemd-timesyncd` or `chrony`.
- For a host with a TPM2, the libraries by which systemd reaches it. Debian and Ubuntu do not install them with systemd: they are the packages whose names start with `libtss2-esys`, `libtss2-mu`, `libtss2-rc` and `libtss2-tcti-device`.
- A name for the mail host, with an `A` record, and an `AAAA` record when the host has a public IPv6 address.

## 1. Build the files

On a machine with Docker, in a clone of the repository at the version to install:

```sh build
docker build --build-arg CI_IMAGE="$(sh scripts/ci-image.sh)" \
  --file tests/e2e/sut/Dockerfile --target host-files \
  --output type=local,dest=target/host-files .
```

`target/host-files` then holds the binary and the files of `dist/`. Copy that directory to the host. Every command from here on is run by root on the host, in that directory.

## 2. Install them

The binary, on a host that has none:

```sh binary
test ! -e /usr/bin/tabellarius &&
install -D -m 755 tabellarius /usr/bin/tabellarius
```

Later versions of it take the place of this one by [another way](#replace-the-binary), which keeps the old one. The files that systemd reads:

```sh units
install -D -m 644 tabellarius.service /usr/lib/systemd/system/tabellarius.service &&
install -D -m 644 tabellarius.sysusers /usr/lib/sysusers.d/tabellarius.conf &&
install -D -m 644 tabellarius.tmpfiles /usr/lib/tmpfiles.d/tabellarius.conf &&
install -D -m 644 journald@tabellarius.conf /etc/systemd/journald@tabellarius.conf &&
systemd-sysusers tabellarius.conf &&
systemd-tmpfiles --create tabellarius.conf &&
systemctl daemon-reload
```

This creates the user `tabellarius` and its data directory, `/var/lib/tabellarius`. Nothing is started. To keep the data on a disk of its own, mount it there first: the unit waits for it.

## 3. Write the bootstrap file

```sh bootstrap
install -D -m 644 tabellarius.toml /etc/tabellarius/tabellarius.toml
```

Then edit it: `host_name` is the name of the mail host. Leave `data_directory` as it is, since the unit lets the service write there alone. Remove the listeners of a family the host does not have. The `imaps` and `imap` listeners are for the mail clients of the accounts, which sign in there to read and sort their mail. The `submissions` and `submission` listeners are for the applications that have a [Sending identity](#applications-that-send): an account cannot send mail through the server yet. All four need the certificate of the mail host: until it is there, nobody can sign in, since a password is taken over TLS alone. The `smtp` listeners take the mail of the Hosted domains. They offer `STARTTLS` once the mail host has a certificate, which the server asks for when its setting `acme.contact` has an address. Until then, and from a server that does not use it, mail comes in plaintext: its `Received` header says `ESMTPS` when it was encrypted.

## 4. Create the Master key

Settle two things first, since the key does not survive a change of them:

- **The machine id**, `/etc/machine-id`. systemd holds the secret that opens the key to it, and deletes that secret when the id has changed, even while it only reads it. A host made from an image or a clone gets its own id before this step, never after.
- **The TPM2**, when there is one. It has to be the one the host keeps.

```sh key
tabellarius keys init
```

Everything the server stores is encrypted under this key. It exists only as an encrypted systemd credential, `/etc/credstore.encrypted/tabellarius-master-key`, which systemd opens for the service. The command says what the credential opens with, and it matters:

- **The TPM2 of the host and a secret on its disk**, when there is a TPM2. A copy of the disk alone does not reveal mail.
- **A secret on the disk alone**, `/var/lib/systemd/credential.secret`, otherwise. Encryption at rest then protects backups and deleted accounts, but not a full copy of the disk.

**There is no Recovery bundle yet.** If the host is lost, or its TPM2, or that secret, the data directory cannot be read again, on this host or another. Until a later version makes one, keep nothing on this server that exists nowhere else. Do not change the machine id, do not clear the TPM2, and do not move the disk to another machine.

The key does not depend on the state of Secure Boot, which updates of the firmware change. That does not make every update safe: a TPM2 that is a part of the firmware can be emptied by one, and that of a virtual machine by a rebuild or a move to another host. On a virtual machine whose provider may do either, remove the virtual TPM2 before this step.

When the command says that the host has a TPM2 that cannot be used, it says why, and uses the disk alone. That can be repaired as long as the service was never started, since nothing is encrypted under the key yet: install what is missing, delete the credential and run the command again.

When it says that a register of the TPM2 is not zero, restart the host and run it again. A program that extends that register on a running host does not lose the key, but the service cannot start again until the host is restarted.

The command never replaces a key. It refuses when a credential of that name exists, or when the data directory already holds the keys of a server. With another `master_key_credential` in the bootstrap file, it prints what the unit then needs.

## 5. Check the host

```sh check
tabellarius preflight
```

Each line says `pass`, `warning`, `fail` or `not run`, with the cause, and what to do. The command changes nothing, and can be run again at any time, also while the server runs. When it is not satisfied, it ends with a status other than 0: follow what stands beside `fix`, and run it again.

It looks at what the host needs to **send** mail: outgoing port 25, the reverse DNS of its addresses, its clock, DNSSEC validation, and the blocklists you name. It does not see the host from outside: whether its ports are reached, or whether the `A` and `AAAA` records of the mail host are complete, is yours to check.

- **Behind address translation**, the host does not see its public address: name it, once per address, with `--address 192.0.2.25`. A public address that the host does see is checked as well.
- **Blocklists** are asked only when they are named, with `--blocklist bl.example.org`, once per list. Name those whose terms cover this use. A list that documents several codes needs every one of them, as in `--blocklist bl.example.org=127.0.0.2,127.0.0.3`: with a code missing it is reported as unavailable. So are most lists when the questions come through a public resolver, which they refuse, and a list about the addresses of a family it does not hold.
- **DNSSEC** needs nameservers that hand over signatures. A resolver on the host, such as Unbound, does. The stub of `systemd-resolved`, at `127.0.0.53`, did not on a Debian 13 host: the check of DNSSEC had no answer in time, and that of the reverse DNS failed too, since the stub gives the name of the host its local address. Both passed once the server read a `resolv.conf` that names the nameserver of the provider itself.

## 6. Start the service

Only a host that passes the checks starts the service. With `--address` or `--blocklist` above, give them here too.

```sh start
tabellarius preflight && systemctl enable --now tabellarius.service
```

The command returns once the server is ready, with its store open and its ports bound.

```sh status
systemctl status --no-pager tabellarius.service
tabellarius admin status
journalctl --namespace=tabellarius --no-pager --lines=20
```

The logs are in a journal of their own. They hold pseudonyms in place of addresses. A line is kept for 30 days: files that are older are deleted when the journal starts a new one, which what is written to it brings about. So the last lines of a service that is stopped stay until it writes again.

When the service cannot start or ends by itself, systemd starts it again after a few seconds, without end, so that it comes back once what it lacks is there. A service that keeps doing so is `activating (auto-restart)` in its status, and this number grows:

```sh restarts
systemctl show --property NRestarts tabellarius.service
```

The journal says why it ends.

Shortly after each start it also says `the pictures of messages are looked at in a confined process`. An error that `the sandbox does not start` in its place gives the reason: most often a unit older than the binary. When it says that a child was not ready in time, the host or its disk was too slow for several seconds, and the next picture is tried again. The server receives and serves mail all the same, but knows nothing of the pictures in it.

### Mail that leaves

Nothing may leave a new server, nor one that was upgraded to this version, until this is done. Once it is on, the server needs to reach port 25 of any host: a firewall that holds outgoing connections back has to let these through.

`tabellarius admin outbound enable --reason "..."` makes the checks of `tabellarius preflight` again, shows them, and turns outbound mail on when they pass. It takes the same options: give it the `--address` and `--blocklist` you gave above. It is run as root or as the service user.

- **A check that did not pass** keeps mail in. The command names it, with what to do. When you know better, `--override port-25-ipv4` lets mail leave all the same, once per check: the setting and the audit log keep the names. Run the command again once the cause is gone, and no override is left. An override of a check that passed is refused.
- **The reverse DNS of the IPv6 address** is the exception: mail leaves over IPv4 alone while it is wrong, and nothing overrides it. The server looks at it when it starts and every hour, five minutes later when the DNS does not answer, and at each `enable`, and uses IPv6 from the next look once it is right. When the host has no route over IPv4 either, `enable` is refused, as nothing could leave. The journal has a line for each change.
- **A host with several addresses**: `tabellarius admin config set outbound.source_ipv4 192.0.2.25` says which one mail leaves from, and `outbound.source_ipv6` does the same for IPv6. Set the second one too where the host changes its IPv6 address by itself, as its reverse DNS cannot follow. The checks are about these addresses, so neither changes while outbound mail is on: turn it off, change it, turn it on. An address the server refuses when it starts keeps mail in until that is done, and the status says so.
- **A host that gets a route over IPv6 later**: run `enable` again. The server finds the new address and uses it once its reverse DNS is right, but port 25 and the blocklists were not checked over IPv6.
- `tabellarius admin outbound status` shows whether mail may leave, what was overridden, the addresses, and why IPv6 is not used. `tabellarius admin outbound disable --reason "..."` turns it off at once.

The server does not make the checks again by itself, and does not stop because one of them would fail later: run `tabellarius preflight` when mail is refused elsewhere.

### DKIM keys

A signature lets the servers that get the mail of a domain check that it comes from there, and the large providers want one. Each Hosted domain has keys of its own, an Ed25519 and an RSA one. A key signs only once its record is in the DNS: a signature whose record is missing counts as none. Each message is signed as it leaves, with the keys that sign at that moment, for the domain of its author (`From`).

1. `tabellarius admin dkim create example.org` makes the keys and shows their records. Publish both: `zone` is the line for a zone file, and `name` and `value` are for the form of a DNS provider. The value goes in as it is, in one piece.
2. `tabellarius admin dkim confirm example.org` asks each nameserver of the domain for the records, and has the keys sign when all of them are right. Otherwise nothing changes, and the command says which nameserver has what. A provider may need some minutes to give a record to all its nameservers. Where the server sees another DNS than the Internet does, `--unchecked` passes over the check, and the audit log says so: look from outside first.

- **Replace the keys** with `tabellarius admin dkim rotate example.org`, then publish and `confirm` as above. The old ones sign until then. `confirm` deletes their private keys; leave their records where they are until the date `show` gives, because mail they signed may still be on its way. Nothing rotates by itself. Do it when somebody may have read a key, and otherwise once or twice a year.
- `tabellarius admin dkim discard example.org` deletes new keys that were not confirmed. Take their records away too.
- `tabellarius admin dkim show` lists the keys of every domain, or of the one you name. One whose private key does not open signs nothing, and the log says why: `rotate` replaces one that signs, and a new one that waits is taken away by `discard` and made again by `create`, or by `rotate` when others sign. One this version of the server cannot read at all, after a return to an earlier version for instance, is not in the list but in the log: `rotate` and `confirm` replace it when it signs, and `discard` deletes it when it waits.
- A domain that is removed takes its keys with it. Added again, it needs new ones, and their records. When that is on the day the old keys were made, the new ones have the same names and other values: replace the old records, and wait until their TTL is over before `confirm`. A server that still remembers an old record finds the signature wrong until then.

- **A domain without a key that signs** has its mail leave unsigned. The alert `domain-unsigned` says so for each domain, whatever number of messages leave, and names the command to run: `create`, or `confirm` when keys wait. It ends when a key of the domain signs, or when the domain is removed.
- **A domain whose keys do not open**, neither of them, has its mail wait: a receiver may refuse unsigned mail for good where the policy of the domain is strict. The alert says that mail waits, and `rotate`, then `confirm`, has the domain sign again. The mail that waits leaves at its next try, unless its time is over before.
- **A domain with one key of two that opens** has its mail leave with that signature alone, which receivers that do not check its type count as none. The alert says so, and the same commands end it.
- **Many domains at once:** 64 have an alert each. The alert `domains-unsigned` counts the others, and each gets its own as soon as there is room.
- **What is not signed.** Mail the server passes on for somebody else keeps the signature it came with and gets none. Nor is a message signed whose `From` names several authors, or whose headers are too long for other servers to check.
- `tabellarius_outbound_signatures_total` counts what is made ready to leave, at each try, with the label `outcome`: `both`, `one` or `none`. `none` that grows without the alert means authors of domains that are not hosted here, or headers of the kinds above.

No command shows a private key.

### A clock that was wrong

The server records the latest time it saw, and does not follow a clock that jumps ahead: the log says so, and for each hour it keeps its new time the store follows it by a day. A clock that was ahead for that long, or when the server started, leaves a later time in the store after it was set right, and until the clock gets there again, nothing is deleted for its age. `tabellarius admin clock status` shows both. Once the clock is right, `tabellarius admin clock reset --reason "the host started with a wrong date"` sets the store back to it. The command asks first, and the change goes to the audit log. It is refused while the clock itself is further ahead than time can have passed. What the server dated meanwhile, a deletion or a sign-in for instance, keeps its date. Work between two databases that a crash cut while the clock was ahead may be done once more for as long: do not set the clock ahead again.

### Accounts and their passwords

`tabellarius admin account create user01@example.com` creates an account and shows an Activation link, which works once, for the time the command states. It is shown this once and kept nowhere: send it to the holder of the account over a channel you trust, since whoever has it chooses the password. No command shows or sets the password of someone else.

- Until the server has a page for the link, the password is set on the host, as root or as the service user: `tabellarius account activate` asks for the link, then twice for the password, and shows none of them. In a script, give both on its standard input, one to a line. A password has 15 characters or more, and contains neither the domain of the address, nor the part before the `@` when that has 4 characters or more, nor `Tabellarius`. One of the million passwords seen most often in breaches is refused too; the server has the list with it and asks nobody.
- `tabellarius admin account reset-password user01@example.com --reason "..."` issues another link in the place of any earlier one. The password in use goes on working until the holder uses that link.
- When somebody else has the password, add `--revoke-password`: the password stops working at once, and nobody signs in with one until the holder uses the link. If the account itself must stop while you look into it, run `tabellarius admin account suspend user01@example.com` first, then the reset with `--revoke-password`, then `account resume` when the holder is ready: the stolen password works at no moment, and the link works once the account is resumed.
- An App password is a secret for one device: it opens the protocols it was made for and nothing else, with a second factor on or off, and is revoked alone. `tabellarius admin account app-password create user01@example.com --label "Pixel" --scope imap` shows it, this once: type it in the device, with or without its hyphens, in either case. Give `--scope` once for each protocol. The label is not a place for a secret: the list shows it, and so does the command line to whoever may read those of the host.
- `tabellarius admin account app-password list user01@example.com` shows the id, the scopes, the creation, the last use and the label of each. The last use is written down once in a while, so it can be a few minutes late. `tabellarius admin account app-password revoke user01@example.com <id>` takes one back.
- A password reset leaves the App passwords alone, and says how many there are. When somebody else had the account in hand, list them too and revoke those the holder does not know.
- A session ends with what opened it: the revocation of its App password, a new password or the revocation of the one it used, and for all of them the suspension or the deletion of the account. The mail client is told and disconnected at once, without a restart; the other sessions go on. The metric `tabellarius_imap_events_total` counts them as `signed_out`.
- `tabellarius admin account show` says until when a link is pending, never the link.

The password is stored as an argon2id hash, in the encrypted database. The attempts to sign in are kept six months, with the address they came from for 30 days; those that succeed from one network share a line for each hour.

### Applications that send

An application, a shop or a list for instance, gets a Sending identity in the place of an account: a name it signs in with, the addresses it may send as, and credentials that open the submission of mail and nothing else. It submits on port 465 with TLS, or on port 587 with `STARTTLS`, and signs in with the name of the identity and the secret of a credential, by `PLAIN` or `LOGIN`. An account cannot submit yet.

`tabellarius admin sending-identity create shop --type transactional --sender "shop@example.org"` creates one. The name and the type never change, and the audit log keeps the name after a deletion: name no person in it.

- `--sender` is given once for each address. One `*` before the `@` stands for any characters: `*@example.org` is every address of the domain, and of none below it. The domain is one of the server, and is not removed as long as an identity sends as it.
- `--source 192.0.2.0/24` has it sign in from there alone. Without a source it signs in from everywhere, so give one when the application has a fixed address.
- `--per-minute`, `--per-hour`, `--per-day` and `--per-message` limit its recipients, and `--queue-expiry` says after how many seconds mail that cannot be delivered is given up. `show` tells them all. The command says so when a message may have more recipients than the identity may send to in some time.
- `tabellarius admin sending-identity change shop` replaces what is given, a list as a whole; `--any-source` takes the sources away. A change of the sources ends its sessions.
- `tabellarius admin sending-identity credential create shop --label "web01"` shows a secret, this once. To replace one without a stop, create another, give it to the application, then `credential revoke` the first. `credential list` shows when each was last used. A use is on record for six months, as sign-ins are: `no use on record` is said of a credential that was not used since, and of one that never was.
- The envelope sender and the one address in `From` each have to be a sender of the identity; they may differ. A message without `Date` or `Message-ID` gets one. `Bcc`, `Resent-Bcc` and `Authentication-Results` are taken out, and so is a `Received` or an `X-Originating-IP` that contains the address the application connects from; what else the message says of its host stays. A name in `From` that has a comma has to be quoted, `"Shop, Ltd" <shop@example.org>`, and so does one that has another address in it: `554 5.6.0` refuses the message otherwise.
- Mail for the accounts of this server is delivered at once. While outbound mail is off, a recipient elsewhere is answered `451 4.3.2`: the application has to try again. Once it is on, such mail leaves at once, and is tried again for as long as `--queue-expiry` says when its server does not take it. This version does not sign it, so other servers may refuse it or take it for spam.
- An answer `451 4.7.1` names the limit that is reached, and the application tries again later. Each recipient counts, and a restart does not start the limits again. `554 5.5.3` is for a message with more recipients than the limit it names ever allows: split it, or raise the limit.
- A recipient of this server that does not exist is refused with `550 5.1.1`, and the session goes on. After many of them from one address within an hour, `SMTP_GUESSES_MAX` in `crates/types/src/limits.rs`, the answer to each further one takes half a minute: take the old addresses off the list of the application.
- `535 5.7.8` is said of a wrong secret, an unknown name, a suspended identity and an application outside of `--source` alike.
- `suspend` stops an identity at once and keeps its credentials for `resume`; `delete` takes them with it.
- Mail that leaves for another server has a return path made for each recipient, `b+` and a token at the domain of `From`. A server that took a message and could not deliver it reports it there, and the Delivery history says so. **Until the Cutover these reports are lost**: the `MX` of the domain is still the other server, which has no such address. They put nobody on a [Suppression list](bounces.md) either. What a server refuses at once is known all the same. A suspended identity still gets its bounces, a deleted one does not.
- The mail of an identity of the type `list` leaves with a link and an address to unsubscribe ([List mail](list-identities.md)). Until the Cutover the link works, on the host name of this server, and the address does not, for the same reason.
- `tabellarius admin bounce-key show` lists the keys behind these addresses. After a leak, `tabellarius admin bounce-key rotate --reason "..."` makes another one at once; bounces to the addresses made before are taken for 7 days more. When `show` says that no key signs, the server could not store its first one, for a full disk as a rule: mail still comes in, and what is to leave waits until there is room.

### Mail clients

A client connects to the mail host on port 993 with TLS, or on port 143 with `STARTTLS`, and signs in with the whole address of the account and its password. `autoconfig` does not serve these settings yet.

- `NO [AUTHENTICATIONFAILED]` is the one answer to a wrong password, an unknown address and an account that is suspended or has no password. `NO [UNAVAILABLE]` says that the server could not tell: the password is not to be changed, and the journal of the service says why, once an hour.
- `NO [LIMIT] Too many sign-ins` says how many seconds to wait. Too many sign-ins failed, from the network of the client or at the address from everywhere, and nothing was looked at of this one: the password may be right. Nobody has to lift it, it ends by itself. An App password goes on working meanwhile, and so does the password from a network that signed in to the account within `auth.limits.known_source_for`, unless that network is itself the one that failed too often.
- The limits are the settings that begin with `auth.limits.` in `tabellarius admin config list`, which gives the reason of each one. When people who share one public address wait for each other, raise `auth.limits.source_burst`. A change holds at once.
- A client on port 993 that is cut before any answer found the server without a certificate, or without room: `tabellarius admin certificates list` shows the first.
- `NO [CORRUPTION]` says that some messages cannot be read: their files are missing or damaged. The client shows the others. The journal of the service says why, once an hour, and `tabellarius_imap_events_total` counts them all as `message_lost`. Look at the disk first: the server has no copy to repair them from.
- `NO [LIMIT]` says that a command asks for more than the server does for one. Mail clients ask for less than that, or did so while many others sent large messages, which `tabellarius_imap_events_total` counts as `too_many_appends`: they try again later.
- A client reads, flags, copies, moves and deletes messages, adds its own, and creates, renames and deletes folders. It has the server search a folder, by flags, dates, sizes, header fields, text (Search, below) and what changed since it last looked. It cannot send mail yet. What it deletes is in Trash, and is gone for good once it is deleted there. The messages of a large folder that is deleted leave it some at a time, and the folder last: when the connection or the server stops in the middle, the folder is still there with the messages that did not leave yet, and the User deletes it again.
- A client that waits for mail (`IDLE`) is told within a second of what arrives and of what another device changes in the folder it shows, and one that comes back asks only for what changed. The server ends a session that waits for 30 minutes with `BYE Too late`: clients begin again before that, or connect again. `BYE [UNAVAILABLE]` means that the mail of the account cannot be read, and the journal of the service says why, once an hour.
- A search is refused with `NO [LIMIT]` too, when it asks for more than 64 conditions or takes more than two seconds, the wait for the other searches included: one search runs at once for an account, and four in all. The same holds for a client that has the server sort messages (`SORT`) or put them by Conversation (`THREAD`), which gives 65,000 of them at least and some 87,000 at most; a folder with more is sorted by the client, or for a part of it at a time. The answer waits for a minute at most, then is refused the same way, when it has more than some 2,500 messages and there is no room for it: an account whose clients are sending two messages at once has its folder of 50,000 messages sorted, but not put by Conversation until one of them has come; and the long answers of all the accounts have a common share, which clients that ask and do not read may take. `tabellarius_imap_events_total` counts these as `search_too_costly`. `NO [UNAVAILABLE]` says that the mail of the account is still being indexed, and `NO [CANNOT]` that a text has no letter and no digit to look for.
- `NO [TOOBIG]` refuses a message a client adds that is larger than the setting `smtp.inbound.max_message_size`.
- A host whose bootstrap file was written for an earlier version has no such listeners. Copy the tables of `imaps` and `imap` from `tabellarius.toml` into `/etc/tabellarius/tabellarius.toml`, open both ports from outside, and restart the service.

### Search

Each message is found by its text as soon as it is in an account: the subject, the names and addresses, the names of the files and the text of the body, whatever the case and the accents. The index is in the encrypted database of the account and has no option.

- **What is not indexed.** Of one message, the first megabyte of text, that of the messages attached to it included, and 64 KB of each of the subject, the senders, each kind of recipients and the names of the files. Of each part of a message, the first 8 MiB are read: a text that comes after more markup than that, or after a picture written into the page, is not found. What is inside an attached file is not indexed. Nor are the other header fields, a `List-Id` for instance: a search of a text anywhere does not look there, and one that names the field (`HEADER`) reads it from the messages themselves.
- **How a body is searched.** By words: `union` finds `unions` but not `reunion`, and a last word of one or two letters has to be a whole word. In the subject, a name, an address or the name of a file, three characters are found anywhere, within a word too.
- **What a search cannot ask.** A text of signs alone, as `***`, is found in the subject, a name, an address or the name of a file when it has three characters or more. Elsewhere the index has nothing of it, and the search is refused rather than answered. So is one for more than 128 words, for more than 130 characters in the subject, a name, an address or the name of a file, or for more than 1,024 bytes.
- **What a search for the messages without a text means.** It names those the index does not find the text in. A message that has it only in what is not indexed, past the first megabyte for instance, or in the middle of a word of its body, is named too: do not delete messages on the word of such a search alone. This is what `NOT BODY`, `NOT TEXT` and the like mean over IMAP, whatever name the mail client gives to it.
- **After an update.** The first version that has the index, and a later one that changes it, reads all the mail again, the newest first, account after account, while mail goes on arriving. Until an account is done, a search of a text in it answers that it is unavailable, rather than leave messages out; flags, dates and sizes are searched as before. The journal says `the mail was indexed` when an account is done. A restart goes on from where it was. When it cannot go on, because the disk is full or a message cannot be read for now, the journal has an error and the server tries again every five minutes. A message that cannot be read for now is named once as a warning, and the others are indexed meanwhile. The account has no search of a text until it can be read or has failed for a day, restarts included; with more than some 6,000 of them it takes longer. Then the account has its search again without them, and an error names each: look at the disk.
- **Messages a search of a text does not find.** Those an error of the journal names, because their file cannot be read, is gone or is damaged. The server tries them again each day, and when it starts, 250 failures at most each time. Once the disk is well, or the files are back, they are found with nothing else to do; restart the server not to wait for the next day. Where no message of an account can be read, the disk is at fault and not the messages: none is given up, however long it lasts, and the text of the account is not searched meanwhile.
- **Messages that are deleted.** A message destroyed is found no more at once. Its words stay in the encrypted index until that is merged: seven days after the oldest such deletion, or once more than one message in ten was destroyed, whichever is first. The server looks once a day, and when it starts, so words may stay for eight days and the time of the merge. This says nothing of the operation log and of backups, which keep what they hold for longer.

### Spam

Each message that comes in gets a score from the layers of the spam filter. In this version, `authentication` checks who sent the message, by SPF, DKIM, DMARC and ARC. `connection` looks at the server that brings it, at the lists its address and the domains of the sender are on, and at the number of recipients. `files` goes by the files attached to it, `content` by what it says and where its links lead, and `texts` knows the texts of spam you listed again. `greylist` has a doubtful server come back once. `statistics` compares it with what the account learned, and `relationship` its author with those the account hears from. `votes` knows whose mail, and which texts, the User or several others put in Junk. `known-correspondents` protects the mail of whom an account wrote to. `pictures` gives no points itself: it makes the fingerprints of the pictures, which `statistics` compares with those the account learned. `ordinary` gives none either: it takes away what the server and the files of a message have together beyond 4 points for signs that honest mail has too. Each later version that adds one says so in the change log.

- **What the score does.** From `spam.junk_threshold` on, 6 points unless set, a message goes to Junk. From `spam.refusal_threshold` on, 15 points unless set, the server refuses it at its end, and nothing of it is stored. Some findings decide alone, whatever the score. `tabellarius admin config set` changes both thresholds, for the next message. In the first weeks, set the second one as high as it goes: what the filter is wrong about is then in Junk, where its User finds it, and not refused.
- **A forged sender.** The domain of the author says in the DNS what to do with mail that is not its own. Where it says `reject`, the message is refused; where it says `quarantine`, it goes to Junk. So does a message whose author is open to doubt: an address in `From` that nobody can read, more than one `From`, or a header too long to be read. The rest of what the checks find is worth a few points, never enough for Junk by itself. When the DNS does not say what the domain asks for, nor any domain above it, nothing is held against the message.
- **A forged sender, or a DNS that does not answer.** When nothing proves the author, and the DNS gives no answer about a signature or a sender that could, a domain that says `reject` has its mail put off: the other server is told `451 4.7.1` and tries again. Under `quarantine` the mail goes to Junk. An honest domain whose DNS is broken is put off for as long as it is broken: the queue of its server decides when to give up, most often after some days, and tells its user. This server keeps no list of them. `tabellarius_spam_verdicts_total{decision="deferred"}` counts each try. A message is also put off when the server is too busy to finish these checks in time. The same goes for a list or a forwarder that you trust, when its key alone cannot be had.
- **A server on a list.** A list whose class is `high` in [the catalog](reputation-services.md) refuses the server for each recipient, before the message is sent: `550 5.7.1`, with the name of the list and the page where one asks to be removed. In the catalog of today that is `spamhaus-zen` alone. A list that begins to list everything refuses nobody: it is out of use as soon as it is found so, with an alert. The reply to the first recipient waits two seconds at most for it; an answer that comes later refuses at the end of the message. **An Organization without a key of Spamhaus refuses nobody this way**, since the list may not be asked: `tabellarius admin reputation list` shows it. The other lists count in the score.
- **What counts in the score.** A server without a reverse name, one whose name does not lead back to its address, one named like the line of a subscriber, one that talks before it is greeted, a list of the class `low`, and many recipients. Together they send a message to Junk; they never refuse one by themselves.
- **Who has to come back.** A server with one of these signs, but for the number of recipients, is told `451 4.7.1` the first time. Mail servers try again by themselves, and the message is taken four minutes after the first try at the earliest; a server that came back does not wait again for 30 days. A server whose name leads back, for an author SPF or DKIM proves, never waits: the code of a sign-up from a well-run sender comes at once. Nor does what comes through a Trusted relay, nor the proven mail of somebody an account knows, nor mail to `postmaster` and `abuse`. `tabellarius_greylist_total` counts the messages of doubtful servers by what was known of them: `no_room` counts those that did not have to wait because a hundred messages of their network, the first for four minutes or more, or too many of all, were waiting already.
- **The greeting** of port 25 comes after one second to a server of the Internet, since a program that sends spam often talks before. With half of the connections of port 25 in use, nobody waits any more, there nor for a list: `tabellarius_smtp_events_total{event="wait_left_out"}` counts it.
- **What a message says of it.** `Authentication-Results`, near the top of each message, has the results and whether TLS protected the message on its way. A header of that name that a sender wrote in the name of this server is removed.
- **Mail that is forwarded.** A server that passes a message on unchanged leaves the signature of the author whole, and the checks pass. One that changes it breaks them: a mailing list that adds a footer, for instance. A list that signs its mail is put in Junk where its author's domain says `reject`. To have its mail judged by the rest, add its domain: `tabellarius admin config set spam.trusted_forwarders "lists.example.net, forwarder.example"` replaces the whole list, which is empty at first. Whoever holds one of these domains can then write to you in the name of anybody, so name few, 16 at most, and none that lets strangers send through it.
- **Attached files.** A message with a program, a script or a document with macros is refused, and others get points. [Files attached to messages](attachments.md) has the list, the two settings that change it, `spam.programs` and `spam.macros`, and what the server tells a reputation service of a file.
- **What a sender is told.** A refusal is `550 5.7.1` with a short reason, in the session of the server that brings the message, which tells its own user. This server writes to nobody about it, whatever the message asked for, as its sender may be forged.
- **What an account learned.** The layer `statistics` compares a message with those the account learned from as spam and as wanted mail, and gives up to 4.9 points, or takes 3 away. It takes some away only when SPF or DKIM proves a domain that is among what the account wants, or an address when the domain is that of a large mail provider. Up to 200 examples of spam or of wanted mail it gives less than half a point, and its full weight comes with 400 of each. Beside signs honest mail has as well (a server without a reverse name, an ordinary file, a doubtful layout), its points bring a message to Junk only when enough pairs of words of the message are known from spam; otherwise the two share one bound of 4.49 points, and `ordinary-capped` says what was taken off. The signal is named `known-learned-spam` in the first case, `like-learned-spam` in the other. Even then it gives all its points only for words that several examples of spam have, in a language the account also wants mail in, and fewer against a proved sender the account has wanted mail of. An account that learned nothing has no signal from it. [What teaches the spam filter](spam-learning.md) says what makes an account learn.
- **What the accounts learned together.** An account with fewer than 200 examples of a label is helped by how common a word is in what the others learned, made again once a day. A word counts when five accounts have learned it, closed ones not counted, and nobody is told which, or that others have it. `tabellarius admin config set spam.server_statistics false` stops that from the next message on, and empties the table.
- **What is kept of a message that was learned**: hashes of its words, not the words, for as long as the message is one of the 1,000 examples kept of its label. When one more comes, those older than 13 months leave first, then what the User did not say, then the oldest; the latest 200 stay whatever told their label, but for spam that only the filter judged. So a message the User moved can stay long after newer ones have left, and longer than the message itself, should it be deleted, but no longer than the account.
- **Whom an account knows.** The mail of somebody the User of the account wrote to is not refused for its score and does not go to Junk, once SPF or DKIM proves the address it is from. Mail that is shown to be forged gains nothing by the address. An account cannot send mail yet, so none knows anybody.
- **Mail to `postmaster` and `abuse`** is never refused for what it holds: a sender who was refused by mistake can write there. It goes to Junk where it would be refused. A message for one of them and for somebody else gets `452 4.5.3` for the second recipient, and the other server sends it that copy on its own.
- **Why a message is where it is.** `tabellarius admin spam explain user01@example.org --message-id "<1@mail.example.net>"` shows its score, the thresholds there were, who sent it as the checks found it, and what each layer found or why it was not evaluated. The signal of `statistics` has how much the message is like spam, from 0 to 1, how many examples of the account that comes from, and words of the message that weighed most. The line `author` says whether the account knew the author then, and what proved it: `not-known`, `no-author` when the message names nobody an account could know, `known-undetermined`, `known-not-aligned`, or `known-aligned-` with `spf`, `dkim` or `spf-dkim`. `--mailbox Junk --uid 12` names a message by its place. That is the sure way: a sender chooses the `Message-ID`, and can send others with the same one after it. The latest are shown, and the command says when there are more.
- **What was refused.** `tabellarius admin spam rejections` lists the refusals of the last 30 days, the latest first and one page at a time; `--since`, `--until`, `--sender-domain`, `--recipient` and `--reason` choose among them. Times are in UTC. A client is shown by a pseudonym. Past some refusals in an hour, for a network of clients or for all of them, the others are counted by reason and not detailed. That count is of a whole hour: `--since` a moment within the hour shows it too.
- **Both commands show who writes to whom**, so each is in the audit log before it shows anything. When that fails, it shows nothing.
- **Pictures** that could not be looked at give no points, and are no failure of the layer: `explain` says how many there were, and why. `tabellarius_sandbox_pictures_total` counts all of them by what is known of each: many under `busy`, `late` or `no_memory` say that more slow pictures come in than the server looks at.
- **When a layer fails**, the others decide, but for `files` and `authentication`: a message these could not judge is put off, whatever the cause. The metrics count it (`tabellarius_spam_layer_failures_total`). For a message that was taken, `explain` names the layer. Nothing is kept of one that was put off, but the log has a line for it, `a message is put off that a spam layer did not judge`, with its `id` and with each such layer and the cause. The line `message refused` with the same `id` has the pseudonym of the server that brought it. Have an alert on `rate(tabellarius_spam_layer_failures_total{cause="late"}[5m])`: when it stays above zero, more costly mail comes in than this host can judge. Mail is then put off while `files` or `authentication` are late, and judged without the others. The alert `spam-layer` is of another kind: work of that layer on a message never ends. Its text says what becomes of the mail. While another thread takes the place of the lost one, mail is judged as before: restart the server when it suits. When none is left (cause `held`), mail is put off if the layer named is `files` or `authentication`, and judged without the others. The server then stops for its unit to start it again, and the alert `spam-restart` tells of it. It does not do so twice in short succession: when `spam-layer` is open again soon after, restart it by hand, or leave it, and the senders try again. In each case report it, for it is a defect. The alert `spam-layer-panics` tells that the code of a layer failed on several messages (cause `panicked`, which the metrics count from the first one). Such a message is put off by `files` and `authentication` at each try, until its sender gives up after some days, but for mail to `postmaster` and `abuse`, which is taken unjudged. When another layer fails, it is judged without that one. When only a lookup of `files`, `content` or `connection` fails, at a reputation service or for the name of a client, the layer judges by the rest: nothing is put off for it, and neither the metrics nor `explain` say so, but the alert counts it. Other mail is not touched, and a restart changes nothing. Report it with the place the log gives for the panic: the field `place` of each line `internal failure: a panic`. Compare those places for as long as the alert is open. One failure a day keeps it open, and a second defect of the same layer then raises no other alert: another place is another defect, to report as well. An account that is too busy to say whether it knows an author SPF or DKIM proves has the mail its score would send to Junk tried again: for five minutes when the message is recorded, from the first time the account was too busy for it, and otherwise for two hours, during which the server of the sender is answered `451`. Then the message goes to Junk, and `explain` says so on the line of `known-correspondents`. The cause `lost` is for a message whose results could not be kept, or read again, before its copies were made: the copies are filed by the rest, and every `Authentication-Results` goes from them, since nobody knows any more which ones are forged.

What a message goes without when `explain` shows a layer as not evaluated:

| Layer | Not evaluated |
| --- | --- |
| `authentication` | Nobody knows whether the sender is who the message says: the DMARC policy of the domain is not applied, and the author is not proved. The server of the sender is asked to come again instead, but for mail to `postmaster` and `abuse` and for results that were lost (cause `lost`). |
| `connection` | The server that brought it and the lists it is on give no points. |
| `files` | No file is refused and none gives points. The server of the sender is asked to come again instead, but for mail to `postmaster` and `abuse` and for results that were lost (cause `lost`), and a file refused for its name still is. |
| `texts` | It may have a text you listed as spam. |
| `pictures` | Its pictures have no fingerprint, so `statistics` knows none of them again. |
| `ordinary` | The signs that honest mail has too keep all their points: look here first when wanted mail is in Junk. |
| `content` | Neither what it says nor where its links lead gives points: spam that lives by its links may be in the Inbox. |
| `greylist` | A doubtful server did not have to come back. |
| `statistics` | What the account learned gives no points and takes none away. |
| `votes` | Whom and what the User, or others, put in Junk gives no points. |
| `relationship` | An author who looks like somebody the User knows gives no points and no warning. |
| `known-correspondents` | Nobody knows whether the account knows the author, so nothing keeps the message out of Junk. |

### Mail that comes through another server

When a server you run passes on the mail of a domain, as the old one does while a domain moves, the address that connects is that of the relay. Name it, and it may say who brought it each message:

- `tabellarius admin config set smtp.inbound.trusted_relays "192.0.2.10, 2001:db8::10"` replaces the whole list. It takes single addresses, no names or networks. An empty text empties it.
- The relay has to say it. Postfix does with `smtp_send_xforward_command = yes`.
- Name only a server you run: what it says of its clients is believed.

The list is read when a connection opens. A relay you take off it keeps its right until its session ends, and one that goes on bringing messages can put that off without limit. To end it at once, restart the service, if it runs: `systemctl try-restart tabellarius.service`.

## Replace the binary

Build the files of the new version as above, and copy them to the host in a directory of their own. When files of `dist/` changed, first run the second block of [step 2](#2-install-them) there. Then, in the same directory:

```sh replace
RUNNING="/proc/$(systemctl show --property MainPID --value tabellarius.service)/exe" &&
test -e "$RUNNING" &&
{ cmp --silent "$RUNNING" tabellarius ||
  { install -m 755 "$RUNNING" /usr/bin/tabellarius.saved &&
    mv /usr/bin/tabellarius.saved /usr/bin/tabellarius.previous; }; } &&
install -m 755 tabellarius /usr/bin/tabellarius.new &&
mv /usr/bin/tabellarius.new /usr/bin/tabellarius &&
systemctl try-restart tabellarius.service &&
tabellarius admin status
```

It keeps the version that runs as `tabellarius.previous`, the one known to work, whatever is installed. It can be run again: the new version is never kept in the place of the old one. It stops before it changes anything when the service does not run: roll back first.

Never run `tabellarius keys init` again: the new binary opens the same credential and the same data directory, and the mail stored before is kept as it is, under the same keys.

### Roll back

If the new version does not work:

```sh rollback
install -m 755 /usr/bin/tabellarius.previous /usr/bin/tabellarius.new &&
mv /usr/bin/tabellarius.new /usr/bin/tabellarius &&
systemctl is-enabled --quiet tabellarius.service && systemctl restart tabellarius.service &&
tabellarius admin status
```

When files of `dist/` had changed, first run the second block of [step 2](#2-install-them) in the directory of the old version. A version that finds in the store something only a newer one understands ends with status 65, and systemd does not start it again: then only the newer version can open the data.

## What carries over

This host becomes the Cutover host, the one the real domains move to. Its credential, its data directory and its bootstrap file are kept as they are. The package, the setup page and the Recovery bundle adopt them: the first two never create others beside them, change the key or ask for a reinstall, and the third is made from the key this host already has. Until then:

- keep `/var/lib/tabellarius`, `/etc/credstore.encrypted/tabellarius-master-key`, `/var/lib/systemd/credential.secret`, `/etc/machine-id` and `/etc/tabellarius/tabellarius.toml`;
- do not reinstall the host.
