# Spike S5 runbook: a week with Thunderbird, iOS Mail and the Gmail app

Author: Romain G. Story 1.17. For the owner: the part of spike S5 that
needs real devices. `VERDICT.md` keeps the client cells pending until this
week is done; the results go back into those cells.

## What the week answers

The spike server stores messages the AD-7 way: one message, several
Mailbox memberships, flags and keywords shared by every membership, only
`\Deleted` per membership. COPY adds a membership instead of a copy.
imaptest shows where a test suite notices (VERDICT.md); this week shows
whether the three target clients notice. For each client, record:

1. **Duplicates**: a message shown twice in one folder, or a sent message
   twice in Sent (FR-53 asks for exactly once).
2. **Lost flags**: a read, flagged or answered state that reverts, or a
   flag set on one client that another never shows.
3. **Resync loops**: a client that downloads a whole folder again and
   again (battery, data, a spinner that never stops).
4. **Junk keywords without a human action** (PRD §13 Q5): which clients
   set `$Junk`, `$NotJunk`, `Junk` or `NonJunk` on their own.
5. **Gmail app All Mail** (§13 Q4): which folder, if any, the app shows as
   All Mail, and whether it misses one.
6. **Gmail app "Report spam"** (§13 Q2): does it move the message into the
   server's Junk folder.

The server logs every command of every client as one JSON line, with the
client's ID (`Thunderbird/...`, `iPhone Mail/...`, the Gmail app's), so
the log answers most of these without notes. `s5-imap report` turns the
log into a per-client summary.

## 1. Run the server on a reachable host

The phones must reach the host on port 993. A small VPS, or a machine on
the home network with port 993 open to the phones only, both work.

The prototype is not a mail server to keep data in: the store is an
unencrypted scratch SQLite file, there is no rate limiting and no inbound
SMTP. Use a dedicated account, put only mail you would accept to lose or
leak in it (copies of newsletters and test messages), restrict port 993 to
your own addresses if the host is public, and delete everything at the end
(section 5).

Build the image where the repository is checked out (the build image is
the pinned official Rust image, the same one the S3 live runs used):

```sh
cd spikes/s5-imap
docker build \
  --build-arg BUILD_IMAGE=rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 \
  -t s5-imap-week .
```

To run it on another host, copy the image over
(`docker save s5-imap-week | ssh HOST docker load`). Then, on the host:

```sh
docker volume create s5-imap-week-data
docker volume create s5-imap-week-certs
docker run -d --init --name s5-imap-week --restart unless-stopped \
  -p 192.0.2.10:993:993 \
  -v s5-imap-week-data:/data -v s5-imap-week-certs:/certs \
  -e S5_USERS="owner:A-LONG-RANDOM-PASSWORD" \
  -e S5_HOSTNAME=mail.example.com \
  s5-imap-week
```

Publish port 993 only, and only on the one address the phones reach
(`192.0.2.10` above stands for it; on a home machine, its LAN address).
Docker writes its own iptables rules ahead of ufw and firewalld, so a
host firewall does not filter a published port: either bind to an address
that is not public, or filter in the `DOCKER-USER` chain (Docker's
"Packet filtering and firewalls" page shows how). Port 143 (STARTTLS) is
not needed by the three clients and stays unpublished.

`S5_HOSTNAME` is the name the clients connect to. Without a certificate in
the `certs` volume the server makes a self-signed one for that name. Each
client then asks once to accept it:

- Thunderbird: "Add Security Exception", then "Confirm".
- iOS Mail: "Cannot Verify Server Identity", "Details", "Trust".
- Gmail app: security type "SSL/TLS (accept all certificates)".

iOS is the least forgiving with self-signed certificates. If a client
refuses, put a real certificate for the name into the volume instead
(`cert.pem` with the full chain and `key.pem`, PEM, before the first
start), from whatever ACME tooling already serves that name.

The command log is `/data/commands.jsonl` in the data volume. It is
personal data and stays on the host, never in the repository: each line
carries the time, the peer IP address, the user name, the client's ID
string (name, version, sometimes OS and device), Mailbox names, flags and
keywords, APPEND Message-IDs, SEARCH criteria (which can hold addresses
and words searched for), and the first 200 characters of any command the
codec could not parse (LOGIN and AUTHENTICATE arguments are redacted,
nothing else is). The account stores in the same volume hold the
messages themselves.

## 2. Set up the three clients

Manual setup on each, never autodiscovery (the prototype serves none):

| Setting | Value |
| --- | --- |
| Incoming | IMAP, `S5_HOSTNAME`, port 993, SSL/TLS, normal password |
| User name | `owner` |
| Outgoing | your existing submission server (the prototype has no SMTP) |

The Gmail app checks the outgoing server during setup; give it the
existing Modoboa submission settings. Messages sent from any client then
leave through Modoboa and the client stores its copy in the S5 Sent
folder, which is exactly what item 1 looks at.

Folders exist from the start, with their SPECIAL-USE attributes: `INBOX`,
`Junk`, `Sent`, `Drafts`, `Trash`, `Archive`. On day 1, note in each
client which folder it uses for each role (some clients create their own
`Sent Items` or `[Gmail]/...` folders; that is a finding).

Thunderbird: keep the adaptive junk filter as it is by default (enabled
for the account), since item 4 is about what it does without you.

## 3. Put mail in

There is no inbound SMTP. Each day, add a few messages to INBOX by IMAP
APPEND, which is what delivery looks like to the clients (IDLE wakes them
the same way). From any machine with curl:

```sh
for file in ./samples/*.eml; do
  curl --silent --insecure --url "imaps://mail.example.com/INBOX" \
    --user "owner:A-LONG-RANDOM-PASSWORD" --upload-file "$file"
done
```

Thunderbird can also copy messages from your real account into the S5
account (drag with Ctrl held). Include a few spam samples so Thunderbird's
filter has something to act on.

## 4. Every day, on each client

| Day | Action | Look for |
| --- | --- | --- |
| 1 | Set up, let the first sync finish; note the folder mapping | duplicates after the first sync, folders created by the client |
| 1 to 7 | Add mail (section 3); read some on one client, check the others | read state agrees everywhere |
| 2 | Copy a message from INBOX to Archive (Thunderbird: Ctrl+drag), then delete it from INBOX and empty nothing | the Archive copy is still there and not deleted (FR-54); nothing in Trash |
| 2 | Mark the INBOX message read on the phone before deleting it | the Archive copy turns read too: that is shared flags, expected, but note whether any client seems confused |
| 3 | Delete a message that is only in INBOX; then delete it again from Trash | it appears in Trash, then is gone everywhere |
| 3 | Flag and unflag on each client, in turn | no flag reverts |
| 4 | Write a long draft on Thunderbird (autosaves) and on iOS, leave it open 15 minutes, send it | Trash does not fill with draft versions; Sent has it once |
| 5 | Mark a message as junk on each client (Thunderbird "Junk", iOS "Move to Junk", Gmail app "Report spam"), and one as not junk | where the message ends up; item 6 for the Gmail app |
| 6 | Archive a message on each client with its own archive action | which folder each one uses |
| 1 to 7 | Leave all three clients running overnight | resync loops show the next morning (section 5) |

Note anything odd with the time, the client and what you did. The log has
the protocol side; your note has the screen side.

## 5. Collect, then tear down

Summarize the log on the host (counts, mailbox names and unparsed command
lines only, no message content):

```sh
docker exec s5-imap-week s5-imap report /data/commands.jsonl > s5-week-report.md
```

Per client, the report gives the commands used, the lines the codec could
not parse, SELECTs per mailbox, FETCHes answered for every message of a
mailbox (with message content, and flags only, counted apart; a
CONDSTORE resync counts by what it returned), the same three counts per
hour (a resync loop is an hour after hour of whole-mailbox fetches while
nobody uses the client), APPENDs per mailbox with
repeated Message-IDs (duplicates in Sent), flag removals, what expunges
did (kept, moved to Trash, destroyed, superseded draft), every junk keyword
change with its time (compare with your notes: a change you did not make
is an automatic one) and every COPY or MOVE into or out of Junk (AD-20
trains on those moves).

Fill the client cells of `VERDICT.md` from the report and your notes:
duplicates, lost flags, resync loops, automatic junk keywords, the Gmail
app's All Mail and "Report spam". Copy counts and conclusions, not the raw
report: it names your folders, client versions and unparsed lines, and
the raw log holds peer addresses, Message-IDs and search criteria (section
1). Keep both outside the repository. Then remove everything:

```sh
docker rm -f s5-imap-week
docker volume rm s5-imap-week-data s5-imap-week-certs
docker image rm s5-imap-week
```

## When the week counts as passed

The S5 exit rule asks that the three clients "accept shared-flags COPY
semantics for a week". The client cells pass when, over seven days, no
client shows a duplicate, a lost flag or a resync loop that the shared
flags model causes. A problem the model does not cause (a client bug, the
prototype's missing extensions) is recorded with its cause and does not
fail the cell. Answers to §13 Q2, Q4 and Q5 are recorded whatever they are;
they decide the follow-ups named in VERDICT.md, not the exit.
