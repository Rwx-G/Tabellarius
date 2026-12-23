# Spike S3 verdict: TLS build and post-quantum interoperability

Author: Romain G. Date: 2026-12-20. Story 1.3, decides AD-10.

## Result

**AD-10 confirmed, with one refinement of the classical retry rule (below).**
The exit rule is met for the build, for Postfix in both directions and for
outbound delivery to the major MX. Inbound delivery *from* the major
providers was measured later, on 2026-12-23 (story 2.14), for those the
owner has an account with.

Exit rule (spine, spike table): "aws-lc-sys builds in the Docker image;
handshake matrix against major MX and Postfix versions green with the
classical and plaintext fallbacks".

| Criterion | Status | Evidence |
| --- | --- | --- |
| aws-lc-sys builds in the Docker image | met | `results/build.json` |
| Postfix versions, both directions | met | `results/local.jsonl` |
| Classical fallback | met | `results/local.jsonl` (middlebox cells) |
| Plaintext fallback, never under a TLS requirement | met | `results/local.jsonl` (old-peer cells) |
| Major MX, outbound | met for 7 of 8; Free answers `502` to EHLO, before TLS | `results/pc-outbound.jsonl`, `results/live-outbound.jsonl` |
| Major MX, inbound | met for the 3 senders measured: Gmail, Outlook.com and the owner's Modoboa; no account with the 6 others | [the live measures](#live-measures-from-the-interim-host) |
| TLS 1.0 and 1.1 never negotiated | met in every cell | all results |
| No post-quantum group offered alone | met | `results/local.jsonl` (`offered-groups`) |

## Build

rustls 0.23.48 on aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0) builds with
`--locked` in the CI image and in the pinned `rust:1.100.1-bookworm` image.
Each build takes 22 s from an empty target directory on 24 CPUs, and the
two images produce byte-identical binaries. Against the current
`tabellarius` binary, the release binary grows by 3,948,512 bytes
(3,610,672 stripped). `cargo deny check` with the root `deny.toml` passes
on the spike graph: no `ring`, no OpenSSL, one `aws-lc-sys`.

## Local matrix (2026-12-08, all 52 expectations green)

Peers: Postfix 3.7 (Debian 12), Postfix 3.10 (Debian 13) with its own
defaults, Postfix 3.10 with OpenSSL choosing the groups, a TLS 1.2-only
Postfix, a Postfix without STARTTLS, a TLS 1.0/1.1-only Postfix, and a
middlebox that drops a first TLS record over 1,000 bytes.

| Cell | Result |
| --- | --- |
| Postfix 3.7 and 3.10 (defaults), both directions | TLS 1.3, X25519, first attempt |
| Postfix 3.10 with OpenSSL groups, both directions | TLS 1.3, X25519MLKEM768, no HelloRetryRequest |
| TLS 1.2-only Postfix, both directions | TLS 1.2, X25519, first attempt |
| Middlebox, outbound (opportunistic and required) | hybrid fails, one classical retry succeeds, no plaintext |
| Middlebox in front of our server, rustls sender | one classical retry succeeds |
| Middlebox in front of our server, Postfix sender | Postfix defers, then delivers in plaintext |
| TLS 1.0/1.1-only peer, outbound opportunistic | `protocol_version` alert, no classical retry, one plaintext retry succeeds |
| TLS 1.0/1.1-only peer, outbound required | fails, no plaintext attempt |
| TLS 1.0/1.1-only peer, inbound | handshake refused, Postfix delivers in plaintext |
| No STARTTLS, opportunistic / required | `no-starttls` / `fail` |

ClientHello sizes measured at the middlebox: rustls hybrid 1,443 bytes,
rustls classical 221, OpenSSL 3.5 hybrid 1,623.

## Major MX, outbound (2026-12-20, from the development PC)

EHLO, STARTTLS, EHLO, QUIT against the most preferred MX. No mail was sent.
Port 25 was open from the development PC on that day. The source address in
the evidence is redacted to `192.0.2.10`.

| Provider | Version | Group | Handshake |
| --- | --- | --- | --- |
| Gmail | TLS 1.3 | X25519MLKEM768 | Full |
| Yahoo | TLS 1.3 | X25519MLKEM768 | Full |
| Proton | TLS 1.3 | X25519MLKEM768 | Full |
| iCloud | TLS 1.3 | X25519 | Full |
| GMX | TLS 1.3 | X25519 | Full |
| Microsoft (outlook.com) | TLS 1.3 | secp384r1 | HelloRetryRequest |
| Orange | not reached | | greeting refused: residential source address on a blocklist |
| Free | not reached | | `502` to EHLO before STARTTLS |

No provider needed a retry. The two that were not reached failed for
reasons unrelated to TLS. They were tried again from a rented host (below):
Orange was reached, Free was not.

## Findings

1. **Hybrid first costs nothing with the major providers.** Three
   providers negotiate X25519MLKEM768. Two others take the X25519 share
   that rustls sends alongside the hybrid one, with no extra round trip.
   Microsoft asks for a HelloRetryRequest to secp384r1. That is the
   server's choice and it succeeds on the first attempt.
2. **Postfix does not offer the hybrid group by default.** Postfix 3.10
   on Debian 13 offers no ML-KEM group with its own defaults, and Postfix
   3.11 offers it only after a HelloRetryRequest (per its release notes).
   The X25519 fallback is therefore what most self-hosted peers will
   negotiate for some time. That is expected and needs no change.
3. **Refinement of the classical retry rule (AD-10, FR-41).** A classical
   group list can only cure a failure caused by the hybrid key share. The
   spike therefore skips the classical retry in two cases: a
   protocol-version refusal (`protocol_version` alert, or no TLS 1.2 or
   1.3 on the server), and a STARTTLS command refused with an SMTP reply
   (`454`). Both cases still get the plaintext retry when the destination
   is opportunistic. After the handshake, an unexpected SMTP reply is an
   SMTP failure, not a TLS one, and triggers no retry.
4. **Inbound fallback is the sender's to make.** A Postfix sender has no
   classical retry. After a failed handshake it defers the message (4.7.5)
   and falls back to plaintext only once the message is older than
   `minimal_backoff_time` (300 s by default). Decision: the server keeps
   advertising STARTTLS to such peers and does not try to remember them. A
   failure that the sender's network caused may be transient, and dropping
   STARTTLS would turn it into permanent plaintext. NFR-18 already records
   the resulting plaintext session.
5. **TLS 1.0 and 1.1 never get through.** rustls refuses a TLS 1.0/1.1
   ClientHello on the server side, and a TLS 1.1-capped peer answers the
   rustls ClientHello with `protocol_version`. The NFR-18 floor needs no
   configuration beyond the rustls defaults.
6. **Large senders do not all offer the hybrid group yet.** Gmail came in
   with X25519, although its own MX takes X25519MLKEM768. Outlook.com came
   in with secp384r1, the group its MX asks for too.
7. **Free refuses EHLO.** It answered `502` to both addresses it was tried
   from. A client may go on with HELO then (RFC 5321, section 3.2), where
   there is no STARTTLS: a point for the outbound client of epic 5, for
   opportunistic destinations. Whether Free takes mail that way was not
   tried.

## Live measures, from the interim host

Story 2.14, measured on 2026-12-23 with commit `eba7768f`, on a rented
Debian 13 host installed by the commands of
`docs/operations/interim-host.md`, with a certificate from Let's Encrypt. A
script followed the steps below. A cell that is not measured says why.

### Inbound

| From | Version | Key exchange | Cipher | Date |
| --- | --- | --- | --- | --- |
| Gmail | TLSv1.3 | X25519 | TLS_AES_256_GCM_SHA384 | 2026-12-23 |
| Outlook.com | TLSv1.3 | secp384r1 | TLS_AES_256_GCM_SHA384 | 2026-12-23 |
| Yahoo | not measured (no account there) | not measured | not measured | not measured |
| iCloud | not measured (no account there) | not measured | not measured | not measured |
| Proton | not measured (no account there) | not measured | not measured | not measured |
| GMX | not measured (no account there) | not measured | not measured | not measured |
| Orange | not measured (no account there) | not measured | not measured | not measured |
| Free | not measured (no account there) | not measured | not measured | not measured |
| The owner's Modoboa | TLSv1.3 | X25519 | TLS_AES_256_GCM_SHA384 | 2026-12-23 |

Microsoft 365 sends through the servers of Outlook.com, and Google Workspace
through those of Gmail: their rows hold for both.

### Outbound

| To | Version | Key exchange | Cipher | Date |
| --- | --- | --- | --- | --- |
| Orange | TLSv1.3 | X25519 | TLS_AES_128_GCM_SHA256 | 2026-12-23 |
| Free | not measured (`502` to EHLO before STARTTLS) | not measured | not measured | 2026-12-23 |
| The owner's Modoboa | TLSv1.3 | X25519 | TLS_AES_256_GCM_SHA384 | 2026-12-23 |

### Steps

`<host>` is the name of the mail host, `<domain>` a test domain whose MX
record names it.

1. On the host, have a certificate, without which `STARTTLS` is not offered:
   `tabellarius admin config set acme.contact <address>`, then
   `tabellarius admin certificates list` until it shows the one of `<host>`.
2. `tabellarius admin domain add <domain>`, then
   `tabellarius admin account create user01@<domain>`.
   `tabellarius admin domain verify <domain>` must pass its MX record.
3. From an account at each provider of the first table, and from the Modoboa
   server, send one message to `user01@<domain>`, with the name of the
   provider as its subject. A provider whose handshake fails may come back
   only after some minutes.
4. On the development machine, in a clone at the version the host runs, build
   what reads the mail, and copy the directory `target/mail-reader` to the
   host:

   ```sh
   docker build --build-arg CI_IMAGE="$(sh scripts/ci-image.sh)" \
     --file tests/e2e/sut/Dockerfile --target mail-reader \
     --output type=local,dest=target/mail-reader .
   ```

5. On the host, as root, write the mail out and look at what the server found
   when it received it. The service is stopped for some seconds, and the
   senders come back.

   ```sh
   sh mail-reader/read-mail.sh mail
   grep -r -m 1 -A 1 '^Received: from ' mail
   grep -r -m 1 -i '^Subject:' mail
   ```

   The second line of each header reads `by <host> with ESMTPS id <id> tls
   <cipher> group <key exchange> (<version>);`. `ESMTP` without the `S` is a
   message that came in plaintext: write that. Then delete the directory
   `mail`: it holds the messages in clear.
6. The server cannot send yet, so the client of this spike measures the other
   direction. It has the policy of AD-10, says `EHLO`, `STARTTLS`, `EHLO` and
   `QUIT`, and sends no mail. On the development machine, in an empty
   directory `s3`, beside a clone of the repository:

   ```sh
   git -C tabellarius archive a3ac7c2650ed spikes/s3-tls | tar -x -C s3
   sh s3/spikes/s3-tls/live/pack.sh
   docker run --rm tabellarius-s3-tls:live cat /usr/local/bin/s3-tls > s3-tls
   ```

   Copy `s3-tls` to the host. There, for `orange.fr`, `free.fr` and the domain
   of the Modoboa server, with the MX host of the lowest preference that
   `dig +short MX <domain>` shows:

   ```sh
   chmod +x s3-tls
   ./s3-tls client --host <MX host> --peer <label> --ehlo <host>
   ```

   The line with `"final":true` has the `version`, the `group` and the
   `suite`, or in `detail` why there are none.
7. Fill the tables in, and keep the lines of step 6 in
   `results/live-outbound.jsonl`. No name, address or certificate digest of
   the owner's servers goes into either: `mail.example.com`, `192.0.2.10` and
   `owner-modoboa` stand for them.

## What remains of the spike

`VERDICT.md` and `results/` stay. The spike code is kept until the first
commit, so it enters the history once, and is removed in the commit that
follows. Before that first commit, nothing in git would hold it.
