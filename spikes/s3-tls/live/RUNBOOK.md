# Spike S3 live run: owner runbook

The live half of the S3 matrix runs from the backup MX VPS, because outbound
port 25 is blocked from the development PC. Two scripts, both self-contained
Docker; neither sends mail outbound. The image is built on the PC and only
loaded on the VPS, so the backup MX never compiles anything.

- `outbound.sh` probes the MX of each provider: EHLO, STARTTLS, EHLO, QUIT.
  Nothing on the VPS changes.
- `inbound.sh` stops the backup Postfix, runs the spike SMTP server on port
  25 for a window, then restarts Postfix. Mail is accepted for the test
  subdomain only and discarded.

Both write redacted JSON lines under `spikes/s3-tls/results/`. Below,
`<domain>` stands for the owner domain hosted on Modoboa and `<vps-ip>` for
the VPS IPv4 address.

## 1. Prerequisites

- Root on the VPS, Docker installed, GNU coreutils (`timeout --foreground`).
- About 300 MB free on the VPS for the image tar and the loaded image; no
  build runs there, so no RAM or CPU load beyond the spike itself.
- Outbound TCP 25 allowed from the VPS (it already relays as a backup MX).
- The backup Postfix is the systemd unit `postfix` (otherwise set
  `POSTFIX_UNIT`).
- Run everything inside `tmux` or `screen`: a dropped SSH session is a
  hang-up, which ends the window early (Postfix is restarted either way).

## 2. Build the image on the PC, copy the spike to the VPS

From the repository root on the PC, with Docker Desktop running:

```sh
sh spikes/s3-tls/live/pack.sh
tar --exclude=target -czf s3-tls.tgz spikes/s3-tls
scp s3-tls.tgz root@<vps-ip>:/root/
ssh root@<vps-ip> 'cd /root && tar -xzf s3-tls.tgz'
```

`pack.sh` builds `tabellarius-s3-tls:live` and saves it to
`spikes/s3-tls/live/s3-tls-live.tar`; both scripts load that tar and never
build. Delete the tar and `s3-tls.tgz` on the PC once copied: they are
build artefacts, never committed.

The scripts are run from `/root/spikes/s3-tls` below.

## 3. DNS for the inbound window

At least 30 minutes before the inbound run, in the `<domain>` zone:

```
s3test.<domain>.   300  IN  A   <vps-ip>
s3test.<domain>.   300  IN  MX  10 s3test.<domain>.
```

No AAAA record: the spike server listens on IPv4 only. Check from the PC
that both answer before going on:

```sh
dig +short MX s3test.<domain>
dig +short A s3test.<domain>
```

## 4. Outbound run (about 2 minutes plus the image load)

```sh
cd /root/spikes/s3-tls
S3_HOST=s3test.<domain> OWNER_DOMAINS="<domain>" sh live/outbound.sh
```

`OWNER_DOMAINS` lists every owner domain, the Modoboa one first; all of them
are replaced by `owner-modoboa` in the results. Add anything else that must
not leave the VPS to `EXTRA_REDACT` (space-separated). The VPS host names
and addresses are redacted automatically.

Peers probed: Gmail, Microsoft (outlook.com), Yahoo, iCloud, Proton, GMX,
Orange, Free, and the Modoboa server of `<domain>`. A peer that refuses the
connection or the greeting (some check reverse DNS) is still a recorded cell,
with `"outcome":"fail"` and the reply in `detail`.

## 5. Inbound run (the stop window)

```sh
cd /root/spikes/s3-tls
S3_HOST=s3test.<domain> OWNER_DOMAINS="<domain>" WINDOW_MINUTES=30 sh live/inbound.sh
```

The script loads the image first, then stops `postfix`, starts the spike
server, and prints one line per SMTP session as it ends. If the spike server
does not stay up (port 25 still taken, for example), it fails at once and
restarts `postfix`.

Backup MX duty is suspended for the window: mail for your real domains that
reaches the VPS gets a temporary `450` refusal, and senders retry the
primary MX.

During the window,
send one message to `test@s3test.<domain>` from each account you hold:

- Gmail
- Outlook.com
- Yahoo
- iCloud
- Proton
- GMX
- Orange
- Free
- the Modoboa server of `<domain>`

A sender whose TLS fails usually retries later, sometimes only after several
minutes; extend the window rather than resending. Ctrl-C ends the window
once every sender has a line with `"messages":1`.

On every exit path the script stops the spike server and starts `postfix`
again, then prints `postfix is running again`. If it prints a `FAIL` line
instead, or the script was killed with SIGKILL, run `systemctl start postfix`
and check `systemctl is-active postfix`.

## 6. What to paste back

```sh
cat /root/spikes/s3-tls/results/live-outbound.jsonl
cat /root/spikes/s3-tls/results/live-inbound.jsonl
systemctl is-active postfix
```

Before pasting, read both files once for anything identifying the redaction
missed (a sender's EHLO name under another of your domains, for example);
the scripts refuse to write a file that still holds a value they know about,
but they only know the values given to them.

Once the two files are pasted into `spikes/s3-tls/results/` on the PC, check
them against the acceptance criterion:

```sh
sh spikes/s3-tls/live/verify.sh
```

It fails if an outbound peer has no final record, if TLS 1.0 or 1.1 was
negotiated, or if an offered list holds a pure post-quantum group, and it
lists the inbound sessions per sender domain.

## 7. Clean up

- Remove the two `s3test.<domain>` records.
- On the VPS, `docker image rm tabellarius-s3-tls:live` (the only image the
  run added) and `rm -r /root/spikes /root/s3-tls.tgz`.
