# Shadow mode

Author: Romain G.

Shadow mode shows what the spam filter would do with the mail of a server that runs today, before that mail depends on it. The live server, a Postfix, sends a copy of what it receives. This server judges each copy, counts what would have become of it, keeps a sample of the messages, and delivers nothing. The mail of the live server is delivered as before.

The end-to-end harness runs every command block below against a real Postfix, each as it stands but for the names (`sh tests/e2e/run.sh shadow`), and those of the live server twice: with amavis behind the queue, with a filter behind it that knows nothing of delivery notices, and with a milter that refuses spam. A change here is a change of that test.

In the commands, put yours in the place of these:

| Name | What it is |
|---|---|
| `example.org` | a domain of the live server |
| `user01@example.org` | an address there whose mail you read: it is the first to be copied |
| `192.0.2.25` | the address the live server connects from |
| `192.0.2.80` | the address of this server, one the live server reaches |
| `shadow.example.org` | the mail host of this server, the name in its certificate |

## Before you begin

- **Tell the people it is about.** A sample of the mail of everybody on the live server is kept here, encrypted under a key of its own. It is destroyed when the mode ends, and it is in no backup.
- **Have 2 GiB of disk free on this server**: the sample takes that much at most.
- **This page is safe for a live server that receives up to 18,000 messages a day by port 25.** [Below](#when-this-server-does-not-answer) is why. Do not use it for more.
- **Every step can be run again**, and changes nothing the second time. Each says what it changes, how to see that it worked, and how to undo it.
- **Every step on the live server looks first for what it stands on.** When that is missing it says `STOP:` with the reason, and has changed nothing. So does one that is run too early or out of its order. Do what it says, and run it again. The one exception is amavis: when it does not come back from its restart, the step says which other one to run at once.
- **When something looks wrong, run [`stop`](#stop) first.** It takes effect at once, and mail is no longer copied.

## What to know of the mail

- **The services are asked twice.** This server asks what it would ask of real mail: the DNS of the sender, and the [reputation services](reputation-services.md) that are switched on. A sender who watches their nameserver sees a second server ask, and a service counts the message a second time. The metric of the answers of these services counts them together with those for real mail.
- **Nothing is sent to the sender**: no reply, no bounce, no connection to their server.
- **What the live server refuses before its queue never comes here.** A milter that rejects a message, a blocklist asked at the connection, a greylist: the copy is made of what is left. Counts of spam are then those of what the live server let in.
- **Every author is new.** Until mail and contacts are imported, no account here knows anybody, nor has it learned the words of its mail. What protects the mail of Known correspondents is seen as not evaluated, or as finding nobody, and mail from them may be shown in Junk that would not be.
- **What enters by port 25 is copied, whoever sent it.** A webmail that sends through port 25 of the live server has its mail copied as if it came from outside, and the client is then the address of that webmail. Mail that people submit on another port is not copied.
- **A message for more than 100 recipients comes as several copies**, and each is counted. Behind a filter that is so for more than 25, unless the live server says otherwise: Postfix hands mail to the filter for 50 recipients at a time, and the copies are among them.
- **A copy that finds this server closed is lost.** That is on purpose: a restart leaves a gap in the sample, and no mail waiting on the live server.

## 1. Does this page fit the live server?

On the live server, as root. This writes one file, `/etc/postfix/shadow.sh`, which has the checks that every later step makes. Postfix does not read it, and everything else is only read. It says `STOP:` with the reason for each thing this page is not made for. **Go on only when the last line is `This page fits this server.`**

```sh check
( umask 022
cat > /etc/postfix/shadow.sh <<'SCRIPT'
# The checks of the steps that copy mail for Shadow mode. Postfix does not read this.
set -e
umask 022
transport_table=regexp:/etc/postfix/shadow_transport.regexp
command_table=regexp:/etc/postfix/shadow_command.regexp
marked=user01@example.org.shadow.invalid

stop() { echo "STOP: $*"; exit 1; }

# What a service says of a parameter, or else main.cf.
own() { postconf -P | name="$1/$2" awk '$1 == ENVIRON["name"] { found = 1 } END { exit !found }'; }
value() { if own "$1" "$2"; then postconf -Phx "$1/$2"; else postconf -hx "$2"; fi; }

service=$(postconf -M | awk '$2 == "inet" && $1 ~ /(^|:)(smtp|25)$/ {
  print ($8 == "postscreen") ? "smtpd/pass" : $1 "/inet" }')
filter=$(value "$service" content_filter)
back=
[ -z "$filter" ] ||
  back=$(postconf -P | sed -nE 's#^((127\.0\.0\.1|localhost|\[?::1\]?):[0-9]+/inet)/content_filter = *$#\1#p')

fits() {
  fits=yes
  no() { echo "STOP: $*"; fits=no; }
  postconf mail_version
  case $(postconf -h mail_version) in
    [0-2].*) no "Postfix is older than 3.0" ;;
    3.[0-6].*) echo "note: before Postfix 3.7, a server here that answers a byte at a time holds a copy for longer" ;;
  esac

  echo "the service on port 25: $service"
  [ "$(echo "$service" | grep -c .)" = 1 ] || no "there is not one service on port 25"
  for of in "$service" cleanup/unix; do
    [ -z "$(value "$of" recipient_bcc_maps)" ] ||
      no "$of has a recipient_bcc_maps: Postfix makes one automatic copy, and yours would be lost"
  done
  case $(value "$service" cleanup_service_name) in
    cleanup | cleanup-shadow) ;;
    *) no "$service has a cleanup_service_name of its own" ;;
  esac
  case $(value "$service" receive_override_options) in
    *no_address_mappings*) no "receive_override_options has no_address_mappings: Postfix makes no copy" ;;
  esac
  case ,$(postconf -hx notify_classes | tr -s ' ' ,), in
    *,bounce,*) no "notify_classes has bounce: the postmaster would get a notice for each copy that fails" ;;
  esac
  [ -z "$(value "$service" smtpd_proxy_filter)" ] ||
    no "smtpd_proxy_filter is set: the filter stands before the queue, and brings the mail back by another service"
  [ "$(postconf -hx qmgr_message_active_limit)" -ge 20000 ] ||
    no "qmgr_message_active_limit is below 20000: copies that wait could hold live mail"
  [ "$(postconf -hx soft_bounce)" = no ] ||
    echo "note: soft_bounce is on. Copies are given up all the same."

  ! postconf -P | grep -E '/(transport_maps|rewrite_service_name) = ' ||
    no "a service has a transport_maps or a rewrite_service_name of its own: the copies would not take their way"
  case $(postconf -hx transport_maps) in
    *pipemap:* | *unionmap:*) no "transport_maps has a pipemap or a unionmap" ;;
  esac
  maps=$(postconf -hx virtual_alias_maps canonical_maps recipient_canonical_maps)
  case $maps in
    *pipemap:* | *unionmap:* | *'{'*)
      no "a table of aliases is a pipemap, a unionmap or in braces: this cannot ask it what becomes of the copies" ;;
    *)
      for map in $(echo "$maps" | tr , ' '); do
        found=$(postmap -q "$marked" "$map" 2>&1) || true
        [ -z "$found" ] || no "$map does not leave the copies alone: $found"
      done ;;
  esac

  echo "milters: $(value "$service" smtpd_milters)"
  echo "filter behind the queue: ${filter:-none}"
  if [ -n "$filter" ]; then
    agent=$(postconf -M "${filter%%:*}/unix" | awk '{ print $8 }')
    case $agent in
      smtp | lmtp) ;;
      *) no "the filter is run by ${agent:-nothing}: with a program that sends the mail again, a copy that fails may be told to the sender, and nothing in Postfix is sure to prevent it" ;;
    esac
    echo "the service mail comes back by: $back"
    if [ "$(echo "$back" | grep -c .)" = 1 ]; then
      case $(value "$back" smtpd_command_filter) in
        '' | "$command_table") ;;
        *) no "$back has a smtpd_command_filter already" ;;
      esac
      if own "$back" smtpd_discard_ehlo_keywords; then
        [ "$(postconf -Ph "$back/smtpd_discard_ehlo_keywords")" = '$shadow_discarded_keywords' ] ||
          no "$back has a smtpd_discard_ehlo_keywords of its own"
      fi
      [ -z "$(value "$back" smtpd_discard_ehlo_keyword_address_maps)" ] ||
        no "smtpd_discard_ehlo_keyword_address_maps is set"
      [ "$(value "${filter%%:*}/unix" "${agent}_send_xforward_command")" = yes ] ||
        echo "note: ${filter%%:*} does not set ${agent}_send_xforward_command=yes: the copies will not say which client sent them"
      case $(value "$back" smtpd_authorized_xforward_hosts) in
        *127.*) ;;
        *) echo "note: $back does not set smtpd_authorized_xforward_hosts=127.0.0.0/8: the copies will not say which client sent them" ;;
      esac
    else
      no "there is not one smtpd on the loopback with an empty content_filter, by which mail comes back from the filter"
    fi
  fi
  [ "$fits" = yes ] && echo "This page fits this server."
}

need() { for what in "$@"; do "need_$what"; done; }
need_fits() {
  said=$(fits) || { echo "$said" | grep '^STOP:'; exit 1; }
}
need_kept() {
  for file in main.cf master.cf; do
    [ -e "/etc/postfix/$file.before-shadow" ] || stop "the configuration was not kept: run the step keep"
  done
}
# Whether the table $1 answers $3 to $2.
answers() { [ "$(postmap -q "$2" "regexp:/etc/postfix/$1" 2>&1)" = "$3" ]; }
need_tables() {
  for table in shadow_bcc shadow_transport shadow_status; do
    [ -r "/etc/postfix/$table.regexp" ] || stop "there is no $table.regexp: run the step tables"
  done
  { answers shadow_bcc.regexp "$marked" "" &&
    answers shadow_transport.regexp someone@example.net "" &&
    answers shadow_status.regexp '4.4.1 later' '5.4.1 later' &&
    postmap -q "$marked" "$transport_table" | grep -q '^shadow:'; } ||
    stop "a table does not answer as it should: run the step tables"
}
need_way() {
  need_tables
  case $(postconf -h transport_maps) in
    "$transport_table" | "$transport_table",* | "$transport_table "*) ;;
    *) stop "transport_maps does not begin with the table of the copies: run the step transport" ;;
  esac
  [ "$(postconf -Ph shadow/unix/smtp_delivery_status_filter 2> /dev/null)" = regexp:/etc/postfix/shadow_status.regexp ] &&
    [ "$(postconf -h shadow_destination_concurrency_failed_cohort_limit 2> /dev/null)" = 0 ] ||
    stop "there is no service that carries the copies: run the step transport"
}
need_filter() {
  [ -n "$filter" ] || return 0
  { [ "$(postconf -Ph "$back/smtpd_command_filter" 2> /dev/null)" = "$command_table" ] &&
    [ "$(postconf -Ph "$back/smtpd_discard_ehlo_keywords" 2> /dev/null)" = '$shadow_discarded_keywords' ] &&
    answers shadow_command.regexp "RCPT TO:<$marked>" "RCPT TO:<$marked> NOTIFY=NEVER"; } ||
    stop "there is a filter behind the queue, and senders would hear of copies that fail: run the step filter"
}
# No copy is made any more, and none waits.
need_idle() {
  ! postconf -P | grep -q '/cleanup_service_name = cleanup-shadow$' ||
    stop "mail is still copied: run the step stop"
  for process in /proc/[0-9]*/cmdline; do
    ! tr '\0' '\n' < "$process" 2> /dev/null |
      grep -qxE '(cleanup_service_name=)?cleanup-shadow' ||
      stop "a message is still coming in that will be copied: wait a minute, and run this again"
  done
  waiting=$(postqueue -p) || stop "the queue cannot be read: does Postfix run?"
  case $waiting in
    *.shadow.invalid*) stop "a copy still waits in the queue: wait a minute, and run this again" ;;
  esac
}
SCRIPT
. /etc/postfix/shadow.sh
fits )
```

What it cannot see: a `FILTER` action in one of your access or header tables. With one, stop here too.

`No such file` or `cannot open` for `/etc/postfix/shadow.sh`, in a later step, says that this one was not run.

**A `note:`** stops nothing. With the one about Postfix 3.7, look at the queue of the live server now and then, with `postqueue -p`. The two about XFORWARD say that this server will not learn who sent a message that passed the filter: SPF and the lists of clients are then not evaluated.

The line `filter behind the queue` says which steps are yours. amavis is there in older installations of Modoboa. With `none`, leave [step 4](#4-only-with-a-filter-behind-the-queue) out: rspamd, in newer installations of Modoboa, is a milter, and needs nothing.

## 2. Have this server take the copies

On this server. The live server has to be a Trusted relay, so that it is believed when it says which client brought a message. See first which ones there are:

```sh relays
tabellarius admin config get smtp.inbound.trusted_relays
```

The next command **replaces that list**: write those that are there already before yours, with commas between.

```sh source
tabellarius admin config set smtp.inbound.trusted_relays 192.0.2.25 &&
tabellarius admin config set spam.shadow.source 192.0.2.25
```

- **It changes** who may bring copies: one address alone. When the live server has an IPv4 and an IPv6 address, `192.0.2.25` is the one of the same family as `192.0.2.80`, for the copies take that family.
- **It worked** when `tabellarius admin shadow status` says that the mode is on. `tabellarius admin certificates list` has to show a certificate for `shadow.example.org` too, since the copies come over TLS alone.
- **To undo it**, see [`pause`](#on-this-server), and set the list as it was.

A copy is a message for a marked address: the copy for `user01@example.org` is sent to `user01@example.org.shadow.invalid`. No real mail has such an address, and only the source may use it. Mail without the mark is received as ever, also from the live server. The domain and its accounts need not exist on this server. Those that do are judged with what the account knows.

## 3. Prepare the live server

From here to [step 7](#7-copy-the-mail-of-everybody), every command but `status` is for the live server, as root. Nothing is copied before step 5.

Keep the configuration as it is:

```sh keep
( set -e
. /etc/postfix/shadow.sh
need fits
for file in main.cf master.cf; do
  [ -e "/etc/postfix/$file.before-shadow" ] ||
    cp -p "/etc/postfix/$file" "/etc/postfix/$file.before-shadow"
done
ls -l /etc/postfix/*.before-shadow )
```

- **It changes** nothing that Postfix reads.
- **It worked** when it lists two files. They are for the day all else fails: putting them back takes away every other change made since, too.
- **To undo it**, [`delete`](#after-the-stop).

Then three tables: which recipients get a copy, where a marked address leads, and what becomes of a copy that cannot be sent now. **At first there is one recipient, you, and the copies lead nowhere**: to a port nobody listens on. Write a backslash before each dot of your address:

```sh tables
( set -e
. /etc/postfix/shadow.sh
need fits kept
cat > /etc/postfix/shadow_bcc.new <<'END'
/^(user01@example\.org)$/ ${1}.shadow.invalid
END
cat > /etc/postfix/shadow_transport.new <<'END'
/\.shadow\.invalid$/ shadow:[127.0.0.1]:1
END
cat > /etc/postfix/shadow_status.new <<'END'
/^4(\.[0-9]+\.[0-9]+ .*)$/ 5${1}
END
answers shadow_bcc.new user01@example.org user01@example.org.shadow.invalid &&
  answers shadow_bcc.new user01@example.org.shadow.invalid "" &&
  answers shadow_bcc.new someone@example.net "" || stop "the first table is wrong"
answers shadow_transport.new user01@example.org.shadow.invalid "shadow:[127.0.0.1]:1" &&
  answers shadow_transport.new user01@example.org "" || stop "the second table is wrong"
answers shadow_status.new "4.4.1 later" "5.4.1 later" || stop "the third table is wrong"
for table in bcc transport status; do
  mv -f "/etc/postfix/shadow_$table.new" "/etc/postfix/shadow_$table.regexp"
done
postfix reload
echo "The tables are there." )
```

- **It changes** nothing yet, for no service reads them. Run later, it takes the copying back to this first state.
- **It worked** when it says that the tables are there. A table with an error in it would have the live server put off its own mail, so each is asked before it is put in its place.
- **To undo it**, [`delete`](#after-the-stop).

## 4. Only with a filter behind the queue

Leave this out when `check` said `filter behind the queue: none`.

Postfix makes an automatic copy so that nobody is told when it fails. It says so to the filter, but a filter need not pass that on, and then **the sender of each message would get a bounce for each copy that fails**. So Postfix is told again when the mail comes back:

```sh filter
( set -e
. /etc/postfix/shadow.sh
need fits kept
[ -n "$filter" ] || stop "there is no filter behind the queue: leave this step out"
cat > /etc/postfix/shadow_command.new <<'END'
/^(RCPT +TO:.*\.shadow\.invalid>).*$/ ${1} NOTIFY=NEVER
END
answers shadow_command.new "RCPT TO:<$marked> NOTIFY=FAILURE" "RCPT TO:<$marked> NOTIFY=NEVER" &&
  answers shadow_command.new "RCPT TO:<user01@example.org>" "" || stop "the table is wrong"
mv -f /etc/postfix/shadow_command.new /etc/postfix/shadow_command.regexp
kept=$(postconf -hx smtpd_discard_ehlo_keywords | tr ', ' '\n\n' | grep . | grep -vix dsn | paste -sd, -)
postconf -e "shadow_discarded_keywords = $kept"
postconf -P "$back/smtpd_discard_ehlo_keywords=\$shadow_discarded_keywords" \
  "$back/smtpd_command_filter=$command_table"
postfix check
postfix reload )
```

- **It changes** the service by which mail comes back, for marked addresses alone. That service also offers the extension DSN from now on, without which it would refuse the mail: a filter that asks for notices about live mail gets them.
- **It worked** when the next step says so.
- **To undo it**, [`filter-undo`](#after-the-stop).

If the service refused a marked address, the filter could hold the live message as well. Ask it, without sending anything. **Go on only when the last line is `Mail and copies come back.`**

```sh probe
( set -e
. /etc/postfix/shadow.sh
need fits filter
[ -n "$filter" ] || stop "there is no filter behind the queue: leave this step out"
bash -c '
address=${1%/inet}; host=${address%:*}; host=${host#[}; host=${host%]}
exec 3<> "/dev/tcp/$host/${address##*:}" || exit 1
IFS= read -r -t 30 line <&3
for command in "HELO localhost" "MAIL FROM:<>" \
  "RCPT TO:<user01@example.org.shadow.invalid>" "RCPT TO:<user01@example.org>"; do
  printf "%s\r\n" "$command" >&3
  IFS= read -r -t 30 line <&3
  echo "$command: $line"
  case $line in
    250*) ;;
    *) echo "STOP: this service does not take the copies: undo the step filter"; exit 1 ;;
  esac
done
printf "QUIT\r\n" >&3
echo "Mail and copies come back."' probe "$back" )
```

**With amavis, one more step.** The copies pass through it too, and what it discards is missing in the sample until it is told to let the marked addresses have everything. This is for the files of Debian, which Modoboa uses:

```sh amavis
( set -e
. /etc/postfix/shadow.sh
need filter
[ -n "$filter" ] || stop "there is no filter behind the queue: leave this step out"
[ -d /etc/amavis/conf.d ] || stop "amavis has no /etc/amavis/conf.d here"
cat > /etc/amavis/conf.d/60-shadow <<'END'
use strict;
unshift @spam_lovers_acl, '.shadow.invalid';
unshift @virus_lovers_acl, '.shadow.invalid';
unshift @banned_files_lovers_acl, '.shadow.invalid';
unshift @bad_header_lovers_acl, '.shadow.invalid';
1;
END
systemctl restart amavis || true
for second in $(seq 60); do
  if bash -c "exec 3<> /dev/tcp/127.0.0.1/${filter##*:}" 2> /dev/null; then
    echo "amavis is back."
    exit 0
  fi
  sleep 1
done
echo "STOP: amavis does not answer, and the live mail waits: run amavis-undo now"
exit 1 )
```

- **It changes** what amavis does with marked addresses. What is discarded for the real recipients stays discarded. While it restarts, mail waits in the queue of Postfix.
- **It worked** when it says that amavis is back. When amavis reads its policies from a database, one that names every address (`@.`) counts before this file, and may discard the copies still: [step 6](#6-see-that-they-come) tells.
- **To undo it**, [`amavis-undo`](#after-the-stop).

What comes through a filter has the headers that the filter adds.

## 5. Copy your own mail, nowhere

The way of the copies:

```sh transport
( set -e
. /etc/postfix/shadow.sh
need fits kept tables
for ca in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
  [ ! -s "$ca" ] || break
done
[ -s "$ca" ] ||
  stop "there is no list of the certificates to trust: install the package ca-certificates"
deadline=
if [ -n "$(postconf -dh smtp_per_request_deadline 2> /dev/null)" ]; then
  deadline="-o smtp_per_request_deadline=yes -o smtp_min_data_rate=100000"
fi
postconf -Me "shadow/unix = shadow unix - - n - 20 smtp $deadline \
  -o syslog_name=postfix/shadow \
  -o soft_bounce=no \
  -o smtp_delivery_status_filter=regexp:/etc/postfix/shadow_status.regexp \
  -o smtp_send_xforward_command=yes \
  -o smtp_tls_security_level=secure \
  -o smtp_tls_secure_cert_match=shadow.example.org \
  -o smtp_tls_wrappermode=no \
  -o smtp_tls_CAfile=$ca \
  -o smtp_tls_CApath= \
  -o smtp_tls_policy_maps= \
  -o smtp_sasl_auth_enable=no \
  -o smtp_generic_maps= \
  -o smtp_header_checks= \
  -o smtp_mime_header_checks= \
  -o smtp_nested_header_checks= \
  -o smtp_body_checks= \
  -o smtp_discard_ehlo_keywords= \
  -o smtp_discard_ehlo_keyword_address_maps= \
  -o smtp_fallback_relay= \
  -o smtp_connection_cache_on_demand=no \
  -o smtp_connection_cache_destinations= \
  -o smtp_connect_timeout=5s \
  -o smtp_helo_timeout=5s \
  -o smtp_starttls_timeout=5s \
  -o smtp_xforward_timeout=5s \
  -o smtp_mail_timeout=5s \
  -o smtp_rcpt_timeout=5s \
  -o smtp_data_init_timeout=5s \
  -o smtp_data_xfer_timeout=5s \
  -o smtp_data_done_timeout=30s \
  -o smtp_rset_timeout=5s \
  -o smtp_quit_timeout=5s"
others=$(postconf -h transport_maps |
  sed -E 's#,* *regexp:/etc/postfix/shadow_transport\.regexp##g; s#^[, ]+##')
postconf -e "shadow_destination_concurrency_limit = 20" \
  "shadow_initial_destination_concurrency = 20" \
  "shadow_destination_concurrency_negative_feedback = 0" \
  "shadow_destination_concurrency_failed_cohort_limit = 0" \
  "shadow_destination_recipient_limit = 100" \
  "shadow_destination_rate_delay = 0s" \
  "shadow_transport_rate_delay = 0s" \
  "transport_maps = regexp:/etc/postfix/shadow_transport.regexp${others:+, $others}"
postfix check
postfix reload )
```

- **It changes** where marked addresses lead, and nothing else: your own routes stay, after this one. The certificate of this server is verified, for the copies are other people's mail.
- **It worked** when `postconf transport_maps` shows the table once, before what was there.
- **To undo it**, [`stop`](#stop) if anything is copied, then [`remove`](#after-the-stop).

Then have Postfix copy:

```sh copy
( set -e
. /etc/postfix/shadow.sh
need fits kept way filter
postconf -Me "cleanup-shadow/unix = $(postconf -M cleanup/unix | sed 's/^cleanup /cleanup-shadow /')"
postconf -P "cleanup-shadow/unix/recipient_bcc_maps=regexp:/etc/postfix/shadow_bcc.regexp"
postconf -P "$service/cleanup_service_name=cleanup-shadow"
postfix check
postfix reload )
```

- **It changes** the service on port 25, which uses a second `cleanup`, with the options of the first. A message for several recipients comes once, with all of them.
- **It worked** when `postconf -P` shows `cleanup_service_name = cleanup-shadow` for the service on port 25.
- **To undo it**, [`stop`](#stop).

**Now send yourself a message from an account elsewhere**, to `user01@example.org`. The copy has to fail, for it leads nowhere, and nobody may notice. All of this has to be so:

- the message is in your mailbox;
- the log of Postfix has a line of `postfix/shadow/smtp` with `status=bounced`, which is its word for a copy that is given up;
- `postqueue -p` shows nothing for a marked address;
- a few minutes later, **the account elsewhere got no notice**. If it did, run [`stop`](#stop) and do not go on: this page does not fit the live server.

## 6. See that they come

Have the copies lead to this server:

```sh here
( set -e
. /etc/postfix/shadow.sh
need way
cat > /etc/postfix/shadow_transport.new <<'END'
/\.shadow\.invalid$/ shadow:[192.0.2.80]:25
END
answers shadow_transport.new user01@example.org.shadow.invalid "shadow:[192.0.2.80]:25" &&
  answers shadow_transport.new user01@example.org "" || stop "the table is wrong"
mv -f /etc/postfix/shadow_transport.new /etc/postfix/shadow_transport.regexp
postfix reload )
```

- **It changes** where the copies of your own mail go.
- **To undo it**, run `tables` again.

Send yourself another message from the account elsewhere. Then on this server:

```sh status
tabellarius admin shadow status
```

**It worked** when it counts one `message`, and has no line that begins with `problem:`. Such a line says what is wrong:

- copies that did not say which client brought them: look at the two notes of `check` again;
- copies that were refused, with the address they came from: it has to be that of `spam.shadow.source`;
- layers of the filter that were not evaluated, for which the counts say little.

When nothing is counted, the line of `postfix/shadow/smtp` in the log of the live server says why. With `550 5.7.1`, this server takes no copies from the address that the live server connected from: compare it with the one of [step 2](#2-have-this-server-take-the-copies). The status counts such a copy as `refused-to-stranger`, without a `problem:`, for anybody can send to a marked address. Behind amavis, send also a message whose body is the [GTUBE](https://spamassassin.apache.org/gtube/) line, which every SpamAssassin takes for spam: it has to be counted here, though nobody gets it there.

## 7. Copy the mail of everybody

On the live server, as root. Write a line for each domain of the live server, with a backslash before each dot. Recipients elsewhere get no copy.

```sh all
( set -e
. /etc/postfix/shadow.sh
need way
cat > /etc/postfix/shadow_bcc.new <<'END'
/^(.+@example\.org)$/ ${1}.shadow.invalid
END
answers shadow_bcc.new user01@example.org user01@example.org.shadow.invalid &&
  answers shadow_bcc.new user01@example.org.shadow.invalid "" &&
  answers shadow_bcc.new someone@example.net "" || stop "the table is wrong"
mv -f /etc/postfix/shadow_bcc.new /etc/postfix/shadow_bcc.regexp
postfix reload )
```

- **It changes** whose mail is copied.
- **It worked** when `tabellarius admin shadow status` counts more messages as the day goes on. This server raises an alert when no copy came for a day.
- **To undo it**, [`stop`](#stop), or run `tables` again to copy your own mail alone, nowhere.

## 7. Label the sample, and read the report

The counts say what the filter would do. Only labels say whether it is right. They are given in a browser, on a page that the server serves on its own loopback address, without TLS: nothing of it can be reached from outside.

- **The listener.** The packaged bootstrap file has it, with the protocol `admin` on `127.0.0.1:325`. A host whose file was written for an earlier version has none: copy that table into `/etc/tabellarius/tabellarius.toml` and restart the service. It is taken on 127.0.0.1 alone, once. On any other address the server refuses the listener, says so in its log, and serves the others. When something else has the port, the server says so in its log and serves the rest, gives no link, and tries again every few seconds.
- **Its port** is one that only root and the service can take. Above 1023 any user of the host can take it while the server is down, and serve a page there. What that page leaves in a browser that comes to it (a service worker) stays when the server has its port back, answers the next link in its place, and reads the sample. Such a port is served, and the log and the command warn of it. The first port that any user can take is lower where `sysctl net.ipv4.ip_unprivileged_port_start` says so: nothing here looks at that.
- **While the server is down, do not open or reload the page**, nor a bookmark of it, on any port. When you did, remove the data of the site from the browser before the next link, or open that link in a private window.
- **The link.** `tabellarius admin shadow label`, as root or as the service user, prints a link that works once, for ten minutes, and what would keep it from working. A new link ends the one before, and its session. Whoever has the link reads the sample: send it to nobody.
- **From another computer.** The command prints the `ssh` line that brings the port there, and that ends when the port is taken, then the link for that computer, and last the one for a browser of the host itself. The port there is 8725, for one below 1024 would take its root, or the port of the listener when that is above 1023. Leave it as it is printed: the server answers only for the origins it knows. When something else has 8725 there, end it first, and do not open the link before `ssh` runs. The other users of that computer can take the port while `ssh` does not run, with what the point on the port says: open the link in a private window where there are any. The text of the messages does not come through the tunnel: the browser fetches it from the [Content origin](content-origin.md), so that name needs its public DNS, port 443 and its certificate.
- **Behind a proxy of the same host**, with a certificate: put `admin_origin = "https://admin.example.com"` at the top of the bootstrap file, above the listeners, and have the proxy pass the `Host` header as it came. The link then names that origin, and no tunnel is needed. The proxy decides who reaches the page. Whoever does still needs a link.
- **The browser.** Firefox works, and Chrome and Edge from version 138, over the tunnel as on the host itself. Safari may keep no session of an address without TLS, and then the page says so: use `admin_origin`, or another browser.
- **The session** ends after 15 minutes in which nothing is done, 8 hours at the most, when another link is used, when the server restarts, and when the mode ends. Each label is saved as it is given, and stays. What was not saved is named by the page, which offers it again. When a label may have been taken back already, it first looks what the server has, and asks once more. After two seconds without an answer the page says that the server is slow, and takes no key until it answers. When the session is over, leave that page open, open the new link in another tab of the same browser, go back to the page and try again. A page that is closed has lost it, and the browser asks before.
- **Two windows** of one browser share the session. A label that was given in the one is not replaced from the other before it was seen there: the other names the message and the label it has, and offers to change it.
- **A link that leads to the page** and is not the one of the command, such as a bookmark or a link in a message, shows a button first: nothing is asked of the server before it is pressed.
- **What is recorded.** The audit log has who made the link that was used, and who read messages of the sample, with one entry for up to 50 messages shown. When an entry cannot be written, no message is shown.

The page has four views:

- **Queue**: one message after the other, every one that the filter caught and a tenth of the rest, mixed. `s` says spam, `w` wanted, `k` leaves it for later, and `z` takes the last one back; a switch turns the letters off. What the filter decided is not shown before the label, or the label would say no more than the filter does.
- **List**: the rest of a week, a page at a time, once the week is over and the queue has nothing left of it. Check the spam, read what is not clear, and label the whole page at once. The list is not blind: all that is in it would have reached the Inbox, and whoever labels it knows that.
- **Differences**: the messages on which you and the filter disagree, with what it found, of the weeks that are over and have nothing left in the queue. A label can change until the mode ends.
- **Report**: what the command below prints.

`tabellarius admin shadow report` prints what the labels show, week by week, and what they do not show yet. Without a sample it is about the last mode that ended. Read these of its sentences well:

- A number of missed spam is what was found among the labelled messages. Unless every message of the week that would have reached the Inbox is labelled, the most there may be stands beside it, at 95 percent confidence. That holds however often the report is read, and whenever the labelling stops.
- A week has no numbers until it is over and every message that the queue has of it is labelled: they would tell what the filter decided of the others. Weeks begin on a Monday, in UTC, and are over an hour after they end, once no copy of them can be on its way. `tabellarius admin shadow status` tells what came, and not what the filter decided of it. A label that is changed after its week was shown is counted as changed.
- The missed spam of a week is counted from two kinds of labels. Those of the queue were given without knowing the decision. Those of the list were given by somebody who knew that the filter let the message through, and who may then see less spam than there is. The bound of 95 percent is for the luck of the draw alone, and not for that. So take the time for the list, and read each message that is not clear.
- The metric `tabellarius_shadow_verdicts_total` counts what the filter decides as the copies come, and so does a graph of it. Whoever labels does not look at either before the labels of the week are given: next to the messages of the hour, they tell what the filter decided of them.
- Label the last week before the mode ends. The report that is kept tells of all the labels there are then, and those not given are not given any more.
- A copy that is too large for the sample, or that was not written to it, counts as spam that may have been missed if it would have reached the Inbox. A week with more of them than may be missed can show nothing.
- It is *not shown yet* that the filter may be depended on while no account knows anybody, that is until mail and contacts are imported: that no Known correspondent was caught proves nothing then.
- What the live server refused during SMTP is in none of these numbers.

## When this server does not answer

A copy is worth nothing to the live server, so it is given up at the first failure: when this server is stopped, silent, or says to come back later. No bounce is written.

A server that hangs is worse than one that is down, for each copy then waits. Twenty connections at most carry copies, and every wait of theirs is short. Were each of these waits as long as it may be, one after the other, 18,000 copies a day, of 100 kB on average, would still be given up as fast as they come. A server that answers a byte at a time does not make them longer, from Postfix 3.7 on. The count is for copies with one recipient. One for a hundred has a hundred answers to wait for, asked one by one of a server that does not offer PIPELINING: this one does, and answers them together. Even if they all came at once, they would be fewer than the messages Postfix handles at a time (`qmgr_message_active_limit`), beyond which live mail would wait. That is the limit at the top of this page.

This server judges two copies at a time. It answers `250` once a copy is judged, also when the sample has no room for it. It refuses a copy with `550` once the mode is off. `tabellarius admin shadow status` counts those that were refused, and those it could not judge.

## Stop

On the live server, as root:

```sh stop
( set -e
for name in $(postconf -P | sed -n 's#^\([^ ]*/cleanup_service_name\) = cleanup-shadow$#\1#p'); do
  postconf -PX "$name"
done
postfix reload )
```

- **It changes** the service on port 25 back to what it was. Mail that comes from now on is not copied.
- **It worked** when `postconf -P` shows no `cleanup_service_name = cleanup-shadow`.
- **To undo it**, run `copy` again.

### After the stop

What is left does nothing. Take it away in this order. The last three steps stop by themselves when it is too early: while a message is still coming in that will be copied, or a copy waits in the queue. Wait a minute then, and run them again.

If you had told amavis:

```sh amavis-undo
( set -e
if [ -e /etc/amavis/conf.d/60-shadow ]; then
  mkdir -p -m 700 /var/backups/shadow-mode
  mv -f /etc/amavis/conf.d/60-shadow /var/backups/shadow-mode/
  systemctl restart amavis
fi )
```

The way of the copies:

```sh remove
( set -e
. /etc/postfix/shadow.sh
need idle
others=$(postconf -h transport_maps |
  sed -E 's#,* *regexp:/etc/postfix/shadow_transport\.regexp##g; s#^[, ]+##')
if [ -n "$others" ]; then
  postconf -e "transport_maps = $others"
else
  postconf -X transport_maps
fi
postconf -X shadow_destination_concurrency_limit \
  shadow_initial_destination_concurrency \
  shadow_destination_concurrency_negative_feedback \
  shadow_destination_concurrency_failed_cohort_limit \
  shadow_destination_recipient_limit \
  shadow_destination_rate_delay \
  shadow_transport_rate_delay
postconf -MX shadow/unix cleanup-shadow/unix
postfix check
postfix reload )
```

**It worked** when `postconf transport_maps` shows what was there before. If there was a filter behind the queue, undo that as well:

```sh filter-undo
( set -e
. /etc/postfix/shadow.sh
need idle
for name in $(postconf -P | awk -v table="$command_table" '
  $1 ~ /\/smtpd_command_filter$/ && $3 == table { print $1 }
  $1 ~ /\/smtpd_discard_ehlo_keywords$/ && $3 == "$shadow_discarded_keywords" { print $1 }'); do
  postconf -PX "$name"
done
postconf -X shadow_discarded_keywords
postfix check
postfix reload )
```

Last, the files. **Postfix puts off mail when it is told to read a table that is gone**, so this looks first that nothing names them. It moves them to `/var/backups/shadow-mode` rather than destroy them:

```sh delete
( set -e
if { postconf -n; postconf -M; postconf -P; } | grep -E 'shadow_|cleanup-shadow|^shadow[ /]'; then
  echo "STOP: the configuration names them still: run the steps above first"
  exit 1
fi
mkdir -p -m 700 /var/backups/shadow-mode
for file in /etc/postfix/shadow_* /etc/postfix/shadow.sh /etc/postfix/*.before-shadow; do
  [ ! -e "$file" ] || mv -f "$file" /var/backups/shadow-mode/
done
postfix check )
```

**It worked** when `diff /var/backups/shadow-mode/main.cf.before-shadow /etc/postfix/main.cf` shows no change but yours, and the same for `master.cf`, whose spaces may differ.

### On this server

To take no more copies and keep the sample, empty the setting. Stop the live server first, or its copies are refused and lost:

```sh pause
tabellarius admin config set spam.shadow.source ""
```

To undo it, run `source` again. To end the mode, which destroys the sample and the labels given to it and keeps the report:

```sh end
tabellarius admin shadow end --yes
```

**This cannot be undone.** Without `--yes` it says how many labels there are and asks. The report holds counts by week, and no address, subject or message.

The mode ends by itself 90 days after its first copy. An alert says so 14 days before, and the mode does not end before that alert was raised for its 14 days while the server ran, whatever the clock says. `tabellarius admin shadow status` shows the date. A sample that cannot be read does not end by itself, so that no label is lost for a disk that fails for a moment: the status says so, and `tabellarius admin shadow end --lost` destroys it.

After a restore from a backup, the sample is empty, for no backup has it. The status says so until the mode ends.
