#!/bin/bash
# Run in a container that is a live server, with Postfix, and the server under
# test at the address its names have in the DNS. Follows
# docs/operations/shadow-mode.md with the commands it gives, on a live server
# with amavis behind its queue, on one with a filter there that loses what Postfix
# says of delivery notices, then on one with a milter, and checks after each message
# what its recipients got and what the server under test counted. The commands of the
# live server are run twice each, and the second time changes nothing.
set -euo pipefail

PROCEDURE=/procedure/shadow-mode.md
HOST_NAME=mx.test
ADDRESS=10.253.53.80
DOMAIN=live.test
RECIPIENT="user01@$DOMAIN"
GTUBE='XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
MAIL_LOG=/var/log/mail.log
DONE=$(mktemp)
OUTPUT=$(mktemp)
# How long mail may take from one end to the other, in seconds.
PATIENCE=60
# For what goes on, however slowly.
MOST_PATIENCE=300
# What the live server sent to other hosts.
ELSEWHERE=/tmp/elsewhere

# The certificates this host trusts, those of the harness.
cp -r /certs/. /etc/ssl/certs/

ok() { echo "ok: $1"; }

# The server under test runs as another user than root, which Postfix needs.
cat > /usr/local/sbin/tabellarius <<'END'
#!/bin/sh
[ "$(id -u)" = 0 ] || exec /usr/local/bin/tabellarius "$@"
exec setpriv --reuid=10001 --regid=10001 --clear-groups /usr/local/bin/tabellarius "$@"
END
chmod 755 /usr/local/sbin/tabellarius
SITE=$(mktemp -d)
chown 10001:10001 "$SITE"
LISTENERS="[[listeners]]
protocol = \"smtp\"
address = \"$ADDRESS:25\"
[[listeners]]
protocol = \"https\"
address = \"$ADDRESS:443\""
export SITE HOST_NAME LISTENERS
setpriv --reuid=10001 --regid=10001 --clear-groups sh -euc '. /sut/serve.sh; . /sut/client.sh; answers; stop_server'
. /sut/serve.sh
. /sut/client.sh
fail() {
  echo "FAIL: $1" >&2
  {
    cat "$OUTPUT"
    echo "--- the log of Postfix"
    tail -n 200 "$MAIL_LOG"
    echo "--- the queue of Postfix, with why each message waits"
    postqueue -p | tail -n 200
    echo "--- the log of the server"
    tail -n 40 "$SITE/log"
    echo "--- what the host has programs wait for"
    grep . /proc/pressure/io /proc/pressure/cpu /proc/pressure/memory
    echo "FAIL: $1"
  } >&2 || true
  exit 1
}

# All that a step may change on the live server.
live_state() {
  postconf -n
  postconf -M
  postconf -P
  find /etc/postfix /etc/amavis /var/backups/shadow-mode -type f -exec sha256sum {} + 2> /dev/null | sort
}

# The same, but for what a step that stops may leave: a table that is not in its place
# yet, and the checks.
left_alone() { live_state | grep -vE '(\.new|/shadow\.sh)$' || true; }

# Runs a step of the procedure as it is written, with the names of the harness, and
# says whether it succeeded. One that does not says why, and changed nothing.
try() {
  local commands
  commands=$(sh /host/step.sh "$PROCEDURE" "$1") || fail "no step $1"
  commands=$(printf '%s\n' "$commands" | sed \
    -e 's/shadow\.example\.org/mx.test/g' \
    -e 's/example\\\.org/live\\.test/g' \
    -e 's/example\.org/live.test/g' \
    -e "s/192\.0\.2\.[28][50]/$ADDRESS/g")
  { echo "--- $1"; } >> "$OUTPUT"
  local status=0
  left_alone > /tmp/before
  sh -euc "$commands" > /tmp/said 2>&1 || status=$?
  SAID=$(< /tmp/said)
  echo "$SAID" >> "$OUTPUT"
  if [ "$status" != 0 ]; then
    grep -qE '^STOP: |/etc/postfix/shadow\.sh' /tmp/said || fail "step $1 does not say why it stops"
    left_alone | diff /tmp/before - >> "$OUTPUT" || fail "step $1 stops half way"
  fi
  # Those of the live server.
  if [ "$status" = 0 ] && [ -z "${ONCE:-}" ] && ! grep -q '^tabellarius' <<< "$commands"; then
    live_state > /tmp/once
    sh -euc "$commands" >> "$OUTPUT" 2>&1 || fail "step $1 does not run twice"
    live_state > /tmp/twice
    diff /tmp/once /tmp/twice >> "$OUTPUT" || fail "step $1 changes something the second time"
  fi
  return "$status"
}

# The same, of one that has to succeed.
again() { try "$1" || fail "step $1"; }

# The same, and remembers that it was run.
step() {
  echo "$1" >> "$DONE"
  again "$1"
}

steps() {
  local name
  for name in "$@"; do
    step "$name"
  done
}

says() { grep -q -e "$1" <<< "$SAID" || fail "step says no '$1': $SAID"; }

within() {
  local seconds=$1
  shift
  local tries=0
  until "$@"; do
    tries=$((tries + 1))
    [ "$tries" -lt $((seconds * 5)) ] || return 1
    sleep 0.2
  done
}

# How many of what $1 names the server under test counted.
counted() {
  admin shadow status > /tmp/status
  # Those of the mode that is on stand before the ones that ended.
  awk -v what="$1" '/ ended on /{ exit } { n = $1; $1 = ""; sub(/^ */, ""); sub(/ *$/, "") }
    $0 == what { found = n } END { print found + 0 }' /tmp/status
}
has_counted() { [ "$(counted message)" = "$1" ]; }

inbox() { cat "/var/mail/$1" 2> /dev/null || true; }
has_mail() { inbox "$1" | grep -q "^Subject: $2\$"; }
queue_is_empty() { postqueue -p | grep -q '^Mail queue is empty'; }
# The lines of the queue: a message has one more for each recipient it still has.
queued() { postqueue -p | wc -l; }
missing() { echo $(($2 - $(inbox user01 | grep -c "^Subject: $1\$"))); }

# Waits until $2 succeeds, as long as the number that the rest prints gets smaller
# within $1 seconds: how fast a host does it all is not what is tested.
while_less() {
  local seconds=$1 until=$2 least="" left since=$SECONDS begun=$SECONDS
  shift 2
  until "$until"; do
    left=$("$@")
    if [ -z "$least" ] || [ "$left" -lt "$least" ]; then
      least=$left
      since=$SECONDS
    fi
    [ $((SECONDS - since)) -lt "$seconds" ] || return 1
    [ $((SECONDS - begun)) -lt "$MOST_PATIENCE" ] || return 1
    sleep 0.2
  done
}
drained() { while_less "$PATIENCE" queue_is_empty queued; }

# Sends a message with the subject $1 and the body $2 to the recipients that
# follow, from elsewhere.
send() {
  local subject=$1 body=$2
  shift 2
  printf 'From: <sender@example.invalid>\r\nMessage-ID: <%s@example.invalid>\r\nSubject: %s\r\n\r\n%s\r\n' \
    "$subject" "$subject" "$body" \
    | python3 /shadow/send.py "${PORT:-25}" "${SENDER:-sender@example.invalid}" "$@"
}

COPIES=0
# A message for two people is delivered to them, and comes as one copy.
copied() {
  send "$1" "The text." "$RECIPIENT" "user02@$DOMAIN" || fail "$1 was refused"
  within "$PATIENCE" has_mail user01 "$1" || fail "user01 has no $1"
  within "$PATIENCE" has_mail user02 "$1" || fail "user02 has no $1"
  is_copied "$1"
}

# One more copy than before was judged.
is_copied() {
  COPIES=$((COPIES + 1))
  # First, for another copy may come after this one.
  drained || fail "the queue keeps something of $1"
  within "$PATIENCE" has_counted "$COPIES" || fail "$1 is not the copy $COPIES"
}

# A message that is delivered while no copy of it can be judged leaves nothing
# in the queue, and nobody hears of it.
given_up() {
  send "$1" "The text." "$RECIPIENT" || fail "$1 was refused"
  within "$PATIENCE" has_mail user01 "$1" || fail "user01 has no $1"
  drained || fail "the queue keeps the copy of $1"
  within 5 grep -q "postfix/shadow/smtp.*status=bounced" "$MAIL_LOG" \
    || fail "no copy of $1 was tried"
  cat "$MAIL_LOG" >> "$MAIL_LOG.all"
  : > "$MAIL_LOG"
}

# The number of recipients up to which the page says that there is one copy, after $1.
most_recipients() {
  sed -n "s/.*$1 more than \([0-9]*\)[ ,].*/\1/p" "$PROCEDURE" | grep . || fail "the page has no number: $1"
}

# Whatever becomes of the copies, stopped, silent and for later.
nobody_answers() {
  cat "$MAIL_LOG" >> "$MAIL_LOG.all"
  : > "$MAIL_LOG"
  stop_server
  given_up "$1-refused"
  hang connection
  given_up "$1-silent"
  let_go
  start_server
  answers
  # It has no sample, and cannot begin one: it says to come back.
  admin shadow end --yes > /dev/null
  admin config set spam.shadow.source "$ADDRESS" > /dev/null
  chown root "$SITE/data/shadow"
  chmod 755 "$SITE/data/shadow"
  given_up "$1-later"
  tail -n 200 "$MAIL_LOG.all" \
    | grep -q 'postfix/shadow/smtp.*dsn=5\.[0-9.]*, status=bounced (host .* said: 451 ' \
    || fail "the server did not answer 451"
  chown 10001 "$SITE/data/shadow"
  chmod 700 "$SITE/data/shadow"
  no_bounce
  COPIES=0
  copied "$1-back"
  ok "a server that is stopped, silent or says to come back costs the live one nothing ($1)"
}

# In the place of the server under test, one that hangs once it reached the stage $1.
hang() {
  python3 /shadow/silent.py "$ADDRESS" 25 "$1" /tmp/hangs.pem /tmp/hangs.key &
  HANGING=$!
  within 10 bash -c "exec 3<> /dev/tcp/$ADDRESS/25" 2> /dev/null || fail "nothing hangs"
}
let_go() {
  kill "$HANGING"
  wait "$HANGING" || true
}

no_bounce() {
  cat "$MAIL_LOG" >> "$MAIL_LOG.all"
  if grep -E 'non-delivery notification|postfix/bounce\[' "$MAIL_LOG.all"; then
    fail "a bounce was written"
  fi
  [ ! -s "$ELSEWHERE" ] || fail "something went elsewhere: $(cat "$ELSEWHERE")"
  ok "nobody was sent a bounce"
}

# --- The two servers ---------------------------------------------------------

answers
admin config set acme.directory https://pebble.test:14000/dir > /dev/null
admin config set acme.contact "postmaster@$HOST_NAME" > /dev/null
shows "^    state         issued$" 90 || fail "no certificate was issued"
trust pebble.test
# The certificates a host trusts, with the one that signs what pebble gives.
cat "$SITE/issuer.pem" >> /etc/ssl/certs/ca-certificates.crt
# The certificate of the one that hangs in its place, trusted too.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=$HOST_NAME" -addext "subjectAltName=DNS:$HOST_NAME" \
  -keyout /tmp/hangs.key -out /tmp/hangs.pem 2> /dev/null
cat /tmp/hangs.pem >> /etc/ssl/certs/ca-certificates.crt

for user in user01 user02 archive; do
  useradd --create-home "$user"
done
# One delivery at a time to a mailbox: of two, one may find it locked at each try on a
# slow disk, and is put off for minutes.
postconf -e \
  local_destination_concurrency_limit=1 \
  myhostname=live.test \
  "mydestination=$DOMAIN" \
  inet_interfaces=127.0.0.1 \
  inet_protocols=ipv4 \
  "mynetworks=127.0.0.0/8" \
  mailbox_size_limit=0 \
  recipient_delimiter=+ \
  relayhost=[127.0.0.9]:25 \
  maillog_file="$MAIL_LOG" \
  smtpd_authorized_xclient_hosts=127.0.0.0/8 \
  smtpd_relay_restrictions=permit_mynetworks,reject_unauth_destination
# What people send with is another service than port 25.
postconf -Me "127.0.0.1:587/inet = 127.0.0.1:587 inet n - n - - smtpd"
postconf -F '*/*/chroot = n'
python3 /shadow/elsewhere.py 127.0.0.9 "$ELSEWHERE" &
within 10 bash -c 'exec 3<> /dev/tcp/127.0.0.9/25' 2> /dev/null || fail "nothing is elsewhere"
postfix start > /dev/null 2>&1
within 10 grep -q "daemon started" "$MAIL_LOG" || fail "Postfix does not start"

# --- amavis behind the queue --------------------------------------------------

cat > /etc/amavis/conf.d/50-user <<END
use strict;
\$myhostname = 'live.test';
\$mydomain = '$DOMAIN';
@local_domains_acl = ('.$DOMAIN');
@bypass_spam_checks_maps = ();
\$sa_local_tests_only = 1;
\$final_spam_destiny = D_DISCARD;
\$spam_quarantine_to = undef;
\$max_servers = 2;
1;
END
live_settings() { postconf -n; postconf -M | tr -s ' '; postconf -P; }
start_amavis() {
  amavisd start > /dev/null 2>&1 || fail "amavis does not start"
  within "$PATIENCE" bash -c 'exec 3<> /dev/tcp/127.0.0.1/10024' 2> /dev/null \
    || fail "amavis does not listen"
}
# The step asks systemd, which is not in this container.
cat > /usr/local/sbin/systemctl <<'END'
#!/bin/sh
[ "$*" = "restart amavis" ] || exit 1
amavisd stop > /dev/null 2>&1
exec amavisd start > /dev/null 2>&1
END
chmod 755 /usr/local/sbin/systemctl
start_amavis
# One that offers no delivery notices anywhere: what Postfix says of them to amavis is
# lost when the mail comes back.
postconf -e "content_filter=smtp-amavis:[127.0.0.1]:10024" smtpd_discard_ehlo_keywords=etrn,dsn
postconf -Me "smtp-amavis/unix = smtp-amavis unix - - n - 2 smtp \
  -o smtp_data_done_timeout=1200 \
  -o smtp_send_xforward_command=yes"
postconf -Me "127.0.0.1:10025/inet = 127.0.0.1:10025 inet n - n - - smtpd \
  -o content_filter= \
  -o smtpd_recipient_restrictions=permit_mynetworks,reject \
  -o smtpd_authorized_xforward_hosts=127.0.0.0/8"
postfix reload > /dev/null 2>&1
BEFORE=$(live_settings)

send before "The text." "$RECIPIENT" || fail "the live server takes no mail"
within "$PATIENCE" has_mail user01 before || fail "the live server delivers no mail"

step check
[ "$BEFORE" = "$(live_settings)" ] || fail "the check changed something"
says '^the service on port 25: smtp/inet$'
says '^filter behind the queue: smtp-amavis:'
says '^the service mail comes back by: 127\.0\.0\.1:10025/inet$'
says '^This page fits this server\.$'
! grep -q '^note:' <<< "$SAID" || fail "a note: $SAID"
ok "the check tells of a filter behind the queue"

steps relays source keep
steps tables filter probe amavis transport
copied_nothing() { [ "$(counted message)" = 0 ]; }
send uncopied "The text." "$RECIPIENT"
within "$PATIENCE" has_mail user01 uncopied || fail "the live server delivers no mail"
! grep -q 'postfix/shadow/' "$MAIL_LOG" || fail "a copy was made before it was asked for"

# --- What the page says of time ------------------------------------------------

# Every wait of the way of the copies, in seconds.
waits() { postconf -P | sed -n "s|^shadow/unix/smtp_$1_timeout = \([0-9]*\)s\$|\1|p"; }
for name in $(postconf -d | sed -n 's/^smtp_\(.*\)_timeout = .*/\1/p' | grep -v cache); do
  wait=$(waits "$name")
  [ -n "$wait" ] && [ "$wait" -le 30 ] || fail "the wait $name is long: '$wait'"
done
# Each as often as a client may wait for it: three greetings, STARTTLS with its
# handshake, two XFORWARD. The bytes of a copy, 100 kB, have the rate of the page.
LONGEST=$(($(waits connect) + 3 * $(waits helo) + 2 * $(waits starttls) + 2 * $(waits xforward) \
  + $(waits mail) + $(waits rcpt) + $(waits data_init) + $(waits data_xfer) + $(waits data_done) \
  + $(waits quit) + 100000 / $(postconf -P | sed -n 's|^shadow/unix/smtp_min_data_rate = ||p')))
grep -q 'copies a day, of 100 kB on average' "$PROCEDURE" || fail "the page counts with other copies"
AT_ONCE=$(postconf -M shadow/unix | awk '{ print $7 }')
[ "$AT_ONCE" = "$(postconf -h shadow_destination_concurrency_limit)" ] || fail "two numbers of connections"
A_DAY=$((AT_ONCE * 86400 / LONGEST))
SAID_A_DAY=$(grep -oE '[0-9,]+ (messages|copies) a day' "$PROCEDURE" | sed 's/ .*//; s/,//g' | sort -u)
[ "$(echo "$SAID_A_DAY" | wc -l)" = 1 ] || fail "the page says several numbers: $SAID_A_DAY"
[ "$SAID_A_DAY" -le "$A_DAY" ] && [ "$SAID_A_DAY" -ge $((A_DAY * 9 / 10)) ] \
  || fail "the page says $SAID_A_DAY messages a day, and it is $A_DAY"
[ "$SAID_A_DAY" -lt "$(postconf -h qmgr_message_active_limit)" ] || fail "a day does not fit the queue"
ok "$A_DAY copies a day are given up as fast as they come, in the worst case"

# --- Copies, nowhere and here ----------------------------------------------------

step copy
given_up nowhere
no_bounce
copied_nothing || fail "a copy came that leads nowhere"
ok "a copy that leads nowhere is noticed by nobody"

step here
send only-user01 "The text." "$RECIPIENT" "user02@$DOMAIN"
is_copied only-user01
step status
says "^Shadow mode is on, for the copies of $ADDRESS$"
! grep -q '^problem:' <<< "$SAID" || fail "a problem: $SAID"
# Each copy was for people who have no account here.
[ "$(counted verdict)" -gt 0 ] || fail "no verdict"
send user02-alone "The text." "user02@$DOMAIN"
within "$PATIENCE" has_mail user02 user02-alone || fail "the live server delivers no mail"
step all
copied first
[ "$(counted message)" = "$COPIES" ] || fail "the mail of user02 was copied before it was asked for"

# What the page says is missing until amavis is told.
again amavis-undo
within "$PATIENCE" bash -c 'exec 3<> /dev/tcp/127.0.0.1/10024' 2> /dev/null || fail "amavis is gone"
send dropped "$GTUBE" "$RECIPIENT" || fail "the spam was refused"
drained || fail "the queue keeps the spam"
copied second
again amavis
send spam "$GTUBE" "$RECIPIENT" || fail "the spam was refused"
is_copied spam
! has_mail user01 spam || fail "the spam was delivered"
! has_mail user01 dropped || fail "the spam was delivered"
ok "what amavis discards is copied once it is told, and still discarded"
step status
! grep -q -e 'inbox' -e 'junk' <<< "$SAID" || fail "the status tells a decision: $SAID"

# What people send, to each other too, is not copied.
PORT=587 SENDER="$RECIPIENT" send submitted "The text." "user02@$DOMAIN"
within "$PATIENCE" has_mail user02 submitted || fail "what people send is not delivered"
copied third
# However many it is for, up to the numbers of the page.
send many "The text." $(seq -f "user01+%g@$DOMAIN" "$(most_recipients 'Behind a filter that is so for')")
is_copied many
copied fourth
ok "mail from outside is copied, once, and what people send is not"

nobody_answers amavis

# --- The way back ----------------------------------------------------------------

# Too early: nothing is taken away that something names.
! try delete || fail "the files are taken away while they are named"
says '^STOP: '
[ -e /etc/postfix/shadow_bcc.regexp ] || fail "a table is gone"
send still "The text." "$RECIPIENT"
is_copied still
step stop
send stopped "The text." "$RECIPIENT"
within "$PATIENCE" has_mail user01 stopped || fail "the live server delivers no mail"
drained || fail "the queue is not empty"
has_counted "$COPIES" || fail "a copy came after the stop"

is_as_before() {
  [ "$BEFORE" = "$(live_settings)" ] || {
    diff <(echo "$BEFORE") <(live_settings) >&2 || true
    fail "the live server is not as it was"
  }
  ! ls /etc/postfix/shadow* > /dev/null 2>&1 || fail "files are left"
  send "$1" "The text." "$RECIPIENT"
  within "$PATIENCE" has_mail user01 "$1" || fail "the live server delivers no mail"
}
steps amavis-undo remove filter-undo delete
within "$PATIENCE" bash -c 'exec 3<> /dev/tcp/127.0.0.1/10024' 2> /dev/null || fail "amavis is gone"
is_as_before removed
ok "the way back leaves the live server as it was"
steps pause end
says '^Shadow mode is off'
[ -z "$(ls -A "$SITE/data/shadow")" ] || fail "files of the sample are left"
ok "the end leaves no file of the sample"

# --- A filter that knows nothing of delivery notices -----------------------------

amavisd stop > /dev/null 2>&1 || true
python3 /shadow/filter.py &
within 10 bash -c 'exec 3<> /dev/tcp/127.0.0.1/10026' 2> /dev/null || fail "the filter does not listen"
postconf -X smtpd_discard_ehlo_keywords
postconf -e "content_filter=smtp-amavis:[127.0.0.1]:10026"
# The name of its service on port 25 ends that of the one mail comes back by.
postconf -MX smtp/inet
postconf -Me "25/inet = 25 inet n - n - - smtpd"
postfix reload > /dev/null 2>&1
BEFORE=$(live_settings)
step check
says '^the service on port 25: 25/inet$'
says '^filter behind the queue: smtp-amavis:'
steps source keep tables filter probe transport copy
given_up nowhere-filtered
no_bounce
steps here all
COPIES=0
copied filtered
nobody_answers filtered
steps stop remove filter-undo delete
is_as_before filter-removed
ok "a filter that loses what Postfix says of notices has no bounce written either"

# --- Steps at the wrong moment ----------------------------------------------------

# The steps of the live server: those that lead there, and those that lead back. The
# server under test is stopped, so each copy fails.
stop_server
LIVE_STEPS=$(for name in $(sh /host/step.sh "$PROCEDURE"); do
  sh /host/step.sh "$PROCEDURE" "$name" | grep -q '^tabellarius' || echo "$name"
done)
THERE=$(sed '/^stop$/,$d' <<< "$LIVE_STEPS")
BACK=$(sed -n '/^stop$/,$p' <<< "$LIVE_STEPS")
[ "$THERE" ] && [ "$BACK" ] || fail "the steps are not told apart"
# amavis is not of this part.
mv /usr/local/sbin/systemctl /tmp/systemctl
printf '#!/bin/sh\n' > /usr/local/sbin/systemctl
chmod 755 /usr/local/sbin/systemctl

CASES=0
mkdir /tmp/left
# Keeps the live server as it is, under the name $1, for `has_again`.
keeps() { cp -a /etc/postfix "/tmp/state-$1"; }
# File by file: a process of Postfix that starts while one is missing is held back.
has_again() {
  local file name
  CASES=$((CASES + 1))
  for file in "/tmp/state-$1"/*; do
    [ -f "$file" ] || continue
    name=${file##*/}
    cp -a "$file" "/etc/postfix/.$name"
    mv -f "/etc/postfix/.$name" "/etc/postfix/$name"
  done
  postfix reload > /dev/null 2>&1
  for file in /etc/postfix/*; do
    [ -e "/tmp/state-$1/${file##*/}" ] || mv -f "$file" /tmp/left/
  done
}
# Runs steps, whether they stop or not.
tries() {
  local name
  for name in "$@"; do
    ONCE=1 try "$name" || true
  done
}
# A step stops, and says that $2 is missing.
stops_for() {
  ! ONCE=1 try "$1" || fail "step $1 does not stop"
  says "^STOP: .*$2"
}
# Whatever was done, which $1 says: mail is delivered, and nobody hears of a copy.
is_safe() {
  cat "$MAIL_LOG" >> "$MAIL_LOG.all"
  : > "$MAIL_LOG"
  send "case-$CASES" "The text." "$RECIPIENT" || fail "mail is refused: $1"
  within "$PATIENCE" has_mail user01 "case-$CASES" || fail "mail is lost: $1"
  drained || fail "mail stays in the queue: $1"
  ! grep 'non-delivery notification' "$MAIL_LOG" || fail "a bounce: $1"
  [ ! -s "$ELSEWHERE" ] || fail "mail went elsewhere: $1: $(cat "$ELSEWHERE")"
}

keeps none
reached=none
# Each step, after each part of the way there.
for next in "" $THERE; do
  if [ "$next" ]; then
    has_again "$reached"
    ONCE=1 again "$next"
    keeps "$next"
    reached=$next
  fi
  for name in $LIVE_STEPS; do
    has_again "$reached"
    tries "$name"
    is_safe "$name after $reached"
  done
done
# Each step left out.
for skipped in $THERE; do
  has_again none
  tries $(grep -vx "$skipped" <<< "$THERE")
  is_safe "without $skipped"
done
# The way back in any order, and there again.
for first in $BACK; do
  for second in $BACK; do
    has_again "$reached"
    tries "$first" "$second" copy
    is_safe "$first, $second, copy"
  done
done
ok "no step at a wrong moment costs mail or tells anybody of the copies, in $CASES cases"

# What is missing is said.
has_again none
tries check
stops_for tables 'run the step keep'
tries keep
stops_for transport 'run the step tables'
tries tables
stops_for copy 'run the step transport'
mv /etc/ssl/certs/ca-certificates.crt /tmp/trusted.crt
stops_for transport 'no list of the certificates'
mv /tmp/trusted.crt /etc/ssl/certs/ca-certificates.crt
tries transport
stops_for copy 'run the step filter'
has_again "$reached"
stops_for remove 'run the step stop'
stops_for filter-undo 'run the step stop'

# A message that is coming in while the way back is taken, and a copy that waits.
is_taken_back() {
  export ONCE=1
  within "$PATIENCE" try remove || fail "remove stops for ever"
  try filter-undo || fail "filter-undo stops for ever"
  unset ONCE
  is_safe "$1"
}
HOLD=/tmp/go-on send held "The text." "$RECIPIENT" &
HELD=$!
sleep 2
tries stop
stops_for remove 'still coming in'
stops_for filter-undo 'still coming in'
touch /tmp/go-on
wait "$HELD" || fail "the message that was coming in is refused"
within "$PATIENCE" has_mail user01 held || fail "the message that was coming in is lost"
is_taken_back "a message under way"
has_again "$reached"
hang connection
send waiting "The text." "$RECIPIENT"
within "$PATIENCE" has_mail user01 waiting || fail "the live server delivers no mail"
tries stop
stops_for remove 'still waits in the queue'
stops_for filter-undo 'still waits in the queue'
is_taken_back "a copy that waits"
let_go
ok "the way back waits for the copies that are under way"

has_again none
mv /tmp/systemctl /usr/local/sbin/systemctl
start_server
answers

# --- Where the page does not fit ---------------------------------------------------

# Has `check` stop because of $1, on the live server the rest of the arguments make.
stops() {
  local why=$1
  shift
  cp -p /etc/postfix/main.cf /tmp/main.cf
  cp -p /etc/postfix/master.cf /tmp/master.cf
  "$@"
  ! try check || fail "the check does not stop: $why"
  says "^STOP: .*$why"
  ! grep -q '^This page fits' <<< "$SAID" || fail "it stops and fits: $why"
  cp -p /tmp/main.cf /etc/postfix/main.cf
  cp -p /tmp/master.cf /etc/postfix/master.cf
}
piped() {
  postconf -Me "piped/unix = piped unix - n n - 2 pipe flags=Rq user=nobody argv=/usr/bin/filter -f \${sender} -- \${recipient}"
  postconf -e content_filter=piped:dummy
}
postscreen() {
  postconf -Me "25/inet = 25 inet n - n - 1 postscreen" "smtpd/pass = smtpd pass - - n - - smtpd"
  postconf -P smtpd/pass/smtpd_proxy_filter=127.0.0.1:10026
}
stops 'the filter is run by pipe' piped
stops 'recipient_bcc_maps' postconf -e recipient_bcc_maps=static:archive
stops 'recipient_bcc_maps' postconf -P cleanup/unix/recipient_bcc_maps=static:archive
stops 'cleanup_service_name' postconf -P 25/inet/cleanup_service_name=pre-cleanup
stops 'no_address_mappings' postconf -P 25/inet/receive_override_options=no_address_mappings
stops 'notify_classes' postconf -e 'notify_classes=resource, bounce, software'
stops 'smtpd/pass has\|smtpd_proxy_filter' postscreen
stops 'qmgr_message_active_limit' postconf -e qmgr_message_active_limit=500
stops 'smtpd_command_filter' postconf -P 127.0.0.1:10025/inet/smtpd_command_filter=static:x
stops 'of its own' postconf -P 127.0.0.1:10025/inet/smtpd_discard_ehlo_keywords=dsn
stops 'keyword_address_maps' postconf -e smtpd_discard_ehlo_keyword_address_maps=static:dsn
stops 'not one smtpd' postconf -PX 127.0.0.1:10025/inet/content_filter
stops 'way' postconf -P rewrite/unix/transport_maps=static:x
stops 'transport_maps has a pipemap' postconf -e 'transport_maps=unionmap:{static:x}'
stops 'a table of aliases' postconf -e 'virtual_alias_maps=pipemap:{static:x, static:y}'
stops 'does not leave the copies alone' postconf -e 'canonical_maps=static:somebody'
stops 'not one service' postconf -Me "10.0.0.1:25/inet = 10.0.0.1:25 inet n - n - - smtpd"
ok "the check stops where the page does not fit"

# --- A milter -----------------------------------------------------------------

postconf -X content_filter
postconf -MX smtp-amavis/unix 127.0.0.1:10025/inet
python3 /shadow/milter.py &
within 10 bash -c 'exec 3<> /dev/tcp/127.0.0.1/11332' 2> /dev/null || fail "the milter does not listen"
# This one has routes of its own already, options of the service that copies are made
# by, waits between two messages to one host, and says to come back of what it would
# refuse.
postconf -e smtpd_milters=inet:127.0.0.1:11332 milter_default_action=tempfail \
  'transport_maps=inline:{elsewhere.test=smtp:}' soft_bounce=yes \
  default_destination_rate_delay=1s default_transport_rate_delay=1s \
  local_destination_rate_delay=0s local_transport_rate_delay=0s
postconf -P "cleanup/unix/always_bcc=archive@$DOMAIN"
postfix reload > /dev/null 2>&1
BEFORE=$(live_settings)
COPIES=0
step check
says '^filter behind the queue: none$'
says '^milters: inet:127\.0\.0\.1:11332'
says '^note: soft_bounce is on'
says '^This page fits this server\.$'
ok "the check tells of a milter"
steps source keep tables
stops_for filter 'leave this step out'
stops_for probe 'leave this step out'
steps transport copy
given_up nowhere-milter
steps here all
admin shadow end --yes > /dev/null
admin config set spam.shadow.source "$ADDRESS" > /dev/null
copied fifth
within "$PATIENCE" has_mail archive fifth || fail "the options of the live cleanup are lost"
if send rejected "$GTUBE" "$RECIPIENT" 2> /tmp/refusal; then
  fail "the milter does not reject"
fi
grep -q '^[45]50 ' /tmp/refusal || fail "refused otherwise: $(cat /tmp/refusal)"
copied sixth
MOST=$(most_recipients '\*\*A message for')
[ "$(postconf -h shadow_destination_recipient_limit)" = "$MOST" ] || fail "another number of recipients"
send most "The text." $(seq -f "user01+%g@$DOMAIN" "$MOST")
is_copied most
ok "what a milter rejects never comes here, and the rest is copied"
step status
! grep -q '^problem:' <<< "$SAID" || fail "a problem: $SAID"

# Every copy hangs, at each stage: live mail goes on, and no copy waits for long. The
# times are those that Postfix measured of each copy, and not of the whole, which the
# disk of the host makes longer.
all_arrived() { [ "$(missing "flood-$stage" "$FLOOD")" = 0 ]; }
# In seconds, from the connection to the end, of the copy that took longest; how long one
# waited for a connection; and how many were under way at once.
times_of_copies() {
  awk '/postfix\/shadow\/smtp.*status=bounced/ {
      split($3, clock, ":")
      match($0, /delays=[0-9.\/]*/)
      split(substr($0, RSTART + 7, RLENGTH - 7), part, "/")
      if (part[2] > waited) waited = part[2]
      took = part[3] + part[4]
      ended[++n] = clock[1] * 3600 + clock[2] * 60 + clock[3]
      # A day may begin.
      if (ended[n] < ended[1] - 43200) ended[n] += 86400
      began[n] = ended[n] - took
      if (took > longest) longest = took
    }
    END {
      for (i = 1; i <= n; i++) {
        at_once = 0
        # The log has whole seconds: the next one may seem to begin before the end.
        for (j = 1; j <= n; j++) if (began[j] <= began[i] && began[i] + 1 < ended[j]) at_once++
        if (at_once > most) most = at_once
      }
      print int(longest), int(waited), most + 0
    }' "$MAIL_LOG"
}
stop_server
for stage in connection ehlo starttls handshake ehlo-again xforward mail rcpt data end drip body trickle; do
  hang "$stage"
  : > "$MAIL_LOG"
  FLOOD=$((3 * AT_ONCE)) TEXT="The text."
  if [ "$stage" = body ] || [ "$stage" = trickle ]; then
    FLOOD=$AT_ONCE
    # More than the buffers of a connection hold.
    TEXT=$(head -c 6000000 /dev/zero | tr '\0' x | fold -w 70)
  fi
  TIMES=$FLOOD send "flood-$stage" "$TEXT" "$RECIPIENT"
  SENT=$SECONDS
  # A pause as long as the longest wait of a copy would be one for a copy.
  while_less 20 all_arrived missing "flood-$stage" "$FLOOD" \
    || fail "live mail waits, at the stage $stage"
  LIVE=$((SECONDS - SENT))
  drained || fail "copies wait, at the stage $stage"
  GIVEN_UP=$(grep -c 'postfix/shadow/smtp.*status=bounced' "$MAIL_LOG")
  [ "$GIVEN_UP" = "$FLOOD" ] || fail "$GIVEN_UP copies of $FLOOD were given up at the stage $stage"
  read -r TOOK WAITED TOGETHER <<< "$(times_of_copies)"
  [ "$TOOK" -le "$LONGEST" ] || fail "a copy took $TOOK s, and the page says $LONGEST, at the stage $stage"
  # One at a time, or one a second, they would hold up those that come after them. A slow
  # host may bring them one by one, and then none waits.
  [ "$WAITED" -le 2 ] || [ "$TOGETHER" -gt $((AT_ONCE / 2)) ] \
    || fail "a copy waited $WAITED s with $TOGETHER at once, at the stage $stage"
  let_go
  no_bounce > /dev/null
  echo "    $stage: $FLOOD messages delivered in $LIVE s, their copies given up in $((SECONDS - SENT)) s, $TOGETHER at once, none after more than $TOOK s"
done
ok "a server that hangs holds no live mail"
start_server
answers

# The mode is off here, and the live server does not know.
admin config set spam.shadow.source "" > /dev/null
given_up unwanted
again status
says "^problem: 1 copies were refused, the last one from $ADDRESS"
steps stop remove delete
is_as_before milter-removed
steps pause end
no_bounce
if grep -E "$DOMAIN|example\.invalid" "$SITE/log"; then
  fail "the log has an address"
fi

STEPS=$(sh /host/step.sh "$PROCEDURE") || fail "the steps of the page cannot be read"
RUN=$(awk '!seen[$0]++' "$DONE")
[ "$RUN" = "$STEPS" ] \
  || fail "the steps run, $(echo $RUN), are not those of the page in their order, $(echo $STEPS)"
ok "every step of the page was run, in its order"
