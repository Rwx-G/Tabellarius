#!/bin/sh
# Run in the container `imaptest` of the harness: starts the server, then has
# imaptest, the tester of Dovecot, talk to it.
#
#   scripts         every script of imaptest, each on its own
#   clients         ten clients at once that add, read, flag, copy, sort and
#                   remove the messages of one Mailbox for half a minute, and
#                   check what they are told against what they know;
#                   imaptest has no IDLE for such a run
#   qresync         the same with QRESYNC: each selects the Mailbox again with
#                   what it knows of it
#   checkpoints     as clients, but that they stop every ten seconds, and what each
#                   knows, the Conversations included, has to be the same
#   shared-inbox    five clients of one account that copy the messages of INBOX
#   shared-archive  to Archive, while five others change those of Archive
#
# divergences.tsv has each command that is known to fail, with what the server
# answers, and each script that is skipped, and why: what is not there fails the
# run, and so does what is there and no longer happens.
set -eu

sh /imaptest/crossings.sh

HOST_NAME=mx.test
DOMAIN=club.test
SCRIPTS=/usr/local/share/imaptest
LISTENERS=
for LISTENER in https:443 imaps:993 smtp:25; do
  LISTENERS="$LISTENERS
[[listeners]]
protocol = \"${LISTENER%:*}\"
address = \"0.0.0.0:${LISTENER#*:}\""
done
. /sut/serve.sh
. /sut/client.sh
answers

PASSWORD=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')
admin config set acme.directory https://pebble.test:14000/dir > /dev/null
admin config set acme.contact "postmaster@$HOST_NAME" > /dev/null
shows "^    state         issued$" 90 || fail "no certificate was issued"
admin domain add "$DOMAIN" > /dev/null

# Gives the user $1 an account.
add_user() {
  LINK=$(link_of "$(admin account create "$1@$DOMAIN")")
  activate "$LINK" "$PASSWORD" || fail "the password was not set"
}

# Runs imaptest as the user $1, with further arguments.
test_as() {
  user=$1
  shift
  timeout 120 imaptest host=127.0.0.1 port=993 ssl=any-cert "user=$user@$DOMAIN" \
    "pass=$PASSWORD" "$@" 2>&1
}

: > "$SITE/failed"
PASSED=0
for SCRIPT in "$SCRIPTS"/*; do
  NAME=${SCRIPT##*/}
  case $NAME in *.mbox) continue ;; esac
  [ -f "$SCRIPT" ] || continue
  # What a script removed is in Trash still, where another that uses the same
  # identifiers would answer it: each has an account of its own.
  add_user "$NAME"
  STATUS=0
  test_as "$NAME" "test=$SCRIPT" > "$SITE/said" || STATUS=$?
  # A message may hold a NUL, which awk may take for the end of a line.
  tr -d '\000' < "$SITE/said" \
    | awk -v name="$NAME" -v status="$STATUS" -f /imaptest/faults.awk > "$SITE/faults"
  cat "$SITE/faults" >> "$SITE/failed"
  if [ ! -s "$SITE/faults" ]; then
    PASSED=$((PASSED + 1))
  elif grep -qv '^skipped: ' "$SITE/faults"; then
    echo "--- $NAME"
    cat "$SITE/said"
  fi
done
[ "$PASSED" -gt 0 ] || fail "no script passed"
echo "scripts: $PASSED passed"

# Has clients talk to the server at once, as the run $1 of the user $2, with
# further arguments. `-` turns every command off; those the server has are
# turned on again. Each client stays signed in and selects the Mailbox again:
# they make hundreds of rounds a second, and one address may not sign in that
# often (`SIGN_IN_SUCCESSES_BURST`).
at_once() {
  RUN=$1
  NAME=$2
  shift 2
  STATUS=0
  mkdir "$SITE/raw.$RUN"
  # With `rawlog` it writes down there what each client says and hears.
  (cd "$SITE/raw.$RUN" && test_as "$NAME" "mbox=$SCRIPTS/default.mbox" - login=100 list=50 status=50 select=100 fetch=100 \
    fetch2=100,30 search=30 sort=30 thread=30 store=50 delete=100 expunge=100 append=100,5 \
    noop=30 logout=0 "$@") > "$SITE/said.$RUN" || STATUS=$?
  echo "exit $STATUS" >> "$SITE/said.$RUN"
}

# Takes out of what imaptest said in the run $1 a complaint that is its own:
# with `own_flags` it expects a STORE to have the server name its keywords, even
# one that takes them away where no message ever had them. Chance decides
# whether a client does that first. One that adds them is still looked at.
forget_removals() {
  grep -a -h -o ' O: [0-9.]* STORE [0-9:,]* -FLAGS ' "$SITE/raw.$1"/rawlog.* \
    | cut -d ' ' -f 3 > "$SITE/removals"
  awk 'NR == FNR { removes[$1]; next }
    !(/didn.t create keyword/ && $(NF - 2) in removes)' \
    "$SITE/removals" "$SITE/said.$1" > "$SITE/said"
  mv "$SITE/said" "$SITE/said.$1"
}

# Takes out of what imaptest said in the run $1 what a client of the run $2 did
# to the same messages at the same time (crossings.awk).
forget_crossings() {
  awk -f /imaptest/crossings.awk kind=own "$SITE/raw.$1"/rawlog.* \
    kind=other "$SITE/raw.$2"/rawlog.* kind=said "$SITE/said.$1" > "$SITE/said"
  mv "$SITE/said" "$SITE/said.$1"
}

# Notes each kind of error of the run $1: its text up to what it is about, with
# an N for each number. imaptest says in several ways that no message is
# `\Recent`, and chance decides which: they are one.
note_errors() {
  SAID=$SITE/said.$1
  tail -n 4 "$SAID"
  {
    sed -n '/Raw backtrace/d; s/^Error: [^:]*: \([^:]*\).*/\1/p' "$SAID" \
      | sed 's/[0-9][0-9]*/N/g; s/.*\(Recent\|RECENT\).*/No message is Recent/'
    grep -o 'stalled for\|stopping immediately' "$SAID" || true
    sed -n '/^Panic: \|^Fatal: /s/[0-9][0-9]*/N/gp; /^exit 0$/!s/^exit /status /p' "$SAID"
    grep -q '^Totals' "$SAID" || echo "ended early"
  } | sort | uniq -c > "$SITE/kinds"
  if [ -s "$SITE/kinds" ]; then
    echo "--- $1"
    cat "$SITE/kinds"
    grep -m 20 '^Error: \|^Panic: \|stalled for\|stopping immediately' "$SAID" || cat "$SAID"
  fi
  sed "s/^ *[0-9]* /$1: /" "$SITE/kinds" >> "$SITE/failed"
}

for USER in clients checkpoints shared; do
  add_user "$USER"
done
for NUMBER in 1 2 3 4 5 6 7 8 9; do
  {
    printf 'Message-ID: <%s@example.net>\r\nFrom: sender@example.invalid\r\nSubject: %s\r\n\r\n' "$NUMBER" "$NUMBER"
    head -c "${NUMBER}0000" /dev/urandom | base64 -w 76 | sed 's/$/\r/'
  } > "$SITE/message"
  curl -sS --max-time 60 "smtp://127.0.0.1:25/client.example.net" --upload-file "$SITE/message" \
    --mail-from sender@example.invalid --mail-rcpt "clients@$DOMAIN" || fail "the mail was not taken"
done
at_once clients clients box=INBOX clients=10 secs=30 copybox=Archive copy=30,5
note_errors clients
at_once qresync clients box=INBOX clients=10 secs=30 qresync copybox=Archive copy=30,5
note_errors qresync
# It ends between two of its checkpoints: imaptest 2.4.5 never gets past one that
# starts as its time is over. The Mailbox is empty when it begins: otherwise
# imaptest removes all the messages first, and crashes when it was not yet told
# of each.
at_once checkpoints checkpoints box=INBOX clients=10 secs=55 checkpoint=10 copybox=Archive \
  copy=30,5
note_errors checkpoints
at_once shared-inbox shared box=INBOX clients=5 secs=30 own_flags rawlog copybox=Archive \
  copy=30,5 &
at_once shared-archive shared box=Archive clients=5 secs=30 own_flags rawlog
wait "$!"
for RUN in shared-inbox shared-archive; do
  forget_removals "$RUN"
  case $RUN in
    shared-inbox) forget_crossings "$RUN" shared-archive ;;
    *) forget_crossings "$RUN" shared-inbox ;;
  esac
  note_errors "$RUN"
done

stop_server
sort "$SITE/failed" > "$SITE/found"
sed '/^#/d' /imaptest/divergences.tsv | cut -f 1 | sort > "$SITE/known"
if ! diff "$SITE/known" "$SITE/found" > "$SITE/difference"; then
  sed -n 's/^< /no longer so, to be taken out of divergences.tsv: /p; s/^> /not in divergences.tsv: /p' \
    "$SITE/difference" >&2
  exit 1
fi
echo "ok: imaptest finds nothing but the $(wc -l < "$SITE/known") known divergences"
