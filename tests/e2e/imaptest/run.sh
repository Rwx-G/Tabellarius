#!/bin/sh
# Run in the container `imaptest` of the harness: starts the server with the
# mail of two accounts, then has imaptest, the tester of Dovecot, talk to it.
#
#   scripts  every script of imaptest, each on its own
#   clients  ten clients at once that add, read, flag, copy and remove the
#            messages of one Mailbox for half a minute, and check what they are
#            told against what they know; imaptest has no IDLE for such a run
#   qresync  the same with QRESYNC: each selects the Mailbox again with what it
#            knows of it
#
# divergences.tsv has what is known to fail and why: a failure that is not
# there fails the run, and so does one that is there and no longer happens.
set -eu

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
for USER in scripts clients; do
  LINK=$(link_of "$(admin account create "$USER@$DOMAIN")")
  activate "$LINK" "$PASSWORD" || fail "the password was not set"
done

# Runs imaptest as the user $1, with further arguments.
test_as() {
  user=$1
  shift
  timeout 120 imaptest host=127.0.0.1 port=993 ssl=any-cert "user=$user@$DOMAIN" \
    "pass=$PASSWORD" "$@" 2>&1
}

: > "$SITE/failed"
PASSED=0
SKIPPED=0
for SCRIPT in "$SCRIPTS"/*; do
  NAME=${SCRIPT##*/}
  case $NAME in *.mbox) continue ;; esac
  [ -f "$SCRIPT" ] || continue
  STATUS=0
  test_as scripts "test=$SCRIPT" > "$SITE/said" || STATUS=$?
  GROUPS_SAID=$(sed -n 's/^\([0-9]*\) test groups: \([0-9]*\) failed, \([0-9]*\) skipped.*/\1 \2 \3/p' \
    "$SITE/said")
  case "$STATUS $GROUPS_SAID" in
    "0 "[1-9]*" 0 0") PASSED=$((PASSED + 1)) ;;
    "0 "[1-9]*" 0 "[1-9]*) SKIPPED=$((SKIPPED + 1)) ;;
    *)
      echo "$NAME" >> "$SITE/failed"
      echo "--- $NAME"
      # All of it: a known failure must not hide another in the same script.
      cat "$SITE/said"
      ;;
  esac
done
[ "$PASSED" -gt 0 ] || fail "no script passed"
echo "scripts: $PASSED passed, $SKIPPED skipped for a capability the server does not have"

for NUMBER in 1 2 3 4 5 6 7 8 9; do
  {
    printf 'Message-ID: <%s@example.net>\r\nSubject: %s\r\n\r\n' "$NUMBER" "$NUMBER"
    head -c "${NUMBER}0000" /dev/urandom | base64 -w 76 | sed 's/$/\r/'
  } > "$SITE/message"
  curl -sS --max-time 60 "smtp://127.0.0.1:25/client.example.net" --upload-file "$SITE/message" \
    --mail-from sender@example.net --mail-rcpt "clients@$DOMAIN" || fail "the mail was not taken"
done
# `-` turns every command off; those the server has are turned on again.
# Each client stays signed in and selects the Mailbox again: they make hundreds
# of rounds a second, and one address may not sign in that often
# (`SIGN_IN_SUCCESSES_BURST`).
for RUN in clients qresync; do
  STATUS=0
  EXTENSION=
  [ "$RUN" = clients ] || EXTENSION=$RUN
  # shellcheck disable=SC2086 # there may be none
  test_as clients box=INBOX clients=10 secs=30 "mbox=$SCRIPTS/default.mbox" \
    copybox=Archive $EXTENSION - login=100 list=50 status=50 select=100 fetch=100 \
    fetch2=100,30 search=30 store=50 delete=100 expunge=100 append=100,5 copy=30,5 noop=30 logout=0 \
    > "$SITE/said" || STATUS=$?
  echo "$RUN:"
  tail -n 3 "$SITE/said"
  if [ "$STATUS" -ne 0 ] || grep -q '^Error: \|stalled for\|stopping immediately' "$SITE/said" \
    || ! grep -q '^Totals' "$SITE/said"; then
    echo "$RUN" >> "$SITE/failed"
    grep -m 20 '^Error: \|stalled for\|stopping immediately' "$SITE/said" || cat "$SITE/said"
  fi
done

stop_server
sort "$SITE/failed" > "$SITE/found"
sed '/^#/d' /imaptest/divergences.tsv | cut -f 1 | sort > "$SITE/known"
if ! diff "$SITE/known" "$SITE/found" > "$SITE/difference"; then
  sed -n 's/^< /no longer fails, to be taken out of divergences.tsv: /p; s/^> /fails: /p' \
    "$SITE/difference" >&2
  exit 1
fi
echo "ok: imaptest finds nothing but the $(wc -l < "$SITE/known") known divergences"
