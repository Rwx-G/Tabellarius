#!/bin/sh
# Run in a container of the server under test: the DKIM keys of a Hosted domain
# are made, and sign once the records the command shows are on both nameservers
# of its zone, as they were shown. A rotation then retires them. No private key
# is in clear in an answer, in the data directory or in the log; a test of the
# binary searches what the databases say.
set -eu

HOST_NAME=mx.test
. /sut/serve.sh
. /sut/client.sh

DOMAIN=late.test
FIRST=10.253.53.53
SECOND=10.253.53.54
ANSWERS="$SITE/answers"

# Runs the command `dkim` $1 of the domain and keeps its answer.
dkim() {
  tabellarius admin dkim "$1" "$DOMAIN" >> "$ANSWERS" 2>&1
}

# The names of the records of the keys in the state $1.
names() {
  admin dkim show "$DOMAIN" | tee -a "$ANSWERS" \
    | awk -v state="$1" '$1 == "state" { is = $2 == state } $1 == "name" && is { print $2 }'
}

# What is after the word $1 in the lines of the key whose record is at $2.
of_key() {
  admin dkim show "$DOMAIN" | awk -v word="$1" -v name="$2" '
    /^[^ ]/ { selector = $1 }
    $1 == word && index(name, selector "._domainkey.") == 1 { sub(/^ *[^ ]+ +/, ""); print }'
}

# Publishes the line of the record at $2 on the nameserver $1, as it is shown.
publish() {
  eval "set -- $1 $2 $(of_key zone "$2" | sed 's/^.* IN TXT //')"
  server=$1
  name=$2
  shift 2
  perl /sut/publish.pl "$server" "$DOMAIN" "$name" "$@"
  [ "$(perl /sut/txt.pl "$server" "$name")" = "$(of_key value "$name")" ] \
    || fail "the strings at $name do not join into the value shown"
}

# Fails unless `confirm` is refused, for the reason $1.
refused_for() {
  if REFUSED=$(admin dkim confirm "$DOMAIN" 2>&1); then fail "keys sign without their records"; fi
  printf '%s\n' "$REFUSED" | tee -a "$ANSWERS" | grep -q "$1" \
    || fail "the refusal does not say '$1': $REFUSED"
  [ -z "$(names signing)" ] || fail "a key signs after a refusal"
}

answers
admin domain add "$DOMAIN" > /dev/null
dkim create || fail "no key was made"
[ "$(names waiting | wc -l)" -eq 2 ] || fail "not every key waits"
for name in $(names waiting); do
  refused_for "$name: ns1.$DOMAIN.* has no such record"
  publish "$FIRST" "$name"
  refused_for "$name: ns2.$DOMAIN.* has no such record"
  publish "$SECOND" "$name"
done
echo "ok: no key signs until each nameserver has each record"

dkim confirm || fail "the keys are not confirmed: $(tail "$ANSWERS")"
[ "$(names signing | wc -l)" -eq 2 ] || fail "not every key signs"
echo "ok: the records are right as they are shown, and the keys sign"

OLD=$(names signing)
dkim rotate || fail "no new key was made"
if dkim rotate; then fail "a rotation went over the keys that wait"; fi
[ "$(names signing)" = "$OLD" ] || fail "the old keys sign no more"
for name in $(names waiting); do
  publish "$FIRST" "$name"
  publish "$SECOND" "$name"
done
stop_server
start_server
answers
dkim confirm || fail "the new keys are not confirmed: $(tail "$ANSWERS")"
[ "$(names retired)" = "$OLD" ] || fail "the old keys are not retired"
[ "$(names signing | wc -l)" -eq 2 ] || fail "not every new key signs"
admin audit verify || fail "the audit log does not verify"
stop_server
echo "ok: a rotation retires the old keys once the new ones are confirmed"

# How the PKCS#8 form of a private key goes on after its algorithm.
PRIVATE='\x2b\x65\x70\x04\x22\x04\x20|\xf7\x0d\x01\x01\x01\x05\x00\x04|PRIVATE KEY'
for form in '\053\145\160\004\042\004\040' '\367\015\001\001\001\005\000\004'; do
  # The form is made of escapes.
  printf "$form" | LC_ALL=C grep -q -a -P "$PRIVATE" \
    || fail "the search does not find every form of a private key"
done
FOUND=$(LC_ALL=C grep -r -l -a -P "$PRIVATE" "$SITE/data" "$SITE/log" "$ANSWERS" || true)
[ -z "$FOUND" ] || fail "a private key is in $FOUND"
echo "ok: no private key is in clear in an answer, in the data directory or in the log"
