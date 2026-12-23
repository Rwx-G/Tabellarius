#!/bin/sh
# Run in a container of the server under test that has the names of the
# server in the DNS: the server gets a certificate from pebble, an account is
# created and its holder sets a password, and the client of OpenSSL signs in
# with it on ports 993 and 143. An App password signs in too, and its
# revocation ends the session it opened. Neither the log, at its most
# talkative, nor the data directory then holds a password.
set -eu

HOST_NAME=mx.test
DOMAIN=club.test
ACCOUNT="user01@$DOMAIN"
LISTENERS='log_level = "trace"'
for LISTENER in https:443 imaps:993 imap:143; do
  LISTENERS="$LISTENERS
[[listeners]]
protocol = \"${LISTENER%:*}\"
address = \"0.0.0.0:${LISTENER#*:}\""
done
. /sut/serve.sh
. /sut/client.sh
answers

PASSWORD=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')
WRONG=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')
# What `AUTHENTICATE PLAIN` sends of them.
RESPONSE=$(printf '\0%s\0%s' "$ACCOUNT" "$PASSWORD" | base64 -w 0)

admin config set acme.directory https://pebble.test:14000/dir > /dev/null
admin config set acme.contact "postmaster@$HOST_NAME" > /dev/null
shows "^    state         issued$" 90 || fail "no certificate was issued"
trust pebble.test
admin domain add "$DOMAIN" > /dev/null
LINK=$(link_of "$(admin account create "$ACCOUNT")")
activate "$LINK" "$PASSWORD" || fail "the password was not set"

# What the server says to the commands $2 on the port $1, up to the end of the
# session; further arguments go to openssl, which verifies the certificate.
say() {
  port=$1
  commands=$2
  shift 2
  printf '%s\nz LOGOUT\n' "$commands" | timeout 20 openssl s_client -quiet -crlf \
    -connect "127.0.0.1:$port" -servername "$HOST_NAME" -verify_hostname "$HOST_NAME" \
    -CAfile "$SITE/issuer.pem" -verify_return_error "$@" 2> "$SITE/openssl" \
    || { cat "$SITE/openssl" >&2; fail "no session on port $port"; }
}

# Whether the text $1 has a line that begins with $2.
has() {
  printf '%s\n' "$1" | grep -q "^$2" || fail "no line begins with '$2'"
}

LOGIN="a LOGIN $ACCOUNT $WRONG
b LOGIN $ACCOUNT $PASSWORD"
PLAIN="a LOGIN $ACCOUNT $WRONG
b AUTHENTICATE PLAIN $RESPONSE"
for COMMANDS in "$LOGIN" "$PLAIN"; do
  for PORT in 993 143; do
    if [ "$PORT" = 143 ]; then
      SAID=$(say "$PORT" "$COMMANDS" -starttls imap)
    else
      SAID=$(say "$PORT" "$COMMANDS")
    fi
    has "$SAID" 'a NO \[AUTHENTICATIONFAILED\] '
    has "$SAID" 'b OK \[CAPABILITY '
    has "$SAID" 'z OK '
  done
done
echo "ok: an account signs in on ports 993 and 143"

PHONE=$(app_password "$ACCOUNT" Pixel)
SECRET=$(secret_of "$PHONE")
# A session that says nothing more once it signed in.
{
  printf 'a LOGIN %s %s\n' "$ACCOUNT" "$SECRET"
  until [ -e "$SITE/session-ended" ]; do sleep 0.2; done
} | {
  timeout 60 openssl s_client -quiet -crlf -connect 127.0.0.1:993 -servername "$HOST_NAME" \
    -CAfile "$SITE/issuer.pem" -verify_return_error > "$SITE/session" 2> "$SITE/openssl" || true
  : > "$SITE/session-ended"
} &
SESSION=$!
TRIES=0
until grep -q '^a OK ' "$SITE/session"; do
  TRIES=$((TRIES + 1))
  [ "$TRIES" -lt 100 ] || fail "the App password does not sign in"
  sleep 0.2
done
admin account app-password revoke "$ACCOUNT" "$(id_of "$PHONE")" > /dev/null
wait "$SESSION"
has "$(cat "$SITE/session")" '\* BYE This sign-in was taken back'
has "$(say 993 "a LOGIN $ACCOUNT $SECRET")" 'a NO \[AUTHENTICATIONFAILED\] '
echo "ok: an App password signs in, and its revocation ends the session"

stop_server
secrets() {
  printf '%s\n' "$PASSWORD" "$WRONG" "$RESPONSE" "${LINK#*#}" "$SECRET"
  printf '%s\n' "$SECRET" | tr -d '-'
}
no_secret_is_kept
grep -q "IMAP session ended" "$SITE/log" || fail "the log does not tell of the sessions"
echo "ok: no password is in the clear in the data directory or in the log"
