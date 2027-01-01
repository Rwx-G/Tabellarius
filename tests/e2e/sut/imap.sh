#!/bin/sh
# Run in a container of the server under test that has the names of the
# server in the DNS: the server gets a certificate from pebble, an account is
# created and its holder sets a password, and the client of OpenSSL signs in
# with it on ports 993 and 143. Messages sent to port 25 are read over IMAP
# byte for byte, and are the same under the same UIDs after a restart. Others
# are added over IMAP, flagged, moved and removed. An App password signs in
# too, and its revocation ends the session it opened. An application submits on
# ports 465 and 587 with a Sending identity, and what it sent is read over IMAP;
# the revocation of its credential ends its session. Neither the log, at its
# most talkative, nor the data directory then holds a password, a secret or
# where the application is.
set -eu

HOST_NAME=mx.test
DOMAIN=club.test
ACCOUNT="user01@$DOMAIN"
LISTENERS='log_level = "trace"'
for LISTENER in https:443 imaps:993 imap:143 smtp:25 submissions:465 submission:587; do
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

SENDER="shop@$DOMAIN"
admin sending-identity create shop --type transactional --sender "$SENDER" > /dev/null
WEB01=$(admin sending-identity credential create shop --label web01)
WEB01_SECRET=$(secret_of "$WEB01")
SUBMITTED=$(printf '\0shop\0%s' "$WEB01_SECRET" | base64 -w 0)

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

# curl, as a client that reads the mail: $1 is what follows the host.
read_mail() {
  path=$1
  shift
  curl -sS --max-time 60 --cacert "$SITE/issuer.pem" --resolve "$HOST_NAME:993:127.0.0.1" \
    --user "$ACCOUNT:$PASSWORD" "$@" "imaps://$HOST_NAME/$path"
}
mkdir "$SITE/sent" "$SITE/before" "$SITE/after"
printf 'From: sender@example.invalid\r\nSubject: dots\r\n\r\n.\r\n..\r\n.end\r\n' > "$SITE/sent/1"
printf 'From: sender@example.invalid\r\nSubject: bytes\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\303\251 \377 {3}\r\n) OK\r\n' \
  > "$SITE/sent/2"
{
  printf 'From: sender@example.invalid\r\nSubject: several chunks\r\n\r\n'
  head -c 3000000 /dev/urandom | base64 -w 76 | sed 's/$/\r/'
} > "$SITE/sent/3"
for MESSAGE in 1 2 3; do
  curl -sS --max-time 60 "smtp://127.0.0.1:25/client.example.net" --upload-file "$SITE/sent/$MESSAGE" \
    --mail-from sender@example.invalid --mail-rcpt "$ACCOUNT" || fail "message $MESSAGE was not taken"
done
# Reads all of them into the directory $1, with what the Mailbox says of itself.
read_all() {
  read_mail "" --request "STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY)" > "$SITE/$1/status"
  for MESSAGE in 1 2 3; do
    read_mail "INBOX;UID=$MESSAGE" > "$SITE/$1/$MESSAGE" || fail "message $MESSAGE is not read"
    # What the server added is above.
    tail -c "$(wc -c < "$SITE/sent/$MESSAGE")" "$SITE/$1/$MESSAGE" \
      | cmp - "$SITE/sent/$MESSAGE" || fail "message $MESSAGE is another one"
    head -n 1 "$SITE/$1/$MESSAGE" | grep -q '^Return-Path: <sender@example.invalid>' \
      || fail "message $MESSAGE does not begin where it should"
  done
}
# The last one is large enough for a file of the spool.
for MESSAGE in 1 2 3; do
  read_mail Drafts --upload-file "$SITE/sent/$MESSAGE" || fail "message $MESSAGE was not added"
  read_mail "Drafts;UID=$MESSAGE" | cmp - "$SITE/sent/$MESSAGE" \
    || fail "message $MESSAGE was added as another one"
done
SAID=$(say 993 "$LOGIN
c SELECT Drafts
d STORE 1:2 +FLAGS (\\Deleted)
e MOVE 3 Archive
f CLOSE
g STATUS Drafts (MESSAGES)
h STATUS Archive (MESSAGES)")
has "$SAID" 'd OK '
has "$SAID" '\* OK \[COPYUID [1-9][0-9]* 3 1\] '
has "$SAID" 'f OK '
has "$SAID" '\* STATUS Drafts (MESSAGES 0)'
has "$SAID" '\* STATUS Archive (MESSAGES 1)'
read_all before
has "$(cat "$SITE/before/status")" '\* STATUS INBOX (MESSAGES 3 UIDNEXT 4 UIDVALIDITY [1-9]'
stop_server
start_server
answers
served "$HOST_NAME" 30 || fail "the certificate is not served after the restart"
read_all after
diff -r "$SITE/before" "$SITE/after" || fail "the restart changed the mail"
echo "ok: mail sent to port 25 is read byte for byte, before and after a restart"

# curl, as an application on a host of its own, that submits the message $1 to the
# URL $2; further arguments go to curl.
APPLICATION=127.0.0.9
submit() {
  message=$1
  url=$2
  shift 2
  curl -sS --max-time 60 --cacert "$SITE/issuer.pem" --interface "$APPLICATION" \
    --resolve "$HOST_NAME:465:127.0.0.1" --resolve "$HOST_NAME:587:127.0.0.1" \
    --upload-file "$SITE/sent/$message" --mail-from "$SENDER" --mail-rcpt "$ACCOUNT" "$@" "$url"
}
for MESSAGE in 4 5 6; do
  printf 'From: Shop <%s>\r\nBcc: hidden@example.invalid\r\nSubject: order %s\r\n\r\n.\r\n..\r\n' \
    "$SENDER" "$MESSAGE" > "$SITE/sent/$MESSAGE"
done
OVER_TLS="smtps://$HOST_NAME:465/app01.internal.example.org"
STARTTLS="smtp://$HOST_NAME:587/app01.internal.example.org"
for URL in "$OVER_TLS" "$STARTTLS"; do
  if submit 4 "$URL" --ssl-reqd 2> /dev/null; then fail "anybody submits to $URL"; fi
  if submit 4 "$URL" --ssl-reqd --user "shop:$WRONG" 2> /dev/null; then
    fail "a wrong secret submits to $URL"
  fi
done
submit 4 "$OVER_TLS" --user "shop:$WEB01_SECRET" --login-options AUTH=PLAIN \
  || fail "port 465 takes no message"
submit 5 "$STARTTLS" --ssl-reqd --user "shop:$WEB01_SECRET" --login-options AUTH=PLAIN \
  || fail "port 587 takes no message"
submit 6 "$STARTTLS" --ssl-reqd --user "shop:$WEB01_SECRET" --login-options AUTH=LOGIN \
  || fail "AUTH LOGIN submits no message"
for MESSAGE in 4 5 6; do
  TRIES=0
  until read_mail "INBOX;UID=$MESSAGE" > "$SITE/submitted-$MESSAGE" 2> /dev/null \
    && [ -s "$SITE/submitted-$MESSAGE" ]; do
    TRIES=$((TRIES + 1))
    [ "$TRIES" -lt 100 ] || fail "message $MESSAGE was submitted and is not there"
    sleep 0.2
  done
  READ="$SITE/submitted-$MESSAGE"
  grep -q "^From: Shop <$SENDER>" "$READ" || fail "message $MESSAGE lost its author"
  grep -q '^Subject: order [456]' "$READ" || fail "message $MESSAGE lost its subject"
  grep -q '^Date: ' "$READ" || fail "message $MESSAGE has no date"
  grep -q '^Message-ID: <' "$READ" || fail "message $MESSAGE has no id"
  [ "$(tail -c 7 "$READ" | od -An -tx1 | tr -d ' \n')" = 2e0d0a2e2e0d0a ] \
    || fail "message $MESSAGE has another text"
  if grep -q -F -e "$APPLICATION" -e internal.example.org -e hidden@ "$READ"; then
    fail "message $MESSAGE tells what it should not"
  fi
done
echo "ok: an application submits on ports 465 and 587, and its mail does not say where it is"

# A session that says nothing more once it signed in.
{
  printf 'EHLO app01.internal.example.org\nAUTH PLAIN %s\n' "$SUBMITTED"
  until [ -e "$SITE/submission-ended" ]; do sleep 0.2; done
} | {
  timeout 60 openssl s_client -quiet -crlf -connect 127.0.0.1:465 -servername "$HOST_NAME" \
    -CAfile "$SITE/issuer.pem" -verify_return_error > "$SITE/submission" 2> "$SITE/openssl" || true
  : > "$SITE/submission-ended"
} &
SESSION=$!
TRIES=0
until grep -q '^235 ' "$SITE/submission"; do
  TRIES=$((TRIES + 1))
  [ "$TRIES" -lt 100 ] || fail "the secret does not sign in"
  sleep 0.2
done
admin sending-identity credential revoke shop "$(id_of "$WEB01")" > /dev/null
wait "$SESSION"
has "$(cat "$SITE/submission")" '421 '
if submit 4 "$OVER_TLS" --user "shop:$WEB01_SECRET" 2> /dev/null; then
  fail "a revoked secret submits"
fi
echo "ok: the revocation of a credential ends the session of its application"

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
  printf '%s\n' "$WEB01_SECRET" "$SUBMITTED" "$APPLICATION"
  for APART in "$SECRET" "$WEB01_SECRET"; do printf '%s\n' "$APART" | tr -d '-'; done
}
no_secret_is_kept
grep -q "IMAP session ended" "$SITE/log" || fail "the log does not tell of the sessions"
echo "ok: no password, secret nor address of an application is in the data directory or in the log"
