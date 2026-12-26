#!/bin/sh
# Run in a container of the server under test that has the names of the
# server in the DNS: with the one listener $1, `https` or `http`, the server
# gets a certificate from pebble once a contact is set, and not before. Over
# `https`, a Hosted domain added meanwhile gets its own.
set -eu

PROTOCOL=$1
case $PROTOCOL in
  https)
    HOST_NAME=mx.test
    PORT=443
    ;;
  http)
    # Its `content.` name is not in the DNS.
    HOST_NAME=bare.test
    PORT=80
    ;;
esac
# A Hosted domain, and the name its mail clients connect to.
DOMAIN=club.test
CLIENT="imap.$DOMAIN"
CONTACT="postmaster@$HOST_NAME"
LISTENERS="[[listeners]]
protocol = \"$PROTOCOL\"
address = \"0.0.0.0:$PORT\""
. /sut/serve.sh
. /sut/client.sh

answers
certificates | grep -q "waiting: .*acme.contact" || fail "it does not wait for a contact"
certificates | grep -q "last attempt  none" || fail "an attempt was made without a contact"
echo "ok: nothing is asked for before a contact is set"

admin config set acme.directory https://pebble.test:14000/dir > /dev/null
admin config set acme.contact "$CONTACT" > /dev/null
if [ "$PROTOCOL" = https ]; then
  shows "^    state         issued$" 90 || fail "no certificate was issued"
else
  shows "^    certificate   ecdsa-p256, issued" 90 || fail "no certificate was issued"
  shows "left out      content.bare.test: " 1 || fail "the name without an address is not listed"
fi
shows "^    issued by     https://pebble.test:14000/dir$" 1 || fail "the authority is not shown"
certificates
echo "ok: a certificate was issued with the listener $PROTOCOL alone"

if [ "$PROTOCOL" = https ]; then
  trust pebble.test
  for name in "$HOST_NAME" "content.$HOST_NAME"; do
    handshake "$name" > "$SITE/handshake" || {
      cat "$SITE/handshake" >&2
      fail "no handshake for $name with the certificate"
    }
  done
  if timeout 10 openssl s_client -connect 127.0.0.1:443 -servername other.test < /dev/null > /dev/null 2>&1; then
    fail "a handshake for another name"
  fi
  if timeout 10 openssl s_client -connect 127.0.0.1:443 -noservername < /dev/null > /dev/null 2>&1; then
    fail "a handshake without a name"
  fi
  echo "ok: the certificate is served for its names, and nothing for others"

  # Whether the handshake negotiates the key $1, with further arguments for it.
  negotiates() {
    KEY=$1
    shift
    handshake "$HOST_NAME" "$@" > "$SITE/handshake" || true
    grep -q "Server Temp Key: $KEY" "$SITE/handshake" || {
      cat "$SITE/handshake" >&2
      return 1
    }
  }
  negotiates "ECDH, .*384" || fail "the strongest group OpenSSL offers is not negotiated"
  negotiates X25519 -groups X25519 || fail "X25519 is not negotiated"
  handshake "$HOST_NAME" -tls1_2 > /dev/null || fail "no handshake of TLS 1.2"
  admin config set tls.groups X25519 > /dev/null
  negotiates X25519 || fail "the change of the groups is not followed"
  admin config set tls.floor 1.3 > /dev/null
  if handshake "$HOST_NAME" -tls1_2 > /dev/null; then
    fail "the change of the floor is not followed"
  fi
  handshake "$HOST_NAME" > /dev/null || fail "no handshake of TLS 1.3"
  admin audit verify | grep -q "intact: 4 entries" || fail "the changes are not in the audit log"
  echo "ok: the next handshake follows a change of the policy, which is audited"

  SERVED=$(fingerprint "$HOST_NAME")
  if handshake "mta-sts.$DOMAIN" > /dev/null; then
    fail "a handshake for a domain that is not hosted"
  fi
  admin domain add "$DOMAIN" > /dev/null
  for name in "autoconfig.$DOMAIN" "mta-sts.$DOMAIN"; do
    served "$name" 90 || fail "the Hosted domain got no certificate for $name"
  done
  admin domain host-name add "$DOMAIN" "$CLIENT" > /dev/null
  served "$CLIENT" 90 || fail "the client host name got no certificate"
  # A certificate is in use a moment before it is stored and shown as issued.
  tries=0
  until [ "$(certificates | grep -c "^    state         issued$")" = 2 ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || {
      certificates >&2
      fail "the server and the domain do not have a certificate each"
    }
    sleep 1
  done
  certificates
  [ "$(fingerprint "$HOST_NAME")" = "$SERVED" ] || fail "the certificate of the server was replaced"
  SERVED_DOMAIN=$(fingerprint "mta-sts.$DOMAIN")
  [ "$(fingerprint "$CLIENT")" = "$SERVED_DOMAIN" ] || fail "the domain has two certificates"
  echo "ok: a Hosted domain added while the server runs gets a certificate of its own"

  # What is served at the path of the policy after a handshake for the name
  # $1; further arguments go to curl.
  policy() {
    name=$1
    shift
    curl -sS --max-time 10 --cacert "$SITE/issuer.pem" --resolve "$name:443:127.0.0.1" "$@" \
      "https://$name/.well-known/mta-sts.txt"
  }
  code() {
    policy "$@" -o /dev/null -w '%{http_code}'
  }
  for mode in testing enforce none; do
    if [ "$mode" != testing ]; then
      admin domain set-mta-sts "$DOMAIN" "$mode" > /dev/null
    fi
    policy "mta-sts.$DOMAIN" -f > "$SITE/policy" || fail "no policy is served"
    printf 'version: STSv1\r\nmode: %s\r\nmx: %s\r\nmax_age: 604800\r\n' "$mode" "$HOST_NAME" \
      | cmp - "$SITE/policy" || fail "the policy is not the one of the mode $mode"
  done
  policy "mta-sts.$DOMAIN" -f -o /dev/null -w '%{content_type}' | grep -qx text/plain \
    || fail "the policy is not of the type text/plain"
  [ "$(code "mta-sts.$DOMAIN" -H "Host: $HOST_NAME")" = 421 ] || fail "another Host is answered"
  [ "$(code "mta-sts.$DOMAIN" -X POST)" = 405 ] || fail "another method is answered"
  [ "$(code "$HOST_NAME")" = 404 ] || fail "the mail host has a policy"
  echo "ok: the policy of the domain is served, and follows its mode"
else
  asked() {
    curl -s --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $1" "http://127.0.0.1$2"
  }
  [ "$(asked "$HOST_NAME" /page)" = "308 https://$HOST_NAME/page" ] || fail "port 80 does not redirect"
  [ "$(asked other.test /page)" = "421 " ] || fail "port 80 answers for another host"
  [ "$(asked "$HOST_NAME" /.well-known/acme-challenge/other)" = "404 " ] \
    || fail "port 80 answers another token"
  echo "ok: port 80 answers challenges and redirects"
fi

stop_server
if grep -q -e "$CONTACT" -e "PRIVATE KEY" "$SITE/log"; then
  fail "the log holds the contact or a key"
fi
if grep -r -q -e "PRIVATE KEY" "$SITE/data"; then
  fail "the data directory holds a key"
fi

ORDERED=$(grep -c "a certificate is ordered" "$SITE/log")
start_server
answers
if [ "$PROTOCOL" = https ]; then
  [ "$(fingerprint "$HOST_NAME")" = "$SERVED" ] || fail "another certificate is served after a restart"
  [ "$(fingerprint "$CLIENT")" = "$SERVED_DOMAIN" ] \
    || fail "another certificate is served for the domain after a restart"
fi
certificates | grep -q "certificate   ecdsa-p256, issued" || fail "the certificate is lost"
[ "$(grep -c "a certificate is ordered" "$SITE/log")" = "$ORDERED" ] || fail "another certificate was ordered"
echo "ok: the certificates are in use after a restart, without another order"

if [ "$PROTOCOL" = https ]; then
  admin domain remove "$DOMAIN" > /dev/null
  for name in "autoconfig.$DOMAIN" "mta-sts.$DOMAIN" "$CLIENT"; do
    refused "$name" 10 || fail "$name is served after its domain was removed"
  done
  handshake "$HOST_NAME" > /dev/null || fail "the server lost its certificate with the domain"
  echo "ok: the certificate of a domain goes with it"

  # The content of messages in a domain of its own. What a URL that was not
  # signed gets on the host $1 is a refusal that no other host gives.
  content() {
    curl -sS --max-time 10 --cacert "$SITE/issuer.pem" --resolve "$1:443:127.0.0.1" \
      -o /dev/null -w '%{http_code}' "https://$1/unsigned"
  }
  CONTENT=usercontent.test
  [ "$(content "content.$HOST_NAME")" = 403 ] || fail "the content host does not refuse a URL that is none"
  admin config set content.host_name "$CONTENT" > /dev/null
  stop_server
  start_server
  answers
  served "$CONTENT" 90 || fail "the content host of the setting got no certificate"
  [ "$(content "$CONTENT")" = 403 ] || fail "the content host of the setting does not serve"
  refused "content.$HOST_NAME" 10 || fail "the content host before the setting is still served"
  [ "$(content "$HOST_NAME")" = 404 ] || fail "the mail host serves the content"
  echo "ok: the content of messages follows its setting to another domain, with a certificate"
fi
stop_server
