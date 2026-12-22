#!/bin/sh
# Run in a container of the server under test that has the names of the
# server in the DNS: with the one listener $1, `https` or `http`, the server
# gets a certificate from pebble once a contact is set, and not before. Over
# `https`, a Hosted domain added meanwhile gets its own.
set -eu

PROTOCOL=$1
CA=/etc/ssl/certs/ca-certificates.crt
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

admin() {
  tabellarius admin "$@"
}

certificates() {
  admin certificates list
}

answers() {
  timeout 10 sh -c 'until tabellarius admin status > /dev/null 2>&1; do sleep 0.1; done' \
    || fail "the server does not answer"
}

# Whether the state of the certificates has the line $1 within $2 seconds.
shows() {
  tries=0
  until certificates | grep -q "$1"; do
    tries=$((tries + 1))
    if [ "$tries" -ge "$2" ]; then
      certificates >&2
      return 1
    fi
    sleep 1
  done
}

# A handshake for the name $1, which must be the one verified; further
# arguments go to openssl.
handshake() {
  name=$1
  shift
  timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$name" -verify_hostname "$name" \
    -CAfile "$SITE/issuer.pem" -verify_return_error "$@" < /dev/null 2>&1
}

# The certificate served for the name $1.
fingerprint() {
  handshake "$1" | openssl x509 -noout -fingerprint -sha256
}

# Whether the name $1 is served within $2 seconds.
served() {
  tries=0
  until handshake "$1" > "$SITE/handshake"; do
    tries=$((tries + 1))
    if [ "$tries" -ge "$2" ]; then
      cat "$SITE/handshake" >&2
      certificates >&2
      return 1
    fi
    sleep 1
  done
}

# Whether the name $1 is served no longer within $2 seconds.
refused() {
  tries=0
  while handshake "$1" > /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt "$2" ] || return 1
    sleep 1
  done
}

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
  curl -fsS --max-time 10 --cacert "$CA" https://pebble.test:15000/roots/0 > "$SITE/issuer.pem"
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

  handshake "$HOST_NAME" | grep -q "Server Temp Key: X25519" || fail "X25519 is not negotiated"
  handshake "$HOST_NAME" -tls1_2 > /dev/null || fail "no handshake of TLS 1.2"
  admin config set tls.groups secp384r1 > /dev/null
  handshake "$HOST_NAME" | grep -q "Server Temp Key: ECDH, .*384" \
    || fail "the change of the groups is not followed"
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
  certificates
  [ "$(certificates | grep -c "^    state         issued$")" = 2 ] \
    || fail "the server and the domain do not have a certificate each"
  [ "$(fingerprint "$HOST_NAME")" = "$SERVED" ] || fail "the certificate of the server was replaced"
  SERVED_DOMAIN=$(fingerprint "mta-sts.$DOMAIN")
  [ "$(fingerprint "$CLIENT")" = "$SERVED_DOMAIN" ] || fail "the domain has two certificates"
  echo "ok: a Hosted domain added while the server runs gets a certificate of its own"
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
fi
stop_server
