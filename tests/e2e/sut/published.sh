#!/bin/sh
# Run in a container of the server under test: a name without an address is
# verified through a DNS record, which this script publishes on one of the
# two nameservers of its zone, then on the other.
set -eu

HOST_NAME=mx.test
LISTENERS='[[listeners]]
protocol = "https"
address = "0.0.0.0:443"'
. /sut/serve.sh
. /sut/client.sh

DOMAIN=late.test
CLIENT="imap.$DOMAIN"

# The value the server asks to publish, once it does.
asked_value() {
  certificates | sed -n "s/^    to publish    _acme-challenge\.$CLIENT\. 300 IN TXT \"\(.*\)\"$/\1/p"
}

answers
admin config set acme.dns_names "$CLIENT" > /dev/null
admin domain add "$DOMAIN" > /dev/null
admin domain host-name add "$DOMAIN" "$CLIENT" > /dev/null
admin config set acme.directory https://pebble.test:14000/dir > /dev/null
admin config set acme.contact "postmaster@$HOST_NAME" > /dev/null

shows "to publish    _acme-challenge" 90 || fail "no DNS record is asked for"
VALUE=$(asked_value)
[ "$VALUE" ] || fail "the record is not one line to paste"
trust pebble.test
served "mta-sts.$DOMAIN" 90 || fail "the other names of the domain wait for the record"
if handshake "$CLIENT" > /dev/null; then
  fail "$CLIENT has a certificate without its record"
fi
shows "ns1.$DOMAIN.* has no such record" 60 || fail "what the first nameserver lacks is not shown"
shows "ns2.$DOMAIN.* has no such record" 1 || fail "what the second nameserver lacks is not shown"
certificates
echo "ok: a DNS record is asked for, and no other name waits for it"

stop_server
start_server
answers
[ "$(asked_value)" = "$VALUE" ] || fail "a restart asks for another record"
echo "ok: the same record is asked for after a restart"

perl /sut/publish.pl 10.253.53.53 "$DOMAIN" "_acme-challenge.$CLIENT" "$VALUE"
tries=0
while certificates > "$SITE/listed" && grep -q "ns1.$DOMAIN.* has no such record" "$SITE/listed" \
  || ! grep -q "ns2.$DOMAIN.* has no such record" "$SITE/listed"; do
  tries=$((tries + 1))
  [ "$tries" -lt 90 ] || {
    cat "$SITE/listed" >&2
    fail "the nameserver that has the record is not told from the other"
  }
  sleep 1
done
if handshake "$CLIENT" > /dev/null; then
  fail "the record is on one nameserver alone, and the authority was told"
fi
echo "ok: a record on one of two nameservers is not enough"

perl /sut/publish.pl 10.253.53.54 "$DOMAIN" "_acme-challenge.$CLIENT" "$VALUE"
served "$CLIENT" 120 || fail "no certificate once every nameserver has the record"
if certificates | grep -q "to publish"; then
  fail "a record is still asked for"
fi
certificates
echo "ok: the certificate is issued once every nameserver has the record"
stop_server
