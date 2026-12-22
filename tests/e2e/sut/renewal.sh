#!/bin/sh
# Run in a container of the server under test that has the names of the
# server in the DNS: a certificate that lasts two minutes is renewed when a
# third of them is left, and no client sees it expire.
set -eu

HOST_NAME=mx.test
LISTENERS='[[listeners]]
protocol = "https"
address = "0.0.0.0:443"'
. /sut/serve.sh
. /sut/client.sh

answers
admin config set acme.directory https://brief.test:14000/dir > /dev/null
admin config set acme.contact "postmaster@$HOST_NAME" > /dev/null
shows "^    state         issued$" 90 || fail "no certificate was issued"
trust brief.test
FIRST=$(fingerprint "$HOST_NAME") || fail "no certificate is served"
handshake "$HOST_NAME" | openssl x509 -noout -startdate -enddate > "$SITE/dates"
BEGIN=$(date -d "$(sed -n 's/^notBefore=//p' "$SITE/dates")" +%s)
END=$(date -d "$(sed -n 's/^notAfter=//p' "$SITE/dates")" +%s)
[ $((END - BEGIN)) -le 120 ] || fail "the certificate lasts $((END - BEGIN)) seconds"
certificates

# Each handshake verifies the certificate, its dates included.
# A failed one has no fingerprint, which is not that of another certificate.
while
  NOW=$(date +%s)
  SHOWN=$(fingerprint "$HOST_NAME") || fail "a handshake failed"
  [ "$SHOWN" = "$FIRST" ]
do
  [ "$NOW" -lt "$END" ] || fail "the certificate expired in use"
  handshake "$HOST_NAME" > "$SITE/handshake" || {
    cat "$SITE/handshake" >&2
    fail "a handshake failed before the renewal"
  }
  sleep 1
done
[ "$NOW" -ge $((END - (END - BEGIN) / 3 - 2)) ] || fail "the certificate was renewed too early"
handshake "$HOST_NAME" > /dev/null || fail "no handshake with the new certificate"
echo "ok: a certificate is renewed when a third of its lifetime is left, $((END - NOW)) seconds ahead"

# In the words of the alert, which a process test pins.
admin alerts list > "$SITE/alerts"
if grep "the certificate server of " "$SITE/alerts"; then
  fail "a renewal that succeeds has an alert"
fi
shows "^    state         issued$" 5 || fail "the renewed certificate is not shown"
stop_server
