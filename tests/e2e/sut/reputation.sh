#!/bin/sh
# Run in a container of the server under test whose nameserver is the knot
# service, which stands in for three reputation services: one that works, one
# that refuses the host and one that says nothing of its test entry. The server
# tells them apart by itself, asks the first alone, and follows its settings.
set -eu

. /sut/serve.sh

# What the list says of the service $1.
about() {
  printf '%s\n' "$LIST" | sed -n "/^$1: /,/^  setting /p"
}

expect() {
  about "$1" | grep -qF "$2" || {
    printf '%s\n' "$LIST" >&2
    fail "$1: not '$2'"
  }
}

# The first check of DNSSEC comes before the first tests.
timeout 100 sh -c \
  'until tabellarius admin reputation list 2> /dev/null | grep -q "^  tested "; do sleep 1; done' \
  || fail "no service was tested"
# Now, whatever the first tests met.
LIST=$(tabellarius admin reputation test)
expect spamhaus-zen "IPv4: in use"
expect spamhaus-zen "IPv6: in use"
expect spamhaus-dbl "domain: NOT IN USE, its test failed: it refuses the resolver of this host with 127.255.255.254"
expect spamcop "IPv4: NOT IN USE, its test failed: it does not list its test entry"
expect spamhaus-zen "the address of the mail server that sends the message"
expect spamhaus-zen "https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/"
echo "ok: a service that works is in use, and those that do not are not"

ALERTS=$(tabellarius admin alerts list)
for SERVICE in spamhaus-dbl spamcop; do
  printf '%s\n' "$ALERTS" | grep -q "the reputation service $SERVICE is not asked" \
    || fail "no alert about $SERVICE: $ALERTS"
done
if printf '%s\n' "$ALERTS" | grep -q "the reputation service spamhaus-zen"; then
  fail "an alert about a service that works: $ALERTS"
fi
echo "ok: each service that does not work has its alert"

# How many alerts about the service $1 are open.
open_alerts() {
  tabellarius admin alerts list | grep -A1 "^open" | grep -c "reputation service $1 " || true
}

tabellarius admin config set reputation.spamcop off > /dev/null
WAITED=0
until [ "$(open_alerts spamcop)" = 0 ]; do
  WAITED=$((WAITED + 1))
  [ "$WAITED" -le 30 ] || fail "the alert about a service that is off stays open"
  sleep 1
done
[ "$(open_alerts spamhaus-dbl)" = 1 ] || fail "the alert about another service is gone"
echo "ok: the alert goes with the service"

# Spamhaus wants a key of an Organization.
tabellarius admin config set server.install_type organization > /dev/null
LIST=$(tabellarius admin reputation list)
for SERVICE in spamhaus-zen spamhaus-dbl; do
  printf '%s\n' "$LIST" | grep -q "^$SERVICE: off, its terms ask for a key" \
    || fail "$SERVICE is on for an Organization: $LIST"
done
echo "ok: the services follow the Install type"
stop_server
