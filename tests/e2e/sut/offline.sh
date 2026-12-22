#!/bin/sh
# Run in a container of the server under test that has no network: the
# server is ready within $1 seconds, `admin dns status` says validation is
# unavailable and why, and the server stops cleanly.
set -eu

LIMIT=$1
. /sut/serve.sh
timeout "$LIMIT" sh -c 'until tabellarius admin status > /dev/null 2>&1; do sleep 0.05; done' \
  || fail "no answer within $LIMIT s without a network"
echo "ok: the server answers within $LIMIT s without a network"

# The first check ends at the lookup deadline at the latest.
timeout 60 sh -c 'until tabellarius admin dns status | grep -q " UTC$"; do sleep 1; done' \
  || fail "the check of validation never ended"
STATUS=$(tabellarius admin dns status)
printf '%s\n' "$STATUS"
printf '%s\n' "$STATUS" | grep -q "^DNSSEC validation  unavailable" \
  || fail "validation is not reported unavailable"
printf '%s\n' "$STATUS" | grep -q "^reason  *[^ ]" || fail "no reason is given"
echo "ok: admin dns status says validation is unavailable and why"

stop_server
