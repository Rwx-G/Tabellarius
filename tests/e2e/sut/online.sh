#!/bin/sh
# Run in a container of the server under test whose resolv.conf names a
# nameserver that has the root zone: the self-check proves the signatures of
# that zone from the root keys the server was built with. The Preflight of the
# same binary finds that too, which it cannot in the host of the harness.
#
# Its site is the one quiet.sh left, whose reputation services are off: with
# this nameserver it would ask the real ones as soon as it starts.
set -eu

SITE=/site
[ -e "$SITE/quiet" ] || {
  echo "FAIL: quiet.sh did not run before" >&2
  exit 1
}
. /sut/serve.sh

timeout 60 sh -c 'until tabellarius admin status > /dev/null 2>&1; do sleep 0.05; done' \
  || fail "no answer"
if tabellarius admin reputation list | grep ": on$"; then
  fail "a reputation service is on"
fi
echo "ok: no reputation service is on"

# A check that a lost packet failed is made again after 30 s.
timeout 100 sh -c \
  'until tabellarius admin dns status 2>&1 | grep -q "^DNSSEC validation  available"; do sleep 1; done' \
  || {
    tabellarius admin dns status >&2 || true
    fail "validation is not available"
  }
tabellarius admin dns status
tabellarius admin alerts list
echo "ok: the root zone is authenticated from the built-in root keys"

# 5: the checks were made, and this container is not fit to send mail.
STATUS=0
REPORT=$(tabellarius preflight --config "$SITE/tabellarius.toml") || STATUS=$?
printf '%s\n' "$REPORT"
case $STATUS in
  0 | 5) ;;
  *) fail "the checks of the host ended with $STATUS" ;;
esac
printf '%s\n' "$REPORT" | grep "^pass     DNSSEC validation: " > "$SITE/passed" \
  || fail "the checks of the host do not pass validation"
echo "ok: the checks of the host pass validation"

stop_server
