#!/bin/sh
# Run in a container of the server under test that has no network, before
# online.sh: leaves in /site a server whose reputation services are off.
set -eu

SITE=/site
. /sut/serve.sh
timeout 60 sh -c 'until tabellarius admin status > /dev/null 2>&1; do sleep 0.05; done' \
  || fail "no answer without a network"
SETTINGS=$(tabellarius admin config list | grep -o "^reputation\.[a-z_]*")
for SETTING in $SETTINGS; do
  tabellarius admin config set "$SETTING" off > /dev/null
done
if tabellarius admin reputation list | grep ": on$"; then
  fail "a reputation service is on"
fi
stop_server
touch "$SITE/quiet"
