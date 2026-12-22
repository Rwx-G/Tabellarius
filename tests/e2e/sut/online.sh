#!/bin/sh
# Run in a container of the server under test whose resolv.conf names a
# nameserver that has the root zone: the self-check proves the signatures of
# that zone from the root keys the server was built with.
set -eu

. /sut/serve.sh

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

stop_server
