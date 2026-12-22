#!/bin/sh
# Drives the e2e harness of compose.yaml, from a Linux shell or Git Bash on
# Windows:
#
#   sh tests/e2e/run.sh smoke|dns|acme
#   sh tests/e2e/run.sh online <nameserver>
#
# Builds the CI image (scripts/ci-image.sh) and the harness images, starts
# the services, runs the command in the runner container, and on every
# exit path removes the containers, the network and the volumes.
#
# Commands:
#   smoke   every service answers; the server under test printed its
#           version and is still running.
#   dns     the crate `dns` tells the zones of the knot service apart, the
#           crate `dnscheck` verifies the Hosted domains they hold, and a
#           server without any network starts and says that DNSSEC
#           validation is unavailable.
#   acme    the server gets a certificate from the ACME test CA, once with
#           its port 443 alone, where a Hosted domain gets one too, and once
#           with its port 80 alone; the domain serves its MTA-STS policy.
#           A certificate that lasts two minutes is renewed, and a name is
#           verified through a DNS record two nameservers get one by one.
#   online  the server, with a route out and the nameserver of that IP
#           address, authenticates the root zone, the only one it asks
#           about, from its built-in root keys. Starts no other service.
set -eu

usage() {
  echo "usage: sh tests/e2e/run.sh smoke|dns|acme|online <nameserver>" >&2
  exit 2
}

COMMAND=${1:-}
case $COMMAND in
  smoke | dns | acme) [ $# -eq 1 ] || usage ;;
  online)
    [ $# -eq 2 ] || usage
    export TABELLARIUS_E2E_NAMESERVER="$2"
    ;;
  *) usage ;;
esac

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
COMPOSE_FILE=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))/compose.yaml
export MSYS_NO_PATHCONV=1

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

teardown() {
  status=$?
  trap - EXIT INT TERM
  if [ "$status" -ne 0 ]; then
    compose logs --no-color --tail 50 >&2 || true
  fi
  compose --profile runner down --volumes --remove-orphans --timeout 5 || true
  exit "$status"
}

TABELLARIUS_CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
export TABELLARIUS_CI_IMAGE

trap teardown EXIT
trap 'exit 130' INT TERM

# A run killed before its trap ran leaves its project behind.
compose --profile runner down --volumes --remove-orphans --timeout 5
if [ "$COMMAND" = online ]; then
  compose build online
  compose run --rm online sh /sut/online.sh
  exit 0
fi
compose --profile runner build
# Before pebble starts, which reads them once.
compose run --rm certificates
compose up --detach --wait --wait-timeout 120

case $COMMAND in
  smoke)
    compose run --rm runner /e2e/smoke.sh
    compose logs --no-color sut | grep -q 'tabellarius [0-9]' || {
      echo "FAIL: the server under test did not print its version" >&2
      exit 1
    }
    [ "$(compose ps --status running --quiet sut)" ] || {
      echo "FAIL: the server under test is not running" >&2
      exit 1
    }
    echo "ok: the server under test printed its version and is running"
    ;;
  dns)
    compose run --rm signed-zone
    LIMIT=$(sed -n 's/^pub const STARTUP_DEADLINE: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' \
      "$ROOT/crates/types/src/limits.rs")
    [ "$LIMIT" ] || {
      echo "FAIL: no STARTUP_DEADLINE in crates/types/src/limits.rs" >&2
      exit 1
    }
    compose run --rm offline sh /sut/offline.sh "$LIMIT"
    ;;
  acme)
    for LISTENER in https http; do
      compose run --rm web sh /sut/acme.sh "$LISTENER"
    done
    compose run --rm web sh /sut/published.sh
    compose run --rm web sh /sut/renewal.sh
    ;;
esac
