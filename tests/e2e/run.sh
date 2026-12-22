#!/bin/sh
# Drives the e2e harness of compose.yaml, from a Linux shell or Git Bash on
# Windows:
#
#   sh tests/e2e/run.sh smoke
#
# Builds the CI image (scripts/ci-image.sh) and the harness images, starts
# the services, runs the command in the runner container, and on every
# exit path removes the containers, the network and the volumes.
#
# Commands:
#   smoke   every service answers; the server under test printed its
#           version and is still running.
set -eu

usage() {
  echo "usage: sh tests/e2e/run.sh smoke" >&2
  exit 2
}

[ $# -eq 1 ] || usage
COMMAND=$1
case $COMMAND in
  smoke) ;;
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

compose --profile runner build
# A run killed before its trap ran leaves its project behind.
compose --profile runner down --volumes --remove-orphans --timeout 5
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
esac
