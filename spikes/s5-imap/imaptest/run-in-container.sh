#!/bin/sh
# Runs inside the imaptest container (run.sh mounts this directory on
# /s5). Prints to standard output, framed so run.sh can split it:
#
#   scripted   every scripted test, one imaptest run each, each block
#              opened by "=== test NAME" and closed by "=== exit CODE"
#   stress     one stress run; "$2" names it, the rest are imaptest
#              arguments
#
# The server is 10.253.55.10:993 with the throwaway certificate.
set -u

TESTS=/usr/local/share/imaptest/tests
COMMON="host=10.253.55.10 port=993 ssl=any-cert pass=testpass"

case ${1:-} in
  scripted)
    for path in "$TESTS"/*; do
      name=${path##*/}
      [ -f "$path" ] || continue
      case $name in *.mbox) continue ;; esac
      echo "=== test $name"
      # shellcheck disable=SC2086 # COMMON is a list of arguments
      timeout 120 imaptest $COMMON user=testuser test="$path" 2>&1
      echo "=== exit $?"
    done
    ;;
  stress)
    shift
    name=$1
    shift
    echo "=== stress $name"
    # shellcheck disable=SC2086
    timeout 300 imaptest $COMMON mbox="$TESTS/default.mbox" "$@" 2>&1
    echo "=== exit $?"
    ;;
  *)
    echo "usage: run-in-container.sh scripted | stress NAME ARGS..." >&2
    exit 2
    ;;
esac
