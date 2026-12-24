#!/bin/sh
# Self-test of rssanon.sh, the method the nightly NFR-1 gate reuses: it must
# fail a tree over the limit, pass one under it, count every process of the
# tree, refuse a window shorter than its interval, and report a process
# that is gone. Prints one JSON object and exits 1 if any case fails.
#
#   sh gate-selftest.sh [PATH/TO/rssanon.sh]
set -u

gate=${1:-$(dirname "$0")/rssanon.sh}
cases=""
failed=0

# record NAME EXPECTED GOT [EXPECTED_TEXT OUTPUT]: GOT is an exit status or
# a count.
record() {
  ok=true
  [ "$3" = "$2" ] || ok=false
  if [ $# -ge 5 ]; then
    case "$5" in *"$4"*) ;; *) ok=false ;; esac
  fi
  [ "$ok" = true ] || failed=1
  cases="$cases${cases:+,
}    {\"case\": \"$1\", \"expected\": $2, \"got\": ${3:-null}, \"pass\": $ok}"
}

# A tree of three processes that outlives the cases run against it.
sh -c 'sleep 8 & sleep 8 & wait' &
tree=$!
sleep 1

output=$(RSSANON_LIMIT_KIB=1 sh "$gate" "$tree" 2 1 2>&1)
record "over the limit fails" 1 $? '"within_limit": false' "$output"
record "every process of the tree is counted" 3 \
  "$(printf '%s\n' "$output" | sed -n 's/^ *"processes_max": \([0-9]*\),$/\1/p')"

output=$(RSSANON_LIMIT_KIB=1000000 sh "$gate" "$tree" 2 1 2>&1)
record "under the limit passes" 0 $? '"within_limit": true' "$output"

sh "$gate" "$tree" 1 2 >/dev/null 2>&1
record "a window shorter than the interval is a usage error" 64 $?

wait "$tree"

sleep 1 &
short=$!
sh "$gate" "$short" 5 1 >/dev/null 2>&1
record "a process ending in the window is reported" 2 $?

sh "$gate" 999999 2 1 >/dev/null 2>&1
record "a missing process is reported" 2 $?

pass=true
[ "$failed" = 0 ] || pass=false
printf '{\n  "pass": %s,\n  "cases": [\n%s\n  ]\n}\n' "$pass" "$cases"
exit "$failed"
