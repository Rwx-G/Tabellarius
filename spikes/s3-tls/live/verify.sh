#!/bin/sh
# Checks the pasted live results of spike S3 against the story's
# acceptance criterion, on the PC:
#
#   sh spikes/s3-tls/live/verify.sh [RESULTS_DIR]
#
# Reads live-outbound.jsonl and live-inbound.jsonl from RESULTS_DIR
# (default spikes/s3-tls/results) and fails when:
#   - an outbound peer probed by outbound.sh has no final record;
#   - any record negotiated TLS 1.0 or 1.1;
#   - any offered list holds a pure post-quantum group.
# It then reports the inbound sessions per sender domain, for the owner to
# match against the accounts they sent from.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${1:-$HERE/../results}
OUTBOUND=$DIR/live-outbound.jsonl
INBOUND=$DIR/live-inbound.jsonl

for file in "$OUTBOUND" "$INBOUND"; do
  [ -f "$file" ] || { echo "FAIL: $file is missing" >&2; exit 1; }
done

failures=0

# The peer labels come from the probe lines of outbound.sh itself.
PEERS=$(sed -n 's/^probe \([a-z-]*\) .*/\1/p' "$HERE/outbound.sh")
for peer in $PEERS; do
  final=$(grep -F "\"peer\":\"$peer\"" "$OUTBOUND" | grep -F '"final":true' | head -n 1 || true)
  if [ -n "$final" ]; then
    echo "ok   outbound $peer: $(printf '%s' "$final" |
      sed 's/.*"attempt":"\([^"]*\)".*"outcome":"\([^"]*\)".*/\1 \2/') $(printf '%s' "$final" |
      sed -n 's/.*"version":"\([^"]*\)","group":"\([^"]*\)".*/\1 \2/p')"
  else
    echo "FAIL outbound $peer: no final record" >&2
    failures=$((failures + 1))
  fi
done

for version in TLSv1_0 TLSv1_1; do
  if cat "$OUTBOUND" "$INBOUND" | grep -qF "\"version\":\"$version\""; then
    echo "FAIL: $version negotiated" >&2
    failures=$((failures + 1))
  else
    echo "ok   $version never negotiated"
  fi
done

if grep -qE '"offered":\[[^]]*"MLKEM[0-9]+"' "$OUTBOUND"; then
  echo "FAIL: an offered list holds a pure post-quantum group" >&2
  failures=$((failures + 1))
else
  echo "ok   no offered list holds a pure post-quantum group"
fi

echo "inbound sessions per sender domain (sessions, with a message):"
sed -n 's/.*"messages":\([0-9]*\),"from_domain":\(null\|"[^"]*"\).*/\2 \1/p' "$INBOUND" |
  awk '{ sessions[$1]++; if ($2 > 0) delivered[$1]++ }
       END { for (d in sessions) printf "  %-30s %3d %3d\n", d, sessions[d], delivered[d] }' |
  sort

if [ "$failures" -ne 0 ]; then
  echo "FAIL: $failures check(s) failed" >&2
  exit 1
fi
echo "ok: the live results meet the outbound checks"
