#!/bin/sh
# Live outbound cells of spike S3, run by the owner on the VPS (RUNBOOK.md):
#
#   S3_HOST=s3test.<domain> OWNER_DOMAINS="<domain> ..." sh live/outbound.sh
#
# For every peer, resolves the MX at run time and runs the spike client
# against the most preferred one: EHLO, STARTTLS, EHLO, QUIT. No mail is
# sent. Everything runs in Docker from the image live/pack.sh built on the
# PC (loaded from live/s3-tls-live.tar, never built here); nothing on the
# host changes. Writes the redacted evidence to
# spikes/s3-tls/results/live-outbound.jsonl.
#
#   S3_HOST        the test subdomain, used as the EHLO name
#   OWNER_DOMAINS  the owner's mail domains; the first is the Modoboa peer
#   EXTRA_REDACT   optional, more values to keep out of the results
set -eu

: "${S3_HOST:?set S3_HOST to the test subdomain}"
: "${OWNER_DOMAINS:?set OWNER_DOMAINS to the owner domains, the Modoboa one first}"

HERE=$(cd "$(dirname "$0")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
RESULTS=$SPIKE/results/live-outbound.jsonl
IMAGE=tabellarius-s3-tls:live

if [ -f "$HERE/s3-tls-live.tar" ]; then
  docker load -i "$HERE/s3-tls-live.tar"
fi
docker image inspect "$IMAGE" > /dev/null 2>&1 || {
  echo "no $IMAGE image: run live/pack.sh on the PC and copy live/s3-tls-live.tar here" >&2
  exit 2
}

RAW=$(mktemp)
REDACTED=$(mktemp)
REDACT_TABLE=
cleanup() {
  status=$?
  trap - EXIT INT TERM HUP
  rm -f "$RAW" "$REDACTED" "$REDACT_TABLE"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# shellcheck source-path=SCRIPTDIR source=redact.sh
. "$HERE/redact.sh"

# fail_record LABEL DETAIL: the final record of a peer with no client output.
fail_record() {
  printf '{"cell":"live-outbound","peer":"%s","direction":"outbound","attempt":"hybrid","outcome":"fail","detail":"%s","final":true}\n' \
    "$1" "$2" >> "$RAW"
}

# probe LABEL DOMAIN: one cell against the most preferred MX of DOMAIN.
probe() {
  mx=$(docker run --rm "$IMAGE" dig +short MX "$2" | { grep -E '^[0-9]+ ' || true; } |
    sort -n | head -n 1 | cut -d ' ' -f 2 | sed 's/\.$//')
  if [ -z "$mx" ]; then
    echo "outbound $1: no MX" >&2
    fail_record "$1" "no MX"
    return 0
  fi
  echo "outbound $1" >&2
  before=$(wc -l < "$RAW")
  docker run --rm "$IMAGE" s3-tls client --host "$mx" --peer "$1" --ehlo "$S3_HOST" |
    { grep '^{' || true; } | sed 's/^{/{"cell":"live-outbound",/' >> "$RAW"
  if [ "$(wc -l < "$RAW")" -eq "$before" ]; then
    fail_record "$1" "no output"
  fi
}

probe gmail gmail.com
probe microsoft outlook.com
probe yahoo yahoo.com
probe icloud icloud.com
probe proton proton.me
probe gmx gmx.net
probe orange orange.fr
probe free free.fr
probe owner-modoboa "${OWNER_DOMAINS%% *}"

redact < "$RAW" > "$REDACTED"
check_redacted "$REDACTED"
mkdir -p "$(dirname "$RESULTS")"
cp "$REDACTED" "$RESULTS"
cat "$RESULTS"
echo "written: $RESULTS"
