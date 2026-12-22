#!/bin/sh
# Live inbound cells of spike S3, run by the owner as root on the VPS
# (RUNBOOK.md):
#
#   S3_HOST=s3test.<domain> OWNER_DOMAINS="<domain> ..." sh live/inbound.sh
#
# Stops the backup Postfix, runs the spike SMTP server on port 25 in Docker
# for the window, accepting mail for S3_HOST only and discarding it, then
# restarts Postfix. The restart runs on every exit path: end of the window,
# Ctrl-C, a hang-up, or any error after the stop. The image comes from
# live/pack.sh on the PC (loaded from live/s3-tls-live.tar, never built
# here). Writes the redacted evidence to
# spikes/s3-tls/results/live-inbound.jsonl.
#
#   S3_HOST         the test subdomain whose MX points to this host
#   OWNER_DOMAINS   the owner's mail domains, kept out of the results
#   WINDOW_MINUTES  optional, default 30; Ctrl-C ends the window earlier
#   POSTFIX_UNIT    optional, default postfix
#   EXTRA_REDACT    optional, more values to keep out of the results
set -eu

: "${S3_HOST:?set S3_HOST to the test subdomain}"
: "${OWNER_DOMAINS:?set OWNER_DOMAINS to the owner domains}"
WINDOW_MINUTES=${WINDOW_MINUTES:-30}
POSTFIX_UNIT=${POSTFIX_UNIT:-postfix}

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root: the script stops and restarts $POSTFIX_UNIT and binds port 25" >&2
  exit 2
fi

HERE=$(cd "$(dirname "$0")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
RESULTS=$SPIKE/results/live-inbound.jsonl
IMAGE=tabellarius-s3-tls:live
CONTAINER=tabellarius-s3-tls-inbound

# Loaded before the stop, so the window starts with everything ready.
if [ -f "$HERE/s3-tls-live.tar" ]; then
  docker load -i "$HERE/s3-tls-live.tar"
fi
docker image inspect "$IMAGE" > /dev/null 2>&1 || {
  echo "no $IMAGE image: run live/pack.sh on the PC and copy live/s3-tls-live.tar here" >&2
  exit 2
}
docker rm -f "$CONTAINER" > /dev/null 2>&1 || true

POSTFIX_STOPPED=no
RAW=$(mktemp)
REDACTED=$(mktemp)
REDACT_TABLE=

restore() {
  status=$?
  # Every step below must run even if an earlier one fails.
  set +e
  trap - EXIT INT TERM HUP
  docker stop --time 5 "$CONTAINER" > /dev/null 2>&1
  if [ "$POSTFIX_STOPPED" = yes ]; then
    systemctl start "$POSTFIX_UNIT"
    if systemctl is-active --quiet "$POSTFIX_UNIT"; then
      echo "$POSTFIX_UNIT is running again"
    else
      echo "FAIL: $POSTFIX_UNIT did not restart: run 'systemctl start $POSTFIX_UNIT' now" >&2
      status=1
    fi
  fi
  if docker container inspect "$CONTAINER" > /dev/null 2>&1; then
    docker logs "$CONTAINER" 2> /dev/null | grep '^{' |
      sed 's/^{/{"cell":"live-inbound",/' > "$RAW"
    docker rm "$CONTAINER" > /dev/null 2>&1
    redact < "$RAW" > "$REDACTED"
    if [ ! -s "$REDACTED" ]; then
      echo "FAIL: no session recorded; $RESULTS left as it was" >&2
      status=1
    elif check_redacted "$REDACTED"; then
      mkdir -p "$(dirname "$RESULTS")"
      cp "$REDACTED" "$RESULTS"
      echo "written: $RESULTS ($(wc -l < "$RESULTS") sessions)"
    else
      status=1
    fi
  fi
  rm -f "$RAW" "$REDACTED" "$REDACT_TABLE"
  exit "$status"
}
trap restore EXIT
trap 'exit 130' INT TERM HUP

# shellcheck source-path=SCRIPTDIR source=redact.sh
. "$HERE/redact.sh"

if systemctl is-active --quiet "$POSTFIX_UNIT"; then
  POSTFIX_STOPPED=yes
  systemctl stop "$POSTFIX_UNIT"
  echo "$POSTFIX_UNIT stopped for the window"
fi
docker run --detach --name "$CONTAINER" --network host "$IMAGE" \
  sh /usr/local/bin/s3-serve "$S3_HOST" "$S3_HOST" > /dev/null

# A failed bind (port 25 still taken) stops the container at once.
sleep 3
if [ "$(docker container inspect --format '{{.State.Running}}' "$CONTAINER")" != true ]; then
  echo "FAIL: the spike server is not running:" >&2
  docker logs "$CONTAINER" >&2
  exit 1
fi

echo "listening on port 25 for $WINDOW_MINUTES minutes; send one mail from each account to any address @$S3_HOST"
echo "one line per session follows; Ctrl-C ends the window early"
timeout --foreground "$((WINDOW_MINUTES * 60))" docker logs --follow "$CONTAINER" || true
