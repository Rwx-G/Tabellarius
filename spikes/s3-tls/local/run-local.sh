#!/bin/sh
# Runs the local matrix of spike S3 (story 1.3), from a Linux shell or Git
# Bash on Windows:
#
#   sh spikes/s3-tls/local/run-local.sh
#
# Builds the CI image (scripts/ci-image.sh), the spike from it and the
# Postfix peers, runs every cell, writes the evidence to
# spikes/s3-tls/results/local.jsonl (one JSON object per line, tagged with
# its cell), then checks every expectation of the story's matrix. On every
# exit path the containers, the network and the volumes are removed.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$SPIKE/../.." && pwd)
COMPOSE_FILE=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))/compose.yaml
RESULTS=$SPIKE/results/local.jsonl
export MSYS_NO_PATHCONV=1

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

EVIDENCE=$(mktemp)

teardown() {
  status=$?
  trap - EXIT INT TERM HUP
  if [ "$status" -ne 0 ]; then
    compose logs --no-color --tail 40 >&2 || true
  fi
  compose --profile client down --volumes --remove-orphans --timeout 5 || true
  rm -f "$EVIDENCE"
  exit "$status"
}

S3_BUILD_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
export S3_BUILD_IMAGE

trap teardown EXIT
trap 'exit 130' INT TERM HUP

compose --profile client build
# A run killed before its trap ran leaves its project behind.
compose --profile client down --volumes --remove-orphans --timeout 5
compose up --detach --wait --wait-timeout 120

# --- helpers ---------------------------------------------------------------

# The lines of standard input holding every fixed string given.
having() {
  if [ $# -eq 0 ]; then
    cat
  else
    pattern=$1
    shift
    { grep -F -- "$pattern" || true; } | having "$@"
  fi
}

# Appends the JSON lines of standard input to the evidence, tagged with $1.
tag() {
  { grep '^{' || true; } | sed "s/^{/{\"cell\":\"$1\",/" >> "$EVIDENCE"
}

# The JSON records printed so far by service $1.
records() {
  { compose logs --no-color --no-log-prefix "$1" 2>/dev/null || true; } | { grep '^{' || true; }
}

count_records() {
  records "$1" | wc -l | tr -d ' '
}

# The records of service $1 after the first $2.
since() {
  records "$1" | tail -n "+$(($2 + 1))"
}

client() {
  compose run --rm --no-deps -T client s3-tls client "$@"
}

# Waits up to $1 seconds until service $2 has at least $3 records after
# mark $4 holding every string that follows. Flushes the Postfix queue of
# $FLUSH, when set, every 15 seconds so a deferred message is retried.
wait_for() {
  limit=$1 service=$2 want=$3 mark=$4
  shift 4
  waited=0
  while [ "$(since "$service" "$mark" | having "$@" | wc -l | tr -d ' ')" -lt "$want" ]; do
    waited=$((waited + 1))
    if [ "$waited" -ge "$limit" ]; then
      echo "FAIL: $service has no record holding $* after $limit s" >&2
      return 0
    fi
    if [ -n "${FLUSH:-}" ] && [ $((waited % 15)) -eq 0 ]; then
      compose exec -T "$FLUSH" postqueue -f
    fi
    sleep 1
  done
}

# Sends one message from Postfix service $2 (HELO name $3) to test@$4 and
# records, as cell $1, what the spike server and the inbound middlebox saw.
inbound() {
  cell=$1 service=$2 helo=$3 domain=$4
  server_mark=$(count_records spike-server)
  middlebox_mark=$(count_records middlebox-in)
  printf 'Subject: spike S3 %s\r\n\r\nprobe\r\n' "$cell" |
    compose exec -T "$service" sendmail -f "probe@$helo" "test@$domain"
  FLUSH=$service wait_for 120 spike-server 1 "$server_mark" "\"peer\":\"$helo\"" '"messages":1'
  since spike-server "$server_mark" | tag "$cell"
  since middlebox-in "$middlebox_mark" | tag "$cell"
}

# --- cells -----------------------------------------------------------------

echo "cell offered-groups"
client_groups=$(compose run --rm --no-deps -T client s3-tls groups)
printf '%s\n' "$client_groups" | tag offered-groups
unit_tests=$(compose run --rm --no-deps -T client grep '^test result:' /usr/local/share/s3-tls/unit-tests.txt)
printf '{"direction":"policy","side":"unit-tests","result":"%s"}\n' "$unit_tests" | tag offered-groups

echo "cell outbound-postfix-3.7"
client --host 10.253.54.37 --peer postfix-3.7 --ehlo client.test | tag outbound-postfix-3.7

echo "cell outbound-postfix-3.10"
client --host 10.253.54.31 --peer postfix-3.10 --ehlo client.test | tag outbound-postfix-3.10

echo "cell inbound-postfix-3.7"
inbound inbound-postfix-3.7 postfix-3-7 peer37.test direct.test

echo "cell inbound-postfix-3.10"
inbound inbound-postfix-3.10 postfix-3-10 peer310.test direct.test

echo "cell outbound-postfix-3.10-pq"
client --host 10.253.54.32 --peer postfix-3.10-pq --ehlo client.test | tag outbound-postfix-3.10-pq

echo "cell inbound-postfix-3.10-pq"
inbound inbound-postfix-3.10-pq postfix-3-10-pq peer310pq.test direct.test

echo "cell outbound-hybrid-failure"
middlebox_mark=$(count_records middlebox-out)
client --host 10.253.54.20 --peer middlebox-postfix-3.10 --ehlo client.test | tag outbound-hybrid-failure
since middlebox-out "$middlebox_mark" | tag outbound-hybrid-failure

echo "cell inbound-hybrid-failure"
server_mark=$(count_records spike-server)
middlebox_mark=$(count_records middlebox-in)
client --host 10.253.54.21 --peer middlebox-spike-server --ehlo mbox-client.test | tag inbound-hybrid-failure
wait_for 30 spike-server 2 "$server_mark" '"peer":"mbox-client.test"'
since spike-server "$server_mark" | tag inbound-hybrid-failure
since middlebox-in "$middlebox_mark" | tag inbound-hybrid-failure

echo "cell inbound-hybrid-failure-postfix-3.10-pq"
inbound inbound-hybrid-failure-postfix-3.10-pq postfix-3-10-pq peer310pq.test mbox.test

echo "cell outbound-hybrid-failure-required"
middlebox_mark=$(count_records middlebox-out)
client --host 10.253.54.20 --peer middlebox-postfix-3.10 --ehlo client.test --required | tag outbound-hybrid-failure-required
since middlebox-out "$middlebox_mark" | tag outbound-hybrid-failure-required

echo "cell outbound-tls12"
client --host 10.253.54.12 --peer postfix-tls12 --ehlo client.test | tag outbound-tls12

echo "cell inbound-tls12"
inbound inbound-tls12 postfix-tls12 tls12.test direct.test

echo "cell outbound-no-starttls"
client --host 10.253.54.13 --peer postfix-notls --ehlo client.test | tag outbound-no-starttls

echo "cell outbound-no-starttls-required"
client --host 10.253.54.13 --peer postfix-notls --ehlo client.test --required | tag outbound-no-starttls-required

echo "cell outbound-old-peer"
client --host 10.253.54.11 --peer postfix-old --ehlo client.test | tag outbound-old-peer

echo "cell outbound-old-peer-required"
client --host 10.253.54.11 --peer postfix-old --ehlo client.test --required | tag outbound-old-peer-required

echo "cell inbound-old-peer"
inbound inbound-old-peer postfix-old old.test direct.test

mkdir -p "$(dirname "$RESULTS")"
cp "$EVIDENCE" "$RESULTS"

# --- expectations ----------------------------------------------------------

failures=0

# expect CELL COUNT STRING...: exactly COUNT records of CELL hold every STRING.
expect() {
  cell=$1 want=$2
  shift 2
  got=$(having "\"cell\":\"$cell\"" "$@" < "$RESULTS" | wc -l | tr -d ' ')
  if [ "$got" = "$want" ]; then
    echo "ok   $cell: $want x $*"
  else
    echo "FAIL $cell: $got, expected $want x $*" >&2
    failures=$((failures + 1))
  fi
}

# at_least CELL COUNT STRING...: at least COUNT records.
at_least() {
  cell=$1 want=$2
  shift 2
  got=$(having "\"cell\":\"$cell\"" "$@" < "$RESULTS" | wc -l | tr -d ' ')
  if [ "$got" -ge "$want" ]; then
    echo "ok   $cell: $got (>= $want) x $*"
  else
    echo "FAIL $cell: $got, expected at least $want x $*" >&2
    failures=$((failures + 1))
  fi
}

hybrid_list=$(printf '%s\n' "$client_groups" | having '"side":"client-hybrid"' |
  sed -n 's/.*\("groups":\[[^]]*\]\).*/\1/p')
expect offered-groups 1 '"side":"client-hybrid"' '"groups":["X25519MLKEM768",' '"pure_pq":false'
expect offered-groups 1 '"side":"client-classical"' '"groups":["X25519",' '"pure_pq":false'
expect offered-groups 1 '"side":"server"' "$hybrid_list" '"pure_pq":false'
expect offered-groups 1 '"side":"provider"' '"pure_pq":true' '"versions":["TLSv1_3","TLSv1_2"]'
expect offered-groups 1 '"side":"unit-tests"' '"result":"test result: ok.'

for peer in 3.7 3.10; do
  expect "outbound-postfix-$peer" 1
  expect "outbound-postfix-$peer" 1 '"attempt":"hybrid"' '"outcome":"ok"' '"version":"TLSv1_3"' '"final":true'
  at_least "inbound-postfix-$peer" 1 '"attempt":"starttls"' '"outcome":"ok"' '"version":"TLSv1_3"' '"messages":1'
done

expect outbound-hybrid-failure 1 '"attempt":"hybrid"' '"outcome":"fail"' '"final":false'
expect outbound-hybrid-failure 1 '"attempt":"classical-retry"' '"outcome":"ok"' '"group":"X25519"' '"final":true'
expect outbound-hybrid-failure 0 '"attempt":"plaintext-retry"'
expect outbound-hybrid-failure 1 '"direction":"middlebox"' '"action":"drop"'
expect outbound-hybrid-failure 1 '"direction":"middlebox"' '"action":"pass"'

expect inbound-hybrid-failure 1 '"direction":"outbound"' '"attempt":"hybrid"' '"outcome":"fail"' '"final":false'
expect inbound-hybrid-failure 1 '"direction":"outbound"' '"attempt":"classical-retry"' '"outcome":"ok"' '"final":true'
expect inbound-hybrid-failure 0 '"attempt":"plaintext-retry"'
expect inbound-hybrid-failure 1 '"direction":"inbound"' '"attempt":"starttls"' '"outcome":"fail"'
expect inbound-hybrid-failure 1 '"direction":"inbound"' '"attempt":"starttls"' '"outcome":"ok"' '"group":"X25519"'
expect inbound-hybrid-failure 1 '"direction":"middlebox"' '"action":"drop"'
expect inbound-hybrid-failure 1 '"direction":"middlebox"' '"action":"pass"'

expect outbound-postfix-3.10-pq 1
expect outbound-postfix-3.10-pq 1 '"attempt":"hybrid"' '"outcome":"ok"' '"version":"TLSv1_3"' '"group":"X25519MLKEM768"' '"handshake":"Full"' '"final":true'
at_least inbound-postfix-3.10-pq 1 '"attempt":"starttls"' '"outcome":"ok"' '"group":"X25519MLKEM768"' '"messages":1'

# Postfix has no classical retry: after the dropped ClientHello it defers,
# then falls back to plaintext once the message is older than its backoff.
at_least inbound-hybrid-failure-postfix-3.10-pq 1 '"direction":"middlebox"' '"action":"drop"'
at_least inbound-hybrid-failure-postfix-3.10-pq 1 '"direction":"inbound"' '"attempt":"starttls"' '"outcome":"fail"'
at_least inbound-hybrid-failure-postfix-3.10-pq 1 '"direction":"inbound"' '"attempt":"plaintext"' '"outcome":"ok"' '"messages":1'

expect outbound-hybrid-failure-required 2 '"direction":"outbound"'
expect outbound-hybrid-failure-required 1 '"direction":"middlebox"' '"action":"drop"'
expect outbound-hybrid-failure-required 1 '"attempt":"hybrid"' '"required":true' '"outcome":"fail"' '"final":false'
expect outbound-hybrid-failure-required 1 '"attempt":"classical-retry"' '"required":true' '"outcome":"ok"' '"final":true'
expect outbound-hybrid-failure-required 0 '"attempt":"plaintext-retry"'

# TLS 1.2 is the floor; the hybrid group exists only in TLS 1.3, so the
# first attempt itself lands on a classical group, without any retry.
expect outbound-tls12 1
expect outbound-tls12 1 '"attempt":"hybrid"' '"version":"TLSv1_2"' '"group":"X25519"' '"outcome":"ok"' '"final":true'
at_least inbound-tls12 1 '"peer":"tls12.test"' '"attempt":"starttls"' '"version":"TLSv1_2"' '"group":"X25519"' '"outcome":"ok"' '"messages":1'
expect inbound-tls12 0 '"outcome":"fail"'

expect outbound-no-starttls 1
expect outbound-no-starttls 1 '"outcome":"no-starttls"' '"final":true'
expect outbound-no-starttls-required 1
expect outbound-no-starttls-required 1 '"required":true' '"outcome":"fail"' '"detail":"no STARTTLS"' '"final":true'

expect outbound-old-peer 1 '"attempt":"hybrid"' '"outcome":"fail"' '"final":false'
expect outbound-old-peer 0 '"attempt":"classical-retry"'
expect outbound-old-peer 1 '"attempt":"plaintext-retry"' '"outcome":"ok"' '"final":true'

expect outbound-old-peer-required 1
expect outbound-old-peer-required 1 '"attempt":"hybrid"' '"required":true' '"outcome":"fail"' '"final":true'

at_least inbound-old-peer 1 '"peer":"old.test"' '"attempt":"starttls"' '"outcome":"fail"'
expect inbound-old-peer 0 '"peer":"old.test"' '"attempt":"starttls"' '"outcome":"ok"'
at_least inbound-old-peer 1 '"peer":"old.test"' '"attempt":"plaintext"' '"outcome":"ok"' '"messages":1'

for version in TLSv1_0 TLSv1_1; do
  got=$(having "\"version\":\"$version\"" < "$RESULTS" | wc -l | tr -d ' ')
  if [ "$got" = 0 ]; then
    echo "ok   every cell: $version never negotiated"
  else
    echo "FAIL every cell: $version negotiated $got times" >&2
    failures=$((failures + 1))
  fi
done

echo "evidence: $RESULTS"
if [ "$failures" -ne 0 ]; then
  echo "FAIL: $failures expectation(s) not met" >&2
  exit 1
fi
echo "ok: every local cell holds"
