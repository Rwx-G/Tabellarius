#!/bin/sh
# Runs spike S6 (story 1.18), from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s6-mailauth/run.sh
#
# Writes spikes/s6-mailauth/results/:
#   deny.jsonl, deny.txt  cargo deny with the root deny.toml on the spike graph
#   hickory-features.txt  the features hickory-resolver is built with, and
#                         which dependency turns each one on
#   unit-tests.txt        the spike's unit tests, run in the image build
#   auth.zone             the vector zone, generated from src/vectors.rs
#   auth-zones.conf       the authoritative server's zone list, generated too
#   vectors.jsonl         the system-resolver probe; every RFC 9989 vector in
#                         direct and bridge mode, authoritative server up then
#                         stopped; every lookup the bridge saw; the
#                         shared-cache probe
#   dns-queries.jsonl     every response the authoritative and canary servers
#                         logged (dnstap)
#   summary.json          where the lookups went, divergences, and the
#                         checks the run failed (`failures`, empty on a pass)
#   mime.jsonl            hostile MIME cases under a hard timeout
#   mime-table.md         mime.jsonl as the table VERDICT.md quotes
#   teardown.jsonl        containers, networks, volumes and images left
#
# Builds the CI image (scripts/ci-image.sh) and the spike from it. The
# vector and MIME runs have no network outside the spike's internal
# network. On every exit path the containers, the network, the volumes and
# the runner images are removed. Exits non-zero when the harness fails, a
# result is missing, or `summary.json` lists a failed check (a vector that
# errored or did not run, a lookup that bypassed the injected resolver or
# succeeded with the server stopped, a Tree Walk that differs, a failed
# shared-cache probe). Findings (a deny failure, a divergence from RFC
# 9989) are results, recorded and summarized, not harness failures.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
HERE_MOUNT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
ROOT_MOUNT=$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))
RESULTS=$HERE/results
PROJECT=s6-mailauth
export MSYS_NO_PATHCONV=1

compose() {
  docker compose -f "$HERE_MOUNT/compose.yaml" "$@"
}

all_profiles() {
  compose --profile runner --profile tools "$@"
}

# Docker objects of this project still present:
# "<containers> <networks> <volumes> <images>".
leftovers() {
  containers=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')
  networks=$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')
  volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')
  images=$(docker images -q --filter "reference=$PROJECT-*" | wc -l | tr -d ' ')
  echo "$containers $networks $volumes $images"
}

teardown() {
  status=$?
  trap - EXIT INT TERM HUP
  if [ "$status" -ne 0 ]; then
    compose logs --no-color --tail 40 >&2 || true
  fi
  all_profiles down --rmi local --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || true
  set -- $(leftovers)
  printf '{"kind":"teardown","containers_left":%s,"networks_left":%s,"volumes_left":%s,"images_left":%s}\n' \
    "$1" "$2" "$3" "$4" > "$RESULTS/teardown.jsonl"
  if [ "$1" != 0 ] || [ "$2" != 0 ] || [ "$3" != 0 ] || [ "$4" != 0 ]; then
    echo "FAIL: $1 container(s), $2 network(s), $3 volume(s), $4 image(s) left behind" >&2
    status=1
  fi
  exit "$status"
}

mkdir -p "$RESULTS"
for file in deny.jsonl deny.txt hickory-features.txt unit-tests.txt auth.zone auth-zones.conf \
  vectors.jsonl dns-queries.jsonl summary.json mime.jsonl mime-table.md teardown.jsonl; do
  : > "$RESULTS/$file"
done

S6_BUILD_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
export S6_BUILD_IMAGE

# --- dependency policy -------------------------------------------------------

echo "step cargo deny"
set +e
docker run --rm --platform linux/amd64 \
  -v "$ROOT_MOUNT:/work:ro" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -v tabellarius-advisory-db:/usr/local/cargo/advisory-dbs \
  -w /work/spikes/s6-mailauth "$S6_BUILD_IMAGE" \
  cargo deny --locked --config /work/deny.toml check > "$RESULTS/deny.txt" 2>&1
deny_exit=$?
set -e
deny_summary=$(grep -E '^(advisories|bans|licenses|sources) ' "$RESULTS/deny.txt" | tail -n 1 || true)
banned=$(sed -n "s/.*crate '\([^']*\)' is explicitly banned.*/\"\1\"/p" "$RESULTS/deny.txt" | sort -u | paste -sd, -)
# Cargo.lock can list a crate nothing builds (an optional dependency named
# only by a weak `dep?/feature`), so the counts come from both the lock and
# the Linux x86_64 graph cargo actually resolves, every edge kind included.
graph=$(docker run --rm --platform linux/amd64 \
  -v "$ROOT_MOUNT:/work:ro" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -w /work/spikes/s6-mailauth "$S6_BUILD_IMAGE" \
  cargo tree --locked --offline -e all --target x86_64-unknown-linux-gnu --prefix none)
docker run --rm --platform linux/amd64 \
  -v "$ROOT_MOUNT:/work:ro" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -w /work/spikes/s6-mailauth "$S6_BUILD_IMAGE" \
  cargo tree --locked --offline -e features -i hickory-resolver --target x86_64-unknown-linux-gnu \
  > "$RESULTS/hickory-features.txt"
lock_count() {
  grep -c "^name = \"$1\"$" "$HERE/Cargo.lock" || true
}
graph_count() {
  printf '%s\n' "$graph" | grep "^$1 v" | cut -d' ' -f2 | sort -u | wc -l | tr -d ' '
}
printf '{"kind":"deny","exit":%s,"summary":"%s","banned":[%s],"graph_versions":{"ring":%s,"openssl":%s,"openssl-sys":%s,"aws-lc-sys":%s,"chacha20":%s},"lock_versions":{"ring":%s,"openssl":%s,"openssl-sys":%s,"aws-lc-sys":%s,"chacha20":%s}}\n' \
  "$deny_exit" "$deny_summary" "$banned" \
  "$(graph_count ring)" "$(graph_count openssl)" "$(graph_count openssl-sys)" "$(graph_count aws-lc-sys)" "$(graph_count chacha20)" \
  "$(lock_count ring)" "$(lock_count openssl)" "$(lock_count openssl-sys)" "$(lock_count aws-lc-sys)" "$(lock_count chacha20)" \
  > "$RESULTS/deny.jsonl"
cat "$RESULTS/deny.jsonl"

# --- vectors and resolver injection ------------------------------------------

trap teardown EXIT
trap 'exit 130' INT TERM HUP

echo "step build"
all_profiles build
# A run killed before its trap ran leaves its project behind.
all_profiles down --volumes --remove-orphans --timeout 5

run() {
  service=$1
  shift
  compose run --rm --no-deps -T "$service" "$@"
}

echo "step unit tests and zone"
run runner-direct sh -euc '
  cp /usr/local/share/s6-mailauth/unit-tests.txt /results/unit-tests.txt
  s6-mailauth zone > /zones/test.zone
  s6-mailauth knot-zones > /zones/zones.conf
  cp /zones/test.zone /results/auth.zone
  cp /zones/zones.conf /results/auth-zones.conf'
compose up --detach --wait --wait-timeout 120 auth canary

echo "step probe the system resolver"
run runner-bridge s6-mailauth probe-system /results/vectors.jsonl

for mode in bridge direct; do
  echo "step vectors $mode, authoritative server up"
  run "runner-$mode" s6-mailauth vectors "$mode" up /results/vectors.jsonl
done

echo "step shared cache"
run runner-owner s6-mailauth shared-cache /results/vectors.jsonl

# Stopping Knot also writes its capture out.
compose stop auth
for mode in bridge direct; do
  echo "step vectors $mode, authoritative server stopped"
  run "runner-$mode" s6-mailauth vectors "$mode" down /results/vectors.jsonl
done
compose stop canary

echo "step query logs"
compose run --rm --no-deps -T tapdump 'kdig -G /taps/auth.tap > /taps/auth.txt; kdig -G /taps/canary.tap > /taps/canary.txt'
run runner-bridge s6-mailauth check /taps /results

# --- hostile MIME ------------------------------------------------------------

echo "step mime"
run mime s6-mailauth mime /results/mime.jsonl
run mime s6-mailauth mime-table /results/mime.jsonl /results/mime-table.md

# --- evidence ----------------------------------------------------------------

missing=0
for file in deny.jsonl hickory-features.txt unit-tests.txt auth.zone auth-zones.conf \
  vectors.jsonl dns-queries.jsonl summary.json mime.jsonl mime-table.md; do
  if [ ! -s "$RESULTS/$file" ]; then
    echo "FAIL: results/$file is empty" >&2
    missing=1
  fi
done
for want in '"phase":"up"' '"phase":"down"'; do
  for mode in direct bridge; do
    if ! grep '"kind":"vector"' "$RESULTS/vectors.jsonl" | grep -F "\"mode\":\"$mode\"" | grep -qF "$want"; then
      echo "FAIL: no $mode vector run with $want" >&2
      missing=1
    fi
  done
done
if ! grep -q '"failures":\[\]' "$RESULTS/summary.json"; then
  echo "FAIL: summary.json lists failed checks" >&2
  missing=1
fi
if ! grep -q '^test result: ok' "$RESULTS/unit-tests.txt"; then
  echo "FAIL: unit-tests.txt holds no passing test result" >&2
  missing=1
fi
for kind in probe shared_cache; do
  if ! grep -qF "\"kind\":\"$kind\"" "$RESULTS/vectors.jsonl"; then
    echo "FAIL: no $kind line in vectors.jsonl" >&2
    missing=1
  fi
done
echo "evidence: $RESULTS"
exit "$missing"
