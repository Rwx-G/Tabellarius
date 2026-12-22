#!/bin/sh
# Runs spike S5 (story 1.17), from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s5-imap/run.sh
#
# Builds the CI image (scripts/ci-image.sh), the spike server from it and
# Dovecot imaptest from pinned sources, then writes spikes/s5-imap/results/:
#   unit-tests.txt          the spike's unit tests, run in the image build
#   deny.txt                cargo deny with the root deny.toml on the spike
#                           graph (a finding, never a run failure)
#   matrix.jsonl            every row of the story's matrix, driven over
#                           IMAP, with the protocol transcript it relied on
#   imaptest-provenance.txt the Dovecot and imaptest versions, the Dovecot
#                           SHA-256 and the verified imaptest commit
#   imaptest-scripted.txt   raw output of every scripted test
#   imaptest-scripted.jsonl one line per scripted test: pass, fail or skip,
#                           and for a failure its class and reason
#   imaptest-stress-*.txt   raw output of each stress run
#   imaptest-stress.jsonl   one line per stress run and error kind, with
#                           its class and reason
#   server-report.md        the server's command log summarized per client
#   summary.json            counts, and the checks the run failed
#   teardown.jsonl          containers, networks, volumes and images left
#
# Failures are classified in imaptest/classification.tsv (shared-flags
# divergence, prototype bug or crate gap, each with its reason). The run
# exits non-zero when the harness fails, a matrix row fails, the unit tests
# fail, a failure has no classification, an imaptest run stalls, is forced
# to stop or exits non-zero, or anything is left behind. imaptest
# failures themselves are results, recorded and classified.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
HERE_MOUNT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
ROOT_MOUNT=$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))
RESULTS=$HERE/results
CLASSES=$HERE/imaptest/classification.tsv
PROJECT=s5-imap
export MSYS_NO_PATHCONV=1

compose() {
  docker compose -f "$HERE_MOUNT/compose.yaml" "$@"
}

tools() {
  compose --profile tools "$@"
}

run() {
  service=$1
  shift
  compose run --rm --no-deps -T "$service" "$@"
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
  tools down --rmi local --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || true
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
for file in unit-tests.txt deny.txt matrix.jsonl imaptest-provenance.txt imaptest-scripted.txt \
  imaptest-scripted.jsonl imaptest-stress.jsonl server-report.md summary.json teardown.jsonl; do
  : > "$RESULTS/$file"
done

S5_BUILD_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
export S5_BUILD_IMAGE

echo "step cargo deny"
set +e
docker run --rm --platform linux/amd64 \
  -v "$ROOT_MOUNT:/work:ro" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -v tabellarius-advisory-db:/usr/local/cargo/advisory-dbs \
  -w /work/spikes/s5-imap "$S5_BUILD_IMAGE" \
  cargo deny --locked --config /work/deny.toml check > "$RESULTS/deny.txt" 2>&1
deny_exit=$?
set -e

trap teardown EXIT
trap 'exit 130' INT TERM HUP

echo "step build"
tools build
# A run killed before its trap ran leaves its project behind.
tools down --volumes --remove-orphans --timeout 5
compose up --detach --wait --wait-timeout 120 server

run matrix cat /usr/local/share/s5-imap/unit-tests.txt > "$RESULTS/unit-tests.txt"
run imaptest cat /usr/local/share/imaptest/provenance.txt > "$RESULTS/imaptest-provenance.txt"

# --- the story's matrix --------------------------------------------------

TARGET="--host 10.253.55.10 --port 993 --name s5-server --user matrix --password matrixpass"

echo "step matrix"
# shellcheck disable=SC2086 # TARGET is a list of arguments
run matrix s5-imap matrix rows $TARGET >> "$RESULTS/matrix.jsonl" || true

echo "step restart"
# shellcheck disable=SC2086
run matrix s5-imap matrix restart-before $TARGET --state /state/before.txt >> "$RESULTS/matrix.jsonl" || true
compose stop --timeout 10 server
compose up --detach --wait --wait-timeout 120 server
# shellcheck disable=SC2086
run matrix s5-imap matrix restart-after $TARGET --state /state/before.txt >> "$RESULTS/matrix.jsonl" || true

# --- imaptest --------------------------------------------------------------

echo "step imaptest scripted"
run imaptest sh /s5/run-in-container.sh scripted > "$RESULTS/imaptest-scripted.txt"

echo "step imaptest stress"
# One mailbox, ten clients, state tracking with checkpoints. The run ends
# 5 s after a checkpoint, never on one: imaptest 2.4.5 never finishes a
# checkpoint that starts as its stop timer fires (checkpoint.c skips the
# disconnecting clients but leaves the checkpoint open, and every client
# waits for it), so a run ending on a checkpoint stalls until imaptest's
# second timeout. VERDICT.md, "imaptest", has the evidence.
run imaptest sh /s5/run-in-container.sh stress inbox \
  user=testuser box=INBOX clients=10 secs=55 checkpoint=10 \
  > "$RESULTS/imaptest-stress-inbox.txt"
# Shared flags across mailboxes: one run copies from INBOX into Archive
# while a second run works on Archive; both track flag ownership, so a
# flag that changes through the other mailbox is reported.
run imaptest sh /s5/run-in-container.sh stress shared-inbox \
  user=shareduser box=INBOX copybox=Archive clients=5 secs=60 own_flags \
  > "$RESULTS/imaptest-stress-shared-inbox.txt" &
inbox_run=$!
run imaptest sh /s5/run-in-container.sh stress shared-archive \
  user=shareduser box=Archive clients=5 secs=60 own_flags \
  > "$RESULTS/imaptest-stress-shared-archive.txt"
wait "$inbox_run"

echo "step server report"
run matrix s5-imap report /data/commands.jsonl > "$RESULTS/server-report.md"

# --- evidence ----------------------------------------------------------------

# The class and reason of RUN/KEY in classification.tsv, tab-separated, or
# nothing. RUN is "scripted" or a stress run name; KEY matches exactly.
classify() {
  RUN=$1 KEY=$2 awk -F '\t' '
    /^#/ || NF < 4 { next }
    $1 == ENVIRON["RUN"] && $2 == ENVIRON["KEY"] { print $3 "\t" $4; exit }' "$CLASSES"
}

json_escape() {
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\t\r\n' '   '
}

scripted_tests=$(sed -n 's/^=== test //p' "$RESULTS/imaptest-scripted.txt")
for name in $scripted_tests; do
  block=$(awk -v name="$name" '
    $0 == "=== test " name { on = 1; next }
    on && /^=== exit / { exit }
    on { print }' "$RESULTS/imaptest-scripted.txt")
  groups=$(printf '%s\n' "$block" | sed -n 's/^\([0-9]*\) test groups: \([0-9]*\) failed, \([0-9]*\) skipped.*/\1 \2 \3/p' | tail -n 1)
  exit_code=$(awk -v name="$name" '
    $0 == "=== test " name { on = 1; next }
    on && /^=== exit / { print $3; exit }' "$RESULTS/imaptest-scripted.txt")
  set -- $groups
  # Failed groups first: a test with failures and skips is a failure.
  if [ $# -ne 3 ] || [ "$2" != 0 ] || [ "$exit_code" != 0 ]; then
    status=fail
  elif [ "$3" != 0 ]; then
    status=skip
  else
    status=pass
  fi
  base=$(printf '%s\n' "$block" | sed -n 's/^base protocol: \([0-9]*\/[0-9]*\).*/\1/p' | tail -n 1)
  extensions=$(printf '%s\n' "$block" | sed -n 's/^extensions: \([0-9]*\/[0-9]*\).*/\1/p' | tail -n 1)
  class=
  reason=
  if [ "$status" = fail ]; then
    found=$(classify scripted "$name")
    if [ -n "$found" ]; then
      class=$(printf '%s' "$found" | cut -f 1)
      reason=$(printf '%s' "$found" | cut -f 2 | json_escape)
    else
      echo "UNCLASSIFIED scripted test: $name" >&2
    fi
  fi
  printf '{"kind":"scripted","test":"%s","status":"%s","exit":"%s","base_failed":"%s","extensions_failed":"%s","class":"%s","reason":"%s"}\n' \
    "$name" "$status" "$exit_code" "$base" "$extensions" "$class" "$reason" >> "$RESULTS/imaptest-scripted.jsonl"
done

for file in "$RESULTS"/imaptest-stress-*.txt; do
  run_name=${file##*/imaptest-stress-}
  run_name=${run_name%.txt}
  # The kind of each error: the text between the client name and the
  # first colon, numbers made generic.
  grep '^Error: ' "$file" |
    sed -e 's/^Error: [^:]*: //' -e 's/:.*//' -e 's/[0-9][0-9]*/N/g' |
    sort | uniq -c | sort -rn |
    while read -r count kind; do
      found=$(classify "$run_name" "$kind")
      class=
      reason=
      if [ -n "$found" ]; then
        class=$(printf '%s' "$found" | cut -f 1)
        reason=$(printf '%s' "$found" | cut -f 2 | json_escape)
      else
        echo "UNCLASSIFIED stress error ($run_name): $kind" >&2
      fi
      printf '{"kind":"stress","run":"%s","count":%s,"error":"%s","class":"%s","reason":"%s"}\n' \
        "$run_name" "$count" "$(printf '%s' "$kind" | json_escape)" "$class" "$reason"
    done >> "$RESULTS/imaptest-stress.jsonl"
  totals=$(grep -E '^(Totals|Logi|  *[0-9]+  *[0-9]+ )' "$file" | tail -n 3 | json_escape)
  # A run that stalls or is forced to stop did not finish its checks,
  # whatever its error count says.
  stalls=$(grep -c 'stalled for' "$file" || true)
  forced=$(grep -c 'stopping immediately' "$file" || true)
  stress_exit=$(sed -n 's/^=== exit //p' "$file")
  printf '{"kind":"stress-run","run":"%s","errors":%s,"stall_lines":%s,"forced_stop":%s,"exit":"%s","tail":"%s"}\n' \
    "$run_name" "$(grep -c '^Error: ' "$file" || true)" "$stalls" "$forced" "$stress_exit" "$totals" \
    >> "$RESULTS/imaptest-stress.jsonl"
done

failures=
add_failure() {
  failures="$failures${failures:+,}\"$1\""
}
for row in fr54 shared-flag last-membership trash-expunge move restart; do
  if ! grep -F "\"row\":\"$row\"" "$RESULTS/matrix.jsonl" | grep -qF '"pass":true'; then
    echo "FAIL: matrix row $row" >&2
    add_failure "matrix:$row"
  fi
done
grep -q '^test result: ok' "$RESULTS/unit-tests.txt" || add_failure unit-tests
for file in "$RESULTS"/imaptest-stress-*.txt; do
  run_name=${file##*/imaptest-stress-}
  run_name=${run_name%.txt}
  if grep -q 'stalled for\|stopping immediately' "$file"; then
    echo "FAIL: imaptest stress $run_name stalled or was forced to stop" >&2
    add_failure "stress-stalled:$run_name"
  fi
  if [ "$(sed -n 's/^=== exit //p' "$file")" != 0 ]; then
    echo "FAIL: imaptest stress $run_name exit code" >&2
    add_failure "stress-exit:$run_name"
  fi
done
unclassified=$(cat "$RESULTS/imaptest-scripted.jsonl" "$RESULTS/imaptest-stress.jsonl" |
  grep -E '"status":"fail"|"kind":"stress",' | grep -c '"class":""' || true)
[ "$unclassified" -eq 0 ] || add_failure "unclassified:$unclassified"
[ -n "$scripted_tests" ] || add_failure "imaptest-scripted:empty"

count_status() {
  grep -c "\"status\":\"$1\"" "$RESULTS/imaptest-scripted.jsonl" || true
}
count_class() {
  grep -c "\"class\":\"$1\"" "$2" || true
}
# Stress errors of one class, summed over runs.
sum_class() {
  grep "\"class\":\"$1\"" "$RESULTS/imaptest-stress.jsonl" |
    sed -n 's/.*"count":\([0-9]*\).*/\1/p' | awk '{ total += $1 } END { print total + 0 }'
}
SCRIPTED=$RESULTS/imaptest-scripted.jsonl
printf '{"deny_exit":%s,"matrix_rows_passed":%s,"scripted":{"pass":%s,"fail":%s,"skip":%s,"shared_flags":%s,"prototype_bug":%s,"crate_gap":%s},"stress_errors":{"total":%s,"shared_flags":%s,"prototype_bug":%s,"crate_gap":%s},"failures":[%s]}\n' \
  "$deny_exit" "$(grep -c '"pass":true' "$RESULTS/matrix.jsonl" || true)" \
  "$(count_status pass)" "$(count_status fail)" "$(count_status skip)" \
  "$(count_class shared-flags "$SCRIPTED")" "$(count_class prototype-bug "$SCRIPTED")" "$(count_class crate-gap "$SCRIPTED")" \
  "$(grep -h '^Error: ' "$RESULTS"/imaptest-stress-*.txt | wc -l | tr -d ' ')" \
  "$(sum_class shared-flags)" "$(sum_class prototype-bug)" "$(sum_class crate-gap)" \
  "$failures" > "$RESULTS/summary.json"
cat "$RESULTS/summary.json"
echo "evidence: $RESULTS"
[ -z "$failures" ]
