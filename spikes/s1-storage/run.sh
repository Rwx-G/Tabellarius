#!/bin/sh
# Spike S1 (story 1.5), from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s1-storage/run.sh                 every stage from empty stores, then clean
#   sh spikes/s1-storage/run.sh kills latency   selected stages only
#   sh spikes/s1-storage/run.sh clean           remove the s1 volumes and image
#
# Stages, in the order "all" runs them (each one engine per process, in
# its own throwaway container, results in spikes/s1-storage/results/):
#   build      spike image (CI image + LazyFS, see Dockerfile), unit tests,
#              release binary, crate versions and the root deny.toml
#              license check                  build.json, unit-tests.txt
#   sentinels  sentinel scan and sealed coverage, both engines, with plain
#              controls                       sentinels.json
#   replay     NFR-15 op-log replay, same engine and across engines
#                                             replay.json
#   codesize   query-layer and encryption-layer lines of Rust
#                                             codesize.json
#   load       the 50 reference accounts per engine (resumable: a loaded
#              account is kept)               load-<engine>.json
#   idle       NFR-1 RssAnon, 50 accounts open idle-<engine>.json
#   latency    NFR-6 p99 warm and cold        latency-<engine>.json
#   import     NFR-2 peak RssAnon, 100,000 messages and 10 GB of blobs
#                                             import-<engine>.json
#   kills      NFR-11 SIGKILL loop, normal then full volume (resumable from
#              kills-<engine>.jsonl; KILLS_RESET=1 starts over)
#                                             kills-<engine>.json
#   recovery   recovery time on the 50,000-message account (5 GB of mail)
#                                             recovery-<engine>.json
#   powerloss  NFR-12 through LazyFS, privileged container
#                                             powerloss-<engine>.json
#
# Knobs (environment): ACCOUNTS=50 LOAD_THREADS=8 BUSY_SECONDS=120
# IDLE_SECONDS=600 WARM=1000 COLD=100 IMPORT_MESSAGES=100000 IMPORT_BATCH=200
# KILLS=800 FULL_KILLS=200 RECOVERY_RUNS=20 POWER_RUNS=100 KEEP=1 (keep the
# volumes after "all").
#
# Docker resources: image s1-storage:local, volumes s1-data (stores) and
# s1-target (cargo target), the shared tabellarius-cargo-registry cache;
# every container is --rm. A stage that misses a target or fails a check
# still exits 0 (the result is evidence for VERDICT.md); the script fails
# only when a build, a unit test or a stage itself cannot run.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
HERE_MOUNT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
ROOT_MOUNT=$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))
export MSYS_NO_PATHCONV=1

IMAGE=s1-storage:local
ENGINES="sqlite redb-tantivy"
ACCOUNTS=${ACCOUNTS:-50}
LOAD_THREADS=${LOAD_THREADS:-8}
BUSY_SECONDS=${BUSY_SECONDS:-120}
IDLE_SECONDS=${IDLE_SECONDS:-600}
WARM=${WARM:-1000}
COLD=${COLD:-100}
IMPORT_MESSAGES=${IMPORT_MESSAGES:-100000}
IMPORT_BATCH=${IMPORT_BATCH:-200}
KILLS=${KILLS:-800}
FULL_KILLS=${FULL_KILLS:-200}
RECOVERY_RUNS=${RECOVERY_RUNS:-20}
POWER_RUNS=${POWER_RUNS:-100}
BIN=/target/release/s1-storage

mkdir -p "$HERE/results"

# run <name> [docker options...] -- <command>
run() {
  name=$1
  shift
  options=""
  while [ "$1" != "--" ]; do
    options="$options $1"
    shift
  done
  shift
  # shellcheck disable=SC2086
  docker run --rm --name "s1-$name" --platform linux/amd64 $options \
    -v "$HERE_MOUNT:/spike:ro" \
    -v "$HERE_MOUNT/results:/results" \
    -v s1-target:/target \
    -v s1-data:/data \
    -w /spike "$IMAGE" sh -euc "$*"
}

stage_build() {
  CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
  docker build --platform linux/amd64 --build-arg BUILD_IMAGE="$CI_IMAGE" \
    -t "$IMAGE" -f "$HERE_MOUNT/Dockerfile" "$HERE_MOUNT" >&2
  IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE")
  CI_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$CI_IMAGE")
  docker run --rm --name s1-build --platform linux/amd64 \
    -v "$HERE_MOUNT:/spike:ro" \
    -v "$HERE_MOUNT/results:/results" \
    -v "$ROOT_MOUNT/deny.toml:/policy/deny.toml:ro" \
    -v tabellarius-cargo-registry:/usr/local/cargo/registry \
    -v s1-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e LIBSQLITE3_FLAGS="-DSQLITE_TEMP_STORE=3" \
    -e IMAGE_ID="$IMAGE_ID" -e CI_IMAGE="$CI_IMAGE" -e CI_IMAGE_ID="$CI_IMAGE_ID" \
    -w /spike "$IMAGE" sh -euc '
      cargo test --locked --release > /results/unit-tests.txt 2>&1 || { cat /results/unit-tests.txt; exit 1; }
      cargo build --locked --release
      deny_status=0
      deny_output=$(cargo deny --manifest-path Cargo.toml --config /policy/deny.toml check licenses 2>&1) || deny_status=$?
      licenses=$(printf "%s\n" "$deny_output" | tail -n 1)
      version() { sed -n "/^name = \"$1\"$/{n;s/^version = \"\(.*\)\"$/\1/p;}" Cargo.lock; }
      lazyfs_version=$(sed -n "s/^ARG LAZYFS_VERSION=//p" Dockerfile)
      license() {
        sed -n "s/^license = \"\(.*\)\"$/\1/p" /usr/local/cargo/registry/src/*/"$1-$2"/Cargo.toml | head -n 1
      }
      {
        echo "{"
        for crate in aws-lc-rs libsqlite3-sys rusqlite redb tantivy; do
          v=$(version "$crate")
          echo "  \"$crate\": {\"version\": \"$v\", \"license\": \"$(license "$crate" "$v")\"},"
        done
        echo "  \"crates_in_tree\": $(grep -c "^name = " Cargo.lock),"
        echo "  \"root_deny_toml_license_check\": \"$licenses\","
        echo "  \"root_deny_toml_license_check_exit_status\": $deny_status,"
        echo "  \"sqlite_version\": \"$(sed -n "s/^#define SQLITE_VERSION *\"\(.*\)\"$/\1/p" /usr/local/cargo/registry/src/*/"libsqlite3-sys-$(version libsqlite3-sys)"/sqlite3/sqlite3.c | head -n 1)\","
        echo "  \"lazyfs\": \"$lazyfs_version, built from the release tarball, see Dockerfile\""
        echo "}"
      } > /results/build.json
      if [ "$deny_status" -ne 0 ]; then
        printf "%s\n" "$deny_output" >&2
        exit 1
      fi
      {
        echo "{"
        echo "  \"ci_image\": \"$CI_IMAGE\","
        echo "  \"ci_image_id\": \"$CI_IMAGE_ID\","
        echo "  \"spike_image_id\": \"$IMAGE_ID\","
        echo "  \"rustc\": \"$(rustc --version)\","
        echo "  \"cpus\": $(nproc),"
        echo "  \"memory_kib\": $(sed -n "s/^MemTotal: *\([0-9]*\) kB$/\1/p" /proc/meminfo),"
        echo "  \"cpu\": \"$(sed -n "s/^model name[[:space:]]*: //p" /proc/cpuinfo | head -n 1)\","
        echo "  \"kernel\": \"$(uname -r)\","
        echo "  \"data_volume\": \"named volume s1-data (ext4 of the Docker data disk)\""
        echo "}"
      } > /results/environment.json
    '
}

stage_sentinels() {
  run sentinels -- "$BIN sentinels work=/data/work/sentinels out=/results/sentinels.json"
}

stage_replay() {
  run replay -- "$BIN replay work=/data/work/replay out=/results/replay.json"
}

stage_codesize() {
  run codesize -- "$BIN codesize src=/spike/src out=/results/codesize.json"
}

stage_load() {
  for engine in $ENGINES; do
    run "load-$engine" -- "$BIN load engine=$engine data=/data accounts=$ACCOUNTS threads=$LOAD_THREADS out=/results/load-$engine.json"
  done
}

stage_idle() {
  for engine in $ENGINES; do
    run "idle-$engine" -- "$BIN idle engine=$engine data=/data accounts=$ACCOUNTS busy=$BUSY_SECONDS idle=$IDLE_SECONDS out=/results/idle-$engine.json"
  done
}

stage_latency() {
  for engine in $ENGINES; do
    run "latency-$engine" -- "$BIN latency engine=$engine data=/data work=/data/work warm=$WARM cold=$COLD out=/results/latency-$engine.json"
  done
}

stage_import() {
  for engine in $ENGINES; do
    # One core, as the importer is specified (NFR-3).
    run "import-$engine" --cpus 1 -- "$BIN import engine=$engine work=/data/work messages=$IMPORT_MESSAGES batch=$IMPORT_BATCH out=/results/import-$engine.json"
  done
}

stage_kills() {
  for engine in $ENGINES; do
    if [ "${KILLS_RESET:-0}" = 1 ]; then
      : > "$HERE/results/kills-$engine.jsonl"
    fi
    # The full-volume runs use a small tmpfs, filled before each kill.
    run "kills-$engine" --tmpfs /full:size=768m -- "$BIN kills engine=$engine work=/data/work full=/full kills=$KILLS full_kills=$FULL_KILLS log=/results/kills-$engine.jsonl out=/results/kills-$engine.json"
  done
}

stage_recovery() {
  for engine in $ENGINES; do
    run "recovery-$engine" -- "$BIN recovery engine=$engine data=/data work=/data/work runs=$RECOVERY_RUNS out=/results/recovery-$engine.json"
  done
}

stage_powerloss() {
  for engine in $ENGINES; do
    run "powerloss-$engine" --privileged --device /dev/fuse -- "$BIN powerloss engine=$engine lazyfs=/usr/local/bin/lazyfs root=/data/lazy-root mount=/lazy scratch=/tmp/lazyfs runs=$POWER_RUNS out=/results/powerloss-$engine.json"
  done
}

clean() {
  docker volume rm -f s1-data s1-target >/dev/null
  docker image rm -f "$IMAGE" >/dev/null 2>&1 || true
}

# A full run starts from empty stores and, once the build succeeded, from
# empty results, so every file comes from it and a failed build leaves the
# previous evidence in place.
wipe_results() {
  find "$HERE/results" -mindepth 1 \
    ! -name build.json ! -name unit-tests.txt ! -name environment.json -delete
}

ALL="build sentinels replay codesize load idle latency import kills recovery powerloss"
if [ $# -eq 0 ]; then
  docker volume rm -f s1-data >/dev/null
  set -- $ALL
  finish=clean
  fresh=1
else
  finish=""
  fresh=0
fi

for stage in "$@"; do
  case "$stage" in
    clean) clean ;;
    build|sentinels|replay|codesize|load|idle|latency|import|kills|recovery|powerloss)
      echo "== $stage" >&2
      "stage_$stage"
      if [ "$stage" = build ] && [ "$fresh" = 1 ]; then
        wipe_results
      fi
      ;;
    *)
      echo "unknown stage: $stage (stages: $ALL clean)" >&2
      exit 2
      ;;
  esac
done

if [ -n "$finish" ] && [ "${KEEP:-0}" != 1 ]; then
  clean
fi
