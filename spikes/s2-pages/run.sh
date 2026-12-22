#!/bin/sh
# Spike S2 (story 1.4), from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s2-pages/run.sh
#
# Builds the spike image (the CI image of scripts/ci-image.sh plus the
# SQLite3MC library, see Dockerfile), then in one container, with --locked:
#   1. the Rust VFS build (--features bundled): unit tests, the matrix
#      suite, the measurements, the server.keys damage sweep
#   2. the SQLite3MC build (--features mc): unit tests, the matrix suite,
#      the measurements
# The suite runs the release profile (debug assertions on), the
# measurements the measure profile (debug assertions off), see Cargo.toml.
# results/ is emptied first, so every file in it comes from this run.
# Databases live in an anonymous volume (a real disk, so cold reads mean
# something), removed with the container. Results go to
# spikes/s2-pages/results/:
#   <build>-build.json   SQLite version and compile options
#   <build>-suite.json   the matrix, one object per case with `pass`
#   <build>-bench.json   per-page cipher cost and query latency
#   keys.json            the server.keys damage sweep
#   unit-tests-<build>.txt
#   environment.json     CI image, spike image ID, rustc, CPU, kernel
# A failing matrix row is evidence, not a script failure: the script exits
# non-zero only when a build, a unit test or the harness itself fails.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
HERE_MOUNT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
export MSYS_NO_PATHCONV=1

CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
IMAGE=tabellarius-s2-pages:local
docker build --platform linux/amd64 --build-arg BUILD_IMAGE="$CI_IMAGE" \
  -t "$IMAGE" -f "$HERE_MOUNT/Dockerfile" "$HERE_MOUNT" >&2

# The tags are local and reused; the IDs name the exact images built.
IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE")
CI_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$CI_IMAGE")

mkdir -p "$HERE/results"
docker run --rm --platform linux/amd64 \
  -v "$HERE_MOUNT:/spike:ro" \
  -v "$HERE_MOUNT/results:/results" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -v tabellarius-target:/target \
  -v /work \
  -e SQLITE_TMPDIR=/sqlite-tmp \
  -e CRASHES="${CRASHES:-100}" \
  -e MESSAGES="${MESSAGES:-20000}" \
  -e IMAGE_ID="$IMAGE_ID" \
  -e CI_IMAGE="$CI_IMAGE" \
  -e CI_IMAGE_ID="$CI_IMAGE_ID" \
  -w /spike "$IMAGE" sh -euc '
    find /results -mindepth 1 -delete
    mkdir -p /sqlite-tmp
    build() {
      variant=$1
      shift
      log=/results/unit-tests-$variant.txt
      env "$@" cargo test --locked --release --features "$feature" > "$log" 2>&1 || { cat "$log"; exit 1; }
      env "$@" cargo build --locked --release --features "$feature"
      env "$@" cargo build --locked --profile measure --features "$feature"
    }

    feature=bundled
    build rust-vfs CARGO_TARGET_DIR=/target/spike-s2-bundled \
      LIBSQLITE3_FLAGS="-DSQLITE_TEMP_STORE=3 -DSQLITE_ENABLE_DBPAGE_VTAB"
    feature=mc
    build mc CARGO_TARGET_DIR=/target/spike-s2-mc \
      SQLITE3_LIB_DIR="$SQLITE3MC_LIB_DIR" SQLITE3_INCLUDE_DIR="$SQLITE3MC_INCLUDE_DIR" SQLITE3_STATIC=1

    for target in /target/spike-s2-bundled /target/spike-s2-mc; do
      "$target/release/s2-pages" info --out /results
      "$target/release/s2-pages" suite --out /results --work /work --crashes "$CRASHES"
      "$target/measure/s2-pages" bench --out /results --work /work --messages "$MESSAGES"
    done
    /target/spike-s2-bundled/release/s2-pages keys --out /results
    {
      echo "{"
      echo "  \"ci_image\": \"$CI_IMAGE\","
      echo "  \"ci_image_id\": \"$CI_IMAGE_ID\","
      echo "  \"spike_image_id\": \"$IMAGE_ID\","
      echo "  \"rustc\": \"$(rustc --version)\","
      echo "  \"cpus\": $(nproc),"
      echo "  \"cpu\": \"$(sed -n "s/^model name[[:space:]]*: //p" /proc/cpuinfo | head -n 1)\","
      echo "  \"kernel\": \"$(uname -r)\""
      echo "}"
    } > /results/environment.json
  '
