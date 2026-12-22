#!/bin/sh
# Spike S3 build cell, from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s3-tls/build.sh
#
# Builds, each from an empty target directory with --locked:
#   baseline    the workspace's tabellarius binary (no TLS) in the CI image
#   spike-ci    the spike (rustls + aws-lc-rs) in the CI image
#   spike-rust  the spike in the official rust:1.100.1-bookworm image
# and writes spikes/s3-tls/results/build.json: wall-clock build seconds,
# binary and stripped sizes, and each spike's size delta over the
# baseline. Crates are fetched before the clock starts, so the time is
# compilation only. A failed build is recorded and the script exits 1.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ROOT_MOUNT=$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))
RESULTS=$HERE/results/build.json
export MSYS_NO_PATHCONV=1

RUST_IMAGE=rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
# The tag is local and reused; the ID names the exact image built.
CI_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$CI_IMAGE")

# Prints "seconds bytes stripped_bytes" for package $3 of manifest $2 built
# in image $1, build output on standard error.
measure() {
  docker run --rm --platform linux/amd64 \
    -v "$ROOT_MOUNT:/work:ro" \
    -v tabellarius-cargo-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/tmp/target \
    -w /work "$1" sh -euc '
      cargo fetch --locked --manifest-path "$1" >&2
      start=$(date +%s)
      cargo build --release --locked --offline --manifest-path "$1" -p "$2" >&2
      end=$(date +%s)
      binary=/tmp/target/release/$2
      strip -o /tmp/stripped "$binary"
      echo "$((end - start)) $(stat -c %s "$binary") $(stat -c %s /tmp/stripped)"
    ' sh "$2" "$3"
}

# Prints the opening of the JSON member of one build ($1 name, $2 image,
# $3 manifest, $4 package); the caller closes it. Run in a command
# substitution, so the caller reads failure from `"ok": false`.
build() {
  echo "build $1" >&2
  if measured=$(measure "$2" "$3" "$4"); then
    seconds=${measured%% *}
    sizes=${measured#* }
    LAST_BYTES=${sizes%% *}
    LAST_STRIPPED=${sizes#* }
    printf '"%s": {"image": "%s", "manifest": "%s", "ok": true, "seconds": %s, "bytes": %s, "stripped_bytes": %s' \
      "$1" "$2" "$3" "$seconds" "$LAST_BYTES" "$LAST_STRIPPED"
  else
    printf '"%s": {"image": "%s", "manifest": "%s", "ok": false' "$1" "$2" "$3"
    LAST_BYTES=
  fi
}

# Closes a spike's object with its delta over the baseline.
delta() {
  if [ -n "$LAST_BYTES" ] && [ -n "$BASE_BYTES" ]; then
    printf ', "delta_bytes": %s, "delta_stripped_bytes": %s}' \
      "$((LAST_BYTES - BASE_BYTES))" "$((LAST_STRIPPED - BASE_STRIPPED))"
  else
    printf '}'
  fi
}

FAILED=0
baseline=$(build baseline "$CI_IMAGE" Cargo.toml tabellarius; printf '}')
BASE_BYTES=$(printf '%s' "$baseline" | sed -n 's/.*"bytes": \([0-9]*\).*/\1/p')
BASE_STRIPPED=$(printf '%s' "$baseline" | sed -n 's/.*"stripped_bytes": \([0-9]*\).*/\1/p')
case $baseline in *'"ok": false'*) FAILED=1 ;; esac

spike_ci=$(build spike-ci "$CI_IMAGE" spikes/s3-tls/Cargo.toml s3-tls; delta)
case $spike_ci in *'"ok": false'*) FAILED=1 ;; esac
spike_rust=$(build spike-rust "$RUST_IMAGE" spikes/s3-tls/Cargo.toml s3-tls; delta)
case $spike_rust in *'"ok": false'*) FAILED=1 ;; esac

rustc=$(docker run --rm --platform linux/amd64 "$CI_IMAGE" rustc --version)
cpus=$(docker run --rm --platform linux/amd64 "$CI_IMAGE" nproc)
lock_version() {
  sed -n "/^name = \"$1\"$/{n;s/^version = \"\(.*\)\"$/\1/p;}" "$HERE/Cargo.lock"
}

mkdir -p "$(dirname "$RESULTS")"
cat > "$RESULTS" <<EOF
{
  "ci_image_id": "$CI_IMAGE_ID",
  "rustc": "$rustc",
  "cpus": $cpus,
  "rustls": "$(lock_version rustls)",
  "aws_lc_rs": "$(lock_version aws-lc-rs)",
  "aws_lc_sys": "$(lock_version aws-lc-sys)",
  $baseline,
  $spike_ci,
  $spike_rust
}
EOF
cat "$RESULTS"

if [ "$FAILED" -ne 0 ]; then
  echo "FAIL: a build failed, see $RESULTS" >&2
  exit 1
fi
