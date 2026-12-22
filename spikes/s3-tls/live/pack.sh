#!/bin/sh
# Builds the live image of spike S3 on the development PC and saves it to
# spikes/s3-tls/live/s3-tls-live.tar, so the VPS only loads it: the build
# (fat LTO, the Rust image) never runs on the owner's backup MX.
#
#   sh spikes/s3-tls/live/pack.sh
#
# The tar is a build artefact to copy to the VPS, never to commit; delete it
# once copied.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
SPIKE=$(cd "$HERE/.." && pwd)
SPIKE_CONTEXT=$(cd "$SPIKE" && (pwd -W 2>/dev/null || pwd))
TAR=$HERE/s3-tls-live.tar
export MSYS_NO_PATHCONV=1

RUST_IMAGE=rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
IMAGE=tabellarius-s3-tls:live

docker build --platform linux/amd64 --build-arg BUILD_IMAGE="$RUST_IMAGE" -t "$IMAGE" "$SPIKE_CONTEXT"
docker save -o "$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))/s3-tls-live.tar" "$IMAGE"
echo "written: $TAR ($(wc -c < "$TAR") bytes); copy it with the spike directory, then delete it"
