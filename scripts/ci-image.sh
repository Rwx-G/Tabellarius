#!/bin/sh
# Builds the CI image from docker/ci.Dockerfile and prints its tag, the
# one line on standard output; build progress goes to standard error.
# Used by scripts/check.sh and tests/e2e/run.sh, so both run the same
# image. Docker's layer cache makes a rebuild with no change immediate.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
DOCKER_DIR=$(cd "$HERE/docker" && (pwd -W 2>/dev/null || pwd))
TAG=tabellarius-ci:local

docker build --platform linux/amd64 -t "$TAG" -f "$DOCKER_DIR/ci.Dockerfile" "$DOCKER_DIR" >&2
echo "$TAG"
