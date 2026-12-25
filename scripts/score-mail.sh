#!/bin/sh
# Measures the content layer of the spam filter on your own mail: what share of
# your spam and of your honest mail it files in Junk, and for which signs.
#
#   sh scripts/score-mail.sh [--learn] SPAM_DIR HAM_DIR
#
# Each directory is a Maildir or a tree of files with one message each. They
# are mounted read only in a container without a network, and only shares are
# printed: never a text, a subject, an address, a domain, or the name or the
# place of a file, not in an error either. A file that cannot be judged is
# counted, by why. Keep the mail outside of the repository.
#
# With --learn, the statistics learn from the older two thirds of the mail, by the
# dates of the messages, and judge the rest: with a few examples and with many,
# and with words taken together within two distances.
#
# No reputation service is asked, who sent a message is not checked and, without
# --learn, no word is learned, so the scores of spam are lower than those of a server.
#
# The first run builds the program in the CI image, with the network and
# without the mail. TABELLARIUS_TARGET_VOLUME names the volume of the build
# output, as for scripts/check.sh.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
export MSYS_NO_PATHCONV=1

LEARN=
if [ "${1:-}" = --learn ]; then
  LEARN=--learn
  shift
fi
if [ $# -ne 2 ]; then
  echo "usage: sh scripts/score-mail.sh [--learn] SPAM_DIR HAM_DIR" >&2
  exit 2
fi

# The place of the directory $1 as Docker takes it; $2 says which one it is.
place_of() {
  if ! (cd "$1" 2>/dev/null && (pwd -W 2>/dev/null || pwd)); then
    echo "the $2 directory cannot be opened" >&2
    exit 1
  fi
}
SPAM=$(place_of "$1" first)
HAM=$(place_of "$2" second)

IMAGE=$(sh "$HERE/scripts/ci-image.sh")
TARGET=${TABELLARIUS_TARGET_VOLUME:-tabellarius-target}

docker run --rm --init --platform linux/amd64 \
  -v "$ROOT:/work" -v "$TARGET:/target" \
  -v tabellarius-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -w /work "$IMAGE" \
  cargo build -p tabellarius-spam --release --example score_mail --locked >&2

# A field of --mount in quotes may have a comma in it, as a folder may.
quoted() {
  printf '%s' "$1" | sed 's/"/""/g'
}
SPAM=$(quoted "$SPAM")
HAM=$(quoted "$HAM")

# The mail is mounted no longer than somebody waits for the shares: whatever ends
# this script ends the container, which Docker would let go on. It may not be
# there yet when the signal comes.
NAME=tabellarius-score-mail-$$
stop() {
  trap '' HUP INT TERM
  tries=0
  while kill -0 "$RUNNING" 2>/dev/null && [ "$tries" -lt 60 ]; do
    docker kill "$NAME" >/dev/null 2>&1 || true
    tries=$((tries + 1))
    sleep 0.5
  done
  if kill -0 "$RUNNING" 2>/dev/null; then
    echo "the container $NAME may still run: end it with docker kill" >&2
  else
    echo "stopped: the mail is no longer mounted" >&2
  fi
  exit 130
}
RUNNING=
trap '[ -z "$RUNNING" ] || stop; exit 130' HUP INT TERM

# What Docker says of a mount that fails has its path in it.
docker run --rm --init --name "$NAME" --platform linux/amd64 --network none --read-only \
  --log-driver none --cap-drop ALL --security-opt no-new-privileges \
  --cap-add DAC_READ_SEARCH \
  --mount "type=bind,\"source=$SPAM\",target=/mail/spam,readonly" \
  --mount "type=bind,\"source=$HAM\",target=/mail/ham,readonly" \
  -v "$TARGET:/target:ro" "$IMAGE" \
  /target/release/examples/score_mail $LEARN /mail/spam /mail/ham 2>/dev/null &
RUNNING=$!
if ! wait "$RUNNING"; then
  echo "the mail could not be measured: a directory has no message that can be read, or Docker cannot mount it" >&2
  exit 1
fi
