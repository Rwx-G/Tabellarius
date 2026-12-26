#!/bin/sh
# Measures the spam filter on your own mail: how much of your spam it finds, how
# much of your wanted mail it takes for spam, and for which signs.
#
#   sh scripts/score-mail.sh --learn SPAM WANTED
#
# Each is a file of many messages (mbox), a Maildir, or a tree of files with one
# message each. To export them:
#   Thunderbird: compact the folder, then take its file without an ending under
#     ImapMail/ or Mail/ of the profile (Help, Troubleshooting Information);
#   Dovecot: ~/Maildir/.Junk is the spam and ~/Maildir/cur the wanted mail.
#
# An account learns from the first messages of each kind by their dates, a few and
# then more, and the filter judges the later ones with every layer that needs no
# network. It prints how many are in Junk or refused, for each number of examples
# and for other settings of the statistics, and what the numbers do not say. Of more
# than 50,000 messages it takes that many by a draw.
#
# Without --learn it measures the content layer alone: no word is learned and nobody
# is asked who sent a message. --learn --window WORDS takes words together within
# another distance.
#
# The mail is mounted read only in a container without a network, which writes to its
# memory alone, and only counts and shares are printed: never a text, a subject, an
# address, a domain, or the name or the place of a file, not in an error either. A
# message that cannot be judged is counted, by why. Keep the mail outside of the
# repository.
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
  if [ "${1:-}" = --window ]; then
    case "${2:-}" in
    [1-9] | 10) LEARN="--learn --window $2" ;;
    *)
      echo "the window has 1 to 10 words" >&2
      exit 2
      ;;
    esac
    shift 2
  fi
fi
if [ $# -ne 2 ]; then
  echo "usage: sh scripts/score-mail.sh [--learn [--window WORDS]] SPAM WANTED" >&2
  exit 2
fi

# The place of the file or directory $1 as Docker takes it; $2 says which one it is.
place_of() {
  directory=$1
  file=
  if [ -f "$1" ]; then
    directory=$(dirname "$1")
    file=/$(basename "$1")
  fi
  if ! directory=$(cd "$directory" 2>/dev/null && (pwd -W 2>/dev/null || pwd)); then
    echo "the $2 folder or file cannot be opened" >&2
    exit 1
  fi
  printf '%s\n' "$directory$file"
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

# What Docker says of a mount that fails has its path in it. No more swap than memory
# is no swap: what the program holds of the mail reaches no disk.
docker run --rm --init --name "$NAME" --platform linux/amd64 --network none --read-only \
  --log-driver none --cap-drop ALL --security-opt no-new-privileges \
  --cap-add DAC_READ_SEARCH --ulimit=core=0 --pids-limit=256 \
  --memory=4g --memory-swap=4g --tmpfs=/tmp:rw,nosuid,nodev,noexec,size=1g \
  --mount "type=bind,\"source=$SPAM\",target=/mail/spam,readonly" \
  --mount "type=bind,\"source=$HAM\",target=/mail/ham,readonly" \
  -v "$TARGET:/target:ro" "$IMAGE" \
  /target/release/examples/score_mail $LEARN /mail/spam /mail/ham 2>/dev/null &
RUNNING=$!
if ! wait "$RUNNING"; then
  echo "the mail could not be measured: a folder has no message that can be read, Docker cannot mount it, or 4 GiB of memory are not enough" >&2
  exit 1
fi
