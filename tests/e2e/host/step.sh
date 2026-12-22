#!/bin/sh
# Prints the commands of a step of a document, its code block opened by
# "```sh <step>", or without a step the names of all of them. Every code block
# of the document is a step: one that is not, and could be left out unseen,
# fails.
#
#   sh step.sh <document> [step]
set -eu

awk -v wanted="${2:-}" '
  function refuse(problem) {
    print "FAIL: " FILENAME ", line " FNR ": " problem | "cat >&2"
    refused = 1
    exit 1
  }
  /^[ \t]*(```|~~~)/ {
    if (inside) {
      if ($0 != "```") refuse("a code block inside step " step)
      inside = 0
      next
    }
    if ($0 !~ /^```sh [a-z][a-z-]*$/) refuse("a code block that is no step: " $0)
    step = $2
    if (step in seen) refuse("a second step " step)
    seen[step] = 1
    inside = 1
    if (wanted == "") print step
    next
  }
  inside && step == wanted { print }
  END {
    if (refused) exit 1
    if (inside) refuse("step " step " has no end")
    if (wanted != "" && !(wanted in seen)) refuse("no step " wanted)
  }
' "$1"
