#!/bin/sh
# Checks crossings.awk on a few lines: a complaint goes only when a STORE of the
# other run undoes the flag at that moment. Run by run.sh before its own runs.
set -eu

HERE=$(dirname "$0")
CASES=$(mktemp -d)
trap 'rm -rf "$CASES"' EXIT

# Fails unless the complaint `$5` about the STORE `$1` of a client, under way from
# second 10 to 20, is $2 (`kept` or `gone`) when a client of the other run says
# the STORE `$3`, from the first to the last second of `$4`.
expect() {
  printf '10.5 O: 5.1 STORE 1,2 %s\r\n20.5 I: 5.1 OK Done\r\n' "$1" > "$CASES/own"
  printf '%s O: 3.7 STORE 9 %s\r\n%s I: 3.7 OK Done\r\n' "${4% *}" "$3" "${4#* }" > "$CASES/other"
  {
    echo "Error: a@club.test[5]: STORE didn't update $5 for seq 2 (expunged=no): 5.1 OK Done"
    echo "Error: a@club.test[5]: something else"
  } > "$CASES/said"
  awk -f "$HERE/crossings.awk" kind=own "$CASES/own" kind=other "$CASES/other" \
    kind=said "$CASES/said" > "$CASES/left"
  grep -q 'something else' "$CASES/left" || { echo "crossings.awk took too much" >&2; exit 1; }
  IS=gone
  ! grep -q 'STORE' "$CASES/left" || IS=kept
  [ "$IS" = "$2" ] || { echo "crossings.awk: $IS, not $2: $*" >&2; exit 1; }
}

ADDS='+FLAGS (\Flagged $Label1 $Label5)'
expect "$ADDS" gone '-FLAGS.SILENT (\Seen $Label1)' '5 15' 'keyword $label1'
expect "$ADDS" gone '-FLAGS $Label1' '15 30' 'keyword $label1'
expect "$ADDS" gone 'FLAGS (\Seen)' '12 13' 'keyword $label1'
expect "$ADDS" gone '-FLAGS (\Flagged)' '12 13' 'flags'
expect '-FLAGS ($Label1)' gone '+FLAGS ($Label1)' '12 13' 'keyword $label1'
expect 'FLAGS (\Seen)' gone '+FLAGS ($Label1)' '12 13' 'keyword $label1'
# Before it, after it, another flag, the same change.
expect "$ADDS" kept '-FLAGS ($Label1)' '5 9' 'keyword $label1'
expect "$ADDS" kept '-FLAGS ($Label1)' '21 30' 'keyword $label1'
expect "$ADDS" kept '-FLAGS (\Flagged $Label5 $Label11)' '12 13' 'keyword $label1'
expect "$ADDS" kept '+FLAGS ($Label1)' '12 13' 'keyword $label1'
expect "$ADDS" kept 'FLAGS ($Label1)' '12 13' 'keyword $label1'
expect "$ADDS" kept '-FLAGS (\Seen $Label1)' '12 13' 'flags'
expect '-FLAGS ($Label1)' kept '-FLAGS ($Label1)' '12 13' 'keyword $label1'
