#!/bin/bash
# Smoke test of the e2e harness, run in the runner container: the ACME
# directory answers, the peer MTA answers EHLO, and the resolver tells the
# three DNSSEC states apart. Each check retries until its deadline, since
# services finish starting after their containers do.
set -euo pipefail

DEADLINE_SECONDS=60

retry() {
  local what=$1
  shift
  local deadline=$((SECONDS + DEADLINE_SECONDS))
  until "$@"; do
    if ((SECONDS >= deadline)); then
      echo "FAIL: $what" >&2
      return 1
    fi
    sleep 1
  done
  echo "ok: $what"
}

# Pebble serves its directory over TLS with a certificate from its own test
# CA, which only exists inside the pebble image; -k is limited to this
# liveness check.
pebble_directory_answers() {
  curl -fsSk --max-time 5 https://pebble:14000/dir | grep -q '"newAccount"'
}

# Opening /dev/tcp has no timeout of its own and can block past the retry
# deadline, so the whole dialogue runs in a child shell under timeout.
peer_mta_answers_ehlo() {
  timeout 15 bash -c "$(declare -f ehlo_dialogue); ehlo_dialogue"
}

ehlo_dialogue() {
  local line answered=1
  exec 3<>/dev/tcp/peer-mta/25 || return 1
  if read -r -t 5 line <&3 && [[ $line == 220* ]]; then
    printf 'EHLO runner.test\r\n' >&3
    while read -r -t 5 line <&3; do
      line=${line%$'\r'}
      if [[ $line == "250 "* ]]; then
        answered=0
        break
      fi
      [[ $line == 250-* ]] || break
    done
    printf 'QUIT\r\n' >&3
  fi
  exec 3<&-
  return "$answered"
}

# Prints secure, insecure, bogus or unknown for an A query through the
# resolver. Bogus is a SERVFAIL that checking disabled (+cd) turns into an
# answer, so a missing record or a dead resolver never passes for bogus.
dnssec_state() {
  local name=$1 answer
  answer=$(dig @resolver +dnssec +time=2 +tries=1 "$name" A) || {
    echo unknown
    return
  }
  local status flags count
  status=$(sed -n 's/.*status: \([A-Z]*\),.*/\1/p' <<<"$answer")
  flags=$(sed -n 's/^;; flags: \([a-z ]*\);.*/\1/p' <<<"$answer")
  count=$(sed -n 's/.*ANSWER: \([0-9]*\),.*/\1/p' <<<"$answer")
  if [[ $status == NOERROR && $count -gt 0 ]]; then
    if [[ " $flags " == *" ad "* ]]; then echo secure; else echo insecure; fi
  elif [[ $status == SERVFAIL ]] && dig @resolver +cd +time=2 +tries=1 "$name" A | grep -q 'status: NOERROR'; then
    echo bogus
  else
    echo unknown
  fi
}

resolves_as() {
  [[ $(dnssec_state "$1") == "$2" ]]
}

retry "pebble directory answers" pebble_directory_answers
retry "peer MTA answers EHLO" peer_mta_answers_ehlo
retry "secure.test resolves as secure" resolves_as secure.test secure
retry "www.insecure.test resolves as insecure" resolves_as www.insecure.test insecure
retry "www.bogus.test resolves as bogus" resolves_as www.bogus.test bogus
