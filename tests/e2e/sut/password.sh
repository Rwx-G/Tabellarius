#!/bin/sh
# Run in a container of the server under test: an account is created, its
# holder sets a password with the Activation link, an Administrator has it
# reset, and the holder sets another, across a stop of the server. Neither the
# files of the data directory nor the log then hold a password or a token. The
# databases are sealed: a test of the binary searches what they say.
set -eu

. /sut/serve.sh
. /sut/client.sh
answers

FIRST=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')
SECOND=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')

# The link the text $1 shows, which has one.
link_of() {
  printf '%s\n' "$1" | grep '^https://.*#' || fail "no Activation link was shown"
}

# Sets the password $2 with the link $1.
activate() {
  printf '%s\n%s\n' "$1" "$2" | tabellarius account activate
}

admin domain add example.com > /dev/null
CREATED=$(link_of "$(admin account create user01@example.com)")
admin account show user01@example.com | grep -q '^link  *one is pending' \
  || fail "the pending link is not shown"
activate "$CREATED" "$FIRST" || fail "the first password was not set"
if activate "$CREATED" "$SECOND" 2> /dev/null; then fail "a link worked twice"; fi
RESET=$(link_of "$(admin account reset-password user01@example.com --revoke-password)")
stop_server

start_server
answers
activate "$RESET" "$SECOND" || fail "the second password was not set"
if admin account show user01@example.com | grep -q '^link'; then
  fail "a used link is still pending"
fi
admin audit verify || fail "the audit log does not verify"
stop_server
echo "ok: a password is set and reset with Activation links, across a stop"

# What is searched for, one to a line; the pipe keeps it out of the files
# searched.
secrets() {
  printf '%s\n' "$FIRST" "$SECOND" "${CREATED#*#}" "${RESET#*#}"
}

secrets | grep -q -a -F -f - "$SITE/tabellarius.toml" && fail "the search finds anything"
secrets | (cat; echo mail.example.com) | grep -q -a -F -f - "$SITE/tabellarius.toml" \
  || fail "the search finds nothing"
FOUND=$(secrets | grep -r -l -a -F -f - "$SITE/data" "$SITE/log" || true)
[ -z "$FOUND" ] || fail "a password or a token is in $FOUND"
echo "ok: no password nor token is in the clear in the data directory or in the log"
