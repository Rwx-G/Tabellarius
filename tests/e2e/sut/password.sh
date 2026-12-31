#!/bin/sh
# Run in a container of the server under test: an account is created, its
# holder sets a password with the Activation link, which a breached one does
# not use up, an Administrator has it reset, and the holder sets another,
# across a stop of the server. An App
# password outlives both, and another one is revoked. A Sending identity keeps
# its credential and its suspension over the stop, and holds its domain. Neither the files of the
# data directory nor the log then hold a password, a secret or a token. The
# databases are sealed: a test of the binary searches what they say.
set -eu

. /sut/serve.sh
. /sut/client.sh
answers

# 19 characters, in the list the binary embeds.
BREACHED=qwertyuiopasdfghjkl
FIRST=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')
SECOND=$(od -An -v -tx1 -N16 /dev/urandom | tr -d ' \n')

admin domain add example.com > /dev/null
CREATED=$(link_of "$(admin account create user01@example.com)")
admin account show user01@example.com | grep -q '^link  *one is pending' \
  || fail "the pending link is not shown"
if REFUSED=$(activate "$CREATED" "$BREACHED" 2>&1); then
  fail "a breached password was set"
fi
printf '%s\n' "$REFUSED" | grep -q 'a list of breached passwords' \
  || fail "a breached password is refused for another reason: $REFUSED"
activate "$CREATED" "$FIRST" || fail "the first password was not set"
if activate "$CREATED" "$SECOND" 2> /dev/null; then fail "a link worked twice"; fi
PHONE=$(app_password user01@example.com Pixel)
TABLET=$(app_password user01@example.com Tablet)
PHONE_ID=$(id_of "$PHONE")
PHONE_SECRET=$(secret_of "$PHONE")
TABLET_SECRET=$(secret_of "$TABLET")
admin sending-identity create Shop --type transactional --sender 'shop-*@example.com' \
  --source 192.0.2.0/24 > /dev/null 2>&1 || fail "no Sending identity was created"
if admin sending-identity create other --type list --sender a@example.net > /dev/null 2>&1; then
  fail "a Sending identity sends as a domain of nobody"
fi
SERVER=$(admin sending-identity credential create shop --label web01)
SPARE=$(admin sending-identity credential create shop --label web02)
SERVER_SECRET=$(secret_of "$SERVER")
SPARE_SECRET=$(secret_of "$SPARE")
admin sending-identity credential revoke shop "$(id_of "$SPARE")" > /dev/null
admin sending-identity suspend shop > /dev/null
RESET=$(admin account reset-password user01@example.com --revoke-password)
printf '%s\n' "$RESET" | grep -q 'it keeps 2 App passwords' \
  || fail "the reset does not say what is left"
RESET=$(link_of "$RESET")
admin account app-password revoke user01@example.com "$PHONE_ID" > /dev/null
stop_server

start_server
answers
activate "$RESET" "$SECOND" || fail "the second password was not set"
if admin account show user01@example.com | grep -q '^link'; then
  fail "a used link is still pending"
fi
LISTED=$(admin account app-password list user01@example.com)
printf '%s\n' "$LISTED" | grep -q 'Tablet$' || fail "an App password is gone"
if printf '%s\n' "$LISTED" | grep -q 'Pixel$'; then fail "a revoked App password is there"; fi
admin sending-identity show shop | grep -q '^state  *suspended$' \
  || fail "the Sending identity is not suspended after the stop"
LISTED=$(admin sending-identity credential list shop)
printf '%s\n' "$LISTED" | grep -q 'web01$' || fail "the credential is gone"
if printf '%s\n' "$LISTED" | grep -q 'web02$'; then fail "a revoked credential is there"; fi
if REFUSED=$(admin domain remove example.com 2>&1); then fail "a domain in use is removed"; fi
printf '%s\n' "$REFUSED" | grep -q 'the Sending identity `shop`' \
  || fail "the refusal does not name the Sending identity: $REFUSED"
admin sending-identity delete shop > /dev/null
if admin sending-identity show shop > /dev/null 2>&1; then fail "a deleted identity is there"; fi
admin audit verify || fail "the audit log does not verify"
stop_server
echo "ok: a breached password is refused without a network, and the link still works"
echo "ok: a password is set and reset with Activation links, across a stop"
echo "ok: an App password outlives the reset, and a revoked one is gone"
echo "ok: a Sending identity and its credential outlive a stop, and hold their domain"

secrets() {
  printf '%s\n' "$BREACHED" "$FIRST" "$SECOND" "${CREATED#*#}" "${RESET#*#}"
  for SECRET in "$PHONE_SECRET" "$TABLET_SECRET" "$SERVER_SECRET" "$SPARE_SECRET"; do
    printf '%s\n' "$SECRET"
    printf '%s\n' "$SECRET" | tr -d '-'
  done
}

no_secret_is_kept
echo "ok: no password, secret nor token is in the clear in the data directory or in the log"
