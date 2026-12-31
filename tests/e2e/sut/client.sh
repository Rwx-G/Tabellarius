# Sourced after serve.sh by the scripts whose server gets certificates: what
# they ask the server, as its Operator and as a client of its port 443.

admin() {
  tabellarius admin "$@"
}

certificates() {
  admin certificates list
}

# The link the text $1 shows, which has one.
link_of() {
  printf '%s\n' "$1" | grep '^https://.*#' || fail "no Activation link was shown"
}

# Sets the password $2 with the link $1.
activate() {
  printf '%s\n%s\n' "$1" "$2" | tabellarius account activate
}

# Creates an App password of the account $1 for IMAP, with the label $2, and
# shows the answer.
app_password() {
  admin account app-password create "$1" --label "$2" --scope imap
}

# The id and the secret in the answer $1, of an App password or of a credential.
id_of() {
  printf '%s\n' "$1" | sed -n -e '1s/^App password \([^ ]*\) of .*/\1/p' \
    -e '1s/^credential \([^ ]*\) of .*/\1/p' | grep . \
    || fail "no id was shown"
}
secret_of() {
  printf '%s\n' "$1" | sed -n 3p | grep -- - || fail "no secret was shown"
}

# Fails when the data directory or the log holds in the clear what the function
# `secrets` of the script prints, one to a line; the pipe keeps it out of the
# files searched.
no_secret_is_kept() {
  secrets | grep -q -a -F -f - "$SITE/tabellarius.toml" && fail "the search finds anything"
  secrets | (cat; echo data_directory) | grep -q -a -F -f - "$SITE/tabellarius.toml" \
    || fail "the search finds nothing"
  FOUND=$(secrets | grep -r -l -a -F -f - "$SITE/data" "$SITE/log" || true)
  [ -z "$FOUND" ] || fail "a password, a secret or a token is in $FOUND"
}

answers() {
  timeout 10 sh -c 'until tabellarius admin status > /dev/null 2>&1; do sleep 0.1; done' \
    || fail "the server does not answer"
}

# Whether the state of the certificates has the line $1 within $2 seconds.
shows() {
  tries=0
  until certificates | grep -q "$1"; do
    tries=$((tries + 1))
    if [ "$tries" -ge "$2" ]; then
      certificates >&2
      return 1
    fi
    sleep 1
  done
}

# Fetches the root of the certification authority at the host $1, which
# signs what the server gets: $SITE/issuer.pem.
trust() {
  curl -fsS --max-time 10 --cacert /etc/ssl/certs/ca-certificates.crt "https://$1:15000/roots/0" \
    > "$SITE/issuer.pem"
}

# A handshake for the name $1, which must be the one verified; further
# arguments go to openssl.
handshake() {
  name=$1
  shift
  timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$name" -verify_hostname "$name" \
    -CAfile "$SITE/issuer.pem" -verify_return_error "$@" < /dev/null 2>&1
}

# The certificate served for the name $1.
fingerprint() {
  handshake "$1" | openssl x509 -noout -fingerprint -sha256
}

# Whether the name $1 is served within $2 seconds.
served() {
  tries=0
  until handshake "$1" > "$SITE/handshake"; do
    tries=$((tries + 1))
    if [ "$tries" -ge "$2" ]; then
      cat "$SITE/handshake" >&2
      certificates >&2
      return 1
    fi
    sleep 1
  done
}

# Whether the name $1 is served no longer within $2 seconds.
refused() {
  tries=0
  while handshake "$1" > /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt "$2" ] || return 1
    sleep 1
  done
}
