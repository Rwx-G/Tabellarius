#!/bin/sh
# Makes the certificates of the harness, each for the names it gives: those of
# the directory of pebble, of the hosts of the MTA-STS policies and of the mail
# server they ask for, with its TLSA records; and the certification authority they come from, laid out as the
# certificates of an operating system: what a server trusts that mounts
# /certs in their place.
set -eu

cd /certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=e2e harness" -keyout ca.key -out ca-certificates.crt

# Makes $1.crt and $1.key, for the names that follow.
issue() {
  file=$1
  shift
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1" -keyout "$file.key" -out "$file.csr"
  names=$(printf ', DNS:%s' "$@")
  printf 'subjectAltName = %s\n' "${names#, }" > "$file.ext"
  openssl x509 -req -in "$file.csr" -days 2 -extfile "$file.ext" \
    -CA ca-certificates.crt -CAkey ca.key -CAcreateserial -out "$file.crt"
  chmod 644 "$file.key"
}

issue pebble pebble.test brief.test
issue policies mta-sts.enforced.test mta-sts.unnamed.test mta-sts.mistaken.test \
  mta-sts.untls.test mta-sts.tested.test mta-sts.both.test mta-sts.forged.insecure.test \
  mta-sts.old-enforced.test
issue mx mx.checked.test mx.by-authority.test mx.mismatched.test
# A TLSA record can name the authority only where the server shows it.
cat ca-certificates.crt >> mx.crt

# The SHA-256 digest of what comes in, as a zone writes it.
digest() {
  openssl dgst -sha256 -r | cut -d ' ' -f 1
}

KEY=$(openssl x509 -in mx.crt -noout -pubkey | openssl pkey -pubin -outform DER | digest)
AUTHORITY=$(openssl x509 -in ca-certificates.crt -outform DER | digest)
cat > tlsa.zone << EOF
_25._tcp.mx.by-key.test. 300 IN TLSA 3 1 1 $KEY
_25._tcp.mx.by-authority.test. 300 IN TLSA 2 0 1 $AUTHORITY
EOF
