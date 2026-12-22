#!/bin/sh
# Makes the certificate of the directory of pebble, for the names the harness
# gives it, and the certification authority it comes from, laid out as the
# certificates of an operating system: what a server trusts that mounts
# /certs in their place.
set -eu

cd /certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=e2e harness" -keyout ca.key -out ca-certificates.crt
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=pebble.test" -keyout pebble.key -out pebble.csr
printf 'subjectAltName = DNS:pebble.test, DNS:brief.test\n' > pebble.ext
openssl x509 -req -in pebble.csr -days 2 -extfile pebble.ext \
  -CA ca-certificates.crt -CAkey ca.key -CAcreateserial -out pebble.crt
chmod 644 pebble.key
