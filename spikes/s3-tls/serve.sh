#!/bin/sh
# Starts the spike SMTP server on port 25 with a fresh self-signed RSA
# certificate (opportunistic port 25 peers record it, they do not verify).
#
#   s3-serve HOSTNAME "DOMAIN..."
#
# HOSTNAME is the certificate name and the greeting; mail is accepted for
# the space-separated DOMAINs and discarded.
set -eu

[ $# -eq 2 ] || { echo "usage: s3-serve HOSTNAME \"DOMAIN...\"" >&2; exit 2; }

openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
    -subj "/CN=$1" -addext "subjectAltName=DNS:$1" \
    -keyout /tmp/key.pem -out /tmp/cert.pem 2>/dev/null
exec s3-tls server --listen 0.0.0.0:25 --hostname "$1" --domains "$2" \
    --cert /tmp/cert.pem --key /tmp/key.pem
