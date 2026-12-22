#!/bin/sh
# Starts the spike IMAP server: port 143 (STARTTLS, LOGIN refused before
# it) and port 993 (implicit TLS). Without a certificate in /certs, a
# throwaway self-signed one is generated for S5_HOSTNAME and kept there, so
# a restart serves the same certificate. It is an end-entity server
# certificate (no CA bit, extendedKeyUsage serverAuth), valid 30 days:
# iOS refuses a TLS server certificate without serverAuth.
#
#   S5_USERS="user:password ..."   accounts the server accepts
#   S5_HOSTNAME=name               certificate name (default s5-server)
#
# Account stores and the command log (commands.jsonl) live in /data.
set -eu

NAME=${S5_HOSTNAME:-s5-server}
: "${S5_USERS:?set S5_USERS to \"user:password ...\"}"

if [ ! -s /certs/cert.pem ] || [ ! -s /certs/key.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout /certs/key.pem -out /certs/cert.pem 2>/dev/null
fi
exec s5-imap serve --plain 0.0.0.0:143 --tls 0.0.0.0:993 --data /data \
    --users "$S5_USERS" --cert /certs/cert.pem --key /certs/key.pem \
    --log /data/commands.jsonl
