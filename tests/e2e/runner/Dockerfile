# Test runner of the e2e harness: the clients the harness commands need
# (TLS over curl, DNS over dig, SMTP over bash's /dev/tcp) and the command
# scripts of this directory.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends bash bind9-dnsutils ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*

COPY *.sh /e2e/
ENTRYPOINT ["bash"]
