# Test runner of the e2e harness: the clients the harness commands need
# (TLS over curl, DNS over dig, SMTP over bash's /dev/tcp) and the command
# scripts of this directory.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends bash bind9-dnsutils ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*

COPY *.sh /e2e/
ENTRYPOINT ["bash"]
