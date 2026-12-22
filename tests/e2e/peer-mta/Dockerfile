# Peer MTA of the e2e harness: Postfix in the foreground, logging to
# standard output, accepting relay from the harness network.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN set -eu; \
    echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections; \
    echo "postfix postfix/mailname string peer.test" | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix; \
    rm -rf /var/lib/apt/lists/*; \
    postconf -e \
        myhostname=peer.test \
        mydestination=peer.test \
        inet_interfaces=all \
        inet_protocols=ipv4 \
        "mynetworks=127.0.0.0/8 10.253.53.0/24" \
        maillog_file=/dev/stdout; \
    postconf -F '*/*/chroot = n'

EXPOSE 25
CMD ["postfix", "start-fg"]
