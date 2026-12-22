# A Postfix peer of the local matrix. BASE has no default: compose.yaml
# passes Debian bookworm (Postfix 3.7, OpenSSL 3.0) or trixie (Postfix
# 3.10, OpenSSL 3.5), pinned by digest. start.sh applies the profile.
ARG BASE
FROM ${BASE}

RUN set -eu; \
    echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections; \
    echo "postfix postfix/mailname string peer.test" | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix openssl; \
    rm -rf /var/lib/apt/lists/*; \
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=peer.test \
        -keyout /etc/postfix/key.pem -out /etc/postfix/cert.pem 2>/dev/null; \
    postconf -F '*/*/chroot = n'

COPY start.sh /start.sh
EXPOSE 25
CMD ["sh", "/start.sh"]
