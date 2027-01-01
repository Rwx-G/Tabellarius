# Peer MTA of the e2e harness: Postfix in the foreground, accepting relay
# from the harness network, and mail for a few domains, which it throws away: it
# refuses one recipient of them, puts another one off, and takes the mail of a
# third one before it gives it up, which it reports to the sender. The mail of
# one goes to verify.py, which writes what dkimpy makes of its signatures. Its log
# goes to standard output, and to a file a test may read: it holds the dialogues with
# the server under test. Three things are not as they come:
# - it uses TLS where it is offered, and tells who gave it a message to who
#   offers to hear it, each time over a new connection;
# - what cannot be relayed now is tried again each second;
# - it takes the messages with stray line ends and passes them on, for the
#   server under test to judge.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN set -eu; \
    echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections; \
    echo "postfix postfix/mailname string peer.test" | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        postfix python3-dkim python3-dnspython python3-nacl; \
    rm -rf /var/lib/apt/lists/*; \
    postconf -e \
        myhostname=peer.test \
        mydestination=peer.test \
        inet_interfaces=all \
        inet_protocols=ipv4 \
        "mynetworks=127.0.0.0/8 10.253.53.0/24" \
        debug_peer_list=10.253.53.81 \
        smtp_tls_security_level=may \
        smtp_send_xforward_command=yes \
        smtp_connection_cache_on_demand=no \
        queue_run_delay=1s \
        minimal_backoff_time=1s \
        maximal_backoff_time=1s \
        transport_retry_time=1s \
        "virtual_mailbox_domains=over-tls.test plain.test enforced.test unnamed.test mistaken.test untls.test tested.test by-key.test by-authority.test both.test mismatched.test blocked.test unproven.test forged.insecure.test" \
        virtual_transport=discard: \
        "transport_maps=inline:{ {gone@over-tls.test=gone:}, {verified@over-tls.test=dkim:} }" \
        "smtpd_recipient_restrictions=check_recipient_access inline:{ {refused@over-tls.test=550 5.1.1 nobody here}, {deferred@over-tls.test=450 4.2.1 not now} }" \
        smtpd_forbid_bare_newline=normalize \
        smtpd_forbid_bare_newline_exclusions= \
        cleanup_replace_stray_cr_lf=no; \
    postconf -M "dkim/unix=dkim unix - n n - - pipe user=nobody argv=/usr/local/bin/verify.py /var/log/peer/dkim.log"; \
    postconf -M "gone/unix=gone unix - n n - - pipe user=nobody argv=/bin/false"; \
    postconf -F '*/*/chroot = n'
COPY --chmod=755 verify.py /usr/local/bin/

EXPOSE 25
# `may` offers TLS, with the certificate the package made unless another one is
# given; `none` does not.
ENV PEER_LOG=/var/log/peer/mail.log PEER_TLS=may \
    PEER_CERT=/etc/ssl/certs/ssl-cert-snakeoil.pem \
    PEER_KEY=/etc/ssl/private/ssl-cert-snakeoil.key
HEALTHCHECK --interval=1s --timeout=2s --retries=60 CMD postfix status
CMD ["sh", "-c", "postconf -e maillog_file=$PEER_LOG smtpd_tls_security_level=$PEER_TLS smtpd_tls_cert_file=$PEER_CERT smtpd_tls_key_file=$PEER_KEY && touch $PEER_LOG /var/log/peer/dkim.log && chmod 666 /var/log/peer/dkim.log && { tail -n +1 -F $PEER_LOG & } && exec postfix start-fg"]
