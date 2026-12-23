# Peer MTA of the e2e harness: Postfix in the foreground, accepting relay
# from the harness network. Its log goes to standard output, and to a file a
# test may read: it holds the dialogues with the server under test. Three
# things are not as they come:
# - it uses TLS where it is offered, and tells who gave it a message to who
#   offers to hear it, each time over a new connection;
# - what cannot be relayed now is tried again each second;
# - it takes the messages with stray line ends and passes them on, for the
#   server under test to judge.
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
        maillog_file=/var/log/peer/mail.log \
        debug_peer_list=10.253.53.81 \
        smtp_tls_security_level=may \
        smtp_send_xforward_command=yes \
        smtp_connection_cache_on_demand=no \
        queue_run_delay=1s \
        minimal_backoff_time=1s \
        maximal_backoff_time=1s \
        transport_retry_time=1s \
        smtpd_forbid_bare_newline=normalize \
        smtpd_forbid_bare_newline_exclusions= \
        cleanup_replace_stray_cr_lf=no; \
    postconf -F '*/*/chroot = n'

EXPOSE 25
CMD ["sh", "-c", "touch /var/log/peer/mail.log && { tail -n +1 -F /var/log/peer/mail.log & } && exec postfix start-fg"]
