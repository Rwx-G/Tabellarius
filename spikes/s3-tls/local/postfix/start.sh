#!/bin/sh
# Configures Postfix for one peer of the local matrix, then runs it in the
# foreground, logging to standard output.
#
#   PEER_NAME  the host name, HELO name and local domain
#   PROFILE    modern:  the Postfix and distribution TLS defaults
#              openssl: empty Postfix group lists, so OpenSSL picks the
#                       groups; with OpenSSL 3.5 (trixie) that offers
#                       X25519MLKEM768, which Postfix 3.10 does not by
#                       default
#              old:     TLS 1.0 and 1.1 only, in both directions
#              tls12:   TLS 1.2 only, in both directions
#              notls:   the server offers no STARTTLS
#
# Mail for direct.test goes to the spike server, mail for mbox.test to the
# spike server through the hybrid-dropping middlebox.
#
# The queue timers are shortened. Postfix falls back to plaintext after a
# failed opportunistic handshake only for a message older than
# minimal_backoff_time (300 s by default), so the fallback the matrix
# checks happens within the run instead of minutes later.
set -eu

postconf -e \
    "myhostname=$PEER_NAME" \
    "mydestination=$PEER_NAME" \
    "inet_interfaces=all" \
    "inet_protocols=ipv4" \
    "mynetworks=127.0.0.0/8 10.253.54.0/24" \
    "maillog_file=/dev/stdout" \
    "smtpd_tls_cert_file=/etc/postfix/cert.pem" \
    "smtpd_tls_key_file=/etc/postfix/key.pem" \
    "smtpd_tls_security_level=may" \
    "smtp_tls_security_level=may" \
    "smtpd_tls_loglevel=1" \
    "smtp_tls_loglevel=1" \
    "minimal_backoff_time=10s" \
    "maximal_backoff_time=20s" \
    "queue_run_delay=5s" \
    "transport_maps=inline:{direct.test=smtp:[10.253.54.10]:25, mbox.test=smtp:[10.253.54.21]:25}"

case $PROFILE in
  modern) ;;
  openssl)
    postconf -e "tls_eecdh_auto_curves=" "tls_ffdhe_auto_groups="
    ;;
  old)
    # OpenSSL 3 refuses TLS 1.0 and 1.1 above security level 0.
    for side in smtpd smtp; do
      postconf -e \
          "${side}_tls_protocols=!SSLv2, !SSLv3, !TLSv1.2, !TLSv1.3" \
          "${side}_tls_mandatory_protocols=!SSLv2, !SSLv3, !TLSv1.2, !TLSv1.3"
    done
    postconf -e \
        "tls_medium_cipherlist=DEFAULT:@SECLEVEL=0" \
        "tls_high_cipherlist=DEFAULT:@SECLEVEL=0"
    ;;
  tls12)
    for side in smtpd smtp; do
      postconf -e \
          "${side}_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1, !TLSv1.3" \
          "${side}_tls_mandatory_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1, !TLSv1.3"
    done
    ;;
  notls)
    postconf -e "smtpd_tls_security_level=none"
    ;;
  *)
    echo "unknown PROFILE $PROFILE" >&2
    exit 2
    ;;
esac

exec postfix start-fg
