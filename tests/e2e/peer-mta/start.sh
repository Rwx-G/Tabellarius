#!/bin/sh
# Starts the peer MTA in the foreground, by what the service in compose.yaml
# sets:
#
#   PEER_LOG        the file of its log, which goes to standard output too
#   PEER_TLS        `may` offers TLS, `none` does not
#   PEER_CERT, PEER_KEY  the certificate it shows
#   PEER_VERSIONS   the versions of TLS it takes, as Postfix writes them
#   PEER_CIPHERS    the ciphers, as OpenSSL writes them: TLS 1.1 has none above
#                   security level 0
#   PEER_GROUPS     `postfix` for the groups Postfix chooses, `openssl` for those
#                   of OpenSSL, which has the hybrid one from 3.5 on
set -eu

postconf -e "maillog_file=$PEER_LOG" \
  "smtpd_tls_security_level=$PEER_TLS" \
  "smtpd_tls_cert_file=$PEER_CERT" \
  "smtpd_tls_key_file=$PEER_KEY"
if [ "$PEER_VERSIONS" ]; then
  postconf -e "smtpd_tls_protocols=$PEER_VERSIONS"
fi
if [ "$PEER_CIPHERS" ]; then
  postconf -e "tls_medium_cipherlist=$PEER_CIPHERS"
fi
case $PEER_GROUPS in
  postfix) ;;
  openssl) postconf -e tls_eecdh_auto_curves= tls_ffdhe_auto_groups= ;;
  *)
    echo "FAIL: PEER_GROUPS is $PEER_GROUPS" >&2
    exit 2
    ;;
esac
touch "$PEER_LOG" /var/log/peer/dkim.log
chmod 666 /var/log/peer/dkim.log
tail -n +1 -F "$PEER_LOG" &
exec postfix start-fg
