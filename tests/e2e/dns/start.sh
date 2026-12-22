#!/bin/sh
# Entry point of the knot service: copies the zones where Knot may write
# them, publishes the DNSKEY and DS records of `test.` once Knot has
# generated its keys (trust anchors; the healthcheck waits for the DS file,
# written last), and runs Knot in the foreground.
set -eu

CONF=/dns/knot.conf
# A DS left by an earlier run would satisfy the healthcheck before this
# run's keys exist.
rm -f /anchors/test.ds /anchors/test.ds.tmp /anchors/test.dnskey
cp /dns/*.zone /storage/

(
  until keymgr -c "$CONF" test. ds > /anchors/test.ds.tmp 2>/dev/null \
      && [ -s /anchors/test.ds.tmp ]; do
    sleep 0.2
  done
  # keymgr leaves out the TTL and the class, which hickory-resolver needs.
  keymgr -c "$CONF" test. dnskey | sed 's/ DNSKEY / 300 IN DNSKEY /' > /anchors/test.dnskey
  [ -s /anchors/test.dnskey ] || {
    echo "FAIL: keymgr gave no DNSKEY record of test." >&2
    exit 1
  }
  mv /anchors/test.ds.tmp /anchors/test.ds
) &

exec knotd -c "$CONF"
