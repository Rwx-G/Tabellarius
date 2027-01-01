#!/bin/sh
# Entry point of the knot service: copies the zones where Knot may write
# them, with the records made for this run, publishes the DNSKEY and DS records of `test.` once Knot has
# generated its keys (trust anchors; the healthcheck waits for the DS file,
# written last), and runs Knot in the foreground.
set -eu

CONF=/dns/knot.conf
# A DS left by an earlier run would satisfy the healthcheck before this
# run's keys exist.
rm -f /anchors/test.ds /anchors/test.ds.tmp /anchors/test.dnskey
cp /dns/*.zone /storage/
# The TLSA records of the mail server whose certificate this run made.
cat /certs/tlsa.zone >> /storage/test.zone

has_keys() {
  keymgr -c "$CONF" "$1" ds > /anchors/test.ds.tmp 2>/dev/null && [ -s /anchors/test.ds.tmp ]
}

(
  TRIES=0
  # The one published is the last one asked for.
  until has_keys bogus.test. && has_keys test.; do
    sleep 0.2
    TRIES=$((TRIES + 1))
    # Once on a hosted runner, Knot gave up a zone as it started ("failed to
    # initialize signing context"), and never tries again by itself.
    if [ $((TRIES % 10)) -eq 0 ]; then
      echo "a zone has no key yet: it is loaded again" >&2
      knotc -c "$CONF" zone-reload bogus.test. test. >&2 || true
    fi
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
