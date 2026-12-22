#!/bin/sh
# Entry point of the knot service: copies the zones where Knot may write
# them, publishes the DS records of `test.` once Knot has generated its
# keys (the resolver's trust anchor; the healthcheck waits for the file),
# and runs Knot in the foreground.
set -eu

CONF=/dns/knot.conf
# A DS left by an earlier run would satisfy the healthcheck before this
# run's keys exist.
rm -f /anchors/test.ds /anchors/test.ds.tmp
cp /dns/*.zone /storage/

(
  until keymgr -c "$CONF" test. ds > /anchors/test.ds.tmp 2>/dev/null \
      && [ -s /anchors/test.ds.tmp ]; do
    sleep 0.2
  done
  mv /anchors/test.ds.tmp /anchors/test.ds
) &

exec knotd -c "$CONF"
