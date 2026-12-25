#!/bin/sh
# Has every address the browsers could ask for answer here, but those of the
# network of the harness, then runs them as a user without any right.
set -eu
for HALF in 0.0.0.0/1 128.0.0.0/1; do
  ip route add local "$HALF" dev lo
done
# The addresses of IPv6 too, which a message can only write as they are.
ip -6 route add local ::/0 dev lo
# Every connection that is asked for and every datagram, to whatever port: most
# have nobody who listens. network.mjs reads it.
mkfifo -m 666 /tmp/wire
tcpdump --immediate-mode -Z root -i any -n -l \
  '(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or (ip6 proto 6 and ip6[53] & 0x12 == 2) or udp' \
  > /tmp/wire 2> /tmp/wire.log &
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj /CN=anywhere.example -keyout /tmp/anywhere.key -out /tmp/anywhere.pem 2> /dev/null
chown pwuser /tmp/anywhere.key
exec setpriv --reuid pwuser --regid pwuser --init-groups --bounding-set=-all \
  env HOME=/home/pwuser node /browser/browse.mjs
