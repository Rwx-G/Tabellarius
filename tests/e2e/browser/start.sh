#!/bin/sh
# Has every address the browsers could ask for answer here, but those of the
# network of the harness, then runs them, with the script $1, as a user without
# any right. The keys of ssh are in /keys when the script has a use for them.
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
# This root has no right to the files of others: what is in the home of pwuser is
# put there by pwuser.
as_pwuser() {
  setpriv --reuid pwuser --regid pwuser --init-groups --bounding-set=-all \
    env HOME=/home/pwuser "$@"
}
if [ -d /keys ]; then
  as_pwuser install -d -m 700 /home/pwuser/.ssh
  as_pwuser sh -c 'umask 077 && cat > "$HOME/.ssh/id_ed25519"' < /keys/user
  as_pwuser install -m 644 /keys/known_hosts /home/pwuser/.ssh/known_hosts
fi
as_pwuser node "/browser/$1"
