#!/bin/sh
# The host of the site whose sample is labeled: its OpenSSH server, whose keys
# whoever comes in finds in /keys, then the site.
set -eu
ssh-keygen -q -t ed25519 -N '' -C '' -f /etc/ssh/ssh_host_ed25519_key
ssh-keygen -q -t ed25519 -N '' -C '' -f /keys/user
install -D -m 644 /keys/user.pub /etc/ssh/authorized_keys/reader
echo "mx.test $(cat /etc/ssh/ssh_host_ed25519_key.pub)" > /keys/known_hosts
mkdir -p /run/sshd
/usr/sbin/sshd -o HostKey=/etc/ssh/ssh_host_ed25519_key \
  -o AuthorizedKeysFile=/etc/ssh/authorized_keys/%u -o PasswordAuthentication=no
exec tabellarius-tests --ignored --nocapture --exact \
  process_tests::labeling::the_site_of_the_labels
