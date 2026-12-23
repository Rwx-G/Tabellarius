#!/bin/sh
# Writes out the mail of a host set up by docs/operations/interim-host.md, in
# clear: each message in a file <directory>/<account id>/<number>. It is a
# tool of the tests, for until a mail client can read it. Run by root, beside
# `tabellarius-tests`, built from the version the host runs:
#
#   sh read-mail.sh <new directory>
#
# The service is stopped meanwhile, and started again when it ran, also when
# this is interrupted. The mail is read from a copy, for which /var/tmp needs
# as much room as the data directory takes. systemd opens the Master key for
# the tool as it does for the service.
set -eu

SERVICE=tabellarius.service
READER=tabellarius-read-mail.service
UNIT=/run/systemd/system/$READER
TOOL=$(cd "$(dirname "$0")" && pwd)/tabellarius-tests
umask 077
mkdir "$1"
TO=$(cd "$1" && pwd)
COPY=$(mktemp -d /var/tmp/tabellarius-read-mail.XXXXXX)
RAN=

# The service comes first, and nothing that fails here ends the rest.
finish() {
  set +e
  if [ -n "$RAN" ] && ! systemctl start "$SERVICE"; then
    echo "$SERVICE does not start again" >&2
    status=1
  fi
  systemctl stop "$READER" 2> /dev/null
  rm -rf "$COPY" "$UNIT"
  systemctl daemon-reload
  exit "$status"
}
# A second signal would end what the first one began.
trap 'status=$?; trap "" HUP INT TERM; finish' EXIT
# Without it, sh ends by a signal without what EXIT asks for.
trap 'trap "" HUP INT TERM; exit 130' HUP INT TERM

if systemctl is-active --quiet "$SERVICE"; then
  RAN=yes
  systemctl stop "$SERVICE"
fi
# No `systemd-run`: it waits for a unit through D-Bus, which a small host may
# not have. In a unit, `%` begins a specifier.
quoted() { printf '"%s"' "$(printf %s "$1" | sed 's/%/%%/g')"; }
cat > "$UNIT" << END
[Service]
Type=oneshot
LoadCredentialEncrypted=tabellarius-master-key
UMask=0077
Environment=TMPDIR=$COPY
Environment=TABELLARIUS_HOST_DATA=/var/lib/tabellarius
Environment=$(quoted "TABELLARIUS_HOST_MAIL=$TO")
ExecStart=$(quoted "$TOOL") --ignored --exact --nocapture \
  process_tests::inbound::kept::the_mail_of_this_host_is_written_out
StandardOutput=file:$COPY/output
StandardError=inherit
END
systemctl daemon-reload
STATUS=0
systemctl start "$READER" || STATUS=$?
cat "$COPY/output"
[ "$STATUS" -eq 0 ]
# The tests pass when none has that name.
test -e "$TO/keys"
