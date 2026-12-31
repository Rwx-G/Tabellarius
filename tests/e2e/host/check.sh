#!/bin/bash
# Run in the host of the harness, a container whose first process is
# systemd: follows docs/operations/interim-host.md with the commands it
# gives, first on a host that is not fit for mail, and checks what comes
# out.
set -euo pipefail

PROCEDURE=/procedure/interim-host.md
FILES=/srv/host-files
SERVICE=tabellarius.service
MAIL_READER=/opt/mail-reader
READER=tabellarius-read-mail.service
MAIL=/run/harness/mail
CREDENTIAL=/etc/credstore.encrypted/tabellarius-master-key
STORE=$(dirname "$CREDENTIAL")
HOST_SECRET=/var/lib/systemd/credential.secret
DATA=/var/lib/tabellarius
BINARY=/usr/bin/tabellarius
OUTPUT=/run/harness/output
DONE=/run/harness/steps

mkdir -p /run/harness
: > "$OUTPUT"
: > "$DONE"

ok() { echo "ok: $1"; }

fail() {
  echo "FAIL: $1" >&2
  tail -n 60 "$OUTPUT" >&2
  systemctl status --no-pager --full "$SERVICE" >&2 || true
  journalctl --namespace=tabellarius --no-pager --lines=40 >&2 || true
  journalctl --no-pager --lines=30 >&2 || true
  exit 1
}

# Runs a command, keeping what it prints, in $OUTPUT for all and in $SAID for
# this one.
run() {
  local status=0
  "$@" > /run/harness/said 2>&1 || status=$?
  SAID=$(< /run/harness/said)
  {
    echo "--- $*"
    echo "$SAID"
    echo "--- status $status"
  } >> "$OUTPUT"
  return "$status"
}

# Runs a step of the procedure as it is written, in the directory of the
# files $FILES.
step() {
  local commands
  commands=$(sh /host/step.sh "$PROCEDURE" "$1") || fail "no step $1"
  echo "$1" >> "$DONE"
  cd "$FILES"
  run sh -euc "$commands"
}

refused() {
  if run "$@"; then fail "not refused: $*"; fi
}

says() { [[ $SAID == *"$1"* ]] || fail "'$1' is not in: $SAID"; }

shown() { systemctl show --property "$1" --value "$SERVICE"; }

# The property $1, a time, in seconds.
seconds() { shown "$1" | sed -n 's/^\([0-9]*\)s$/\1/p'; }

is_empty() { [ -z "$(ls -A "$1")" ]; }

is_running() { [ "$(shown SubState)" = running ]; }

# Whether the reader of the mail is at work, a unit that runs once.
reads() { [ "$(systemctl show --property ActiveState --value "$READER")" = activating ]; }

# Waits up to $1 seconds for a command to succeed.
within() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || return 1
    sleep 0.2
  done
}

# The address the host sends from, over IPv4 alone.
sends_from() {
  ip address replace "$1/32" dev lo
  ip route replace default dev eth0 src "$1"
}

# --- The document ------------------------------------------------------------

for BLOCK in '```toml' '```' '```sh' '```sh Two' '  ```sh indented' '~~~'; do
  printf '```sh one\ntrue\n```\n%s\ntrue\n```\n' "$BLOCK" > /run/harness/document
  refused sh /host/step.sh /run/harness/document one
done
printf '```sh one\ntrue\n```\n```sh one\nfalse\n```\n' > /run/harness/document
refused sh /host/step.sh /run/harness/document one
printf '```sh one\ntrue\n' > /run/harness/document
refused sh /host/step.sh /run/harness/document one
ok "a code block that is no step is refused"

# --- Steps 2 and 3 -----------------------------------------------------------

step binary || fail "the binary cannot be installed"
if step binary; then fail "the first install takes the place of a binary"; fi
step units || fail "the unit cannot be installed"
[ "$(stat -c '%U %G %a' "$DATA")" = "tabellarius tabellarius 700" ] || fail "the data directory"
run systemd-analyze verify "/usr/lib/systemd/system/$SERVICE" || fail "systemd does not take the unit"
[ -z "$SAID" ] || fail "systemd complains about the unit: $SAID"
ok "the files are installed, with the user and its data directory"

step bootstrap || fail "no bootstrap file"
# As an Operator edits it: nothing may be secret in the most talkative log.
sed -i '1i log_level = "trace"' /etc/tabellarius/tabellarius.toml

# --- Step 4 ------------------------------------------------------------------

refused setpriv --reuid=65534 --clear-groups tabellarius keys init
says "only root"
[ ! -e "$STORE" ] || fail "a user made the credential store"

mkdir -m 700 "$STORE"
mount -t tmpfs -o size=4k,mode=700 tmpfs "$STORE"
head -c 4096 /dev/zero > "$STORE/other"
refused tabellarius keys init
says "No space left"
[ "$(ls -A "$STORE")" = other ] || fail "a full disk keeps a part of the credential"
mount -o remount,ro "$STORE"
refused tabellarius keys init
says "Read-only file system"
umount "$STORE"
ok "neither a user, a full disk nor a read-only one gets a credential"

mount -t tmpfs -o size=1m tmpfs /var/lib/systemd
refused tabellarius keys init
says "/var/lib/systemd/credential.secret is on a temporary file system"
is_empty /var/lib/systemd || fail "a secret was made that a restart empties"
umount /var/lib/systemd
is_empty "$STORE" || fail "a credential was made that a restart closes"

mkdir -m 700 /run/credstore
echo another > "/run/credstore/$(basename "$CREDENTIAL")"
refused tabellarius keys init
says "/run/credstore/$(basename "$CREDENTIAL") exists already"
rm -r /run/credstore
ok "no credential is bound to a secret that is not kept, or made beside another"

# Kills $COMMAND, unless it has ended well by then, and looks at what it left,
# counted in $GOOD and $NONE.
GOOD=0
NONE=0
kill_command() {
  local status=0
  kill -9 "$COMMAND" 2> /dev/null || echo "$COMMAND had ended" >> "$OUTPUT"
  wait "$COMMAND" 2> /dev/null || status=$?
  if [ "$status" -eq 0 ]; then
    rm "$CREDENTIAL"
  elif [ "$status" -ne 137 ]; then
    fail "the command ended by itself with $status"
  elif [ -e "$CREDENTIAL" ]; then
    systemd-creds decrypt "$CREDENTIAL" - > /dev/null || fail "a killed command left a bad credential"
    GOOD=$((GOOD + 1))
    rm "$CREDENTIAL"
  else
    NONE=$((NONE + 1))
  fi
  is_empty "$STORE" || fail "a killed command left $(ls -A "$STORE")"
}

STARTED=$(date +%s%N)
run tabellarius keys init || fail "no credential"
WHOLE=$((($(date +%s%N) - STARTED) / 1000000))
rm "$CREDENTIAL"
# Over the whole time that one took, in twenty parts.
for PART in $(seq 0 19); do
  "$BINARY" keys init >> "$OUTPUT" 2>&1 &
  COMMAND=$!
  sleep "$(awk -v ms="$WHOLE" -v part="$PART" 'BEGIN { printf "%.3f", ms * part / 20000 }')"
  kill_command
done
# One that has named the credential, and cannot say so: nobody reads the pipe
# it writes to, which is full.
mkfifo /run/harness/pipe
exec 9<> /run/harness/pipe
dd if=/dev/zero of=/run/harness/pipe bs=4096 oflag=nonblock 2> /dev/null && fail "the pipe takes everything"
"$BINARY" keys init >&9 2>> "$OUTPUT" &
COMMAND=$!
within 30 test -e "$CREDENTIAL" || fail "no credential"
kill_command
exec 9>&-
[ "$GOOD" -ge 1 ] && [ "$NONE" -ge 1 ] \
  || fail "of the killed commands $GOOD left a credential and $NONE none: one of each is needed"
ok "a killed command leaves a good credential or none"

run sh -c 'tabellarius keys init > /dev/full' && fail "a statement that is not shown is no failure"
says "the Master key exists all the same"
says "the encrypted credential $CREDENTIAL"
systemd-creds decrypt "$CREDENTIAL" - > /dev/null || fail "the credential is bad"

# What the command warns of, on this version of systemd.
cp --preserve=all "$HOST_SECRET" /run/harness/host-secret
MACHINE=$(< /etc/machine-id)
tr 0-9a-f 1-9a-f0 <<< "$MACHINE" > /etc/machine-id
if systemd-creds decrypt "$CREDENTIAL" - > /dev/null 2>&1; then
  fail "a credential opens after a change of the machine id"
fi
[ ! -e "$HOST_SECRET" ] || fail "systemd keeps the secret of another machine id"
echo "$MACHINE" > /etc/machine-id
cp --preserve=all /run/harness/host-secret "$HOST_SECRET"
systemd-creds decrypt "$CREDENTIAL" - > /dev/null || fail "the secret was not put back"
rm "$CREDENTIAL"
ok "a changed machine id takes the key away"

step key || fail "no Master key"
says "No Recovery bundle exists"
says "not a full copy of the disk"
says "Never change /etc/machine-id"
[ "$(stat -c '%U %a' "$CREDENTIAL")" = "root 600" ] || fail "the mode of the credential"
KEK=$(systemd-creds decrypt "$CREDENTIAL" - | sed -n 's/^1 \([0-9a-f]\{64\}\)$/\1/p')
[ "$KEK" ] || fail "the credential holds no Master key"
CREDENTIAL_DIGEST=$(sha256sum "$CREDENTIAL")
refused tabellarius keys init
says "$CREDENTIAL"
[ "$(sha256sum "$CREDENTIAL")" = "$CREDENTIAL_DIGEST" ] || fail "the credential was replaced"
ok "the Master key is an encrypted credential, and is not replaced"

# Another name: under the lines the command prints, a unit that loads the
# credential of ours loads that one alone, and opens it.
sed '1i master_key_credential = "other 100% key"' /etc/tabellarius/tabellarius.toml > /run/harness/other.toml
run tabellarius keys init --config /run/harness/other.toml || fail "no credential of another name"
NAMED=/run/systemd/system/named.service
mkdir "$NAMED.d"
sed -n '/^\[Service\]$/,/^$/p' <<< "$SAID" > "$NAMED.d/name.conf"
{
  echo '[Service]'
  echo Type=oneshot
  grep '^LoadCredentialEncrypted=' "$FILES/$SERVICE"
  echo 'ExecStart=/bin/sh -c "ls $CREDENTIALS_DIRECTORY > /run/harness/loaded"'
} > "$NAMED"
systemctl daemon-reload
run systemctl start named.service || fail "a unit under the lines the command prints does not start"
[ "$(< /run/harness/loaded)" = "other 100% key" ] || fail "the unit loads $(< /run/harness/loaded)"
rm -r "$NAMED" "$NAMED.d" "$STORE/other 100% key"
systemctl daemon-reload
ok "a credential of another name comes with what makes the unit load it"

# --- Step 5, on a host that is not fit ----------------------------------------

sends_from 192.0.2.26
echo unsynchronized > /run/harness/clock
nft -f - <<'RULES'
table inet provider {
  chain output {
    type filter hook output priority 0;
    tcp dport 25 drop
  }
}
RULES
for RULE in drop reject; do
  if [ "$RULE" = reject ]; then
    nft flush chain inet provider output
    nft add rule inet provider output tcp dport 25 reject with tcp reset
  fi
  STATUS=0
  step check || STATUS=$?
  [ "$STATUS" -eq 5 ] || fail "the checks of an unfit host end with $STATUS"
  for LINE in \
    "fail     outgoing port 25 over IPv4: " \
    "ask the hosting provider to open" \
    "not run  outgoing port 25 over IPv6: " \
    "fail     reverse DNS of 192.0.2.26: no PTR record" \
    "ask the hosting provider to set the reverse DNS" \
    "fail     clock: " \
    "time service" \
    "not run  blocklists: "; do
    says "$LINE"
  done
done
ok "a host without port 25, reverse DNS or a clock is told what to do"

run signed-zone-dnscheck --ignored --exact --nocapture the_preflight_passes_the_signed_zone \
  || fail "the check of DNSSEC does not pass on the signed zone"
says "1 passed"
ok "the check of DNSSEC passes on the zone of the harness"

if step start; then fail "the service of an unfit host is started"; fi
[ "$(shown ActiveState)" = inactive ] || fail "the service of an unfit host runs"
[ "$(shown UnitFileState)" = disabled ] || fail "the service of an unfit host is enabled"
is_empty "$DATA" || fail "the checks wrote in the data directory"
ok "the procedure does not start the service of such a host"

refused tabellarius preflight --blocklist bl.example.org
says "fail     blocklist bl.example.org about 192.0.2.26: "

nft delete table inet provider
echo daemon > /run/harness/clock
refused tabellarius preflight --address 192.0.2.25
says "pass     clock: "
says "pass     reverse DNS of 192.0.2.25: mail.example.com"
says "fail     reverse DNS of 192.0.2.26: no PTR record"
ok "an address that is named does not hide the one mail leaves from"

sends_from 10.0.0.10
refused tabellarius preflight
says "not run  reverse DNS of the IPv4 address: the host sends from 10.0.0.10"
says "option: --address ADDRESS"
run tabellarius preflight --address 192.0.2.25 || fail "a public address that is named does not pass"
says "pass     reverse DNS of 192.0.2.25: mail.example.com"
ok "a host behind address translation passes with the address it is given"

# --- Steps 5 and 6, on one that is --------------------------------------------

sends_from 192.0.2.25
echo synchronized > /run/harness/clock
step check || fail "the checks do not pass"
says "pass     outgoing port 25 over IPv4: "
says "pass     reverse DNS of 192.0.2.25: mail.example.com"
says "pass     clock: "
run tabellarius preflight --blocklist bl.example.org || fail "the checks do not pass with a blocklist"
says "pass     blocklist bl.example.org about 192.0.2.25: "
ok "the checks pass on a host that is fit"

step start || fail "the service does not start"
step status || fail "the service does not answer"
says "Active: active (running)"
says "open intents"
step restarts || fail "the restarts are not counted"
[ "$SAID" = NRestarts=0 ] || fail "$SAID after the first start"
# systemd makes the directory in any case.
[ -e "/var/log/journal/$(< /etc/machine-id).tabellarius/system.journal" ] \
  || fail "the journal of the service is not on the disk"

PID=$(shown MainPID)
[ "$(shown SubState)" = running ] || fail "the service is not ready"
USER_ID=$(id -u tabellarius)
[ "$(awk '$1 == "Uid:" { print $2, $3, $4, $5 }' "/proc/$PID/status")" = \
  "$USER_ID $USER_ID $USER_ID $USER_ID" ] || fail "the service runs as another user"
ARENAS=$(shown Environment)
case $ARENAS in MALLOC_ARENA_MAX=*) ;; *) fail "the unit does not cap the arenas" ;; esac
tr '\0' '\n' < "/proc/$PID/environ" | grep -qxF "$ARENAS" || fail "the service is not told $ARENAS"
CREDENTIALS=$(tr '\0' '\n' < "/proc/$PID/environ" | sed -n 's/^CREDENTIALS_DIRECTORY=//p')
[ "$CREDENTIALS" = "/run/credentials/$SERVICE" ] || fail "no credential directory"
grep -q "$KEK" "$CREDENTIALS/tabellarius-master-key" || fail "systemd did not open the credential"
[ -s "$DATA/server.keys" ] || fail "no keys under the Master key"
PORTS=$(sed -n 's/^address = "\(0\.0\.0\.0\|127\.0\.0\.1\):\([0-9]*\)"$/\2/p' /etc/tabellarius/tabellarius.toml)
[ "$PORTS" ] || fail "no port in the bootstrap file"
for PORT in $PORTS; do
  run ss -Hltne "sport = :$PORT"
  says "uid:$USER_ID "
  says "cgroup:/system.slice/$SERVICE "
done
FRAGMENT=$(shown FragmentPath)
cmp "$FRAGMENT" "$FILES/$SERVICE" || fail "the unit is not the one of dist/"
[ -z "$(shown DropInPaths)" ] || fail "the unit is changed by $(shown DropInPaths)"
ok "the service is ready, runs as its user, and has its key and its ports"

run tabellarius admin domain add example.com || fail "no domain"
run tabellarius admin account create user@example.com || fail "no account"
ACCOUNT=$(sed -n 's/^account \([^ ]*\) .*/\1/p' <<< "$SAID" | head -n 1)
[ "$ACCOUNT" ] || fail "no id: $SAID"
run tabellarius admin account create other@example.com || fail "no second account"
OTHER=$(sed -n 's/^account \([^ ]*\) .*/\1/p' <<< "$SAID" | head -n 1)
[ "$OTHER" ] || fail "no id: $SAID"
run tabellarius admin alias create team@example.com user@example.com other@example.com || fail "no Alias"
ALIAS=$(tabellarius admin alias show team@example.com)
[[ $ALIAS == *user@example.com* && $ALIAS == *other@example.com* ]] || fail "not an Alias of both: $ALIAS"
DOMAINS=$(tabellarius admin domain list)
ACCOUNTS=$(tabellarius admin account list)
[[ $ACCOUNTS == *user@example.com* ]] || fail "the account is not listed"
KEYS_DIGEST=$(sha256sum "$DATA/server.keys")
sending() { tabellarius admin config get outbound.sending; }
SENDING=$(sending)
[ "$SENDING" = off ] || fail "mail may leave a new server: $SENDING"

same_data() {
  [ "$(sending)" = "$SENDING" ] || fail "another state of outbound mail $1"
  [ "$(tabellarius admin domain list)" = "$DOMAINS" ] || fail "other domains $1"
  [ "$(tabellarius admin account list)" = "$ACCOUNTS" ] || fail "other accounts $1"
  [ "$(tabellarius admin alias show team@example.com)" = "$ALIAS" ] || fail "another Alias $1"
  [ "$(sha256sum "$DATA/server.keys")" = "$KEYS_DIGEST" ] || fail "other keys $1"
  [ "$(sha256sum "$CREDENTIAL")" = "$CREDENTIAL_DIGEST" ] || fail "another credential $1"
  [ "$(ls -A "$STORE")" = "$(basename "$CREDENTIAL")" ] || fail "one more credential $1"
}

# Sends some messages to the address $2 on port 25, and keeps those that were
# acknowledged in $MAIL/sent for each of the accounts named after it, their
# names beginning with $1.
send_mail_to() {
  local name=$1 recipient=$2 account text
  shift 2
  run env "TABELLARIUS_HOST_RECIPIENT=$recipient" "TABELLARIUS_HOST_MAIL=$MAIL/new" \
    "$MAIL_READER/tabellarius-tests" --ignored --exact --nocapture \
    process_tests::inbound::kept::mail_is_sent_to_this_host || fail "the mail is not taken"
  for text in "$MAIL/new"/*; do
    for account; do
      mkdir -p "$MAIL/sent/$account"
      cp "$text" "$MAIL/sent/$account/$name-$(basename "$text")" || fail "no message was sent"
    done
    rm "$text"
  done
}

# Whether each message for both accounts was copied to them.
copies_are_made() {
  [ "$(journalctl --namespace=tabellarius --no-pager --output=cat | grep -c 'inbound record done')" \
    -eq "$(find "$MAIL/sent/$OTHER" -type f | wc -l)" ]
}

# Mail for one account, and mail for both through the Alias. A copy gets its
# number when it is made, and several are made at once: a reader that made
# those that wait, in its copy of the data, could number them otherwise than
# the server does.
send_mail() {
  send_mail_to "$1-alone" user@example.com "$ACCOUNT"
  send_mail_to "$1-both" team@example.com "$ACCOUNT" "$OTHER"
  within 60 copies_are_made || fail "copies of the mail are missing"
}

# Reads the mail of the host in $MAIL/$1. Each message that was sent has to be
# there once in each of its accounts, with its bytes below what the server
# wrote above them, and nothing else.
read_mail() {
  local account
  run sh "$MAIL_READER/read-mail.sh" "$MAIL/$1" || fail "the mail cannot be read $1"
  [ "$(shown SubState)" = running ] || fail "the service does not run after its mail was read"
  for account in "$ACCOUNT" "$OTHER"; do holds_what_was_sent "$1" "$account"; done
}

holds_what_was_sent() {
  local text stored found left
  left=$(ls "$MAIL/$1/$2" | wc -l)
  for text in "$MAIL/sent/$2"/*; do
    found=0
    for stored in "$MAIL/$1/$2"/*; do
      if tail -c "$(stat -c %s "$text")" "$stored" | cmp -s - "$text"; then
        [ "$(head -c 13 "$stored")" = "Return-Path: " ] || fail "no trace above the text of $stored"
        found=$((found + 1))
      fi
    done
    [ "$found" -eq 1 ] || fail "$(basename "$text") is $found times in the account $2 $1"
    left=$((left - 1))
  done
  [ "$left" -eq 0 ] || fail "$left messages nobody sent are in the account $2 $1"
}

# The mail read in $MAIL/$1 is in $MAIL/$2 as it was, whole, under the same
# keys. Its numbers may be others: a reader that comes before the server made
# the copies for several accounts makes them itself, in an order of its own.
kept_mail() {
  local account
  cmp "$MAIL/$1/keys" "$MAIL/$2/keys" || fail "other account keys in $2 than in $1"
  for account in "$ACCOUNT" "$OTHER"; do
    digests "$1" "$account" > /run/harness/digests
    [ -s /run/harness/digests ] || fail "no message of $1"
    [ -z "$(digests "$2" "$account" | comm -23 /run/harness/digests -)" ] \
      || fail "a message of $1 is not in $2 as it was"
  done
}

# A line for each message of the account $2 read in $MAIL/$1.
digests() { sha256sum "$MAIL/$1/$2"/* | cut -d ' ' -f 1 | sort; }

# Interrupts the reader twice while it reads, as the keys of a terminal do:
# every process of its group is told. $1 seconds are between the two.
interrupt_the_reader() {
  local reading status=0 deadline=$((SECONDS + 60))
  # The shell has what it starts in the background ignore the first signal.
  setsid env --default-signal=INT sh "$MAIL_READER/read-mail.sh" "$MAIL/interrupted-$1" >> "$OUTPUT" 2>&1 &
  reading=$!
  # Without a pause: the reading may be short.
  until reads; do ((SECONDS < deadline)) || fail "the reader does not read"; done
  kill -INT -- "-$reading"
  sleep "$1"
  kill -INT -- "-$reading" 2>> "$OUTPUT" || true
  wait "$reading" || status=$?
  [ "$status" -eq 130 ] || fail "status $status of a reader that is interrupted"
  within 30 is_running || fail "the service is left stopped by a reader interrupted twice"
  ! reads || fail "the reader goes on"
  [ ! -e "/run/systemd/system/$READER" ] || fail "the unit of the reader is left"
  [ -z "$(find /var/tmp -maxdepth 1 -name 'tabellarius-read-mail.*')" ] || fail "a copy of the data is left"
}

send_mail first
read_mail before
ok "the mail that comes in on port 25 is stored as it was sent, in each account it is for"
for PAUSE in 0 0.05 0.3; do interrupt_the_reader "$PAUSE"; done
same_data "after the reader was interrupted"
ok "a reader that is interrupted twice gives the service back and leaves nothing"
PID=$(shown MainPID)

run tabellarius preflight || fail "the checks do not pass beside the server"
[ "$(shown MainPID)" = "$PID" ] || fail "the checks stopped the server"
same_data "after the checks"
ok "the checks run beside the server and change nothing"

# No zone of the harness can pass the check of DNSSEC of the binary.
AUDITED=$(tabellarius admin audit verify)
refused tabellarius admin outbound enable
says "pass     outgoing port 25 over IPv4: "
says "--override dnssec"
same_data "after mail was not let out"
[ "$(tabellarius admin audit verify)" = "$AUDITED" ] || fail "a refusal is in the audit log"
run tabellarius admin outbound enable --override dnssec --reason "no signed zone" \
  || fail "mail is not let out"
says "mail may leave the server"
SENDING=$(sending)
[ "$SENDING" = "on overriding dnssec" ] || fail "the override is not kept: $SENDING"
[ "$(tabellarius admin audit verify)" != "$AUDITED" ] || fail "nothing in the audit log"
run tabellarius admin outbound status || fail "no state of outbound mail"
says "overridden     dnssec"
ok "mail may leave once the checks pass or are overridden, which the audit log has"

# --- The life of the service --------------------------------------------------

PERIOD=$(seconds WatchdogUSec)
[ "$PERIOD" ] || fail "no watchdog"
sleep "$((PERIOD + 5))"
[ "$(shown MainPID)" = "$PID" ] || fail "the service did not outlive its watchdog"
ok "the watchdog is answered"

# A process in the group of the service that is the first to end, as a child of
# the sandbox makes itself, and that takes all the memory the service may have.
GROUP=/sys/fs/cgroup$(shown ControlGroup)
MEMORY=$(shown MemoryMax)
killed() { sed -n 's/^oom_kill //p' "$GROUP/memory.events"; }
[ "$(killed)" = 0 ] || fail "$(killed) processes had no memory"
systemctl set-property --runtime "$SERVICE" MemoryMax=256M
TAKER=0
sh -c 'echo 1000 > /proc/$$/oom_score_adj; echo $$ > "$1/cgroup.procs"; exec tail /dev/zero' sh "$GROUP" \
  2>> "$OUTPUT" || TAKER=$?
systemctl set-property --runtime "$SERVICE" "MemoryMax=$MEMORY"
[ "$TAKER" = 137 ] || fail "the process that takes all the memory ends with $TAKER"
[ "$(killed)" = 1 ] || fail "$(killed) processes were ended for one that takes all the memory"
sleep 2
is_running || fail "the service ends with the process that took its memory"
[ "$(shown MainPID)" = "$PID" ] || fail "the service was started again for a process that took its memory"
ok "the service goes on when a process beside the server takes all its memory"

# The process is read first: a service that was just killed may still be said to
# run, and then to have no process.
runs_again() {
  local now
  now=$(shown MainPID)
  [ "$now" != 0 ] && [ "$now" != "$PID" ] && is_running
}
kill -9 "$PID"
within 30 runs_again || fail "no restart after a kill"
[ "$(shown NRestarts)" = 1 ] || fail "$(shown NRestarts) restarts after one kill"
same_data "after a kill"
ok "the service is started again after a kill, with its data"

systemctl stop "$SERVICE"
[ "$(shown Result) $(shown ExecMainStatus)" = "success 0" ] || fail "the stop was not clean"
ok "the service stops within its deadline"

# An address the host does not have yet.
cp /etc/tabellarius/tabellarius.toml /run/harness/tabellarius.toml
sed -i 's/0\.0\.0\.0:443/192.0.2.77:443/' /etc/tabellarius/tabellarius.toml
refused timeout 20 systemctl start "$SERVICE"
tried_again() { [ "$(shown NRestarts)" -ge 2 ]; }
within 30 tried_again || fail "not started again without its address"
step restarts || fail "the restarts are not counted"
[ "${SAID#NRestarts=}" -ge 2 ] || fail "$SAID after several starts"
ip address add 192.0.2.77/32 dev lo
within 30 is_running || fail "the service does not come back once its address is there"
systemctl stop "$SERVICE"
ip address del 192.0.2.77/32 dev lo
cp /run/harness/tabellarius.toml /etc/tabellarius/tabellarius.toml
ok "the service comes back by itself once it has what it lacked"

# Another program in the place of the server, under the same unit.
FORBIDDING=$(sed -n 's/^RestartPreventExitStatus=//p' "$FRAGMENT")
mv "$BINARY" "$BINARY.real"
printf '#!/bin/sh\nexit %s\n' "$FORBIDDING" > "$BINARY"
chmod 755 "$BINARY"
systemctl reset-failed "$SERVICE"
refused systemctl start "$SERVICE"
sleep "$(($(seconds RestartUSec) + 3))"
[ "$(shown ActiveState) $(shown NRestarts) $(shown ExecMainStatus)" = "failed 0 $FORBIDDING" ] \
  || fail "restarted after status $FORBIDDING"
mv "$BINARY.real" "$BINARY"
systemctl reset-failed "$SERVICE"
systemctl start "$SERVICE" || fail "no start after the status that forbids a restart"
ok "status $FORBIDDING forbids a restart"

# --- Another binary -----------------------------------------------------------

# Another build, of the same sources under another version.
OLD=$FILES
NEW=/opt/new-files
cp -r "$OLD" "$NEW"
cp /opt/next/tabellarius "$NEW/tabellarius"
[ "$("$NEW/tabellarius" --version)" != "$("$BINARY" --version)" ] || fail "no other version"

# The service runs $1, and the version kept beside it is $2.
runs() {
  cmp "/proc/$(shown MainPID)/exe" "$1/tabellarius" || fail "the service does not run the binary of $1"
  cmp "$BINARY" "$1/tabellarius" || fail "the binary of $1 is not installed"
  cmp "$BINARY.previous" "$2/tabellarius" || fail "the version kept is not that of $2"
  [ "$(ls /usr/bin/tabellarius*)" = "$BINARY
$BINARY.previous" ] || fail "more is left: $(ls /usr/bin/tabellarius*)"
}

FILES=$NEW
step units || fail "the unit cannot be installed again"
if step binary; then fail "the first install takes the place of a binary"; fi
for TIME in first second; do
  PID=$(shown MainPID)
  step replace || fail "the binary cannot be replaced a $TIME time"
  [ "$(shown MainPID)" != "$PID" ] || fail "the service was not restarted the $TIME time"
  runs "$NEW" "$OLD"
  same_data "after the binary was replaced a $TIME time"
done
ok "a new version, replaced twice, opens the same data and leaves the old one"

read_mail replaced
kept_mail before replaced
send_mail second
read_mail continued
kept_mail replaced continued
runs "$NEW" "$OLD"
same_data "after the new version took mail"
ok "a new version keeps the mail of the old one whole, under the same keys, and takes more"

for TIME in first second; do
  step rollback || fail "the old version cannot be put back a $TIME time"
  runs "$OLD" "$OLD"
  same_data "after the old version was put back a $TIME time"
done
read_mail back
kept_mail continued back
ok "the old version is put back, with the same data and the mail of both"

# One that was cut short before the restart: the file is new, and the version
# that runs is not.
rm "$BINARY.previous"
install -m 755 "$NEW/tabellarius" "$BINARY.new"
mv "$BINARY.new" "$BINARY"
step replace || fail "a replacement that was cut short cannot be run again"
runs "$NEW" "$OLD"

# A version that does not run is not kept in the place of the one that did.
systemctl stop "$SERVICE"
if step replace; then fail "a version that does not run is replaced"; fi
cmp "$BINARY.previous" "$OLD/tabellarius" || fail "the version that worked is lost"
[ "$(shown ActiveState)" = inactive ] || fail "the refused replacement starts the service"
systemctl disable "$SERVICE" 2>> "$OUTPUT"
if step rollback; then fail "a service that is not enabled is started"; fi
[ "$(shown ActiveState)" = inactive ] || fail "the rollback starts a service that is not enabled"
systemctl enable "$SERVICE" 2>> "$OUTPUT"
step rollback || fail "the old version cannot be put back while the service is stopped"
runs "$OLD" "$OLD"
same_data "in the end"
FILES=$OLD
ok "the replacement keeps nothing but a version that runs, and starts no other service"

# --- What is said, and left ---------------------------------------------------

journalctl --namespace=tabellarius --no-pager --output=export > /run/harness/journal
grep -aq 'connection accepted' /run/harness/journal || fail "the log is not at its most talkative"
grep -aq 'the pictures of messages are looked at in a confined process' /run/harness/journal \
  || fail "no child of the sandbox confined itself under the unit"
if grep -aq 'the sandbox does not start' /run/harness/journal; then
  fail "a child of the sandbox could not confine itself under the unit"
fi
journalctl --no-pager --output=export > /run/harness/host-journal
grep -aq "^UNIT=$SERVICE$" /run/harness/host-journal || fail "the journal of the host does not know the service"
STATUS=0
grep -aq "^_SYSTEMD_UNIT=$SERVICE$" /run/harness/host-journal || STATUS=$?
[ "$STATUS" -eq 1 ] || fail "the log of the service is in the journal of the host"
BASE64=$(printf '%b' "$(sed 's/../\\x&/g' <<< "$KEK")" | base64 -w0)
printf '%s\n' "$KEK" "${KEK^^}" "${BASE64:0:40}" > /run/harness/forms

# Looks for the Master key wherever it could have been left: the files that
# hold it are in $FOUND, and $STATUS is 1 when there is none and each of them
# was read.
search() {
  STATUS=0
  FOUND=$(grep -rlaF -f /run/harness/forms "$OUTPUT" /run/harness/journal \
    /run/harness/host-journal /run/harness/strace /etc /var /usr/bin /opt /tmp) || STATUS=$?
}

for FORM in "$KEK" "${KEK^^}" "$BASE64"; do
  echo "before $FORM after" > /var/tmp/planted
  search
  [ "$FOUND" = /var/tmp/planted ] || fail "the search finds '$FOUND' and not what was planted"
done
rm /var/tmp/planted
search
[ -z "$FOUND" ] || fail "the Master key is in $FOUND"
[ "$STATUS" -eq 1 ] || fail "the search for the Master key ended with $STATUS"
ok "the Master key is in no log, no output and no file"

run systemd-analyze security --no-pager "$SERVICE" || fail "no figure"
EXPOSURE=$(sed -n 's/.*Overall exposure level for [^:]*: \([0-9.]*\) .*/\1/p' <<< "$SAID")
# The figure it was reviewed with, on the systemd of this image. That of
# Lorica's unit, at the commit ours names, is 1.6.
awk -v exposure="$EXPOSURE" 'BEGIN { exit !(exposure != "" && exposure <= 1.4) }' \
  || fail "the exposure of the unit is ${EXPOSURE:-unknown}"
ok "systemd-analyze security rates the unit $EXPOSURE"

# `build` is run by run.sh, before this container starts. A step may be run
# again: its first time counts.
STEPS=$(sh /host/step.sh "$PROCEDURE") || fail "the steps of the procedure cannot be read"
RUN=$(echo build && awk '!seen[$0]++' "$DONE")
[ "$RUN" = "$STEPS" ] || fail "the steps run, $(echo $RUN), are not those of the procedure in their order, $(echo $STEPS)"
ok "every step of the procedure was run, in its order"
