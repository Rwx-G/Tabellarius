#!/bin/sh
# Drives the e2e harness of compose.yaml, from a Linux shell or Git Bash on
# Windows:
#
#   sh tests/e2e/run.sh smoke|dns|acme|mail|tls|imap|browser|labeling|host|shadow
#   sh tests/e2e/run.sh online <nameserver>
#
# Builds the CI image (scripts/ci-image.sh) and the harness images, starts
# the services, runs the command in the runner container, and on every
# exit path removes the containers, the network and the volumes.
#
# Commands:
#   smoke   every service answers; the server under test printed its
#           version and is still running. Another one, without a network,
#           refuses a breached password, has the one of an account set and
#           reset, App passwords and the credentials of a Sending identity
#           created and revoked, and keeps no secret in its files nor in its
#           log. A third one gets a certificate, and the client of OpenSSL
#           signs in on ports 993 and 143, with an App password too, whose
#           revocation ends the session. curl sends messages to its port 25
#           and reads them over IMAP, byte for byte, before and after a
#           restart. It submits others on ports 465 and 587 with a Sending
#           identity, whose session ends with its credential. The DKIM keys of
#           a Hosted domain sign once both of its nameservers have their
#           records, and are rotated.
#   dns     the crate `dns` tells the zones of the knot service apart, the
#           crate `dnscheck` verifies the Hosted domains they hold, and a
#           server without any network starts and says that DNSSEC
#           validation is unavailable. Another one tests its reputation
#           services against the stand-ins of the knot service. The delivery
#           of the crate `smtp` sends to Postfix by the TLSA records of the
#           signed zones, and holds back what no record vouches for.
#   acme    the server gets a certificate from the ACME test CA, once with
#           its port 443 alone, where a Hosted domain gets one too, and once
#           with its port 80 alone; the domain serves its MTA-STS policy.
#           A certificate that lasts two minutes is renewed, and a name is
#           verified through a DNS record two nameservers get one by one.
#   mail    the peer MTA finds the server by the MX record of a Hosted domain
#           and relays messages to it, in plaintext, then over TLS once the
#           server has a certificate; they are stored as they were sent, and
#           curl reads them over IMAP with an App password. The client of
#           OpenSSL sends one too. Messages that hide another one
#           are sent to the server directly and through the peer, which also
#           names its own client while it is a Trusted relay. Three clients
#           at addresses of the form of the Internet are taken, told to come
#           back and refused, by their name and by the list knot stands for.
#           Mail of the server leaves for two peers, one with TLS and one
#           without: each recipient has the answer it was given, and a kill
#           during the deliveries loses nothing. What an application
#           submits on port 587 reaches an account and one of the peers. Mail
#           of a Hosted domain whose keys are published has a signature of
#           each, which dkimpy passes. A message a peer took and could not
#           deliver bounces to its Delivery record. A third peer has the
#           certificate the MTA-STS policies ask for: mail for a domain that
#           enforces one goes there alone, and waits where no server is as the
#           policy asks; one that is tested changes nothing. The server can
#           validate nothing there: mail goes out without DANE, and one alert
#           says so. An address a peer calls dead is refused to the identity
#           after that, until it is taken off the Suppression list. A middlebox
#           that drops a long first message of TLS, and a fourth peer with TLS 1.1
#           alone, have the server try another way, and begin with it the next
#           time; under a policy that is enforced mail for that peer waits.
#   tls     mail leaves for the Postfix of two releases of Debian: with the
#           hybrid key exchange, with TLS 1.2 alone and without TLS, directly and
#           behind a middlebox that drops a long first message. The connections
#           to each, its version of TLS and its group have to be those of
#           tests/e2e/tls-ways.tsv.
#   imap    imaptest, the tester of Dovecot, runs each of its scripts against
#           the server, then many clients at once: in one Mailbox, as they
#           are, with QRESYNC, and with stops to compare what they know, then
#           in two that share messages. Each command that fails, with what it was answered, each
#           script that is skipped and each kind of error of the clients has to
#           be in tests/e2e/imaptest/divergences.tsv with its reason, and
#           whatever is there has to be found.
#   browser Chromium, Firefox and WebKit open each message of the tests of
#           `mime` as the Content origin serves it, then with the filter alone,
#           with the headers alone, and with neither, where a script and a
#           request have to be seen. Starts no other service.
#   labeling
#           Chromium, Firefox and WebKit label a made sample of the Shadow mode:
#           they come by the ssh command and the link that
#           `tabellarius admin shadow label` prints, label by the keyboard alone
#           and take it back, and show the report that the command prints; nothing
#           is asked of any other host. WebKit comes behind a proxy with a
#           certificate too. axe finds nothing against WCAG 2.2 at A and AA. The
#           pictures of the views, light and dark, wide and narrow, are put in
#           target/labeling. Starts no other service.
#   host    docs/operations/interim-host.md, followed with the commands it
#           gives on a host that runs systemd: the Master key, the checks of
#           the host, which first do not pass, the service under its unit,
#           mail on port 25, a new version that has to keep it whole, and
#           the way back.
#   shadow  docs/operations/shadow-mode.md, followed with the commands it gives on
#           a live server that has Postfix, with amavis behind its queue, with a
#           filter there that knows no delivery notices, then with a milter: its
#           mail is delivered as before and a copy of it is judged, also of what
#           amavis discards; its queue keeps no copy and nobody gets a bounce when
#           the server under test is stopped, silent or says to come back; live
#           mail goes on while it hangs, at each stage of a session; the page stops
#           where it does not fit; no step costs mail that is forgotten, or run at
#           a wrong moment; and the way back leaves it as it was.
#   online  the server, with a route out and the nameserver of that IP
#           address, authenticates the root zone, the only one it asks
#           about, from its built-in root keys, and `tabellarius preflight`
#           passes that check too: it asks about the providers it probes, and
#           connects to them where port 25 is open. Its reputation services are
#           switched off before, without a network. Starts no other service.
set -eu

usage() {
  echo "usage: sh tests/e2e/run.sh smoke|dns|acme|mail|tls|imap|browser|labeling|host|shadow|online <nameserver>" >&2
  exit 2
}

COMMAND=${1:-}
case $COMMAND in
  smoke | dns | acme | mail | tls | imap | browser | labeling | host | shadow) [ $# -eq 1 ] || usage ;;
  online)
    [ $# -eq 2 ] || usage
    export TABELLARIUS_E2E_NAMESERVER="$2"
    ;;
  *) usage ;;
esac

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
COMPOSE_FILE=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))/compose.yaml
export MSYS_NO_PATHCONV=1

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

# Waits until the container of the service $1 ends. `compose wait` fails when
# it ended before.
wait_for() {
  docker wait "$(compose ps --all --quiet "$1")"
}

teardown() {
  status=$?
  trap - EXIT INT TERM
  if [ "$status" -ne 0 ]; then
    compose --profile browser --profile labeling logs --no-color --tail 50 >&2 || true
  fi
  compose --profile runner --profile mail --profile tls --profile imaptest --profile shadow --profile browser --profile labeling down --volumes --remove-orphans --timeout 5 || true
  exit "$status"
}

TABELLARIUS_CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
export TABELLARIUS_CI_IMAGE

trap teardown EXIT
trap 'exit 130' INT TERM

# A run killed before its trap ran leaves its project behind.
compose --profile runner --profile mail --profile tls --profile imaptest --profile shadow --profile browser --profile labeling down --volumes --remove-orphans --timeout 5
if [ "$COMMAND" = online ]; then
  compose build --with-dependencies online offline
  compose run --rm offline sh /sut/quiet.sh
  compose run --rm online sh /sut/online.sh
  exit 0
fi
if [ "$COMMAND" = browser ]; then
  compose --profile browser build
  compose up --detach --wait --wait-timeout 120 content-site
  compose run --rm browser
  wait_for content-site
  compose logs --no-color content-site | grep -q 'test result: ok\. 1 passed' || {
    echo "FAIL: the site of the browsers failed or did not run" >&2
    exit 1
  }
  exit 0
fi
if [ "$COMMAND" = labeling ]; then
  compose --profile labeling build
  compose up --detach --wait --wait-timeout 120 labeling-site
  LABELER=$(compose run --detach labeler)
  STATUS=$(docker wait "$LABELER")
  docker logs "$LABELER"
  mkdir -p "$ROOT/target/labeling"
  docker cp "$LABELER:/tmp/pictures/." "$(cd "$ROOT/target/labeling" && (pwd -W 2>/dev/null || pwd))" ||
    echo "no picture was taken" >&2
  [ "$STATUS" = 0 ] || exit 1
  wait_for labeling-site
  compose logs --no-color labeling-site | grep -q 'test result: ok\. 1 passed' || {
    echo "FAIL: the site of the labels failed or did not run" >&2
    exit 1
  }
  exit 0
fi
compose --profile runner build
# Before pebble and knot start, which read them once.
compose run --rm certificates
compose up --detach --wait --wait-timeout 120

# Passes what it reads to stderr, and fails when no line of it matches $1. Not
# `tee /dev/stderr`, which opens a file that stderr goes to again, and loses what
# was written there.
show_and_find() {
  awk -v wanted="$1" '
    { print | "cat >&2"; fflush("cat >&2") }
    $0 ~ wanted { found = 1 }
    END { close("cat >&2"); exit !found }'
}

case $COMMAND in
  smoke)
    compose run --rm runner /e2e/smoke.sh
    compose logs --no-color sut | grep -q 'tabellarius [0-9]' || {
      echo "FAIL: the server under test did not print its version" >&2
      exit 1
    }
    [ "$(compose ps --status running --quiet sut)" ] || {
      echo "FAIL: the server under test is not running" >&2
      exit 1
    }
    echo "ok: the server under test printed its version and is running"
    compose run --rm offline sh /sut/password.sh
    compose run --rm web sh /sut/imap.sh
    compose run --rm web sh /sut/dkim.sh
    ;;
  dns)
    compose run --rm signed-zone
    LIMIT=$(sed -n 's/^pub const STARTUP_DEADLINE: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' \
      "$ROOT/crates/types/src/limits.rs")
    [ "$LIMIT" ] || {
      echo "FAIL: no STARTUP_DEADLINE in crates/types/src/limits.rs" >&2
      exit 1
    }
    compose run --rm offline sh /sut/offline.sh "$LIMIT"
    compose run --rm web sh /sut/reputation.sh
    ;;
  acme)
    for LISTENER in https http; do
      compose run --rm web sh /sut/acme.sh "$LISTENER"
    done
    compose run --rm web sh /sut/published.sh
    compose run --rm web sh /sut/renewal.sh
    ;;
  mail)
    compose build --with-dependencies mail
    compose run --rm mail | show_and_find '^test result: ok[.] [1-9][0-9]* passed' || {
      echo "FAIL: the tests of the mail failed or did not run" >&2
      exit 1
    }
    ;;
  tls)
    compose build --with-dependencies tls-ways
    compose run --rm tls-ways | show_and_find '^test result: ok[.] 1 passed' || {
      echo "FAIL: the test of the ways to other servers failed or did not run" >&2
      exit 1
    }
    ;;
  imap)
    compose build --with-dependencies imaptest
    compose run --rm imaptest sh /imaptest/run.sh
    ;;
  host)
    BUILD=$(sh "$HERE/host/step.sh" "$ROOT/docs/operations/interim-host.md" build)
    (cd "$ROOT" && sh -euc "$BUILD")
    compose up --detach --wait --wait-timeout 120 host
    compose exec -T host bash /host/check.sh
    ;;
  shadow)
    compose build --with-dependencies shadow
    compose run --rm shadow
    ;;
esac
