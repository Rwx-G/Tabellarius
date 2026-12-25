# Sourced by the scripts that serve in a container of the server under test:
# starts the server on a site of its own, in the background as $SERVER, with
# its log in $SITE/log. HOST_NAME and LISTENERS, when set, go into its
# bootstrap file. SITE, when set, is a directory that is empty, or that an
# earlier server left.

SITE=${SITE:-$(mktemp -d)}
export RUNTIME_DIRECTORY="$SITE/run" CREDENTIALS_DIRECTORY="$SITE/credentials"
if [ ! -e "$SITE/tabellarius.toml" ]; then
  mkdir -m 700 "$SITE/data" "$SITE/run" "$SITE/credentials"
  KEY=$(od -An -v -tx1 -N32 /dev/urandom | tr -d ' \n')
  printf '1 %s\n' "$KEY" > "$SITE/credentials/tabellarius-master-key"
  printf 'data_directory = "%s"\nhost_name = "%s"\n%s\n' \
    "$SITE/data" "${HOST_NAME:-mail.example.com}" "${LISTENERS:-}" > "$SITE/tabellarius.toml"
fi

fail() {
  echo "FAIL: $1" >&2
  cat "$SITE/log" >&2
  exit 1
}

stop_server() {
  kill "$SERVER"
  wait "$SERVER" || fail "the server did not stop cleanly"
  echo "ok: the server stopped"
}

start_server() {
  tabellarius serve --config "$SITE/tabellarius.toml" 2>> "$SITE/log" &
  SERVER=$!
}

start_server
