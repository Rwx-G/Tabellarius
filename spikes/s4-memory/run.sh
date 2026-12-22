#!/bin/sh
# Spike S4 (story 1.6), from a Linux shell or Git Bash on Windows:
#
#   sh spikes/s4-memory/run.sh                    every stage, then clean
#   sh spikes/s4-memory/run.sh steps allocators   selected stages only
#   sh spikes/s4-memory/run.sh clean              remove every s4 object
#
# Stages, in the order "all" runs them (results in spikes/s4-memory/results/):
#   build       spike image (CI image + SQLite flag), unit tests, one
#               release binary per allocator, test certificates, crate
#               versions and the root deny.toml license check
#                                     build.json, unit-tests.txt, environment.json
#   gate        self-test of rssanon.sh, the NFR-1 gate method  gate-selftest.json
#   load        the 50 S1 reference accounts (resumable)       load.json
#   latency     warm p99 of the S1 canonical reads per page cache size, on
#               the 50,000-message account                     latency.json
#   steps       the per-component split, one run per step, system
#               allocator, light touch: listeners only; plus the TLS
#               sessions; plus the stores (write connection and one read
#               connection per account); plus the full read pools
#   allocators  the full scenario (every listener, the TLS sessions, the
#               accounts with their read pools and channels) for 10 minutes
#               per allocator
#   fill        the full scenario after every page cache was filled to its
#               ceiling: per allocator at CACHE_KIB, then with the system
#               allocator at each larger size of FILL_CACHES
# Each run: runs/<run>/{rss.json,rss-series.txt,status.json,client.json,
# plan.json,server.log} and one line of runs.tsv (a rerun replaces its
# line; the readers column is what the server opened). A run with stores
# samples only once every IMAP session of the plan has its mailbox
# selected. teardown.json records what is left in Docker after the clean
# step.
#
# Knobs (environment): ACCOUNTS=50 SESSIONS=150 READERS=2 CACHE_KIB=512
# FILL_CACHES="4096 1024" (empty: none) SUBMISSION_DEPTH=32 EVENT_DEPTH=64 WARMUP_SECONDS=60
# MEASURE_SECONDS=600 STEP_SECONDS=180 FILL_SECONDS=180 LOAD_THREADS=8
# LATENCY_RUNS=1000 LATENCY_CACHES=4096,1024,512,256
# ALLOCATORS="system system-arena2 mimalloc jemalloc" KEEP=1 (keep the
# volumes and image after "all").
#
# Docker objects, all removed by "clean" and at the end of a full run,
# successfully or not: image s4-memory:local, network s4-net, volumes
# s4-data (stores, certificates) and s4-target (cargo target, binaries),
# containers s4-build, s4-gate, s4-load, s4-latency, s4-server, s4-client. The
# shared tabellarius-cargo-registry cache is used, never removed. A run
# that loses a TLS session or fails to open a store fails its stage.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
HERE_MOUNT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
ROOT_MOUNT=$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))
export MSYS_NO_PATHCONV=1

IMAGE=s4-memory:local
NETWORK=s4-net
VOLUMES="s4-data s4-target"
CONTAINERS="s4-build s4-gate s4-load s4-latency s4-server s4-client"
ACCOUNTS=${ACCOUNTS:-50}
SESSIONS=${SESSIONS:-150}
READERS=${READERS:-2}
CACHE_KIB=${CACHE_KIB:-512}
# 4096 KiB is the S1 page cache per connection.
FILL_CACHES=${FILL_CACHES-4096 1024}
SUBMISSION_DEPTH=${SUBMISSION_DEPTH:-32}
EVENT_DEPTH=${EVENT_DEPTH:-64}
WARMUP_SECONDS=${WARMUP_SECONDS:-60}
MEASURE_SECONDS=${MEASURE_SECONDS:-600}
STEP_SECONDS=${STEP_SECONDS:-180}
FILL_SECONDS=${FILL_SECONDS:-180}
LOAD_THREADS=${LOAD_THREADS:-8}
LATENCY_RUNS=${LATENCY_RUNS:-1000}
LATENCY_CACHES=${LATENCY_CACHES:-4096,1024,512,256}
ALLOCATORS=${ALLOCATORS:-system system-arena2 mimalloc jemalloc}
ADMIN=127.0.0.1:9900
RESULTS=$HERE/results

mkdir -p "$RESULTS/runs"

remove_containers() {
  for container in $CONTAINERS; do
    docker rm -f "$container" >/dev/null 2>&1 || true
  done
}

clean() {
  remove_containers
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  for volume in $VOLUMES; do
    docker volume rm -f "$volume" >/dev/null 2>&1 || true
  done
  docker image rm -f "$IMAGE" >/dev/null 2>&1 || true
}

# Lists the s4 objects still present, as JSON, into teardown.json.
record_teardown() {
  left=""
  for container in $CONTAINERS; do
    if docker container inspect "$container" >/dev/null 2>&1; then left="$left \"container $container\""; fi
  done
  if docker network inspect "$NETWORK" >/dev/null 2>&1; then left="$left \"network $NETWORK\""; fi
  for volume in $VOLUMES; do
    if docker volume inspect "$volume" >/dev/null 2>&1; then left="$left \"volume $volume\""; fi
  done
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then left="$left \"image $IMAGE\""; fi
  items=$(echo "$left" | sed 's/^ //; s/" "/", "/g')
  {
    echo "{"
    echo "  \"checked\": \"containers $CONTAINERS; network $NETWORK; volumes $VOLUMES; image $IMAGE\","
    echo "  \"left\": [$items],"
    if [ -z "$left" ]; then echo "  \"clean\": true"; else echo "  \"clean\": false"; fi
    echo "}"
  } > "$RESULTS/teardown.json"
  [ -z "$left" ]
}

# A JSON number member of a results file (one member per line); empty when
# the file or the member is missing.
member() {
  [ -f "$1" ] || return 0
  sed -n "s/^ *\"$2\": \([-0-9.]*\),*$/\1/p" "$1" | head -n 1
}

# docker run options shared by every container of the spike.
volumes_ro="-v s4-target:/target:ro"

network() {
  docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
}

stage_build() {
  CI_IMAGE=$(sh "$ROOT/scripts/ci-image.sh")
  docker build --platform linux/amd64 --build-arg BUILD_IMAGE="$CI_IMAGE" \
    -t "$IMAGE" -f "$HERE_MOUNT/Dockerfile" "$HERE_MOUNT" >&2
  IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE")
  CI_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$CI_IMAGE")
  docker run --rm --name s4-build --platform linux/amd64 \
    -v "$HERE_MOUNT:/spike:ro" \
    -v "$HERE_MOUNT/results:/results" \
    -v "$ROOT_MOUNT/deny.toml:/policy/deny.toml:ro" \
    -v tabellarius-cargo-registry:/usr/local/cargo/registry \
    -v s4-target:/target \
    -v s4-data:/data \
    -e CARGO_TARGET_DIR=/target \
    -e IMAGE_ID="$IMAGE_ID" -e CI_IMAGE="$CI_IMAGE" -e CI_IMAGE_ID="$CI_IMAGE_ID" \
    -w /spike "$IMAGE" sh -euc '
      cargo test --locked --release > /results/unit-tests.txt 2>&1 || { cat /results/unit-tests.txt; exit 1; }
      mkdir -p /target/bin
      cargo build --locked --release
      cp /target/release/s4-memory /target/bin/s4-memory-system
      for allocator in mimalloc jemalloc; do
        cargo build --locked --release --features "$allocator"
        cp /target/release/s4-memory "/target/bin/s4-memory-$allocator"
      done
      if [ ! -f /data/tls/chain.pem ]; then
        mkdir -p /data/tls
        cd /data/tls
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key 2>/dev/null
        openssl req -x509 -new -key ca.key -sha256 -days 30 -subj "/CN=s4 test CA" -out ca.pem
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key 2>/dev/null
        openssl req -new -key server.key -subj "/CN=s4.example" -out server.csr
        printf "subjectAltName=DNS:s4.example\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" > leaf.ext
        openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -sha256 -extfile leaf.ext -out server.pem 2>/dev/null
        cat server.pem ca.pem > chain.pem
        cd /spike
      fi
      deny=$(cargo deny --manifest-path Cargo.toml --config /policy/deny.toml check licenses 2>&1) \
        || { echo "$deny" >&2; echo "the root deny.toml license check failed" >&2; exit 1; }
      # JSON string content: control characters dropped, backslash and quote escaped.
      escape() { printf "%s" "$1" | tr -d "\000-\037" | sed -e "s/[\\\\\"]/\\\\&/g"; }
      licenses=$(escape "$(printf "%s\n" "$deny" | tail -n 1)")
      version() { sed -n "/^name = \"$1\"$/{n;s/^version = \"\(.*\)\"$/\1/p;}" Cargo.lock | head -n 1; }
      license() {
        sed -n "s/^license = \"\(.*\)\"$/\1/p" /usr/local/cargo/registry/src/*/"$1-$2"/Cargo.toml | head -n 1
      }
      # libmimalloc-sys ships the v2 and v3 C sources; without its "v2" feature it builds v3.
      mimalloc_c=$(sed -n "s/^#define MI_MALLOC_VERSION *\([0-9]*\).*$/\1/p" /usr/local/cargo/registry/src/*/"libmimalloc-sys-$(version libmimalloc-sys)"/c_src/mimalloc/v3/include/mimalloc.h | head -n 1)
      {
        echo "{"
        for crate in tokio tokio-rustls rustls aws-lc-rs rusqlite libsqlite3-sys mimalloc libmimalloc-sys tikv-jemallocator tikv-jemalloc-sys; do
          v=$(version "$crate")
          echo "  \"$crate\": {\"version\": \"$(escape "$v")\", \"license\": \"$(escape "$(license "$crate" "$v")")\"},"
        done
        echo "  \"mimalloc_c_version\": \"$mimalloc_c\","
        echo "  \"crates_in_tree\": $(grep -c "^name = " Cargo.lock),"
        echo "  \"root_deny_toml_license_check\": \"$licenses\","
        for allocator in system mimalloc jemalloc; do
          echo "  \"binary_bytes_$allocator\": $(stat -c %s "/target/bin/s4-memory-$allocator"),"
        done
        echo "  \"server_certificate\": \"$(escape "$(openssl x509 -in /data/tls/server.pem -noout -text | sed -n "s/^ *Public Key Algorithm: //p" | head -n 1)"), chain of leaf and test CA\""
        echo "}"
      } > /results/build.json
      {
        echo "{"
        echo "  \"ci_image\": \"$CI_IMAGE\","
        echo "  \"ci_image_id\": \"$CI_IMAGE_ID\","
        echo "  \"spike_image_id\": \"$IMAGE_ID\","
        echo "  \"rustc\": \"$(escape "$(rustc --version)")\","
        echo "  \"glibc\": \"$(escape "$(ldd --version | head -n 1)")\","
        echo "  \"cpus\": $(nproc),"
        echo "  \"memory_kib\": $(sed -n "s/^MemTotal: *\([0-9]*\) kB$/\1/p" /proc/meminfo),"
        echo "  \"cpu\": \"$(escape "$(sed -n "s/^model name[[:space:]]*: //p" /proc/cpuinfo | head -n 1)")\","
        echo "  \"kernel\": \"$(escape "$(uname -r)")\""
        echo "}"
      } > /results/environment.json
    '
}

stage_gate() {
  docker run --rm --name s4-gate --platform linux/amd64 -v "$HERE_MOUNT:/spike:ro" "$IMAGE" \
    sh /spike/gate-selftest.sh /spike/rssanon.sh > "$RESULTS/gate-selftest.json"
}

stage_load() {
  docker run --rm --name s4-load --platform linux/amd64 $volumes_ro \
    -v s4-data:/data -v "$HERE_MOUNT/results:/results" "$IMAGE" \
    /target/bin/s4-memory-system load data=/data accounts="$ACCOUNTS" threads="$LOAD_THREADS" out=/results/load.json
}

stage_latency() {
  docker run --rm --name s4-latency --platform linux/amd64 $volumes_ro \
    -v s4-data:/data -v "$HERE_MOUNT/results:/results" "$IMAGE" \
    /target/bin/s4-memory-system latency data=/data caches="$LATENCY_CACHES" runs="$LATENCY_RUNS" out=/results/latency.json
}

status_of_server() {
  docker exec s4-server curl -fsS "http://$ADMIN/status"
}

# measure NAME ALLOCATOR COMPONENTS SESSIONS TOUCH CACHE_KIB SECONDS
measure() {
  name=$1 allocator=$2 components=$3 sessions=$4 touch=$5 cache=$6 seconds=$7
  dir=$RESULTS/runs/$name
  mkdir -p "$dir"
  find "$dir" -mindepth 1 -delete
  case $allocator in
    system) binary=s4-memory-system; arena="" ;;
    system-arena2) binary=s4-memory-system; arena="-e MALLOC_ARENA_MAX=2" ;;
    mimalloc|jemalloc) binary=s4-memory-$allocator; arena="" ;;
    *) echo "unknown allocator $allocator" >&2; exit 2 ;;
  esac
  echo "== run $name: $allocator, components [$components], $sessions sessions, $touch touch, cache $cache KiB, $seconds s" >&2
  remove_containers
  network
  # shellcheck disable=SC2086
  docker run -d --name s4-server --platform linux/amd64 --network "$NETWORK" --init \
    $volumes_ro $arena -v s4-data:/data -v "$HERE_MOUNT:/spike:ro" -v "$HERE_MOUNT/results:/results" \
    "$IMAGE" "/target/bin/$binary" serve components="$components" data=/data \
    accounts="$ACCOUNTS" readers="$READERS" cache_kib="$cache" touch="$touch" \
    submission_depth="$SUBMISSION_DEPTH" event_depth="$EVENT_DEPTH" \
    chain=/data/tls/chain.pem key=/data/tls/server.key admin="$ADMIN" ready=/tmp/s4-ready >/dev/null
  waited=0
  until docker exec s4-server test -f /tmp/s4-ready 2>/dev/null; do
    if [ "$(docker inspect -f '{{.State.Running}}' s4-server)" != true ] || [ "$waited" -ge 900 ]; then
      docker logs s4-server > "$dir/server.log" 2>&1 || true
      echo "run $name: the server did not become ready (server.log)" >&2
      exit 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  stores=0
  case ",$components," in *,stores,*) stores=1 ;; esac
  failure=""
  imap_logins=0
  if [ "$sessions" -gt 0 ]; then
    client_accounts=0
    [ "$stores" = 0 ] || client_accounts=$ACCOUNTS
    docker run -d --name s4-client --platform linux/amd64 --network "$NETWORK" \
      $volumes_ro -v s4-data:/data:ro -v "$HERE_MOUNT/results:/results" "$IMAGE" \
      /target/bin/s4-memory-system client server=s4-server sessions="$sessions" accounts="$client_accounts" \
      ca=/data/tls/ca.pem release=/tmp/s4-release plan="/results/runs/$name/plan.json" \
      out="/results/runs/$name/client.json" >/dev/null
    # Sampling starts once every session is up and, with stores, every IMAP
    # session of the plan has selected its mailbox.
    waited=0
    until status_of_server > "$dir/status-start.json" 2>/dev/null \
      && [ "$(member "$dir/status-start.json" tls_sessions_open)" = "$sessions" ] \
      && imap_logins=$(member "$dir/plan.json" imap_logins) && [ -n "$imap_logins" ] \
      && [ "$(member "$dir/status-start.json" selected_mailboxes)" = "$imap_logins" ] \
      && { [ "$stores" = 0 ] || [ "$(member "$dir/status-start.json" uid_map_bytes)" -gt 0 ]; }; do
      if [ "$waited" -ge 180 ]; then
        failure="sessions not established or mailboxes not selected after 180 s"
        docker logs s4-client >&2 || true
        break
      fi
      sleep 1
      waited=$((waited + 1))
    done
  else
    status_of_server > "$dir/status-start.json"
  fi
  if [ -z "$failure" ]; then
    sleep "$WARMUP_SECONDS"
    pid=$(docker exec s4-server cat /tmp/s4-ready | tr -d '\r\n')
    docker exec -e RSSANON_SERIES="/results/runs/$name/rss-series.txt" s4-server \
      sh /spike/rssanon.sh "$pid" "$seconds" 1 > "$dir/rss.json" || failure="rssanon.sh failed"
  fi
  status_of_server > "$dir/status.json" 2>/dev/null || failure=${failure:-"no status from the server"}
  alive=n/a
  client_exit=0
  if [ "$sessions" -gt 0 ]; then
    # The client may have ended already if every session was lost.
    docker exec s4-client touch /tmp/s4-release 2>/dev/null || true
    client_exit=$(docker wait s4-client) || client_exit=unknown
    docker logs s4-client > "$dir/client.log" 2>&1 || true
    docker rm s4-client >/dev/null 2>&1 || true
    alive=$(member "$dir/client.json" alive_at_release)
  fi
  docker stop -t 10 s4-server >/dev/null
  docker logs s4-server > "$dir/server.log" 2>&1 || true
  docker rm s4-server >/dev/null
  open=$(member "$dir/status.json" tls_sessions_open)
  closed=$(member "$dir/status.json" tls_sessions_closed)
  selected=$(member "$dir/status.json" selected_mailboxes)
  uid_map=$(member "$dir/status.json" uid_map_bytes)
  readers=$(member "$dir/status.json" read_connections_per_account)
  # A rerun replaces the run's line.
  awk -F '\t' -v run="$name" '$1 != run' "$RESULTS/runs.tsv" > "$RESULTS/runs.tsv.new"
  mv "$RESULTS/runs.tsv.new" "$RESULTS/runs.tsv"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$name" "$allocator" "$components" "$sessions" "$touch" "$cache" "${readers:-0}" \
    "$(member "$dir/rss.json" samples)" \
    "$(member "$dir/rss.json" rss_anon_median_mib)" "$(member "$dir/rss.json" rss_anon_peak_mib)" \
    "$(member "$dir/rss.json" cpu_percent_of_one_core)" "$open" "$closed" "$alive" >> "$RESULTS/runs.tsv"
  if [ "$sessions" -gt 0 ]; then
    if [ "$client_exit" != 0 ] || [ "$open" != "$sessions" ] || [ "$closed" != 0 ] || [ "$alive" != "$sessions" ]; then
      failure=${failure:-"lost TLS sessions: open $open, closed $closed, alive ${alive:-none} of $sessions"}
    fi
    if [ "$stores" = 1 ] && { [ "$selected" != "$imap_logins" ] || [ "${uid_map:-0}" -le 0 ]; }; then
      failure=${failure:-"selected mailboxes $selected of $imap_logins, UID maps ${uid_map:-0} bytes"}
    fi
  fi
  if [ -n "$failure" ]; then
    echo "run $name failed: $failure" >&2
    exit 1
  fi
}

runs_header() {
  if [ ! -s "$RESULTS/runs.tsv" ]; then
    printf 'run\tallocator\tcomponents\tsessions\ttouch\tcache_kib\treaders\tsamples\trss_anon_median_mib\trss_anon_peak_mib\tcpu_percent_of_one_core\ttls_open_at_end\ttls_closed\tclient_alive\n' > "$RESULTS/runs.tsv"
  fi
}

FULL=stores,pools,channels

stage_steps() {
  runs_header
  measure step1-listeners system "" 0 light "$CACHE_KIB" "$STEP_SECONDS"
  measure step2-tls system "" "$SESSIONS" light "$CACHE_KIB" "$STEP_SECONDS"
  measure step3-stores system stores "$SESSIONS" light "$CACHE_KIB" "$STEP_SECONDS"
  measure step4-pools system stores,pools "$SESSIONS" light "$CACHE_KIB" "$STEP_SECONDS"
}

stage_allocators() {
  runs_header
  for allocator in $ALLOCATORS; do
    measure "full-$allocator" "$allocator" "$FULL" "$SESSIONS" light "$CACHE_KIB" "$MEASURE_SECONDS"
  done
}

stage_fill() {
  runs_header
  for allocator in $ALLOCATORS; do
    measure "fill-$allocator-cache-$CACHE_KIB" "$allocator" "$FULL" "$SESSIONS" fill "$CACHE_KIB" "$FILL_SECONDS"
  done
  for cache in $FILL_CACHES; do
    measure "fill-system-cache-$cache" system "$FULL" "$SESSIONS" fill "$cache" "$FILL_SECONDS"
  done
}

ALL="build gate load latency steps allocators fill"
if [ $# -eq 0 ]; then
  # A full run starts from empty results, so every file comes from it, and
  # removes every Docker object it created however it ends.
  find "$RESULTS" -mindepth 1 -delete
  mkdir -p "$RESULTS/runs"
  set -- $ALL
  if [ "${KEEP:-0}" = 1 ]; then
    trap 'remove_containers; docker network rm "$NETWORK" >/dev/null 2>&1 || true' EXIT
  else
    trap 'status=$?; clean; record_teardown || status=1; exit $status' EXIT
  fi
else
  trap 'remove_containers; docker network rm "$NETWORK" >/dev/null 2>&1 || true' EXIT
fi

for stage in "$@"; do
  case "$stage" in
    clean) clean; record_teardown ;;
    build|gate|load|latency|steps|allocators|fill)
      echo "== $stage" >&2
      "stage_$stage"
      ;;
    *)
      echo "unknown stage: $stage (stages: $ALL clean)" >&2
      exit 2
      ;;
  esac
done
