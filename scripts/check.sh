#!/bin/sh
# Runs one CI tier on Linux x86_64 in the CI image (docker/ci.Dockerfile),
# from a Linux shell or Git Bash on Windows. The workflows under
# .github/workflows call this script, so a contributor runs exactly what
# CI runs.
#
#   sh scripts/check.sh           the PR tier
#   sh scripts/check.sh release   the PR tier, then the release build, whose
#                                 binary is under 80 MB (NFR-8) and holds
#                                 the pages, and the embedded data read-only;
#                                 the pages built twice, equal byte for byte
#                                 and to those of the binary,
#                                 and their SBOM in target/sbom/
#   sh scripts/check.sh audit     the known advisories, of crates and of the
#                                 packages of frontend/ (the daily audit
#                                 workflow)
#   sh scripts/check.sh miri      the pure unit tests of vfs under Miri
#                                 (the nightly workflow)
#   sh scripts/check.sh kills     the forced-kill loops and the recovery
#                                 time of a large account (the nightly
#                                 workflow)
#   sh scripts/check.sh powerloss the power cuts through LazyFS (the
#                                 release workflow)
#   sh scripts/check.sh fuzz      every fuzz target of fuzz/ for
#                                 TABELLARIUS_FUZZ_SECONDS seconds each
#                                 (600 unless set; the nightly workflow)
#   sh scripts/check.sh startup   the start of the release binary on the
#                                 reference data set, against the limit of
#                                 NFR-7 (the nightly workflow)
#   sh scripts/check.sh cost      the time and the memory the worst messages
#                                 take in each step that looks at them, up to
#                                 what the spam filter makes of them, against
#                                 the bounds of each (the nightly workflow)
#   sh scripts/check.sh corpus    the points of the content layer on the
#                                 messages of crates/spam/tests/corpus, with
#                                 the shares in Junk, and those with all the
#                                 layers, by what an account learned, and
#                                 what is told of who writes those of
#                                 crates/spam/tests/relationship_corpus (the
#                                 nightly workflow; the PR tier runs the
#                                 tests without them)
#   sh scripts/check.sh throughput
#                                 the deliveries two cores sustain, against
#                                 the rate of NFR-4 (the nightly workflow)
#   sh scripts/check.sh latency   what a search takes in an account of
#                                 50,000 messages, against the limits of
#                                 NFR-6, a client that comes back to a
#                                 Mailbox of as many, and a page of a Delivery
#                                 history of a million records (the nightly
#                                 workflow)
#   sh scripts/check.sh burst     the memory of the release binary under a
#                                 burst of mail on port 25, against the
#                                 ceiling of NFR-2, also when no nameserver
#                                 answers, whether the costliest mail of
#                                 one address keeps that of others waiting,
#                                 what a server does whose filter has no
#                                 thread left, and whether messages are read
#                                 beside mail that keeps coming, and submitted
#                                 beside the burst (the nightly workflow)
#   sh scripts/check.sh sign-ins  what a flood of guesses leaves of the
#                                 release binary on two cores, against NFR-2
#                                 and NFR-3, whether an application submits
#                                 meanwhile, and whether the time of a
#                                 refusal tells which addresses have an
#                                 account (the nightly workflow)
#   sh scripts/check.sh memory    the memory of the release binary while the
#                                 reference load does nothing, against the
#                                 ceiling of NFR-1 (the nightly workflow)
#   sh scripts/check.sh cov       line coverage of the workspace tests,
#                                 written to target/coverage/ (the nightly
#                                 workflow)
#
# The PR tier builds, checks formatting, runs clippy and rustdoc with
# warnings denied, runs every test and cargo deny, all against the
# committed Cargo.lock, does the same for the fuzz crate against
# fuzz/Cargo.lock, which every tier derives from Cargo.lock (see
# derive_fuzz_lock below), checks the types, the tests, the advisories and the
# licenses of the pages of frontend/, clicks in them in a browser, runs typos
# over the tree and a short smoke of every fuzz target, then lints the
# workflows with zizmor and actionlint. It starts with the tests of the Python
# scripts, in a container without a network: those of scripts/vendor_password_list.py must never reach the
# service it downloads from.
# Build output, the crate registry and the cargo-deny advisory database
# live in the tabellarius-target, tabellarius-cargo-registry and
# tabellarius-advisory-db volumes, so reruns are incremental; with
# TABELLARIUS_CACHE_DIR set to an absolute host directory, its target,
# cargo-registry and advisory-db subdirectories are bind-mounted in their
# place, which is what the workflows cache between hosted runs (incremental
# compilation is then off, since its files would only grow the cache).
# TABELLARIUS_TARGET_VOLUME names another build-output volume, so that two
# work trees checked at once neither wait for nor rebuild each other. The
# toolchain is the CI image's own, never a volume, so it cannot drift from
# the pin.
#
# Every tier needs network access: the advisory database is fetched on each
# run, and the cargo-deny fixtures resolve their crates.io metadata.
#
# Every container gets a size-capped tmpfs at /small-fs, named by
# TABELLARIUS_SMALL_FS, for the full-disk tests; TABELLARIUS_REQUIRE_SMALL_FS
# makes them fail rather than skip without it.
#
# The kills tier runs TABELLARIUS_KILLS forced kills (20 unless set) of
# mixed writes, as many of account creations, of deliveries, of inbound
# messages, of their fan-out, of submitted mail with the attempts to deliver
# it, of the deliveries to other servers, of an account that learns, of the
# learner that reads what its User moves, of the server while it receives mail
# on port 25 and while applications submit some, stops a learner anywhere in
# the random commands of TABELLARIUS_LEARNER_SEEDS clients (400 unless set),
# and times the recovery of an account of
# TABELLARIUS_RECOVERY_BYTES of blobs (32 MiB unless set); the powerloss tier runs
# TABELLARIUS_POWER_CUTS power cuts (5 unless set) of mixed writes, as many
# of submitted mail, and as many of the server while it receives mail, in a privileged container of the
# image built from
# docker/powerloss.Dockerfile, which adds LazyFS to the CI image.
# TABELLARIUS_DURABILITY_SEED_OVERRIDE replays the draws of an earlier run.
#
# Miri and cargo-fuzz need a nightly toolchain, pinned below and installed
# into the throwaway container on each run, so the CI image keeps only the
# stable pin. Tests that call into SQLite's or aws-lc's C code are marked
# `cfg_attr(miri, ignore)`; integration tests are not run under Miri. Each
# fuzz target starts from its committed seeds (fuzz/seeds/<target>) and
# adds what it finds to fuzz/corpus/<target>, which stays on the machine
# (git ignores it) and which the nightly workflow carries from one night to
# the next in its cache; a crash, or an input slower than
# FUZZ_INPUT_TIMEOUT, fails the tier after every target ran, with the input
# saved under fuzz/artifacts/<target>.
#
# On a Linux host the containers run as root; the derived fuzz lock file,
# the fuzzing corpus and artifacts and the coverage report they leave in the
# work tree are handed back to the caller's user and group when the
# container exits.
set -eu

TIER=${1:-pr}
HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$HERE" && (pwd -W 2>/dev/null || pwd))
export MSYS_NO_PATHCONV=1

ZIZMOR=ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516
MIRI_TOOLCHAIN=nightly-2026-12-18
ACTIONLINT=rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667

SMALL_FS_BYTES=67108864
# The forced-kill loop runs part of its nearly full runs on a loop-mounted
# ext4 volume of this size, so ENOSPC comes from a real file system's
# writeback and not only from tmpfs.
EXT4_FS_BYTES=67108864
DURABILITY_TEST='cargo test -p tabellarius-store --features test-families --test durability --locked -- --ignored --nocapture --test-threads=1'
ACCOUNT_KILLS_TEST='cargo test -p tabellarius-directory --test durability --locked -- --ignored --nocapture --exact'
ACCOUNT_KILLS=accounts_survive_forced_kills
DELIVERY_KILLS_TEST='cargo test -p tabellarius-delivery --test durability --locked -- --ignored --nocapture --exact'
DELIVERY_KILLS=deliveries_survive_forced_kills
SUBMISSION_KILLS_TEST='cargo test -p tabellarius-delivery --test submission_durability --locked -- --ignored --nocapture --exact'
SUBMISSION_KILLS=submissions_survive_forced_kills
SUBMISSION_POWER_CUTS=submissions_survive_power_cuts
OUTBOUND_KILLS_TEST='cargo test -p tabellarius-smtp --test outbound_durability --locked -- --ignored --nocapture --exact'
OUTBOUND_KILLS=outbound_mail_survives_forced_kills
FAN_OUT_KILLS_TEST='cargo test -p tabellarius-delivery --test fan_out_durability --locked -- --ignored --nocapture --exact'
FAN_OUT_KILLS=fanned_out_mail_survives_forced_kills
# The room for the data set of the startup tier.
STARTUP_DATA_BYTES=8589934592
CORPUS_TEST=each_message_has_the_signals_it_is_there_for
JOINED_TESTS="no_honest_message_is_in_junk_for_what_an_account_learned an_account_with_enough_examples_finds_more_spam"
WHO_WRITES_TEST=each_message_has_the_warnings_it_is_there_for
THROUGHPUT_TEST=the_pipeline_sustains_the_required_rate
THROUGHPUT_WITHOUT_DNS=a_silent_nameserver_does_not_have_the_mail_pile_up
# NFR-4 states its rate for this many cores.
THROUGHPUT_CPUS=2
# The release binary of the tiers that start it. It reads the resolv.conf of no
# host, whose nameservers would lead it to the real reputation services; the
# tests refuse to start another one.
TEST_SERVER_BUILD='env TABELLARIUS_RESOLV_CONF=/nonexistent/resolv.conf cargo build -p tabellarius --release --locked'
# What the unit tells the server: the cap on the arenas of the allocator.
UNIT_ENVIRONMENT=$(sed -n 's/^Environment=//p' "$ROOT/dist/tabellarius.service")
LATENCY_TEST=a_search_of_a_large_account_is_quick_enough
RESYNC_LATENCY_TEST=a_client_is_soon_back_in_step_with_a_large_mailbox
HISTORY_LATENCY_TEST=a_page_comes_within_a_second_over_a_million_records
# The cores of the reference host.
LATENCY_CPUS=2
# The room for the messages before they are moved to the disk.
LATENCY_DATA=2g
LEARNING_KILLS_TEST='cargo test -p tabellarius-spam --test durability --locked -- --ignored --nocapture --exact'
LEARNING_KILLS=what_an_account_learned_survives_forced_kills
MOVES_KILLS_TEST='cargo test -p tabellarius-spam --test learner_durability --locked -- --ignored --nocapture --exact'
MOVES_KILLS=what_was_moved_is_learned_whatever_kills_there_are
MOVES_TEST='cargo test -p tabellarius-spam --test learning --locked -- --nocapture --exact'
MOVES_SAID=what_is_learned_is_what_was_said_however_it_is_read
MOVES_PAST_A_DAY=moves_past_a_day_beside_what_nobody_moved_say_what_they_are
QUEUE_KILLS_TEST='cargo test -p tabellarius-queue --test durability --locked -- --ignored --nocapture --exact'
QUEUE_KILLS=inbound_records_survive_forced_kills
STARTUP_TEST=the_server_accepts_in_time_on_the_reference_data_set
SENDER_COST=the_largest_message_with_the_most_signatures_costs_little
HEADER_COST=the_header_with_the_most_to_compare_costs_little
HASH_COST=the_header_with_the_most_to_hash_costs_little
LEARNED_COST=an_account_at_its_bounds_costs_little
FLOOD_COST=a_flood_of_costly_messages_has_no_forged_one_accepted
FILES_COST=the_files_of_the_largest_messages_are_judged_in_time
FILES_LOAD=the_layer_is_in_time_for_many_recipients_under_load
# Followed by two colons and the name of a test: these start the server and
# send it mail.
MAIL_TEST='cargo test -p tabellarius --lib --locked -- --ignored --nocapture --exact process_tests::inbound'
MAIL_KILLS=received_mail_survives_forced_kills
SUBMITTED_KILLS=submitted_mail_survives_forced_kills
MAIL_POWER_CUTS=received_mail_survives_power_cuts
MAIL_BURST=a_burst_of_mail_stays_within_the_memory_ceiling
MAIL_BURST_WITHOUT_DNS=a_burst_that_waits_for_a_silent_nameserver_stays_within_the_memory_ceiling
CONTENT_TEST='cargo test -p tabellarius --lib --locked -- --ignored --nocapture --exact content_tests'
MAIL_COSTLY=costly_mail_of_one_address_keeps_no_mail_of_others_waiting
MAIL_ENDLESS=a_server_without_threads_stops_and_starts_with_them_again
READ_BESIDE_MAIL=what_is_read_is_served_whatever_mail_keeps_coming
# The same for those that sign in to it.
SIGN_IN_TEST='cargo test -p tabellarius --lib --locked -- --ignored --nocapture --exact process_tests::imap::limits'
SIGN_IN_FLOOD=a_flood_of_guesses_leaves_the_server_to_the_others
SIGN_IN_TIMES=an_unknown_address_is_refused_in_the_time_of_a_wrong_password
# NFR-3 states the flood for this many cores, which the guessers share here.
SIGN_IN_CPUS=2

# Followed by two colons and the name of a test, too.
MEMORY_TEST='cargo test -p tabellarius --lib --locked -- --ignored --nocapture --exact process_tests::imap::memory'
IDLE_MEMORY=the_idle_reference_load_stays_within_the_memory_ceiling
PR_FUZZ_SECONDS=30
# libFuzzer reports an input running longer than this many seconds as a
# timeout, a failure with the input saved. Its default, 1200, would let one
# slow input eat a PR smoke or the nightly job; the slowest targets
# (vfs_pages and vfs_wal open a database per input) take milliseconds an
# input under ASan, so this only catches a hang, and it stays below the PR
# smoke's length so a hang there is reported rather than cut short. It is the
# time of the clock: a hosted runner that stalled took 11 seconds for a page
# of crossed_pages, which judges by itself the processor time of its inputs.
FUZZ_INPUT_TIMEOUT=25

# Exits unless $2, the value of the setting $1, is a whole number of
# seconds above zero.
require_seconds() {
  case $2 in
    '' | 0* | *[!0-9]*)
      echo "$1 must be a whole number of seconds above zero, not '$2'" >&2
      exit 2
      ;;
  esac
}

HOST_OWNER=''
if ! (cd "$HERE" && pwd -W) >/dev/null 2>&1 && [ "$(id -u)" != 0 ]; then
  HOST_OWNER="$(id -u):$(id -g)"
fi
# Prefixed to every container script: on exit, the outputs written into the
# bind-mounted tree go back to TABELLARIUS_HOST_OWNER when it is set.
GIVE_BACK='if [ -n "${TABELLARIUS_HOST_OWNER:-}" ]; then
  trap '"'"'for output in fuzz/Cargo.lock fuzz/corpus fuzz/artifacts target/coverage target/sbom; do
    if [ -e "$output" ]; then chown -R "$TABELLARIUS_HOST_OWNER" "$output"; fi
  done'"'"' EXIT
fi
'
# Also prefixed to every container script. fuzz/Cargo.lock is not committed:
# two committed lock files drifted apart under Dependabot, which resolves
# each on its own, so the fuzz targets would no longer exercise the crate
# versions the server ships. The fuzz lock is the root lock completed for
# the fuzz crate: `cargo update --workspace` keeps every root entry the fuzz
# graph uses at its version, adds the fuzz-only crates and drops the rest.
# Every tier that reads it calls this first; the steps after it stay
# --locked.
DERIVE_FUZZ_LOCK='derive_fuzz_lock() {
  cp Cargo.lock fuzz/Cargo.lock
  cargo update --quiet --manifest-path fuzz/Cargo.toml --workspace
}
'

# Also prefixed to every container script. A cache restored by the CI
# runner hands the cargo-deny advisory clones to the runner's user, not to
# the container's root, and git then refuses to fetch into them ("dubious
# ownership"). The clones are this script's own cache, so each one present
# is marked safe in the container's throwaway global git config, from
# outside /work: the .git file of a linked work tree names a path of the
# host, and git refuses to run there.
TRUST_ADVISORY_DBS='for clone in /usr/local/cargo/advisory-dbs/*/; do
  if [ -d "$clone" ]; then git -C / config --global --add safe.directory "${clone%/}"; fi
done
'

# Also prefixed to every container script: puts a copy of frontend/ in the new
# directory $1, with the documents and the catalog its tests read, and installs
# its packages there: none is ever in the work tree.
COPY_FRONTEND='copy_frontend() {
  mkdir "$1"
  tar -cf - --exclude=node_modules --exclude=dist frontend docs/prd/ux-designs crates/types/catalog | tar -xf - -C "$1"
  CI=true pnpm --dir "$1/frontend" install --frozen-lockfile
}
'

# Also prefixed to every container script: runs the test command after `--`
# and fails unless each name before it matched a test that ran, since cargo
# test passes when a filter matches none, or one that is ignored.
RUN_TESTS_NAMED='run_tests_named() {
  names=""
  while [ "$1" != -- ]; do names="$names $1"; shift; done
  shift
  rm -f /tmp/tests.failed
  { "$@" || touch /tmp/tests.failed; } | tee /tmp/tests.log
  if [ -e /tmp/tests.failed ]; then return 1; fi
  for name in $names; do
    if ! grep -q "^test [^ ]*$name" /tmp/tests.log; then
      echo "no test matches the name $name" >&2
      return 1
    fi
    if grep -q "^test [^ ]*$name.* \.\.\. ignored" /tmp/tests.log; then
      echo "a test that matches the name $name was ignored" >&2
      return 1
    fi
  done
}
'

# Also prefixed to every container script. The compiler reads a file it
# includes whole, in one read, and Docker Desktop refuses that of the list of
# breached passwords over the mount now and then, when its memory is in pieces
# ("Cannot allocate memory"). The list is read here in small pieces into a
# tmpfs that takes its place, with the date of the file, by which cargo knows
# that it did not change.
COPY_LARGE_DATA='for file in /large-data/*; do
  dd if="$file" of="/work/crates/auth/data/${file##*/}" bs=64k status=none
  touch -r "$file" "/work/crates/auth/data/${file##*/}"
done
'

if [ -n "${TABELLARIUS_CACHE_DIR:-}" ]; then
  mkdir -p "$TABELLARIUS_CACHE_DIR/target" "$TABELLARIUS_CACHE_DIR/cargo-registry" \
    "$TABELLARIUS_CACHE_DIR/advisory-db"
  CACHE=$(cd "$TABELLARIUS_CACHE_DIR" && (pwd -W 2>/dev/null || pwd))
  TARGET_MOUNT=$CACHE/target
  REGISTRY_MOUNT=$CACHE/cargo-registry
  ADVISORY_DB_MOUNT=$CACHE/advisory-db
  INCREMENTAL=0
else
  TARGET_MOUNT=${TABELLARIUS_TARGET_VOLUME:-tabellarius-target}
  REGISTRY_MOUNT=tabellarius-cargo-registry
  ADVISORY_DB_MOUNT=tabellarius-advisory-db
  INCREMENTAL=''
fi

# The .git of a linked work tree (`git worktree add`) is a file with a path
# of the host, which leads nowhere in a container. The container then gets
# the repository, read only, and TABELLARIUS_GIT_DIR says where in it the
# files of this work tree are kept: the hygiene test would skip otherwise.
GIT_MOUNT=''
GIT_DIRECTORY=''
if [ -f "$HERE/.git" ]; then
  LINKED=$(cd "$HERE" && git rev-parse --absolute-git-dir)
  GIT_MOUNT=$(cd "$LINKED/../.." && (pwd -W 2>/dev/null || pwd))
  GIT_DIRECTORY=/git/worktrees/$(basename "$LINKED")
fi

# Runs the script $1 in $IMAGE; further arguments go to docker run.
in_ci_image() {
  script=$1
  shift
  docker run --rm --platform linux/amd64 \
    -v "$ROOT:/work" \
    -v "$TARGET_MOUNT:/target" \
    -v "$REGISTRY_MOUNT:/usr/local/cargo/registry" \
    -v "$ADVISORY_DB_MOUNT:/usr/local/cargo/advisory-dbs" \
    -e CARGO_TARGET_DIR=/target \
    ${INCREMENTAL:+-e CARGO_INCREMENTAL=$INCREMENTAL} \
    ${GIT_MOUNT:+-v "$GIT_MOUNT:/git:ro" -e "TABELLARIUS_GIT_DIR=$GIT_DIRECTORY"} \
    -e TABELLARIUS_HOST_OWNER="$HOST_OWNER" \
    -v "$ROOT/crates/auth/data:/large-data:ro" \
    --mount type=tmpfs,destination=/work/crates/auth/data \
    --mount "type=tmpfs,destination=/small-fs,tmpfs-size=$SMALL_FS_BYTES" \
    -e TABELLARIUS_SMALL_FS=/small-fs \
    -e TABELLARIUS_REQUIRE_SMALL_FS=1 \
    -e TABELLARIUS_DURABILITY_SEED_OVERRIDE \
    -e CI \
    "$@" \
    -w /work "$IMAGE" sh -euc "$COPY_LARGE_DATA$GIVE_BACK$TRUST_ADVISORY_DBS$DERIVE_FUZZ_LOCK$COPY_FRONTEND$RUN_TESTS_NAMED$script"
}

# Runs every fuzz target for $2 seconds (the setting $1) on the pinned
# nightly, as many at once as half the processors, so that each keeps one to
# itself. A target's output is printed whole when it ends.
fuzz_targets() {
  require_seconds "$1" "$2"
  in_ci_image "
    rustup toolchain install --no-self-update $MIRI_TOOLCHAIN --profile minimal
    derive_fuzz_lock
    cargo +$MIRI_TOOLCHAIN fetch --manifest-path fuzz/Cargo.toml --locked
    cargo +$MIRI_TOOLCHAIN fuzz build --target x86_64-unknown-linux-gnu --target-dir /target/fuzz
    targets=\$(cargo +$MIRI_TOOLCHAIN fuzz list)
    if [ -z \"\$targets\" ]; then
      echo 'cargo fuzz list found no target' >&2
      exit 1
    fi
    mkdir /tmp/fuzz
    printf '%s\n' \$targets | xargs -P \$(((\$(nproc) + 1) / 2)) -I '{}' sh -c '
      mkdir -p fuzz/corpus/{}
      if cargo +$MIRI_TOOLCHAIN fuzz run --target x86_64-unknown-linux-gnu \
          --target-dir /target/fuzz {} fuzz/corpus/{} fuzz/seeds/{} \
          -- -max_total_time=$2 -timeout=$FUZZ_INPUT_TIMEOUT > /tmp/fuzz/{}.log 2>&1
      then touch /tmp/fuzz/{}.passed
      fi
      flock /tmp/fuzz cat /tmp/fuzz/{}.log'
    failed=''
    for target in \$targets; do
      if [ ! -e /tmp/fuzz/\$target.passed ]; then failed=\"\$failed \$target\"; fi
    done
    if [ -n \"\$failed\" ]; then
      echo \"fuzz targets that failed:\$failed; inputs under fuzz/artifacts/\" >&2
      exit 1
    fi
  "
}

# Clicks in the pages of frontend/, built as they are shipped, in the Chromium of
# the image of the e2e harness: no package of frontend/ has a page to click in. The
# packages come from the CI image, which has pnpm. A copy that is cut short is none
# that tar takes.
test_pages_in_browser() {
  BROWSER_DIR=$(cd "$HERE/tests/e2e/browser" && (pwd -W 2>/dev/null || pwd))
  docker build --platform linux/amd64 -t "$BROWSER_IMAGE" "$BROWSER_DIR"
  in_ci_image '
    {
      copy_frontend /tmp/pages
      pnpm --dir /tmp/pages/frontend --filter @tabellarius/admin run build
    } >&2
    tar -cf - -C /tmp/pages/frontend .
  ' | docker run --rm --interactive --platform linux/amd64 --network none --shm-size=1g \
    "$BROWSER_IMAGE" sh -euc '
      mkdir /tmp/pages
      tar -xf - -C /tmp/pages
      cd /tmp/pages
      node node_modules/vitest/vitest.mjs run'
}

pr_tier() {
  in_ci_image 'python3 -B -m unittest discover -s scripts/tests' --network none
  # The workspace tests read fuzz/Cargo.lock and run cargo deny on the fuzz
  # crate, so the lock is derived before them.
  in_ci_image '
    derive_fuzz_lock
    cargo build --workspace --all-targets --locked
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
    cargo test --workspace --locked
    cargo deny --locked check
    cargo fmt --manifest-path fuzz/Cargo.toml --check
    cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
    cargo test --manifest-path fuzz/Cargo.toml --locked
    cargo deny --locked --config fuzz/deny.toml --manifest-path fuzz/Cargo.toml check
    typos
  '
  in_ci_image '
    copy_frontend /tmp/pages
    pnpm --dir /tmp/pages/frontend run check
    pnpm --dir /tmp/pages/frontend run test
    pnpm --dir /tmp/pages/frontend audit
    pnpm --dir /tmp/pages/frontend --recursive licenses list --json > /tmp/all.json
    pnpm --dir /tmp/pages/frontend --recursive licenses list --json --prod > /tmp/shipped.json
    python3 -B scripts/check_npm_licenses.py /tmp/all.json /tmp/shipped.json
    pnpm --dir /tmp/pages/frontend --filter @tabellarius/admin run build
    diff dist/pages-licenses.md /tmp/pages/frontend/admin/dist/licenses.md
  '
  test_pages_in_browser
  fuzz_targets PR_FUZZ_SECONDS "$PR_FUZZ_SECONDS"
  docker run --rm -v "$ROOT:/work:ro" -w /work "$ZIZMOR" --offline .github
  docker run --rm -v "$ROOT:/work:ro" -w /work "$ACTIONLINT"
}

BROWSER_IMAGE=tabellarius-browser:local
LEARNER_SEEDS=${TABELLARIUS_LEARNER_SEEDS:-400}

case $TIER in
  pr|release|audit|miri|kills|powerloss|fuzz|startup|cost|corpus|throughput|latency|burst|sign-ins|memory|cov) ;;
  *)
    echo "usage: sh scripts/check.sh [pr|release|audit|miri|kills|powerloss|fuzz|startup|cost|corpus|throughput|latency|burst|sign-ins|memory|cov]" >&2
    exit 2
    ;;
esac

IMAGE=$(sh "$HERE/scripts/ci-image.sh")

case $TIER in
  pr)
    pr_tier
    ;;
  release)
    pr_tier
    # The release binary starts: it refuses to when a test-only feature
    # reached the build.
    in_ci_image '
      cargo build --workspace --release --locked
      /target/release/tabellarius --version'
    in_ci_image '
      for copy in /tmp/pages /tmp/pages-again; do
        copy_frontend "$copy"
        pnpm --dir "$copy/frontend" --filter @tabellarius/admin run build
      done
      diff -r /tmp/pages/frontend/admin/dist /tmp/pages-again/frontend/admin/dist
      echo "two builds of the pages are equal"
      python3 -B scripts/check_release_binary.py /target/release/tabellarius /tmp/pages/frontend/admin/dist
      mkdir -p target/sbom
      pnpm --dir /tmp/pages/frontend sbom --prod --sbom-format cyclonedx > target/sbom/frontend.cdx.json
      grep -q "\"purl\": \"pkg:npm/svelte@" target/sbom/frontend.cdx.json'
    ;;
  audit)
    in_ci_image '
      derive_fuzz_lock
      cargo audit --deny warnings
      cargo audit --deny warnings --file fuzz/Cargo.lock
      copy_frontend /tmp/pages
      pnpm --dir /tmp/pages/frontend audit
    '
    ;;
  miri)
    in_ci_image "
      rustup toolchain install --no-self-update $MIRI_TOOLCHAIN --profile minimal --component miri,rust-src
      cargo +$MIRI_TOOLCHAIN miri test -p tabellarius-vfs --lib --locked
    "
    ;;
  kills)
    in_ci_image "
      truncate -s $EXT4_FS_BYTES /tmp/ext4.img
      mkfs.ext4 -q -F -m 0 /tmp/ext4.img
      mkdir -p /ext4-fs
      mount -o loop /tmp/ext4.img /ext4-fs
      run_tests_named forced_kills the_recovery_time -- \
        $DURABILITY_TEST forced_kills the_recovery_time
      run_tests_named $ACCOUNT_KILLS -- $ACCOUNT_KILLS_TEST $ACCOUNT_KILLS
      run_tests_named $QUEUE_KILLS -- $QUEUE_KILLS_TEST $QUEUE_KILLS
      run_tests_named $DELIVERY_KILLS -- $DELIVERY_KILLS_TEST $DELIVERY_KILLS
      run_tests_named $FAN_OUT_KILLS -- $FAN_OUT_KILLS_TEST $FAN_OUT_KILLS
      run_tests_named $SUBMISSION_KILLS -- $SUBMISSION_KILLS_TEST $SUBMISSION_KILLS
      run_tests_named $OUTBOUND_KILLS -- $OUTBOUND_KILLS_TEST $OUTBOUND_KILLS
      run_tests_named $LEARNING_KILLS -- $LEARNING_KILLS_TEST $LEARNING_KILLS
      run_tests_named $MOVES_KILLS -- $MOVES_KILLS_TEST $MOVES_KILLS
      export TABELLARIUS_LEARNER_SEEDS=$LEARNER_SEEDS
      run_tests_named $MOVES_SAID $MOVES_PAST_A_DAY -- $MOVES_TEST $MOVES_SAID $MOVES_PAST_A_DAY
      run_tests_named $MAIL_KILLS -- $MAIL_TEST::$MAIL_KILLS
      run_tests_named $SUBMITTED_KILLS -- $MAIL_TEST::submitted::$SUBMITTED_KILLS" \
      --privileged -e TABELLARIUS_EXT4_FS=/ext4-fs -e TABELLARIUS_REQUIRE_EXT4_FS=1 \
      -e TABELLARIUS_KILLS -e TABELLARIUS_RECOVERY_BYTES
    ;;
  powerloss)
    DOCKER_DIR=$(cd "$HERE/docker" && (pwd -W 2>/dev/null || pwd))
    POWERLOSS_IMAGE=tabellarius-powerloss:local
    docker build --platform linux/amd64 --build-arg "BUILD_IMAGE=$IMAGE" \
      -t "$POWERLOSS_IMAGE" -f "$DOCKER_DIR/powerloss.Dockerfile" "$DOCKER_DIR" >&2
    IMAGE=$POWERLOSS_IMAGE
    in_ci_image "
      run_tests_named power_cuts -- $DURABILITY_TEST power_cuts
      run_tests_named $SUBMISSION_POWER_CUTS -- $SUBMISSION_KILLS_TEST $SUBMISSION_POWER_CUTS
      run_tests_named $MAIL_POWER_CUTS -- $MAIL_TEST::$MAIL_POWER_CUTS" \
      --privileged --device /dev/fuse -e TABELLARIUS_POWER_CUTS
    ;;
  fuzz)
    fuzz_targets TABELLARIUS_FUZZ_SECONDS "${TABELLARIUS_FUZZ_SECONDS:-600}"
    ;;
  startup)
    # The harness of the process tests runs the binary the variable names.
    # The test itself is built for release and has its files in memory: it
    # delivers half a million messages, each synced, which takes minutes that
    # way and hours on a disk.
    in_ci_image "
      $TEST_SERVER_BUILD
      export TABELLARIUS_SERVER_BINARY=/target/release/tabellarius
      run_tests_named $STARTUP_TEST -- \
        cargo test -p tabellarius --release --lib --locked -- --ignored --nocapture --exact \
          process_tests::$STARTUP_TEST" \
      --mount "type=tmpfs,destination=/tmp,tmpfs-size=$STARTUP_DATA_BYTES"
    ;;
  cost)
    in_ci_image '
      for of in mime:cost mime:markup_cost mime:file_cost spam:content_cost \
        spam:crossed_cost; do
        test=${of#*:}
        cargo test -p tabellarius-${of%:*} --release --test $test --locked -- --ignored --nocapture \
          | tee /tmp/cost.log
        if ! grep -q "^test result: ok\. 1 passed" /tmp/cost.log; then
          echo "the test $test failed or did not run" >&2
          exit 1
        fi
      done' -e TABELLARIUS_CROSSED_SECONDS
    for test in $SENDER_COST $HEADER_COST $HASH_COST $FLOOD_COST; do
      in_ci_image "
        run_tests_named $test -- \
          cargo test -p tabellarius-spam --release --lib --locked -- \
            --ignored --nocapture --exact authentication::tests::$test"
    done
    for test in $FILES_COST $FILES_LOAD; do
      in_ci_image "
        run_tests_named $test -- \
          cargo test -p tabellarius-spam --release --lib --locked -- \
            --ignored --nocapture --exact files::tests::$test"
    done
    in_ci_image "
      run_tests_named $LEARNED_COST -- \
        cargo test -p tabellarius-spam --release --lib --locked -- \
          --ignored --nocapture --exact statistics::layer::tests::$LEARNED_COST"
    ;;
  corpus)
    in_ci_image "
      run_tests_named $CORPUS_TEST -- \
        cargo test -p tabellarius-spam --test corpus --locked -- \
          --nocapture --exact $CORPUS_TEST
      run_tests_named $JOINED_TESTS -- \
        cargo test -p tabellarius-spam --lib --locked -- \
          --nocapture statistics::joined_tests
      run_tests_named $WHO_WRITES_TEST -- \
        cargo test -p tabellarius-spam --lib --locked -- \
          --nocapture --exact relationship::tests::corpus::$WHO_WRITES_TEST"
    ;;
  throughput)
    in_ci_image "cargo build -p tabellarius-delivery --release --tests --locked"
    for test in $THROUGHPUT_TEST $THROUGHPUT_WITHOUT_DNS; do
      in_ci_image "
        export $UNIT_ENVIRONMENT
        run_tests_named $test -- \
          cargo test -p tabellarius-delivery --release --test throughput --locked -- \
            --ignored --nocapture --exact $test" \
        --cpus "$THROUGHPUT_CPUS"
    done
    ;;
  latency)
    in_ci_image "cargo build -p tabellarius-search -p tabellarius-imap -p tabellarius-queue --release --tests --locked"
    in_ci_image "
      run_tests_named $LATENCY_TEST -- \
        cargo test -p tabellarius-search --release --test latency --locked -- \
          --ignored --nocapture --exact $LATENCY_TEST
      run_tests_named $RESYNC_LATENCY_TEST -- \
        cargo test -p tabellarius-imap --release --test latency --locked -- \
          --ignored --nocapture --exact $RESYNC_LATENCY_TEST
      run_tests_named $HISTORY_LATENCY_TEST -- \
        cargo test -p tabellarius-queue --release --lib --locked -- \
          --ignored --nocapture --exact tests::history::$HISTORY_LATENCY_TEST" \
      --cpus "$LATENCY_CPUS" --shm-size "$LATENCY_DATA"
    ;;
  burst)
    in_ci_image "
      $TEST_SERVER_BUILD
      export TABELLARIUS_SERVER_BINARY=/target/release/tabellarius
      run_tests_named $MAIL_BURST -- $MAIL_TEST::$MAIL_BURST
      run_tests_named $MAIL_BURST_WITHOUT_DNS -- $MAIL_TEST::$MAIL_BURST_WITHOUT_DNS
      run_tests_named $MAIL_COSTLY -- $MAIL_TEST::costly::$MAIL_COSTLY
      run_tests_named $MAIL_ENDLESS -- $MAIL_TEST::endless::$MAIL_ENDLESS
      run_tests_named $READ_BESIDE_MAIL -- $CONTENT_TEST::$READ_BESIDE_MAIL"
    ;;
  sign-ins)
    in_ci_image "
      $TEST_SERVER_BUILD
      cargo test -p tabellarius --lib --locked --no-run"
    in_ci_image "
      export TABELLARIUS_SERVER_BINARY=/target/release/tabellarius
      run_tests_named $SIGN_IN_FLOOD -- $SIGN_IN_TEST::$SIGN_IN_FLOOD
      run_tests_named $SIGN_IN_TIMES -- $SIGN_IN_TEST::$SIGN_IN_TIMES" \
      --cpus "$SIGN_IN_CPUS"
    ;;
  memory)
    in_ci_image "
      $TEST_SERVER_BUILD
      export TABELLARIUS_SERVER_BINARY=/target/release/tabellarius
      run_tests_named $IDLE_MEMORY -- $MEMORY_TEST::$IDLE_MEMORY"
    ;;
  cov)
    # Per crate: the lines found (LF) and hit (LH) of the lcov records whose
    # source file (SF) lies under crates/<name>/ or third_party/<name>/; the
    # total counts every record. A report without a crate or without a line
    # fails the tier.
    in_ci_image '
      derive_fuzz_lock
      mkdir -p target/coverage
      cargo llvm-cov --workspace --locked --lcov --output-path target/coverage/lcov.info
      rows='"'"'
        /^SF:/ { crate = ""; if ($2 ~ /\/(crates|third_party)\//) { crate = $2; sub(/^.*\/(crates|third_party)\//, "", crate); sub(/\/.*$/, "", crate) } }
        /^LF:/ { all_found += $2; if (crate != "") found[crate] += $2 }
        /^LH:/ { all_hit += $2; if (crate != "") hit[crate] += $2 }
        END {
          for (crate in found) print crate, found[crate], hit[crate] | "sort"
          close("sort")
          print "total", all_found + 0, all_hit + 0
        }
      '"'"'
      row='"'"'{ printf "| %s | %d | %d | %.1f%% |\n", $1, $2, $3, $2 ? 100 * $3 / $2 : 0 }'"'"'
      awk -F: "$rows" target/coverage/lcov.info > target/coverage/rows
      if ! grep -qv "^total " target/coverage/rows; then
        echo "the coverage report names no crate" >&2
        exit 1
      fi
      if ! grep -q "^total [1-9]" target/coverage/rows; then
        echo "the coverage report counts no line" >&2
        exit 1
      fi
      {
        echo "| Crate | Lines | Covered | Line coverage |"
        echo "| --- | ---: | ---: | ---: |"
        awk "$row" target/coverage/rows
      } > target/coverage/summary.md
      cat target/coverage/summary.md
    '
    ;;
esac
