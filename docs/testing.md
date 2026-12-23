# Testing

How Tabellarius is tested, for contributors. `sh scripts/check.sh` is the single gate: every tier below is one argument of that script, runs on Linux x86_64 in the CI image built from `docker/ci.Dockerfile`, and is what the workflows under `.github/workflows` run. On Windows, run it from Git Bash with Docker Desktop.

Author: Romain G.

## Tiers

| Tier | Command | Where CI runs it | What it runs |
| --- | --- | --- | --- |
| pr | `sh scripts/check.sh` | `pr.yml`, every pull request and push to `main` | On the workspace: `cargo build --all-targets`, `cargo fmt --check`, `cargo clippy -D warnings`, `cargo doc` with rustdoc warnings denied, `cargo test`, `cargo deny check`. On the fuzz crate: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo deny check` with `fuzz/deny.toml`. Then `typos`, a 30-second run of each fuzz target, and zizmor and actionlint on `.github/`. Every cargo step but `fmt` is `--locked` |
| release | `sh scripts/check.sh release` | `release.yml`, by hand | the pr tier, then `cargo build --workspace --release` and a start of the binary, which refuses to when a test-only feature reached the build |
| audit | `sh scripts/check.sh audit` | `audit.yml`, daily | `cargo audit --deny warnings` on `Cargo.lock` and on `fuzz/Cargo.lock`, derived first |
| miri | `sh scripts/check.sh miri` | `nightly.yml` | the unit tests of `vfs` under Miri (below) |
| kills | `sh scripts/check.sh kills` | `nightly.yml`, with 1,000 kills and a 5 GB account | the forced-kill loops of mixed writes, of account creations, of deliveries, of inbound messages, of their fan-out and of the server while it receives mail on port 25, and the recovery time of a large account (below) |
| powerloss | `sh scripts/check.sh powerloss` | `release.yml`, with 100 power cuts | the power cuts through LazyFS, of mixed writes and of the server while it receives mail (below) |
| fuzz | `sh scripts/check.sh fuzz` | `nightly.yml`, 600 seconds a target | every fuzz target for `TABELLARIUS_FUZZ_SECONDS` seconds each (below) |
| startup | `sh scripts/check.sh startup` | `nightly.yml` | the start of the release binary against the limit of NFR-7 (Process tests, below) |
| cost | `sh scripts/check.sh cost` | `nightly.yml` | the time and the memory the largest messages take to be read, against their bounds (Message reading tests, below) |
| throughput | `sh scripts/check.sh throughput` | `nightly.yml` | the deliveries two cores sustain, against the rate of NFR-4 (Delivery tests, below) |
| burst | `sh scripts/check.sh burst` | `nightly.yml` | the memory of the release binary under a burst of mail on port 25, against the ceiling of NFR-2, and whether the burst was carried (Tests of port 25, below) |
| cov | `sh scripts/check.sh cov` | `nightly.yml` | line coverage of the workspace tests with `cargo llvm-cov`, reported without a threshold (below) |
| e2e | `sh tests/e2e/run.sh smoke` | `nightly.yml` | the end-to-end harness: every service answers and the server under test runs |
| e2e | `sh tests/e2e/run.sh dns` | `nightly.yml` | the resolver and the verification of Hosted domains against the signed zones of the harness, and the server without a network (End-to-end harness, below) |
| e2e | `sh tests/e2e/run.sh acme` | `nightly.yml` | the server gets its certificate, and the one of a Hosted domain, from an ACME test CA over port 443 alone, then its own over port 80 alone; it serves the MTA-STS policy of the domain, verifies a name through a DNS record and renews a certificate that lasts two minutes (End-to-end harness, below) |
| e2e | `sh tests/e2e/run.sh mail` | `nightly.yml` | the peer MTA relays messages to the server in plaintext and over TLS, some of which hide another, and names its client as a Trusted relay; the client of OpenSSL sends one (End-to-end harness, below) |
| e2e | `sh tests/e2e/run.sh host` | `nightly.yml` | the procedure of `docs/operations/interim-host.md`, on a host that runs systemd (End-to-end harness, below) |
| e2e | `sh tests/e2e/run.sh online <nameserver>` | `nightly.yml` | the server validates the root zone over the Internet from its built-in root keys (End-to-end harness, below) |

The `pr.yml` workflow also runs the DCO check (`scripts/dco.sh`, described in `CONTRIBUTING.md`) on every pull request and every push to `main`. The jobs of the scheduled workflows, `nightly.yml` and `audit.yml`, carry `if: github.repository == 'Rwx-G/Tabellarius'` and run only in this repository, never on a fork's schedule; a workspace policy test requires that exact guard on every scheduled job.

Every tier needs network access: the advisory database is fetched on each run, and the `cargo deny` fixtures resolve their crates.io metadata.

### Build cache

Locally, build output, the crate registry and the advisory database persist in the Docker volumes `tabellarius-target`, `tabellarius-cargo-registry` and `tabellarius-advisory-db`, so reruns are incremental. With `TABELLARIUS_CACHE_DIR` set to an absolute host directory, its `target`, `cargo-registry` and `advisory-db` subdirectories are bind-mounted in their place and incremental compilation is off. The workflows set it and keep three actions caches, described at the top of `pr.yml`: the crate registry with the advisory database, keyed on `Cargo.lock` and `fuzz/Cargo.toml`; the build output, keyed on the stable and nightly toolchains, the CI image, `Cargo.lock` and `fuzz/Cargo.toml`; and the nightly fuzzing corpus. Only the pr gates of a push to `main` save the registry and build caches; pull requests and nightly jobs restore them. The toolchain is always the CI image's own, never a cache.

### Inside the container

`scripts/check.sh` passes into every container:

- a 64 MiB tmpfs at `/small-fs`, named by `TABELLARIUS_SMALL_FS`, with `TABELLARIUS_REQUIRE_SMALL_FS` set, so the full-disk tests fail rather than skip;
- the host's `CI`, under which the full-disk tests and the hygiene test fail where they would otherwise skip;
- in a linked work tree (`git worktree add`), the repository at `/git`, read only, with `TABELLARIUS_GIT_DIR`: the `.git` of such a tree leads nowhere in a container, and without them the hygiene test would skip;
- `TABELLARIUS_DURABILITY_SEED_OVERRIDE`, to replay a durability run;
- `TABELLARIUS_HOST_OWNER`, set by the script, not by hand: on a Linux host, where the containers run as root, the caller's uid and gid, to which an exit trap hands back `fuzz/corpus`, `fuzz/artifacts` and `target/coverage`. It is empty on Windows and when the caller is root.

### What the pr tier proves beyond the tests of each crate

- **Workspace policy** (`crates/tabellarius/tests/workspace_policy.rs`): the dependency edges against `layers.toml` and the architecture, the `unsafe` policy, the overflow checks the release build keeps in the parser crates, every member of the workspace being in the build context of the end-to-end harness, the commit scopes, the clippy bans, every crate that opens a connection to the outside having an entry in the egress registry, the op that delivers a message being built by `delivery` alone, the exact fork guard of every scheduled job, and the text-hygiene check. That check scans every file `git ls-files --cached --others --exclude-standard` lists, except `-text` files, and refuses a carriage return, an em dash or an emoji, naming the file and the line. It also refuses, for every file, a name Windows cannot hold (`nul`, `aux.rs`, a colon), since git could not check it out where the project is developed. Emoji are recognized from tables generated from Unicode 17.0, so text symbols such as a check mark or a warning sign without the emoji selector pass. Outside a git work tree the check skips with a message, unless `CI=true`, where it fails.
- **Files of `dist/`** (`crates/tabellarius/src/dist_tests.rs`): the systemd unit, the user, the data directory, the journal and the example of the bootstrap file agree with the constants and the protocols of the server, and so does what the procedure of the interim host says of them.
- **Supply chain** (`crates/tabellarius/tests/supply_chain.rs`): `cargo deny` on the fixture crates of `tests/fixtures/` that must fail and the one wrapper that must pass; exact pins; action and image hash pins; the CI image's tools, each verified by SHA-256; Dependabot coverage of every committed lock file, Dockerfile and Compose file; `fuzz/deny.toml` differing from the root policy only by its fuzz-only exceptions; the crates both lock files hold resolving to the same versions; and `THIRD_PARTY.md` against the tree.
- **`unsafe` register** (`crates/tabellarius/tests/unsafe_register.rs`): every item of `vfs` allowed `unsafe_code` has a row in `crates/vfs/UNSAFE.md`, and every row names an item that still has one.
- **Process tests** (`crates/tabellarius/src/process_tests.rs`): the server started as a process, watched from outside (below).
- **SMTP framing** (`third_party/smtp-proto-tab/tests/framing.rs`): 20,000 drawn sessions of commands, message data, chunks and wrong line ends give the same commands, texts and errors for every way tried to cut them into reads. A strict reader written for the test finds by itself where each line, message and chunk ends and what `DATA`, `BDAT`, `XCLIENT` and `XFORWARD` say, and it has to agree; the other commands it leaves to the parser. The session ends where the README of the fork has the server close it. The draws are the same on every run; the fuzz targets take over from there. `fuzz/tests/smtp_text.rs` holds the fork to the rest of the workspace on which characters a line of text may hold.
- **Replay property** (`crates/store` over its own and the test families, `crates/tabellarius/src/replay_tests.rs` over every family the binary registers): random op sequences, replayed onto empty `global.db`, `queue.db` and `account.db` stores, give identical logical dumps. The binary's test fails when a registered variant has no generator.
- **Golden fixtures and fuzz seeds**: every op variant and key format still encodes to its committed bytes, and every fuzz seed still parses as its target expects (below).
- **SMTP session** (`crates/smtp/tests/`): the session over a stream in memory, with a spool on disk and a clock the test sets. `tls.rs` has a real TLS client make the handshake after `STARTTLS`; the known ways to smuggle a second message are one table (`support/smuggling.rs`), which the end-to-end harness sends too, each sent here by `DATA` and by `BDAT`, in plaintext and over TLS. One test there uses a real socket on the loopback interface, where bytes may be there that the server does not see yet: it shows that none sent in plaintext after `STARTTLS` runs, whichever way they are refused. `relay.rs` holds `XFORWARD` to the lines the SMTP client of Postfix writes, and `XCLIENT`, which that client never sends, to the attributes of its document. `memory.rs` measures the private memory of sessions at their fullest, over TLS, against `SMTP_SESSION_BYTES`: with a record of data cut before its end, and with a handshake message that never ends, the longest `rustls` holds. The clients are `rustls` too, as the server is: that another implementation gets through is for the end-to-end tier.
- **`typos`**: over every file git does not ignore, hidden ones included. `_typos.toml` excludes only spike results, the generated sprint status, the binary fuzz inputs and a file of `smtp-proto-tab` whose texts upstream cut in the middle of words, and each ignored word or pattern names the false positive it covers.

## Seeds

Randomized tests print their seed when they fail and take it back from an environment variable, so a failure replays exactly.

- **Replay property tests.** Each draws a random seed per run. On failure it prints `rerun with TABELLARIUS_REPLAY_SEED=<seed>`. Rerun it inside the CI image, or on a Linux host with its tools:

  ```sh
  TABELLARIUS_REPLAY_SEED=<seed> cargo test -p tabellarius-store --lib --locked random_op_sequences_replayed_onto_empty_stores_give_identical_dumps
  TABELLARIUS_REPLAY_SEED=<seed> cargo test -p tabellarius --lib --locked random_ops_of_every_registered_variant_replay_to_the_same_dumps
  ```

  A value that is not a number fails the run rather than running another seed.

- **Any bytes delivered** (`crates/delivery/tests/deliver.rs`). It prints `rerun with TABELLARIUS_DELIVERY_SEED=<seed>`, and fails on a value that is not a number:

  ```sh
  TABELLARIUS_DELIVERY_SEED=<seed> cargo test -p tabellarius-delivery --test deliver --locked any_bytes_delivered_are_read_back_and_their_row_is_small
  ```

- **Forced kills and power cuts** (`crates/store/tests/durability.rs`). Children run mixed writes, maintenance (key rotation, re-seal, retirement) and, one run in three, a torn page or WAL frame write injected through the `vfs` `fault-injection` feature (test-only, refused in the binary graph by the workspace policy); part of the nearly full runs use a real ext4 volume. Each run prints `seed <seed> (replay with TABELLARIUS_DURABILITY_SEED_OVERRIDE=<seed>)`. `scripts/check.sh` passes that variable into the container, so the same draws replay with:

  ```sh
  TABELLARIUS_DURABILITY_SEED_OVERRIDE=<seed> sh scripts/check.sh kills
  ```

  The loops of account creations (`crates/directory/tests/durability.rs`), of deliveries (`crates/delivery/tests/durability.rs`), of inbound messages (`crates/queue/tests/durability.rs`), of their fan-out (`crates/delivery/tests/fan_out_durability.rs`) and of received mail (`crates/tabellarius/src/process_tests/inbound.rs`) print their own seeds in the same way and take them back from the same variable. The seed fixes when each kill lands, not what the child was doing then.

## Durability loop

The three durability tests are `#[ignore]`d in the pr tier and need the `test-families` feature. Each starts the test binary as a child process doing mixed writes (account and queue blobs with the rows naming them, removals, two-family batches, cross-store intent flows) while a thread of the child runs blob collection passes with a short grace. The child records every write it was told was durable in an fsynced side channel outside the data directory. After each kill or cut the parent checks that the store opens with no intent left open, every database passes `PRAGMA integrity_check`, every acknowledged write is present, every flow is complete with each follow-up applied exactly once, no row names a missing blob, and two collection passes with no grace leave exactly the blobs rows name. Part of the kills run on the nearly full tmpfs, where only errors caused by the lack of space are accepted.

A loop of its own creates accounts (`crates/directory/tests/durability.rs`), since `store` cannot depend on `directory`. Its child creates one account after the other through the directory, writing each address to a side channel before it asks and the id once it is answered, and it is killed while it creates or while it starts. After each kill the parent starts the directory and checks that no intent stays open, every account answered is there, every account has one store that passes `PRAGMA integrity_check` and holds one Mailbox of each role, no two Mailboxes of the server share a UIDVALIDITY, these are the same after every later kill, and the audit log verifies and has one entry for the creation of each account. A loop of 20 kills or more fails when none of them left an account without its store.

Another one delivers messages (`crates/delivery/tests/durability.rs`): its child delivers several at once to one account, some of them with the same bytes, while it collects blobs without a grace period. After each kill the parent checks that every message answered is where it was said to be, that no delivery left two, of those with the same bytes either, that every message has its blob and its bytes, that the UIDs follow each other and the MODSEQs grow with them, that the change log has the entries of these rows and no other, and that the database passes `PRAGMA integrity_check` and `PRAGMA foreign_key_check`. It fails when no kill cut a delivery.

Another one takes inbound messages (`crates/queue/tests/durability.rs`). Its child accepts messages for one to several accounts, several at once, and sets the outcomes of their accounts in any order, each in a commit of its own, until the record closes, while closed records are pruned a moment later. It writes to a side channel what it was told is durable, and starts with the records the kill before left open. After each kill the parent checks that `queue.db` passes `PRAGMA integrity_check`, every record answered is there with its accounts and every outcome answered, unless its last outcome was asked for and it may be pruned, every closed record has an outcome for each account, every open record waits for an account and has its whole body and the envelope that came with it, and two collection passes with no grace leave the bodies of the open records and nothing else. A loop of 20 kills or more fails when none of them left a record open.

Another one fans messages out (`crates/delivery/tests/fan_out_durability.rs`). Its child receives messages for one to five accounts, several at once, and makes the copies meanwhile. It writes the number of a message to a side channel before it asks for it and once it may be acknowledged. The loop draws what follows each kill. Either the parent goes on as the next start does until no flow is open, then checks that every message acknowledged is once in each of its accounts, that each other one is in all of them or in none, that every copy has its bytes, and that no record or body is left. Or it only checks that no account has a message twice, and the next child starts on what the kill left, so that kills land in runs that go on with the flows of others. It fails when no kill was of that sort, or none landed between two copies of a message: it then went on for up to ten times the kills asked for.

The last one has the shipped binary killed while several peers send it mail on port 25 (`crates/tabellarius/src/process_tests/inbound.rs`). The peers are the test itself, which nobody kills: each notes the number of a message before it sends it, and that it was acknowledged once it has read the `250`. After each kill the parent opens a copy of the data and checks that every message acknowledged is there once and with its bytes, that any other is there at most once, that nothing is there that nobody sent, and that the databases pass `PRAGMA integrity_check`; at each start, that `spool/` is empty once the server is ready. A server that ends by anything but that kill, or leaves a peer before it, fails the loop. So does a loop of 5 kills or more that cut no message, from the start of its text to the answer, and one of 40 or more that left no file in the spool. The powerloss tier does the same with the data directory on LazyFS, whose power is cut after each kill, so a `250` that came before a sync would show. `crates/store/tests/lazyfs/mod.rs`, which both tests of that tier use, first checks that a cut does lose what was not synced.

## Process tests

`crates/tabellarius/src/process_tests.rs` starts the server the way systemd does: as a process of its own, under another user than root, with a runtime directory, a credential directory and a notify socket the test listens on. The tests must run as root to change user, which the CI image does; they fail otherwise rather than skip.

- **The shipped binary.** Cargo unifies the test features of the store and of `tls` into every target of the package, and a binary carrying them refuses to start. So the harness builds the binary once more, without them, under `tmp/server-binary` of the target directory; the first run takes longer. `TABELLARIUS_SERVER_BINARY` names a binary to use instead.
- **What the binary must not be able to do.** An invalid registry, a stopped or blocked writer and a handler that panics are produced by the test executable starting itself again on an ignored test, which runs the binary's own code with injected registries and routes. The binary has no switch for any of it.
- **The log scan.** The whole log of every server a test starts is scanned when the server ends: an address, the id of an account the tests create, their Master key or the payload of a panic on any line fails the test.

`sh scripts/check.sh startup` times the release binary from its start to the first connection its admin socket accepts, on a data directory with the reference number of accounts (`limits::REFERENCE_ACCOUNTS`), each with its keys, its Mailboxes and messages, as many Hosted domains with a postmaster account, one stored setting, and inbound records of which most are closed, against `limits::STARTUP_DEADLINE`. One account has the messages of the largest Mailbox of reference (`limits::REFERENCE_LARGEST_MAILBOX_MESSAGES`), the others the number `process_tests` sets, all put there by `delivery`. Its files are in memory (3 GB at the most): on a development machine in December 2026 they were built in under two minutes that way, and at 45 messages a second on a disk that other work shared, which would be three hours. So the start reads nothing from a disk, as when the files are in the page cache; it opens the server databases alone, an account at its first use. The story that adds a family adds its rows.

`admin audit verify` walks the whole audit log within one request, so its speed bounds the log it can check in `limits::ADMIN_REQUEST_TIMEOUT`. No tier times it; an ignored test does, on a release build, inside the CI image:

```sh
cargo test --release -p tabellarius-audit --lib --locked -- --ignored --nocapture the_verification_of_a_large_log_is_timed
```

On a development machine in December 2026 it verified 800,000 entries a second, and a log of 1,000,000 entries (the constant of the test raised for the run) in 1.2 seconds, with the files in the page cache of the system. A change that makes it far slower has to move the verification out of the request.

Every recipient of a message is resolved in the directory, so that must cost the same whatever the number of accounts. A test of the pr tier compares the time it takes on a small directory and on one of 10,000 accounts and as many Aliases, held in memory, with a bound that only a search through them all exceeds. An ignored test prints the times:

```sh
cargo test --release -p tabellarius-directory --lib --locked -- --ignored --nocapture how_long_a_resolution_takes
```

On a development machine in December 2026 no kind of address took a microsecond in either.

## Tests of port 25

`crates/smtp` holds its sessions to the protocol over streams in memory, without a socket. `crates/tabellarius/src/inbound/tests.rs` serves them on a loopback address with a real store, directory and delivery, in one process, where a test can hold a commit, take every turn to be read, alter a spool file, close an account in the middle of a message, break the clock of the delivery or let the time limit pass. What a stop does with each message is there, and how long it takes: the time is paused, so it is exact. So are the certificate that `STARTTLS` waits for, the address that guesses recipients over several connections, and the longest and the oddest names the session takes, which the delivery has to take too. `crates/tabellarius/src/process_tests/inbound.rs` does with the shipped binary what only a process shows: a change of the directory or of a setting seen by the session that is open, a change of the Trusted relays seen by the next one alone, a stop with a message under way, and the loops of the previous sections.

`sh scripts/check.sh burst` brings 50 messages a second for a minute to the release binary, each over a connection of its own, for the reference number of accounts. Their sizes go from 4 KB to 2 MB, each twice the one before and as frequent as the others. A peer that is turned away comes back a second later, as a mail server does later still, until every message is taken. The test reads the anonymous memory of the server every 10 ms and fails when it reaches `limits::PEAK_MEMORY_CEILING_BYTES`. It also fails when the burst was not carried, since the memory is then not that of the burst: when the messages take half as long again as they are offered in, or when more than a quarter of them had to be brought again. A server that takes half the rate fails that; how fast a delivery is, the throughput tier says. On a development machine in December 2026 every message was taken as it came, and the anonymous memory of the server went from 42 MB to between 68 and 79 MB at most, depending on the run.

## Resolver tests

`crates/dns/tests/answers.rs` asks a nameserver the test runs itself, on port 53 of a loopback address of its own, so it needs root, as in the CI image, and no network. That nameserver signs a small tree of zones whose root is the trust anchor, and can be told to misbehave: drop signatures or proofs of absence, forge answers, cut them short, lose packets, stay silent or answer with an error. `crates/dns/tests/memory.rs` is alone in its process, whose memory it compares with what the resolver counts for its caches. Nothing in the pr tier depends on a DNS answer from outside; the shipped binary, started by the process tests, does ask the nameservers of the container about the root zone in the background, and passes whatever they answer. The same states are checked against zones signed by Knot in the end-to-end harness.

## Certificate tests

`crates/acme/src/tests` runs the job against a certification authority the tests hold (`tests/ca.rs`), over HTTPS on a loopback address. It verifies the challenges for real, on a later poll than the one that asks: the body of HTTP-01 with the thumbprint of the account key, and over a TLS handshake the certificate of TLS-ALPN-01, its name and its digest. It names what it refuses as Boulder does, the software of Let's Encrypt: a single name in the text of the problem alone, several in subproblems too. It can be told to refuse at any step, name nobody, ask for a wait, close an account, forget an order, never settle or stay silent. It dates its certificates on that same clock, for a lifetime the test chooses, and its DNS records are those the test holds, nameserver by nameserver. The clock of the job is the one of the test, so no wait is real but those between two polls: `tests/dates.rs` lets a year go by in steps and checks at each that no certificate served has expired. The question to each authoritative nameserver is tested in `crates/dns/tests/authoritative.rs`, against nameservers on loopback addresses. What must not happen is looked for once the job says that it made a whole pass since (`Site::settled`), not after a while. `crates/tabellarius/src/issuance_tests.rs` runs the job on the host set of the real directory: a new Hosted domain wakes it, and nothing done to an account does. `sh tests/e2e/run.sh acme` runs the shipped binary against Pebble.

## Message reading tests

`crates/mime/tests/messages.rs` reads the messages of `crates/mime/tests/fixtures/`, written for this project, and the hostile shapes of spike S6, which `tests/support/shapes.rs` builds at their sizes just within and just past each limit. What must hold of any bytes is in `tests/support/properties.rs`: the tests check it on every start of every fixture and on damaged copies of them, and the fuzz target `mime_message` on whatever it finds. One of them compares the parts of every message that is said to be whole with those `mail-parser` finds alone, so nothing the crate hides from the parser may lose a part in silence.

What the parser allocates is measured, never derived from a second model of it. The pass that bounds it counts what each header field may take (`crates/mime/src/growth.rs`); its test compares that count with the peak of the memory the parse took, on the worst fields known and on random ones. It reads the peak from `/proc`, in a process of its own, because a counting allocator needs `unsafe` code, which only `vfs` may hold. The fuzz target, outside the workspace, has such an allocator: the peak of a reading must stay linear in the size of the message, so an input of a few kilobytes is enough to show a cost that is not. One input in many has a piece of it repeated up to some megabytes, which is how the target reaches the limits on headers.

`sh scripts/check.sh cost` reads messages of the largest default size (FR-24) on a release build, ordinary ones and the worst for their size, each in a process of its own. It prints the time and the memory each took and how the time per megabyte compares with a quarter of that size, and fails when one takes more than the bounds the test states. On a development machine in December 2026 an ordinary message of 50 MB took about 30 ms, an encoded one up to 120 ms and the worst one a second. One bound holds for the memory of every message, `limits::mime_read_memory_max_bytes` of its size (the message excluded), which the deliveries count too; the worst took 106 MB. A shape that is found to cost more is added to the test, then bounded in `crates/mime`: the bound is not raised for it.

## Delivery tests

`crates/delivery/tests/deliver.rs` has a test or more for each promise of `deliver`, on a store and a directory started as a server starts them. The seams of the store hold a delivery between two steps, where the test takes the blob away, fills the disk, makes a sync fail, stops the writer or drops the caller. How threads are chosen is a table of messages in it.

`crates/delivery/tests/fan_out.rs` does the same for a message to several accounts, from its record to its copies. Time there is that of a clock the test moves. `Store::hang` makes the blobs of an account or one body not answer, as a disk that hangs does, and counts the threads stopped there, so a test sees that no try adds one.

`sh scripts/check.sh throughput` delivers a mix of messages with a median of 75 KB to the reference number of accounts, on a release build and two cores: once as fast as it can, then at the rate of NFR-4 for a minute, whatever became of the messages before. It fails when more and more of them are on their way: when even the fewest at any moment of the last quarter are ten more than in the second one. No step of the pipeline asks the DNS yet; the story that adds one brings its local answers. On a development machine in December 2026 it delivered from 64 to 151 messages a second as fast as it could, other work sharing the disk. A disk that stops for some seconds shows as a peak of the messages on their way, which are caught up with after it: a peak alone does not fail the run.

## Environment variables

Set by hand or by the workflows:

| Variable | Read by | Effect |
| --- | --- | --- |
| `TABELLARIUS_REPLAY_SEED` | replay property tests | Seed of the run; random when unset |
| `TABELLARIUS_DELIVERY_SEED` | `any_bytes_delivered_are_read_back_and_their_row_is_small` | Seed of the run; random when unset |
| `TABELLARIUS_DURABILITY_SEED_OVERRIDE` | durability tests | Seed of a forced-kill or power-cut run; random when unset |
| `TABELLARIUS_KILLS` | the forced-kill loops `sh scripts/check.sh kills` runs (Durability loop, above) | Number of forced kills of each loop; 20 when unset, 1,000 in the nightly job |
| `TABELLARIUS_EXT4_FS` | `forced_kills` | Mount point of a small ext4 volume; the nearly full runs alternate between it and the tmpfs. `sh scripts/check.sh kills` loop-mounts a 64 MiB ext4 image there (privileged container) |
| `TABELLARIUS_REQUIRE_EXT4_FS` | `forced_kills` | When set, the loop fails instead of skipping the ext4 runs if `TABELLARIUS_EXT4_FS` is missing |
| `TABELLARIUS_RECOVERY_BYTES` | `the_recovery_time` | Blob bytes of the account whose recovery is timed; 32 MiB when unset, 5,000,000,000 in the nightly job |
| `TABELLARIUS_POWER_CUTS` | the power-loss tests | Number of power cuts of each; 5 when unset, 100 in the release job |
| `TABELLARIUS_FUZZ_SECONDS` | fuzz tier | Seconds of fuzzing per target, a whole number above zero (anything else fails the tier); 600 when unset |
| `TABELLARIUS_CACHE_DIR` | `scripts/check.sh` | Absolute host directory whose `target`, `cargo-registry` and `advisory-db` replace the Docker volumes; set by the workflows |
| `TABELLARIUS_WRITE_SEEDS` | `fuzz/tests/seeds.rs` | `derived` or `all`: rewrite the fuzz seeds instead of only checking them (Fuzzing, below) |
| `TABELLARIUS_SERVER_BINARY` | process tests | Server binary to test; built by the tests when unset, the release build in the startup and burst tiers and in `run.sh mail` |
| `TABELLARIUS_LAZYFS` | the power-loss tests | Path of the LazyFS binary; `/usr/local/bin/lazyfs` when unset, as in the powerloss image |
| `TABELLARIUS_SMALL_FS` | full-disk tests | Path of a size-capped file system; `scripts/check.sh` sets `/small-fs` |
| `TABELLARIUS_REQUIRE_SMALL_FS` | full-disk tests | Fail instead of skipping when no small file system is named; `scripts/check.sh` sets it |
| `CI` | full-disk tests, hygiene test | Fail where they would skip; passed from the host into the container |
| `TABELLARIUS_SIGNED_ZONE_ANCHOR`, `TABELLARIUS_SIGNED_ZONE_RESOLV_CONF` | `crates/dns/tests/signed_zone.rs`, `crates/dnscheck/tests/signed_zone.rs` | The DNSKEY file and the `resolv.conf` of the zones to ask; set by `tests/e2e/compose.yaml` |
| `TABELLARIUS_CI_IMAGE` | `tests/e2e/compose.yaml` | The CI image the server under test is built from; set by `tests/e2e/run.sh`, which the harness must be started through |
| `TABELLARIUS_E2E_PEER`, `TABELLARIUS_E2E_PEER_LOG` | `crates/tabellarius/src/process_tests/inbound/relayed.rs` | Address of the peer MTA, and its log; set by `tests/e2e/compose.yaml` |
| `TABELLARIUS_E2E_NAMESERVER` | `tests/e2e/compose.yaml` | The nameserver of the container `run.sh online` starts; set by `tests/e2e/run.sh` from its argument |

Set by `scripts/check.sh` or by a test for the process it starts, never by hand: `TABELLARIUS_HOST_OWNER`, `TABELLARIUS_DURABILITY_CHILD`, `TABELLARIUS_DURABILITY_DATA`, `TABELLARIUS_DURABILITY_CREDENTIALS`, `TABELLARIUS_DURABILITY_ACKS`, `TABELLARIUS_DURABILITY_SEED`, `TABELLARIUS_DURABILITY_NEAR_FULL`, `TABELLARIUS_DURABILITY_BUILD_BYTES`, `TABELLARIUS_DIRECTORY_DURABILITY_CHILD`, `TABELLARIUS_DELIVERY_DURABILITY_CHILD`, `TABELLARIUS_FAN_OUT_DURABILITY_CHILD`, `TABELLARIUS_QUEUE_DURABILITY_CHILD`, `TABELLARIUS_TEST_CHILD`, `TABELLARIUS_TEST_CONFIG`, `TABELLARIUS_STORE_TEST_CHILD`, `TABELLARIUS_STORE_TEST_DATA`, `TABELLARIUS_STORE_TEST_CREDENTIALS`, `TABELLARIUS_STORE_UNIT_CHILD_DATA`, `TABELLARIUS_STORE_UNIT_CHILD_CREDENTIALS`, `TABELLARIUS_MIME_COST_SHAPE` and `TABELLARIUS_MIME_MEASURES_GROWTH`.

## Golden fixtures

Committed fixtures pin formats that data on disk depends on. A test compares the code with them; no test of the workspace ever writes them.

- **Op ids** (`crates/store/tests/fixtures/*/registered-ids.txt`): one `code family number Name effect` line per op variant ever registered. A line is added with its variant and never removed or edited, so a variant number is never renumbered or reused, and a storage effect never changes silently.
- **Op envelopes** (`crates/store/tests/fixtures/<set>/<family>/<Variant>.v<version>.hex`): the encoded envelope of each variant's golden sample. The registry test checks that every variant encodes to its committed bytes and decodes them back; a missing fixture fails with the bytes to review and commit. Fixtures of earlier payload versions stay and must still decode.
- **Replay corpus** (`crates/store/tests/fixtures/replay/`): a recorded `oplog` per kind of database and the logical dump replaying it must give. A new op kind is appended by the generator described in that directory's `README.md`; the envelopes already committed must stay byte for byte, and the dump may only gain the new kind's rows.
- **Key formats** (`crates/crypto/tests/fixtures/`): a wrapped account DEK, a wrapped lookup key and a sealed blob of format version 1. The known answers are reproduced independently of the Rust code by `crates/crypto/tests/kat/kat.py` and `blob_kat.py` (Python 3 with pyca/cryptography), which print the values and write nothing.
- **Audit entries** (`crates/audit/src/family.rs`): the canonical encoding of an entry, its MAC and the MAC of the record of the last entry, reproduced by `crates/audit/tests/kat/kat.py` (Python 3 alone). A change breaks the verification of every log kept.

A fixture that no longer matches means a codec, an `apply` or a format changed. That is a compatibility break with stores and backups already written, so the fix is in the code, or a new variant or format version with its own fixture: an existing fixture is never regenerated to make a test pass. `.gitattributes` keeps the replay corpus in LF so its bytes compare on every platform.

## Miri

`sh scripts/check.sh miri` installs a pinned nightly toolchain with Miri into a throwaway container on each run (the CI image keeps only the stable pin; the fuzz tier uses the same nightly) and runs `cargo miri test -p tabellarius-vfs --lib`. It covers the unit tests of `vfs`, the crate that holds the workspace's `unsafe` code, that need no C library: the page layout, the classification of opened files, the in-process wal-index, the torn-tail rule and the FFI helpers. Tests that call into SQLite's or aws-lc's C code cannot run under Miri and are marked `cfg_attr(miri, ignore)`; integration tests are not run.

## Fuzzing

Every parser of untrusted or on-disk bytes has a cargo-fuzz target, reached through the public API of the crate that owns it. A new parser lands with its target, its `[[bin]]` entry and its seeds.

The fuzz crate, `tabellarius-fuzz` under `fuzz/`, is not a member of the root workspace. Its `Cargo.lock` is not committed: every tier of `scripts/check.sh` that reads it first copies the root `Cargo.lock` over it and runs `cargo update --workspace` on the fuzz crate, which keeps every root entry the fuzz graph uses at its version, adds the fuzz-only crates and drops the rest. Two committed lock files drifted apart under Dependabot, which resolves each on its own; Dependabot now updates the root lock only. `cargo deny` and `cargo audit` review the derived lock like the root one. It has its own `fuzz/deny.toml`: the root policy plus two exceptions for crates the binary never builds, the NCSA license of `libfuzzer-sys` (the libFuzzer sources it bundles) and `tabellarius-fuzz` as one more `rusqlite` wrapper. A policy test refuses any other difference, and requires every crate both lock files hold to resolve to the same version. It builds on the pinned nightly of `scripts/check.sh` with the sanitizer flags cargo-fuzz adds. `crates/store` exposes its two decoders to it through a `fuzzing` feature, which a policy test keeps out of the binary's graph.

| Target | What it reads |
| --- | --- |
| `blob_open` | Sealed blobs, items and queue blobs (`crypto`): the header parser and the three openers on arbitrary bytes |
| `blob_seal` | A blob, item or queue blob sealed from a plaintext the fuzzer chooses and opened again, which must give back that plaintext |
| `wrapped_key` | Wrapped keys (`crypto`): the decoder and the unwrapping of each kind, as `server.keys` and keyring rows hold them |
| `master_key_credential` | The Master key credential file systemd passes to the service (`crypto`) |
| `bootstrap` | The bootstrap file (the binary), the TOML an administrator writes; one that parses holds the invariants the start relies on |
| `ca_reply` | What a certification authority sends that the server parses itself (`tls`, `acme`): a certificate chain, for the key and name asked for, and the header `Retry-After`, whose wait stays within its bound |
| `setting_value` | The value of a setting (`config`), as typed on the command line, for each type; one that parses is written back in a form that parses to it |
| `domain_name` | A domain or host name (`types`) as a person types it, in either form of an internationalized one; one that reads gives the same name again from its stored form and from its Unicode one |
| `address` | The address of an account (`types`) as a person types it; one that reads gives the same address again from its stored form, from its parts and from its Unicode form |
| `recipient` | A recipient as an SMTP peer writes it, resolved (`directory`) on a small directory with Aliases, Catch-alls and accounts in each state; the answer is the one of a second implementation in `fuzz/src/lib.rs`, which looks the address up without going through steps. Both read the domain with the parsers of `types`, the second through the one of `domain_name`, which takes the final dot an envelope has not |
| `smtp_commands` | An SMTP session (`smtp-proto-tab`): command lines, and the message data and chunks they announce. The result is the same however the stream is cut into reads; the lines, the messages, the chunks, `DATA`, `BDAT`, `XCLIENT` and `XFORWARD` are those of the strict reader of the fork's own tests; an address is what stands between the brackets of its own line. That the parameters mean what the client wrote is for the unit tests |
| `smtp_data` | Message data (`smtp-proto-tab`), after `DATA`, then in chunks after `BDAT`, compared in the same two ways |
| `smtp_replies` | The replies of an SMTP server (`smtp-proto-tab`), the same however they are cut into reads and once written again, and so is what an `EHLO` reply offers |
| `smtp_session` | A whole session of port 25 (`smtp`), read whole and cut into reads: the replies and the messages stored are the same, a message is acknowledged when it is stored and only then, no line of it ends with anything but CRLF, it went to the account its recipients lead to, and its envelope names the peer that connected. Each input is said by a stranger and by a Trusted relay, up to where a TLS handshake would start: what is said over TLS is for `crates/smtp/tests/tls.rs` |
| `mime_message` | A message as anyone may send it (`mime`), any bytes: its tree of parts, its texts and its ranges hold what the tests of the crate check |
| `server_keys` | `server.keys` (`store`), decoded as `Store::open` decodes it |
| `op_envelope` | The postcard op envelope (`store`), as replay reads it; one that decodes re-encodes to a canonical form that decodes to itself |
| `op_payload` | Each op family's payload decoder, for any variant and version; one that decodes survives a second round trip |
| `ids` | The text forms of account ids, 256-bit ids, blob ids, queue blob ids and intent ids; one that parses renders back to the input |
| `vfs_database` | A whole sealed database file, opened read-only through the encrypting VFS and read page by page |
| `vfs_wal` | The WAL of a fixed database, read through the wal-index the VFS rebuilds, then recovered and checkpointed |
| `vfs_pages` | A plaintext page the fuzzer chooses, written into a fixed database through `sqlite_dbpage` and sealed by the VFS, then read again, so SQLite's page parsing sees arbitrary content after decryption |

The pr tier runs each target for 30 seconds; the fuzz tier runs each for `TABELLARIUS_FUZZ_SECONDS` (600 unless set), as many at once as half the processors, every target listed by `cargo fuzz list` (an empty list fails). Each run starts from the committed seeds in `fuzz/seeds/<target>` and adds what it finds to `fuzz/corpus/<target>`, which git ignores; the nightly job carries that corpus from one night to the next in its cache. An input that crashes, or runs longer than 10 seconds, fails the tier once every target has run, and is saved under `fuzz/artifacts/<target>`; the pr gates and the nightly job upload those inputs as the `fuzz-artifacts` artifact, kept 30 days. To reproduce one, run `cargo fuzz run` on that input in the CI image with the nightly (`MIRI_TOOLCHAIN`) and the `--target x86_64-unknown-linux-gnu` that `scripts/check.sh` uses.

The seeds are sealed with fixed keys and files under `fuzz/fixtures/`. `fuzz/tests/seeds.rs`, run by the pr tier, checks that the `[[bin]]` names, the `fuzz_targets/` files and the `seeds/` directories are the same set and every target has seeds, that sealed seeds still open, that the bootstrap seeds still parse or are refused as named, that the seeds derived from the code (golden envelopes, op samples, ids, wrapped keys, the credential, `blob_seal` inputs, setting values, domain names, addresses, recipients, SMTP streams) or from the fixtures and shapes of `mime` are byte for byte what they give today, and that each `vfs` seed still holds its rows. When one of those checks fails after an intended change, rewrite the seeds and review the diff:

- `TABELLARIUS_WRITE_SEEDS=derived cargo test --manifest-path fuzz/Cargo.toml` after a new op variant, golden envelope or mail fixture: it rewrites the derived seeds only.
- `TABELLARIUS_WRITE_SEEDS=all cargo test --manifest-path fuzz/Cargo.toml` after a format change that leaves the sealed seeds unreadable: it also rewrites the fixture keys and the sealed seeds.

Either run then checks what it wrote. Unlike the golden fixtures of the workspace, fuzz seeds are inputs, not compatibility promises, which is why they may be rewritten.

## Coverage

`sh scripts/check.sh cov` runs `cargo llvm-cov --workspace --locked` and writes `target/coverage/lcov.info` and `target/coverage/summary.md`, a table of lines found and covered per crate with a total over every source file of the report. A report that names no crate or counts no line fails the tier; there is no threshold yet. The nightly job adds the summary to the run's step summary and uploads `lcov.info` as the `coverage-lcov` artifact, kept 30 days.

## End-to-end harness

`sh tests/e2e/run.sh smoke` builds the CI image and the harness images, starts an ACME test CA, a peer MTA, a signed DNS zone behind a validating resolver and the server under test on an isolated Docker network, runs the command in a runner container, and removes the containers, the network and the volumes on every exit path. It clears what an interrupted run left behind before starting. New end-to-end tests extend this harness.

`sh tests/e2e/run.sh dns` starts the same services, then runs two containers. The first has the DNSKEY of `test.` as its trust anchor and holds two tests. `crates/dns/tests/signed_zone.rs` asks Knot directly for a signed name, one of an unsigned zone, one of a zone whose DS record matches no key, absent names, an alias to an absent name, and a name under a DNAME. A validating resolver in between would answer the third with SERVFAIL, which says nothing about signatures. `crates/dnscheck/tests/signed_zone.rs` verifies Hosted domains of those zones: one with the records it needs, one whose mail and clients go elsewhere, one with a null MX, one in the unsigned zone and one in the zone that does not validate, then a server whose mail host is an alias. The second container runs the server under test without any network: it must answer within `limits::STARTUP_DEADLINE`, and `tabellarius admin dns status` must say that validation is unavailable and why.

`sh tests/e2e/run.sh acme` runs the server under test (`tests/e2e/sut/acme.sh`) at the address its names have in the signed zone, twice: with an `https` listener alone, then with an `http` one alone. The harness makes a certification authority for the directory of the ACME test CA, and the container has it as that of its operating system. Each run checks that nothing is asked for before a contact is set, that a certificate is then issued and its authority shown, that what was issued is in use after a restart without another order, and that neither the log nor the data directory holds a key in PEM form, nor the log the contact. The first also checks what a client is served, that the next handshake follows a change of the TLS settings, and that a Hosted domain added with `tabellarius admin domain add` gets a certificate of its own, then one with its client host name, until it is removed, and it fetches the MTA-STS policy of that domain in each mode; the second, that a name without an address is left out and what port 80 answers.

Two more containers follow. `tests/e2e/sut/published.sh` has a name without an address in `acme.dns_names`, whose zone is on two instances of Knot: it reads the record from `tabellarius admin certificates list`, restarts the server, which must ask for the same one, then publishes it by a dynamic update on one nameserver, which must not be enough, and on the other. `tests/e2e/sut/renewal.sh` uses a second instance of the ACME test CA, whose certificates last two minutes, and shakes hands every second until the certificate changes: no handshake may fail, the renewal may not come before a third of the lifetime is left, and no alert about it may be open. That an alert is raised, survives a restart and goes with its domain is tested on the shipped wiring in `crates/tabellarius/src/process_tests.rs`.

`sh tests/e2e/run.sh mail` has other implementations of SMTP and TLS bring the mail. The tests of the binary that it runs (`crates/tabellarius/src/process_tests/inbound/relayed.rs`), one after the other, start the release binary on port 25 at the address of the mail exchanger of `letters.test`, and give messages for an account there to the peer MTA, Postfix, which finds the server by the MX record. Each then stops the server and reads a copy of its data. What a peer brings twice, because it had no answer, is no fault. They show:

- **As it was sent**: a message of lines that begin with a dot, and one of 3 MB, are stored with their bytes below the trace headers, relayed in plaintext before the server has a certificate, then over TLS once the ACME test CA gave it one. `openssl s_client`, which verifies that certificate, sends one more.
- **No smuggling**: every message that hides a second one gets the permanent refusal and the end of the connection when it is sent to the server itself. Postfix, set to pass on the stray line ends it would else take away, relays those it takes for one message: each is refused, or stored as the one message it is, and at least one is of each kind.
- **A Trusted relay**: Postfix names the address and the name of its own client in `XFORWARD` while it is in the list, and is not offered the command once it is off it. The log of its dialogue shows this. What the server makes of the client it is told is for `crates/smtp/tests/relay.rs`.

`sh tests/e2e/run.sh host` follows `docs/operations/interim-host.md` in a container whose first process is systemd. It takes the commands from the document: a code block opened by three backquotes and `sh <name>` is a step, `tests/e2e/host/step.sh` prints it, and any other code block is refused. The first run of each step has to come in the order of the document, and a step the harness does not run, or cannot run as written, fails the command. The first step, the build, runs on the machine of the harness; its output is mounted in the container, whose image holds none of it. `tests/e2e/host/check.sh` then shows:

- **The Master key** through the real `systemd-creds`: a user other than root, a full disk, a read-only one and commands killed at several moments leave no credential or a good one, with at least one kill of each kind; a secret on a file system that a restart empties is refused; a second command replaces nothing; a statement that cannot be shown is a failure that says the key exists. A change of `/etc/machine-id` takes the key away, as the command warns, and the lines it prints for a credential of another name make the unit load that one.
- **A host that is not fit**: port 25 dropped, then rejected by a firewall, an address without reverse DNS, also beside one that is named, a clock nothing keeps. Each check fails with what to do, and the procedure does not start the service. A host behind address translation passes with the address it is given.
- **A host that is**: the service under the unit of `dist/` unchanged, ready, with its user, its key and its ports, answering its watchdog, started again after a kill and until an address it lacks is there, but not after the status that forbids it, and stopped in time.
- **A new version**: a binary of another version takes the place of the one that runs, twice in a row, and is then rolled back, each time with the same data; what is kept beside it is always the version that ran. A service that does not run, or is not enabled, is left as it is.
- **What is left**: the Master key is in no output, no journal and no file, with the log at `trace`, by a search that finds what is planted for it and reads everything, and `systemd-analyze security` rates the unit no worse than when it was reviewed.

Two answers are not those of the host. The clock of a container is that of the machine under it, so `strace` replaces what the kernel says of it. No zone of the harness is signed under the keys of the root zone, the only ones the binary trusts, so its check of DNSSEC fails there; `tests/e2e/host/tabellarius`, which stands before the binary in the `PATH`, passes a report in which that alone failed. That the check passes where validation works is shown by the same library with the key of the harness, in `crates/dnscheck/tests/signed_zone.rs`. The harness has no TPM2: the credential it makes is bound to the secret on the disk. Its container has the capabilities `SYS_ADMIN`, `NET_ADMIN` and `SYS_PTRACE` and no seccomp or AppArmor profile, for the reasons `compose.yaml` gives; no other service has them.

`sh tests/e2e/run.sh online <nameserver>` starts the server under test alone, in a container with a route out whose `resolv.conf` names that nameserver, and waits until validation is available. It then runs `tabellarius preflight` there, whose check of DNSSEC has to pass: the harness cannot show that of the shipped binary elsewhere. Whatever its other checks find is accepted, since the container is no mail server. It is the only test that depends on the Internet: the server asks about the root zone only, and the Preflight about the names, and at the mail servers, that `docs/security/threat-model.md` names. The nameserver is an argument of the run: the binary knows none and falls back to none.
