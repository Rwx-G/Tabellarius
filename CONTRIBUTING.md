# Contributing to Tabellarius

Thank you for considering contributing to Tabellarius. This document explains how contributions work.

Planning is complete (product brief, PRD, architecture, UX design, epics and stories, all under `docs/`, mapped in [docs/README.md](docs/README.md)). The first epic, the encrypted storage foundation, is built; the server, its protocols and its interfaces come with the next epics.

## Prerequisites

- Docker, on any host. Every gate runs on Linux x86_64 in the CI image built from `docker/ci.Dockerfile`, so the toolchain and the tools are the image's own.
- For work outside Docker: Linux x86_64 and Rust as pinned in `rust-toolchain.toml`, which rustup installs on first use; do not override it locally. The web interface (`frontend/`) needs Node as in `frontend/.nvmrc` and pnpm as in `frontend/package.json`: `cargo build` builds it into the binary. With `SKIP_FRONTEND_BUILD=1` the build needs neither, and its binary has no pages, so the release checks refuse it.

## Build and Test

`sh scripts/check.sh` is the single gate: a change is ready when it passes. The workflows under `.github/workflows` call the same script, so a contributor runs exactly what CI runs. Each tier is one argument:

```bash
sh scripts/check.sh            # pr: the gate of every change (the default)
sh scripts/check.sh release    # the pr tier, then the release build and the checks of its binary
sh scripts/check.sh audit      # cargo audit of Cargo.lock and the derived fuzz/Cargo.lock
sh scripts/check.sh miri       # the pure unit tests of vfs under Miri
sh scripts/check.sh kills      # the forced-kill loops and the recovery time of a large account
sh scripts/check.sh powerloss  # the power cuts through LazyFS
sh scripts/check.sh fuzz       # every fuzz target for TABELLARIUS_FUZZ_SECONDS each (600 unless set)
sh scripts/check.sh startup    # the start of the release binary on the reference data set, against its limit
sh scripts/check.sh corpus     # the points of the spam filter on the messages written for it
sh scripts/check.sh cost       # the time and the memory the largest messages take to be read, against their bounds
sh scripts/check.sh throughput # the deliveries two cores sustain, against the required rate
sh scripts/check.sh latency    # what a search takes in a large account, against its limits
sh scripts/check.sh burst      # the memory of the release binary under a burst of mail, against its ceiling
sh scripts/check.sh sign-ins   # a flood of guesses against the release binary, and the time of a refusal
sh scripts/check.sh memory     # the memory of the release binary under the idle reference load, against its ceiling
sh scripts/check.sh cov        # line coverage of the workspace tests, written to target/coverage/
sh tests/e2e/run.sh smoke      # the end-to-end harness smoke test
sh tests/e2e/run.sh labeling   # the labels of the Shadow mode in three browsers, with pictures of the views
sh tests/e2e/run.sh dns        # the DNSSEC states against its signed zones
```

The pr tier builds the workspace, checks formatting, runs clippy and rustdoc with warnings denied, runs every test and `cargo deny` (licenses, bans, sources and advisories), all against the committed `Cargo.lock`; does the same for the fuzz crate (`fuzz/`) against `fuzz/deny.toml` and `fuzz/Cargo.lock`, which is not committed: every tier derives it from `Cargo.lock` first, so a crate both graphs hold has the root lock's version; checks the types, the tests, the advisories and the licenses of `frontend/`; runs `typos` over every file git does not ignore; runs every fuzz target for 30 seconds; then lints the workflows with zizmor and actionlint. Its tests include a text-hygiene test that refuses an em dash, an emoji or a carriage return in any file git tracks or would track, and a file name Windows cannot hold. The workflow `pr.yml` runs the pr tier and the DCO check on every pull request and every push to `main`; `release.yml` runs the release tier and the power cuts by hand; `audit.yml` runs the audit tier daily; `nightly.yml` runs the end-to-end smoke test, the DNSSEC states against the signed zones of the harness, DNSSEC validation from the root keys over the Internet, Miri, the forced-kill loops, the fuzz tier, the startup tier, the cost tier, the corpus tier, the throughput tier, the latency tier and the coverage tier. Scheduled jobs run only in `Rwx-G/Tabellarius`: each carries `if: github.repository == 'Rwx-G/Tabellarius'`, so a fork's schedule spends nothing. [docs/testing.md](docs/testing.md) gives what each tier runs, the fuzz targets, how to replay a seed, and the rules for golden fixtures and fuzz seeds.

Every tier needs network access: the advisory database is fetched on each run, and the `cargo deny` fixtures resolve their crates.io metadata. Locally, build output, the crate registry and the advisory database persist in the Docker volumes `tabellarius-target`, `tabellarius-cargo-registry` and `tabellarius-advisory-db` between runs. With `TABELLARIUS_CACHE_DIR` set to an absolute host directory, its `target`, `cargo-registry` and `advisory-db` subdirectories are bind-mounted instead and incremental compilation is off; the workflows set it and keep those directories in an actions cache, which only the pr gates of a push to `main` save. Every container gets a size-capped tmpfs for the full-disk tests. On a Linux host the containers run as root, and the derived fuzz lock file, the fuzzing corpus, the fuzzing artifacts and the coverage report they leave in the work tree are handed back to your user when the container exits.

The tests include the workspace policy (`crates/tabellarius/tests/workspace_policy.rs`): every dependency edge between crates must be listed in `layers.toml`, which must match the AD-2 table of the architecture; every crate root forbids `unsafe` code, except the one row `layers.toml` marks otherwise; every crate has a commit scope in the table below, which must match the architecture's; and `clippy.toml` bans reading the clock outside `types::Clock` and resolving names through the system. Its bans on building TLS configs, HTTP clients or DNS resolvers outside their owning crate are marked `allow-invalid` as long as the crate or feature that brings the banned call is not in the workspace; the story that adds one removes the flag, and the policy test fails if it does not. Adding a crate or an edge means changing `layers.toml` and the architecture table in the same commit.

The supply-chain policy (`crates/tabellarius/tests/supply_chain.rs`) runs `cargo deny` on fixtures that must fail and on one wrapper that must pass, checks the exact pins listed in `[workspace.metadata.tabellarius]` of `Cargo.toml`, the hash pins of every action and container image, including those the scripts run, the tool versions of the CI image, and the rows of `THIRD_PARTY.md` against the tree.

The end-to-end harness (`tests/e2e/`) starts its services on an isolated Docker network: an ACME test CA, a peer MTA, a signed DNS zone behind a validating resolver, and the server under test built from the CI image. It clears what an interrupted run left behind before starting, and always removes its containers and volumes, whatever the outcome. New end-to-end tests extend this harness.

Each spike under `spikes/` keeps only what it delivered: its `VERDICT.md` and `results/`. The spike code was removed right after the first commit and stays in the git history; it is not part of the workspace and is not maintained.

## Development Workflow

1. **Fork** the repository and create a branch: `feat/<name>` or `fix/<name>`.
2. **Develop**: code, tests and documentation together.
3. **Validate**: `sh scripts/check.sh` passes.
4. **Submit** a pull request against `main`.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by:` line certifying the [Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s
```

The `dco` job of `pr.yml` runs `scripts/dco.sh` on every pull request and every push to `main`. It checks every commit of the range, merges included: each needs a `Signed-off-by:` trailer naming its author exactly, as `git commit -s` writes it. Dependabot cannot certify the DCO, so its commits are exempt only when the workflow vouches for them: on a pull request opened by `dependabot[bot]` from this repository, or on a push to `main`, which only maintainers make; and even then only commits whose author is Dependabot's identity. Run `sh scripts/dco.sh origin/main HEAD` to check a branch before you push it.

There is no Contributor License Agreement, and there never will be one. Your contribution stays yours, licensed to the project under Apache-2.0, so the project cannot be relicensed behind a paywall.

## Commit Convention

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>
```

**Types:** `feat`, `fix`, `docs`, `refactor`, `test`, `ci`, `chore`

**Scopes:** `smtp`, `imap`, `jmap`, `dav`, `eas`, `store`, `search`, `mime`, `spam`, `sieve`, `directory`, `identity`, `webmail`, `admin`, `auth`, `tls`, `acme`, `config`, `migrate`, `dist`, `ci`, `security`, `deps`, `planning`

- `smtp` covers inbound and outbound SMTP, submission, the queue, DKIM signing and SPF, DMARC, MTA-STS and DANE evaluation.
- `imap`, `jmap`, `dav` (CalDAV, CardDAV, WebDAV) and `eas` (Exchange ActiveSync) are one scope per client-facing protocol, so a reader of the log can tell which clients a change touches.
- `store` covers embedded storage, message and blob layout, encryption at rest, the op log, backups and replication; `search` covers full-text indexing and the query language.
- `mime` covers MIME parsing limits and traversal, the HTML and CSS sanitizer and the attachment inventory.
- `spam` covers the antispam layers, learning and the spam metric; `sieve` covers the Sieve interpreter and ManageSieve.
- `directory` covers hosted domains, accounts, aliases, masked aliases, catch-all and recipient resolution.
- `identity` covers sending identities: credentials without a mailbox, rate limits, bounce attribution, delivery history.
- `webmail` is the JMAP web client; `admin` is the admin console, the account portal and their API; `migrate` covers importers, starting with Modoboa.
- `dist` covers packaging (`.deb`, `.rpm`), the systemd unit and the package repositories; `planning` covers the brief, PRD, architecture, UX, epics and stories under `docs/`.
- `deps` is a routine dependency update that only moves lockfiles or version requirements (`chore(deps): ...`); a bump that clears an advisory is `fix(security)`.

A change to a crate takes the scope of that crate:

| Commit scope | Crates |
| --- | --- |
| `smtp` | `smtp`, `delivery`, `queue` |
| `imap`, `jmap`, `dav` | `imap`; `jmap`, `jmap-proto`; `dav`, `dav-proto`, `pim` |
| `store`, `search` | `store`, `vfs`, `types`; `search`, `query` |
| `mime`, `spam`, `sieve` | `mime`, `content`; `spam`; `sieve`, `filters` |
| `directory`, `identity`, `auth` | one crate each |
| `tls`, `acme` | `tls`, `dns`, `fetch`; `acme`, `dnscheck` |
| `config` | `config`, `alert`, `notify`, `tabellarius` |
| `security` | `crypto`, `audit`, `sandbox` |
| `admin`, `webmail`, `migrate` | `admin`, `http`, `frontend/admin`, `frontend/portal`; `webmail`, `frontend/webmail`, `frontend/ui`; `migrate` |
| `dist`, `ci`, `deps`, `planning` | `dist/`; workflows, `layers.toml`, `tests/e2e/` harness; lockfiles; `docs/` planning |

A fork under `third_party/` and a fuzz target take the scope of the crate that uses them. This table is the one of the architecture (Conventions); the workspace policy test fails when the two differ or when a crate of `layers.toml` has no scope. When the architecture splits the work differently, the list and the table are updated in the same change.

## Code Quality

- New code has corresponding tests.
- Every parser of untrusted or on-disk bytes has a fuzz target in `fuzz/` with committed seeds, added in the change that adds the parser ([docs/testing.md](docs/testing.md), Fuzzing).
- Public functions have doc comments (`///`).
- Tracked text holds no em dash, no emoji and no carriage return; the hygiene test of the pr tier names the file and line.
- New dependencies must carry a license accepted by `deny.toml`. Copyleft licenses (GPL, AGPL, LGPL, MPL, SSPL, EUPL) are refused. The packages of `frontend/` follow the same list, but for the tools that `scripts/check_npm_licenses.py` names, which no page has.
- An `aws-lc-sys` bump re-checks, in the new version's sources, that aws-lc still cleanses AEAD contexts in `OPENSSL_free` and HMAC contexts in `HMAC_CTX_cleanup`: the `crypto` handles rely on it to zeroize their keys (`crates/crypto/src/handle.rs`).
- Copied code, forks and embedded data sets get a row in `THIRD_PARTY.md`, and copied files a provenance header, in the commit that adds them.
- The list of breached passwords is refreshed once per minor release: `python3 scripts/vendor_password_list.py`, on Linux or in the CI image, downloads about 48 GB (32 minutes on 2026-12-23) and writes `crates/auth/data/breached-passwords.bin`. The file and the row it prints for `THIRD_PARTY.md` go in one commit.
- Every GitHub action is pinned to a commit SHA with its version in a comment, and every container image to a tag and a digest. Dependabot proposes updates weekly, grouped per ecosystem (actions, crates of `Cargo.lock`, Docker images, the e2e Compose file, npm packages), never a release younger than 7 days, and never the exact pins of `Cargo.toml` nor the catalog of `frontend/`, which move only with the architecture.
- A misspelling is fixed, not added to `_typos.toml`; an entry there silences a word `typos` misreads and says why.

## Changelog

If your change adds a feature, fixes a bug or changes behavior, update `CHANGELOG.md`:

- Add an entry under `[Unreleased]`.
- Use the correct category: Added, Changed, Fixed, Removed, Security.

## Reporting Issues

Use GitHub Issues for bugs and feature requests. Report security vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the Apache-2.0 License.
