<p align="center">
  <img src="docs/assets/tabellarius-logo.svg" alt="Tabellarius" width="128">
  <h1 align="center">Tabellarius</h1>
  <p align="center"><strong>A mail server and webmail in Rust, shipped as a single binary</strong></p>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/status-early%20development-yellow.svg" alt="Status">
  <img src="https://img.shields.io/badge/Rust-2024-orange.svg" alt="Rust">
  <img src="https://img.shields.io/badge/Platform-Linux-0078D6.svg" alt="Platform">
</p>

---

Tabellarius receives, filters, stores, serves and sends mail, with calendars, contacts, a webmail designed after Gmail, an admin console and an account portal built in. It replaces the five daemons a self-hosted mail stack usually needs, and it keeps all its data in embedded storage: install one binary, open the console, and the server checks its own DNS, gets its certificates and filters spam from the first message.

It is built for control. One person can run their own mail properly on a small VPS, with spam filtering that learns from every correction, a clear answer when an automated email never arrives, and a phone that just connects. A small company can make it its main mail server. Every feature is in this repository under Apache-2.0, with no paid edition, no license key and no contributor agreement.

**Status:** early development. The first five of 18 epics are built. The first is the encrypted, crash-safe storage foundation every later feature writes through, and six spikes whose verdicts settled the storage engine, page encryption, TLS, the memory budget, IMAP flag semantics and mail authentication. With the second, `tabellarius serve` runs that store as one supervised process with a local administration socket, and takes the mail that other servers bring on port 25, over TLS once it has a certificate. With the third, mail clients work with that mail over IMAP: they read, flag, copy, move, delete, search, sort and thread it, and stay in sync. With the fourth, a spam filter judges each message by who sent it, where it comes from, its files, its words and links, and what the User of the account put in Junk before: it goes to the Inbox or to Junk, or is refused. A Shadow mode judges copies of the mail of a live server beside it, and a first page, for the Administrator, labels a sample of them to show what the filter gets wrong. With the fifth, applications send mail through identities of their own: it is queued on stable storage, signed by DKIM, delivered over the best TLS the receiver allows, and followed until its result, its bounces and the unsubscribes of its recipients included. Accounts cannot send mail yet, there is no webmail and no calendar, and nothing is installable. The first milestone is concrete: the author's Modoboa server is shut down and all of the author's mail runs on Tabellarius.

## Principles

- **No open core.** Every feature lives in this repository. There is no commercial edition, no license key and no feature reserved to a paid build.
- **No CLA.** Contributions are accepted under the Developer Certificate of Origin (`Signed-off-by:`). Nothing allows the project to be relicensed later.
- **One binary, embedded storage.** A working server needs nothing else installed: no external database, cache or daemon.
- **Good defaults over configurability.** Spam filtering, TLS, ACME certificates and DNS checks work at install time without tuning.
- **Resource friendly.** Memory and CPU budgets are part of the success criteria: under 256 MB of memory and 2 percent of one core at idle on the reference load, under 1 GB during an import or an inbound burst. These are targets today: spike S4 measured 81.7 MiB of anonymous memory at idle on a skeleton holding every listener, 150 TLS sessions and 50 encrypted accounts, and the nightly run holds the server to both memory ceilings, at idle on the reference load and during a burst of 50 messages a second.

## Features

Planned, by release. The full list, with every requirement, is in the [PRD](docs/prd/prd-tabellarius-2026-12-06/prd.md).

**Cutover release** (`MVP-A`), enough to replace a Modoboa server:

- **Mail transport** - inbound SMTP with SPF, DKIM, DMARC and ARC checks; authenticated submission; outbound DKIM signing, DANE and MTA-STS, bounces attributed and classified, a suppression list and a searchable delivery history.
- **Antispam** - every layer on by default, image spam included; learns from moves into and out of Junk; explains each verdict; a Shadow mode to measure it on live traffic before it acts.
- **Sending identities** - credentials for applications and scripts without a mailbox, with their own rate limits, bounce attribution and delivery history.
- **Mail access** - IMAP with CONDSTORE and QRESYNC for Thunderbird, K-9 Mail and the Gmail app; Sieve filtering rules, vacation replies and forwarding; CalDAV and CardDAV for calendars and contacts.
- **Security** - per-account encryption at rest, 2FA, App passwords, passwords checked against a breached-password list offline, single-use activation links (an Administrator never sees a User's password), a tamper-evident audit log, post-quantum hybrid key exchange on every TLS listener.
- **Admin console and Account portal** - a calm console that opens on what needs attention, each problem with its cause and fix; an account portal designed for phones, with step-by-step guides to connect a device.
- **Operations** - guided setup with a host preflight and generated DNS records, ACME certificates, backups and restore drills, a signed `.deb`, upgrades with a drain, health checks and Prometheus metrics.
- **Modoboa migration** - import of the directory, mail, filters, calendars and contacts, repeatable delta imports and a bounded Cutover window with a rollback path.

**Public release** (`MVP-A+`): Masked aliases, DMARC and TLS-RPT aggregate reports, client autoconfiguration, passkeys, `.rpm` packages and signed APT and DNF repositories, WCAG 2.2 AA and a French interface.

**Webmail** (`MVP-B`): a JMAP server with push, and a webmail with conversations, search with operators, keyboard shortcuts, undo send and scheduled send, one-click unsubscribe and remote images blocked by default.

**Later phases:** Exchange ActiveSync and ManageSieve, the wider Gmail feature set (labels, snooze, category tabs), then organization features (multi-tenancy, SSO, shared Mailboxes) and a local AI spam model.

## Quick Start

There is nothing to install yet. Once the first release ships, Tabellarius will be installed from signed APT and DNF repositories, like its sibling project [Lorica](https://github.com/Rwx-G/Lorica), and set up through a guided first-run page. Development on systems other than Linux goes through Docker.

## Documentation

The planning documents are complete; the user and operator documentation is written as the features land. [docs/README.md](docs/README.md) maps the whole `docs/` tree.

| Document | What it covers |
|------|----------------|
| [Product brief](docs/briefs/brief-tabellarius-2026-12-06/brief.md) | Why Tabellarius exists, who it is for, the principles; research reports on crates, the Gmail feature set, security and architecture in [`research/`](docs/briefs/brief-tabellarius-2026-12-06/research/) |
| [PRD](docs/prd/prd-tabellarius-2026-12-06/prd.md) | Every functional and non-functional requirement, the release gates, success metrics, risks and open questions |
| [Architecture](docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md) | The architecture decisions that keep separately built parts consistent: layers, data ownership, encryption, sessions, the stack, and the spike results that amended them |
| [UX design](docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md), [UX behavior](docs/prd/ux-designs/ux-tabellarius-2026-12-06/EXPERIENCE.md) | The visual identity and the behavior of the setup page, Admin console, Account portal and Webmail, with key-screen mockups |
| [Epics and stories](docs/prd/epics.md) | 18 epics and 206 stories in five delivery slices, with acceptance criteria |
| [Sprint status](docs/stories/sprint-status.yaml) | The state of every story |
| [Testing](docs/testing.md) | The CI tiers, seeds, golden fixtures, Miri, fuzzing and coverage, for contributors |
| [CHANGELOG](CHANGELOG.md) | Release history |

## Architecture

Tabellarius is a Rust workspace of layered crates whose allowed dependencies are listed in `layers.toml` and checked by the test suite: protocol crates never reach into each other and codecs do no I/O. One process serves every protocol. The data lives in SQLite databases (`rusqlite`, SQLite bundled), one for the server, one for the queue and one per account, each page sealed with AES-256-GCM-SIV by the project's own VFS (`vfs`) under a key hierarchy wrapped by a Master key kept outside the data directory. Each database has a single writer that commits typed operations into a replayable operation log, and blobs are written durably before the commit that names them. Spike S1 settled the engine: SQLite with FTS5 for full-text search, measured against redb with tantivy with encryption on. The web interfaces are Svelte 5 applications embedded in the binary: the page that labels the sample of the Shadow mode is built, and the setup page, the rest of the console, the portal and the webmail are planned.

## Repository Layout

| Path | What it holds |
|------|---------------|
| `crates/` | The crates of the server, one directory each, whose documentation says what it is for. `layers.toml` has them all by layer, with what each may depend on; `crates/tabellarius` is the binary |
| `third_party/` | The forks, crates of the workspace like the others, each with its upstream licenses and the origin of its source ([list](THIRD_PARTY.md)): `smtp-proto-tab`, the parser of SMTP commands, message data and replies, with strict framing |
| `tests/e2e` | The end-to-end harness: an ACME test CA, a peer MTA, a signed DNS zone behind a validating resolver and the server under test, on an isolated Docker network |
| `tests/fixtures` | Fixture crates the policy tests run `cargo deny` and clippy on: each must be refused, except the one allowed `store` wrapper |
| `spikes/` | Five of the six spikes of epic 1: the end-to-end tests have taken the place of the one on IMAP. Each `VERDICT.md` and its `results/` are the deliverable; the spike code was removed after the first commit and stays in the git history |
| `frontend/` | The web interfaces, an npm workspace: `admin`, the page that labels the sample, and `ui`, what the later ones share with it |
| `docker/` | The CI image every tier runs in, and the LazyFS image of the power cuts |
| `fuzz/` | The cargo-fuzz targets, one per parser of untrusted or on-disk bytes, with their committed seeds; a crate of its own, outside the workspace, with its own `deny.toml` and a lock file `scripts/check.sh` derives from the root `Cargo.lock` |
| `scripts/` | `check.sh`, the single entry point of every CI tier; `dco.sh`, the sign-off check; and the CI image builder |
| `docs/` | Planning, stories and contributor documentation ([map](docs/README.md)) |

## Not Supported

Linux only: no Windows or macOS servers. No Outlook desktop protocols (EWS, MAPI), no POP3, no chat or video, no cloud AI and no processing of mail by a third party, no tracking pixels or automatic read receipts. Exchange ActiveSync comes in a later phase; until then, phones use IMAP plus DAVx5.

## Contributing

The workflow, the gate (`sh scripts/check.sh`, in Docker), the commit conventions and the Developer Certificate of Origin are in [CONTRIBUTING.md](CONTRIBUTING.md); the test tiers are in [docs/testing.md](docs/testing.md). Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## License

Apache-2.0 - see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Credits

Tabellarius is the Roman letter carrier, sibling of [Lorica](https://github.com/Rwx-G/Lorica), the legionary's armour. Its quality bar, packaging and release discipline follow Lorica's.

Author: Romain G.
