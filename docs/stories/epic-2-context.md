# Epic 2 Context: Inbound mail arrives durably

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Turn the epic 1 store into a running mail receiver: the owner points the MX of a test domain at the server, and mail is accepted on port 25 over TLS, resolved to accounts, Aliases and plus-addresses created from the CLI, and committed durably before the `250`. One supervised process resolves DNS through one validating resolver and gets its certificates with ACME. The epic ends with the owner's host running it under the final systemd unit and credential layout, which the Cutover adopts unchanged.

## Stories

- Story 2.1: Run the server as one supervised process with an admin socket
- Story 2.2: Change settings from the CLI with an audit trail
- Story 2.3: Resolve DNS through one DNSSEC-validating resolver
- Story 2.4: Add, verify and remove Hosted domains from the CLI
- Story 2.5: Manage Mailbox accounts from the CLI
- Story 2.6: Resolve Aliases, Catch-all and plus-addresses
- Story 2.7: Obtain certificates for the host set with ACME
- Story 2.8: Renew certificates, answer DNS challenges and serve the MTA-STS policy
- Story 2.9: Deliver a message durably into one account
- Story 2.10: Accept mail on port 25 and acknowledge it only once stored
- Story 2.11: Harden port 25: STARTTLS, strict framing and connection limits
- Story 2.12: Fan out mail for several accounts from one durable inbound record
- Story 2.13: Accept mail from a Trusted relay with the original client data
- Story 2.14: Run an interim host

## Requirements & Constraints

- **Durability:** every message that got `250` survives forced kills (nightly) and power loss (release tier), and a crash during fan-out neither loses nor duplicates a copy.
- **Fail closed:** no setting, empty directory or invalid configuration opens a relay; a Trusted relay gets no relaying right. Never root after binding; no setting executes a command.
- **No backscatter:** nothing is sent to an external sender after `250`. `postmaster` and `abuse` always route and are exempt from content refusal.
- **Resources:** ready within 3 s; 10 messages/s sustained on 2 cores; under 1 GB at 50 messages/s for one minute; 20 connections per address, a global cap, 5-minute command timeout. The idle memory budget is nearly full: a crate needing more takes it from another `types::limits` line.
- **Hostile input:** every parser has size, depth and cost limits plus a fuzz target; a panic ends one task and is counted.
- **Privacy:** logs carry pseudonymized peers and accounts, never content or full addresses at the default level. Outside contacts (ACME CA, blocklists, probes) are declared in the egress registry in `types`.
- **Operator output:** each failed check names its cause and fix.

## Technical Decisions

- **Process:** `serve` holds the data-directory lock; the CLI reaches it only through the Unix socket (`/api/v1/admin`, principal `LocalPeer { uid }`, service user or root). `keys init` and `preflight` run offline and open no store. `READY=1` follows stores open and listeners bound; the watchdog probes every writer; a dead writer exits the process. Drain: stop accepting, goodbye, durable commit within 1.5 s, flush.
- **Settings and audit:** the bootstrap TOML holds only data directory, host name, listeners, log level and credential name. Everything else is a registered `config` setting read through live handles. An action that is a `global.db` op carries its `audit::entry` in the same batch; any other calls `audit::record` first. Accounts appear in the audit log by pseudonym.
- **New persistence:** each op family, table, intent kind and log stream is registered in the binary's registries, with golden fixtures, retention and replay coverage. Ops declare whether they grow storage. Clock, randomness and network results are resolved before the op; store-derived values (UID, `seq`, thread, MAC link) in `prepare`.
- **Crate edges:** `layers.toml` is exhaustive. `directory` and `admin` have no `dns` edge, so DNS-backed commands go through `dnscheck` or the binary. Crates without an `alert`, `config` or `directory` edge get an injected `AlertSink`, settings handle or host-set handle.
- **DNS:** answers are `Secure`, `Insecure`, `Bogus` or `Unavailable`; undocumented blocklist codes are `Unavailable`. Spike S6: `dns` builds the single `MessageAuthenticator` and clones its resolver for all other lookups, on the hickory version `mail-auth` requires; its constructors join the clippy ban. Open: that route offers no custom trust anchor, which the signed e2e zone needs.
- **TLS and ACME:** only `tls` builds rustls configs: 1.2 floor, X25519MLKEM768 first, never post-quantum alone on SMTP. One host set derived from `directory` feeds SNI, certificate grouping and DNS checks. TLS-ALPN-01 or HTTP-01 when reachable; DNS-01 is manual. ECDSA P-256 by default; keys stay sealed behind `crypto` handles.
- **Port 25:** plaintext is accepted and recorded when the peer cannot do TLS 1.2; STARTTLS stays advertised after a failed handshake. Bytes pipelined after `STARTTLS` close the connection; bare CR or LF is rejected. The parser is the vendored `smtp-proto-tab` fork.
- **Resolution:** exact, Alias, plus-address, Masked alias (empty until epic 15), Catch-all, on an in-memory snapshot rebuilt after each directory op.
- **Delivery:** `delivery::deliver(message, recipients)`, whose message has its origin from its constructor, is the only builder of `DeliverMessage`, with named slots for later steps. Order: encrypted spool, blob temp file, fsync, rename, directory fsync, commit, `250`. One target account commits directly. Several targets commit one `queue.db` inbound record plus a body in `queue/blobs/` (server DEK), then fan out as idempotent intents. The spool holds nothing after `250`.
- **MIME:** one `MessageParser` built from `types::limits` (32 levels, 1,000 parts, and the limits on headers `mail-parser` has since 1.0.6); `mime` opens encoded messages itself (3 one inside the other), checks the limit flags after parsing and walks only leaf parts; decoded bytes are capped at twice the message size, and reading a 50 MB message takes at most 128 MiB on top of it. A message that hits a limit is stored whole, with partial metadata that say so (owner, 2026-12-22).
- **Account creation:** one `global.db` batch (account, wrapped DEK, blob-id key, audit entry, intent); the handler then creates `account.db` with its six role Mailboxes. Intent handlers are synchronous and must return quickly.
- **Client address:** one `types` peer value; `XCLIENT` or `XFORWARD` data is believed only from a listed Trusted relay.

## Cross-Story Dependencies

- 2.1, 2.2 and 2.3 (which also creates `alert`) underpin the rest. 2.4 precedes 2.5, 2.6 and 2.7; 2.7 precedes 2.8 and 2.11; 2.5, 2.6 and 2.9 precede 2.10, then 2.11 to 2.13.
- `http` is needed from 2.1 (admin socket) and 2.7 (port 80), before 2.8 describes it.
- 2.14 comes last: beyond its listed prerequisites it needs delivered mail, the 2.9 benchmark (to decide `MALLOC_ARENA_MAX`) and live inbound TLS from major providers. Its `keys init` creates no Recovery bundle; story 7.1 adds it.
- From epic 1: `Store::open_with_intents`, `intent_sweep` and `maintain`, the non-restartable exit status, and the e2e harness (pebble, Knot, Postfix), extended and never duplicated.
- Left to later epics: Activation links and sign-in (3), sender checks and spam verdict (4), outbound and DANE (5), full DNS record set and setup (7), Sieve and external Alias targets (9), quota admission, disk reserve and account destruction (12), alert dispatch and metrics endpoint (13).
