---
title: 'Story 1.3: Spike S3, TLS build and post-quantum interoperability'
type: 'feature'
created: '2026-12-08'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-2-gate-dependencies-licenses-and-ci-tiers-with-recorded-provenance.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-10 binds every listener to rustls on aws-lc-rs with X25519MLKEM768 offered first and a TLS 1.2 floor (NFR-18), but nothing has shown that this stack builds in our image and interoperates with the mail peers Tabellarius will meet, including the classical and plaintext fallbacks port 25 needs.

**Approach:** A throwaway spike in `spikes/s3-tls/` (own `[workspace]`, never shipped) builds rustls 0.23.48 and aws-lc-rs 1.19.0 in the CI image, provides a minimal SMTP client and server with the AD-10 policy, runs a local matrix against Postfix 3.7 and 3.10 in Docker, then outbound probes of the major MX from the development PC (owner renegotiation 2026-12-20, see Spec Change Log; inbound from the providers moves to story 2.14). A `VERDICT.md` closes it, the spine Deferred section records the result, and the spike code is removed.

## Boundaries & Constraints

**Always:**
- Spike crate has its own `[workspace]` and committed `Cargo.lock`; dependencies are Stack crates only (rustls 0.23.48 with the aws-lc-rs provider, aws-lc-rs 1.19.0; tokio not required). Builds run in the CI image (`scripts/ci-image.sh`) with `--locked`.
- Client policy: groups offered X25519MLKEM768 first then classical; no pure post-quantum group ever offered (asserted from the provider's group list); TLS 1.2 minimum; on a hybrid handshake failure one retry with an explicit classical-only list; on any TLS failure of an opportunistic peer one plaintext retry; no plaintext retry when the peer is flagged as policy-required (stands in for DANE, MTA-STS `enforce`, or a TLS requirement). Certificates are recorded, not verified (opportunistic port 25).
- Server policy: same groups and floor; a peer that cannot do TLS 1.2 or later continues in plaintext on port 25.
- Every cell records peer, direction, attempt (hybrid, classical retry, plaintext retry), negotiated version, group, suite, outcome, as JSON lines.
- Live runs are scripts the owner runs on the VPS: self-contained Docker, no mail sent outbound (EHLO, STARTTLS, QUIT), inbound accepts and discards. The VPS's backup Postfix is stopped only for the inbound window and restarted by the script on every exit path.
- Redaction: the owner's domains, the VPS hostname and IPs never reach a committed file; results name them `owner-modoboa`, `vps01`, `s3test.example.com`.
- Author `Romain G.`; no em dash; LF shell scripts; no commit.

**Never:** no workspace member, no `deny.toml` or workflow change, no new dependency outside the Stack, no change to the backup VPS beyond the stop/restart window, no spine edit other than the S3 result in Deferred and the spike table.

## Decisions

- Outbound peers: Gmail, Microsoft (outlook.com), Yahoo, iCloud, Proton, GMX, Orange, Free, and the owner's Modoboa, MX resolved at run time.
- Inbound: a test subdomain whose MX points to the VPS; the owner sends one mail from each provider account they hold.
- Fallback cells that no real peer triggers are proven locally: a middlebox mode of the spike drops a connection whose first TLS record exceeds 1,000 bytes (hybrid failure), and a Postfix configured for TLS 1.0 and 1.1 only (old peer), in both directions.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Build | `cargo build --release --locked` in the CI image and on `rust:1.100.1-bookworm` | both succeed; build time and size delta vs the baseline binary recorded | failure recorded in VERDICT |
| Modern peer | Postfix 3.7 / 3.10, real MX | TLS 1.3, group recorded (hybrid when the peer supports it) | N/A |
| Hybrid failure | middlebox mode | first attempt fails, one classical retry succeeds | no second retry |
| Old peer, opportunistic | TLS 1.0/1.1-only Postfix | no TLS 1.0/1.1 negotiated; one plaintext retry succeeds | N/A |
| Old peer, policy-required | same peer flagged required | delivery fails, no plaintext attempt | failure recorded |
| Inbound old peer | TLS 1.0/1.1-only Postfix sending to the spike server | session continues in plaintext, never TLS 1.0/1.1 | N/A |
| Offered groups | client and server configs | no pure post-quantum group in either list | test fails |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-10 L218-223; spike table L612-620 (S3 exit rule L616); Stack L463-465; spikes in the seed L533; Deferred L676-700. PRD NFR-18 `prd.md` L962.
- `scripts/ci-image.sh`, `docker/ci.Dockerfile` (story 1.2) -- the CI image to build in.
- `tests/e2e/peer-mta/Dockerfile` -- Postfix pattern to reuse for the 3.7 (bookworm) and 3.10 (trixie) peers; the spike gets its own compose under `spikes/s3-tls/`, not the harness's.
- Outbound port 25 is blocked from the development PC (checked 2026-12-07); only the VPS run reaches real MX.

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s3-tls/{Cargo.toml,Cargo.lock,src/}` -- client, server, middlebox modes and the policy above; unit test on the offered group lists.
- [x] `spikes/s3-tls/local/` -- compose with Postfix 3.7, 3.10 and an old-TLS Postfix; `run-local.sh` runs every local cell and writes `results/local.jsonl`.
- [x] `spikes/s3-tls/live/` -- `outbound.sh` and `inbound.sh` for the VPS (Docker only, redacted output to `results/live-*.jsonl`), `RUNBOOK.md` with the owner's steps (DNS record, stop window, accounts to send from, what to paste back).
- [x] `spikes/s3-tls/build.sh` -- the two builds with time and size, `results/build.json`.
- [x] `spikes/s3-tls/VERDICT.md` -- after the live run: exit rule, each criterion with evidence, AD-10 confirmed or amendment proposed.
- [x] Spine Deferred + spike table, then remove spike code (keep `VERDICT.md` and `results/`). Code removal follows the first commit (Spec Change Log).

**Acceptance Criteria:**
- Given the local run, when `sh spikes/s3-tls/local/run-local.sh` finishes, then every local matrix row holds with its JSON evidence and no container is left.
- Given the outbound probes from the development PC, when they finish, then each of the eight provider peers has a recorded final cell (inbound cells: story 2.14).
- Given the verdict, when the spike closes, then the spine Deferred section states the S3 result and only `VERDICT.md` and `results/` remain under `spikes/s3-tls/`.

## Verification

**Commands:**
- `sh spikes/s3-tls/build.sh` -- expected: both builds succeed, `results/build.json` written.
- `sh spikes/s3-tls/local/run-local.sh` -- expected: exit 0, every local cell recorded.
- `sh scripts/check.sh` -- expected: still exit 0 (the spike is outside the workspace).

## Implementation Notes

- Spike layout: `src/policy.rs` derives every group list from the aws-lc-rs provider list (`ALL_KX_GROUPS`, which holds the pure `MLKEM768` and `MLKEM1024`): hybrid-first is X25519MLKEM768 then the provider's classical groups (X25519 first), classical is the classical groups alone, the server uses hybrid-first. Unit tests classify every provider group, prove the pure post-quantum filter is exercised, and check the lists carried by the built client and server providers. `src/client.rs` holds the retry policy, `src/server.rs` the accept-and-discard server (no record for a connection that sends no command), `src/middlebox.rs` the dropping relay. `serve.sh` (baked into the image as `s3-serve`) makes a throwaway self-signed RSA-2048 certificate and starts the server. The spike image (`Dockerfile`) builds from `BUILD_IMAGE`, with no default: `run-local.sh` passes the CI image, the live scripts the digest-pinned `rust:1.100.1-bookworm` the CI image is built from. Unit tests run in the image build and their summary line is part of the evidence.
- Build cell (`results/build.json`, 2026-12-08, 24 CPUs): rustls 0.23.48 with aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0) builds with `--locked` in the CI image and in `rust:1.100.1-bookworm`, 22 s each from an empty target directory, byte-identical binaries. Against the workspace's `tabellarius` binary as baseline (no TLS), the release binary grows by 3,948,512 bytes (3,610,672 stripped). The CI image is recorded by its image ID next to its local tag. `cargo deny check` with the root `deny.toml` passes on the spike graph (no `ring`, no OpenSSL, one `aws-lc-sys`).
- Classical retry rule (spike choice, to confirm in the verdict): any TLS failure of the first attempt except a protocol-version refusal (`AlertReceived(ProtocolVersion)`, `ServerDoesNotSupportTls12Or13`, `ServerTlsVersionIsDisabledByOurConfig`, `SupportedVersionsExtensionRequired`) or a STARTTLS refused with an SMTP reply (454), since no group list can cure those; both still get the plaintext retry when the peer is opportunistic. After the handshake, an SMTP reply the client did not expect is an SMTP failure (no retry); a TLS error, timeout or dropped connection is a TLS one. A peer without STARTTLS is one record, `"outcome":"no-starttls"` when opportunistic, `"outcome":"fail"` with `"detail":"no STARTTLS"` when policy-required. Both sides record `handshake` (`Full` or `FullWithHelloRetryRequest`, from rustls `handshake_kind()`), so a live peer reaching X25519MLKEM768 only through a HelloRetryRequest shows it.
- The spike server answers RCPT for a domain other than its own with `450 4.7.1`, not `550`: during the live window it stands in for the backup MX, and the owner's real mail must retry the primary MX rather than bounce.
- Local matrix: all cells green on 2026-12-08 (`results/local.jsonl`), no container left. Peers added after review: a TLS 1.2-only Postfix (`tls12`: TLS 1.2 and a classical group negotiated on the first attempt, both directions, since the hybrid group exists only in TLS 1.3), a Postfix without STARTTLS (`notls`, opportunistic and required), and the middlebox under `--required` (one classical retry, no plaintext retry). The spike services are healthy once port 25 accepts a connection (a connection with no command leaves no record). Beyond the spec's peers, a third Postfix 3.10 (`postfix-3-10-pq`, empty `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups`, so OpenSSL 3.5 picks the groups) was added because Postfix 3.10 with its own defaults offers no ML-KEM group: without it no local cell would show X25519MLKEM768 negotiated against a non-rustls stack. With it, X25519MLKEM768 is negotiated in both directions.
- Findings for the verdict:
  - Postfix 3.10 (trixie, OpenSSL 3.5) does not offer X25519MLKEM768 by default; Postfix 3.11 offers it only after a HelloRetryRequest (`?X25519MLKEM768:DEFAULT`), per its release notes. Real MX may therefore show classical groups even where the library supports hybrid.
  - ClientHello sizes seen by the middlebox: rustls hybrid 1,443 bytes, rustls classical 221, OpenSSL 3.5 hybrid 1,623, Postfix 3.10 default 512.
  - Postfix as a sender has no classical retry. After a dropped hybrid ClientHello or a failed TLS 1.0/1.1 handshake it defers (4.7.5 "Cannot start TLS: handshake failure") and falls back to plaintext only once the message is older than `minimal_backoff_time` (300 s by default). The local peers shorten the backoff to 10 s so the fallback lands within the run. The inbound "continues in plaintext" row therefore holds, but the plaintext session comes from the sender's queue, minutes later; the verdict should say whether the server ought to remember such peers and stop advertising STARTTLS to them, or accept the sender-driven delay.
  - rustls refuses a TLS 1.0/1.1 ClientHello with `SignatureAlgorithmsExtensionRequired` (server side); a TLS 1.1-capped Postfix answers the rustls ClientHello with a `protocol_version` alert (client side). TLS 1.0 and 1.1 were never negotiated in any cell.
- Live scripts: the image is built on the PC by `live/pack.sh` (same `Dockerfile`, the pinned Rust image as `BUILD_IMAGE`) and saved to `live/s3-tls-live.tar`, a build artefact never to commit; `outbound.sh` and `inbound.sh` only `docker load` it, so nothing compiles on the backup MX. `inbound.sh` fails at once (Postfix restarted, logs on standard error) when the server is not running 3 s after start, refuses to overwrite the results with an empty file, and its restore runs under `set +e` with the trap set before any temporary file holding owner values exists. `redact.sh` redacts a host name only if it holds a dot or has at least 8 characters (a skipped name is reported), and `check_redacted` fails if the owner's certificate fingerprint survived. `outbound.sh` keeps only `dig` lines starting with a preference and writes a final fail record for a peer with no MX or no client output. `live/verify.sh` checks pasted results: a final record for every peer `outbound.sh` probes (labels read from its probe lines), no TLS 1.0/1.1, no pure post-quantum group offered; it lists inbound sessions per sender domain. Dry runs in a Debian container with stub `systemctl` and `docker`: end of window, SIGTERM, failure after the stop, failed bind, and missing image; every path left Postfix running and no temporary file, the failed bind kept the previous results, and a short host name `mx` left `mx.google.com` intact. `verify.sh` passed a complete fixture and reported all three failures on a broken one. `outbound.sh` was not run end to end. Port 25 to the outside was open from the development PC on 2026-12-08, contrary to the Code Map note: one manual probe of the Gmail MX (EHLO, STARTTLS, EHLO, QUIT) negotiated TLS 1.3 with X25519MLKEM768. It is not part of `results/`; the live cells stay the VPS run's.
- shellcheck 0.10.0 (`-s sh -x`) is clean on every spike script; no U+2014 and no CR in the spike files.
- Verified: `sh spikes/s3-tls/build.sh` exit 0; `sh spikes/s3-tls/local/run-local.sh` exit 0 with all 52 expectations `ok` and no container or network left; `sh spikes/s3-tls/live/pack.sh` exit 0 (52 MB tar, image answers `s3-tls groups`); `sh scripts/check.sh` exit 0 (before the review fixes, which touch only `spikes/s3-tls/`); spike `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
- Closed 2026-12-20 without the VPS run: outbound probes of the eight providers from the development PC (`results/pc-outbound.jsonl`, source address redacted to 192.0.2.10): six negotiate TLS 1.3 on the first attempt (Gmail, Yahoo, Proton with X25519MLKEM768; iCloud, GMX with X25519; Microsoft secp384r1 after a HelloRetryRequest), Orange refuses the residential source address at the greeting, Free answers 502 to EHLO. `VERDICT.md` written, spine spike table and Deferred updated. The live scripts and RUNBOOK stay with the spike code until its removal.

## Spec Change Log

- 2026-12-20, owner renegotiation: the owner dropped the live VPS run. Amended the Approach and the second acceptance criterion: outbound major-MX cells come from the development PC (port 25 open that day), inbound cells from the major providers and outbound cells to Orange, Free and the owner's Modoboa move to story 2.14 (interim host on live traffic, which covers AD-10). Spike code removal is moved after the first commit: with no commit yet, removing it now would leave no trace of the code in history. Known-bad state avoided: a verdict claiming inbound interop with providers that was never measured.

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap; plus one orchestrator finding).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | server.rs RCPT answers 550 for non-test domains while the spike replaces the backup MX | high | `server.rs` RCPT branch sends `550 5.7.1 relaying denied`; a real message for the owner's domain reaching the backup MX in the window would bounce | patch |
| 2 | inbound.sh announces the window without checking the server is up; empty results overwrite previous ones | medium | no check after `docker run --detach`; restore copies the redacted file whatever its size | patch |
| 3 | inbound.sh restore runs under `set -e`; temp files (with owner values) created before the trap | low | `set -eu` at top, trap set after `docker build`, `mktemp` before it | patch |
| 4 | redact.sh replaces a generic short hostname everywhere | medium | `\b<short>\b` on values from `hostname`; `mx` would rewrite `mx.google.com` | patch |
| 5 | Owner cert fingerprint blanking is not checked | medium | `check_redacted` loops over table values only; fingerprint is never one | patch |
| 6 | outbound.sh MX parse unfiltered; a silent probe leaves no cell | low | `dig +short` piped to `sort -n` without a filter; no line-count check after the client run | patch |
| 7 | Building on the VPS: rust image and fat-LTO build on the production backup MX, clean-up incomplete | medium | live scripts run `docker build` from `rust:1.100.1-bookworm`; RUNBOOK removes only the final image | patch |
| 8 | Live results have no checker against the acceptance criterion | medium | only `run-local.sh` has expectations | patch |
| 9 | 454 at STARTTLS gets no plaintext retry for an opportunistic peer | medium | `smtp::exchange(.., "STARTTLS", 220).map_err(Failure::Smtp)`; spec: any TLS failure of an opportunistic peer gets one plaintext retry | patch |
| 10 | Post-handshake EHLO refusal is classified as a TLS failure and retried | medium | `map_err(io_failure)` on the EHLO over TLS; an InvalidData from a reply code becomes `Failure::Tls` | patch |
| 11 | Required peer without STARTTLS recorded `no-starttls`, not `fail` | low | `Attempt::record` maps `NoStartTls` to `no-starttls` regardless of `required` | patch |
| 12 | HelloRetryRequest not recorded | medium | records hold offered and negotiated groups only; Postfix 3.11 reaches the hybrid group through HRR | patch |
| 13 | No TLS 1.2-only peer, no no-STARTTLS peer, classical retry under `--required` never run | medium | `start.sh` profiles are modern, openssl, old; the only required cell fails on a version alert | patch |
| 14 | compose healthchecks do not show listeners are bound; middleboxes have none | low | spike-server check is `test -s /tmp/cert.pem` | patch |
| 15 | run-local.sh trap omits HUP | low | `trap 'exit 130' INT TERM` | patch |
| 16 | build.json records the CI image by tag only | low | `"image": "tabellarius-ci:local"` | patch |
| 17 | Retry policy has no unit tests | low | the Docker matrix exercises every branch; factoring the decision out of `run` adds structure for a throwaway spike | reject |
| 18 | Middlebox models only an immediate drop, not a blackhole | low | true; timeout handling belongs to the production client (stories 5.x), and a new mode adds complexity | reject |
| 19 | build time measured on 24 CPUs, no `--cpus` cap | low | the spine asks for build time and size delta, not a runner-calibrated time; recorded with `cpus` | reject |
| 20 | classical() order after X25519 follows the provider | low | secp384r1 before secp256r1 is visible in local.jsonl; preference is irrelevant to interop and is pinned in the production config story | reject |
| 21 | redact.sh: a shorter value inside an already substituted placeholder | false | values are owner domains, host names and IPs; none can be a substring of `s3test.example.com`, `owner-modoboa`, `vps01` or the documentation addresses unless the owner domain is example.com | reject |
| 22 | client_config failure is retried as a TLS failure | false | the config is built from static provider data; a failure fails every local cell loudly | reject |
| 23 | Only the first IPv4 address of an MX is tried | low | major provider MX answer on every address; a loop adds code for an unlikely case | reject |
| 24 | Unbounded continuation lines from a hostile MX | low | peers are the nine named providers; each line is capped at 8 KiB and the probe is one-shot | reject |
| 25 | `+25` style reply codes parse | low | cosmetic for a spike against real MX | reject |
| 26 | Middlebox: ClientHello split under 5 bytes or split across reads | low | the rustls ClientHello is written in one piece on a local bridge; every local run inspected it | reject |
| 27 | Middlebox parses a plaintext chunk starting with 0x16 | false | SMTP command and DATA lines start with printable text; inspection only happens while `inspected` is false | reject |
| 28 | Middlebox leaves the upstream socket on a client read error | low | connection ends at the server's timeout; no effect on recorded cells | reject |
| 29 | server.rs RCPT without MAIL, stale from_domain | low | real senders follow the protocol; evidence field only | reject |
| 30 | main.rs ignores unknown options, `--peer --required` swallows the flag | low | all invocations are fixed in the scripts | reject |
| 31 | unit-tests.txt with several `test result` lines | low | the crate has one test target | reject |
| 32 | build.sh writes invalid JSON if nproc prints nothing | low | `docker run` of the image just used for the build; unlikely, fix adds a guard | reject |
| 33 | run-local.sh `wait_for` prints FAIL but returns 0 | false | every missing record is caught by the later `expect`/`at_least` checks | reject |
| 34 | Agent added a third Postfix 3.10 peer (`openssl` profile) outside the frozen matrix | low | additive: the frozen rows all still run; reported to the owner | reject |
