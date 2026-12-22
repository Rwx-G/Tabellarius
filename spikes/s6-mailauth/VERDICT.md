# Spike S6 verdict: mail-auth and mail-parser checks

Author: Romain G. Date: 2026-12-20. Story 1.18, decides the DMARC layer,
the MIME guard and the AD-29 resolver injection.

## Result

**Own DMARC policy layer: needed. MIME guard: explicit limits, a
limit-hit check and a decoded-bytes budget, defined below. Resolver
injection: `dns` owns the one `MessageAuthenticator` and shares its
resolver by cloning it.** The exit rule is met. The spike graph fails
`cargo deny` on one ban (`chacha20`, through hickory's `rand`), which is
a finding for the owner, not a spike failure.

Exit rule (spine, spike table): "RFC 9989 vectors and the cyclic
`message/rfc822` case decide whether an own DMARC policy layer is needed;
`mail-auth` resolves through `dns`".

| Criterion | Status | Evidence |
| --- | --- | --- |
| RFC 9989 vectors run through `mail-auth` | met; 6 divergent vectors, 4 rules | `results/vectors.jsonl`, `results/summary.json` |
| Author Tree Walks checked query by query | met; every checked walk matches | `results/summary.json` (`walk_checked`, `walk_matched`) |
| Cyclic `message/rfc822`, depth and width cases terminate | met, every case, every configuration | `results/mime.jsonl`, `results/mime-table.md` |
| Recommended guard run, its boundaries observed | met | `results/mime.jsonl` (`guard` rows) |
| Every `mail-auth` lookup visible in the authoritative server's log | met | `results/dns-queries.jsonl`, `results/summary.json` |
| No lookup bypasses the injected resolver | met | `results/summary.json` (`bypass_queries`, `down_not_all_failed`) |
| `mail-auth` resolves through `dns` | met by ownership inversion | `results/summary.json` (`shared_cache.passed`) |
| `cargo deny --locked check` with the root `deny.toml` | fails, `bans` | `results/deny.txt`, `results/deny.jsonl` |
| No container, network, volume or image left | met | `results/teardown.jsonl` |

`sh spikes/s6-mailauth/run.sh` exits 0 only when every evidence file is
written, `results/unit-tests.txt` holds a passing test run and
`results/summary.json` lists no failed check (`"failures":[]`): every
vector ran without error in both modes and both phases, no lookup reached
the canary, every lookup failed with the server stopped, every checked
walk matched, and the shared-cache probe passed. `sh scripts/check.sh`
still exits 0: the spike is not a workspace member.

## Dependency policy

`cargo deny --locked --config deny.toml check` on the spike graph:
`advisories ok, bans FAILED, licenses ok, sources ok` (exit 2).

- **One error:** `chacha20 0.10.2` is banned (AD-10, "ciphers come from
  aws-lc-rs only"). It enters through `rand 0.10.5`, which
  `hickory-proto` and `hickory-net` 0.26.4 use for their thread RNG
  (query IDs and source ports). `mail-auth` does not add it: hickory
  0.26.4 is already a Stack row, so the workspace hits the same error the
  day `dns` adds hickory. `deny.toml` was not touched (story rule).
  Recommendation for the owner: a crate-scoped `wrappers = ["rand"]` on
  the `chacha20` ban, reason "rand's CSPRNG, not a data cipher". It gives
  up the guarantee that no ChaCha20 code is linked at all; data ciphers
  still come only from aws-lc-rs, since every other path to `chacha20`
  stays banned.
- **Warnings:** `untrusted` twice (0.7.1 through `aws-lc-rs`, 0.9.0
  through `rustls-webpki`), and the existing unused-wrapper warnings.
- **Graph:** resolved for `x86_64-unknown-linux-gnu`, all edge kinds: no
  `ring`, no `openssl`/`openssl-sys`, one `aws-lc-sys` (0.47.0). `ring`
  is listed in `Cargo.lock` only as an optional dependency of
  `hickory-proto` and `rustls-webpki` that no enabled feature builds.
- **Lock pins:** cargo first resolved `aws-lc-rs` 1.20.0 (with
  `aws-lc-sys` 0.48.0) and `rustls` 0.23.49. The lock was moved to the
  Stack versions (1.19.0, 0.23.48) with `cargo update --precise`. The
  workspace will need the same pins, or `=` requirements, when it adds
  these crates.
- **Features:** the spike's own `hickory-resolver` dependency is
  `default-features = false` with `tokio` and `dnssec-aws-lc-rs` only.
  `results/hickory-features.txt` (`cargo tree -e features -i
  hickory-resolver`) shows hickory's `default` feature, and with it
  `system-config`, turned on by `mail-auth v0.17.0` itself, which
  declares `hickory-resolver = "0.26"` without `default-features = false`.
  Its `aws-lc-rs` feature also turns on `tls-aws-lc-rs`. That is harmless
  once the resolver comes from `dns`, since nothing reads the system
  configuration, but it means the feature set is not under the
  workspace's control.

## RFC 9989 vectors

34 vectors (`src/vectors.rs`), each with its zone generated into
`results/auth.zone` and the authoritative server's zone list into
`results/auth-zones.conf`. Each one is run DKIM, then SPF, then DMARC, as
a receiver would, against a Knot authoritative server on an internal
network. The expectation is the RFC 9989 outcome, and the section is in
each vector's `rule`. Same results in both resolver modes (below).

A vector with a `walk` has its author Tree Walk compared for equality
with the lookups the bridge saw once DMARC evaluation started: the run
of `_dmarc` TXT lookups over suffixes of the author domain, each with
fewer labels than the one before. A ninth query, a skipped name or a
reordered one is a mismatch.

| Vector | RFC 9989 point | Expected | `mail-auth` 0.17.0 |
| --- | --- | --- | --- |
| v01-simple-org | B.4.1 | pass, reject | same |
| v02-deep-walk | 4.10, B.4.2: 8 queries, 13 labels jump to 7 | pass, quarantine | same, walk matches |
| v02f-deep-walk-fail | 4.10.1 Org Domain record, sp | fail, quarantine | same |
| v03-psd-org | 4.10.2, B.4.3 psd=y | pass, quarantine | same, walk matches (stops at psd=y) |
| v04-psd-policy-sp | 4.10.1 PSD record, sp | fail, quarantine | same |
| v05-psd-policy-np | 4.10.1, 3.2.13 PSD record, np | fail, reject | same |
| v06-np-nonexistent | 4.7 np over sp | fail, reject | same |
| v07-sp-existing | 4.7 sp, not np | fail, quarantine | same |
| v08-np-absent | 4.7 no np, sp | fail, quarantine | same |
| v09-exists-mx-only | A.4 any RR exists | fail, quarantine | same |
| v10-exists-empty-non-terminal | A.4 ENT exists | fail, quarantine | same |
| v11-pct-ignored | C.5.2 pct removed | fail, reject | same |
| v12-rf-ri-ignored | C.5.2 rf, ri removed | fail, quarantine | same |
| v13-t-testing | 4.7 t=y one level down | fail, quarantine | same |
| v14-spf-strict | 4.4 aspf=s | fail, reject | same |
| v15-spf-relaxed | 4.4 aspf=r | pass, reject | same |
| v16-dkim-strict | 4.4 adkim=s | fail, reject | same |
| v17-dkim-relaxed | 4.4 adkim=r | pass, reject | same |
| v18-tree-walk-not-psl | 4.10.2 psd=n | fail, reject | same, walk matches (stops at psd=n) |
| v19-multiple-records | 4.10: several records, all discarded | no DMARC | **fail, p=none** |
| v19b-multiple-records-reversed | as v19, the p=reject record first | no DMARC | **fail, p=reject** |
| v20-version-case | 4.7: `DMARC1` is case sensitive | no DMARC | **fail, reject from `v=dmarc1`** |
| v21-invalid-p-with-rua | 4.10.1: invalid p with rua acts as p=none | fail, none, reports | **permerror, no record, no report** |
| v22-invalid-p-without-rua | 4.10.1: invalid p without rua | no DMARC | **permerror** (same disposition) |
| v23-invalid-np-with-rua | 4.10.1: invalid np with rua acts as p=none | fail, none, reports | **permerror, no record, no report** |
| v24-missing-p-with-rua | 4.10.1 | fail, none | same |
| v25-missing-p-without-rua | 4.10.1 | no DMARC | same |
| v26-psd-at-author | 4.10.2 rule 2 | fail, reject | same, walk matches (one query) |
| v27-intermediate-record-not-policy | 4.10.1 | fail, reject | same |
| v28-spf-mechanisms | RFC 7208 mx, a, exists, include | pass, reject | same |
| v29-split-strings | 4.5: character-strings concatenated | fail, reject | same |
| v30-other-txt-beside | 4.10 step 2: non-DMARC TXT discarded | fail, reject | same |
| v31-psd-u | 4.7 psd=u: the walk goes on | fail, reject | same, walk matches |
| v32-servfail-mid-walk | 4.10.1, 5.3.6: SERVFAIL on `_dmarc.mid.v32` | temperror, no policy | same |

`np` on a PSD record is v05 (`psd=y; np=reject`, NXDOMAIN author). The
SERVFAIL of v32 comes from a zone Knot is configured for and never loads
(`results/auth-zones.conf`); the auth log shows SERVFAIL for that name
only, and both modes report temperror.

`mail-auth` implements the RFC 9989 tree walk, PSD handling (`y`, `n`,
`u`), np and sp, t=y, the removal of pct, rf and ri, TXT concatenation,
the discarding of non-DMARC TXT, DNS errors during the walk, and
alignment correctly. The tree walk and PSD handling are RFC 9989
behaviour, not RFC 7489 with a public suffix list (v18). It diverges only
on record validity:

- **v19, v19b and v20 apply a policy RFC 9989 says does not exist.** v20
  rejects mail on a `v=dmarc1` record (the version match is ASCII
  case-insensitive, as read in the source). v19 and v19b publish the same
  pair of records, with the other one first in the zone file and in
  canonical RRset order (it is also the shorter one), and `mail-auth`
  applies the first: p=none in v19, p=reject in v19b. That matches
  `parse_records`, which keeps the first record that parses. The order of
  the answer itself was not logged, and Knot returned the same record on
  every run; that a server or resolver rotating RRsets would flip the
  disposition from one try to the next is inferred, not exercised.
- **v21 and v23 lose aggregate reporting.** An invalid `p` or `np`
  makes the whole record a parse error, so the domain that asked for
  reports gets none, and the result is permerror instead of an applied
  p=none.
- v22 differs only in name (permerror against none); the message is
  treated the same.

Divergences are listed, not fixed, as the story requires.

## Decision: own DMARC policy layer

**Needed.** Tabellarius evaluates DMARC itself: record discovery through
`dns`, the RFC 9989 record validity rules (4.7, 4.10), policy discovery,
alignment and disposition. It uses `mail-auth` for DKIM, SPF and ARC and
reads their outputs. The 34 vectors become the layer's test suite. All
six divergent vectors go upstream, as four issues, one per rule:
multiple records (v19, v19b), the version case (v20), an invalid `p` or
`np` with `rua` (v21, v23), and permerror where RFC 9989 says no DMARC
(v22). None is left out: v22 changes no disposition, but it changes the
`dmarc=` result a receiver records.

What it gives up: a few hundred lines that duplicate `mail-auth`'s own
DMARC evaluation and have to follow RFC errata ourselves. The
alternative, filtering `_dmarc` answers before `mail-auth` parses them,
cannot express "act as p=none and keep rua", so it would fix v19, v19b
and v20 but not v21 and v23.

## Hostile MIME

`mail-parser` 1.0.4, one child process per case and per configuration,
60 s hard timeout, 4 GiB memory cap (`compose.yaml`, service `mime`).
Configurations: `default` is `MessageParser::new()`, which in 1.0.4 is
also what `MessageParser::default()` returns (`impl Default` calls
`new()`): nesting depth 64, 10,000 parts, encoded nesting 3. `unbounded`
lifts the three limits to `usize::MAX`. `guard` sets the limits
recommended below (depth 32, 1,000 parts, encoded nesting 3); each line
of `mime.jsonl` records the limits it ran with.

Peak memory is the rise in VmHWM after a reset through
`/proc/self/clear_refs`. "All-parts bytes" is the sum of `decoded_len()`
over every part, what a consumer that reads each part once handles.
"Leaf bytes" sums only the parts that are neither multipart nor
`message/rfc822`, what the guard's leaf-only walk handles. "First flagged
part" is the index of the first part with a limit flag. The table is
`results/mime-table.md`, which `run.sh` renders from `results/mime.jsonl`
on every run; this copy is from the 2026-12-20 run that produced the
committed results.

| Case | Config | Outcome | Input bytes | Parts | Nested messages | Limit flags | First flagged part | Parse ms | Peak rise KiB | All-parts bytes | x input | Leaf bytes | x input |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| rfc822-self-chain-4096 | default | terminated | 409668 | 64 | 64 | 1 | 63 | 0.042 | 224 | 26010752 | 63.49 | 403268 | 0.98 |
| rfc822-self-chain-4096 | unbounded | terminated | 409668 | 4097 | 4097 | 0 | null | 4.332 | 1972 | 838934534 | 2047.84 | 6 | 0.00 |
| rfc822-self-chain-4096 | guard | terminated | 409668 | 32 | 32 | 1 | 31 | 0.025 | 284 | 13056576 | 31.87 | 406468 | 0.99 |
| rfc822-self-multipart-4096 | default | terminated | 868420 | 8224 | 32 | 4065 | 95 | 1.450 | 1244 | 51960640 | 59.83 | 487876 | 0.56 |
| rfc822-self-multipart-4096 | unbounded | terminated | 868420 | 12289 | 4097 | 0 | null | 12.444 | 3040 | 3556859910 | 4095.78 | 16390 | 0.02 |
| rfc822-self-multipart-4096 | guard | terminated | 868420 | 1000 | 16 | 477 | 47 | 0.177 | 356 | 27698336 | 31.90 | 827204 | 0.95 |
| rfc822-self-base64-24 | default | terminated | 819157 | 4 | 4 | 1 | 3 | 0.113 | 280 | 1588582 | 1.94 | 233343 | 0.28 |
| rfc822-self-base64-24 | unbounded | terminated | 819157 | 25 | 25 | 0 | null | 0.306 | 1196 | 2214313 | 2.70 | 6 | 0.00 |
| rfc822-self-base64-24 | guard | terminated | 819157 | 4 | 4 | 1 | 3 | 0.086 | 144 | 1588582 | 1.94 | 233343 | 0.28 |
| depth-31 | default | terminated | 2087 | 32 | 1 | 0 | null | 0.017 | 204 | 31564 | 15.12 | 4 | 0.00 |
| depth-31 | unbounded | terminated | 2087 | 32 | 1 | 0 | null | 0.017 | 204 | 31564 | 15.12 | 4 | 0.00 |
| depth-31 | guard | terminated | 2087 | 32 | 1 | 0 | null | 0.016 | 324 | 31564 | 15.12 | 4 | 0.00 |
| depth-32 | default | terminated | 2152 | 33 | 1 | 0 | null | 0.020 | 196 | 33627 | 15.63 | 4 | 0.00 |
| depth-32 | unbounded | terminated | 2152 | 33 | 1 | 0 | null | 0.018 | 208 | 33627 | 15.63 | 4 | 0.00 |
| depth-32 | guard | terminated | 2152 | 32 | 1 | 1 | 31 | 0.018 | 252 | 33623 | 15.62 | 48 | 0.02 |
| depth-33 | default | terminated | 2217 | 34 | 1 | 0 | null | 0.020 | 276 | 35755 | 16.13 | 4 | 0.00 |
| depth-33 | unbounded | terminated | 2217 | 34 | 1 | 0 | null | 0.017 | 272 | 35755 | 16.13 | 4 | 0.00 |
| depth-33 | guard | terminated | 2217 | 32 | 1 | 1 | 31 | 0.016 | 140 | 35703 | 16.10 | 113 | 0.05 |
| depth-100 | default | terminated | 6572 | 64 | 1 | 1 | 63 | 0.038 | 200 | 283719 | 43.17 | 2388 | 0.36 |
| depth-100 | unbounded | terminated | 6572 | 101 | 1 | 0 | null | 0.036 | 220 | 326401 | 49.67 | 4 | 0.00 |
| depth-100 | guard | terminated | 6572 | 32 | 1 | 1 | 31 | 0.028 | 140 | 175063 | 26.64 | 4468 | 0.68 |
| depth-1000 | default | terminated | 67772 | 64 | 1 | 1 | 63 | 0.347 | 264 | 4200519 | 61.98 | 63588 | 0.94 |
| depth-1000 | unbounded | terminated | 67772 | 1001 | 1 | 0 | null | 0.249 | 548 | 34000801 | 501.69 | 4 | 0.00 |
| depth-1000 | guard | terminated | 67772 | 32 | 1 | 1 | 31 | 0.200 | 136 | 2133463 | 31.48 | 65668 | 0.97 |
| width-998 | default | terminated | 42926 | 999 | 1 | 0 | null | 0.139 | 424 | 50685 | 1.18 | 7874 | 0.18 |
| width-998 | unbounded | terminated | 42926 | 999 | 1 | 0 | null | 0.151 | 348 | 50685 | 1.18 | 7874 | 0.18 |
| width-998 | guard | terminated | 42926 | 999 | 1 | 0 | null | 0.137 | 364 | 50685 | 1.18 | 7874 | 0.18 |
| width-999 | default | terminated | 42969 | 1000 | 1 | 0 | null | 0.131 | 428 | 50736 | 1.18 | 7882 | 0.18 |
| width-999 | unbounded | terminated | 42969 | 1000 | 1 | 0 | null | 0.138 | 308 | 50736 | 1.18 | 7882 | 0.18 |
| width-999 | guard | terminated | 42969 | 1000 | 1 | 0 | null | 0.170 | 348 | 50736 | 1.18 | 7882 | 0.18 |
| width-1000 | default | terminated | 43012 | 1001 | 1 | 0 | null | 0.162 | 300 | 50787 | 1.18 | 7890 | 0.18 |
| width-1000 | unbounded | terminated | 43012 | 1001 | 1 | 0 | null | 0.140 | 364 | 50787 | 1.18 | 7890 | 0.18 |
| width-1000 | guard | terminated | 43012 | 1000 | 1 | 1 | 999 | 0.147 | 364 | 50831 | 1.18 | 7934 | 0.18 |
| width-1001 | default | terminated | 43056 | 1002 | 1 | 0 | null | 0.150 | 348 | 50840 | 1.18 | 7899 | 0.18 |
| width-1001 | unbounded | terminated | 43056 | 1002 | 1 | 0 | null | 0.146 | 364 | 50840 | 1.18 | 7899 | 0.18 |
| width-1001 | guard | terminated | 43056 | 1000 | 1 | 1 | 999 | 0.137 | 360 | 50919 | 1.18 | 7978 | 0.19 |
| width-100000 | default | terminated | 4489012 | 10000 | 1 | 1 | 9999 | 1.326 | 1396 | 8627831 | 1.92 | 4138934 | 0.92 |
| width-100000 | unbounded | terminated | 4489012 | 100001 | 1 | 0 | null | 12.024 | 11940 | 5477787 | 1.22 | 988890 | 0.22 |
| width-100000 | guard | terminated | 4489012 | 1000 | 1 | 1 | 999 | 0.130 | 316 | 8942831 | 1.99 | 4453934 | 0.99 |

Every case terminated within milliseconds, with no timeout, no signal and
no stack overflow, under every configuration: the parser is iterative and
borrows from the input. The cyclic case cannot loop, because a message
only embeds a copy of itself by repetition, and the parser follows the
repetition until `max_depth`, then stops.

Boundaries observed under the guard, both off by one against the case
names because the limits count parts, the root included:

- **Depth.** `max_depth` 32 passes depth-31 (31 nested multiparts, 32
  parts deep counting the root and the leaf) and flags depth-32 and
  depth-33 at part 31, keeping 32 parts. A message passes when its
  deepest chain holds at most 32 parts, so 31 multipart levels below the
  root at most. In the self-embedding multipart each level is two parts
  (the multipart and its `message/rfc822`), so the guard keeps 16 nested
  messages.
- **Parts.** `max_parts` 1,000 passes width-999 (1,000 parts with the
  root) and flags width-1000 and width-1001 at part 999, keeping 1,000
  parts. A multipart passes with at most 999 children.
- **Encoded nesting.** The base64 self-embedding stops at 4 messages,
  flagged at part 3, under both `default` and `guard`.

Three findings set the guard:

1. **Limits truncate silently.** At a limit `parse` still returns a
   message. The only trace is a `LIMIT_REACHED` or `NESTING_LIMIT` flag
   on one part, and the content past the limit is not parsed into parts:
   it stays in the flagged part. A consumer that ignores the flag scans
   part of a message and delivers the rest unscanned. With 100,000 parts
   the default parse stops at 10,000.
2. **Nested messages amplify consumers, not the parser.** A
   `message/rfc822` part's content holds every message nested inside it,
   so reading each part once is quadratic in the nesting depth: about
   4,096 times the input for rfc822-self-multipart-4096 with limits
   lifted, about 60 times at the defaults, about 32 times under the guard.
   Reading leaf parts only stays at or under the input size in every
   case and configuration.
3. **The defaults are generous and implicit.** They come from the crate,
   not from `types::limits`.

### The guard `mime` must add

- Build the one `MessageParser` from `types::limits`, never from the
  defaults: `max_depth` 32, `max_parts` 1,000, `max_encoded_nesting` 3.
  That admits 31 multipart levels and 999 parts in one multipart, and
  refuses the matrix's 33 levels and 1,001 parts. Under the guard every
  case parses in under 1 ms and under 0.5 MiB of peak rise, so these
  limits bound the consumers, not the parser.
- After parsing, check every part for `LIMIT_REACHED` and
  `NESTING_LIMIT`. A message that hits a limit is hostile input (AD-15).
  Inbound SMTP rejects it at DATA (5.6.0) instead of delivering it
  partly scanned. Other paths (APPEND, import) store it marked unscanned.
- Walk parts once, through leaf parts only. A consumer (indexing, the
  spam layers, the attachment inventory) never materializes a
  `message/rfc822` part's whole content. Every decoded byte is charged to
  a per-message budget of **2 times the message size** (`types::limits`).
  The measured leaf-only walk never exceeds 1 times the input (0.99 at
  most, width-100000 and rfc822-self-chain-4096 under the guard). The
  other factor of 2 is room for charset conversion to UTF-8, which can
  double a single-byte text; that part is reasoned, not measured. The
  budget bounds the worst all-parts walk measured under the guard,
  rfc822-self-multipart-4096 at about 32 times its input: a consumer that
  strays from the leaf-only walk is stopped after about a sixteenth of it.

The values are a recommendation from these measurements. They were not
checked against a real mail corpus; story work on `mime` should confirm
that no legitimate message in its fixtures hits the depth or part limit
or the budget.

## Resolver injection

`mail-auth` 0.17.0 cannot take an existing resolver. `MessageAuthenticator`
holds its `TokioResolver` in a `pub(crate)` field, and its constructors
all build a new resolver from a `ResolverConfig` and `ResolverOpts`
(`new`, `new_system_conf`, and the Cloudflare, Google and Quad9 presets).
The one public way in is `resolver()`, which returns the resolver it
built. The spike measured three ways to put `mail-auth` behind AD-29's one
resolver. Every lookup was checked against the authoritative server's
dnstap log, the runners' system resolver points at a canary server that
answers every name with a record that would change a DMARC result, and
the system-resolver probe proves that the canary logs what reaches it.

| Mode | How | Lookups in the auth log | Reached the canary | Server stopped |
| --- | --- | --- | --- | --- |
| direct | `MessageAuthenticator::new` naming only `dns`'s servers | the same distinct set as bridge | none | every vector temperror |
| bridge | `DnsCache` answering every read through one shared hickory resolver, `mail-auth`'s own resolver pointed at the canary | each asked by the bridge and logged, none extra | none | every lookup failed |
| owner | `dns` builds the `MessageAuthenticator` and shares `authenticator.resolver().clone()` | `_dmarc.v01.test` and the DKIM key once each, though both sides read both | none | not run (same resolver as direct) |

The owner probe passes only when both clone lookups succeed, `mail-auth`
gives v01's expected result with no difference, and the auth server saw
each of the two names exactly once from the owner runner; the summary
lists every query that runner made. A count of one with `mail-auth`
never asking would fail on the result.

What the bridge saw covers TXT, MX, A and AAAA lookups (SPF `mx`, `a`,
`exists` and `include` in v28). PTR is not exercised by any vector.

**Decision: ownership inversion.** `dns` constructs the single
`MessageAuthenticator` from its own configuration and options. Every
other lookup in `dns` goes through `authenticator.resolver().clone()`.
A hickory `Resolver` clone shares its cache and pool context, as read
in the source (`Arc` pool context, moka cache) and as shown by the owner
probe: a name looked up through the clone is not asked again by
`mail-auth`, and the reverse holds too. So there is one resolver, one
cache and one validation policy, with no fork and no adapter.
`MessageAuthenticator::new` and its presets join the
`clippy::disallowed_methods` list, with the one `#[expect]` in `dns`.

`layers.toml` allows it. Its rows constrain edges between workspace
crates and forks. A registry crate is constrained only by `pure_layers`
(L1 may not reach `impure_packages`). `dns` is L2, so `dns` depending on
`mail-auth` needs no row change. `dns` hosts the authenticator and hands
it out. `smtp` (L3, already allowed `dns` and the `mail-auth-reports-tab`
fork) and `spam` (L2, allowed `dns`) call the verifiers on it, and depend
on `mail-auth` for its parameter and output types.

What it gives up:

- **The resolver's knobs.** `dns` can only set what `ResolverConfig` and
  `ResolverOpts` carry. The builder's TLS configuration, custom trust
  anchors, opportunistic encryption and a custom connection provider are
  out of reach. None of these is required by AD-29 today: DNSSEC
  validation is `ResolverOpts::validate`, with hickory's default trust
  anchor.
- **The resolver's version.** The resolver the server uses is the one
  `mail-auth` builds, so its hickory version is the one `mail-auth`
  requires (`hickory-resolver = "0.26"` in 0.17.0). `dns` must pin the
  same 0.26.x, or the types do not match and two hickory versions are
  built. A hickory minor upgrade waits for a `mail-auth` release that
  moves to it, as an `aws-lc-rs` upgrade already does (spine, cargo
  policy).
- **Dependency weight.** Every crate allowed to depend on `dns` (`tls`,
  `fetch`, `acme`, `dnscheck`, `spam`, `smtp`) compiles `mail-auth`
  once it does. The binary does not grow, since it links `mail-auth`
  anyway.

If a resolver knob becomes required, the fallback is a one-constructor
upstream PR (`MessageAuthenticator::from_resolver`), vendored as a fork
until it is released.

Rejected:

- **direct:** the configuration names `dns`'s servers, but it builds a
  second resolver with its own cache and validation state, which is what
  AD-29 prevents.
- **bridge:** it works, and nothing bypassed it. But each lookup in
  flight holds a thread (`block_in_place` hands the worker's core to a
  blocking-pool thread), against AD-1's blocking pool. A negative
  answer can only carry a response code, so timeouts and SERVFAIL for A,
  AAAA, MX and PTR collapse into one value. The TXT record type has to be
  guessed from the name (`_dmarc.`, `._domainkey.`). And the cache key is
  recovered from a `Hash` implementation. Too fragile for production.

Not verified here: how `mail-auth` reports a DNSSEC-bogus answer when
`validate` is on (no signed zone in the spike). That belongs to the
`dns` story that turns validation on.

## Harness

`run.sh` builds the CI image (`scripts/ci-image.sh`) and the spike from
it, runs `cargo deny` and the hickory feature tree, generates the zone
and the zone list, and starts two Knot 3.5 servers, `auth` and `canary`,
on an internal network with no route out. It copies the unit-test run
out of the image, then runs the system-resolver probe, each mode with
`auth` up and then stopped, and the shared-cache probe. Then it prints
the dnstap captures, checks them against the vector results
(`s6-mailauth check`), runs the MIME suite with no network, renders its
table, asserts the summary, and tears everything down on every exit
path, counting the containers, networks, volumes and images left.

## What remains of the spike

`VERDICT.md` and `results/` stay. As for S3, the spike code is kept
until the first commit, so it enters the history once, and is removed
in the commit that follows.

## Upstream reports

On 2026-12-21 the divergences were reproduced on mail-auth 0.17.3 and `main` (`09fdd1e`) and reported upstream, grouped by cause: stalwartlabs/mail-auth#81 (v19 to v20: case-insensitive `v=DMARC1` and the first of several records applied) and stalwartlabs/mail-auth#82 (v21 to v23: an invalid tag value fails the whole record and ends the Tree Walk with `permerror`).
