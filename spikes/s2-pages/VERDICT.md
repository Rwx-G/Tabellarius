# Spike S2 verdict: page encryption and the `server.keys` format

Author: Romain G. Date: 2026-12-20. Story 1.4, decides the page cipher of
AD-9.

## Result

**Rust VFS confirmed.** The Rust VFS over `libsqlite3-sys`, sealing every
page with AES-256-GCM-SIV through aws-lc-rs, holds every row of the matrix.
SQLite3 Multiple Ciphers 2.7.1 holds the rows of the spec too, but fails
the spike's own WAL recovery row (it drops committed transactions silently
after a damaged WAL frame), costs about three times as much per page,
brings a second crypto library and patches SQLite's WAL code. It is not
needed, so no owner decision on AD-10 and no `deny.toml` exception is
asked for.

Exit rule (spine, spike table): "Rust VFS confirmed, or SQLite3MC with an
owner decision on AD-10 and a crate-scoped `deny.toml` exception; a
negative result for both goes to the owner (FR-60)".

The production rules this verdict sets for the `vfs` and `store` stories
are collected at the end, under "Rules for production".

| Matrix row | Rust VFS | SQLite3MC (chacha20) | Evidence |
| --- | --- | --- | --- |
| Sentinels (rows, FTS5), WAL mode, before and after checkpoint | met | met | `sentinels_wal` |
| Sentinels, rollback-journal mode | met | met | `sentinels_delete` |
| Tamper: one bit in each page of the database | met, 1400 of 1400 reads fail | met, 1400 of 1400 | `tamper_db` |
| Tamper: one bit in each newest WAL frame page, server running | met, 71 of 71 reads fail | met, 71 of 71 | `tamper_wal.online_newest_frame_pages` |
| Tamper: one bit in each WAL frame page, server stopped | 96 of 97 reads fail; the last frame ends the WAL at the previous commit (torn-tail rule) | 0 of 97 fail; all 97 end the WAL at an earlier commit | `tamper_wal.offline.page` |
| Tamper: WAL frame headers, server stopped | every flip ends the WAL at an earlier commit, no altered data | same | `tamper_wal.offline` |
| Tamper: one bit in each hot-journal record page | met, 105 of 105 | met, 105 of 105 | `tamper_journal` |
| Wrong key: error before the first row | met (`SQLITE_IOERR_DATA`) | met (`SQLITE_NOTADB`) | `wrong_key` |
| Wrong key or missing generation with committed rows only in the WAL: error, nothing discarded | met | met (wrong key; no generations) | `wal_wrong_key` |
| WAL recovery: torn tail truncates, damage is an error that keeps the WAL | met | **not met**: damage drops both transactions silently | `wal_recovery` |
| WAL concurrency: one writer, four readers, 5 s | met, no error, every snapshot consistent | met | `wal_concurrency` |
| Crash: 100 kills during writes, WAL mode | met, integrity ok, no nonce reuse | met | `crash_wal` |
| Crash: 100 kills during writes, journal mode | met, integrity ok, no nonce reuse | met | `crash_delete` |
| Temp files: large sort without index, index build, FTS5 `optimize`, `VACUUM` | met, no file besides db and WAL | met | `temp_files` |
| `server.keys` damage | met: every truncation, every bit flip, versions 0, 2, 255 rejected | N/A | `keys.json` |

Every row also runs against unencrypted SQLite as a control (`plain` in
each suite file). Where encryption is what makes a row hold, the control
expects the opposite: the sentinels are found in the database, the WAL
and the journal; flipped bits silently alter data (1144 of 1336 database
flips, 49 of 70 online WAL flips, 75 of 105 journal flips); a wrong key
reads every row; a damaged WAL frame drops the committed transactions
after it without an error. Where the row checks the harness or SQLite
itself (concurrency, crash, temp files, the right key reading rows kept in
the WAL), the control expects the same result as the prototypes. Each
control row carries its `role` in the JSON. That proves the tests can
fail.

The crash rows kill the writer with SIGKILL: the operating system keeps
every write the process made, so they test the recovery paths, not power
loss or lost writes. S1 tests those (NFR-11).

`results/` holds the evidence of one run of `sh spikes/s2-pages/run.sh`,
which empties it first: `rust-vfs-*.json` and `mc-*.json` (build facts,
suite, benchmark), `keys.json`, `unit-tests-*.txt` and `environment.json`
(the CI image tag and local image ID, the local ID of the spike image
built on it, rustc 1.100.1, 24 CPUs, Intel Core Ultra 9 285K, WSL2
kernel; the IDs are local image IDs, not registry digests). The script
exits non-zero only on a build, unit-test or harness failure, so a failing
matrix row stays recorded as evidence.

## Build

The spike has its own workspace and lock file and builds with `--locked`
in an image derived from the CI image of `scripts/ci-image.sh`. Two
binaries come out of one crate:

- `rust-vfs`: rusqlite 0.43.0 with `bundled`, libsqlite3-sys 0.40.0
  (SQLite 3.54.1), aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0). SQLite is built
  with `SQLITE_TEMP_STORE=3` through `LIBSQLITE3_FLAGS`, plus
  `SQLITE_ENABLE_DBPAGE_VTAB` for the test harness only (it reads pages
  through `sqlite_dbpage`). FTS5 comes with the bundled build. The compile
  options are recorded in `rust-vfs-build.json`.
- `mc`: the SQLite3MC 2.7.1 amalgamation (based on SQLite 3.54.1),
  downloaded by the spike `Dockerfile`, checked against SHA-256
  `d6bc59678e015c5ac6d3ec5d7b657c351230b36c8052b185e446c9d52ba01af0`,
  compiled with the same flags into a static `libsqlite3.a`, and linked
  through libsqlite3-sys's non-bundled path (`SQLITE3_LIB_DIR`,
  `SQLITE3_STATIC`) with rusqlite's `modern_sqlite` bindings. No
  SQLite3MC code exists outside `spikes/s2-pages/`.

Both C sides are built at `-O3`: the cc crate turns cargo's opt-level 3
into `-O3` for the bundled SQLite, and the Dockerfile builds SQLite3MC
with `-O3`. The suite runs the `release` profile (debug assertions and
overflow checks on); the measurements run the `measure` profile, the same
without them.

No dependency beyond the three of the spine Stack was added; the
benchmark uses `std` only.

## Choice: AES-256-GCM-SIV with random nonces

The spike picks AES-256-GCM-SIV over AES-256-GCM with bounded per-page
subkeys.

- **Stateless.** Every seal draws a fresh random 96-bit nonce. Nothing is
  counted, stored or recovered, so a crash at any point cannot roll a
  counter back and reuse a nonce. The subkey alternative needs a per-page
  or per-database counter that is durable before the page it protects,
  which is exactly the ordering a crash breaks.
- **Misuse resistant.** If two seals under one page key ever draw the same
  nonce, GCM-SIV degrades to deterministic encryption for that pair: it
  reveals whether the two (associated data, plaintext) pairs were equal,
  and nothing else. Plain GCM would leak the XOR of the plaintexts and
  allow forgeries.
- **Cost.** GCM-SIV seals a page in 596 ns against 464 ns for GCM
  (`page_cipher_micro`), about 130 ns per page written. Opening costs
  467 ns against 446 ns.

### Nonce argument

1. Nonces are 96 bits from aws-lc-rs's `rand::fill`, drawn in batches of
   `POOL_NONCES` per open file (`NoncePool`). A single 12-byte draw costs 1391 ns,
   more than the seal itself; from the pool a nonce costs 7 ns. Each
   nonce is handed out once and its slot is wiped when taken; a pool is
   never persisted, so a restart draws new nonces.
2. Each database has its own page key per DEK generation:
   HKDF-SHA-256 of the DEK with `info = "page-v1" || database name ||
   generation`. Nonces only need to be unique per page key.
3. With q seals under one page key the probability of any collision is
   at most q^2 / 2^97. The spike sets a budget of 2^32 seals per page key,
   which makes it at most 2^-33, and even then the only consequence is
   the equality leak described under "Misuse resistant" above. 2^32 seals
   is 16 TiB of page writes to one database.
4. Crash safety follows from statelessness: after each of the 100 kills
   the crash rows scan every sealed page left in the database, the WAL and
   the hot journal's page records, and count a nonce seen with two
   different sealed pages as a reuse. Result: 0 reuses among 943,534
   sealed pages read in WAL mode (129,525 distinct nonces) and 117,100 in
   journal mode (8,317 distinct). A nonce seen again with the same page is
   the same unchanged sealed page read again by a later scan; a checkpoint
   or a rewrite reseals with a new nonce (and, for a checkpoint, other
   associated data).

The bound used is the generic birthday bound, which is conservative for
GCM-SIV (its per-nonce key derivation gives better multi-message bounds in
the literature, which I have not checked against a source here).

**Rotation is a new DEK generation.** The page key has no counter of its
own: its HKDF info names the database and the DEK generation, so a page
key changes only with the DEK generation. A rotation driven by the seal
budget is therefore a new server DEK generation (for `global.db` and
`queue.db`) or account DEK generation, recorded in `server.keys` or the
keyring like any other. DEK generations are 24-bit in both formats: the
page's reserved bytes hold 3 bytes, and `server.keys` stores the server DEK
and signing key generations in 3 bytes too (`page::MAX_GENERATION`; the
encoder refuses a wider value). `queue.db`, the busiest database, is the
one where the budget is reachable within years.

## Reserved bytes and associated data

Page size 4096, reserved bytes 32 (`SQLITE_FCNTL_RESERVE_BYTES` set before
the first write; the VFS refuses to write a page 1 whose header says
otherwise, which `vfs::tests` checks for a database without the reserve and
one with 8 KiB pages). The last 32 bytes of every page, at the offsets of
the `*_AT` constants in `src/page.rs`:

| Bytes | Field |
| --- | --- |
| 4064..4080 | GCM-SIV tag (contiguous with the ciphertext) |
| 4080..4092 | nonce, 96 bits |
| 4092 | format, `0x01` |
| 4093..4096 | page-key (DEK) generation, 24-bit big-endian |

Associated data, 13 bytes: format, generation, file role (0 database, 1
WAL, 2 journal) and the page's byte offset in that file (u64 big-endian).
A sealed page cannot move to another slot, another file of the same
database or, because the page key is per database, another database. On
read the reserved bytes are returned zeroed, which is what SQLite's own
WAL and journal checksums were computed over. Every page is sealed, page 1
included: the database file has no SQLite header in clear.

Failure to open a page returns `SQLITE_IOERR_DATA` (8202), never data.

### WAL

- **Layout.** The 32-byte file header stays in clear. Each frame header
  stays in clear (page number, commit size, salts) except its two
  checksum words, which are XORed with HMAC-SHA-256 (frame mask key,
  frame offset || first 16 header bytes) truncated to 8 bytes. The frame
  page is sealed.
- **Finding: SQLite's frame checksums leak.** SQLite computes WAL frame
  checksums over the plaintext page, so left in clear they would let
  anyone holding the WAL confirm a guess of a page's content. SQLite3MC
  avoids it by patching SQLite's `wal.c` to checksum the encrypted page;
  the VFS masks the checksum instead and leaves SQLite untouched.
- **Frame mask key.** Derived per database and per DEK generation
  (`info = "wal-frame-mask-v1" || database name || generation`); it
  follows the generation that seals new pages. A generation switch must
  therefore find the WAL empty: `store` runs `wal_checkpoint(TRUNCATE)`
  and records the switch durably before the first frame under the new
  generation, so every frame of a WAL is masked under one key.
- **Torn tails.** A kill or a power loss can tear the last frames (frames
  are 4120 bytes, not aligned on the operating system's pages). Without
  encryption SQLite's recovery sees a bad checksum and ends the WAL
  before the torn frame. With the VFS the torn page fails to open, and an
  error there makes the database unopenable: an earlier run of this spike
  hit exactly that (`crash_wal`, a reopen failed with 8202). The rule now
  (`vfs::torn_tail`): while this process holds the wal-index recovery
  lock, a frame page that fails to open reads as zeros (which fails
  SQLite's checksum, so recovery ends the WAL there) only if
  - it failed authentication, or its 32 reserved bytes are all zero
    (never written); an unknown format byte or an unknown generation is
    always an error;
  - the frame before it belongs to the same WAL (salts equal to the WAL
    header's) and opens, so the key is right and something opened;
  - no later frame of the same WAL opens (frames of an earlier WAL left
    beyond the end carry other salts and are ignored).

  Any other failed open is an error. Refusing every unknown-format failure
  would make an unwritten tail frame unopenable; the spike admits the
  all-zero case because a page area that was never written is what a torn
  write leaves, and it carries no format byte to check.
- **What the rule gives** (`wal_recovery`, `wal_wrong_key`): a torn last
  frame, an unwritten last frame and two torn last frames each cost only
  the last transaction (20 of 40 rows, integrity ok). A damaged first
  frame, or a damaged frame followed by frames that open, is a read error,
  and the WAL is still on disk, byte for byte, after the failed
  connection closes. A wrong key or a missing generation fails the open
  and keeps the WAL and the database file, both for committed rows that
  exist only in the WAL and for a fresh database whose schema and rows
  exist only in the WAL (its file holds only the empty page 1 written
  when WAL mode was set; SQLite's `pagerOpenWalIfPresent` deletes the WAL
  of a zero-byte database, so a page 1 that exists nowhere but in the WAL
  cannot happen); the
  right key then reads all 20 rows. With the earlier rule (zero any frame
  that fails during recovery), rerun once with that rule restored, the
  damaged-frame scenarios dropped both transactions with integrity ok;
  `wal_wrong_key` still held under the earlier rule in this harness (the
  WAL survived the failed open's close), so it guards the rule without
  having caught a loss.
- **What it does not give: WAL-tail truncation.** With the server stopped,
  a flipped bit in any frame header field (page number, commit size,
  salt, masked checksum) makes SQLite's recovery stop at that frame: all
  97 flips of each field in `tamper_wal.offline` end the WAL at an earlier
  commit, with integrity ok and no altered data, and committed
  transactions after that frame are lost without an error. A flipped bit
  in the last frame's page does the same (the torn-tail rule cannot tell
  tampering from a torn write there). Unencrypted SQLite and SQLite3MC
  behave the same, and SQLite3MC also truncates on a damaged page in any
  frame. With the server running, the wal-index in memory already maps
  every frame, header flips are never read, and every page flip is an
  error (`tamper_wal.online_*`).

### Rollback journal (spike evidence only)

- **Layout.** Only 4096-byte writes and reads at an offset that is 4
  modulo 8 are page records (a 4-byte page number precedes each page,
  headers sit on sector boundaries); they are sealed. The journal header
  (magic, record count `nRec`, checksum nonce, original size, sector and
  page size), each record's page number and each record's checksum stay
  in clear and unauthenticated.
- **What that allows** (`tamper_journal.clear_fields`): a flipped page
  number makes the rollback write a valid sealed page into another slot
  (23 of 27 flips altered data); a flipped record checksum ends the
  rollback early and leaves a half-rolled-back database (25 of 27
  altered). Header flips were caught (read errors or intact rollback) in
  this run, but nothing authenticates them.
- **Checksum leak.** SQLite's journal record checksum is the nonce plus a
  sum of sampled bytes of the plaintext page, stored in clear: the same
  guess-confirmation leak the VFS masks for the WAL, not masked here.
- An untampered hot journal rolls back to the same data
  (`tamper_journal.untampered_rollback_outcome`), and page-data flips are
  all read errors (105 of 105).

The production rule follows: `store` runs WAL mode only, and the
production VFS refuses to open a main rollback journal (as it already
refuses every other non-WAL file). The journal rows stay as spike evidence
of the cipher, not as a supported mode. In WAL mode no journal page was
written from database creation onward (`sentinels_wal.page_writes.journal`
is 0: WAL mode is set before the first write).

### Other files and shared memory

- Temporary databases, statement journals and super-journals are refused
  with `SQLITE_CANTOPEN`. With `SQLITE_TEMP_STORE=3` SQLite never asked
  for one in the suite (`temp_files.refused_by_vfs` is empty on a
  6000-row sort without index, an index build, FTS5 `optimize` and
  `VACUUM`).
- The wal-index lives in process memory, shared by every connection of
  the process to one database, with the unix VFS's lock semantics. No
  `-shm` file exists, so the wal-index (which holds the last frame
  checksum) never reaches the disk. This relies on AD-30: one `serve`
  process holds an exclusive lock on the data directory, and CLI commands
  go through its socket. A second process opening the same database would
  not see the first one's wal-index; production relies on the AD-30 lock
  to rule that out.
- The VFS strips the atomic-write device capabilities and refuses
  memory-mapped I/O (`SQLITE_FCNTL_MMAP_SIZE`), so every page passes
  through the cipher.

### Replay

The threat model is offline write access: someone who can write the data
directory while the server is stopped (a stolen disk put back, a backup
restored by hand, a compromised host without the KEK). The page cipher
does not stop:

- **Per-page replay.** An older sealed copy of one page, put back at the
  same offset of the same file, opens cleanly: the associated data binds
  the slot, the role and the generation, not a version. A database can
  thus be rolled back page by page to any mix of earlier states the
  attacker kept, which `integrity_check` catches only when the mix breaks
  the b-tree structure.
- **Whole-file replay.** An older copy of the database file with its WAL
  opens under the same page key.
- **WAL-tail truncation** (above): committed transactions after a
  damaged frame header are dropped without an error.

All three keep confidentiality; they give up freshness. Detecting them
needs a version that lives outside the file (the op log position of
AD-17 checked against a copy outside the database, or a per-database
counter in the keyring), which is the `store` story's decision, not the
page cipher's.

## `server.keys` byte format, version 1

Integers big-endian. The format is written out in the doc comment of
`src/keys.rs`, which is the source; in short:

```text
file    = magic "TABKEYS\0" || version u8 || count u16 || entry * count
entry   = kind u8 || kek_generation u32 || key_generation u24
          || algorithm u8 || public_len u16 || public
          || nonce (12 bytes) || sealed_len u16 || sealed
```

- `kind`: server DEK, server lookup key, audit checkpoint signing key
  (Ed25519, AD-18). The lookup key has key generation 0 (it never
  rotates); the signing key carries its 32-byte public key in clear, so
  verification needs no KEK; the other kinds carry none.
- `key_generation` is 24 bits, the width of the page format's generation.
- `algorithm`: AES-256-GCM-SIV; `sealed` is the ciphertext then the
  16-byte tag; the plaintext is always a 32-byte key (the Ed25519 seed for
  the signing key).
- Each entry is sealed under a wrapping key derived from its KEK
  generation (HKDF-SHA-256, `info = "server.keys-v1"`), with associated
  data = the file header (magic, version, count), the entry's index and
  its clear fields. Editing, dropping, reordering or adding an entry, or
  changing the count, fails authentication.
- During a KEK rotation the file holds one copy of every key per KEK
  generation it names. The decoder requires every entry to authenticate,
  and refuses an entry under a KEK generation it does not hold, a key
  missing its copy under one of the file's KEK generations, a duplicate,
  two copies of one key that differ, a key or public key of the wrong
  length for its kind, trailing bytes, no server DEK or no lookup key. It
  returns no key on any error. A unit test builds each of these files with
  the encoder and asserts its specific error.
- **Replacement** (`write_atomic`): a temporary file beside `server.keys`
  (`server.keys.tmp`; a stale one, or a link planted at that name, is
  unlinked first), created with `O_CREAT | O_EXCL` and mode 0600 so it is
  never a followed link and never readable by others, written, fsynced,
  renamed over `server.keys`, then the directory fsynced. On any error
  the temporary file is removed and `server.keys` is left as it was. The
  file is owned by the user that runs `serve` (the service user), in the
  data directory, which that user owns with mode 0700 (checking owner and
  mode at startup is a rule for the `store` story). Unit tests cover the mode, the planted link,
  the cleanup on error and a bare file name; `keys.json` records the
  round trip.

Damage sweep on a two-KEK-generation sample (659 bytes): all 659
truncations and all 5,272 single-bit flips fail with an error and return
no key; versions 0, 2 and 255 fail with `UnknownVersion`.

## Measurements

Same machine, same image, `measure` profile, medians. Two databases per
prototype are built from the same generator: 20,000 messages with an FTS5
index (140 MB plain, 145 MB encrypted: the reserved bytes cost 3.6 percent
of space).

### Per-page CPU (ns per 4 KiB page, `page_cipher_micro`, Rust VFS build)

| Operation | ns |
| --- | --- |
| AES-256-GCM-SIV seal, pooled nonce | 596 |
| AES-256-GCM-SIV open | 467 |
| AES-256-GCM seal (reference) | 464 |
| AES-256-GCM open (reference) | 446 |
| WAL frame checksum mask | 132 |
| one 12-byte nonce draw | 1391 |
| one nonce from the pool | 7 |

### End to end (ns added per page, against unencrypted SQLite)

| | Rust VFS | SQLite3MC |
| --- | --- | --- |
| Write (50,000 3.5 KiB rows, WAL then checkpoint) | +1261 | +3545 |
| Read (full scan, 256 KiB cache) | +698 | +2182 |

A page written costs more than one seal because it also passes through
the checksum mask and a copy; the Rust VFS adds about 1.3 microseconds per
page written and 0.7 per page read in this run (1.0 and 0.6 in earlier
runs with debug assertions on: the difference is run-to-run spread, about
20 percent end to end).

### Read latency (ms, median of 25, cold = page cache evicted with `posix_fadvise`)

| Query | Plain | Rust VFS | Plain | SQLite3MC |
| --- | --- | --- | --- | --- |
| Point lookup, cold | 0.77 | 0.57 | 1.05 | 1.02 |
| FTS5 search, cold | 2.84 | 3.56 | 6.42 | 5.56 |
| Mailbox page (50 rows), cold | 13.99 | 11.85 | 17.10 | 17.36 |
| Point lookup, warm | 0.32 | 0.37 | 0.58 | 0.61 |
| FTS5 search, warm | 0.58 | 1.21 | 0.62 | 1.16 |
| Mailbox page, warm | 0.10 | 0.18 | 0.10 | 0.29 |

Each prototype is measured against its own plain baseline in the same
binary. Cold latency on this host is noisy: the same plain query moves by
up to a factor of 2.3 between the two binaries of one run, and differences of
both signs appear (the Rust VFS cold mailbox page is 2.1 ms faster than
plain here, 1.9 ms slower in an earlier run). What the spike can state is
that no cold query showed a difference beyond that noise, while the
per-page figures above hold across runs (the cipher micro-benchmarks
within a few percent, the end-to-end ones within about 20 percent). Cold
numbers come from a WSL2 virtual disk: eviction works (cold mailbox pages
are about 100 times slower than warm), but the host may still cache the
disk image, so S1 repeats the cold measurement on the target hardware
with the per-page figures above as its model. Warm FTS5 search shows the
one stable warm cost, +0.6 ms (Rust VFS) and +0.5 ms (SQLite3MC), because
it touches the most pages per query.

## SQLite3MC observations

These are why SQLite3MC is not the fallback of choice even though it
passes the spec rows:

- It drops committed transactions silently after a damaged WAL frame
  (`wal_recovery`: both transactions lost, integrity ok, no error), as
  unencrypted SQLite does: its checksum covers the ciphertext, so a
  damaged page in any frame ends the WAL there.
- It is a second crypto library: its own ChaCha20, Poly1305, AES and
  SHA implementations and its own CSPRNG, against AD-10's single
  aws-lc-rs.
- It patches SQLite's `wal.c` (encryption before the frame checksum), so
  the SQLite in the binary is no longer upstream SQLite.
- Default cipher chacha20 with a 16-byte random nonce and a 16-byte
  Poly1305 tag in 32 reserved bytes; the page number is bound through the
  ChaCha20 counter, the database is not bound (the same raw key on two
  databases lets a page move between them at the same page number).
- Page 1 keeps its first 24 bytes in clear (a 16-byte KDF salt in place of
  SQLite's magic string, then the page size and reserve fields),
  authenticated.
- Errors are `SQLITE_CORRUPT` and `SQLITE_NOTADB`; a `hmac_check` pragma
  can turn authentication off.
- Per page it costs about three times the Rust VFS on writes and on
  reads, in this build (portable C at `-O3`, `-maes -msse4.2`).
- Its nonce scheme is not scanned by the crash rows (`nonce_scan` says so
  in `mc-suite.json`): it would need SQLite3MC's layout, and the result
  does not depend on it.

## Rules for production (`vfs`, `store`, `crypto` stories)

- AES-256-GCM-SIV, random 96-bit nonces drawn in batches, the reserved
  bytes and associated data above, one page key per database and DEK
  generation.
- **Seal budget:** count seals per page key and start a new DEK generation
  before 2^32.
- **Generation switch:** checkpoint with `TRUNCATE`, record the switch
  durably, then seal under the new generation (the frame mask key follows
  it).
- **WAL only:** `store` runs WAL mode; the VFS refuses main rollback
  journals, temporary files, statement journals and super-journals.
- **Torn-tail rule** as in `vfs::torn_tail`, with the wal-index in process
  memory under the AD-30 lock.
- **Frame headers:** to turn WAL-tail truncation by header tampering into
  an error, the production VFS can authenticate the frame header (page
  number, commit size, salts, checksums) in the associated data of the
  frame's page: SQLite writes the header just before the page, so the VFS
  holds it when it seals. Not built in the spike; the `vfs` story decides.
- **Freshness** (per-page, whole-file and WAL-tail replay) is the
  `store` story's decision (above).
- **Partial page writes** are refused with `SQLITE_IOERR_WRITE`; SQLite
  never issued one in the suite (a refusal would have failed a row). This
  relies on SQLite writing whole pages, which holds for the database and
  WAL frames at page size 4096.
- **`server.keys`** in the format above, replaced by `write_atomic`'s
  procedure, mode 0600, owned by the service user.

## Leftovers

The spike code stays in `spikes/s2-pages/` until the result is recorded in
the spine, then it is removed like the other spikes. Build leftovers
outside the repository: the Docker image `tabellarius-s2-pages:local` and
the `spike-s2-bundled`, `spike-s2-mc` and `spike-s2-oldrule` directories
of the `tabellarius-target` volume (the last one built the earlier WAL
recovery rule for the comparison above).
