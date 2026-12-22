---
title: 'Story 2.14, first part: keys, unit, Preflight and procedure of the interim host'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: '7f8827e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The server can only be started by hand: nothing creates its Master key, no service unit exists, and nothing tells an Operator that a host is fit to send and receive mail.

**Approach:** Add `tabellarius keys init`, `tabellarius preflight`, the `dist/` files (unit, user, directory, journal) and the documented procedure, and prove them by running that procedure in a systemd container of the e2e harness.

## Boundaries & Constraints

**Always:**
- **`keys init`:** root alone, checked before anything is written. It reads the credential name from the bootstrap file, makes KEK generation 1 from the randomness of `crypto`, in the format `MasterKeys` reads, and has `systemd-creds` encrypt it, with the TPM2 when there is one and the key of the host otherwise. The key goes through a pipe, never through an argument, an environment variable or a file. What is written is the encrypted credential alone, in `/etc/credstore.encrypted/`, mode 0600, synced, never in the data directory. It is read back and compared before the command says that it worked.
- **Never replaced:** an existing credential of that name, encrypted or not, in any place systemd looks for one, stops the command, which names it. So does a data directory that already holds the keys of a server: a new Master key could not open it. Two commands at once leave one credential.
- **What is said:** no Recovery bundle exists for this key, so the data directory cannot be restored on another host yet; and what the credential is bound to, with what that protects (FR-3).
- **Secrecy:** no byte of the KEK, in any encoding, in the output, the journal, or a file, at every log level, failures included. Buffers that held it are wiped.
- **`preflight`:** an offline command. It reads the bootstrap file alone, opens no store, changes nothing, and works while the server runs. Every check prints pass, fail, warning or not run, with the cause, and for a failure the fix, including what to ask the hosting provider. Any failure gives a nonzero status of its own; a check that could not be made never passes. The checks are a library function with a typed result, which story 7.3 reuses in the setup.
- **Port 25 out:** the MX hosts of a short shipped list of large providers, found through `dns`, are connected to, their greeting is read and `QUIT` is sent, each within a deadline of `types::limits`. It passes when they answer, fails when none does, warns when some do not, and never sends another command. The class of destination joins the egress registry with what it discloses.
- **Reverse DNS:** each address the host sends from, in each family, has a PTR name that leads back to it. A host behind address translation cannot see its public address: the check says so, and the Operator names it with an option. A name other than the mail host is a warning.
- **Clock:** what the kernel reports, read without running a command.
- **DNSSEC:** the self-check of `dns`, the same as that of the server.
- **Blocklists:** only those named with `--blocklist`, asked through `dns` for each address. A listing fails, an answer outside the documented codes is "unavailable", and without a list the check is "not run".
- **Unit:** copied from Lorica with its provenance header and `THIRD_PARTY.md` row, with the directives of the acceptance criteria of story 2.14 and the hardening of Lorica, minus what only Lorica needs. The values that have a source in the code (exit status without restart, drain deadline, watchdog, credential name, paths) are compared with it by a test. No worse exposure than Lorica's under `systemd-analyze security`, whose figure is recorded.
- **Logs:** a journal namespace of its own, whose retention is that of NFR-23.
- **Procedure:** `docs/operations/interim-host.md`, in the order the harness runs it: the harness takes its commands from the document, or a test holds the two together. It never starts the service while the Preflight reports a failure. It covers the replacement of the binary, and says that this host becomes the Cutover host.
- **Harness:** a container with systemd as its first process installs the files as the document says, starts the service under the unit unchanged, and shows: `READY=1`, the KEK taken from `$CREDENTIALS_DIRECTORY`, the user of the process, the CLI over the admin socket, a bound privileged port, a restart after a kill, no restart after the status that forbids it, a stop within the deadline, and the same data after the binary is replaced.

**Never:** no Recovery bundle, no rotation, no setup page (7.1, 7.3), no package (13.x), no secret in the image of the harness, no privileged container for another service than that one, no new dependency, no shell run by the binary.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First key | root, no credential | encrypted credential, mode 0600, statement on the Recovery bundle | N/A |
| Not root | uid other than 0 | refused, nothing written | nonzero |
| Second run | credential present | refused, names it, file unchanged | nonzero |
| Data of a server without its credential | `server.keys` in the data directory | refused, says why | nonzero |
| `systemd-creds` absent, too old, fails, hangs, or is killed | any | nothing left behind, cause and fix | nonzero |
| Disk full, read-only directory, kill in the middle | any | no partial credential under the final name | nonzero |
| Bootstrap file absent or wrong | both commands | the error of the server for it | nonzero |
| Port 25 blocked | drop, reject | fail, with what to ask the provider | nonzero |
| Greeting absent, late, endless, `4xx` or `5xx` | one probe | that probe did not pass, others count | bounded |
| One family without a route | IPv4 only | IPv6 not run, says so | N/A |
| No PTR; PTR that leads elsewhere; several PTR | address | fail; fail; pass when one leads back | N/A |
| DNS does not answer | any lookup | not run or fail, never pass | N/A |
| Clock not synchronized | kernel state | fail with the fix | nonzero |
| Listed; clean; code outside the documented ones; refused query | blocklist | fail; pass; unavailable; unavailable | N/A |

</frozen-after-approval>

## Code Map

- `crates/crypto/src/master_key.rs` -- `MasterKeys`, `CredentialName`, the credential format; the generation of a KEK belongs there.
- `crates/tabellarius/src/{bootstrap,command_line,exit_status,watchdog,admin_socket,process_tests}.rs` -- commands, statuses, what systemd gives the server.
- `crates/dns/src/{service,blocklist}.rs` -- lookups, self-check, blocklist answers. `crates/dnscheck` -- typed reports of checks; `layers.toml` and AD-29 say what it may use.
- `crates/types/src/{egress,limits}.rs` -- registries to extend. `crates/config`: the bounds of `server.drain_deadline`.
- `crates/vfs` -- the only crate where `unsafe` is allowed.
- `tests/e2e/` -- harness; `run.sh` gets one more command, `docs/testing.md` and `.github/workflows/nightly.yml` with it.
- `../Lorica/dist/lorica.service` -- read-only; last changed in commit `b32f29e99700611bc477cdd5063c465eda1f5c6c`.

## Tasks & Acceptance

**Execution:**
- [x] `crates/crypto`, `crates/tabellarius` -- `keys init`, with tests of each refusal and of the absence of the key in any output
- [x] `crates/tabellarius` or `crates/dnscheck` -- the checks as a library, the command, its status
- [x] `crates/types` -- limits, egress class
- [x] `dist/` -- unit, sysusers, tmpfiles, journal namespace, an example of the bootstrap file
- [x] tests that hold the unit and the documents to the code
- [x] `tests/e2e` -- the systemd container and the failing host: blocked port 25, no reverse DNS, clock not synchronized
- [x] `docs/operations/interim-host.md`, `docs/README.md`, `docs/testing.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine

**Acceptance Criteria:** those of story 2.14 in `docs/prd/epics.md`, except the three that wait, listed in Design Notes.

## Implementation Notes

**`keys init`** (`crates/tabellarius/src/keys.rs`, `crypto::NewMasterKey`)
- Order: root, bootstrap file, existing credentials and `server.keys`, the file system of the host secret, the limit of core files, version of `systemd-creds`, the register of the TPM2, a trial with a text that is no secret, then the key. The trial finds out what the host can do and why not, so what the tool complains about is shown for the trial alone and dropped while it holds the key.
- The credential is written to a file without a name (`O_TMPFILE`), synced, read back, decrypted and compared, then named by `linkat`, which replaces nothing. A crash at any point leaves no file, and two commands leave one credential. A file system without `O_TMPFILE` is refused with the error of the system.
- `/etc/credstore.encrypted` is created 0700 where systemd does not (before 253), and refused when another user can write to it. It stays when the command fails: another one may be about to use it. The trial may also have made the host secret.
- systemd holds the host secret to `/etc/machine-id` and deletes it when they differ, also to decrypt (`get_credential_host_secret`, read in 252 and 257, and shown by the harness on 252). The command, the procedure and the threat model say never to change it.
- An explicit `--with-key=host` skips the refusal systemd has for a host secret on a file system that a restart empties (`CREDENTIAL_SECRET_FAIL_ON_TEMPORARY_FS` is set for the automatic choice alone), so the command refuses `tmpfs` and `ramfs` itself.
- Each run of `systemd-creds` is killed at its deadline and given as much time again to end; one that is stuck in the kernel is left there.
- With another credential name, the command prints the drop-in for the unit, with the characters systemd reads doubled. An error about a data directory with keys no longer advises another directory.
- A statement that cannot be written is a failure that says the key exists, and repeats the statement on standard error.
- Version: `systemd-creds` and `LoadCredentialEncrypted=` exist since 250, the search of a credential named without a path since 251, so 251 is the minimum.
- With a TPM2, `--with-key=host+tpm2 --tpm2-pcrs=16`. The default binds to PCR 7, the state of Secure Boot: a firmware update would lose the data for good, since no Recovery bundle exists. No register at all makes systemd 252 write a credential it cannot read. PCR 16 is the debug register, which no firmware extends, but whoever opens the TPM2 can. It is read in every bank first: not zero, the command refuses and asks for a restart of the host; not readable, the TPM2 counts as unusable. A TPM2 that does not work falls back to the host key, and the command says so and why.

**`preflight`** (`dnscheck::preflight`, `crates/tabellarius/src/preflight.rs`)
- The library is in `dnscheck`, which may use `dns` and which the setup will use. The state of the clock is given to it by the caller: `vfs::system_clock_is_synchronized` reads it with `adjtimex`, by the criterion of `timedatectl` (error bound under 16 s).
- What can be asked at the same time is, and one deadline of 60 s (`limits::PREFLIGHT_DEADLINE`) holds for all: a question open at the end is one without an answer, and a mail server that the DNS left too little time for is not called silent.
- Routes are read towards a.root-servers.net, before the DNS is asked. The address the host sends from is checked beside those named, when it is public.
- Exit status 5. A check that is needed and could not be made (DNS silent, public address not known, no route in either family) gives it as well. A family without a route, a blocklist that gives no usable answer, and no blocklist named do not.
- Providers: gmail.com, outlook.com, yahoo.com, icloud.com; the first mail exchanger of each, per family. One without a usable exchanger is missed over IPv4 and ignored over IPv6. When none has one, the check is not run and asks for other nameservers: the port was never tried.
- Options: `--address`, `--blocklist ZONE[=CODE,...]` (127.0.0.2 unless told otherwise, RFC 5782). Each list is asked, for each family, about the test entry it must list and the one it must not (section 5): without both answers it is unavailable for that family, so a dead, misspelled or closed list never passes.

**`dist/`**: `systemd-analyze security` rates the unit 1.4, and Lorica's 1.6, both on systemd 252. Besides the directives asked for: `MemorySwapMax=0` and `LimitCORE=1` keep keys off the disk, `RequiresMountsFor=`, `TimeoutStartSec=10min` and `StartLimitIntervalSec=0` let a slow or incomplete host come up by itself, and the journal forwards nothing to a syslog daemon, whose files would outlast the retention.

**Harness** (`sh tests/e2e/run.sh host`): the commands are taken from the document by step name; a step that is not run, or out of order, and a code block that is no step fail. The container has `SYS_ADMIN`, `NET_ADMIN` and `SYS_PTRACE` and no seccomp or AppArmor profile, but is not `privileged`. The new version it installs is the same binary with another version string.

**Guards**: 129 changes, at least one per guard of the code, of the files of `dist/` and of the policies, were each made in a copy, and a test failed for each: two by not ending, the others by an assertion. 27 more were made for the harness, and each failed `run.sh host`, among them a credential written in place (a full disk and a killed command), an error of a read-only disk that is swallowed, a search for the key that finds nothing or meets an error, steps out of order, and a replacement that saves the new version.
- A test of `listeners.rs` that was there before failed once because a program that another test starts holds the open sockets until it runs. `keys init` made that likely, so the test now waits for the socket to be gone.
- The cache of builds of the harness is shared by all copies of the repository on a machine, and cargo goes by dates: an image could hold a crate of another copy. Each build now makes its files newer first.

## Spec Change Log

- **DNSSEC and the unchanged procedure.** The shipped binary trusts the root keys alone, and no zone of the harness can be signed under them, so its Preflight never passes there. A stand-in before the binary in the `PATH` of the harness passes a report in which DNSSEC alone failed; every other command and result goes through unchanged. The check itself is shown to pass by the same library with the key of the harness (`crates/dnscheck/tests/signed_zone.rs`), run in the failing host. `run.sh online` shows it for the shipped binary, with a nameserver of the Internet. The server gets no way to trust another root.
- **Clock in the harness.** The clock of a container is that of the machine, so `strace` replaces the answer of `adjtimex` there, both ways, and with the value a time service leaves (5, `TIME_ERROR`, with an error bound just under the limit). The binary has no switch for it.
- **No restart after the forbidding status** is shown with a program that ends with that status in the place of the binary, under the unit unchanged: a store that makes the real one end so cannot be made from outside.
- **TPM2 in the harness.** It has none, so there the credential is bound to the host key. The choice between the two is tested with a stand-in for `systemd-creds`; the options were tried by hand against a software TPM, where a credential opens again on systemd 252 and 257. That it still opens after a change of PCR 7 was seen on 257 only: on 252 the software TPM ran out of sessions. `keys init` itself was never run on a host with a TPM2.
- **Watchdog.** The code had no value to compare the unit with: `limits::SERVICE_WATCHDOG_PERIOD` is now that value.
- **Core files: a limit of 1, not 0.** The review asked for `RLIMIT_CORE` 0. The kernel does not hold a program that receives core files through a pipe (`systemd-coredump`, `apport`) to a limit of 0, but leaves out the dump at 1 (`fs/coredump.c`, read in 6.1 and 6.17), and 1 is too little for a file as well. Both the command and the unit set 1.
- **A new version keeps the one that runs.** The procedure saves `/proc/<pid>/exe` of the service and not the file in `/usr/bin`, which may already be the new one. The harness container needs `SYS_PTRACE` to read that link of a process of another user.
- **PCR 16 is read before the credential is bound, not after.** Whoever extends it in between makes a credential that does not open after a restart. The read-back does not see it, and a second look would only make the moment shorter.

## Review Triage Log

Loop 1 (2026-12-22): Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). No reader found a way for the key to reach another user, an argument or a message.

| Finding | Decision |
| --- | --- |
| E1, B1: systemd deletes the host secret when `/etc/machine-id` changes, and nothing says so | patch: command, procedure, threat model |
| B3: a credential made while PCR 16 is not zero does not open after a reboot | patch: refused |
| E2, E3, B2: the replacement starts a refused host, and loses the previous binary | patch: steps of their own, rollback included, all run by the harness |
| E4, E5: a blocklist is trusted about a family it does not cover, or when it lists everything | patch: test entries of RFC 5782 per family, both ways |
| B4: a list with several codes is "unavailable" unless they are named | patch: the line and the procedure say how to name them. The rule of `dns` stays: a code outside those named is no answer (matrix) |
| B5: providers that turn the address away get the advice for silence | patch: advice of its own, still a warning when another one greets (matrix) |
| E10, E11, E12, B7: the address really used, and routes towards documentation ranges | patch |
| E7, B10: `keys init` can leave a core file | patch |
| E8, B8, E9: another credential name or data directory, which the unit does not follow | patch: the command says what to change |
| B9: the unit restarts without end | patch: kept on purpose, now explicit |
| E13, E21: a data directory not mounted yet, a long start | patch |
| E14, E16 to E20, E22 to E25, B11 to B13, the false claims | patch |
| E6, V1 to V15 | patch |
| E15: a DNS that sends a provider to the host itself | reject: only the Operator's own resolver can do it, and it changes no data |

## Design Notes

- **What waits, in this same story:** `MALLOC_ARENA_MAX`, decided by the throughput benchmark of story 2.9; "every stored message is still read" after an upgrade, once messages can be stored; the live TLS cells of S3, which need the real host of the owner. The second part of 2.14 closes them.
- **Running `systemd-creds`:** NFR-21 forbids settings that execute commands. A root command that runs one fixed program by its absolute path, with fixed arguments and a cleared environment, is not one. The server itself runs nothing.
- **Credential lookup:** the unit names the credential without a path, so that systemd finds it in the credential store. Check from which version of systemd that and `LoadCredentialEncrypted=` hold, and say it in the procedure.
- **DNSSEC in the harness:** its zones are signed under their own anchor, not the root. Look at how the `dns` command of the harness does it, and choose the least that proves the check without giving the server a way to trust another root.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `sh tests/e2e/run.sh host` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
