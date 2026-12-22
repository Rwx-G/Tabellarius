# Deferred work

- source_spec: `docs/stories/spec-1-3-spike-s3-tls-build-and-post-quantum-interoperability.md`
  summary: remove the spike code under `spikes/s3-tls/` (keep `VERDICT.md` and `results/`) in the commit after the first one.
  evidence: nothing is committed yet; removing the code now would leave no trace of it in history.
- source_spec: `docs/stories/spec-1-18-spike-s6-mail-auth-and-mail-parser-checks.md`
  summary: remove the spike code under `spikes/s6-mailauth/` (keep `VERDICT.md` and `results/`) in the commit after the first one (the `mail-auth` divergences were reported upstream on 2026-12-21 as stalwartlabs/mail-auth#81 and #82).
  evidence: nothing is committed yet; the divergences are v19 to v23 in `spikes/s6-mailauth/results/vectors.jsonl`.
- source_spec: `docs/stories/spec-1-4-spike-s2-page-encryption.md`
  summary: remove the spike code under `spikes/s2-pages/` (keep `VERDICT.md` and `results/`) in the commit after the first one.
  evidence: nothing is committed yet; removing the code now would leave no trace of it in history.
- source_spec: `docs/stories/spec-1-17-spike-s5-imap-interoperability-on-shared-flags.md`
  summary: remove the spike code under `spikes/s5-imap/` (keep `VERDICT.md`, `RUNBOOK.md`, `upstream/` and `results/`) in the commit after the first one.
  evidence: `spikes/s5-imap/RUNBOOK.md` and `spikes/s5-imap/upstream/`; the client week may amend the AD-7 60 s draft window.
- source_spec: `docs/stories/spec-1-5-spike-s1-storage-bake-off-with-encryption-on.md`
  summary: remove the spike code under `spikes/s1-storage/` (keep `VERDICT.md` and `results/`) in the commit after the first one; story 1.15 carried its LazyFS harness into `crates/store/tests/durability.rs` and `docker/powerloss.Dockerfile`.
  evidence: `spikes/s1-storage/VERDICT.md`, Pending and caveats; `crates/store/tests/durability.rs`.
- source_spec: `docs/stories/spec-1-6-spike-s4-idle-memory-skeleton-and-budget-table.md`
  summary: remove the spike code under `spikes/s4-memory/` (keep `VERDICT.md`, `results/`, and `rssanon.sh` with `gate-selftest.sh` until the nightly gate takes them) in the commit after the first one.
  evidence: nothing is committed yet; removing the code now would leave no trace of it in history.
- source_spec: `docs/stories/spec-1-15-write-blobs-durably-before-the-commit-and-collect-them-safely.md`
  summary: confirm the first nightly `forced-kills` run: its timing against the job timeout (the estimate in `.github/workflows/nightly.yml`: about 20 minutes of image and build, up to 90 for the 5 GB account, about 25 for 1,000 kills, under a 180-minute timeout) and the hosted runner's free disk for the 5 GB account beside the CI image and the target directory.
  evidence: `.github/workflows/nightly.yml` job `forced-kills`; `crates/store/tests/durability.rs` `BUILD_WAIT`.