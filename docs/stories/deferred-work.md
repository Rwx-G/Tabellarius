# Deferred work

- source_spec: `docs/stories/spec-1-15-write-blobs-durably-before-the-commit-and-collect-them-safely.md`
  summary: confirm the first nightly `forced-kills` run: its timing against the job timeout (the estimate in `.github/workflows/nightly.yml`: about 20 minutes of image and build, up to 90 for the 5 GB account, about 25 for 1,000 kills, under a 180-minute timeout) and the hosted runner's free disk for the 5 GB account beside the CI image and the target directory.
  evidence: `.github/workflows/nightly.yml` job `forced-kills`; `crates/store/tests/durability.rs` `BUILD_WAIT`.