# Third-party code and data

Author: Romain G.

Every fork, every copied file and every data set compiled into the binary has a row here (AD-24 of the architecture). Crates pulled from crates.io are not listed: `deny.toml` governs their licenses and sources, and `Cargo.lock` records their versions and checksums. The npm packages whose code is in the pages have a row in `Code in the pages`; for the others, which are tools, `scripts/check_npm_licenses.py` checks the licenses and `frontend/pnpm-lock.yaml` records the versions and checksums.

The supply-chain policy test (`crates/tabellarius/tests/supply_chain.rs`) checks these tables against the tree, so a row and the files it describes change in the same commit.

## Forks

A fork lives in `third_party/<name>` with the upstream license files and a provenance header at the top of its `README.md` (`Copied from:`, the `SHA-256:` of the archive, `License:` and `Changed for Tabellarius:`), and is used only by the crates its `layers.toml` row lists. A `pending` row is a fork the architecture plans and nobody has vendored yet; the story that vendors it creates the directory and marks the row `vendored`.

Checked: every directory under `third_party/` has a row and a license file; a `vendored` row has its directory, whose header names the upstream, version and license of the row, and a `pending` row has none; the rows are the forks of `layers.toml`; the license is allowed by `deny.toml`; the version is the one AD-24 records.

| Fork | Upstream | Version | License | Status |
| --- | --- | --- | --- | --- |
| `smtp-proto-tab` | `smtp-proto` | 0.2.5 | Apache-2.0 OR MIT | vendored |
| `mail-auth-tab` | `mail-auth` | 0.17.3 | Apache-2.0 OR MIT | vendored |
| `calcard-tab` | `calcard` | 0.3.14 | Apache-2.0 OR MIT | pending |
| `jmap-tools-tab` | `jmap-tools` | 0.1.8 | Apache-2.0 OR MIT | pending |
| `mail-auth-reports-tab` | `mail-auth` (report module) | 0.13.3 | Apache-2.0 OR MIT | pending |

The upstream projects moved these crates under the AGPL after the versions above; those are the last permissive releases. `mail-auth-tab` is the exception: its upstream is still permissive, and the README of the fork says when it goes.

## Copied code

A file copied from another repository starts with a provenance header: one line per column of its row (`Copied from:`, `Path:`, `Commit:`, the copyright line, `License:`), then a `Changed for Tabellarius:` line saying what differs. Only files under their author's sole copyright are copied; code carrying another copyright is rewritten. The one exception is third-party documentation under CC BY 4.0 (`CC-BY-4.0`), such as the Contributor Covenant, which is copied with its attribution and only into a Markdown file, never into code. From Lorica, code is copied, not shared, and ported to aws-lc-rs where it touches cryptography.

Checked: the file exists, its header carries every value of its row, its license is allowed by `deny.toml` (or is `CC-BY-4.0` on a Markdown file), and every file whose header starts a `Copied from:` line has a row.

| File | Copied from | Path | Commit | Copyright | License |
| --- | --- | --- | --- | --- | --- |
| `.editorconfig` | github.com/Rwx-G/Lorica | .editorconfig | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `.github/PULL_REQUEST_TEMPLATE.md` | github.com/Rwx-G/Lorica | .github/PULL_REQUEST_TEMPLATE.md | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `.github/ISSUE_TEMPLATE/bug_report.md` | github.com/Rwx-G/Lorica | .github/ISSUE_TEMPLATE/bug_report.md | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `.github/ISSUE_TEMPLATE/feature_request.md` | github.com/Rwx-G/Lorica | .github/ISSUE_TEMPLATE/feature_request.md | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `dist/tabellarius.service` | github.com/Rwx-G/Lorica | dist/lorica.service | b32f29e99700611bc477cdd5063c465eda1f5c6c | Copyright 2026 Romain G. | Apache-2.0 |
| `CODE_OF_CONDUCT.md` | github.com/EthicalSource/contributor_covenant | content/version/2/1/code_of_conduct.md | 8a3be1350b07f38b53bbc7073f765a48c4c53ce1 | Copyright Contributor Covenant contributors | CC-BY-4.0 |

## Embedded data

A data set compiled into the binary is vendored in the repository from a pinned source and verified by digest, so no build step reaches the network. Its license is on the `deny.toml` allow list, or its row records in `Statement` that the source sets no licensing terms (`License` is then `none`). It also has an SBOM entry and a `types::limits` row.

Checked: the file exists, its SHA-256 is the recorded one, and its license is allowed by `deny.toml` or `none` with a statement.

| Data set | File | Source | Version | SHA-256 | License | Statement |
| --- | --- | --- | --- | --- | --- | --- |
| Breached password list | `crates/auth/data/breached-passwords.bin` | Have I Been Pwned, Pwned Passwords, SHA-1 range API (https://api.pwnedpasswords.com/range/) | downloaded from 2026-12-23 to 2026-12-23 | `424a7bda5fdad4a59ba8ac6eb1cb4e00e3ca437f1caf6f3d29ca397b2a41b587` | none | The source sets no licensing or attribution terms; it is credited anyway |
| Characters that look alike | `crates/types/data/confusables.txt` | Unicode, Inc., UTS #39 (https://www.unicode.org/Public/18.0.0/security/confusables.txt) | 18.0.0 | `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92` | Unicode-3.0 | The license is beside the file, in `LICENSE-UNICODE.txt` |

## Code in the pages

The scripts of the web interface have code of npm packages in them. The build says which, and writes their notices: `dist/pages-licenses.md` is that text, and goes wherever the binary goes.

Checked: the packages with their versions and licenses are those of `dist/pages-licenses.md`, each with its notice; each license is allowed by `deny.toml`; and the pr tier compares the file with what a build writes.

| Package | Version | License |
| --- | --- | --- |
| `clsx` | 2.1.1 | MIT |
| `svelte` | 5.60.2 | MIT |
