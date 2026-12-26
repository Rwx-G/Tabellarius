# Third-party fixture

Rows the supply-chain policy test checks against the tree built by
`third_party_fixture_tree` and the forks of `third-party-spine.md`.

## Forks

| Fork | Upstream | Version | License | Status |
| --- | --- | --- | --- | --- |
| `smtp-proto-tab` | `smtp-proto` | 0.2.5 | Apache-2.0 OR MIT | vendored |
| `calcard-tab` | `calcard` | 9.9.9 | GPL-3.0-only | pending |
| `jmap-tools-tab` | `jmap-tools` | 0.1 | Apache-2.0 OR MIT | vendored |
| `ghost-tab` | `ghost` | 1.0.0 | MIT | pending |

## Copied code

| File | Copied from | Path | Commit | Copyright | License |
| --- | --- | --- | --- | --- | --- |
| `good.txt` | github.com/Rwx-G/Lorica | good.txt | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `bare.txt` | github.com/Rwx-G/Lorica | bare.txt | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `missing.txt` | github.com/Rwx-G/Lorica | missing.txt | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `loose.txt` | github.com/Rwx-G/Lorica | loose.txt | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `unchanged.txt` | github.com/Rwx-G/Lorica | unchanged.txt | 79da8e635ba2158754f5a50fcee103d7f0818bc3 | Copyright 2026 Romain G. | Apache-2.0 |
| `guide.md` | github.com/example/docs | guide.md | 0123456789abcdef0123456789abcdef01234567 | Copyright Example contributors | CC-BY-4.0 |
| `code-cc.txt` | github.com/example/docs | code-cc.txt | 0123456789abcdef0123456789abcdef01234567 | Copyright Example contributors | CC-BY-4.0 |

## Embedded data

| Data set | File | Source | Version | SHA-256 | License | Statement |
| --- | --- | --- | --- | --- | --- | --- |
| `good` | `data/good.bin` | https://example.org/good | 1 | a7273c9e9fc89d615c1d63fcb2b212707a2cc190ea47e8f7ce0723e1e1464532 | CC0-1.0 |  |
| `wrong-digest` | `data/good.bin` | https://example.org/good | 1 | 0000000000000000000000000000000000000000000000000000000000000000 | MIT |  |
| `missing` | `data/missing.bin` | https://example.org/missing | 1 | a7273c9e9fc89d615c1d63fcb2b212707a2cc190ea47e8f7ce0723e1e1464532 | MIT |  |
| `unstated` | `data/good.bin` | https://example.org/good | 1 | a7273c9e9fc89d615c1d63fcb2b212707a2cc190ea47e8f7ce0723e1e1464532 | none |  |
| `stated` | `data/good.bin` | https://example.org/good | 1 | a7273c9e9fc89d615c1d63fcb2b212707a2cc190ea47e8f7ce0723e1e1464532 | none | The source sets no licensing terms. |
| `copyleft` | `data/good.bin` | https://example.org/good | 1 | a7273c9e9fc89d615c1d63fcb2b212707a2cc190ea47e8f7ce0723e1e1464532 | GPL-3.0-only |  |

## Code in the pages

| Package | Version | License |
| --- | --- | --- |
| `kept` | 1.0.0 | MIT |
| `moved` | 1.0.0 | MIT |
| `bare` | 1.0.0 | MIT |
| `copyleft` | 1.0.0 | GPL-3.0-only |
