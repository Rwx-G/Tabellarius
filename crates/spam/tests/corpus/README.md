# The corpus of the content layer

Messages written for this project, by kind. None was ever sent, and none is a copy of one that was: **a real message never goes in here**, not even with its names changed. Names are reserved ones (`example.com`, `.example`, 192.0.2.0/24), but for the public redirectors and shorteners a message is about. The bytes of the pictures are no picture.

`crates/spam/tests/corpus.rs` judges each with the content layer alone: no reputation service, no learned word, no point of another layer. `sh scripts/check.sh corpus` prints the scores and the shares, each twice: with what `X-Corpus-Proof` says, and as if no signature spoke for the author and SPF doubted the server, the points of that included. No honest message is in Junk in either. The shares say what the points do with these kinds. They are no measure of how much mail of each kind there is: `scripts/score-mail.sh` measures that on somebody's own mail (`docs/testing.md`).

- `spam/`: what is to be found. The files `picture-*` are the junk that says all in a picture.
- `ham/`: honest mail, that looks like it as far as honest mail does.

Each file starts with fields for the test, which the filter does not read:

| Field | Meaning |
|---|---|
| `X-Corpus-Proof` | What authentication said of the author: `aligned`, `not-aligned` or `undetermined` |
| `X-Corpus-Signals` | The signals the layer finds, no more and no less |
| `X-Corpus-Why` | Why an honest message has more than 4 points, if one ever does |

A change of the points or of a rule shows here first. Add a message for each kind that was judged wrongly, written anew.
