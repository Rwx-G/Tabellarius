# The corpus of who writes

Messages written for this project. None was ever sent, and none is a copy of one that was: **a real message never goes in here**, not even with its names changed. Names are reserved ones (`example.org`, `.example`), but for a domain anybody has an address in and for those a lookalike has to be about.

`crates/spam/src/relationship/corpus_tests.rs` judges each with the content layer, the most points of an author in doubt and the layer `relationship`. All of them come to one reader: Marie Martin, `marie.martin@example.org`, whose server has the Hosted domain `example.org` and the User `paul.bernard@example.org`, and who wrote to Ann Smith, `ann@supplier.example`. `sh scripts/check.sh corpus` prints, for each kind of attack, how many are in Junk, how many are in the Inbox with a warning, and how many are missed. These shares say what the layer does with the kinds there are, not how much of the mail of the world is caught.

- `attack/`: the first word of the name is the kind. Those named `missed-*` are known misses: no warning is right for them that would not be wrong for honest mail. Two files whose names differ in `clumsy` and `polished` say the same in two wordings, and must have the same warnings and end in the same place.
- `honest/`: what looks like an attack and is none. None is in Junk.

Each file starts with fields for the test, which the filter does not read:

| Field | Meaning |
|---|---|
| `X-Corpus-About` | What it is there for |
| `X-Corpus-Proof` | `aligned` or `not-aligned` |
| `X-Corpus-Warnings` | What the reader is told, no more and no less |
| `X-Corpus-Decision` | `junk` or `inbox` |
