# Replay corpus

The committed corpus of story 1.14 (AD-5 Proof): for each kind of database,
`<kind>.oplog.hex` holds a recorded `oplog`, one encoded envelope per line in
lowercase hex, and `<kind>.dump` the logical dump replaying it onto an empty
database gives. The unit test
`replay_tests::the_committed_corpus_replays_to_its_expected_dumps` replays
each file in kind order (`global` first, since its keyring op lets the
account database open) and compares the dump and the rewritten `oplog` with
what is committed, so a change to a family's codec or `apply` fails here as
well as on the golden fixtures. The dump ends with the rows of
`sqlite_sequence`, so an id allocator that replay would not move the same way
shows there. The test also fails when an op kind (family, variant, version)
of the corpus registry (`replay_tests::corpus_registry`) that a log of a kind
of database can hold has no op in that kind's file; the variants whose
`apply` always fails (`replay_tests::never_logged`) are the only ones left
out.

## Extending it

A variant joining the corpus registry (a new family, or a new variant or
version of one) adds its ops:

1. Add an arm for it to `replay_tests::add_to_corpus`.
2. Run the generator, which replays what is committed, appends ops of every
   op kind the files do not hold yet, and writes both files back:

   ```sh
   cargo test -p tabellarius-store --lib --locked -- --ignored extend_the_replay_corpus
   ```

3. Review the diff: the envelopes already committed must be unchanged, byte
   for byte, and the dump may only gain the new op kind's tables and rows, or
   lose the rows that op deletes. A
   change to anything already there is a codec or `apply` change, which is
   refused like a golden fixture change: what is on `main` is never
   regenerated. What only a branch holds is, when its format changes there.

The files are written by the generator only, never edited by hand, and kept
with LF line endings (`.gitattributes`).
