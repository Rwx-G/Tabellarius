# Draft PR: SPECIAL-USE capability and mailbox attributes (RFC 6154)

Status: draft, not opened. Target: the imap-codec repository, crate
`imap-types`. Author: Romain G.

Patch: `01-special-use.patch`, written against the published
`imap-types 2.0.0-alpha.8` sources; its paths name the crate directory as
`imap-types/`. Rebase it on the upstream default branch before opening.

## Title

imap-types: add the SPECIAL-USE capability and the RFC 6154 mailbox attributes

## Body

RFC 6154 mailbox attributes (`\All`, `\Archive`, `\Drafts`, `\Flagged`,
`\Junk`, `\Sent`, `\Trash`) and the `SPECIAL-USE` capability have no named
variant today. A server can still send them through
`FlagNameAttribute::Extension` and `Capability::Other`, and the wire bytes
are right, but:

- a client matching on a LIST response has to compare extension atoms by
  hand, case-insensitively, to find the Trash or the Sent folder, which is
  what every client using these attributes needs;
- a server has no type-level hint that these attributes exist.

This PR adds the seven attributes to `FlagNameAttribute` and
`SPECIAL-USE` to `Capability`. Parsing goes through the existing
`From<Atom>` conversions, case-insensitive like the RFC 3501 attributes;
`Display` writes the RFC spelling. imap-codec needs no change: it encodes
both types through `Display` and decodes through `From<Atom>`.

Tests: one unit test per type, covering the round trip and the
case-insensitive parse.

Compatibility: `FlagNameAttribute` is not `#[non_exhaustive]`, so the new
variants break exhaustive matches downstream, and a value that used to
parse as `Extension("Junk")` now parses as `Junk`. Acceptable on an alpha
line; if not, the alternative is `#[non_exhaustive]` on the enum in the
same release.

Out of scope, kept for the LIST-EXTENDED issue (`02-list-extended.md`):
the `SPECIAL-USE` LIST selection and return options and `CREATE ... (USE
(...))`, which need the RFC 5258 command grammar first.

## How it was tested (not part of the PR text)

In the spike, on the patched crate copy, in the CI image:
`cargo test --lib` and `cargo test --lib --all-features` pass, the new
tests included; `cargo fmt` applied; the spike builds and its unit tests
pass with the patched crate through `[patch.crates-io]`.
