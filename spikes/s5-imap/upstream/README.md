# Upstream drafts from spike S5

Author: Romain G. Drafts for the imap-codec repository (crates
`imap-codec` and `imap-types`), written from the gaps the spike found on
the pinned `imap-codec =2.0.0-alpha.10` and `imap-types =2.0.0-alpha.8`.
None is opened: the owner opens them, and the S5 exit rule ("first
upstream PR open") is met when the first one is.

| Draft | Kind | Blocks the target clients? |
| --- | --- | --- |
| `01-special-use.md` with `01-special-use.patch` | PR, tested patch | no: the extension variants encode the same bytes; it removes hand matching |
| `02-list-extended.md` | issue | no for plain LIST; yes for advertising LIST-EXTENDED, LIST-STATUS, CREATE-SPECIAL-USE |
| `03-esearch.md` | issue | no; needed before IMAP4rev2 |
| `04-datetime-constructors.md` | issue | no; decides whether chrono joins the Stack |

`01` is the recommended first PR: small, self-contained, tested, and
directly about the special-use roles AD-7 and FR-53 rest on.

The gaps of `01`, `02` and `03` are pinned by the tests in
`../src/gaps.rs`, which turn red when a crate upgrade closes one. `04`
is about the API shape and has no test: re-read it at each pin change.
