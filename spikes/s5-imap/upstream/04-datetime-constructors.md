# Draft issue: building DateTime and NaiveDate without a direct chrono dependency

Status: draft, not opened. Target: the imap-codec repository, crate
`imap-types`. Author: Romain G.

## Title

imap-types: DateTime and NaiveDate need chrono in the caller's dependencies

## Body

`imap_types::datetime::DateTime` and `NaiveDate` are built only from
`chrono::DateTime<FixedOffset>` and `chrono::NaiveDate`, and `imap-types`
does not re-export `chrono`. A server that stores its internal dates as
plain timestamps (an `i64` of milliseconds, say) and only needs
INTERNALDATE in FETCH, or the dates of `SEARCH SINCE`, must add `chrono`
as a direct dependency, and keep its version requirement aligned with the
one `imap-types` uses, or the types do not unify.

Two ways out, either is enough:

1. `pub use chrono;` at the crate root (imap-codec already re-exports
   `imap_types` the same way), so callers name the exact chrono the types
   are built on.
2. Constructors from plain values, for example
   `DateTime::from_unix_seconds(secs, offset_seconds)` and
   `NaiveDate::from_ymd(year, month, day)`, plus accessors returning the
   same values, so callers need no date library at all.

Option 2 keeps chrono an implementation detail, which also leaves the
door open to another date library later without a breaking change for
users who never touched chrono.

## Evidence (not part of the issue text)

The spike keeps to the spine's dependency list, so it has no chrono. It
builds INTERNALDATE by decoding a formatted `* 1 FETCH (INTERNALDATE
"...")` line through `ResponseCodec` and taking the value out
(`session.rs`, `internal_date_value`; test
`internal_date_goes_through_the_codec`), and reads `SEARCH SINCE` dates
by parsing their `Display` output. Both work and neither belongs in
product code. For Tabellarius the choice is between adding chrono to the
Stack (a decision for the architecture, not taken here) and this upstream
change.
