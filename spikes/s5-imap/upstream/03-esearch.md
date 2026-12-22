# Draft issue: ESEARCH (RFC 4731)

Status: draft, not opened. Target: the imap-codec repository. Author:
Romain G.

## Title

Support ESEARCH: SEARCH RETURN options and the ESEARCH response

## Body

`CommandBody::Search` has `charset`, `criteria` and `uid`; there is no
return option list and no `ESEARCH` response data. In `imap-codec
2.0.0-alpha.10` these do not decode:

```
a UID SEARCH RETURN (MIN MAX COUNT) ALL
a UID SEARCH RETURN () UNSEEN
```

ESEARCH is in IMAP4rev2 (RFC 9051 makes it the only SEARCH response
form), and clients use `RETURN (COUNT)` or `RETURN (MIN)` to avoid
transferring every UID of a large mailbox. It is also the base of
SEARCHRES (RFC 5182) and of the `MODSEQ` result item for CONDSTORE.

Proposal: an optional return option list on `CommandBody::Search` (MIN,
MAX, ALL, COUNT, SAVE, and an extension form), a `Data::ESearch` response
with the tag correlator, the UID indicator and the result items, both
behind a feature flag like the other extensions.

## Evidence (not part of the issue text)

`spikes/s5-imap/src/gaps.rs`, test `commands_the_codec_refuses`. The
spike does not advertise ESEARCH. Not blocking for the S5 target clients;
needed before IMAP4rev2.
