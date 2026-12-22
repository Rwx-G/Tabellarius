# Draft issue: LIST-EXTENDED command grammar (RFC 5258, 5819, 6154)

Status: draft, not opened. Target: the imap-codec repository. Author:
Romain G.

## Title

LIST-EXTENDED: selection options, return options, LIST-STATUS and CREATE USE

## Body

`ext_list_extended` (marked Unfinished in the feature table) provides the
response side of RFC 5258 (`MboxListExtendedItem`, `CHILDINFO`) and the
types of the selection options (`ListSelectBaseOpt`), but
`CommandBody::List` carries only `reference` and `mailbox_wildcard`, so
the codec refuses every extended LIST command. In `imap-codec
2.0.0-alpha.10` with `imap-types 2.0.0-alpha.8`, these do not decode:

```
a LIST (SPECIAL-USE) "" "*"
a LIST "" "*" RETURN (SPECIAL-USE)
a LIST (SUBSCRIBED) "" "*" RETURN (CHILDREN)
a LIST "" "*" RETURN (STATUS (MESSAGES UNSEEN))
a CREATE Archive2 (USE (\Archive))
```

Why it matters to a server: RFC 6154 section 3 makes `LIST ... RETURN
(SPECIAL-USE)` the way a client asks for special-use attributes when the
server advertises LIST-EXTENDED, and RFC 5819 LIST-STATUS is how clients
avoid one STATUS per folder on every sync. A server on the current codec
cannot advertise LIST-EXTENDED, LIST-STATUS or CREATE-SPECIAL-USE, and
answers each such command with BAD.

Proposal, in the order a server needs it:

1. `CommandBody::List` gains `selection_options` and `return_options`
   (and the multiple-pattern form), behind `ext_list_extended`, with the
   RFC 5258 grammar in the decoder and encoder.
2. The `SPECIAL-USE` selection and return options (RFC 6154), on top of
   the attributes of the companion PR (`01-special-use.md`).
3. The `STATUS` return option (RFC 5819) and its untagged STATUS
   responses, reusing `StatusDataItemName`.
4. `CREATE` with `USE (...)` (RFC 6154 section 4).

I can contribute 1 and 2 if the shape above suits the maintainers.

## Evidence (not part of the issue text)

`spikes/s5-imap/src/gaps.rs`, test `commands_the_codec_refuses`, pins
each line above as refused, and turns red when a crate upgrade accepts
one. The spike server advertises none of these extensions and lists
special-use attributes on plain LIST, which RFC 6154 allows.
