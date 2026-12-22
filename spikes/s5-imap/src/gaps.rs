//! What the pinned imap-codec decodes and encodes for the commands and
//! responses the target clients and FR-53 need. Each test pins today's
//! behavior, so a crate upgrade that closes a gap turns a test red and
//! the matching draft in `upstream/` can be closed.

use imap_codec::decode::Decoder;
use imap_codec::encode::Encoder;
use imap_codec::{CommandCodec, ResponseCodec};
use imap_types::core::{Atom, QuotedChar};
use imap_types::flag::FlagNameAttribute;
use imap_types::mailbox::Mailbox;
use imap_types::response::{Capability, Data, Response};

fn decodes(line: &str) -> bool {
    matches!(CommandCodec::default().decode(line.as_bytes()), Ok((rest, _)) if rest.is_empty())
}

/// Commands the server must accept (FR-53, the target clients).
#[test]
fn commands_the_codec_decodes() {
    for line in [
        "a LIST \"\" \"*\"\r\n",
        "a LSUB \"\" \"*\"\r\n",
        "a ID (\"name\" \"Thunderbird\" \"version\" \"140\")\r\n",
        "a ID NIL\r\n",
        "a ENABLE CONDSTORE\r\n",
        "a SELECT INBOX (CONDSTORE)\r\n",
        "a UID FETCH 1:* (FLAGS) (CHANGEDSINCE 12)\r\n",
        "a UID STORE 1 +FLAGS.SILENT (\\Seen)\r\n",
        "a UID STORE 1 (UNCHANGEDSINCE 5) +FLAGS (\\Seen)\r\n",
        "a UID EXPUNGE 1:3\r\n",
        "a UID MOVE 1:3 Junk\r\n",
        "a STATUS INBOX (MESSAGES UNSEEN HIGHESTMODSEQ)\r\n",
        "a NAMESPACE\r\n",
        "a UNSELECT\r\n",
        "a IDLE\r\n",
        "a AUTHENTICATE PLAIN AGZvbwBiYXI=\r\n",
        "a STARTTLS\r\n",
        "a SEARCH MODSEQ 5\r\n",
        "a SELECT INBOX (QRESYNC (1 5))\r\n",
    ] {
        assert!(decodes(line), "expected to decode: {line}");
    }
}

/// Commands of FR-53 extensions or client habits the codec refuses
/// (upstream/: list-extended, esearch, create-special-use).
#[test]
fn commands_the_codec_refuses() {
    for line in [
        // RFC 5258 LIST-EXTENDED selection and return options; RFC 6154
        // asks clients to use them when LIST-EXTENDED is advertised.
        "a LIST (SPECIAL-USE) \"\" \"*\"\r\n",
        "a LIST \"\" \"*\" RETURN (SPECIAL-USE)\r\n",
        "a LIST (SUBSCRIBED) \"\" \"*\" RETURN (CHILDREN)\r\n",
        // RFC 5819 LIST-STATUS.
        "a LIST \"\" \"*\" RETURN (STATUS (MESSAGES UNSEEN))\r\n",
        // RFC 4731 ESEARCH.
        "a UID SEARCH RETURN (MIN MAX COUNT) ALL\r\n",
        "a UID SEARCH RETURN () UNSEEN\r\n",
        // RFC 6154 CREATE-SPECIAL-USE.
        "a CREATE Archive2 (USE (\\Archive))\r\n",
        // Gmail's pre-RFC 6154 command, still sent by some clients.
        "a XLIST \"\" \"*\"\r\n",
    ] {
        assert!(
            !decodes(line),
            "now decodes, close the upstream draft: {line}"
        );
    }
}

/// RFC 6154 attributes and the SPECIAL-USE capability have no variant
/// (upstream/01-special-use), but the generic ones encode them correctly.
#[test]
fn special_use_goes_through_the_extension_variants() {
    let junk = FlagNameAttribute::from(Atom::try_from("Junk").unwrap());
    assert!(
        matches!(junk, FlagNameAttribute::Extension(_)),
        "a Junk variant exists now"
    );
    let capability = Capability::from(Atom::try_from("SPECIAL-USE").unwrap());
    assert!(
        matches!(capability, Capability::Other(_)),
        "a SPECIAL-USE variant exists now"
    );
    let response = Response::Data(Data::List {
        items: vec![FlagNameAttribute::from(Atom::try_from("Junk").unwrap())],
        delimiter: Some(QuotedChar::try_from('/').unwrap()),
        mailbox: Mailbox::try_from("Junk").unwrap(),
    });
    assert_eq!(
        ResponseCodec::default().encode(&response).dump(),
        b"* LIST (\\Junk) \"/\" Junk\r\n"
    );
}
