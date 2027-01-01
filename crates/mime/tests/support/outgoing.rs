//! What holds of a header written to be sent, whatever it was, for the tests and
//! for the fuzz target.

use std::net::{IpAddr, Ipv4Addr};

use tabellarius_mime::{Header, InvalidHeader, OutgoingHeader, fields, read};

const DATE: &str = "Fri, 1 Jan 2027 10:00:00 +0000";
const ID: &str = "<1@example.org>";
/// Where the application is.
pub const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// Headers a person would write, and some nobody should, each by what it is
/// about.
pub const HEADERS: &[(&str, &str)] = &[
    (
        "ordinary",
        "Date: Fri, 1 Jan 2027 09:00:00 +0000\r\nMessage-ID: <a@example.org>\r\n\
         From: \"Shop, Ltd\"\r\n <shop@example.org>\r\nTo: a@example.net\r\nSubject: An order\r\n\r\n",
    ),
    ("bare", "From:a@example.org"),
    (
        "blind",
        "Bcc: b@example.org,\r\n c@example.org\r\nFrom: a@example.org\r\nRESENT-BCC: d\r\n\r\n",
    ),
    (
        "traced",
        "Received: from app ([192.0.2.1])\r\n by relay\r\nX-Originating-IP: [::ffff:192.0.2.1]\r\n\
         Received: from b (192.0.2.10)\r\nFrom: a@example.org (Ann)\r\n\r\n",
    ),
    (
        "empty",
        "Date:\r\nmessage-id: \t\r\nFrom: <a@example.org>\r\n\r\n",
    ),
    (
        "repeated",
        "From: a@example.org\r\nfrom: b@example.org\r\n\r\n",
    ),
    (
        "several",
        "From: a@example.org,\r\n team: b@example.org;\r\n\r\n",
    ),
    (
        "blank-before-colon",
        "From: a@example.org\r\nFrom : b@example.org\r\n\r\n",
    ),
    (
        "blank-fold",
        "From: a@example.org\r\n \r\nFrom: b@example.org\r\n\r\n",
    ),
    (
        "bare-line-end",
        "Subject: a\nFrom: b@example.org\r\nFrom: a@example.org\r\n\r\n",
    ),
    (
        "encoded",
        "From: =?utf-8?q?b=40example=2Eorg?= <a@example.org>\r\n\r\n",
    ),
    (
        "another-before",
        "From: ceo@bank.example <shop@example.org>\r\n\r\n",
    ),
    (
        "another-after",
        "From: <shop@example.org> ceo@bank.example\r\n\r\n",
    ),
    (
        "quote-without-end",
        "From: \"ceo@bank.example <shop@example.org>\r\n\r\n",
    ),
    (
        "comment-without-end",
        "From: (x <shop@example.org> ceo@bank.example\r\n\r\n",
    ),
    ("form-feed", "From:\u{c}shop@example.org\r\n\r\n"),
    (
        "touching",
        "From: \"Shop\"shop@example.org <shop@example.org>\r\n\r\n",
    ),
    (
        "same-twice",
        "From: shop@example.org\r\n <shop@example.org> (ceo@bank.example)\r\n\r\n",
    ),
    (
        "judged",
        "Authentication-Results: mail.example.org; dmarc=pass\r\n\
         From: \"ceo@bank.example\" <shop@example.org>\r\n\r\n",
    ),
];

/// Reads the header of the message `text` is, and fails unless what is written
/// of it is a header every reader takes for the one that was checked.
pub fn check(text: &[u8]) -> Result<(), InvalidHeader> {
    let header = header_of(text);
    let outgoing = OutgoingHeader::read(header)?;
    let written = outgoing.written(CLIENT, DATE, ID);
    let shown = written.escape_ascii();

    let again = OutgoingHeader::read(&written).expect("what is written is a header");
    assert_eq!(again.from(), outgoing.from(), "{shown}");
    assert_eq!(again.written(CLIENT, "", ""), written, "{shown}");
    assert!(written.ends_with(b"\r\n"), "{shown}");
    assert_eq!(header_of(&written).len(), written.len(), "{shown}");

    let count = |wanted: &str| {
        let named =
            fields(&written).filter(|(name, _)| name.eq_ignore_ascii_case(wanted.as_bytes()));
        named.count()
    };
    assert_eq!(count("From"), 1, "{shown}");
    assert_eq!(count("Bcc") + count("Resent-Bcc"), 0, "{shown}");
    assert_eq!(count("Authentication-Results"), 0, "{shown}");
    assert_no_other_address(&written, outgoing.from());
    assert!(count("Date") > 0 && count("Message-ID") > 0, "{shown}");
    let mut came = fields(header);
    for field in fields(&written) {
        let is_added = [("Date", DATE), ("Message-ID", ID)]
            .iter()
            .any(|(name, value)| field == (name.as_bytes(), format!(" {value}").as_bytes()));
        assert!(is_added || came.any(|one| one == field), "{shown}");
    }

    let message = read(&written);
    assert!(message.bcc.is_empty(), "{shown}");
    assert!(!message.repeated.contains(&Header::From), "{shown}");
    // Or a limit has it leave out what it read.
    if message.is_whole() {
        let mailboxes = message.from.iter().flat_map(|group| &group.mailboxes);
        let addresses: Vec<_> = mailboxes
            .map(|mailbox| mailbox.address.as_deref())
            .collect();
        assert_eq!(addresses, [Some(outgoing.from())], "{shown}");
    }
    Ok(())
}

/// Fails if the `From` of `header` has an `@` that is neither quoted, nor in a
/// comment, nor that of `address`. It finds the field, the quotes and the
/// comments itself: the reader under test may be wrong about them.
fn assert_no_other_address(header: &[u8], address: &str) {
    let header = String::from_utf8_lossy(header);
    let unfolded = header.replace("\r\n ", " ").replace("\r\n\t", " ");
    let value = unfolded.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("From").then_some(value)
    });
    let value = value.expect("a From");
    let address = said_plainly(address);
    for word in said_plainly(value).split([' ', '\t', '<', '>', ',', ';']) {
        let is_known = !word.contains('@') || word.eq_ignore_ascii_case(&address);
        assert!(is_known, "{word:?} beside {address:?}: {value:?}");
    }
}

/// `text` with a quote in the place of each quoted text, and a blank in that of
/// each comment.
fn said_plainly(text: &str) -> String {
    let (mut plain, mut is_quoted, mut depth) = (String::new(), false, 0);
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' if is_quoted || depth > 0 => {
                characters.next();
            }
            '"' if depth == 0 => {
                is_quoted = !is_quoted;
                if is_quoted {
                    plain.push('"');
                }
            }
            _ if is_quoted => {}
            '(' => {
                depth += 1;
                plain.push(' ');
            }
            ')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            _ => plain.push(character),
        }
    }
    assert!(!is_quoted && depth == 0, "without an end: {text:?}");
    plain
}

/// `text` up to its first empty line, which is part of it.
fn header_of(text: &[u8]) -> &[u8] {
    if text.starts_with(b"\r\n") {
        return &text[..2];
    }
    let end = text.windows(4).position(|part| part == b"\r\n\r\n");
    end.map_or(text, |end| &text[..end + 4])
}
