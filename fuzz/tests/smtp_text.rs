//! The SMTP parser is a fork that calls no crate of the workspace, so it
//! holds its own copy of what a text on one line may not hold. The two agree
//! on every character.
//!
//! Author: Romain G.

#![forbid(unsafe_code)]

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::response::parser::ResponseReceiver;
use smtp_proto_tab::{Error, Request};
use tabellarius_types::text::is_one_line;

/// The characters the receiver of commands refuses for the framing of the
/// line, whatever the text is.
const FRAMING: [char; 3] = ['\r', '\n', '\0'];

#[test]
fn a_command_line_holds_what_a_text_on_one_line_does() {
    for ch in char::MIN..=char::MAX {
        let text = format!("a{ch}b");
        let line = format!("EHLO {text}\r\n");
        let mut receiver = RequestReceiver::new(line.len());
        let expected = if FRAMING.contains(&ch) {
            Err(Error::InvalidFraming)
        } else if is_one_line(&text) {
            Ok(Request::Ehlo { host: text.into() })
        } else {
            Err(Error::InvalidCharacter)
        };
        assert_eq!(receiver.ingest(&mut line.as_bytes().iter()), expected);
    }
}

#[test]
fn a_reply_shows_as_a_space_what_a_text_on_one_line_does_not_hold() {
    for ch in char::MIN..=char::MAX {
        // It ends the line of a reply.
        if ch == '\n' {
            continue;
        }
        let text = format!("a{ch}b");
        let reply = ResponseReceiver::default()
            .parse(&mut format!("250 {text}\r\n").as_bytes().iter())
            .expect("a reply");
        let expected = if is_one_line(&text) { &text } else { "a b" };
        assert_eq!(reply.message, expected);
    }
}
