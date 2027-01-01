//! The trace headers a delivery puts before a message (RFC 5321, section
//! 4.4). Part of what they say was chosen by the peer: a header takes no
//! character that ends a line, so nobody adds a header to a message through
//! them.

use tabellarius_types::limits::TRACE_LINE_MAX_BYTES;

/// Why a trace header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TraceError {
    /// A line end or another control character.
    #[error("a trace header holds a control character")]
    ControlCharacter,
    /// A line longer than [`TRACE_LINE_MAX_BYTES`].
    #[error("a line of a trace header is longer than {TRACE_LINE_MAX_BYTES} bytes")]
    TooLong,
    /// A name that is none, or a line that shows nothing: many readers would
    /// take it for the end of the headers.
    #[error("a trace header lacks its name or a line")]
    Blank,
}

/// Refuses a text no line of a header may have in it.
fn check_text(text: &str) -> Result<(), TraceError> {
    if text.chars().any(char::is_control) {
        return Err(TraceError::ControlCharacter);
    }
    Ok(())
}

/// `line` with the end of a line, unless it is too long.
fn ended(line: String) -> Result<String, TraceError> {
    if line.len() > TRACE_LINE_MAX_BYTES {
        return Err(TraceError::TooLong);
    }
    Ok(line + "\r\n")
}

/// The `Return-Path` of a message: who gets the report when it cannot be
/// delivered.
#[derive(Clone, PartialEq, Eq)]
pub struct ReturnPath(String);

impl ReturnPath {
    /// That of a message nobody wants a report about, a report itself for
    /// one.
    pub fn null() -> Self {
        Self("Return-Path: <>\r\n".to_owned())
    }

    /// The envelope sender `address`, as the peer gave it between the angle
    /// brackets of `MAIL FROM`.
    pub fn to(address: &str) -> Result<Self, TraceError> {
        if address.trim().is_empty() {
            return Err(TraceError::Blank);
        }
        check_text(address)?;
        ended(format!("Return-Path: <{address}>")).map(Self)
    }

    pub(crate) fn as_text(&self) -> &str {
        &self.0
    }
}

/// Another trace header, such as `Received`, put below the `Return-Path` of
/// mail.
///
/// ```
/// use tabellarius_delivery::{TraceError, TraceHeader};
///
/// let lines = ["from mail.example.com", "by mx.example.org; Tue, 22 Dec 2026 10:00:00 +0000"];
/// assert!(TraceHeader::new("Received", &lines).is_ok());
/// assert_eq!(
///     TraceHeader::new("Received", &["from a\r\nSubject: b"]).err(),
///     Some(TraceError::ControlCharacter)
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct TraceHeader(String);

impl TraceHeader {
    /// The header `name` with a value of these lines, which are folded here:
    /// none may hold a line end of its own.
    pub fn new(name: &'static str, lines: &[&str]) -> Result<Self, TraceError> {
        let is_name = |byte: u8| byte.is_ascii_graphic() && byte != b':';
        let blank = |line: &&str| line.trim().is_empty();
        if name.is_empty() || !name.bytes().all(is_name) || lines.is_empty() {
            return Err(TraceError::Blank);
        }
        if lines.iter().any(blank) {
            return Err(TraceError::Blank);
        }
        let mut header = String::new();
        for (index, line) in lines.iter().enumerate() {
            check_text(line)?;
            let line = if index == 0 {
                format!("{name}: {line}")
            } else {
                format!("\t{line}")
            };
            header.push_str(&ended(line)?);
        }
        Ok(Self(header))
    }

    /// Its lines, each with its end.
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_return_path_names_the_sender() {
        assert_eq!(ReturnPath::null().as_text(), "Return-Path: <>\r\n");
        let path = ReturnPath::to("user01@example.org").expect("an address");
        assert_eq!(path.as_text(), "Return-Path: <user01@example.org>\r\n");
        for blank in ["", " ", "  ", "\u{a0}"] {
            assert_eq!(ReturnPath::to(blank).err(), Some(TraceError::Blank));
        }
    }

    #[test]
    fn a_header_is_folded_here() {
        let header = TraceHeader::new("Received", &["from a", "by b"]).expect("two lines");
        assert_eq!(header.as_text(), "Received: from a\r\n\tby b\r\n");
    }

    #[test]
    fn no_control_character_passes() {
        for character in (0..=0x9f_u8).map(char::from).filter(|c| c.is_control()) {
            let text = format!("a{character}b");
            let refused = Some(TraceError::ControlCharacter);
            assert_eq!(ReturnPath::to(&text).err(), refused, "{character:?}");
            for lines in [&[text.as_str()][..], &["a", &text]] {
                let header = TraceHeader::new("Received", lines);
                assert_eq!(header.err(), refused, "{character:?}");
            }
            // At the start too, where a fold has a tab of its own.
            let start = format!("{character}b");
            let header = TraceHeader::new("Received", &["a", &start]);
            assert_eq!(header.err(), refused, "{character:?}");
        }
    }

    #[test]
    fn a_header_has_a_name_and_no_blank_line() {
        for (name, lines) in [
            ("", &["a"][..]),
            ("A b", &["a"]),
            ("A:", &["a"]),
            ("Received", &[]),
            ("Received", &[""]),
            ("Received", &["a", " "]),
        ] {
            let header = TraceHeader::new(name, lines);
            assert_eq!(header.err(), Some(TraceError::Blank), "{name:?} {lines:?}");
        }
    }

    #[test]
    fn no_line_is_longer_than_a_header_may_have() {
        let room = TRACE_LINE_MAX_BYTES - "\t".len();
        let longest = "x".repeat(room);
        assert!(TraceHeader::new("Received", &["a", &longest]).is_ok());
        let longer = "x".repeat(room + 1);
        let too_long = Some(TraceError::TooLong);
        assert_eq!(
            TraceHeader::new("Received", &["a", &longer]).err(),
            too_long
        );
        assert_eq!(
            TraceHeader::new("Received", &[&longest]).err(),
            too_long,
            "the name counts"
        );
        assert_eq!(ReturnPath::to(&longest).err(), too_long);
    }
}
