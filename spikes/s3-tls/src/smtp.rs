//! SMTP line I/O shared by the client and the server. Lines are read one
//! byte at a time so nothing is buffered past the `220` that answers
//! STARTTLS: the next bytes on the socket belong to the TLS handshake.

use std::io::{self, Read, Write};

/// Longest command or reply line accepted, CRLF excluded.
const MAX_LINE: usize = 8192;

/// One line without its CRLF (or bare LF). End of stream before any byte is
/// `UnexpectedEof`; a line over [`MAX_LINE`] is `InvalidData`.
pub fn read_line(stream: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stream.read(&mut byte)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                if line.is_empty() {
                    "connection closed"
                } else {
                    "connection closed inside a line"
                },
            ));
        }
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() == MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.push(byte[0]);
    }
}

pub fn send(stream: &mut impl Write, line: &str) -> io::Result<()> {
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

/// A complete reply: its code and the text of every line.
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

pub fn read_reply(stream: &mut impl Read) -> io::Result<Reply> {
    let mut lines = Vec::new();
    loop {
        let line = read_line(stream)?;
        let code = line
            .get(..3)
            .and_then(|digits| digits.parse::<u16>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed reply `{line}`"),
                )
            })?;
        let last = line.as_bytes().get(3) != Some(&b'-');
        lines.push(line.get(4..).unwrap_or("").to_owned());
        if last {
            return Ok(Reply { code, lines });
        }
    }
}

/// Sends `command` (if any) and requires a reply with `expected` code.
pub fn exchange(
    stream: &mut (impl Read + Write),
    command: Option<&str>,
    expected: u16,
) -> io::Result<Reply> {
    if let Some(command) = command {
        send(stream, command)?;
    }
    let reply = read_reply(stream)?;
    if reply.code != expected {
        return Err(io::Error::other(format!(
            "{} answered {} {}",
            command.unwrap_or("greeting"),
            reply.code,
            reply.lines.first().map_or("", String::as_str)
        )));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiline_replies_are_joined_and_nothing_is_read_past_them() {
        let mut input: &[u8] = b"250-mx.test\r\n250-STARTTLS\r\n250 8BITMIME\r\n\x16\x03\x01";
        let reply = read_reply(&mut input).expect("a reply");
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines, ["mx.test", "STARTTLS", "8BITMIME"]);
        assert_eq!(input, b"\x16\x03\x01");
    }

    #[test]
    fn end_of_stream_is_unexpected_eof() {
        let mut input: &[u8] = b"";
        let error = read_line(&mut input).expect_err("no line");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
