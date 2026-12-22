//! The hostile messages spike S6 measured, and the encoders to write them:
//! shared by the tests of the crate and by the seeds of its fuzz target.

const TOP: &str = "From: <a@example.com>\r\nSubject: shape\r\nMIME-Version: 1.0\r\n";
const LEAF: &str =
    "From: <a@example.com>\r\nSubject: leaf\r\nContent-Type: text/plain\r\n\r\nleaf\r\n";

/// A message that holds itself as `message/rfc822`, `levels` times.
pub fn message_chain(levels: usize) -> Vec<u8> {
    let level = format!("{TOP}Content-Type: message/rfc822\r\n\r\n");
    (level.repeat(levels) + LEAF).into_bytes()
}

/// A multipart that holds itself in a `message/rfc822` part, with the same
/// boundary, `levels` times.
pub fn multipart_chain(levels: usize) -> Vec<u8> {
    let open = format!(
        "{TOP}Content-Type: multipart/mixed; boundary=self\r\n\r\n--self\r\n\
         Content-Type: text/plain\r\n\r\ntext\r\n--self\r\nContent-Type: message/rfc822\r\n\r\n"
    );
    (open.repeat(levels) + LEAF + &"\r\n--self--\r\n".repeat(levels)).into_bytes()
}

/// A message in an encoded `message/rfc822` part of another one, `levels`
/// times. `encode` is one of the encoders below.
pub fn encoded_chain(levels: usize, encoding: &str, encode: fn(&[u8]) -> String) -> Vec<u8> {
    let mut message = LEAF.as_bytes().to_vec();
    for _ in 0..levels {
        message = format!(
            "{TOP}Content-Type: message/rfc822\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{}",
            encode(&message)
        )
        .into_bytes();
    }
    message
}

/// `levels` multiparts one inside the other, with one text in the last.
pub fn nested(levels: usize) -> Vec<u8> {
    let mut message = String::from(TOP);
    for level in 0..levels {
        message.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
        ));
    }
    message.push_str("Content-Type: text/plain\r\n\r\ndeep\r\n");
    for level in (0..levels).rev() {
        message.push_str(&format!("--b{level}--\r\n"));
    }
    message.into_bytes()
}

/// One multipart with `children` texts.
pub fn wide(children: usize) -> Vec<u8> {
    let mut message = format!("{TOP}Content-Type: multipart/mixed; boundary=w\r\n\r\n");
    for child in 0..children {
        message.push_str(&format!(
            "--w\r\nContent-Type: text/plain\r\n\r\npart {child}\r\n"
        ));
    }
    message.push_str("--w--\r\n");
    message.into_bytes()
}

/// `bytes` in base64, in lines of 76 characters.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len() / 3 * 4 + bytes.len() / 28 + 8);
    for (index, group) in bytes.chunks(3).enumerate() {
        if index > 0 && index % 19 == 0 {
            text.push_str("\r\n");
        }
        let bits = group
            .iter()
            .fold(0, |bits, &byte| bits << 8 | usize::from(byte))
            << (8 * (3 - group.len()));
        for place in 0..4 {
            text.push(if place <= group.len() {
                char::from(ALPHABET[bits >> (18 - 6 * place) & 63])
            } else {
                '='
            });
        }
    }
    text + "\r\n"
}

/// ASCII `bytes` in quoted-printable: only what must be escaped is.
pub fn quoted_printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('=', "=3D")
}
