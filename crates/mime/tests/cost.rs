//! What reading a message costs, in time and in memory. Ignored:
//! `docs/testing.md` says how to run it and what it gave. Each message is
//! read in a process of its own: what an allocator keeps of the memory one
//! message gave back would otherwise count for the next, or hide it.

#![forbid(unsafe_code)]

#[path = "support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the tests of the messages use the rest")]
#[path = "support/shapes.rs"]
mod shapes;

use std::env;
use std::process::Command;
use std::time::{Duration, Instant};

use memory::{peak_of, status};
use tabellarius_mime::{Bodies, Content, Message, read, searchable_text};
use tabellarius_types::limits::{
    MESSAGE_SIZE_MAX_DEFAULT_BYTES, MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_VALUE_MAX_BYTES,
    MIME_PARTS_MAX, MIME_TEXT_MAX_BYTES, SEARCH_BODY_MAX_BYTES, SEARCH_SOURCE_MAX_BYTES,
    mime_read_memory_max_bytes,
};

/// The default size limit of a message (FR-24).
const LARGEST: usize = MESSAGE_SIZE_MAX_DEFAULT_BYTES;

/// The most a message of [`LARGEST`] bytes may take to be read, on a machine
/// that does nothing else.
const TIME: Duration = Duration::from_secs(5);

struct Cost {
    time: Duration,
    /// The memory of the process at its highest during the reading, without
    /// the message and what the process took before it was made.
    memory: usize,
}

impl Cost {
    /// Refuses more than a message of `size` bytes may cost.
    fn check(&self, size: usize) {
        assert!(self.time <= TIME, "{:?}", self.time);
        assert!(
            self.memory <= mime_read_memory_max_bytes(size),
            "{} bytes",
            self.memory
        );
    }
}

#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn cost_of(mail: &[u8], at_start: usize) -> (Message, Cost, Duration) {
    let ((message, time), _) = peak_of(|| {
        let start = Instant::now();
        let message = read(mail);
        (message, start.elapsed())
    });
    let memory = status("VmHWM:").saturating_sub(at_start + mail.len());

    let start = Instant::now();
    let mut bodies = Bodies::new(&message, mail);
    for (index, part) in message.parts.iter().enumerate() {
        if part.content == Content::Leaf {
            // A body past the budget is refused, which is a result too.
            let _ = bodies.decoded(index).map(|body| body.len());
        }
    }
    (message, Cost { time, memory }, start.elapsed())
}

/// What the text of `mail` for a search costs, the message read held.
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn cost_of_text(mail: &[u8], at_start: usize) -> Cost {
    let message = read(mail);
    let (time, _) = peak_of(|| {
        let start = Instant::now();
        let text = searchable_text(&message, mail, SEARCH_BODY_MAX_BYTES);
        assert!(text.len() <= SEARCH_BODY_MAX_BYTES);
        start.elapsed()
    });
    let memory = status("VmHWM:").saturating_sub(at_start + mail.len());
    Cost { time, memory }
}

/// `start` followed by `piece` as often as it fits in `size` bytes.
fn filled(start: &str, piece: &[u8], size: usize) -> Vec<u8> {
    let mut mail = start.as_bytes().to_vec();
    mail.extend(piece.repeat((size - start.len()) / piece.len()));
    mail
}

/// `piece` as often as one header may hold it.
fn header_of(piece: &[u8]) -> Vec<u8> {
    piece.repeat(MIME_HEADER_BLOCK_MAX_BYTES / piece.len())
}

/// A field as long as one header may be: `start`, then `piece` as often as
/// it fits before `end`.
fn field_of(start: &str, piece: &[u8], end: &str) -> Vec<u8> {
    let room = MIME_HEADER_BLOCK_MAX_BYTES - start.len() - end.len() - 1;
    let content = piece.repeat(room / piece.len());
    [start.as_bytes(), &content, end.as_bytes(), b"\n"].concat()
}

/// A text of `size` bytes with this header.
fn headed(size: usize, header: &[u8]) -> Vec<u8> {
    let mut mail = header.to_vec();
    mail.push(b'\n');
    mail.resize(size, b'x');
    mail
}

/// `size` bytes of parts that all have this header.
fn in_parts(size: usize, header: &[u8]) -> Vec<u8> {
    let part = [b"--b\n", header, b"\nx\n"].concat();
    filled("Content-Type: multipart/mixed; boundary=b\n\n", &part, size)
}

/// As many parameters as fields of a thousand of them hold.
fn parameters(parameter: &[u8]) -> Vec<u8> {
    header_of(&[b"Content-Type: a/b", &parameter.repeat(1_000)[..], b"\n"].concat())
}

/// A parameter in sections whose text does not decode: what takes the most
/// memory for its size.
fn parameter_text() -> Vec<u8> {
    field_of("Content-Type: a/b; a*0*=tis-620''", b"\xff", "; a*1*=b")
}

/// The same in short headers, so that as much of it is read as may be.
fn short_parameter_text() -> Vec<u8> {
    let start = "Content-Type: a/b; a*0*=tis-620''";
    let end = "; a*1*=b\n";
    let room = MIME_HEADER_BLOCK_MAX_BYTES / 32 - start.len() - end.len();
    [start.as_bytes(), &vec![0xff; room], end.as_bytes()].concat()
}

/// A message that holds `inner` in quoted-printable, after `parts`. Nearly
/// no byte is escaped, so it decodes to its own size.
fn quoted(parts: &[u8], inner: &[u8]) -> Vec<u8> {
    let mut mail = [
        &b"Content-Type: multipart/mixed; boundary=q\n\n"[..],
        parts,
        b"--q\nContent-Type: message/rfc822\n\
          Content-Transfer-Encoding: quoted-printable\n\n",
    ]
    .concat();
    for &byte in inner {
        match byte {
            b'=' => mail.extend_from_slice(b"=3D"),
            // No boundary of the inner message is one of this one.
            b'-' => mail.extend_from_slice(b"=2D"),
            _ => mail.push(byte),
        }
    }
    mail.extend_from_slice(b"\n--q--\n");
    mail
}

/// A name of half a header, and as many languages as are read of one: each
/// copies the name.
fn quadratic_languages() -> Vec<u8> {
    [
        b"Content-Type: a/b; ",
        &vec![b'a'; MIME_HEADER_BLOCK_MAX_BYTES / 2][..],
        b"*=x'y'",
        &b";=y'y'".repeat(1_000),
        b"\n",
    ]
    .concat()
}

/// Messages in parts, whose headers end at a line folded onto a blank one.
fn headers_that_end_early(size: usize) -> Vec<u8> {
    let part = [
        &b"--b\nContent-Type: message/rfc822\n\n"[..],
        &short_parameter_text(),
        b"foo\n \nx\n",
    ]
    .concat();
    filled("Content-Type: multipart/mixed; boundary=b\n\n", &part, size)
}

/// `inner` in a message in quoted-printable in another one.
fn quoted_twice(size: usize, inner: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    quoted(b"", &quoted(b"", &inner(size - 2 * ESCAPES)))
}

fn known_names(size: usize) -> Vec<u8> {
    in_parts(size, &field_of("DKIM-Signature: ", b"\xff", ""))
}

fn html_of_one_byte(size: usize) -> Vec<u8> {
    filled(
        "Content-Type: text/html; charset=windows-1252\n\n",
        b"<\xff>",
        size,
    )
}

fn html_that_does_not_decode(size: usize) -> Vec<u8> {
    filled(
        "Content-Type: text/html; charset=utf-8\n\n",
        b"<\xff>",
        size,
    )
}

/// What the escapes of [`quoted`] may add to a message.
const ESCAPES: usize = 1_000_000;

/// Parts whose texts are as long as those kept once decoded, and take a
/// third of that in the message.
fn texts_that_grow(count: usize) -> Vec<u8> {
    let text = vec![0xff; MIME_TEXT_MAX_BYTES / 3];
    let part = [
        &b"--q\nContent-Type: "[..],
        &text,
        b"/",
        &text,
        b"; charset=\"",
        &text,
        b"\"; name=\"",
        &text,
        b"\"\nContent-Disposition: ",
        &text,
        b"\nContent-Transfer-Encoding: ",
        &text,
        b"\n\nx\n",
    ]
    .concat();
    part.repeat(count)
}

/// Parts with this `field` in a message in a message, after
/// [`texts_that_grow`].
fn after_texts_that_grow(size: usize, field: &[u8]) -> Vec<u8> {
    let texts = texts_that_grow(MIME_PARTS_MAX - 50);
    let size = size - texts.len() - 2 * ESCAPES;
    quoted(&texts, &quoted(b"", &in_parts(size, field)))
}

/// The longest field with a parameter called `name` in sections, whose escapes
/// the parser takes out and which does not decode. With semicolons: without,
/// it would be hidden for what may be a long name in it.
fn japanese(name: &str) -> Vec<u8> {
    let start = format!("Content-Type: a/b; {name}*0*=\"iso-2022-jp''\x1b(B\x1b(I");
    let piece = [&[0xff; 50][..], b";"].concat();
    field_of(&start, &piece, &format!("\"; {name}*1*=b"))
}

/// The longest field that is read once more for a parameter called `name`
/// in a charset that is not decoded.
fn field_in_undecoded(name: &str) -> Vec<u8> {
    let start = format!("Content-Type: a/b; {name}*0*=\"iso-2022-kr''");
    let end = format!("\"; {name}*1*=b");
    let piece = [&[0xff; 50][..], b";"].concat();
    let room = MIME_HEADER_VALUE_MAX_BYTES - start.len() - end.len();
    let text = piece.repeat(room / piece.len());
    [start.as_bytes(), &text, end.as_bytes(), b"\n"].concat()
}

/// As many parts as are read, whose texts are all as long as those kept.
fn long_texts(_size: usize) -> Vec<u8> {
    let text = "x".repeat(MIME_TEXT_MAX_BYTES);
    let header = format!(
        "Content-Type: {text}/{text}; charset={text}; name={text}\n\
         Content-Disposition: {text}\nContent-Transfer-Encoding: {text}"
    );
    let count = MIME_PARTS_MAX - 1;
    in_parts((header.len() + 100) * count, header.as_bytes())
}

/// Multiparts as deep as they are read, then lines that look like
/// boundaries.
fn open_boundaries(size: usize) -> Vec<u8> {
    let mut start = String::new();
    for level in 0..31 {
        start.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"b{level}\"\n\n--b{level}\n"
        ));
    }
    filled(&(start + "\n"), b"--b\n", size)
}

/// Multiparts as deep as they are read, whose boundaries start alike, then
/// lines that start like all of them.
fn boundaries_that_start_alike(size: usize) -> Vec<u8> {
    let prefix = "x".repeat(20_000);
    let mut start = String::new();
    for level in 0..31 {
        start.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{prefix}{level}\"\n\n--{prefix}{level}\n"
        ));
    }
    filled(&(start + "\n"), format!("--{prefix}\n").as_bytes(), size)
}

/// Lines of dashes after a multipart with this boundary.
fn dashes_after(boundary: &str, piece: &[u8], end: &str, size: usize) -> Vec<u8> {
    let start = format!("Content-Type: multipart/mixed; {boundary}");
    let mut mail = field_of(&start, piece, end);
    mail.push(b'\n');
    mail.extend(b"\n--".repeat((size - mail.len()) / 3));
    mail
}

/// The file names of parts, as many as a header holds.
fn file_names(size: usize, name: &[u8]) -> Vec<u8> {
    in_parts(size, &field_of("Content-Type: a/b", name, ""))
}

/// A header as long as it is read, in a text.
fn value_of(size: usize, start: &str, piece: &[u8], end: &str) -> Vec<u8> {
    let room = MIME_HEADER_VALUE_MAX_BYTES - 10 - start.len() - end.len();
    let value = piece.repeat(room / piece.len());
    headed(
        size,
        &[start.as_bytes(), &value, end.as_bytes(), b"\n"].concat(),
    )
}

/// A quote that one part of the parser sees, and that the search for the end
/// of a quoted local part does not.
const QUOTE_BEHIND_RETURN: &[u8] = b"\\\r\\\"";

/// Names that are not UTF-8, each on a line folded into one field.
fn folded_names(size: usize, name: &[u8]) -> Vec<u8> {
    let line = [b" ", name, b":\n"].concat();
    filled("Subject: x\n\nx\n", &line, size)
}

/// The shortest name that costs enough to be hidden, or little more.
const NAME_TO_HIDE: usize = 34;

/// A message in base64 that holds `inner`, which is less than three quarters
/// of `size`.
fn in_base64(size: usize, inner: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let start = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n";
    let body = shapes::base64(&inner(size / 100 * 72));
    [start.as_bytes(), body.as_bytes()].concat()
}

fn attachment(size: usize) -> Vec<u8> {
    let start = "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\ntext\n--b\n\
                 Content-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n";
    let content: Vec<u8> = (0_u8..=250).cycle().take(size / 100 * 72).collect();
    [
        start.as_bytes(),
        shapes::base64(&content).as_bytes(),
        b"--b--\n",
    ]
    .concat()
}

fn base64_three_times(size: usize) -> Vec<u8> {
    in_base64(size, |size| {
        in_base64(size, |size| {
            in_base64(size, |size| filled("\n", b"text\n", size))
        })
    })
}

/// As many messages in base64 as a message may hold parts for, each a flood
/// of header fields: the limits on headers hold for each of them alone.
fn floods_in_base64(size: usize) -> Vec<u8> {
    let count = 499;
    let flood = shapes::base64(&b"a:\n".repeat(size / count / 100 * 72 / 3));
    let part =
        format!("--b\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n{flood}");
    format!(
        "Content-Type: multipart/mixed; boundary=b\n\n{}",
        part.repeat(count)
    )
    .into_bytes()
}

/// An encoded message with a text of this subtype as long as is read of one:
/// a single word, with a control character, that grows as much as a text may
/// when it does not decode.
fn one_word_that_grows(size: usize, subtype: &str) -> Vec<u8> {
    let mut inner = format!(
        "Content-Type: multipart/mixed; boundary=b\n\n--b\n\
         Content-Type: text/{subtype}\nContent-Transfer-Encoding: quoted-printable\n\n\x01=41"
    )
    .into_bytes();
    // Valid in places, or it would be read as one run of errors.
    let piece = [&[0xff; 255][..], b"a"].concat();
    inner.extend(piece.repeat(SEARCH_SOURCE_MAX_BYTES / piece.len() + 1));
    inner.extend_from_slice(b"\n--b\nContent-Type: application/x\n\n");
    let line = [&[b'x'; 63][..], b"\n"].concat();
    let left = size.saturating_sub(inner.len() + 400);
    inner.extend(line.repeat(left / line.len()));
    quoted(b"", &inner)
}

type Shape = (&'static str, fn(usize) -> Vec<u8>);

/// Messages of about the size asked for: ordinary ones, then what costs a
/// parser the most for its size.
const SHAPES: &[Shape] = &[
    ("a text", |size| {
        filled("Subject: x\n\n", b"an ordinary line of text\n", size)
    }),
    ("a base64 attachment", attachment),
    ("messages in base64, 3 deep", base64_three_times),
    ("a text of white space", |size| filled("\n", b" ", size)),
    ("a base64 text with stray bytes", |size| {
        filled("Content-Transfer-Encoding: base64\n\n", b"ICAg!", size)
    }),
    ("one word that grows, in HTML", |size| {
        one_word_that_grows(size, "html")
    }),
    ("one word that grows", |size| {
        one_word_that_grows(size, "plain")
    }),
    ("HTML without text", |size| {
        filled("Content-Type: text/html\n\n", b"<p>", size)
    }),
    ("HTML never closed", |size| {
        filled("Content-Type: text/html\n\n", b"<a <!-- ", size)
    }),
    ("message/rfc822 chain", |size| {
        shapes::message_chain(size / shapes::message_chain(1).len())
    }),
    ("multipart chain", |size| {
        shapes::multipart_chain(size / shapes::multipart_chain(1).len())
    }),
    ("nested multiparts", |size| shapes::nested(size / 80)),
    ("many parts", |size| shapes::wide(size / 45)),
    // One header as long as its limit, before a text.
    ("one header of short fields", |size| {
        headed(size, &header_of(b"a:\n"))
    }),
    ("one header of names that do not decode", |size| {
        headed(size, &field_of("", b"\xff", ":"))
    }),
    ("one header of parameters", |size| {
        headed(size, &parameters(b";a=b"))
    }),
    ("one header of extended parameters", |size| {
        headed(size, &parameters(b";a*1*=%41"))
    }),
    ("one header of parameters that do not decode", |size| {
        headed(size, &parameter_text())
    }),
    ("addresses", |size| {
        headed(size, &field_of("To: ", b"a,", ""))
    }),
    ("nested comments in addresses", |size| {
        headed(size, &field_of("To: ", b"(", ""))
    }),
    ("references", |size| {
        headed(size, &field_of("References: ", b"<a> ", ""))
    }),
    ("references never closed", |size| {
        headed(size, &field_of("References: ", b"<a ", ""))
    }),
    ("comments never closed", |size| {
        headed(size, &field_of("References: ", b"(\" ", ""))
    }),
    ("encoded words", |size| {
        headed(size, &field_of("Subject: ", b"=?utf-8?q?=ff?= ", ""))
    }),
    ("subject prefixes", |size| {
        headed(size, &field_of("Subject: ", b"[a] re: ", ""))
    }),
    // Headers alone.
    ("header fields of three bytes", |size| {
        filled("Subject: x\n", b"a:\n", size)
    }),
    ("the same in a base64 message", |size| {
        in_base64(size, |size| filled("Subject: x\n", b"a:\n", size))
    }),
    (
        "the same in messages in base64, side by side",
        floods_in_base64,
    ),
    ("the same in the parts", |size| {
        in_parts(size, &header_of(b"a:\n"))
    }),
    ("names that do not decode in the parts", |size| {
        in_parts(size, &field_of("", b"\xff", ":"))
    }),
    ("parameters in the parts", |size| {
        in_parts(size, &parameters(b";a=b"))
    }),
    ("parameters that do not decode in the parts", |size| {
        in_parts(size, &parameter_text())
    }),
    ("the same in short headers", |size| {
        let field = [
            b"Content-Type: a/b; a*0*=tis-620''",
            &[0xff; 20_000][..],
            b"; a*1*=b",
        ];
        in_parts(size, &field.concat())
    }),
    ("the same in as many parts as are read", |size| {
        let length = size / MIME_PARTS_MAX - 100;
        let field = [
            b"Content-Type: a/b; a*0*=tis-620''",
            &vec![0xff; length][..],
            b"; a*1*=b",
        ];
        in_parts(size, &field.concat())
    }),
    ("the same, as much as is read", |size| {
        in_parts(size, &short_parameter_text())
    }),
    ("the same in a message in quoted-printable", |size| {
        quoted(b"", &in_parts(size - ESCAPES, &short_parameter_text()))
    }),
    ("the same twice in quoted-printable", |size| {
        let inner = in_parts(size - 2 * ESCAPES, &short_parameter_text());
        quoted(b"", &quoted(b"", &inner))
    }),
    ("the same after texts that grow", |size| {
        // Room for the parts of the messages that are held.
        let texts = texts_that_grow(MIME_PARTS_MAX - 50);
        let inner = in_parts(size - texts.len() - 2 * ESCAPES, &short_parameter_text());
        quoted(&texts, &quoted(b"", &inner))
    }),
    ("texts that grow", |_| {
        quoted(&texts_that_grow(MIME_PARTS_MAX - 50), b"x\n\nx\n")
    }),
    (
        "base64 words in an extended parameter in the parts",
        |size| {
            in_parts(
                size,
                &field_of(
                    "Content-Type: a/b; a*0*=tis-620''",
                    b"=?tis-620?b?////////////////?=",
                    "; a*1*=b",
                ),
            )
        },
    ),
    ("UTF-8 in an extended parameter in the parts", |size| {
        in_parts(
            size,
            &field_of(
                "Content-Type: a/b; a*0*=tis-620''",
                "\u{e01}".as_bytes(),
                "; a*1*=b",
            ),
        )
    }),
    ("sections that do not decode in the parts", |size| {
        in_parts(
            size,
            &field_of("Content-Type: a/b; a*0=\"", b"\xff", "\"; a*1=b"),
        )
    }),
    (
        "a plain parameter that does not decode in the parts",
        |size| in_parts(size, &field_of("Content-Type: a/b; a=\"", b"\xff", "\"")),
    ),
    ("escaped text in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; a=\"", b"\\x", "\""))
    }),
    ("escaped text without quotes in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; a=", b"\\x", ""))
    }),
    ("comments in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; a=b", b"(x)", ""))
    }),
    ("names in capitals in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; ", b"A", "=b"))
    }),
    ("a folded parameter in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; a=\"", b"x\n ", "\""))
    }),
    ("languages in the parts", |size| {
        in_parts(size, &parameters(b";AAAAAAAA*=x'y'z"))
    }),
    ("texts as long as those kept", long_texts),
    ("a name copied for each language in the parts", |size| {
        in_parts(size, &quadratic_languages())
    }),
    ("the same name, twice in quoted-printable", |size| {
        quoted_twice(size, |size| in_parts(size, &quadratic_languages()))
    }),
    (
        "headers that end at a folded blank line",
        headers_that_end_early,
    ),
    ("the same headers, twice in quoted-printable", |size| {
        quoted_twice(size, headers_that_end_early)
    }),
    ("known names whose value does not decode", known_names),
    ("the same values, twice in quoted-printable", |size| {
        quoted_twice(size, known_names)
    }),
    (
        "HTML without text in a charset of one byte",
        html_of_one_byte,
    ),
    ("the same HTML, twice in quoted-printable", |size| {
        quoted_twice(size, html_of_one_byte)
    }),
    (
        "HTML without text that does not decode",
        html_that_does_not_decode,
    ),
    ("names of senders that do not decode", |size| {
        headed(
            size,
            &field_of("To: ", b"=?utf-8?q?=ff=ff?= <a@b.example>, ", ""),
        )
    }),
    ("one sender in many pieces", |size| {
        headed(size, &field_of("To: ", b"(x) \"a\" <a> ", ""))
    }),
    // Headers that made a reading quadratic, or passed its memory.
    ("a boundary of line breaks", |size| {
        dashes_after("boundary*=''", b"%0A--", "X", size)
    }),
    ("a boundary of line breaks in encoded words", |size| {
        dashes_after("boundary=\"", b"=?x?q?=0A--?= ", "X\"", size)
    }),
    ("boundaries that start alike", boundaries_that_start_alike),
    ("brackets behind escaped quotes", |size| {
        value_of(size, "To: ", b"<\\\"", "\"<")
    }),
    ("brackets and comments with a quote", |size| {
        value_of(size, "To: ", b"<(\")", "\"<")
    }),
    ("quotes behind a bare carriage return", |size| {
        value_of(size, "From: ", QUOTE_BEHIND_RETURN, " <a@b>")
    }),
    ("the same quotes in every list of addresses", |size| {
        let lists: Vec<u8> = ["From", "Sender", "Reply-To", "To", "Cc", "Bcc"]
            .iter()
            .flat_map(|name| {
                let start = format!("{name}: ");
                let end = b" <a@b>\n";
                let room = MIME_HEADER_VALUE_MAX_BYTES - start.len() - end.len();
                let quotes = QUOTE_BEHIND_RETURN.repeat(room / QUOTE_BEHIND_RETURN.len());
                [start.as_bytes(), &quotes, end].concat()
            })
            .collect();
        headed(size, &lists)
    }),
    ("what looks like encoded words", |size| {
        value_of(size, "To: ", b"=?<>", "")
    }),
    ("words that never end in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; a=", b"=?x?q? ", ""))
    }),
    ("words that never end in a file name in the parts", |size| {
        in_parts(size, &field_of("Content-Type: a/b; name=", b"=?x?q? ", ""))
    }),
    ("words that never end in a boundary in the parts", |size| {
        let start = "Content-Type: multipart/x; boundary=";
        in_parts(size, &field_of(start, b"=?x?q? ", ""))
    }),
    ("semicolons in the parts", |size| file_names(size, b";")),
    ("file names in the parts", |size| {
        file_names(size, b";name=a")
    }),
    ("file names written in two ways in the parts", |size| {
        file_names(size, b";name=a;name=\"a\"")
    }),
    ("sections of a file name in the parts", |size| {
        file_names(size, b";name*0=a;name*1=a")
    }),
    ("file names that do not decode in the parts", |size| {
        in_parts(
            size,
            &field_of(
                "Content-Type: a/b; name*0*=tis-620''",
                b"\xff",
                "; name*1*=b",
            ),
        )
    }),
    ("the same names, twice in quoted-printable", |size| {
        quoted_twice(size, |size| {
            in_parts(
                size,
                &field_of(
                    "Content-Type: a/b; name*0*=tis-620''",
                    b"\xff",
                    "; name*1*=b",
                ),
            )
        })
    }),
    ("accents and an escape in the parts", |size| {
        in_parts(
            size,
            &field_of(
                "Content-Type: a/b; a*0*=tis-620''x\\x",
                "\u{e9}".as_bytes(),
                "; a*1*=b",
            ),
        )
    }),
    ("names of one byte on folded lines", |size| {
        folded_names(size, b"\xff")
    }),
    ("names that are hidden on folded lines", |size| {
        folded_names(size, &[0xff; NAME_TO_HIDE])
    }),
    ("the same names after texts that grow", |size| {
        let texts = texts_that_grow(MIME_PARTS_MAX - 50);
        let inner = folded_names(size - texts.len() - 2 * ESCAPES, &[0xff; NAME_TO_HIDE]);
        quoted(&texts, &quoted(b"", &inner))
    }),
    ("all of it: copies, kept texts and hidden lines", |size| {
        let texts = texts_that_grow(MIME_PARTS_MAX - 50);
        let size = size - texts.len() - 2 * ESCAPES;
        // As much as the parser may copy, then lines to hide.
        let mut inner = in_parts(2_000_000, &short_parameter_text());
        inner.extend_from_slice(b"--b\n\nContent-Type:\n");
        let line = b" Content-Type:\n";
        // Its dash is escaped twice.
        inner.extend(line.repeat((size - inner.len()) / (line.len() + 4)));
        quoted(&texts, &quoted(b"", &inner))
    }),
    // Bodies that look like headers.
    ("lines that are all hidden", |size| {
        filled("Subject: x\n\nContent-Type:\n", b" Content-Type:\n", size)
    }),
    ("names in a text that do not decode", |size| {
        filled("Subject: x\n\n", &[&[0xff; 40][..], b":\n"].concat(), size)
    }),
    ("text in Latin-1", |size| {
        filled(
            "Content-Type: text/plain; charset=iso-8859-1\n\n",
            b"caf\xe9: d\xe9j\xe0 vu\n",
            size,
        )
    }),
    // Charsets of several bytes per character.
    ("text in Shift_JIS", |size| {
        let line = b"\x95\x5c\x82\xc6\x83\x5c\x83t\x83g\x82\xf0\x91\x97\x82\xe8\n";
        filled(
            "Content-Type: text/plain; charset=shift_jis\n\n",
            line,
            size,
        )
    }),
    ("HTML without text in ISO-2022-JP", |size| {
        filled(
            "Content-Type: text/html; charset=iso-2022-jp\n\n",
            b"\x1b(B\x1b(I<1>\n",
            size,
        )
    }),
    ("lines that are blank in ISO-2022-JP", |size| {
        filled(
            "Content-Type: text/plain; charset=iso-2022-jp\n\n",
            b"\n",
            size,
        )
    }),
    ("a subject in ISO-2022-JP", |size| {
        let word = b"=?iso-2022-jp?q?=1B(B=1B(I11111111?= ";
        value_of(size, "Subject: ", word, "")
    }),
    ("a subject in charsets that are not decoded", |size| {
        value_of(size, "Subject: ", b"=?iso-2022-kr?q?a?= ", "")
    }),
    // In quotes, since the escape has the start of a comment.
    ("katakana of one byte in the parts", |size| {
        let start = "Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(I";
        in_parts(size, &field_of(start, b"1", "\"; a*1*=b"))
    }),
    ("the same katakana, twice in quoted-printable", |size| {
        quoted_twice(size, |size| {
            let start = "Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(B\x1b(I";
            in_parts(size, &field_of(start, b"1", "\"; a*1*=b"))
        })
    }),
    (
        "escapes the parser takes out, that do not decode, in the parts",
        |size| {
            let start = "Content-Type: a/b; a*0*=\"iso-2022-jp''\x1b(B\x1b(I";
            in_parts(size, &field_of(start, b"\xff", "\"; a*1*=b"))
        },
    ),
    ("such fields that are read, in the parts", |size| {
        in_parts(size, &japanese("a"))
    }),
    ("the same fields, after texts that grow", |size| {
        after_texts_that_grow(size, &japanese("a"))
    }),
    ("file names in such fields, after texts that grow", |size| {
        after_texts_that_grow(size, &japanese("name"))
    }),
    ("boundaries in such fields, after texts that grow", |size| {
        after_texts_that_grow(size, &japanese("boundary"))
    }),
    ("the longest boundaries that are looked at", |size| {
        after_texts_that_grow(size, &field_in_undecoded("boundary"))
    }),
    ("katakana that is read, after texts that grow", |size| {
        let start = "Content-Type: a/b; name*0*=\"iso-2022-jp''\x1b(B\x1b(I";
        let piece = format!("{};", "1".repeat(50));
        let field = field_of(start, piece.as_bytes(), "\"; name*1*=b");
        after_texts_that_grow(size, &field)
    }),
    (
        "charsets written in one that is not decoded, in the parts",
        |size| in_parts(size, &field_in_undecoded("charset")),
    ),
    ("the same charsets, after texts that grow", |size| {
        after_texts_that_grow(size, &field_in_undecoded("charset"))
    }),
    ("a file name in many encoded words in the parts", |size| {
        let word = b"=?iso-2022-jp?b?GyhJMTExMTExMTEx?= ";
        in_parts(size, &field_of("Content-Type: a/b; name=\"", word, "\""))
    }),
    ("escapes alone in the parts", |size| {
        let start = "Content-Type: a/b; a*0*=\"iso-2022-jp''";
        in_parts(size, &field_of(start, b"\x1b(B", "\"; a*1*=b"))
    }),
    ("file names in GB18030 in the parts", |size| {
        let start = "Content-Type: a/b; name*0*=gb18030''";
        in_parts(size, &field_of(start, b"\x81", "; name*1*=b"))
    }),
    ("bytes that are not a text", |size| {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut mail = b"Content-Type: application/x\n\n".to_vec();
        while mail.len() < size {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            mail.extend_from_slice(&state.to_le_bytes());
        }
        mail
    }),
    ("encoded words in a parameter in the parts", |size| {
        in_parts(
            size,
            &field_of("Content-Type: a/b; name=\"", b"=?utf-8?q?=ff?= ", "\""),
        )
    }),
    ("lines that look like boundaries", open_boundaries),
    ("dashes", |size| {
        filled(
            "Content-Type: multipart/mixed; boundary=\"-\"\n\n",
            b"-",
            size,
        )
    }),
];

/// Reads one message, prints its line of the table and checks its cost.
fn measure((name, shape): &Shape) {
    let at_start = status("VmRSS:");
    let mail = shape(LARGEST);
    let (message, cost, walk) = cost_of(&mail, at_start);
    let size = mail.len();
    drop(mail);
    let quarter = shape(LARGEST / 4);
    let (_, small, _) = cost_of(&quarter, at_start);
    let megabytes = |bytes: usize| bytes as f64 / 1e6;
    let milliseconds = |time: Duration| time.as_secs_f64() * 1e3;
    let growth = (cost.time.as_secs_f64() / megabytes(size))
        / (small.time.as_secs_f64() / megabytes(quarter.len()));
    println!(
        "\n| {name} | {:.1} | {:.1} | {growth:.1} | {:.1} | {:.1} | {:?} |",
        megabytes(size),
        milliseconds(cost.time),
        megabytes(cost.memory),
        milliseconds(walk),
        message.stopped_by,
    );
    cost.check(size);
}

/// The same for the text of the message for a search.
fn measure_text((name, shape): &Shape) {
    let at_start = status("VmRSS:");
    let mail = shape(LARGEST);
    let cost = cost_of_text(&mail, at_start);
    println!(
        "\n| {name}, its text for a search | {:.1} | {:.1} | | {:.1} | | |",
        mail.len() as f64 / 1e6,
        cost.time.as_secs_f64() * 1e3,
        cost.memory as f64 / 1e6,
    );
    cost.check(mail.len());
}

/// Names the message a process started by the test reads.
const SHAPE: &str = "TABELLARIUS_MIME_COST_SHAPE";

/// Set in a process that measures the text for a search. It reads the message
/// first, so its allocator is told to give back what that freed. Without
/// this the peak also has what glibc keeps of the reading, which the bound
/// does not count.
const TEXT: &str = "TABELLARIUS_MIME_COST_TEXT";

#[test]
#[ignore = "measures a release build, on a machine that does nothing else"]
fn reading_costs_the_size_of_the_message() {
    if let Ok(wanted) = env::var(SHAPE) {
        let shape = SHAPES.iter().find(|(name, _)| *name == wanted);
        let shape = shape.expect("a message of this name");
        return if env::var_os(TEXT).is_some() {
            measure_text(shape)
        } else {
            measure(shape)
        };
    }
    println!(
        "| message | size, MB | read, ms | per MB, against a quarter of the size | memory, MB | walk, ms | stopped by |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    let mut failures = Vec::new();
    let text = memory::GIVE_BACK.into_iter().chain([(TEXT, "1")]);
    let steps = [Vec::new(), text.collect()];
    for ((name, _), step) in SHAPES
        .iter()
        .flat_map(|shape| steps.iter().map(move |step| (shape, step)))
    {
        let output = Command::new(env::current_exe().expect("this test"))
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("reading_costs_the_size_of_the_message")
            .env(SHAPE, name)
            .envs(step.iter().copied())
            .output()
            .expect("the test starts again");
        let printed = String::from_utf8_lossy(&output.stdout);
        printed
            .lines()
            .filter(|line| line.starts_with('|'))
            .for_each(|line| println!("{line}"));
        if !output.status.success() {
            failures.push((name, String::from_utf8_lossy(&output.stderr).into_owned()));
        }
    }
    assert!(failures.is_empty(), "too much for: {failures:#?}");
}
