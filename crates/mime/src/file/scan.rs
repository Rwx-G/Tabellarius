//! Whether a text holds what runs. A text in UTF-16 is read as its ASCII.

use super::Unread;
use super::reader::{FileReader, PIECE};

/// What is looked for in a text.
pub(super) struct Wanted {
    /// The bytes one may start with.
    starts: &'static [u8],
    /// Whether one starts this text, which is in lower case.
    is_at: fn(&[u8]) -> bool,
}

/// The most bytes that are needed to know one.
const LONGEST: usize = 64;

/// What runs or leads elsewhere in a drawing: the tools that make them write
/// neither, but for links and for `foreignObject`, which say nothing alone.
pub(super) const DRAWING: Wanted = Wanted {
    starts: b"<:j \t\r\n\"'/",
    is_at: |text| {
        const ELEMENTS: &[&[u8]] = &[
            b"script", b"iframe", b"embed", b"object", b"form", b"meta", b"handler",
        ];
        match text {
            [b'<' | b':', rest @ ..] => ELEMENTS.iter().any(|name| {
                rest.strip_prefix(*name)
                    .is_some_and(|after| !after.first().is_some_and(u8::is_ascii_alphanumeric))
            }),
            [b'j', ..] => text.starts_with(b"javascript:"),
            // An attribute: `onload = `.
            [_, b'o', b'n', rest @ ..] => {
                let name = rest.iter().take_while(|byte| byte.is_ascii_lowercase());
                let name = name.count();
                name > 0 && rest[name..].trim_ascii_start().starts_with(b"=")
            }
            _ => false,
        }
    },
};

/// An object in rich text, whatever it is.
pub(super) const RICH_TEXT: Wanted = Wanted {
    starts: b"\\",
    is_at: |text| {
        const WORDS: &[&[u8]] = &[
            b"data", b"update", b"ocx", b"emb", b"link", b"autlink", b"html",
        ];
        text.strip_prefix(b"\\obj")
            .is_some_and(|rest| WORDS.iter().any(|word| rest.starts_with(word)))
    },
};

/// Whether `file` holds what is `wanted`.
pub(super) fn holds(file: &mut FileReader<'_>, wanted: &Wanted) -> Result<bool, Unread> {
    let mut text = Vec::with_capacity(PIECE + LONGEST);
    let mut position = 0;
    loop {
        let piece = file.at(position)?;
        position += piece.len() as u64;
        let is_end = piece.is_empty();
        let letters = piece.iter().filter(|&&byte| byte != 0);
        text.extend(letters.map(u8::to_ascii_lowercase));
        // What is too near to the end is looked at with what follows.
        let sure = if is_end {
            text.len()
        } else {
            text.len().saturating_sub(LONGEST)
        };
        let is_there = (0..sure).any(|at| {
            wanted.starts.contains(&text[at])
                && (wanted.is_at)(&text[at..text.len().min(at + LONGEST)])
        });
        if is_there || is_end {
            return Ok(is_there);
        }
        text.drain(..sure);
    }
}
