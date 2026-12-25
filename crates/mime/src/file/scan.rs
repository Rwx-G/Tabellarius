//! Whether a text holds what runs. Of a drawing and of a flat document the tags
//! are read, with their attributes, as a reader of XML does: what only looks
//! like one of them in a text is a text. A text in UTF-16 is read as its ASCII.

use super::Unread;
use super::reader::{FileReader, PIECE};

/// What a text holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Holds {
    /// Nothing that was looked for.
    Nothing,
    /// What was looked for.
    Wanted,
    /// Something that another reader makes another text of.
    Disputed,
}

/// Whether `file`, which is rich text, holds an object, whatever it is.
pub(super) fn holds_an_object(file: &mut FileReader<'_>) -> Result<bool, Unread> {
    const WORDS: &[&[u8]] = &[
        b"\\objdata",
        b"\\objupdate",
        b"\\objocx",
        b"\\objemb",
        b"\\objlink",
        b"\\objautlink",
        b"\\objhtml",
    ];
    /// The most bytes that are needed to know one.
    const LONGEST: usize = 11;
    let mut text = Vec::with_capacity(PIECE + LONGEST);
    let mut position = 0;
    loop {
        let piece = file.at(position)?;
        position += piece.len() as u64;
        let is_end = piece.is_empty();
        let shown = piece.iter().filter(|&&byte| byte != 0);
        text.extend(shown.map(u8::to_ascii_lowercase));
        // What is too near to the end is looked at with what follows.
        let sure = if is_end {
            text.len()
        } else {
            text.len().saturating_sub(LONGEST)
        };
        let is_there = (0..sure)
            .any(|at| text[at] == b'\\' && WORDS.iter().any(|word| text[at..].starts_with(word)));
        if is_there || is_end {
            return Ok(is_there);
        }
        text.drain(..sure);
    }
}

/// Whether `file` is a drawing with something that runs or leads elsewhere. The
/// tools that make them write neither, but for links and for `foreignObject`,
/// which say nothing alone.
pub(super) fn in_a_drawing(file: &mut FileReader<'_>) -> Result<Holds, Unread> {
    in_tags(
        file,
        Wanted {
            elements: &[
                b"script", b"iframe", b"embed", b"object", b"form", b"meta", b"handler",
            ],
            wants_attributes: true,
        },
    )
}

/// Whether `file` is a flat document of OpenDocument with macros: each module
/// of them is an element.
pub(super) fn in_a_flat_document(file: &mut FileReader<'_>) -> Result<Holds, Unread> {
    in_tags(
        file,
        Wanted {
            elements: &[b"module"],
            wants_attributes: false,
        },
    )
}

/// What is looked for in the tags of a text.
struct Wanted {
    /// The names of elements, whatever their prefix, in lower case.
    elements: &'static [&'static [u8]],
    /// Whether an attribute that acts, or leads to a script, is one.
    wants_attributes: bool,
}

fn in_tags(file: &mut FileReader<'_>, wanted: Wanted) -> Result<Holds, Unread> {
    let mut bytes = Units::of(file.at(0)?);
    let mut tags = Tags {
        wanted,
        is_disputed: false,
        place: Place::Text,
        name: Vec::new(),
        reference: None,
        matched: 0,
    };
    let mut position = 0;
    loop {
        let piece = file.at(position)?;
        if piece.is_empty() {
            return Ok(if tags.is_disputed {
                Holds::Disputed
            } else {
                Holds::Nothing
            });
        }
        position += piece.len() as u64;
        for &byte in piece {
            let Some(byte) = bytes.next(byte) else {
                continue;
            };
            if tags.take(byte.to_ascii_lowercase()) {
                return Ok(Holds::Wanted);
            }
        }
    }
}

/// The ASCII of a text in UTF-8 or in UTF-16. What is none is a `?`: half of a
/// character is not taken for a quote.
struct Units {
    /// Whether the first byte of each two is the one that counts, in UTF-16.
    is_wide: Option<bool>,
    first: Option<u8>,
}

impl Units {
    fn of(start: &[u8]) -> Self {
        let is_wide = match start {
            [0xff, 0xfe, ..] => Some(true),
            [0xfe, 0xff, ..] => Some(false),
            [1..=0x7f, 0, ..] => Some(true),
            [0, 1..=0x7f, ..] => Some(false),
            _ => None,
        };
        Self {
            is_wide,
            first: None,
        }
    }

    fn next(&mut self, byte: u8) -> Option<u8> {
        let Some(is_low_first) = self.is_wide else {
            return (byte != 0).then_some(byte);
        };
        let Some(first) = self.first.take() else {
            self.first = Some(byte);
            return None;
        };
        let (low, high) = if is_low_first {
            (first, byte)
        } else {
            (byte, first)
        };
        Some(if high == 0 { low } else { b'?' })
    }
}

/// Where in the text the next byte is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Out of a tag. What is in a comment is read as well: nobody writes a tag
    /// there that it matters to tell.
    Text,
    /// In the name of an element.
    Element,
    /// Between two attributes.
    Tag,
    /// In the name of an attribute.
    Attribute,
    /// After the name of an attribute and a blank.
    AfterAttribute,
    /// After its `=`.
    BeforeValue,
    /// In its value, that ends at this quote, or at a blank without one.
    Value(Option<u8>),
    /// In the declaration of an entity, before its value.
    Entity,
    /// In that value.
    EntityValue(u8),
}

/// The tags of a text, a byte at a time and in lower case. What takes a byte
/// says whether what is wanted ends with it.
struct Tags {
    wanted: Wanted,
    is_disputed: bool,
    place: Place,
    /// The start of the name, or of the value of an entity.
    name: Vec<u8>,
    /// What follows an `&` in a value.
    reference: Option<Reference>,
    /// How much of `javascript:` was just read.
    matched: usize,
}

/// A reference to a character by its number, as far as it is read: `&#x6A;`.
#[derive(Clone, Copy)]
enum Reference {
    /// After `&`.
    Started,
    /// After `&#`.
    Marked,
    /// The number so far, and its base.
    Number(u32, u32),
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

impl Tags {
    /// Longer than every name that matters.
    const NAME_BYTES: usize = 64;

    fn enter(&mut self, place: Place) -> bool {
        self.place = place;
        self.name.clear();
        self.reference = None;
        self.matched = 0;
        false
    }

    fn keep(&mut self, byte: u8) -> bool {
        if self.name.len() < Self::NAME_BYTES {
            self.name.push(byte);
        }
        false
    }

    fn take(&mut self, byte: u8) -> bool {
        // It starts a charset that others switch to in the middle of a text,
        // and no text of XML has it.
        self.is_disputed |= byte == 0x1b;
        match self.place {
            Place::EntityValue(quote) => return self.entity(byte, quote),
            // No attribute has one in its value, so what looks like one is the
            // start of a tag whatever is around it.
            _ if byte == b'<' => return self.enter(Place::Element),
            Place::Text => {}
            Place::Element => return self.element(byte),
            Place::Tag if is_blank(byte) || byte == b'/' => {}
            Place::Tag if byte == b'>' => return self.enter(Place::Text),
            Place::Tag => {
                self.place = Place::Attribute;
                return self.attribute(byte);
            }
            Place::Attribute => return self.attribute(byte),
            Place::AfterAttribute if is_blank(byte) => {}
            Place::AfterAttribute if byte == b'=' => return self.attribute(byte),
            Place::AfterAttribute => {
                self.enter(Place::Tag);
                return self.take(byte);
            }
            Place::BeforeValue if is_blank(byte) => {}
            Place::BeforeValue if matches!(byte, b'"' | b'\'') => {
                return self.enter(Place::Value(Some(byte)));
            }
            Place::BeforeValue => {
                self.enter(Place::Value(None));
                return self.take(byte);
            }
            Place::Value(quote) => return self.value(byte, quote),
            Place::Entity if matches!(byte, b'"' | b'\'') => {
                return self.enter(Place::EntityValue(byte));
            }
            Place::Entity if byte == b'>' => return self.enter(Place::Text),
            Place::Entity => {}
        }
        false
    }

    fn element(&mut self, byte: u8) -> bool {
        if !is_blank(byte) && !matches!(byte, b'/' | b'>') {
            return self.keep(byte);
        }
        let name = self.name.rsplit(|&byte| byte == b':').next();
        if name.is_some_and(|name| self.wanted.elements.contains(&name)) {
            return true;
        }
        // It gives attributes to elements that do not show them.
        self.is_disputed |= self.wanted.wants_attributes && self.name == b"!attlist";
        let next = if self.name == b"!entity" {
            Place::Entity
        } else if byte == b'>' || matches!(self.name.first(), None | Some(b'!' | b'?')) {
            Place::Text
        } else {
            Place::Tag
        };
        self.enter(next)
    }

    fn attribute(&mut self, byte: u8) -> bool {
        match byte {
            b'=' => {
                // `onload`, and not `one` or `only`.
                let event = self.name.strip_prefix(b"on").unwrap_or_default();
                let is_event = event.len() > 2 && event.iter().all(u8::is_ascii_lowercase);
                if self.wanted.wants_attributes && is_event {
                    return true;
                }
                self.enter(Place::BeforeValue)
            }
            b'/' => self.enter(Place::Tag),
            b'>' => self.enter(Place::Text),
            _ if is_blank(byte) => {
                self.place = Place::AfterAttribute;
                false
            }
            _ => self.keep(byte),
        }
    }

    fn value(&mut self, byte: u8, quote: Option<u8>) -> bool {
        let is_over = match quote {
            Some(quote) => byte == quote,
            None => is_blank(byte) || byte == b'>',
        };
        if is_over {
            // A reference that ends with the value counts.
            let found = self.end_reference();
            let next = if quote.is_none() && byte == b'>' {
                Place::Text
            } else {
                Place::Tag
            };
            self.enter(next);
            return found;
        }
        self.reference = match (self.reference, byte) {
            (Some(Reference::Started), b'#') => Some(Reference::Marked),
            (Some(Reference::Marked), b'x') => Some(Reference::Number(0, 16)),
            (Some(Reference::Marked), b'0'..=b'9') => {
                Some(Reference::Number((byte - b'0').into(), 10))
            }
            (Some(Reference::Number(value, base)), byte) if char::from(byte).is_digit(base) => {
                let digit = char::from(byte).to_digit(base).unwrap_or_default();
                let value = value.saturating_mul(base).saturating_add(digit);
                Some(Reference::Number(value, base))
            }
            _ => {
                let was_number = matches!(self.reference, Some(Reference::Number(..)));
                // Without a semicolon it ends all the same.
                let found = self.end_reference();
                if found {
                    return true;
                }
                if byte == b'&' {
                    self.reference = Some(Reference::Started);
                } else if !(was_number && byte == b';') {
                    return self.character(byte);
                }
                return false;
            }
        };
        false
    }

    fn end_reference(&mut self) -> bool {
        match self.reference.take() {
            None => false,
            Some(Reference::Number(value, _)) => {
                self.character(u8::try_from(value).unwrap_or(b'?').to_ascii_lowercase())
            }
            Some(Reference::Started | Reference::Marked) => self.character(b'&'),
        }
    }

    /// Takes one more character of a value.
    fn character(&mut self, byte: u8) -> bool {
        const SCRIPT: &[u8] = b"javascript:";
        // Browsers pass over the ends of lines in an address.
        if !self.wanted.wants_attributes || matches!(byte, b'\t' | b'\r' | b'\n') {
            return false;
        }
        self.matched = if byte == SCRIPT[self.matched] {
            self.matched + 1
        } else {
            usize::from(byte == SCRIPT[0])
        };
        self.matched == SCRIPT.len()
    }

    /// Takes a byte of what an entity stands for. An address of the web, as
    /// drawing programs give their names, builds nothing; anything else may be a
    /// part of a script.
    fn entity(&mut self, byte: u8, quote: u8) -> bool {
        if byte != quote {
            self.is_disputed |= matches!(byte, b'<' | b'&' | b'%');
            return self.keep(byte);
        }
        let is_address = [&b"http://"[..], b"https://"]
            .iter()
            .any(|start| self.name.starts_with(start));
        self.is_disputed |= !is_address;
        self.enter(Place::Entity)
    }
}
