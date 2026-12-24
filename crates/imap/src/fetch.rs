//! What a `FETCH` asks for. It is read here and not by the codec, which makes
//! a value of each number of a set, however often it is written.

use imap_types::utils::indicators::is_astring_char;
use tabellarius_types::limits::{IMAP_FETCH_FIELDS_MAX, IMAP_FETCH_ITEMS_MAX, MIME_DEPTH_MAX};

use crate::number_set::NumberSet;
use crate::scanner::Scanner;
use crate::structure::write_string;

/// A `FETCH` or a `UID FETCH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetch {
    /// The messages.
    pub set: NumberSet,
    /// Whether they are named by their UIDs.
    pub by_uid: bool,
    /// What of each, once.
    pub items: Vec<FetchItem>,
    /// Only those that changed after this MODSEQ, when there is one.
    pub changed_since: Option<u64>,
    /// Whether those that left since are told too.
    pub tells_vanished: bool,
}

/// Something of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchItem {
    /// `UID`.
    Uid,
    /// `FLAGS`.
    Flags,
    /// `INTERNALDATE`.
    InternalDate,
    /// `RFC822.SIZE`.
    Size,
    /// `MODSEQ` (RFC 7162).
    ModSeq,
    /// `ENVELOPE`.
    Envelope,
    /// `BODY`, or `BODYSTRUCTURE` when it is `extended`.
    Structure {
        /// Whether the extension data are given.
        extended: bool,
    },
    /// Bytes of the message.
    Body(BodyItem),
}

/// Some of the bytes of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyItem {
    /// How they are asked for.
    pub form: BodyForm,
    /// Where they are.
    pub section: Section,
    /// The first one wanted, and how many.
    pub partial: Option<(u32, u32)>,
    /// Whether the message stays as unread as it was.
    pub peek: bool,
}

/// The names bytes are asked for by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyForm {
    /// `BODY[...]`.
    Body,
    /// `RFC822`.
    Rfc822,
    /// `RFC822.HEADER`.
    Rfc822Header,
    /// `RFC822.TEXT`.
    Rfc822Text,
    /// `BINARY[...]`, decoded.
    Binary,
    /// `BINARY.SIZE[...]`, how many they are once decoded.
    BinarySize,
}

/// A place in a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// The numbers of the parts that lead to it. None for the message.
    pub path: Vec<u32>,
    /// What of the part.
    pub text: SectionText,
}

/// What of a part a section is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionText {
    /// All of it: its body, or the whole message.
    Whole,
    /// `HEADER`: that of a message.
    Header,
    /// `HEADER.FIELDS` or `HEADER.FIELDS.NOT`.
    Fields {
        /// The names of the fields.
        names: Vec<Vec<u8>>,
        /// Whether the others are wanted, and not these.
        others: bool,
    },
    /// `TEXT`: a message without its header.
    Text,
    /// `MIME`: the header of the part.
    Mime,
}

impl Section {
    const fn of_message(text: SectionText) -> Self {
        Self {
            path: Vec::new(),
            text,
        }
    }
}

/// Why a `FETCH` is not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    Malformed,
    /// It asks for more than is taken.
    TooMuch,
}

impl Fetch {
    /// Reads what follows the name of the command.
    pub(crate) fn read(mut rest: Scanner<'_>, by_uid: bool) -> Result<Self, Unread> {
        rest.space().ok_or(Unread::Malformed)?;
        let set = rest.number_set().ok_or(Unread::Malformed)?;
        rest.space().ok_or(Unread::Malformed)?;
        let mut items = Items::default();
        if by_uid {
            items.found.push(FetchItem::Uid);
        }
        if rest.is_at_list() {
            let count = rest.list(|rest| items.read(rest));
            // One at least.
            count.filter(|count| *count > 0).ok_or(Unread::Malformed)?;
        } else if !items.read_macro(&mut rest) {
            items.read(&mut rest).ok_or(Unread::Malformed)?;
        }
        let modifiers = Modifiers::read(&mut rest, by_uid).ok_or(Unread::Malformed)?;
        rest.end().ok_or(Unread::Malformed)?;
        let Items {
            mut found,
            is_too_much,
            ..
        } = items;
        if modifiers.changed_since.is_some() && !found.contains(&FetchItem::ModSeq) {
            found.push(FetchItem::ModSeq);
        }
        match set {
            Ok(set) if !is_too_much => Ok(Self {
                set,
                by_uid,
                items: found,
                changed_since: modifiers.changed_since,
                tells_vanished: modifiers.tells_vanished,
            }),
            _ => Err(Unread::TooMuch),
        }
    }

    /// Whether giving it makes a message read.
    pub(crate) fn marks_seen(&self) -> bool {
        let marks = |item: &FetchItem| matches!(item, FetchItem::Body(body) if !body.peek);
        self.items.iter().any(marks)
    }

    pub(crate) fn has_flags(&self) -> bool {
        self.items.contains(&FetchItem::Flags)
    }

    pub(crate) fn bodies(&self) -> impl Iterator<Item = &BodyItem> {
        self.items.iter().filter_map(|item| match item {
            FetchItem::Body(body) => Some(body),
            _ => None,
        })
    }
}

/// What follows the items.
#[derive(Default)]
struct Modifiers {
    changed_since: Option<u64>,
    tells_vanished: bool,
}

impl Modifiers {
    fn read(rest: &mut Scanner<'_>, by_uid: bool) -> Option<Self> {
        let mut found = Self::default();
        if rest.space().is_none() {
            return Some(found);
        }
        rest.list(|rest| {
            match rest.atom()?.to_ascii_uppercase().as_str() {
                "CHANGEDSINCE" if found.changed_since.is_none() => {
                    rest.space()?;
                    found.changed_since = Some(rest.modseq()?);
                }
                "VANISHED" if by_uid && !found.tells_vanished => found.tells_vanished = true,
                _ => return None,
            }
            Some(())
        })?;
        // One alone says nothing (RFC 7162, section 3.2.6), and neither does
        // an empty list.
        found.changed_since.is_some().then_some(found)
    }
}

#[derive(Default)]
struct Items {
    found: Vec<FetchItem>,
    fields: usize,
    is_too_much: bool,
}

impl Items {
    fn add(&mut self, item: FetchItem) {
        if self.found.contains(&item) {
            return;
        }
        if self.found.len() == IMAP_FETCH_ITEMS_MAX {
            self.is_too_much = true;
        } else {
            self.found.push(item);
        }
    }

    /// The items a macro stands for, if one comes, which is then alone.
    fn read_macro(&mut self, rest: &mut Scanner<'_>) -> bool {
        const BASIC: [FetchItem; 3] = [FetchItem::Flags, FetchItem::InternalDate, FetchItem::Size];
        let mut after = *rest;
        let name = after.item_name().unwrap_or_default();
        let more: &[FetchItem] = match name.to_ascii_uppercase().as_str() {
            "FAST" => &[],
            "ALL" => &[FetchItem::Envelope],
            "FULL" => &[
                FetchItem::Envelope,
                FetchItem::Structure { extended: false },
            ],
            _ => return false,
        };
        BASIC
            .iter()
            .chain(more)
            .for_each(|item| self.add(item.clone()));
        *rest = after;
        true
    }

    fn read(&mut self, rest: &mut Scanner<'_>) -> Option<()> {
        let whole = |form, text, peek| {
            FetchItem::Body(BodyItem {
                form,
                section: Section::of_message(text),
                partial: None,
                peek,
            })
        };
        let name = rest.item_name()?.to_ascii_uppercase();
        let (form, peek) = match name.as_str() {
            "BODY" if rest.is_at_section() => (BodyForm::Body, false),
            "BODY.PEEK" => (BodyForm::Body, true),
            "BINARY" => (BodyForm::Binary, false),
            "BINARY.PEEK" => (BodyForm::Binary, true),
            "BINARY.SIZE" => (BodyForm::BinarySize, true),
            simple => {
                self.add(match simple {
                    "UID" => FetchItem::Uid,
                    "FLAGS" => FetchItem::Flags,
                    "INTERNALDATE" => FetchItem::InternalDate,
                    "RFC822.SIZE" => FetchItem::Size,
                    "MODSEQ" => FetchItem::ModSeq,
                    "ENVELOPE" => FetchItem::Envelope,
                    "BODY" => FetchItem::Structure { extended: false },
                    "BODYSTRUCTURE" => FetchItem::Structure { extended: true },
                    "RFC822" => whole(BodyForm::Rfc822, SectionText::Whole, false),
                    "RFC822.HEADER" => whole(BodyForm::Rfc822Header, SectionText::Header, true),
                    "RFC822.TEXT" => whole(BodyForm::Rfc822Text, SectionText::Text, false),
                    _ => return None,
                });
                return Some(());
            }
        };
        let section = self.section(rest)?;
        if form != BodyForm::Body && section.text != SectionText::Whole {
            return None;
        }
        let partial = if form == BodyForm::BinarySize {
            None
        } else {
            rest.partial()?
        };
        self.add(FetchItem::Body(BodyItem {
            form,
            section,
            partial,
            peek,
        }));
        Some(())
    }

    fn section(&mut self, rest: &mut Scanner<'_>) -> Option<Section> {
        rest.open_section()?;
        let written = rest.item_name().unwrap_or_default().to_ascii_uppercase();
        let mut path = Vec::new();
        let mut text = written.as_str();
        while text.starts_with(|first: char| first.is_ascii_digit()) {
            let (number, after) = match text.split_once('.') {
                Some((_, "")) => return None,
                Some((number, after)) => (number, after),
                None => (text, ""),
            };
            let number: u32 = number.parse().ok()?;
            if number == 0 {
                return None;
            }
            // No part is deeper.
            if path.len() < MIME_DEPTH_MAX {
                path.push(number);
            } else {
                self.is_too_much = true;
            }
            text = after;
        }
        let text = match text {
            "" => SectionText::Whole,
            "HEADER" => SectionText::Header,
            "TEXT" => SectionText::Text,
            "MIME" if !path.is_empty() => SectionText::Mime,
            "HEADER.FIELDS" => self.fields(rest, false)?,
            "HEADER.FIELDS.NOT" => self.fields(rest, true)?,
            _ => return None,
        };
        rest.close_section()?;
        path.shrink_to_fit();
        Some(Section { path, text })
    }

    fn fields(&mut self, rest: &mut Scanner<'_>, others: bool) -> Option<SectionText> {
        rest.space()?;
        let mut names = Vec::new();
        let count = rest.list(|rest| {
            let name = rest.astring_bytes()?;
            self.fields += 1;
            if self.fields <= IMAP_FETCH_FIELDS_MAX {
                names.push(name);
            } else {
                self.is_too_much = true;
            }
            Some(())
        })?;
        (count > 0).then_some(SectionText::Fields { names, others })
    }
}

impl BodyItem {
    /// What the bytes are told under, without the space after it.
    pub(crate) fn write_label(&self, output: &mut Vec<u8>) {
        let name = match self.form {
            BodyForm::Body => "BODY[",
            BodyForm::Binary => "BINARY[",
            BodyForm::BinarySize => "BINARY.SIZE[",
            BodyForm::Rfc822 => return output.extend_from_slice(b"RFC822"),
            BodyForm::Rfc822Header => return output.extend_from_slice(b"RFC822.HEADER"),
            BodyForm::Rfc822Text => return output.extend_from_slice(b"RFC822.TEXT"),
        };
        output.extend_from_slice(name.as_bytes());
        let mut label = String::new();
        for number in &self.section.path {
            if !label.is_empty() {
                label.push('.');
            }
            label.push_str(&number.to_string());
        }
        let text = match &self.section.text {
            SectionText::Whole => "",
            SectionText::Header => "HEADER",
            SectionText::Text => "TEXT",
            SectionText::Mime => "MIME",
            SectionText::Fields { others: false, .. } => "HEADER.FIELDS",
            SectionText::Fields { others: true, .. } => "HEADER.FIELDS.NOT",
        };
        if !label.is_empty() && !text.is_empty() {
            label.push('.');
        }
        output.extend_from_slice(label.as_bytes());
        output.extend_from_slice(text.as_bytes());
        if let SectionText::Fields { names, .. } = &self.section.text {
            for (place, name) in names.iter().enumerate() {
                output.extend_from_slice(if place == 0 { b" (" } else { b" " });
                write_name(output, name);
            }
            output.push(b')');
        }
        output.push(b']');
        if let Some((origin, _)) = self.partial {
            output.extend_from_slice(format!("<{origin}>").as_bytes());
        }
    }
}

/// The name of a field as the client may have written it: an atom, or a string
/// that ends no line.
fn write_name(output: &mut Vec<u8>, name: &[u8]) {
    if !name.is_empty() && name.iter().all(|byte| is_astring_char(*byte)) {
        output.extend_from_slice(name);
    } else {
        write_string(output, name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &str) -> Result<Fetch, Unread> {
        let command = format!(" {arguments}\r\n");
        Fetch::read(Scanner::new(command.as_bytes()), false)
    }

    fn labels(arguments: &str) -> String {
        let fetch = read(arguments).unwrap_or_else(|why| panic!("{arguments}: {why:?}"));
        let mut output = Vec::new();
        for body in fetch.bodies() {
            body.write_label(&mut output);
            output.push(b' ');
        }
        String::from_utf8(output).expect("text")
    }

    #[test]
    fn bytes_are_told_under_the_name_they_were_asked_by() {
        for (asked, told) in [
            ("1 body[]", "BODY[] "),
            ("1 BODY.PEEK[1.2.mime]<0.5>", "BODY[1.2.MIME]<0> "),
            (
                "1 (BODY[header] BODY[3.Text]<7.1>)",
                "BODY[HEADER] BODY[3.TEXT]<7> ",
            ),
            (
                "1 BODY[2.HEADER.FIELDS (To \"a b\" {3}\r\nx\r\n)]",
                "BODY[2.HEADER.FIELDS (To \"a b\" {3}\r\nx\r\n)] ",
            ),
            (
                "1 BODY[HEADER.FIELDS.NOT (\"To\")]",
                "BODY[HEADER.FIELDS.NOT (To)] ",
            ),
            (
                "1 (RFC822 RFC822.TEXT RFC822.HEADER)",
                "RFC822 RFC822.TEXT RFC822.HEADER ",
            ),
            (
                "1 (BINARY[1] BINARY.PEEK[]<1.2> BINARY.SIZE[4.5])",
                "BINARY[1] BINARY[]<1> BINARY.SIZE[4.5] ",
            ),
        ] {
            assert_eq!(labels(asked), told, "{asked}");
        }
    }

    #[test]
    fn what_makes_a_message_read_is_told_from_what_does_not() {
        for (asked, marks) in [
            (
                "1 (BODY.PEEK[] BINARY.PEEK[1] BINARY.SIZE[1] RFC822.HEADER BODY)",
                false,
            ),
            ("1 FULL", false),
            ("1 (FLAGS BODY[1])", true),
            ("1 RFC822", true),
            ("1 RFC822.TEXT", true),
            ("1 BINARY[1]", true),
        ] {
            assert_eq!(read(asked).expect("read").marks_seen(), marks, "{asked}");
        }
    }

    #[test]
    fn what_changed_since_is_asked_for_with_its_modseq() {
        let by_uid = |arguments: &str| {
            let command = format!(" {arguments}\r\n");
            Fetch::read(Scanner::new(command.as_bytes()), true)
        };
        for (arguments, vanished) in [
            ("1 FLAGS (CHANGEDSINCE 5)", false),
            ("1 (FLAGS MODSEQ) (changedsince 5 vanished)", true),
            ("1 FLAGS (VANISHED CHANGEDSINCE 5)", true),
        ] {
            let fetch = by_uid(arguments).expect("read");
            assert_eq!(fetch.changed_since, Some(5), "{arguments}");
            assert_eq!(fetch.tells_vanished, vanished, "{arguments}");
            let items = [FetchItem::Uid, FetchItem::Flags, FetchItem::ModSeq];
            assert_eq!(fetch.items, items, "{arguments}");
        }
        assert_eq!(by_uid("1 FLAGS (VANISHED)"), Err(Unread::Malformed));
        // A word of a macro may have modifiers too.
        let fetch = read("1 FAST (CHANGEDSINCE 18446744073709551615)");
        assert_eq!(fetch.expect("read").changed_since, Some(u64::MAX));
    }

    #[test]
    fn what_is_malformed_is_no_fetch_and_what_is_too_much_is_told_apart() {
        for arguments in [
            "",
            "1",
            "1 ()",
            "0 FLAGS",
            "1: FLAGS",
            "1,,2 FLAGS",
            "4294967296 FLAGS",
            "1 (FAST)",
            "1 FAST FLAGS",
            "1 FLAGS UID",
            "1 BODY[0]",
            "1 BODY[1.]",
            "1 BODY[.1]",
            "1 BODY[MIME]",
            "1 BODY[HEADER.FIELDS]",
            "1 BODY[HEADER.FIELDS ()]",
            "1 BODY[1",
            "1 BODY.PEEK",
            "1 BODY[]<1>",
            "1 BODY[]<1.0>",
            "1 BINARY[1.MIME]",
            "1 BINARY",
            "1 BINARY.SIZE[1]<0.1>",
            "1 NEVER",
            "1 FLAGS ()",
            "1 FLAGS (CHANGEDSINCE)",
            "1 FLAGS (CHANGEDSINCE 0)",
            "1 FLAGS (CHANGEDSINCE 1 CHANGEDSINCE 1)",
            "1 FLAGS (CHANGEDSINCE 1 VANISHED)",
            "1 FLAGS (CHANGEDSINCE 1) UID",
        ] {
            assert_eq!(read(arguments), Err(Unread::Malformed), "{arguments}");
        }
        let items = |count| {
            let items: Vec<_> = (1..=count).map(|n| format!("BODY[{n}]")).collect();
            read(&format!("1 ({})", items.join(" ")))
        };
        assert!(items(IMAP_FETCH_ITEMS_MAX).is_ok());
        assert_eq!(items(IMAP_FETCH_ITEMS_MAX + 1), Err(Unread::TooMuch));
        let names = |count| {
            read(&format!(
                "1 BODY[HEADER.FIELDS ({})]",
                vec!["x"; count].join(" ")
            ))
        };
        assert!(names(IMAP_FETCH_FIELDS_MAX).is_ok());
        assert_eq!(names(IMAP_FETCH_FIELDS_MAX + 1), Err(Unread::TooMuch));
        let deep = |depth| read(&format!("1 BODY[{}]", vec!["1"; depth].join(".")));
        assert!(deep(MIME_DEPTH_MAX).is_ok());
        assert_eq!(deep(MIME_DEPTH_MAX + 1), Err(Unread::TooMuch));
        // Asked for often, given once.
        let again = read(&format!("1 ({})", vec!["FLAGS"; 99].join(" ")));
        assert_eq!(again.expect("read").items, [FetchItem::Flags]);
    }
}
