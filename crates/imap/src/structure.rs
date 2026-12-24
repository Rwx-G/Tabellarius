//! Writes what a message says of itself: `ENVELOPE`, `BODY` and
//! `BODYSTRUCTURE`.
//!
//! What a stranger wrote goes out as a quoted string without a line end, or as
//! a literal that says its length: none of it can end a line or start a
//! response.
//!
//! A client gets a write of it at a time, and a session keeps its place
//! meanwhile, not the text. The text is made in steps, each of which has the
//! header of one part at most: only the step a write ends in is made again.

use std::ops::Range;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_mime::{self as mime, Stretches};
use tabellarius_store::{AddressGroup, MessageText, PartContent, Partial, StoreError};
use tabellarius_types::limits::{
    IMAP_ADDRESSES_READ_BYTES, IMAP_DESCRIPTION_MAX_BYTES, IMAP_NESTED_ADDRESSES_MAX_BYTES,
    IMAP_PART_HEADER_MAX_BYTES, IMAP_PART_PARAMETERS_MAX, MIME_HEADER_BLOCK_MAX_BYTES,
};
use tabellarius_types::utc::Rfc5322;

use crate::outline::Part;
use crate::section::{Fields, Metered, Parts, Source, Unstopped, last_fields};

/// The stretch of a step that goes to the client now.
struct Window<'a> {
    /// What the client has of the step already.
    skip: u64,
    /// How long the step is so far.
    length: u64,
    out: &'a mut Vec<u8>,
    /// How long `out` may get.
    full: usize,
    /// How long the step may get, whatever is written of it now: what more
    /// there would be is left out.
    most: u64,
}

impl Window<'_> {
    fn is_past_its_end(&self) -> bool {
        self.length >= self.most
    }

    fn put(&mut self, text: &[u8]) {
        let before = usize::try_from(self.skip.saturating_sub(self.length)).unwrap_or(usize::MAX);
        self.length += text.len() as u64;
        let room = self.full - self.out.len();
        let text = text.get(before..).unwrap_or_default();
        self.out.extend_from_slice(&text[..text.len().min(room)]);
    }

    fn string(&mut self, text: &[u8]) {
        let mut written = Vec::new();
        write_string(&mut written, text);
        self.put(&written);
    }

    fn string_or_nil(&mut self, text: Option<&[u8]>) {
        match text {
            Some(text) => self.string(text),
            None => self.put(b"NIL"),
        }
    }

    fn number(&mut self, number: u64) {
        self.put(number.to_string().as_bytes());
    }
}

/// The longest text in quotes: a client may read them a line at a time.
const QUOTED_MAX_BYTES: usize = 1_000;

/// `text` as a string: in quotes when it is short and printable, as a literal
/// else. A NUL has no place in either and is left out.
pub(crate) fn write_string(output: &mut Vec<u8>, text: &[u8]) {
    let is_printable = |byte: &u8| matches!(byte, b' '..=b'~');
    if text.len() <= QUOTED_MAX_BYTES && text.iter().all(is_printable) {
        output.push(b'"');
        for byte in text {
            if matches!(byte, b'"' | b'\\') {
                output.push(b'\\');
            }
            output.push(*byte);
        }
        output.push(b'"');
        return;
    }
    let kept = || text.iter().copied().filter(|byte| *byte != b'\0');
    output.extend_from_slice(format!("{{{}}}\r\n", kept().count()).as_bytes());
    output.extend(kept());
}

/// The bytes of text one encoded word holds, so that it has 75 characters at
/// most (RFC 2047, section 2).
const ENCODED_WORD_TEXT_BYTES: usize = 45;

/// `text` as a header has it: what is not printable ASCII, or would be read as
/// an encoded word, is in encoded words.
fn in_header_form(text: &str) -> Vec<u8> {
    let is_plain = |byte: u8| matches!(byte, b' '..=b'~');
    if text.bytes().all(is_plain) && !text.contains("=?") {
        return text.as_bytes().to_vec();
    }
    let mut words = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (word, after) = rest.split_at(rest.floor_char_boundary(ENCODED_WORD_TEXT_BYTES));
        if !words.is_empty() {
            words.push(b' ');
        }
        words.extend_from_slice(format!("=?UTF-8?B?{}?=", STANDARD.encode(word)).as_bytes());
        rest = after;
    }
    words
}

/// The addresses of one field of an `ENVELOPE`.
#[derive(Clone, Copy, Default)]
enum List<'a> {
    #[default]
    None,
    /// As a row has them.
    Read(&'a [AddressGroup]),
    /// As they are written: they are read when their turn comes, so that one
    /// is in memory at once.
    Written {
        value: &'a [u8],
        /// Whether its end is missing.
        is_cut: bool,
    },
}

/// What an `ENVELOPE` is made of, in the form of a header.
#[derive(Default)]
struct Envelope<'a> {
    date: Option<Vec<u8>>,
    subject: Option<Vec<u8>>,
    from: List<'a>,
    sender: List<'a>,
    reply_to: List<'a>,
    to: List<'a>,
    cc: List<'a>,
    bcc: List<'a>,
    in_reply_to: Option<Vec<u8>>,
    message_id: Option<Vec<u8>>,
}

impl<'a> Envelope<'a> {
    /// That of a message, from its row.
    fn of(text: &'a MessageText) -> Self {
        let details = &text.details;
        let date = details.sent.and_then(|sent| {
            let offset = i64::from(sent.offset_minutes);
            // No clock is a day away.
            let offset = if offset.abs() < 24 * 60 { offset } else { 0 };
            let local = sent.unix_seconds.checked_add(offset * 60)?;
            let mut date = Rfc5322(local.checked_mul(1_000)?).to_string();
            date.truncate(date.len() - "+0000".len());
            let sign = if offset < 0 { '-' } else { '+' };
            let offset = offset.abs();
            date.push_str(&format!("{sign}{:02}{:02}", offset / 60, offset % 60));
            Some(date.into_bytes())
        });
        let identifiers = details.in_reply_to.iter().map(|id| format!("<{id}>"));
        let identifiers = identifiers.collect::<Vec<_>>().join(" ").into_bytes();
        Self {
            date,
            subject: Some(in_header_form(&details.subject)).filter(|subject| !subject.is_empty()),
            from: List::Read(&details.from),
            sender: List::Read(&details.sender),
            reply_to: List::Read(&details.reply_to),
            to: List::Read(&details.to),
            cc: List::Read(&details.cc),
            bcc: List::Read(&details.bcc),
            in_reply_to: Some(identifiers).filter(|identifiers| !identifiers.is_empty()),
            message_id: text
                .message_id
                .as_ref()
                .map(|id| format!("<{id}>").into_bytes()),
        }
    }

    /// That of the raw fields of a `header`, whose end is missing when it was
    /// `cut`, with `most` bytes of each list of addresses.
    fn of_header(header: &'a [u8], cut: bool, most: usize) -> Self {
        let mut envelope = Self::default();
        for (name, value) in mime::fields(header) {
            let line = || Some(mime::unfolded(value));
            let is_last = value.as_ptr_range().end == header.as_ptr_range().end;
            let list = List::Written {
                value: &value[..value.len().min(most)],
                is_cut: value.len() > most || cut && is_last,
            };
            match name.to_ascii_lowercase().as_slice() {
                b"date" => envelope.date = line(),
                b"subject" => envelope.subject = line(),
                b"from" => envelope.from = list,
                b"sender" => envelope.sender = list,
                b"reply-to" => envelope.reply_to = list,
                b"to" => envelope.to = list,
                b"cc" => envelope.cc = list,
                b"bcc" => envelope.bcc = list,
                b"in-reply-to" => envelope.in_reply_to = line(),
                b"message-id" => envelope.message_id = line(),
                _ => {}
            }
        }
        envelope
    }

    /// The places of the lists of addresses among [`Self::FIELDS`], from the
    /// first one to the last.
    const FROM: usize = 2;
    const SENDER: usize = 3;
    const REPLY_TO: usize = 4;
    const BCC: usize = 7;

    /// In the order they are told in.
    const FIELDS: [&'static [u8]; 10] = [
        b"date",
        b"subject",
        b"from",
        b"sender",
        b"reply-to",
        b"to",
        b"cc",
        b"bcc",
        b"in-reply-to",
        b"message-id",
    ];

    fn write(&self, window: &mut Window<'_>) {
        window.put(b"(");
        for place in 0..Self::FIELDS.len() {
            if place > 0 {
                window.put(b" ");
            }
            if !self.write_field(place, window) {
                window.put(b"NIL");
            }
        }
        window.put(b")");
    }

    /// Writes the field at `place` of [`Self::FIELDS`], or nothing when the
    /// message does not have it.
    fn write_field(&self, place: usize, window: &mut Window<'_>) -> bool {
        let (text, list, or) = match place {
            0 => (&self.date, List::None, List::None),
            1 => (&self.subject, List::None, List::None),
            Self::FROM => (&None, self.from, List::None),
            // A message without these is from whom it says it is.
            Self::SENDER => (&None, self.sender, self.from),
            Self::REPLY_TO => (&None, self.reply_to, self.from),
            5 => (&None, self.to, List::None),
            6 => (&None, self.cc, List::None),
            Self::BCC => (&None, self.bcc, List::None),
            8 => (&self.in_reply_to, List::None, List::None),
            _ => (&self.message_id, List::None, List::None),
        };
        if let Some(text) = text {
            window.string(text);
            return true;
        }
        write_addresses(window, list) || write_addresses(window, or)
    }
}

/// Whether the row of a message may lack something of its envelope that its
/// header has.
pub(crate) fn needs_header(text: &MessageText) -> bool {
    let details = &text.details;
    let is_cut = |partial: &Partial| {
        matches!(
            partial,
            Partial::Row | Partial::HeaderValues | Partial::HeaderFields
        )
    };
    // A row does not tell an empty subject from none, nor a date nobody can
    // read. Few messages have one of these.
    details.partial.iter().any(is_cut) || details.subject.is_empty() || details.sent.is_none()
}

/// Where the fields of an `ENVELOPE` are in the header of a message.
struct EnvelopeFields([Option<Range<u64>>; Envelope::FIELDS.len()]);

impl EnvelopeFields {
    fn find(parts: Parts<'_>, bytes: &mut Source<'_>) -> Result<Self, StoreError> {
        // Without a part in the row, the header ends where it says.
        let header = parts.get(0).map_or(0..u64::MAX, |part| part.header);
        last_fields(within_a_block(header), &Envelope::FIELDS, bytes).map(Self)
    }

    /// Writes the field at `place`, or nothing when the message does not have
    /// it.
    fn write(
        &self,
        place: usize,
        bytes: &mut Source<'_>,
        window: &mut Window<'_>,
    ) -> Result<bool, StoreError> {
        let Some(range) = self.0.get(place).cloned().flatten() else {
            return Ok(false);
        };
        if (Envelope::FROM..=Envelope::BCC).contains(&place) {
            return write_long_list(range, bytes, window);
        }
        let field = piece(&range, IMAP_PART_HEADER_MAX_BYTES, bytes)?;
        let envelope = Envelope::of_header(&field, false, 0);
        Ok(envelope.write_field(place, window))
    }
}

/// As much of the header in `range` as is read of one: `mime` reads no more.
fn within_a_block(range: Range<u64>) -> Range<u64> {
    let most = range
        .start
        .saturating_add(MIME_HEADER_BLOCK_MAX_BYTES as u64);
    range.start..range.end.min(most)
}

/// The first bytes in `range`, `most` at most.
fn piece(range: &Range<u64>, most: usize, bytes: &mut Source<'_>) -> Result<Vec<u8>, StoreError> {
    let length = usize::try_from(range.end.saturating_sub(range.start)).unwrap_or(usize::MAX);
    let length = length.min(most);
    let mut piece = Vec::with_capacity(length);
    while piece.len() < length {
        let stretch = bytes.at(range.start + piece.len() as u64)?;
        if stretch.is_empty() {
            break;
        }
        let room = length - piece.len();
        piece.extend_from_slice(&stretch[..stretch.len().min(room)]);
    }
    Ok(piece)
}

/// Writes the list of addresses of the field in `range`, a piece of it in
/// memory at a time, however long it is.
fn write_long_list(
    mut range: Range<u64>,
    bytes: &mut Source<'_>,
    window: &mut Window<'_>,
) -> Result<bool, StoreError> {
    let mut written = Addresses::new(window);
    let mut is_first = true;
    while range.start < range.end && !written.window.is_past_its_end() {
        let piece = piece(&range, IMAP_ADDRESSES_READ_BYTES, bytes)?;
        let start = if std::mem::take(&mut is_first) {
            // After the name of the field.
            let colon = piece.iter().position(|byte| *byte == b':');
            colon.map_or(piece.len(), |colon| colon + 1)
        } else {
            0
        };
        let is_cut = (piece.len() as u64) < range.end - range.start;
        let read = written.read(&piece[start..], is_cut);
        if !is_cut || read == 0 {
            // An address longer than a piece is none.
            break;
        }
        range.start += (start + read) as u64;
    }
    Ok(written.end())
}

/// Writes `list`, or nothing when there is nobody in it: an entry that is not
/// valid is not told.
fn write_addresses(window: &mut Window<'_>, list: List<'_>) -> bool {
    let mut written = Addresses::new(window);
    match list {
        List::None => {}
        List::Read(groups) => {
            for group in groups {
                if let Some(name) = &group.name {
                    written.open_group(name);
                }
                for member in &group.members {
                    written.add(member.name.as_deref(), member.address.as_deref());
                }
                written.end_group();
            }
        }
        List::Written { value, is_cut } => {
            written.read(value, is_cut);
        }
    }
    written.end()
}

/// A list of addresses that is being written.
struct Addresses<'a, 'b> {
    window: &'a mut Window<'b>,
    has_any: bool,
    is_in_group: bool,
}

impl<'a, 'b> Addresses<'a, 'b> {
    fn new(window: &'a mut Window<'b>) -> Self {
        Self {
            window,
            has_any: false,
            is_in_group: false,
        }
    }

    /// Writes those of a raw `value`, whose end is missing when `is_cut`, and
    /// says how far it read.
    fn read(&mut self, value: &[u8], is_cut: bool) -> usize {
        mime::address_entries(value, is_cut, |entry| match entry {
            mime::AddressEntry::Group(name) => self.open_group(&name),
            mime::AddressEntry::GroupEnd => self.end_group(),
            mime::AddressEntry::Mailbox(mailbox) => {
                self.add(mailbox.name.as_deref(), mailbox.address.as_deref());
            }
        })
    }

    /// Ends the list, and says whether anybody is in it.
    fn end(mut self) -> bool {
        self.end_group();
        if self.has_any {
            self.window.put(b")");
        }
        self.has_any
    }

    fn start(&mut self) {
        if !std::mem::replace(&mut self.has_any, true) {
            self.window.put(b"(");
        }
    }

    /// RFC 3501 (section 7.4.2): a group is between two addresses without a
    /// host, of which the first has its name.
    fn open_group(&mut self, name: &str) {
        self.end_group();
        if self.window.is_past_its_end() {
            return;
        }
        self.start();
        self.is_in_group = true;
        self.window.put(b"(NIL NIL ");
        self.window.string(&in_header_form(name));
        self.window.put(b" NIL)");
    }

    fn end_group(&mut self) {
        if std::mem::take(&mut self.is_in_group) {
            self.window.put(b"(NIL NIL NIL NIL)");
        }
    }

    /// Adds an address, or what stands for one that has no domain, such as the
    /// `root` of a local program.
    fn add(&mut self, name: Option<&str>, address: Option<&str>) {
        if self.window.is_past_its_end() {
            return;
        }
        let name = name.map(in_header_form);
        let (name, local, host) = match (name, address) {
            (None, None) => return,
            (Some(name), None) => (None, name, ""),
            (name, Some(address)) => {
                let (local, host) = address.rsplit_once('@').unwrap_or((address, ""));
                (name, local.as_bytes().to_vec(), host)
            }
        };
        self.start();
        self.window.put(b"(");
        self.window.string_or_nil(name.as_deref());
        self.window.put(b" NIL ");
        self.window.string(&local);
        self.window.put(b" ");
        // Never NIL, which would open or close a group.
        self.window.string(host.as_bytes());
        self.window.put(b")");
    }
}

/// What to say of a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Description {
    pub(crate) envelope: bool,
    pub(crate) body: bool,
    pub(crate) body_structure: bool,
    /// Whether the client knows that a `message/global` holds a message, as a
    /// `message/rfc822` does. For RFC 3501 it is a file (RFC 9755, section 6).
    pub(crate) opens_global: bool,
}

/// How far a client has a [`Description`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    step: Step,
    /// The bytes it has of that step.
    skip: u64,
    /// How long the steps of the item before that one are.
    before: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The field of the envelope at this place.
    Envelope(usize),
    /// What comes of a part before those inside it.
    Open(Form, usize),
    /// How many lines the part has, which are counted by one job after the
    /// other.
    Lines(Form, usize, Counted),
    /// What comes after them.
    Close(Form, usize),
}

/// The lines counted so far, and the bytes gone past for them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counted {
    lines: u64,
    bytes: u64,
}

/// The two items that tell the parts of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Body,
    /// With the extension data.
    BodyStructure,
}

impl Description {
    /// Where it starts, unless nothing is asked for.
    pub(crate) fn start(self) -> Option<Progress> {
        let step = if self.envelope {
            Some(Step::Envelope(0))
        } else {
            self.form_after(None)
        };
        step.map(|step| Progress {
            step,
            skip: 0,
            before: 0,
        })
    }

    /// The part at the top of the message the part `place` is told to hold.
    fn message_in(self, parts: Parts<'_>, place: usize) -> Option<usize> {
        let is_global = parts.get(place)?.media_subtype == "global";
        let inner = parts.message_in(place);
        inner.filter(|_| self.opens_global || !is_global)
    }

    fn form_after(self, form: Option<Form>) -> Option<Step> {
        let form = match form {
            None if self.body => Form::Body,
            None | Some(Form::Body) if self.body_structure => Form::BodyStructure,
            _ => return None,
        };
        Some(Step::Open(form, 0))
    }

    /// The step after `step`. Once the item `is_full`, what is open is closed:
    /// the parts that are left are not told.
    fn step_after(self, step: Step, parts: Parts<'_>, is_full: bool) -> Option<Step> {
        // The last step of a part inside another one.
        let leave = |form, outer: usize| {
            let part = parts.get(outer)?;
            Some(match part.content {
                PartContent::Multipart => Step::Close(form, outer),
                _ => Step::Lines(form, outer, Counted::default()),
            })
        };
        match step {
            Step::Envelope(place) if place + 1 < Envelope::FIELDS.len() => {
                Some(Step::Envelope(place + 1))
            }
            Step::Envelope(_) => self.form_after(None),
            Step::Open(form, place) => {
                let Some(part) = parts.get(place) else {
                    return self.form_after(Some(form));
                };
                let first = match part.content {
                    PartContent::Multipart => parts.inside(place).next(),
                    _ => self.message_in(parts, place),
                };
                Some(match first {
                    Some(first) => Step::Open(form, first),
                    None if is_text(&part) => Step::Lines(form, place, Counted::default()),
                    None => Step::Close(form, place),
                })
            }
            Step::Lines(form, place, _) => Some(Step::Close(form, place)),
            Step::Close(form, place) => match parts.around(place) {
                Some((_, Some(next))) if !is_full => Some(Step::Open(form, next)),
                Some((outer, _)) => leave(form, outer),
                None => self.form_after(Some(form)),
            },
        }
    }

    /// Writes the items from `progress` on, with a space before each, until
    /// `out` is `full` or the job read all it may. Gives how far that went, or
    /// nothing at the end. `text` is what the row says, unless it lacks some of
    /// the parts there are.
    pub(crate) fn write(
        self,
        mut progress: Progress,
        text: Option<&MessageText>,
        parts: Parts<'_>,
        bytes: &mut Metered<'_>,
        out: &mut Vec<u8>,
        full: usize,
    ) -> Result<Option<Progress>, StoreError> {
        let text = text.filter(|text| !needs_header(text));
        let mut fields = None;
        while out.len() < full {
            if let Step::Lines(_, place, counted) = &mut progress.step {
                let body = parts.get(*place).map_or(0..0, |part| part.body);
                if !counted.count(body, bytes)? {
                    break;
                }
            }
            let before = out.len();
            let mut window = Window {
                skip: progress.skip,
                length: 0,
                out: &mut *out,
                full,
                most: IMAP_DESCRIPTION_MAX_BYTES.saturating_sub(progress.before),
            };
            match progress.step {
                Step::Envelope(place) => {
                    window.put(if place == 0 { b" ENVELOPE (" } else { b" " });
                    let is_written = if let Some(text) = text {
                        Envelope::of(text).write_field(place, &mut window)
                    } else {
                        let bytes = &mut Unstopped(bytes);
                        let fields = match &mut fields {
                            Some(fields) => fields,
                            none => none.insert(EnvelopeFields::find(parts, bytes)?),
                        };
                        let or_from = matches!(place, Envelope::SENDER | Envelope::REPLY_TO);
                        fields.write(place, bytes, &mut window)?
                            || or_from && fields.write(Envelope::FROM, bytes, &mut window)?
                    };
                    if !is_written {
                        window.put(b"NIL");
                    }
                    if place + 1 == Envelope::FIELDS.len() {
                        window.put(b")");
                    }
                }
                Step::Open(form, place) => {
                    if place == 0 {
                        window.put(match form {
                            Form::Body => b" BODY ",
                            Form::BodyStructure => b" BODYSTRUCTURE ",
                        });
                    }
                    let inner = self.message_in(parts, place);
                    open(parts, place, inner, &mut Unstopped(bytes), &mut window)?;
                }
                Step::Lines(_, _, counted) => {
                    window.put(b" ");
                    window.number(counted.lines);
                }
                Step::Close(form, place) => {
                    close(parts, place, form, &mut Unstopped(bytes), &mut window)?;
                }
            }
            let length = window.length;
            progress.skip += (out.len() - before) as u64;
            if progress.skip < length {
                break;
            }
            let written = progress.before + length;
            let is_full = written >= IMAP_DESCRIPTION_MAX_BYTES;
            let Some(step) = self.step_after(progress.step, parts, is_full) else {
                return Ok(None);
            };
            // The first part is that of the next item.
            let is_next_item = matches!(step, Step::Open(_, 0));
            progress = Progress {
                step,
                skip: 0,
                before: if is_next_item { 0 } else { written },
            };
            if bytes.is_spent() {
                break;
            }
        }
        Ok(Some(progress))
    }
}

impl Counted {
    /// Counts on in `body`, and says whether it is over: the job may end
    /// before.
    fn count(&mut self, body: Range<u64>, bytes: &mut Metered<'_>) -> Result<bool, StoreError> {
        let length = body.end.saturating_sub(body.start);
        while self.bytes < length {
            if bytes.is_spent() {
                return Ok(false);
            }
            let mut bytes = Unstopped(bytes);
            let stretch = bytes.at(body.start + self.bytes)?;
            let left = usize::try_from(length - self.bytes).unwrap_or(usize::MAX);
            let stretch = &stretch[..stretch.len().min(left)];
            if stretch.is_empty() {
                // The message is shorter than its row says.
                self.bytes = length;
                break;
            }
            self.lines += stretch.iter().filter(|byte| **byte == b'\n').count() as u64;
            self.bytes += stretch.len() as u64;
        }
        Ok(true)
    }
}

/// What the header of a part says and its row does not hold.
#[derive(Default)]
struct PartHeader {
    parameters: Vec<(Vec<u8>, Vec<u8>)>,
    disposition: Vec<(Vec<u8>, Vec<u8>)>,
    description: Option<Vec<u8>>,
    languages: Vec<Vec<u8>>,
    location: Option<Vec<u8>>,
    md5: Option<Vec<u8>>,
    /// Without its angle brackets.
    id: Option<String>,
}

impl PartHeader {
    const FIELDS: [&'static [u8]; 7] = [
        b"content-type",
        b"content-disposition",
        b"content-description",
        b"content-language",
        b"content-location",
        b"content-md5",
        b"content-id",
    ];

    fn read(part: &Part<'_>, bytes: &mut Source<'_>) -> Result<Self, StoreError> {
        let header = header_fields(part.header.clone(), &Self::FIELDS, bytes)?;
        let mut read = Self::default();
        for (name, value) in mime::fields(&header) {
            let parameters = || mime::written_parameters(value, IMAP_PART_PARAMETERS_MAX);
            let line = || Some(mime::unfolded(value)).filter(|line| !line.is_empty());
            match name.to_ascii_lowercase().as_slice() {
                b"content-type" => read.parameters = parameters(),
                b"content-disposition" => read.disposition = parameters(),
                b"content-description" => read.description = line(),
                b"content-language" => {
                    let languages = value.split(|byte| *byte == b',').map(mime::unfolded);
                    let languages = languages.filter(|language| !language.is_empty());
                    read.languages = languages.take(IMAP_PART_PARAMETERS_MAX).collect();
                }
                b"content-location" => read.location = line(),
                b"content-md5" => read.md5 = line(),
                b"content-id" => read.id = mime::written_identifier(value),
                _ => {}
            }
        }
        Ok(read)
    }
}

/// An empty text, where a part has to be.
const NO_PART: &[u8] = b"(\"text\" \"plain\" NIL NIL NIL \"7bit\" 0 0)";

/// The type a part without another one inside is told with.
fn told_type<'a>(part: &Part<'a>) -> (&'a str, &'a str) {
    match (part.media_type, part.media_subtype) {
        // A message nobody can look into is a file: a client expects the
        // envelope of one.
        ("message", "rfc822" | "global") => ("application", "octet-stream"),
        // Nobody found its parts, and the grammar has no multipart without
        // one (RFC 3501, section 9).
        ("multipart", _) => ("text", "plain"),
        told => told,
    }
}

/// Whether a part without another one inside is told with its lines.
fn is_text(part: &Part<'_>) -> bool {
    part.content != PartContent::Multipart && told_type(part).0 == "text"
}

/// Writes the part `place` up to those inside it. `inner` is the part at the
/// top of the message it holds.
fn open(
    parts: Parts<'_>,
    place: usize,
    inner: Option<usize>,
    bytes: &mut Source<'_>,
    window: &mut Window<'_>,
) -> Result<(), StoreError> {
    let Some(part) = parts.get(place) else {
        // Nothing was read of the message.
        window.put(NO_PART);
        return Ok(());
    };
    window.put(b"(");
    if part.content == PartContent::Multipart {
        if parts.inside(place).next().is_none() {
            // One is needed, whatever the message lacks.
            window.put(NO_PART);
        }
        return Ok(());
    }
    let inner = inner.and_then(|top| parts.get(top));
    let (media_type, media_subtype) = match inner {
        Some(_) => (part.media_type, part.media_subtype),
        None => told_type(&part),
    };
    window.string(media_type.as_bytes());
    window.put(b" ");
    window.string(media_subtype.as_bytes());
    window.put(b" ");
    let header = PartHeader::read(&part, bytes)?;
    write_parameters(window, &header.parameters);
    window.put(b" ");
    let id = header.id.as_ref().map(|id| format!("<{id}>"));
    window.string_or_nil(id.as_deref().map(str::as_bytes));
    window.put(b" ");
    window.string_or_nil(header.description.as_deref());
    drop(header);
    window.put(b" ");
    window.string(part.encoding.as_bytes());
    window.put(b" ");
    window.number(part.body.end.saturating_sub(part.body.start));
    if let Some(inner) = inner {
        let fields = header_fields(inner.header.clone(), &Envelope::FIELDS, bytes)?;
        window.put(b" ");
        let is_cut = fields.len() == IMAP_PART_HEADER_MAX_BYTES;
        Envelope::of_header(&fields, is_cut, IMAP_NESTED_ADDRESSES_MAX_BYTES).write(window);
        window.put(b" ");
    }
    Ok(())
}

/// Writes what comes of the part `place` after those inside it.
fn close(
    parts: Parts<'_>,
    place: usize,
    form: Form,
    bytes: &mut Source<'_>,
    window: &mut Window<'_>,
) -> Result<(), StoreError> {
    let Some(part) = parts.get(place) else {
        return Ok(());
    };
    let is_multipart = part.content == PartContent::Multipart;
    if is_multipart {
        window.put(b" ");
        window.string(part.media_subtype.as_bytes());
    }
    if form == Form::BodyStructure {
        let header = PartHeader::read(&part, bytes)?;
        window.put(b" ");
        if is_multipart {
            write_parameters(window, &header.parameters);
        } else {
            window.string_or_nil(header.md5.as_deref());
        }
        window.put(b" ");
        match part.disposition {
            Some(disposition) => {
                window.put(b"(");
                window.string(disposition.as_bytes());
                window.put(b" ");
                write_parameters(window, &header.disposition);
                window.put(b")");
            }
            None => window.put(b"NIL"),
        }
        window.put(b" ");
        if header.languages.is_empty() {
            window.put(b"NIL");
        } else {
            for (place, language) in header.languages.iter().enumerate() {
                window.put(if place == 0 { b"(" } else { b" " });
                window.string(language);
            }
            window.put(b")");
        }
        window.put(b" ");
        window.string_or_nil(header.location.as_deref());
    }
    window.put(b")");
    Ok(())
}

fn write_parameters(window: &mut Window<'_>, parameters: &[(Vec<u8>, Vec<u8>)]) {
    if parameters.is_empty() {
        return window.put(b"NIL");
    }
    for (place, (name, value)) in parameters.iter().enumerate() {
        window.put(if place == 0 { b"(" } else { b" " });
        window.string(name);
        window.put(b" ");
        window.string(value);
    }
    window.put(b")");
}

/// The fields `names` of the header in `range`, as they are written, up to
/// [`IMAP_PART_HEADER_MAX_BYTES`].
fn header_fields(
    range: Range<u64>,
    names: &[&[u8]],
    bytes: &mut Source<'_>,
) -> Result<Vec<u8>, StoreError> {
    let mut found = Vec::new();
    let is_wanted = |name: &[u8]| names.iter().any(|named| named.eq_ignore_ascii_case(name));
    Fields::new(within_a_block(range)).read(
        is_wanted,
        bytes,
        IMAP_PART_HEADER_MAX_BYTES,
        &mut found,
    )?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use tabellarius_store::{MessagePart, PartSource};

    use super::*;
    use crate::outline::Outline;
    use crate::section::InMemory;

    /// The grammar has no multipart without a part, and a message whose parts
    /// were left out may have one.
    #[test]
    fn a_multipart_whose_parts_are_left_out_has_an_empty_text() {
        let part = MessagePart {
            parent: None,
            content: PartContent::Multipart,
            media_type: "multipart".to_owned(),
            media_subtype: "mixed".to_owned(),
            charset: None,
            encoding: "7bit".to_owned(),
            disposition: None,
            file_name: None,
            content_id: None,
            source: PartSource::Blob,
            header: 0..0,
            body: 0..0,
        };
        let outline = Outline::of(&[part], usize::MAX);
        let body = Description {
            envelope: false,
            body: true,
            body_structure: false,
            opens_global: false,
        };
        let (start, mut told) = (body.start().expect("an item"), Vec::new());
        let mut bytes = InMemory(b"");
        let bytes = &mut Metered::new(&mut bytes);
        let parts = Parts(&outline);
        let rest = body.write(start, None, parts, bytes, &mut told, 1_000);
        assert_eq!(rest.expect("in memory"), None);
        let expected = br#" BODY (("text" "plain" NIL NIL NIL "7bit" 0 0) "mixed")"#;
        assert_eq!(
            told.escape_ascii().to_string(),
            expected.escape_ascii().to_string()
        );
    }
}
