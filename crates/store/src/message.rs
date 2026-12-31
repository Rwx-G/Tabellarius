//! What the row of a message holds, so that a list of messages is shown
//! without opening their blobs (AD-7). The caller fills [`MessageFields`]
//! from its own reading of the message; [`MessageMetadata`] is what remains
//! of them within [`MESSAGE_METADATA_MAX_BYTES`], since a stranger chose
//! nearly all of it.

use std::fmt;
use std::ops::Range;

use postcard::ser_flavors::Size;
use serde::{Deserialize, Serialize};
use tabellarius_types::limits::{
    MESSAGE_ENVELOPE_MAX_BYTES, MESSAGE_METADATA_MAX_BYTES, MESSAGE_METADATA_TEXT_MAX_BYTES,
};

use crate::ops::{CodecError, decode_payload, encode_payload};

/// Stands for a text in the debug form of what holds it: somebody else
/// wrote it, to a User, and a debug form ends in a log one day.
struct Bytes(usize);

impl fmt::Debug for Bytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} bytes", self.0)
    }
}

/// [`Bytes`] of a text.
fn bytes(text: impl AsRef<str>) -> Bytes {
    Bytes(text.as_ref().len())
}

/// What a message says about itself. The debug form has sizes and counts,
/// here and in what this holds.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MessageFields {
    /// `Message-ID`, without its angle brackets. The replies to the message
    /// name it.
    pub message_id: Option<String>,
    /// The subject without what a reply adds to it, in the form two messages
    /// of one thread share.
    pub base_subject: String,
    /// The rest.
    pub details: MessageDetails,
}

impl fmt::Debug for MessageFields {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            message_id,
            base_subject,
            details,
        } = self;
        formatter
            .debug_struct("MessageFields")
            .field("message_id", &message_id.as_ref().map(bytes))
            .field("base_subject", &bytes(base_subject))
            .field("details", details)
            .finish()
    }
}

/// What a message says about itself, beside what the choice of its thread
/// reads. It serves lists of messages: what it lacks, such as `References`,
/// the number of lines of a part or another header, comes from `mime` over
/// the blob.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MessageDetails {
    /// `Subject`, decoded.
    pub subject: String,
    /// `Date`.
    pub sent: Option<SentDate>,
    /// `From`.
    pub from: Vec<AddressGroup>,
    /// `Sender`.
    pub sender: Vec<AddressGroup>,
    /// `Reply-To`.
    pub reply_to: Vec<AddressGroup>,
    /// The identifiers of `In-Reply-To`.
    pub in_reply_to: Vec<String>,
    /// `To`.
    pub to: Vec<AddressGroup>,
    /// `Cc`.
    pub cc: Vec<AddressGroup>,
    /// `Bcc`.
    pub bcc: Vec<AddressGroup>,
    /// The start of the text.
    pub preview: String,
    /// Whether the message has a file to offer.
    pub has_attachment: bool,
    /// The parts, each after the one that holds it.
    pub parts: Vec<MessagePart>,
    /// Why something the message holds is not here, in the order of
    /// [`Partial`]. Empty when nothing is missing.
    pub partial: Vec<Partial>,
}

impl fmt::Debug for MessageDetails {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            subject,
            sent,
            from,
            sender,
            reply_to,
            in_reply_to,
            to,
            cc,
            bcc,
            preview,
            has_attachment,
            parts,
            partial,
        } = self;
        formatter
            .debug_struct("MessageDetails")
            .field("subject", &bytes(subject))
            .field("sent", sent)
            .field("from", from)
            .field("sender", sender)
            .field("reply_to", reply_to)
            .field("in_reply_to", &in_reply_to.len())
            .field("to", to)
            .field("cc", cc)
            .field("bcc", bcc)
            .field("preview", &bytes(preview))
            .field("has_attachment", has_attachment)
            .field("parts", parts)
            .field("partial", partial)
            .finish()
    }
}

/// The date the sender of a message wrote, true or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentDate {
    /// Seconds since the Unix epoch.
    pub unix_seconds: i64,
    /// How far east of UTC the sender's clock was, in minutes.
    pub offset_minutes: i32,
}

/// Correspondents in a row in an address header: the members of a named
/// group, or those outside any group.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AddressGroup {
    /// The name of the group. `None` outside any group.
    pub name: Option<String>,
    /// The correspondents, in order.
    pub members: Vec<Correspondent>,
}

impl fmt::Debug for AddressGroup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { name, members } = self;
        formatter
            .debug_struct("AddressGroup")
            .field("name", &name.as_ref().map(bytes))
            .field("members", &members.len())
            .finish()
    }
}

/// One entry of an address header. Both fields are `None` for one that is
/// not valid, which keeps its place.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Correspondent {
    /// The name shown for it.
    pub name: Option<String>,
    /// The address, as written.
    pub address: Option<String>,
}

impl fmt::Debug for Correspondent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { name, address } = self;
        formatter
            .debug_struct("Correspondent")
            .field("name", &name.as_ref().map(bytes))
            .field("address", &address.as_ref().map(bytes))
            .finish()
    }
}

/// One part of a message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePart {
    /// The place of the part that holds this one. `None` for the part at the
    /// top.
    pub parent: Option<u32>,
    /// What it holds.
    pub content: PartContent,
    /// The type, in lower case.
    pub media_type: String,
    /// The subtype, in lower case.
    pub media_subtype: String,
    /// The charset of a text, as written.
    pub charset: Option<String>,
    /// The `Content-Transfer-Encoding`: one of RFC 2045 in lower case, or
    /// another one as written.
    pub encoding: String,
    /// The `Content-Disposition`: `inline`, `attachment`, or another one as
    /// written.
    pub disposition: Option<String>,
    /// The name of the file, chosen by the sender and never a path.
    pub file_name: Option<String>,
    /// `Content-ID`, without its angle brackets.
    pub content_id: Option<String>,
    /// The bytes the two ranges count in.
    pub source: PartSource,
    /// Its header, with the empty line that ends it.
    pub header: Range<u64>,
    /// Its body, as transferred.
    pub body: Range<u64>,
}

impl fmt::Debug for MessagePart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            parent,
            content,
            media_type,
            media_subtype,
            charset,
            encoding,
            disposition,
            file_name,
            content_id,
            source,
            header,
            body,
        } = self;
        formatter
            .debug_struct("MessagePart")
            .field("parent", parent)
            .field("content", content)
            .field("media_type", &bytes(media_type))
            .field("media_subtype", &bytes(media_subtype))
            .field("charset", &charset.as_ref().map(bytes))
            .field("encoding", &bytes(encoding))
            .field("disposition", &disposition.as_ref().map(bytes))
            .field("file_name", &file_name.as_ref().map(bytes))
            .field("content_id", &content_id.as_ref().map(bytes))
            .field("source", source)
            .field("header", header)
            .field("body", body)
            .finish()
    }
}

/// What a part holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartContent {
    /// A body of its own.
    Leaf,
    /// Other parts.
    Multipart,
    /// A message.
    Message,
}

/// Where the bytes of a part are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartSource {
    /// In the blob of the message.
    Blob,
    /// In the decoded body of the part at this place.
    DecodedBody(u32),
}

/// Why the metadata of a message do not say all it holds. Its blob always
/// does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Partial {
    /// The message is longer than what is read of one.
    Size,
    /// It has more header fields than are read.
    HeaderFields,
    /// Its parts are deeper one inside the other than are read.
    Depth,
    /// It has more parts than are read.
    Parts,
    /// Its encoded messages are deeper one inside the other than are opened.
    EncodedNesting,
    /// It decodes to more bytes than are decoded.
    DecodedBytes,
    /// A value, or an item of a list, is longer or further than is read.
    HeaderValues,
    /// What was read does not fit in the row
    /// ([`MESSAGE_METADATA_MAX_BYTES`]).
    Row,
}

/// The fields of a message as its row and its op hold them: at most
/// [`MESSAGE_METADATA_MAX_BYTES`] once encoded, and saying so
/// ([`Partial::Row`]) when something was left out for that.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageMetadata(MessageFields);

impl MessageMetadata {
    /// What fits of `fields`. Texts are cut to
    /// [`MESSAGE_METADATA_TEXT_MAX_BYTES`], a file name before its
    /// extension; a longer `Message-ID` is left out. Addresses and the
    /// identifiers of `In-Reply-To` are kept whole and in order while they
    /// fit in [`MESSAGE_ENVELOPE_MAX_BYTES`], the senders first. The first
    /// parts take what is left.
    ///
    /// ```
    /// use tabellarius_store::{MessageFields, MessageMetadata, Partial};
    ///
    /// let mut fields = MessageFields::default();
    /// fields.details.subject = "Lunch".to_owned();
    /// let whole = MessageMetadata::fit(fields.clone());
    /// assert_eq!(whole.fields(), &fields);
    ///
    /// fields.details.subject = "x".repeat(1 << 20);
    /// let cut = MessageMetadata::fit(fields);
    /// assert_eq!(cut.fields().details.partial, [Partial::Row]);
    /// ```
    pub fn fit(mut fields: MessageFields) -> Self {
        let mut cut = false;
        // Another one could be cut to the same.
        if fields.message_id.as_deref().is_some_and(is_too_long) {
            fields.message_id = None;
            cut = true;
        }
        cut_text(&mut fields.base_subject, &mut cut);
        let details = &mut fields.details;
        cut_text(&mut details.subject, &mut cut);
        cut_text(&mut details.preview, &mut cut);

        let mut room = MESSAGE_ENVELOPE_MAX_BYTES;
        for list in [
            &mut details.from,
            &mut details.sender,
            &mut details.reply_to,
        ] {
            keep_groups(list, &mut room, &mut cut);
        }
        keep_while_it_fits(&mut details.in_reply_to, &mut room, &mut cut);
        for list in [&mut details.to, &mut details.cc, &mut details.bcc] {
            keep_groups(list, &mut room, &mut cut);
        }

        let mut parts = std::mem::take(&mut details.parts);
        for part in &mut parts {
            cut_part(part, &mut cut);
        }
        let mut room = MESSAGE_METADATA_MAX_BYTES
            .saturating_sub(encoded_len(&fields))
            .saturating_sub(LENGTH_MAX_BYTES + encoded_len(&Partial::Row));
        keep_while_it_fits(&mut parts, &mut room, &mut cut);

        let details = &mut fields.details;
        details.parts = parts;
        if cut {
            details.partial.push(Partial::Row);
        }
        Self(fields)
    }

    /// The fields.
    pub fn fields(&self) -> &MessageFields {
        &self.0
    }
}

/// What the length of a list of [`MESSAGE_METADATA_MAX_BYTES`] items takes
/// at most: `postcard` writes seven bits of it in each byte.
const LENGTH_MAX_BYTES: usize = 3;

const _: () = assert!(MESSAGE_METADATA_MAX_BYTES < 1 << (7 * LENGTH_MAX_BYTES));

/// The bytes `value` takes in a payload.
fn encoded_len(value: &impl Serialize) -> usize {
    // Only a type that `postcard` cannot hold fails, and none here is one:
    // it would then count as too long.
    postcard::serialize_with_flavor(value, Size::default()).unwrap_or(usize::MAX)
}

/// Where to cut `text` so that at most `most` bytes are left.
fn cut_at(text: &str, most: usize) -> usize {
    text.floor_char_boundary(most.min(text.len()))
}

fn is_too_long(text: &str) -> bool {
    text.len() > MESSAGE_METADATA_TEXT_MAX_BYTES
}

fn cut_text(text: &mut String, cut: &mut bool) {
    if is_too_long(text) {
        text.truncate(cut_at(text, MESSAGE_METADATA_TEXT_MAX_BYTES));
        *cut = true;
    }
}

/// The longest extension a cut file name keeps, with its dot: longer than
/// any that says what a file is.
const EXTENSION_MAX_BYTES: usize = 32;

/// Cuts the name of a file before its extension, which says what it is.
fn cut_file_name(name: &mut String, cut: &mut bool) {
    if !is_too_long(name) {
        return;
    }
    let extension = name
        .rfind('.')
        .map(|dot| name[dot..].to_owned())
        .filter(|extension| extension.len() <= EXTENSION_MAX_BYTES)
        .unwrap_or_default();
    let most = MESSAGE_METADATA_TEXT_MAX_BYTES - extension.len();
    name.truncate(cut_at(name, most));
    name.push_str(&extension);
    *cut = true;
}

fn cut_part(part: &mut MessagePart, cut: &mut bool) {
    let texts = [
        Some(&mut part.media_type),
        Some(&mut part.media_subtype),
        part.charset.as_mut(),
        Some(&mut part.encoding),
        part.disposition.as_mut(),
    ];
    for text in texts.into_iter().flatten() {
        cut_text(text, cut);
    }
    if let Some(name) = &mut part.file_name {
        cut_file_name(name, cut);
    }
}

/// Keeps the first items of `list` that fit in `room` together, and takes
/// what they need from it.
fn keep_while_it_fits<T: Serialize>(list: &mut Vec<T>, room: &mut usize, cut: &mut bool) {
    let mut kept = 0;
    for item in list.iter() {
        let Some(left) = room.checked_sub(encoded_len(item)) else {
            break;
        };
        *room = left;
        kept += 1;
    }
    if kept < list.len() {
        list.truncate(kept);
        *cut = true;
    }
}

/// [`keep_while_it_fits`] for the correspondents of `groups`. The group that
/// the room ends in keeps its name and its first members, if any fits.
fn keep_groups(groups: &mut Vec<AddressGroup>, room: &mut usize, cut: &mut bool) {
    let mut kept = 0;
    for group in groups.iter_mut() {
        if let Some(name) = &mut group.name {
            cut_text(name, cut);
        }
        for member in &mut group.members {
            if let Some(name) = &mut member.name {
                cut_text(name, cut);
            }
        }
        let own = encoded_len(&group.name) + LENGTH_MAX_BYTES;
        let Some(left) = room.checked_sub(own) else {
            break;
        };
        *room = left;
        let members = group.members.len();
        keep_while_it_fits(&mut group.members, room, cut);
        let whole = group.members.len() == members;
        if whole || !group.members.is_empty() {
            kept += 1;
        }
        if !whole {
            break;
        }
    }
    if kept < groups.len() {
        groups.truncate(kept);
        *cut = true;
    }
}

/// The form of [`MessageDetails`] in a row, told by its first byte: a later
/// one is another variant, and the rows written before stay readable.
#[derive(Serialize, Deserialize)]
enum StoredDetails<T> {
    V1(T),
}

impl MessageDetails {
    /// What [`MessageDetails::from_stored`] reads.
    pub fn to_stored(&self) -> Result<Vec<u8>, CodecError> {
        encode_payload(&StoredDetails::V1(self))
    }

    /// What the column `details` of `messages` holds, for a query that reads
    /// it on its own connection.
    pub fn from_stored(bytes: &[u8]) -> Result<Self, CodecError> {
        decode_payload(bytes).map(|StoredDetails::V1(details)| details)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tabellarius_types::limits::MESSAGE_DETAILS_GROWTH_MAX;

    use super::*;

    pub(crate) fn correspondent(name: &str, address: &str) -> AddressGroup {
        AddressGroup {
            name: None,
            members: vec![Correspondent {
                name: Some(name.to_owned()),
                address: Some(address.to_owned()),
            }],
        }
    }

    fn part(text: &str) -> MessagePart {
        MessagePart {
            parent: Some(0),
            content: PartContent::Leaf,
            media_type: text.to_owned(),
            media_subtype: text.to_owned(),
            charset: Some(text.to_owned()),
            encoding: text.to_owned(),
            disposition: Some(text.to_owned()),
            file_name: Some(text.to_owned()),
            content_id: Some(text.to_owned()),
            source: PartSource::DecodedBody(7),
            header: u64::MAX - 1..u64::MAX,
            body: 0..u64::MAX,
        }
    }

    /// Lists of `count` items whose texts have `length` bytes, in every
    /// field that holds a list.
    fn filled(count: usize, length: usize) -> MessageFields {
        // Two bytes a character, so that a cut may fall inside one.
        filled_with(count, "\u{e9}".repeat(length / 2), "i".repeat(length))
    }

    fn filled_with(count: usize, text: String, identifier: String) -> MessageFields {
        let group = AddressGroup {
            name: Some(text.clone()),
            members: vec![
                Correspondent {
                    name: Some(text.clone()),
                    address: Some(identifier.clone()),
                };
                count
            ],
        };
        let groups = || vec![group.clone(); count.min(3)];
        MessageFields {
            message_id: Some(identifier.clone()),
            base_subject: text.clone(),
            details: MessageDetails {
                subject: text.clone(),
                sent: Some(SentDate {
                    unix_seconds: i64::MIN,
                    offset_minutes: i32::MIN,
                }),
                from: groups(),
                sender: groups(),
                reply_to: groups(),
                in_reply_to: vec![identifier; count],
                to: groups(),
                cc: groups(),
                bcc: groups(),
                preview: text.clone(),
                has_attachment: true,
                parts: vec![part(&text); count],
                partial: vec![
                    Partial::Size,
                    Partial::HeaderFields,
                    Partial::Depth,
                    Partial::Parts,
                    Partial::EncodedNesting,
                    Partial::DecodedBytes,
                    Partial::HeaderValues,
                ],
            },
        }
    }

    #[test]
    fn metadata_stay_within_their_limit_and_say_what_they_lost() {
        let lengths = [0, 1, 30, 200, 900, 1_024, 1_026, 5_000, 100_000];
        // Each field is filled: more than this would take gigabytes.
        const FIELD_MAX_BYTES: usize = 1_100_000;
        for length in lengths {
            let counts = [0, 1, 3, 40, 1_000].into_iter();
            for count in counts.filter(|count| count * length <= FIELD_MAX_BYTES) {
                let fields = filled(count, length);
                let metadata = MessageMetadata::fit(fields.clone());
                let encoded = encode_payload(&metadata).expect("encoded");
                let case = format!("{count} items of {length} bytes: {}", encoded.len());
                assert_eq!(encoded.len(), encoded_len(&metadata));
                assert!(encoded.len() <= MESSAGE_METADATA_MAX_BYTES, "{case}");
                let said = metadata.fields().details.partial.contains(&Partial::Row);
                assert_eq!(said, *metadata.fields() != fields, "{case}");
                assert_eq!(
                    decode_payload::<MessageMetadata>(&encoded).expect("decoded"),
                    metadata
                );
            }
        }
    }

    /// What a message says of itself in memory, with what the allocator adds.
    fn memory_of(details: &MessageDetails) -> usize {
        let allocated = |bytes: usize| match bytes {
            0 => 0,
            // The smallest piece of glibc, then steps of 16 bytes.
            bytes => (bytes + 8).next_multiple_of(16).max(32),
        };
        fn of_list<T>(list: &Vec<T>) -> usize {
            list.capacity() * size_of::<T>()
        }
        let string = |text: &String| allocated(text.capacity());
        let maybe = |text: &Option<String>| text.as_ref().map_or(0, string);
        let lists = [
            &details.from,
            &details.sender,
            &details.reply_to,
            &details.to,
            &details.cc,
            &details.bcc,
        ];
        let of_groups = |groups: &Vec<AddressGroup>| {
            let of_group = |group: &AddressGroup| {
                let of_member =
                    |member: &Correspondent| maybe(&member.name) + maybe(&member.address);
                maybe(&group.name)
                    + allocated(of_list(&group.members))
                    + group.members.iter().map(of_member).sum::<usize>()
            };
            allocated(of_list(groups)) + groups.iter().map(of_group).sum::<usize>()
        };
        let of_part = |part: &MessagePart| {
            string(&part.media_type)
                + string(&part.media_subtype)
                + maybe(&part.charset)
                + string(&part.encoding)
                + maybe(&part.disposition)
                + maybe(&part.file_name)
                + maybe(&part.content_id)
        };
        size_of::<MessageDetails>()
            + string(&details.subject)
            + string(&details.preview)
            + allocated(of_list(&details.in_reply_to))
            + details.in_reply_to.iter().map(string).sum::<usize>()
            + lists.into_iter().map(of_groups).sum::<usize>()
            + allocated(of_list(&details.parts))
            + details.parts.iter().map(of_part).sum::<usize>()
            + allocated(of_list(&details.partial))
    }

    /// The rows whose fields are the shortest take the most for their size.
    #[test]
    fn a_row_takes_no_more_memory_than_is_counted_for_it() {
        let member = |text: Option<&str>| Correspondent {
            name: text.map(str::to_owned),
            address: None,
        };
        let group = |members| AddressGroup {
            name: None,
            members,
        };
        let mut worst = 0;
        for count in [0, 1, 50, 1_000, 3_000] {
            for text in ["", "a", "ab", "a longer text than the others of this test"] {
                let one = Some(text);
                let mut of_parts = filled(0, 0).details;
                of_parts.parts = vec![part(text); count];
                let mut of_ids = filled(0, 0).details;
                of_ids.in_reply_to = vec![text.to_owned(); count];
                let mut of_members = filled(0, 0).details;
                of_members.to = vec![group(vec![member(one); count])];
                let mut of_nobody = filled(0, 0).details;
                of_nobody.to = vec![group(vec![member(None); count])];
                let mut of_groups = filled(0, 0).details;
                of_groups.to = vec![group(vec![member(one)]); count];
                let mut of_empty_groups = filled(0, 0).details;
                of_empty_groups.to = vec![group(Vec::new()); count];
                for details in [
                    of_parts,
                    of_ids,
                    of_members,
                    of_nobody,
                    of_groups,
                    of_empty_groups,
                    filled(count.min(40), text.len()).details,
                ] {
                    let fields = MessageFields {
                        message_id: None,
                        base_subject: String::new(),
                        details,
                    };
                    let metadata = MessageMetadata::fit(fields);
                    let stored = metadata.fields().details.to_stored().expect("encoded");
                    let read = MessageDetails::from_stored(&stored).expect("decoded");
                    let memory = memory_of(&read) - size_of::<MessageDetails>();
                    let growth = memory.div_ceil(stored.len());
                    assert!(
                        growth <= MESSAGE_DETAILS_GROWTH_MAX,
                        "{count} times {text:?}: {memory} for {}",
                        stored.len()
                    );
                    worst = worst.max(growth);
                }
            }
        }
        // The count is no larger than it has to be.
        assert!(worst > MESSAGE_DETAILS_GROWTH_MAX / 2, "{worst}");
    }

    #[test]
    fn a_debug_form_tells_nothing_a_message_says() {
        const TOLD: &str = "whisper";
        let fields = filled_with(2, TOLD.to_owned(), TOLD.to_owned());
        let details = &fields.details;
        let forms = [
            format!("{fields:?}"),
            format!("{:?}", details.from[0].members[0]),
            format!("{:?}", MessageMetadata::fit(fields.clone())),
        ];
        for form in forms {
            assert!(!form.contains(TOLD), "{form}");
            assert!(form.contains(&format!("{} bytes", TOLD.len())), "{form}");
        }
    }

    #[test]
    fn a_long_list_of_recipients_leaves_the_senders_and_the_parts() {
        let mut fields = filled(1, 20);
        fields.details.to = vec![correspondent("A name", "user01@example.org"); 1_000];
        let kept = MessageMetadata::fit(fields.clone());
        let details = &kept.fields().details;
        assert_eq!(details.from, fields.details.from);
        assert_eq!(details.in_reply_to, fields.details.in_reply_to);
        assert_eq!(details.parts, fields.details.parts);
        assert!(!details.to.is_empty() && details.to.len() < 1_000);
        assert_eq!(details.to, fields.details.to[..details.to.len()]);
    }

    /// A part names the one that holds it by its place, so only the last
    /// ones may go.
    #[test]
    fn the_parts_that_are_kept_are_the_first_ones() {
        let mut fields = filled(0, 0);
        fields.details.parts = (0..1_000).map(|place| part(&place.to_string())).collect();
        let kept = MessageMetadata::fit(fields.clone());
        let kept = &kept.fields().details.parts;
        assert!(kept.len() > 100, "{}", kept.len());
        assert_eq!(kept[..], fields.details.parts[..kept.len()]);
    }

    #[test]
    fn a_long_file_name_keeps_its_extension() {
        for (name, ends_with) in [
            (format!("{}.exe", "\u{e9}".repeat(1_000)), ".exe"),
            (format!("a.{}", "x".repeat(2_000)), "xx"),
            ("x".repeat(2_000), "xx"),
        ] {
            let mut cut = false;
            let mut kept = name.clone();
            cut_file_name(&mut kept, &mut cut);
            assert!(cut);
            assert!(kept.len() <= MESSAGE_METADATA_TEXT_MAX_BYTES);
            assert!(kept.len() + 4 > MESSAGE_METADATA_TEXT_MAX_BYTES, "{kept}");
            assert!(kept.ends_with(ends_with), "{kept}");
        }
    }

    /// Rows are read back by later versions: these bytes never change.
    #[test]
    fn the_stored_form_is_the_one_of_the_rows_written_before() {
        let details = MessageDetails {
            subject: "Lunch".to_owned(),
            sent: Some(SentDate {
                unix_seconds: 1,
                offset_minutes: -60,
            }),
            from: vec![correspondent("A", "a@example.org")],
            in_reply_to: vec!["1@example.org".to_owned()],
            preview: "At noon".to_owned(),
            has_attachment: true,
            parts: vec![part("x")],
            partial: vec![Partial::Row],
            ..MessageDetails::default()
        };
        let stored = details.to_stored().expect("encoded");
        assert_eq!(MessageDetails::from_stored(&stored).expect("read"), details);
        let hex: String = stored.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, STORED_V1);
    }

    const STORED_V1: &str = "00054c756e6368010277010001010141010d61406578616d706c652e6f72670000010d31406578616d706c652e6f7267000000074174206e6f6f6e01010100000178017801017801780101780101780101780107feffffffffffffffff01ffffffffffffffffff0100ffffffffffffffffff010107";
}
