//! What the row of a message holds, from what `mime` read of it.

use std::ops::Range;

use tabellarius_mime as mime;
use tabellarius_store::{
    AddressGroup, Correspondent, MessageDetails, MessageFields, MessageMetadata, MessagePart,
    PartContent, PartSource, Partial, SentDate,
};

/// The identifiers of the messages `message` answers, the likeliest first:
/// those of `References` from the last one, which is the message replied to,
/// to the first one, then those of `In-Reply-To`. The row does not hold
/// `References`, which are taken from `message`.
pub(crate) fn take_answers(message: &mut mime::Message) -> Vec<String> {
    let mut answers = std::mem::take(&mut message.references);
    answers.reverse();
    answers.extend(message.in_reply_to.iter().rev().cloned());
    answers
}

pub(crate) fn metadata(message: mime::Message) -> MessageMetadata {
    MessageMetadata::fit(fields(message))
}

/// All that was read of `message`, what would not fit in a row included.
pub(crate) fn fields(message: mime::Message) -> MessageFields {
    MessageFields {
        message_id: message.message_id,
        base_subject: message.base_subject,
        details: MessageDetails {
            subject: message.subject,
            sent: message.date.map(|date| SentDate {
                unix_seconds: date.timestamp,
                offset_minutes: date.offset_minutes,
            }),
            from: groups(message.from),
            sender: groups(message.sender),
            reply_to: groups(message.reply_to),
            in_reply_to: message.in_reply_to,
            to: groups(message.to),
            cc: groups(message.cc),
            bcc: groups(message.bcc),
            preview: message.preview,
            has_attachment: message.has_attachment,
            parts: message.parts.into_iter().map(part).collect(),
            partial: message.stopped_by.into_iter().map(partial).collect(),
        },
    }
}

fn groups(groups: Vec<mime::AddressGroup>) -> Vec<AddressGroup> {
    let correspondent = |mailbox: mime::Mailbox| Correspondent {
        name: mailbox.name,
        address: mailbox.address,
    };
    groups
        .into_iter()
        .map(|group| AddressGroup {
            name: group.name,
            members: group.mailboxes.into_iter().map(correspondent).collect(),
        })
        .collect()
}

/// A place among the parts, of which so few are read that it always fits.
fn place(index: usize) -> u32 {
    const { assert!(tabellarius_types::limits::MIME_PARTS_MAX <= u32::MAX as usize) };
    index as u32
}

fn range(range: Range<usize>) -> Range<u64> {
    range.start as u64..range.end as u64
}

fn part(part: mime::Part) -> MessagePart {
    MessagePart {
        parent: part.parent.map(place),
        content: match part.content {
            mime::Content::Leaf => PartContent::Leaf,
            mime::Content::Multipart => PartContent::Multipart,
            mime::Content::Message => PartContent::Message,
        },
        media_type: part.media_type,
        media_subtype: part.media_subtype,
        charset: part.charset,
        encoding: match part.encoding {
            mime::TransferEncoding::SevenBit => "7bit".to_owned(),
            mime::TransferEncoding::EightBit => "8bit".to_owned(),
            mime::TransferEncoding::Binary => "binary".to_owned(),
            mime::TransferEncoding::QuotedPrintable => "quoted-printable".to_owned(),
            mime::TransferEncoding::Base64 => "base64".to_owned(),
            mime::TransferEncoding::Other(name) => name,
        },
        disposition: part.disposition.map(|disposition| match disposition {
            mime::Disposition::Inline => "inline".to_owned(),
            mime::Disposition::Attachment => "attachment".to_owned(),
            mime::Disposition::Other(name) => name,
        }),
        file_name: part.file_name.map(|name| name.as_text().to_owned()),
        content_id: part.content_id,
        source: match part.source {
            mime::Source::Message => PartSource::Blob,
            mime::Source::DecodedBody(part) => PartSource::DecodedBody(place(part)),
        },
        header: range(part.header),
        body: range(part.body),
    }
}

fn partial(limit: mime::Limit) -> Partial {
    match limit {
        mime::Limit::Size => Partial::Size,
        mime::Limit::HeaderFields => Partial::HeaderFields,
        mime::Limit::Depth => Partial::Depth,
        mime::Limit::Parts => Partial::Parts,
        mime::Limit::EncodedNesting => Partial::EncodedNesting,
        mime::Limit::DecodedBytes => Partial::DecodedBytes,
        mime::Limit::HeaderValues => Partial::HeaderValues,
    }
}
