//! The layer that looks at the pictures of a message. It finds no signal and
//! gives no points: it tells the layers after it the hash of each picture, or
//! why there is none, and whether the message may have others, as [`Facts`].
//!
//! The server reads the first bytes of a picture alone ([`PictureHeader`]). A
//! child of the [`Sandbox`] decodes it.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_mime::{
    Bodies, Content, Decoding, Message, Part, PictureHeader, Source, TransferEncoding,
    is_other_picture, show_first_frame,
};
use tabellarius_sandbox::{Answer, ImageHash, Patience, Sandbox, Unknown};
use tabellarius_types::limits::{
    IMAGE_FILE_MAX_BYTES, IMAGE_FILES_MAX_BYTES, IMAGE_HEADER_MAX_BYTES, IMAGE_PIXELS_MAX,
    IMAGE_PIXELS_PER_BYTE_MAX, IMAGE_SIDE_MAX, IMAGE_SIDE_MIN, IMAGES_PER_MESSAGE_MAX,
    IMAGES_TRIED_PER_MESSAGE_MAX, SANDBOX_CHILD_ANON_BYTES, SANDBOX_LARGE_WAIT_MAX,
    SANDBOX_OWN_BYTES, SPAM_PICTURE_HASH_MAX_BYTES, SPAM_PICTURE_HASHES_MAX, is_large_delivery,
};

use crate::compute::{Borrowed, Budget, Compute, Stopped, now};
use crate::facts::{Facts, NotLookedAt, PictureWithoutHash};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;

/// What a child takes beyond the memory that is its own.
const CHILD_BYTES: usize = (SANDBOX_CHILD_ANON_BYTES - SANDBOX_OWN_BYTES) as usize;

/// What of its time the layer keeps to tell what it has: the answers come at the
/// end of theirs at the latest.
const TIME_TO_ANSWER: Duration = Duration::from_millis(250);

/// The bytes that are decoded between two looks at the time.
const PIECE_BYTES: usize = 64 * 1024;

/// How much of a file is read first for its sides, and then twice as much each
/// time.
const FIRST_LOOK_BYTES: usize = 4 * 1024;

const _: () = assert!(ImageHash::KEPT_BYTES <= SPAM_PICTURE_HASH_MAX_BYTES);
const _: () = assert!(IMAGES_PER_MESSAGE_MAX <= SPAM_PICTURE_HASHES_MAX);

/// Tells the perceptual hashes of the pictures of a message.
///
/// The largest pictures are looked at, as many as there may be, the largest
/// first, by what they say and what their files are long enough for. It has its time from the first round on, and goes there: a picture that
/// takes long is then told as such, and not cut with the whole evaluation.
pub struct Pictures {
    sandbox: Arc<Sandbox>,
}

/// A picture in a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Picture {
    /// Its place among the parts.
    part: usize,
    /// By what it says of itself, the most there may be for one that does not
    /// say it, and never more than its file is long enough for.
    pixels: u64,
    /// The memory its file takes at most.
    bytes: usize,
    /// What it takes of [`IMAGE_FILES_MAX_BYTES`].
    counted_bytes: usize,
}

/// What the first bytes of a part say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    /// A picture a child has to look at.
    Worth(Picture),
    /// One that is known well enough.
    Known(Answer),
    /// Something that may have a picture in it.
    Closed(NotLookedAt),
}

impl Pictures {
    /// The layer that has the pictures looked at by `sandbox`.
    pub fn new(sandbox: Arc<Sandbox>) -> Self {
        Self { sandbox }
    }

    /// Counts the pictures no child looked at, and has them among the `facts`.
    fn known(&self, facts: Facts, answers: impl IntoIterator<Item = Answer>) -> Facts {
        answers.into_iter().fold(facts, |facts, answer| {
            self.sandbox.count(answer);
            match answer {
                // Nothing else is said of one from its first bytes.
                Answer::Plain => facts.pictures_without_hash(PictureWithoutHash::Small, 1),
                answer => told(facts, answer),
            }
        })
    }
}

/// `facts` with the `answer` of a child.
fn told(facts: Facts, answer: Answer) -> Facts {
    let kind = match answer {
        Answer::Hash(hash) => return facts.picture_hash(&hash.to_kept()),
        Answer::Plain => PictureWithoutHash::Plain,
        Answer::Faint => PictureWithoutHash::Faint,
        Answer::Unknown(cause) => cause.into(),
    };
    facts.pictures_without_hash(kind, 1)
}

/// The parts that may be a picture. The type of a part is not to be believed: a
/// file may be shown by its name, and one without a type is a text.
fn candidates(message: &Message) -> impl Iterator<Item = (usize, &Part)> {
    let parts = message.parts.iter().enumerate();
    parts.filter(|(_, part)| part.content == Content::Leaf)
}

fn says_it_is_a_picture(part: &Part) -> bool {
    part.media_type == "image"
}

fn says_it_is_a_text(part: &Part) -> bool {
    part.media_type == "text"
}

/// Whether what starts with `start` may be a text: one could start with the
/// letters of a picture.
pub(crate) fn reads_as_text(start: &[u8]) -> bool {
    let mut start = start.iter().take(FIRST_LOOK_BYTES);
    start.all(|byte| !byte.is_ascii_control() || b"\t\n\x0b\x0c\r\x1b".contains(byte))
}

/// What a file that is no picture may have in it.
fn closed(part: &Part, start: &[u8]) -> Option<NotLookedAt> {
    /// Those a message starts with.
    const FIELDS: [&str; 11] = [
        "content-type",
        "date",
        "delivered-to",
        "from",
        "message-id",
        "mime-version",
        "received",
        "return-path",
        "subject",
        "to",
        "x-mozilla-status",
    ];
    const TNEF: &[u8] = &[0x78, 0x9f, 0x3e, 0x22];
    if matches!(part.encoding, TransferEncoding::Other(_)) {
        return Some(NotLookedAt::Encoded);
    }
    if start.starts_with(TNEF) {
        return Some(NotLookedAt::Winmail);
    }
    let name = part.file_name.as_ref().map(|name| name.as_text());
    let is_eml = name.is_some_and(|name| name.to_ascii_lowercase().ends_with(".eml"));
    let field = start.split(|byte| *byte == b':').next()?;
    let is_field = || {
        let same = |known: &&str| field.eq_ignore_ascii_case(known.as_bytes());
        FIELDS.iter().any(same)
    };
    // A text may well quote a header.
    ((!says_it_is_a_text(part) || is_eml) && field.len() < start.len() && is_field())
        .then_some(NotLookedAt::MessageAsFile)
}

/// Finds the first line of a file in uuencode in a text that comes in pieces.
#[derive(Default)]
struct Uuencode {
    /// The start of the line, as much of it as tells.
    line: Vec<u8>,
}

impl Uuencode {
    /// `begin`, the rights of the file, and a name of one letter at least.
    const BYTES: usize = 11;

    /// Whether such a line is known once `piece` follows.
    fn is_in(&mut self, piece: &[u8]) -> bool {
        let mut lines = piece.split(|byte| *byte == b'\n');
        let mut line = lines.next();
        while let Some(more) = line {
            let room = Self::BYTES - self.line.len();
            self.line.extend(more.iter().take(room));
            if Self::begins_a_file(&self.line) {
                return true;
            }
            line = lines.next();
            if line.is_some() {
                self.line.clear();
            }
        }
        false
    }

    fn begins_a_file(line: &[u8]) -> bool {
        let rights = line
            .strip_prefix(b"begin ")
            .and_then(|rest| rest.split_first_chunk());
        rights.is_some_and(|(rights, name): (&[u8; 3], _)| {
            rights.iter().all(|digit| (b'0'..=b'7').contains(digit))
                && matches!(name, [b' ', letter] if !letter.is_ascii_whitespace())
        })
    }
}

/// The memory the encoded messages take that `message` holds, once they are
/// decoded to read their parts.
pub(crate) fn opened_bytes(message: &Message) -> usize {
    let holders = message.parts.iter().filter_map(|part| match part.source {
        Source::Message => None,
        Source::DecodedBody(holder) => Some(holder),
    });
    let holders: BTreeSet<usize> = holders.collect();
    let holders = holders
        .into_iter()
        .filter_map(|part| message.parts.get(part));
    holders.map(decoded_bytes).sum()
}

/// Goes on with `decoding`, the body of the part at `index`, until `file` has
/// `most` bytes or there are no more. Says whether the part could be read: one in
/// a message that decodes to more than it may cannot.
fn decode(
    bodies: &mut Bodies<'_>,
    index: usize,
    most: usize,
    file: &mut Vec<u8>,
    decoding: &mut Decoding,
    budget: &Budget,
) -> Result<bool, Stopped> {
    let opened = bodies.open_while(index, &mut || budget.step().is_ok());
    opened.ok_or(Stopped)?;
    while file.len() < most {
        budget.step()?;
        let Ok(mut body) = bodies.raw(index) else {
            return Ok(false);
        };
        let piece = (most - file.len()).min(PIECE_BYTES);
        let Ok(added) = decoding.decode(&mut body, piece, file);
        if added == 0 {
            break;
        }
    }
    Ok(true)
}

/// What the body of `part` takes at most once it is decoded.
fn decoded_bytes(part: &Part) -> usize {
    match part.encoding {
        TransferEncoding::Base64 => 3 * part.body.len().div_ceil(4),
        _ => part.body.len(),
    }
}

/// The same, without the ends of lines as long as base64 may have them (RFC
/// 2045, section 6.8): 57 bytes in 78. Files that fit are not left out for them,
/// and those without lines pass for a little less than they are.
fn counted_bytes(part: &Part) -> usize {
    match part.encoding {
        TransferEncoding::Base64 => part.body.len() / 78 * 57,
        _ => part.body.len(),
    }
}

fn decoding_of(part: &Part) -> Decoding {
    Decoding::of(&part.encoding, 0..part.body.len() as u64)
}

/// What the first bytes of `part` say, in `start`, whose place is used again;
/// nothing when it is no picture and has none.
fn look(
    bodies: &mut Bodies<'_>,
    (index, part): (usize, &Part),
    start: &mut Vec<u8>,
    budget: &Budget,
) -> Result<Option<Look>, Stopped> {
    let known = |cause| Some(Look::Known(Answer::Unknown(cause)));
    start.clear();
    let mut decoding = decoding_of(part);
    let mut most = FIRST_LOOK_BYTES;
    let header = loop {
        if !decode(bodies, index, most, start, &mut decoding, budget)? {
            return Ok(Some(Look::Closed(NotLookedAt::Limits)));
        }
        let header = PictureHeader::read(start);
        let may_say_more = header.is_some_and(|header| header.size.is_none());
        if !may_say_more || start.len() < most || most >= IMAGE_HEADER_MAX_BYTES {
            break header;
        }
        most *= 2;
    };
    let is_text = says_it_is_a_text(part) && reads_as_text(start);
    let Some(header) = header.filter(|_| !is_text) else {
        if is_other_picture(start) {
            return Ok(known(Unknown::NotRead));
        }
        if let Some(cause) = closed(part, start) {
            return Ok(Some(Look::Closed(cause)));
        }
        if says_it_is_a_picture(part) {
            return Ok(known(Unknown::Undecodable));
        }
        let is_shown_as_it_is = is_text && part.media_subtype != "html";
        let has_a_file = is_shown_as_it_is && has_uuencode(bodies, (index, part), start, budget)?;
        return Ok(has_a_file.then_some(Look::Closed(NotLookedAt::Encoded)));
    };
    if let Some((width, height)) = header.size {
        if width.min(height) < IMAGE_SIDE_MIN {
            return Ok(Some(Look::Known(Answer::Plain)));
        }
        let is_large = header
            .pixels()
            .is_some_and(|pixels| pixels > IMAGE_PIXELS_MAX);
        if width.max(height) > IMAGE_SIDE_MAX || is_large {
            return Ok(known(Unknown::TooLarge));
        }
    }
    let said = header.pixels().unwrap_or(IMAGE_PIXELS_MAX);
    let plausible = decoded_bytes(part) as u64 * IMAGE_PIXELS_PER_BYTE_MAX;
    Ok(Some(Look::Worth(Picture {
        part: index,
        pixels: said.min(plausible),
        // One more byte tells a file that is too long.
        bytes: decoded_bytes(part).min(IMAGE_FILE_MAX_BYTES + 1),
        counted_bytes: counted_bytes(part).min(IMAGE_FILE_MAX_BYTES),
    })))
}

/// Whether the text of `part` has a file in uuencode, which some readers show.
/// `piece` is only a place to use again.
fn has_uuencode(
    bodies: &mut Bodies<'_>,
    (index, part): (usize, &Part),
    piece: &mut Vec<u8>,
    budget: &Budget,
) -> Result<bool, Stopped> {
    let mut decoding = decoding_of(part);
    let mut uuencode = Uuencode::default();
    loop {
        piece.clear();
        decode(bodies, index, PIECE_BYTES, piece, &mut decoding, budget)?;
        if uuencode.is_in(piece) {
            return Ok(true);
        }
        if piece.len() < PIECE_BYTES {
            return Ok(false);
        }
    }
}

/// What the first bytes of each part of `mail` say, in their order.
fn look_at_each(mail: &Mail, budget: &Budget) -> Result<Vec<Look>, Stopped> {
    let mut bodies = Bodies::new(mail.message(), mail.bytes());
    let mut start = Vec::with_capacity(IMAGE_HEADER_MAX_BYTES);
    let mut looks = Vec::new();
    for part in candidates(mail.message()) {
        looks.extend(look(&mut bodies, part, &mut start, budget)?);
    }
    Ok(looks)
}

/// The files of `pictures`, each up to the bytes counted for it, and whether one
/// is an animation.
fn files(
    mail: &Mail,
    pictures: &[Picture],
    budget: &Budget,
) -> Result<(Vec<Vec<u8>>, bool), Stopped> {
    let mut bodies = Bodies::new(mail.message(), mail.bytes());
    let mut files = Vec::with_capacity(pictures.len());
    let mut has_an_animation = false;
    for picture in pictures {
        let mut file = Vec::with_capacity(picture.bytes);
        if let Some(part) = mail.message().parts.get(picture.part) {
            let (index, most) = (picture.part, picture.bytes);
            let mut decoding = decoding_of(part);
            decode(&mut bodies, index, most, &mut file, &mut decoding, budget)?;
        }
        let header = PictureHeader::read(&file);
        has_an_animation |= header.is_some_and(|header| header.is_animated == Some(true));
        show_first_frame(&mut file);
        files.push(file);
    }
    Ok((files, has_an_animation))
}

impl ServerLayer for Pictures {
    const NAME: &'static str = "pictures";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let facts = if mail.message().is_whole() {
            Facts::new()
        } else {
            Facts::new().not_looked_at(NotLookedAt::Limits)
        };
        if candidates(mail.message()).next().is_none() {
            return Ok(ServerReport::new().tell(facts));
        }
        let opened = opened_bytes(mail.message()) + IMAGE_HEADER_MAX_BYTES;
        let Some(opened) = compute.borrow(opened) else {
            let pictures =
                candidates(mail.message()).filter(|(_, part)| says_it_is_a_picture(part));
            let answers = pictures.map(|_| Answer::Unknown(Unknown::NoMemory));
            let facts = facts.not_looked_at(NotLookedAt::NoMemory);
            return Ok(ServerReport::new().tell(self.known(facts, answers)));
        };
        let opened = Arc::new(opened);
        let (of_work, work) = (Arc::clone(&opened), Arc::clone(mail));
        let looks = compute.run(move |budget| {
            let _opened = &of_work;
            look_at_each(&work, budget)
        });
        let (mut facts, mut worth, mut known) = (facts, Vec::new(), Vec::new());
        for look in looks.await? {
            match look {
                Look::Worth(picture) => worth.push(picture),
                Look::Known(answer) => known.push(answer),
                Look::Closed(cause) => facts = facts.not_looked_at(cause),
            }
        }
        // The largest is what a message shows, and small ones hide it at no cost.
        worth.sort_by_key(|picture: &Picture| std::cmp::Reverse(picture.pixels));
        let mut lent: Vec<Borrowed> = Vec::new();
        let mut chosen = Vec::new();
        let mut left = IMAGE_FILES_MAX_BYTES;
        for picture in worth {
            let is_past = picture.counted_bytes > left;
            let cause = if chosen.len() == IMAGES_TRIED_PER_MESSAGE_MAX || is_past {
                Unknown::TooMany
            } else if let Some(memory) = compute.borrow(picture.bytes) {
                left -= picture.counted_bytes;
                lent.push(memory);
                chosen.push(picture);
                continue;
            } else {
                Unknown::NoMemory
            };
            known.push(Answer::Unknown(cause));
        }
        let facts = self.known(facts, known);
        if chosen.is_empty() {
            return Ok(ServerReport::new().tell(facts));
        }
        let lent = Arc::new(lent);
        let (of_work, work) = (Arc::clone(&lent), Arc::clone(mail));
        let pictures = compute.run(move |budget| {
            let _held = (&opened, &of_work);
            files(&work, &chosen, budget)
        });
        let (pictures, has_an_animation) = pictures.await?;
        let facts = if has_an_animation {
            facts.not_looked_at(NotLookedAt::LaterFrames)
        } else {
            facts
        };
        let lender = compute.clone();
        let lend = move || lender.borrow(CHILD_BYTES).map(|child| (child, lent));
        let within = compute.until().saturating_duration_since(now());
        let within = within.saturating_sub(TIME_TO_ANSWER);
        let mut patience = Patience::from(within);
        if is_large_delivery(mail.bytes().len()) {
            patience.for_a_place = SANDBOX_LARGE_WAIT_MAX;
        }
        let answers = self.sandbox.hashes(pictures, patience, lend).await;
        Ok(ServerReport::new().tell(answers.into_iter().fold(facts, told)))
    }
}

#[cfg(test)]
mod tests {
    use crate::mail::Envelope;

    use super::*;

    fn mail(bytes: &[u8]) -> Mail {
        let message = Arc::new(tabellarius_mime::read(bytes));
        Mail::new(bytes.to_vec(), message, Arc::new(Envelope::default()))
    }

    /// What is long to read stops with the time of the layer.
    #[test]
    fn nothing_is_read_once_the_time_is_over() {
        let mail = mail(b"Content-Type: image/gif\r\n\r\nGIF89a\x40\0\x40\0\0\0\0;");
        let (goes_on, is_over) = (Budget::that_is(false), Budget::that_is(true));
        let looks = look_at_each(&mail, &goes_on).expect("time enough");
        let [Look::Worth(picture)] = looks[..] else {
            panic!("{looks:?}");
        };
        assert!(files(&mail, &[picture], &goes_on).is_ok());
        assert_eq!(look_at_each(&mail, &is_over), Err(Stopped));
        assert_eq!(files(&mail, &[picture], &is_over), Err(Stopped));
    }

    /// The parts of a message in another are in bytes that may not be there.
    #[test]
    fn a_part_that_cannot_be_read_is_told() {
        let whole = b"Content-Type: image/gif\r\n\r\nGIF89a\x40\0\x40\0\0\0\0;";
        let of_whole = Arc::new(tabellarius_mime::read(whole));
        let cut = Mail::new(whole[..30].to_vec(), of_whole, Arc::default());
        let looks = look_at_each(&cut, &Budget::that_is(false));
        assert_eq!(looks, Ok(vec![Look::Closed(NotLookedAt::Limits)]));
    }

    #[test]
    fn a_file_in_uuencode_is_found_however_its_text_is_cut() {
        let is_in = |text: &str, piece: usize| {
            let mut uuencode = Uuencode::default();
            let mut pieces = text.as_bytes().chunks(piece);
            pieces.any(|piece| uuencode.is_in(piece))
        };
        for piece in 1..30 {
            for text in [
                "begin 644 a.png\n",
                "Hello,\r\n\r\nbegin 644 a.png\r\nM...",
                "\n\nbegin 777 a",
            ] {
                assert!(is_in(text, piece), "{text:?}: {piece}");
            }
            for text in [
                "",
                "They begin 644 a.png\n",
                "begin 649 a.png\n",
                "begin 644  a.png\n",
                "begin 644\na.png",
                "begin the day\nbegin 64",
            ] {
                assert!(!is_in(text, piece), "{text:?}: {piece}");
            }
        }
    }
}
