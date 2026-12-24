//! Gives what a client asks of a message in memory, in the jobs and the writes
//! a session makes of it: for whoever holds the parts of those answers to the
//! message.

use tabellarius_store::{MessageText, StoreError};
use tabellarius_types::limits::{IMAP_READ_CHUNK_BYTES, IMAP_READ_CHUNKS_MAX};

use crate::fetch::{BodyForm, BodyItem};
use crate::outline::Outline;
use crate::section::{Found, Halted, InMemory, Metered, Parts, find};
use crate::structure::Description;

/// `ENVELOPE`, `BODY` and `BODYSTRUCTURE` of `message`, which says `text` of
/// itself, made `write_bytes` at a time.
pub fn description(
    text: &MessageText,
    message: &[u8],
    write_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    let mut written = Vec::new();
    describe(text, message, write_bytes, |write| {
        written.extend_from_slice(write);
    })?;
    Ok(written)
}

/// The same, given to `take` as it is made, and kept nowhere.
pub fn describe(
    text: &MessageText,
    message: &[u8],
    write_bytes: usize,
    mut take: impl FnMut(&[u8]),
) -> Result<(), StoreError> {
    let all = Description {
        envelope: true,
        body: true,
        body_structure: true,
        opens_global: true,
    };
    let outline = Outline::of(&text.details.parts, usize::MAX);
    let mut rest = all.start();
    while let Some(progress) = rest {
        let mut write = Vec::new();
        let mut bytes = InMemory(message);
        let bytes = &mut Metered::new(&mut bytes);
        let full = write_bytes.max(1);
        rest = all.write(
            progress,
            Some(text),
            Parts(&outline),
            bytes,
            &mut write,
            full,
        )?;
        take(&write);
    }
    Ok(())
}

/// What a section of a message is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionBytes {
    /// The message has no such part.
    Nothing,
    /// The part is in an encoding nobody knows.
    UnknownEncoding,
    /// How many bytes it has.
    Size(u64),
    /// Its bytes.
    Bytes(Vec<u8>),
}

/// `item` of `message`, which says `text` of itself, read `write_bytes` at a
/// time, by jobs that read a few times that.
pub fn section(
    item: &BodyItem,
    text: &MessageText,
    message: &[u8],
    write_bytes: usize,
) -> Result<SectionBytes, StoreError> {
    let outline = Outline::of(&text.details.parts, usize::MAX);
    let mut measure = match find(item, Parts(&outline), message.len() as u64) {
        Found::Nothing => return Ok(SectionBytes::Nothing),
        Found::UnknownEncoding => return Ok(SectionBytes::UnknownEncoding),
        Found::There(measure) => measure,
    };
    let write_bytes = write_bytes.max(1);
    // The name of a field is read in one job, however small the pieces are.
    const JOB_BYTES_MIN: u64 = 4_096;
    let chunk = (write_bytes as u64).min(IMAP_READ_CHUNK_BYTES);
    let chunks = JOB_BYTES_MIN.div_ceil(chunk) as u32 + IMAP_READ_CHUNKS_MAX;
    let mut found = loop {
        let mut bytes = InMemory(message);
        match measure.go_on(item, &mut Metered::by_chunks(&mut bytes, chunk, chunks)) {
            Ok(found) => break found,
            Err(Halted::Spent) => {}
            Err(Halted::Failed(error)) => return Err(error),
        }
    };
    if item.form == BodyForm::BinarySize {
        return Ok(SectionBytes::Size(found.left));
    }
    let mut given = Vec::new();
    while found.left > 0 {
        let mut bytes = InMemory(message);
        let bytes = &mut Metered::by_chunks(&mut bytes, chunk, chunks);
        let before = given.len();
        match found.give(item, bytes, write_bytes, &mut given) {
            Ok(()) if given.len() == before => break,
            Ok(()) | Err(Halted::Spent) => {}
            Err(Halted::Failed(error)) => return Err(error),
        }
    }
    Ok(SectionBytes::Bytes(given))
}
