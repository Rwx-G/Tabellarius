//! What the texts of a message say and where they lead, read once for all the
//! layers: see [`Mail::content`](crate::Mail::content).
//!
//! [`Content`] tells facts and gives no points: [`MessageContent`] is the layer
//! that does. Of the texts of the message itself it
//! reads those that are no attachment, never those of a message it holds, which
//! a reader opens on its own. The files are not read here: a layer that wants
//! them reads them by pieces, each what it needs.

mod headers;
mod layer;
mod links;
mod names;
mod reading;
mod redirects;
mod sight;
mod signs;
mod weigh;

pub(crate) use links::has_address;

use std::fmt;
use std::sync::Arc;

use tabellarius_mime::{Message, text_parts};
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_TEXT_SOURCE_MAX_BYTES, SPAM_TEXT_SOURCE_MIN_BYTES,
    spam_text_memory_bytes,
};

use crate::compute::{Borrowed, Compute, Stopped};
use crate::findings::Cause;
use crate::mail::Mail;

pub use layer::MessageContent;
pub use links::{Address, Link, Picture, PictureFile, Place, Target};
pub use names::is_mail_of_anybody;
pub use redirects::Unwrapped;
pub(crate) use tabellarius_types::registered::registered;

/// What the texts of a message say and where they lead.
#[derive(Default)]
pub struct Content {
    /// The start of the text most readers see, without what is hidden or shows
    /// nothing: one space for each run of white space, one line for each line of
    /// the page. At most
    /// [`SPAM_SHOWN_TEXT_MAX_BYTES`](tabellarius_types::limits::SPAM_SHOWN_TEXT_MAX_BYTES).
    pub text: String,
    /// Whether that text goes on.
    pub is_text_cut: bool,
    /// The characters of all of that text that show something.
    pub characters: usize,
    /// Those of them that surely show: see [`Hidden::doubtful`].
    pub surely_shown: usize,
    /// The text of the pages that is hidden.
    pub hidden: Hidden,
    /// The letters and digits of the words that only the texts most readers do
    /// not see have: such as the plain text beside a page. Addresses are not
    /// counted.
    pub unsaid: usize,
    /// Whether a page is among the texts that were read.
    pub has_page: bool,
    /// The links, those most seen first: each target with the same text once.
    pub links: Vec<Link>,
    /// How many of them there was no room for.
    pub links_left_out: usize,
    /// The pictures of the pages, the largest first.
    pub pictures: Vec<Picture>,
    /// How many of them there was no room for.
    pub pictures_left_out: usize,
    /// What was not read.
    pub unread: Unread,
    /// Counted for all of this.
    held: Option<Borrowed>,
}

/// The letters and digits of the words of a page that are hidden and that no
/// text its reader sees has: a page with a version for phones says all twice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hidden {
    /// Those at the start of the page that surely do not show: before any text
    /// that shows, or after one short line such as "View in your browser". A
    /// newsletter has there what a list of messages shows after the subject.
    pub at_the_start: usize,
    /// Those there that may show, by a rule or a style that is not worked out.
    pub maybe_at_the_start: usize,
    /// Those that surely do not show in a message that is answered or forwarded:
    /// whoever quotes a newsletter quotes the start of it as well.
    pub quoted: usize,
    /// Those there that may show.
    pub maybe_quoted: usize,
    /// Those in an element that tells a program what the message is about, such as
    /// the time and the place of an invitation.
    pub for_programs: usize,
    /// Those that surely do not show on a screen in light colours.
    pub surely: usize,
    /// Those that a rule may show, by the width of the window or something else.
    pub maybe: usize,
    /// Those that show, and are in [`Content::text`], unless a style that is not
    /// worked out hides them.
    pub doubtful: usize,
}

/// What of the texts of a message was not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unread {
    /// They go past a limit: whoever wrote the message chose their size.
    pub past_a_limit: bool,
    /// A part of a style sheet is among what goes past it, so that nobody knows which
    /// texts show: all that seem to are [doubtful](Hidden::doubtful).
    pub is_sheet_cut: bool,
    /// Most of what was read is the files of pictures, which a page may hold: they
    /// leave little room for the text.
    pub is_of_pictures: bool,
    /// The server had no memory for more.
    pub for_want_of_memory: bool,
    /// None of them was read.
    pub(crate) is_nothing_read: bool,
}

/// Shows nothing of what the message says.
impl fmt::Debug for Content {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Content")
            .field("characters", &self.characters)
            .field("hidden", &self.hidden)
            .field("unsaid", &self.unsaid)
            .field("links", &(self.links.len() + self.links_left_out))
            .field("pictures", &(self.pictures.len() + self.pictures_left_out))
            .field("unread", &self.unread)
            .finish_non_exhaustive()
    }
}

impl Content {
    /// What the texts of `message` say, which [`tabellarius_mime::read`] gave for
    /// `bytes`. For who has the memory
    /// ([`spam_text_memory_bytes`]) and the time: a layer asks
    /// [`Mail::content`](crate::Mail::content).
    ///
    /// ```
    /// use tabellarius_spam::content::Content;
    ///
    /// let mail = b"Content-Type: text/html\n\n<p>See <a href=//example.com>this</a>\
    ///     <p style=display:none>nobody sees it";
    /// let content = Content::of(&tabellarius_mime::read(mail), mail);
    /// assert_eq!(content.text, "See this");
    /// assert_eq!(content.links[0].text, "this");
    /// // As short, and at the start, it is what an inbox shows below a subject.
    /// assert_eq!(content.hidden.at_the_start, 12);
    /// ```
    pub fn of(message: &Message, bytes: &[u8]) -> Self {
        // Nothing stops it.
        Self::of_while(message, bytes, &mut || true).unwrap_or_default()
    }

    /// The same, or `None` once `go_on` answers that nobody waits for it. No stretch
    /// of the work is long without that question.
    pub fn of_while(
        message: &Message,
        bytes: &[u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Option<Self> {
        reading::read(message, bytes, SPAM_TEXT_SOURCE_MAX_BYTES, go_on)
    }

    /// The memory it takes, its own size included.
    pub fn memory(&self) -> usize {
        size_of::<Self>()
            + self.text.capacity()
            + self.links.iter().map(Link::memory).sum::<usize>()
            + self.pictures.iter().map(Picture::memory).sum::<usize>()
    }
}

/// How many of `source` bytes of texts are tried, in this order, until there is
/// the memory for them: the start of a page is better than none of it.
fn extents(source: usize) -> impl Iterator<Item = usize> {
    std::iter::successors(Some(source), |source| Some(source / 2))
        .take_while(move |&tried| tried == source || tried >= SPAM_TEXT_SOURCE_MIN_BYTES)
}

/// Reads the texts of `mail`, as much of them as `compute` lends the memory for.
/// It never waits for memory: the message holds some itself.
pub(crate) async fn read(mail: &Arc<Mail>, compute: &Compute) -> Result<Content, Cause> {
    let message = mail.message();
    let parts = text_parts(message);
    let source = parts.iter().map(|text| message.parts[text.part].body.len());
    let source = source.sum::<usize>().min(SPAM_TEXT_SOURCE_MAX_BYTES);
    if source == 0 {
        return Ok(Content::default());
    }
    if mail.are_texts_given_up() {
        // Not even a turn is waited for.
        return Err(Cause::Late);
    }
    let (work, lender) = (Arc::clone(mail), compute.clone());
    let content = compute.run(move |budget| {
        if work.are_texts_given_up() {
            return Err(Stopped);
        }
        // Borrowed here, on the thread: a message that waits for its turn holds
        // nothing, and few are read at once.
        let borrowed = extents(source).find_map(|extent| {
            let kept = lender.borrow(SPAM_CONTENT_MAX_BYTES)?;
            let beside = spam_text_memory_bytes(extent) - SPAM_CONTENT_MAX_BYTES;
            Some((extent, kept, lender.borrow(beside)?))
        });
        let Some((extent, kept, beside)) = borrowed else {
            return Ok(Content {
                unread: Unread {
                    for_want_of_memory: true,
                    is_nothing_read: true,
                    ..Unread::default()
                },
                ..Content::default()
            });
        };
        let mut go_on = || budget.step().is_ok();
        let content = reading::read(work.message(), work.bytes(), extent, &mut go_on);
        let Some(mut content) = content else {
            if budget.is_last() {
                work.give_texts_up();
            }
            return Err(Stopped);
        };
        drop(beside);
        // Most messages keep far less than they may.
        content.held = Some(lender.borrow(content.memory()).unwrap_or(kept));
        Ok(content)
    });
    content.await
}

#[cfg(test)]
pub(crate) mod joined_tests;
#[cfg(test)]
mod tests;
