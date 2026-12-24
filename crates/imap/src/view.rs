//! What a session shows its client of the Mailbox it selected: which message
//! each sequence number stands for, and how far its changes were told.

use std::num::NonZeroU32;
use std::sync::Arc;

use tabellarius_search::FoundMessage;
use tabellarius_store::{ChangePosition, MessageFlags, OpenedMailbox};
use tabellarius_types::id::MailboxId;
use tabellarius_types::limits::IMAP_KEYWORDS_LISTED_MAX_BYTES;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::marks::Marks;
use crate::number_set::Numbers;
use crate::response::is_system;

/// The room of the UIDs a session holds, or of the result it saved, among those
/// of its account and among all.
#[derive(Debug)]
pub(crate) struct ViewRoom([OwnedSemaphorePermit; 2]);

/// What `$` stands for (RFC 5182), with its room.
#[derive(Debug, Default)]
pub(crate) struct Saved {
    marks: Arc<Marks>,
    /// None as long as nothing was saved.
    _room: Option<ViewRoom>,
}

impl Saved {
    pub(crate) fn new(marks: Marks, room: ViewRoom) -> Self {
        Self {
            marks: Arc::new(marks),
            _room: Some(room),
        }
    }

    pub(crate) fn marks(&self) -> &Arc<Marks> {
        &self.marks
    }
}

impl ViewRoom {
    /// Room for so many `messages`, or bytes of a result, unless `shares` have
    /// it no more. Nobody waits for some: a session may keep its own for hours.
    pub(crate) fn reserve(shares: &[Arc<Semaphore>; 2], messages: usize) -> Option<Self> {
        let messages = u32::try_from(messages).ok()?;
        let of = |share: &Arc<Semaphore>| Arc::clone(share).try_acquire_many_owned(messages).ok();
        let [first, second] = shares;
        Some(Self([of(first)?, of(second)?]))
    }

    fn grow(&mut self, messages: usize) -> bool {
        let shares = self.0.each_ref().map(|share| Arc::clone(share.semaphore()));
        let Some(Self(more)) = Self::reserve(&shares, messages) else {
            return false;
        };
        for (share, more) in self.0.iter_mut().zip(more) {
            share.merge(more);
        }
        true
    }

    fn shrink(&mut self, messages: usize) {
        for share in &mut self.0 {
            drop(share.split(messages));
        }
    }
}

/// The keywords a client was told of, by their stored names.
#[derive(Debug)]
pub(crate) struct ToldKeywords(String);

impl ToldKeywords {
    /// Those told before any message has one: a client offers what they stand
    /// for (RFC 9979, RFC 5788).
    const REGISTERED: [&str; 10] = [
        "$forwarded",
        "$mdnsent",
        "$junk",
        "$notjunk",
        "$phishing",
        "$muted",
        "$canunsubscribe",
        "$unsubscribed",
        "$new",
        "$memo",
    ];

    fn new() -> Self {
        Self(Self::REGISTERED.join(" "))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.split(' ')
    }

    /// Whether `keyword` is new to the client, and is told of now.
    pub(crate) fn add(&mut self, keyword: &str) -> bool {
        let has_room = self.0.len() + 1 + keyword.len() <= IMAP_KEYWORDS_LISTED_MAX_BYTES;
        if !has_room || self.iter().any(|told| told == keyword) {
            return false;
        }
        self.0.push(' ');
        self.0.push_str(keyword);
        true
    }
}

/// The selected Mailbox of a session.
#[derive(Debug)]
pub(crate) struct View {
    pub(crate) mailbox: MailboxId,
    /// Whether the client may change nothing there.
    pub(crate) read_only: bool,
    /// Those the client knows of, in order: a sequence number is a place here,
    /// from one on. Then the arrivals it was not told of yet.
    uids: Vec<u32>,
    /// How many the client knows of.
    told: usize,
    room: ViewRoom,
    /// Up to where the arrivals and the changes of flags were told.
    pub(crate) changed: ChangePosition,
    /// Up to where the removals were.
    pub(crate) vanished: ChangePosition,
    /// The MODSEQ a client that wants to know has for the Mailbox: the last it
    /// was told, or a higher one it had with a message. None when it was told
    /// none.
    pub(crate) believed: Option<u64>,
    /// No message the client was told of has this UID, nor a higher one.
    uid_next: u32,
    pub(crate) keywords: ToldKeywords,
    /// The MODSEQ of a change its client made and does not want to hear of.
    pub(crate) hushed: Option<u64>,
    /// The messages, in order, whose flags its client waits for after it
    /// changed them.
    pub(crate) owed: Vec<u32>,
    /// What `$` stands for, among the messages the client knows of: nothing
    /// until a search is saved.
    pub(crate) saved: Saved,
}

impl View {
    pub(crate) fn new(opened: OpenedMailbox<ViewRoom>, read_only: bool) -> Self {
        let start = ChangePosition::after_modseq(opened.mailbox.highest_modseq);
        Self {
            mailbox: opened.mailbox.id,
            read_only,
            told: opened.uids.len(),
            uids: opened.uids,
            room: opened.room,
            changed: start,
            vanished: start,
            believed: None,
            uid_next: opened.mailbox.uid_next,
            keywords: ToldKeywords::new(),
            hushed: None,
            owed: Vec::new(),
            saved: Saved::default(),
        }
    }

    /// How many messages the client knows of.
    pub(crate) fn count(&self) -> u32 {
        // A UID has 32 bits, and no two are the same.
        u32::try_from(self.told).unwrap_or(u32::MAX)
    }

    /// The UIDs the client knows of, in order.
    pub(crate) fn uids(&self) -> &[u32] {
        &self.uids[..self.told]
    }

    /// The next `most` UIDs the client knows of above `uid`.
    pub(crate) fn next_uids(&self, uid: u32, most: usize) -> Vec<u32> {
        let uids = self.uids();
        let from = uids.partition_point(|known| *known <= uid);
        uids[from..].iter().take(most).copied().collect()
    }

    fn place_of(&self, uid: u32) -> Option<usize> {
        self.uids().binary_search(&uid).ok()
    }

    /// Whether `$` stands for the message `uid` among others.
    pub(crate) fn is_saved(&self, uid: u32) -> bool {
        self.place_of(uid)
            .is_some_and(|place| self.saved.marks.contains(place))
    }

    /// Those of `uids`, in order, the client knows of.
    pub(crate) fn marks_of(&self, uids: impl Iterator<Item = u32>) -> Marks {
        let known = self.uids();
        let mut marks = Marks::among(known.len());
        let mut place = 0;
        for uid in uids {
            place += known[place..].partition_point(|known| *known < uid);
            if known.get(place) == Some(&uid) {
                marks.insert(place);
            }
        }
        marks
    }

    /// The highest MODSEQ of those of `found`, which are in the order of their
    /// UIDs, that are at `places`.
    pub(crate) fn highest_modseq(&self, found: &[FoundMessage], places: &Marks) -> Option<u64> {
        let is_there = |found: &&FoundMessage| {
            let place = self.place_of(found.uid().get());
            place.is_some_and(|place| places.contains(place))
        };
        let modseqs = found.iter().filter(is_there).map(FoundMessage::modseq);
        modseqs.max()
    }

    /// The sequence number of a message the client knows of.
    pub(crate) fn number_of(&self, uid: u32) -> Option<NonZeroU32> {
        number_at(self.place_of(uid)?)
    }

    /// Whether the client knows of the message.
    pub(crate) fn has(&self, uid: u32) -> bool {
        self.place_of(uid).is_some()
    }

    /// The MODSEQ up to which the client was told every change: what it may
    /// keep, and ask for what follows when it comes back. A removal that waits
    /// to be told holds it back (RFC 7162, section 3.2).
    pub(crate) fn told_modseq(&self) -> u64 {
        let told = self.changed.min(self.vanished).complete_modseq();
        // The one of a Mailbox is never 0.
        told.max(1)
    }

    /// Notes that the client was given `modseq` with a message.
    pub(crate) fn gave_modseq(&mut self, modseq: u64) {
        self.believed = self.believed.map(|believed| believed.max(modseq));
    }

    /// The UIDs of `known` from `from` on that no message has any more, as
    /// [`Numbers::absent_from`] gives them. One the client was not told of yet
    /// is not among them.
    pub(crate) fn absent_from(
        &self,
        known: &Numbers,
        from: u32,
        most: usize,
    ) -> (Vec<(u32, u32)>, Option<u32>) {
        known.absent_from(self.uids(), from, self.uid_next - 1, most)
    }

    /// The highest UID a message may have had for the client.
    pub(crate) fn highest_uid_told(&self) -> u32 {
        self.uid_next - 1
    }

    /// The numbers of the messages of `gone`, which are in order and which the
    /// client knows of, the highest first: each is right once those before it
    /// are told.
    pub(crate) fn numbers_of(&self, gone: &[u32]) -> Vec<NonZeroU32> {
        let highest_first = gone.iter().rev();
        highest_first
            .filter_map(|uid| self.number_of(*uid))
            .collect()
    }

    /// Takes the messages of `gone` out, which are in order and which the
    /// client knows of. One pass whatever their number.
    pub(crate) fn remove(&mut self, gone: &[u32]) {
        if gone.is_empty() {
            return;
        }
        let places: Vec<usize> = gone.iter().filter_map(|uid| self.place_of(*uid)).collect();
        self.saved.marks = Arc::new(self.saved.marks.without(&places));
        let mut next = gone.iter().peekable();
        self.uids.retain(|uid| next.next_if_eq(&uid).is_none());
        self.uids.shrink_to_fit();
        self.told = self.uids.len();
        self.room.shrink(gone.len());
    }

    /// Notes the keywords of `rows` the client was not told of, and says
    /// whether there are any to tell.
    pub(crate) fn learn_keywords<'a>(
        &mut self,
        rows: impl Iterator<Item = &'a MessageFlags>,
    ) -> bool {
        let mut has_new = false;
        for keyword in rows.flat_map(MessageFlags::keywords) {
            has_new |= !is_system(keyword) && self.keywords.add(keyword);
        }
        has_new
    }

    /// Holds those of `uids` the client does not know of, or says that there
    /// is no room for them.
    pub(crate) fn hold_arrivals(&mut self, uids: impl Iterator<Item = u32>) -> bool {
        let new: Vec<u32> = uids.filter(|uid| self.place_of(*uid).is_none()).collect();
        if !self.room.grow(new.len()) {
            return false;
        }
        self.uids.reserve_exact(new.len());
        self.uids.extend(new);
        true
    }

    /// Lets go of the arrivals held since the last ones shown.
    pub(crate) fn forget_arrivals(&mut self) {
        self.room.shrink(self.uids.len() - self.told);
        self.uids.truncate(self.told);
        self.uids.shrink_to_fit();
    }

    /// Gives a number to each arrival, and says whether there are any. Every
    /// UID held is above those known before, as that of a new message is.
    pub(crate) fn show_arrivals(&mut self) -> bool {
        self.uids[self.told..].sort_unstable();
        // One that changed while they were read came twice.
        let held = self.uids.len();
        self.uids.dedup();
        self.room.shrink(held - self.uids.len());
        let has_new = self.uids.len() > self.told;
        self.told = self.uids.len();
        if let Some(last) = self.uids.last() {
            self.uid_next = self.uid_next.max(last.saturating_add(1));
        }
        has_new
    }
}

fn number_at(place: usize) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(place + 1).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_taken_of_both_shares_or_of_none() {
        for sizes in [[3, 9], [9, 3]] {
            let shares = sizes.map(|size| Arc::new(Semaphore::new(size)));
            let left = || shares.each_ref().map(|share| share.available_permits());
            let mut room = ViewRoom::reserve(&shares, 2).expect("room");
            assert!(!room.grow(2));
            assert!(ViewRoom::reserve(&shares, 2).is_none());
            assert_eq!(left(), sizes.map(|size| size - 2));
            assert!(room.grow(1));
            assert_eq!(left(), sizes.map(|size| size - 3));
            room.shrink(2);
            assert_eq!(left(), sizes.map(|size| size - 1));
            drop(room);
            assert_eq!(left(), sizes);
        }
    }
}
