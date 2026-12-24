//! Gives messages to the client, as it reads them.
//!
//! The bytes of a message are read by jobs, each of which opens the blob, reads
//! a few chunks of it at most and closes it: while the client is waited for,
//! its session holds its place in the message and nothing open. What the jobs
//! hold is counted among all the sessions ([`Server::reads`](crate::Server)),
//! and an account has few of them at once, so that the others wait for a few
//! short ones whatever it asks for.

use std::pin::Pin;

use tabellarius_store::{
    ChangePosition, FlagAction, FlagChange, Keyword, MailboxOp, MessageBytes, MessageRow,
    MessageText, Partial, StoreError,
};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::{
    IMAP_BYTES_READ_BYTES, IMAP_CHANGE_KEYWORD_BYTES, IMAP_CHANGE_MESSAGE_BYTES,
    IMAP_DESCRIPTION_BYTES, IMAP_FETCH_ROWS_MAX, IMAP_OUTLINE_MAX_BYTES, IMAP_OUTLINE_TIMEOUT,
    MAIL_OP_MESSAGES_MAX, MESSAGE_DETAILS_GROWTH_MAX,
};
use tabellarius_types::utc::Rfc3501;

use super::mail::{Answer, Chosen, DONE, Halt, SOME_ARE_GONE, causes};
use super::resync::Missed;
use super::*;
use crate::fetch::{BodyForm, Fetch, FetchItem};
use crate::name::NameForm;
use crate::number_set::{NumberSet, Places};
use crate::outline::Outline;
use crate::response;
use crate::resync::Awareness;
use crate::section::{self, Found, Halted, InBlob, Measure, Metered, Parts, Text};
use crate::server::Fault;
use crate::structure::{Description, Progress, needs_header};

/// What came of one message.
enum Given {
    Whole,
    /// It is not there any more.
    Gone,
    /// Its bytes are damaged or missing.
    Lost,
    /// Nobody knows how to decode a part that was asked for decoded.
    UnknownEncoding,
}

/// What the first job found of a message.
enum Examined {
    /// The parts its row has are not all those the message has.
    Incomplete,
    UnknownEncoding,
    Found(Start),
}

/// The start of an answer: what fits in a write of what the message says, and
/// how to go on.
struct Start {
    description: Vec<u8>,
    rest: Option<Progress>,
    bodies: Vec<Body>,
    /// How much more fits in the write.
    room: usize,
    /// Whether every one of the bodies was read once.
    is_measured: bool,
}

/// What a job takes that describes a message without its row.
const DESCRIBING_BYTES: u64 = IMAP_BYTES_READ_BYTES + IMAP_DESCRIPTION_BYTES;

/// What there is of an item.
enum Body {
    Nothing,
    /// It is being read once, before anything is given.
    Measured(Measure),
    Size(u64),
    /// All of it.
    Whole(Vec<u8>),
    /// What is read as the client takes it.
    Long(Text),
}

/// The parts of a message whose row has not all of them, for the time of its
/// description.
struct Kept {
    outline: Arc<KeptOutline>,
    /// Ends when the room it takes is given back, whoever waits.
    timeout: Pin<Box<Sleep>>,
}

/// It is held by the jobs that read it too.
struct KeptOutline {
    outline: Outline,
    _places: [Option<OwnedSemaphorePermit>; 2],
}

impl Kept {
    async fn is_over(&mut self) -> bool {
        tokio::select! {
            biased;
            () = &mut self.timeout => true,
            () = std::future::ready(()) => false,
        }
    }
}

/// What a client asks of each message, for the jobs that read them.
struct Wanted {
    fetch: Fetch,
    description: Description,
}

impl Wanted {
    fn new(fetch: Fetch, form: NameForm) -> Self {
        let has = |item| fetch.items.contains(&item);
        let description = Description {
            envelope: has(FetchItem::Envelope),
            body: has(FetchItem::Structure { extended: false }),
            body_structure: has(FetchItem::Structure { extended: true }),
            opens_global: form == NameForm::Utf8,
        };
        Self { fetch, description }
    }

    /// Whether the bytes or the parts of a message have to be read.
    fn needs_message(&self) -> bool {
        self.description.start().is_some() || self.fetch.bodies().next().is_some()
    }

    fn tells_parts(&self) -> bool {
        self.description.body || self.description.body_structure
    }

    /// Whether every part of a message counts.
    fn needs_all_parts(&self) -> bool {
        self.tells_parts()
            || self
                .fetch
                .bodies()
                .any(|body| !body.section.path.is_empty())
    }

    /// Finds the bodies in a message of `size` bytes, and reads none. Nothing
    /// when one is in an encoding nobody knows.
    fn find_bodies(&self, outline: &Outline, size: u64) -> Option<Vec<Body>> {
        let found =
            self.fetch
                .bodies()
                .map(|item| match section::find(item, Parts(outline), size) {
                    Found::Nothing => Some(Body::Nothing),
                    Found::UnknownEncoding => None,
                    Found::There(measure) => Some(Body::Measured(measure)),
                });
        found.collect()
    }

    /// Starts the answer for a message, of which `room` bytes at most are given
    /// now.
    fn start(
        &self,
        text: Option<&MessageText>,
        outline: &Outline,
        bodies: Vec<Body>,
        bytes: &mut Metered<'_>,
        room: usize,
    ) -> Result<Start, StoreError> {
        let mut description = Vec::new();
        let rest = match self.description.start() {
            Some(start) => {
                let (parts, out) = (Parts(outline), &mut description);
                self.description
                    .write(start, text, parts, bytes, out, room)?
            }
            None => None,
        };
        let mut start = Start {
            room: room - description.len(),
            description,
            rest,
            bodies,
            is_measured: false,
        };
        self.measure(&mut start, bytes)?;
        Ok(start)
    }

    /// Reads the bodies once, up to the end of the last one or to that of the
    /// job.
    fn measure(&self, start: &mut Start, bytes: &mut Metered<'_>) -> Result<(), StoreError> {
        let halted = self.measure_bodies(&mut start.bodies, &mut start.room, bytes);
        match halted {
            Ok(()) => start.is_measured = true,
            Err(Halted::Spent) => {}
            Err(Halted::Failed(error)) => return Err(error),
        }
        Ok(())
    }

    fn measure_bodies(
        &self,
        bodies: &mut [Body],
        room: &mut usize,
        bytes: &mut Metered<'_>,
    ) -> Result<(), Halted> {
        for (item, body) in self.fetch.bodies().zip(bodies) {
            let Body::Measured(measure) = body else {
                continue;
            };
            let text = measure.go_on(item, bytes)?;
            *body = if item.form == BodyForm::BinarySize {
                Body::Size(text.left)
            } else if text.left > *room as u64 {
                Body::Long(text)
            } else {
                let (mut rest, mut whole) = (text, Vec::new());
                match rest.give(item, bytes, *room, &mut whole) {
                    Ok(()) => {
                        *room -= whole.len();
                        Body::Whole(whole)
                    }
                    Err(Halted::Spent) => Body::Long(text),
                    Err(error) => return Err(error),
                }
            };
        }
        Ok(())
    }
}

/// The parts of a row, and the rest of it when it has all of an envelope. What
/// is not needed any more is freed: it takes many times the outline.
fn outlined(mut text: MessageText) -> (Outline, Option<MessageText>) {
    let parts = std::mem::take(&mut text.details.parts);
    let outline = Outline::of(&parts, usize::MAX);
    (outline, Some(text).filter(|text| !needs_header(text)))
}

/// Whether the row of a message lacks some of its parts.
fn is_incomplete(text: &MessageText) -> bool {
    text.details.partial.contains(&Partial::Row)
}

/// The messages a session gives for one command.
struct Giving {
    account: AccountId,
    mailbox: MailboxId,
    wanted: Arc<Wanted>,
    marks_seen: bool,
    /// Those to mark `\\Seen`, which the client has.
    seen: Vec<u32>,
    /// The MODSEQs of those marks.
    marked: Vec<u64>,
    has_gone: bool,
    has_lost: bool,
    has_unknown: bool,
}

/// The message a session gives now.
struct Current {
    account: AccountId,
    mailbox: MailboxId,
    row: MessageRow,
    wanted: Arc<Wanted>,
    /// Whether its row has not all the parts that count.
    is_incomplete: bool,
    /// Those parts, while they are kept.
    kept: Option<Kept>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    pub(super) async fn fetch(
        &mut self,
        account: AccountId,
        mut fetch: Fetch,
    ) -> Result<Answer, Halt> {
        let by_uid = fetch.by_uid;
        let set = std::mem::take(&mut fetch.set);
        let missing = fetch.tells_vanished.then(|| set.clone());
        let Chosen {
            mailbox,
            read_only,
            places,
        } = match self.choose(account, set, by_uid).await? {
            Ok(chosen) => chosen,
            Err(answer) => return Ok(answer),
        };
        let marks_seen = fetch.marks_seen() && !read_only;
        if self.visit.session.awareness > Awareness::None
            && fetch.has_flags()
            && !fetch.items.contains(&FetchItem::ModSeq)
        {
            fetch.items.push(FetchItem::ModSeq);
        }
        let changed_since = fetch.changed_since;
        if let (Some(set), Some(since)) = (missing, changed_since) {
            self.tell_vanished(account, set, since).await?;
        }
        let mut giving = Giving {
            account,
            mailbox,
            wanted: Arc::new(Wanted::new(fetch, self.form())),
            marks_seen,
            seen: Vec::new(),
            marked: Vec::new(),
            has_gone: false,
            has_lost: false,
            has_unknown: false,
        };
        match changed_since {
            None => {
                let mut places = places;
                while !places.is_empty() {
                    self.go_on_giving(&mut giving).await?;
                    let slice = self.next_slice(&mut places);
                    self.give_slice(&mut giving, &slice).await?;
                }
            }
            Some(since) => self.give_changed(&mut giving, &places, since).await?,
        }
        self.mark_seen(&mut giving).await?;
        Ok(if giving.has_lost {
            Answer::Borrowed("NO [CORRUPTION] Some of the messages cannot be read")
        } else if giving.has_unknown {
            Answer::Borrowed("NO [UNKNOWN-CTE] The encoding of some of the parts is not known")
        } else if giving.has_gone && !by_uid {
            SOME_ARE_GONE
        } else {
            DONE
        })
    }

    /// Stops between two slices once the session has to end.
    async fn go_on_giving(&mut self, giving: &mut Giving) -> Result<(), Halt> {
        self.go_on()?;
        if self.visit.stop.goodbye.is_cancelled() {
            // The client has these.
            self.mark_seen(giving).await?;
            return Err(Halt::Stopping);
        }
        Ok(())
    }

    /// Tells which of the messages `set` names left after the MODSEQ `since`.
    async fn tell_vanished(
        &mut self,
        account: AccountId,
        set: NumberSet,
        since: u64,
    ) -> Result<(), Halt> {
        let session = &mut self.visit.session;
        let selected = std::mem::replace(&mut session.selected, Selected::Nothing);
        let Selected::Open(view) = selected else {
            return Ok(());
        };
        let told = async {
            // The highest one there may have left too, so `*` is the highest
            // the client can have known.
            let missed = Missed {
                known: &set.numbers(view.highest_uid_told()),
                told_up_to: 0,
                since,
            };
            self.tell_missed(account, &view, missed).await
        };
        let told = told.await;
        self.visit.session.selected = Selected::Open(view);
        told
    }

    /// Gives the messages of `places` that changed after the MODSEQ `since`,
    /// in the order they did: it costs what changed, not what is named.
    async fn give_changed(
        &mut self,
        giving: &mut Giving,
        places: &Places,
        since: u64,
    ) -> Result<(), Halt> {
        let mut at = ChangePosition::after_modseq(since);
        loop {
            self.go_on_giving(giving).await?;
            let store = &self.server.store;
            let read = store.changed_flags(giving.account, giving.mailbox, at);
            let slice = read.await?;
            let Some(last) = slice.rows.last() else {
                return Ok(());
            };
            at = last.into();
            let Selected::Open(view) = &self.visit.session.selected else {
                return Ok(());
            };
            let named = slice.rows.iter().filter_map(|row| {
                // This command made that change.
                let is_own = giving.marked.contains(&row.modseq);
                let number = view.number_of(row.uid).filter(|_| !is_own)?.get();
                places.has(number as usize - 1).then_some((number, row.uid))
            });
            let named: Vec<_> = named.collect();
            for messages in named.chunks(IMAP_FETCH_ROWS_MAX) {
                self.give_slice(giving, messages).await?;
            }
            if !slice.has_more {
                return Ok(());
            }
        }
    }

    /// Gives the messages of `slice`, their sequence numbers and their UIDs.
    async fn give_slice(&mut self, giving: &mut Giving, slice: &[(u32, u32)]) -> Result<(), Halt> {
        let (account, mailbox) = (giving.account, giving.mailbox);
        let mut left = slice;
        while !left.is_empty() {
            let asked = left.iter().map(|(_, uid)| *uid).collect();
            let read = self.server.store.message_rows(account, mailbox, asked);
            let read = read.await?;
            let (now, later) = left.split_at(read.looked_at.clamp(1, left.len()));
            left = later;
            giving.has_gone |= read.rows.len() < now.len();
            if giving.wanted.fetch.has_flags() {
                self.tell_new_keywords(&read.rows);
            }
            for row in read.rows {
                let number = now.iter().find(|(_, uid)| *uid == row.flags.uid);
                let Some((number, uid)) = number.copied() else {
                    continue;
                };
                let is_seen = row
                    .flags
                    .keywords()
                    .any(|word| word == Keyword::SEEN.as_str());
                let current = Current {
                    account,
                    mailbox,
                    row,
                    wanted: Arc::clone(&giving.wanted),
                    is_incomplete: false,
                    kept: None,
                };
                match self.give(current, number).await? {
                    Given::Whole if giving.marks_seen && !is_seen => giving.seen.push(uid),
                    Given::Whole => {}
                    Given::Gone => giving.has_gone = true,
                    Given::Lost => giving.has_lost = true,
                    Given::UnknownEncoding => giving.has_unknown = true,
                }
                if giving.seen.len() == MAIL_OP_MESSAGES_MAX {
                    self.mark_seen(giving).await?;
                }
                self.send_full().await?;
            }
        }
        Ok(())
    }

    /// The sequence numbers and the UIDs of the next messages of `places`.
    fn next_slice(&self, places: &mut impl Iterator<Item = usize>) -> Vec<(u32, u32)> {
        let Selected::Open(view) = &self.visit.session.selected else {
            return Vec::new();
        };
        let messages = places.take(IMAP_FETCH_ROWS_MAX).filter_map(|place| {
            let uid = view.uids().get(place)?;
            Some((u32::try_from(place + 1).ok()?, *uid))
        });
        messages.collect()
    }

    fn tell_new_keywords(&mut self, rows: &[MessageRow]) {
        if let Selected::Open(view) = &mut self.visit.session.selected
            && view.learn_keywords(rows.iter().map(|row| &row.flags))
        {
            response::flags(&mut self.output, view);
        }
    }

    async fn mark_seen(&mut self, giving: &mut Giving) -> Result<(), Halt> {
        if giving.seen.is_empty() {
            return Ok(());
        }
        let change = FlagChange {
            action: FlagAction::Add,
            keywords: [Keyword::SEEN].into(),
            deleted: false,
        };
        let seen = std::mem::take(&mut giving.seen);
        let memory = IMAP_CHANGE_MESSAGE_BYTES + IMAP_CHANGE_KEYWORD_BYTES;
        let _memory = self.server.changes.take(memory * seen.len() as u64).await;
        let op = MailboxOp::change_flags(giving.mailbox, seen, change);
        // Refused when the Mailbox is gone, which is told next.
        if let Ok(committed) = self.commit(giving.account, [op]).await? {
            giving.marked.extend(committed.seq(0).map(|seq| seq.get()));
        }
        Ok(())
    }

    /// Gives one message. Nothing of it is left in the answers unless it is
    /// [`Given::Whole`].
    async fn give(&mut self, mut current: Current, number: u32) -> Result<Given, Halt> {
        let start = if current.wanted.needs_message() {
            let room = WRITE_BUFFER.saturating_sub(self.output.len());
            match self.examine(&mut current, room).await {
                Ok(Some(Examined::Found(start))) => Some(start),
                Ok(Some(Examined::UnknownEncoding)) => return Ok(Given::UnknownEncoding),
                Ok(Some(Examined::Incomplete) | None) => return Ok(Given::Gone),
                Err(Halt::Unavailable(error)) => return self.lost(&current, error).await,
                Err(halt) => return Err(halt),
            }
        } else {
            None
        };
        self.unfinished = Unfinished::From(self.output.len());
        let written = self.write(&mut current, number, start).await;
        if let Err(Halt::Unavailable(error)) = written {
            // The client has a part of the answer, which nothing can end.
            if let Err(Halt::Unavailable(error)) = self.lost(&current, error).await {
                self.report(&error);
            }
            return Err(Halt::Broken);
        }
        written?;
        self.unfinished = Unfinished::No;
        Ok(Given::Whole)
    }

    /// What became of a message whose bytes could not be read: they go with it
    /// when it is removed.
    async fn lost(&mut self, current: &Current, error: StoreError) -> Result<Given, Halt> {
        if !error.is_blob_lost() {
            return Err(error.into());
        }
        let uid = vec![current.row.flags.uid];
        let rows = self
            .server
            .store
            .message_rows(current.account, current.mailbox, uid);
        if rows.await?.rows.is_empty() {
            return Ok(Given::Gone);
        }
        self.server.site.count(Event::MessageLost);
        if self.server.faults.is_to_log(Fault::Message) {
            let causes = causes(&error);
            tracing::error!(
                "a message cannot be read: {causes}; for a while, the metric of the events of IMAP alone counts the next ones"
            );
        }
        Ok(Given::Lost)
    }

    /// Finds what is asked of the message, and reads each body once. Nothing
    /// when it is gone.
    async fn examine(
        &mut self,
        current: &mut Current,
        room: usize,
    ) -> Result<Option<Examined>, Halt> {
        let size = current.row.size;
        let wanted = Arc::clone(&current.wanted);
        let look = move |text: MessageText, bytes: &mut MessageBytes<'_>| {
            if wanted.needs_all_parts() && is_incomplete(&text) {
                return Ok(Examined::Incomplete);
            }
            let (outline, text) = outlined(text);
            let Some(bodies) = wanted.find_bodies(&outline, size) else {
                return Ok(Examined::UnknownEncoding);
            };
            let mut bytes = InBlob(bytes);
            let bytes = &mut Metered::new(&mut bytes);
            let start = wanted.start(text.as_ref(), &outline, bodies, bytes, room)?;
            Ok(Examined::Found(start))
        };
        let mut start = match self.look_at_text(current, look).await? {
            Some(Examined::Found(start)) => start,
            Some(Examined::Incomplete) => {
                current.is_incomplete = true;
                let Some(bodies) = self.read_whole(current).await? else {
                    return Ok(Some(Examined::UnknownEncoding));
                };
                let kept = current.kept.as_ref();
                let kept = kept.map(|kept| Arc::clone(&kept.outline));
                let wanted = Arc::clone(&current.wanted);
                let look = move |bytes: &mut Metered<'_>| {
                    let none = Outline::default();
                    let outline = kept.as_ref().map_or(&none, |kept| &kept.outline);
                    wanted.start(None, outline, bodies, bytes, room)
                };
                self.look_at_bytes(current, DESCRIBING_BYTES, look).await?
            }
            nothing => return Ok(nothing),
        };
        if start.rest.is_none() {
            current.kept = None;
        }
        while !start.is_measured {
            self.go_on()?;
            self.let_go_in_time(current).await;
            let wanted = Arc::clone(&current.wanted);
            let look = move |bytes: &mut Metered<'_>| {
                wanted.measure(&mut start, bytes)?;
                Ok(start)
            };
            start = self
                .look_at_bytes(current, IMAP_BYTES_READ_BYTES, look)
                .await?;
        }
        Ok(Some(Examined::Found(start)))
    }

    /// Reads the whole message again for its parts, in the turn of its account
    /// and in that of the deliveries, which is over before any body is read.
    /// Gives the bodies, and keeps the parts when they are to be told.
    async fn read_whole(&mut self, current: &mut Current) -> Result<Option<Vec<Body>>, Halt> {
        let place = self.visit.session.place.as_ref();
        let of_account = place.map(|place| Arc::clone(&place.whole_message));
        let of_account = match of_account {
            Some(of_account) => of_account.acquire_owned().await.ok(),
            None => None,
        };
        let is_kept = current.wanted.tells_parts();
        let of_all = if is_kept {
            self.server.reads.keep_outline().await
        } else {
            None
        };
        let (wanted, size) = (Arc::clone(&current.wanted), current.row.size);
        let (store, row) = (&self.server.store, &current.row);
        let delivery = &self.server.delivery;
        let read = delivery.read_again(store, current.account, row, move |text, _| {
            let parts = &text.details.parts;
            let bodies = wanted.find_bodies(&Outline::of(parts, usize::MAX), size);
            let kept = is_kept.then(|| KeptOutline {
                outline: Outline::of(parts, IMAP_OUTLINE_MAX_BYTES),
                _places: [of_account, of_all],
            });
            Ok((bodies, kept))
        });
        let (bodies, kept) = read.await?;
        current.kept = kept.map(|kept| Kept {
            outline: Arc::new(kept),
            timeout: Box::pin(sleep(IMAP_OUTLINE_TIMEOUT)),
        });
        Ok(bodies)
    }

    /// Gives back the room of the parts that were kept for long enough.
    async fn let_go_in_time(&mut self, current: &mut Current) {
        if let Some(kept) = &mut current.kept
            && kept.is_over().await
        {
            current.kept = None;
        }
    }

    /// [`Self::send`], while the parts are kept no longer than they may.
    async fn send_in_time(&mut self, current: &mut Current) -> Result<(), Halt> {
        let Some(kept) = &mut current.kept else {
            return self.send().await;
        };
        {
            let mut sent = std::pin::pin!(self.send());
            tokio::select! {
                biased;
                () = &mut kept.timeout => {}
                sent = &mut sent => return sent,
            }
            current.kept = None;
            sent.await
        }
    }

    /// The share of its account in the jobs, which is waited for first: whoever
    /// waits for it holds nothing the others could have.
    async fn share(&mut self) -> Option<OwnedSemaphorePermit> {
        let place = self.visit.session.place.as_ref()?;
        let of_account = Arc::clone(&place.read_jobs);
        of_account.acquire_owned().await.ok()
    }

    /// What `look` makes of what the row of the message says and of its bytes.
    /// Nothing when it is gone.
    async fn look_at_text<T: Send + 'static>(
        &mut self,
        current: &Current,
        look: impl FnOnce(MessageText, &mut MessageBytes<'_>) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Option<T>, StoreError> {
        let details = current
            .row
            .details_len
            .saturating_mul(MESSAGE_DETAILS_GROWTH_MAX) as u64;
        let mut needed = IMAP_BYTES_READ_BYTES.saturating_add(details);
        if current.wanted.description.start().is_some() {
            needed = needed.saturating_add(IMAP_DESCRIPTION_BYTES);
        }
        let share = self.share().await;
        let (store, row) = (&self.server.store, &current.row);
        let place = self.server.reads.take(needed);
        let read = store.look_at_message(current.account, row, place, |text, bytes, place| {
            let looked = look(text, bytes);
            // The job goes on when its session ends, and so do its places.
            drop((place, share));
            looked
        });
        read.await
    }

    /// The same without the row, for a job that takes `needed` bytes.
    async fn look_at_bytes<T: Send + 'static>(
        &mut self,
        current: &Current,
        needed: u64,
        look: impl FnOnce(&mut Metered<'_>) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let share = self.share().await;
        let place = self.server.reads.take(needed);
        let (store, row) = (&self.server.store, &current.row);
        let read = store.look_at_bytes(current.account, row, place, |bytes, place| {
            let mut bytes = InBlob(bytes);
            let looked = look(&mut Metered::new(&mut bytes));
            drop((place, share));
            looked
        });
        read.await
    }

    /// Goes on with the description from `progress`, and gives how far that
    /// went.
    async fn describe(
        &mut self,
        current: &mut Current,
        progress: Progress,
    ) -> Result<(Vec<u8>, Option<Progress>), Halt> {
        let description = current.wanted.description;
        if !current.is_incomplete {
            let read = self.look_at_text(current, move |text, bytes| {
                let (outline, text) = outlined(text);
                let (parts, text) = (Parts(&outline), text.as_ref());
                let mut bytes = InBlob(bytes);
                let bytes = &mut Metered::new(&mut bytes);
                let mut out = Vec::with_capacity(WRITE_BUFFER);
                let full = WRITE_BUFFER;
                let rest = description.write(progress, text, parts, bytes, &mut out, full)?;
                Ok((out, rest))
            });
            return read.await?.ok_or(Halt::Broken);
        }
        self.let_go_in_time(current).await;
        if current.kept.is_none() && current.wanted.tells_parts() {
            // Its client was slow.
            self.read_whole(current).await?;
        }
        let kept = current.kept.as_ref();
        let kept = kept.map(|kept| Arc::clone(&kept.outline));
        let read = self.look_at_bytes(current, DESCRIBING_BYTES, move |bytes| {
            let none = Outline::default();
            let parts = Parts(kept.as_ref().map_or(&none, |kept| &kept.outline));
            let mut out = Vec::with_capacity(WRITE_BUFFER);
            let rest = description.write(progress, None, parts, bytes, &mut out, WRITE_BUFFER)?;
            Ok((out, rest))
        });
        Ok(read.await?)
    }

    /// Writes the answer for a message, of which `start` was read, to its end.
    async fn write(
        &mut self,
        current: &mut Current,
        number: u32,
        start: Option<Start>,
    ) -> Result<(), Halt> {
        let wanted = Arc::clone(&current.wanted);
        let fetch = &wanted.fetch;
        let row = &current.row;
        let start_of_answer = self.output.len();
        self.output
            .extend_from_slice(format!("* {number} FETCH (").as_bytes());
        let first = self.output.len();
        for item in &fetch.items {
            let output = &mut self.output;
            match item {
                FetchItem::Uid => put(output, first, &format!("UID {}", row.flags.uid)),
                FetchItem::Flags => {
                    put(output, first, "FLAGS (");
                    response::flag_names(output, &row.flags);
                    output.push(b')');
                }
                FetchItem::InternalDate => {
                    let date = Rfc3501(row.received_at_unix_ms);
                    put(output, first, &format!("INTERNALDATE \"{date}\""));
                }
                FetchItem::ModSeq => {
                    let modseq = row.flags.modseq;
                    put(output, first, &format!("MODSEQ ({modseq})"));
                    if let Selected::Open(view) = &mut self.visit.session.selected {
                        view.gave_modseq(modseq);
                    }
                }
                FetchItem::Size => put(output, first, &format!("RFC822.SIZE {}", row.size)),
                FetchItem::Envelope | FetchItem::Structure { .. } | FetchItem::Body(_) => {}
            }
        }
        // Whether something comes before what is next: it may be sent already.
        let mut is_first = self.output.len() == first;
        if let Some(start) = start {
            let mut description = &start.description[..];
            if is_first && let Some(after) = description.strip_prefix(b" ") {
                description = after;
                is_first = false;
            }
            self.output.extend_from_slice(description);
            drop(start.description);
            let mut rest = start.rest;
            while let Some(progress) = rest {
                self.send_in_time(current).await?;
                let (more, after) = self.describe(current, progress).await?;
                let more = match more.strip_prefix(b" ") {
                    Some(after) if is_first => after,
                    _ => &more,
                };
                is_first = false;
                self.output.extend_from_slice(more);
                rest = after;
            }
            current.kept = None;
            for (place, (item, body)) in fetch.bodies().zip(start.bodies).enumerate() {
                if matches!(body, Body::Nothing) && item.form == BodyForm::BinarySize {
                    // Only a number can say it (RFC 3516, section 4.3).
                    continue;
                }
                if !is_first {
                    self.output.push(b' ');
                }
                is_first = false;
                item.write_label(&mut self.output);
                self.output.push(b' ');
                // A literal of BINARY may hold any byte (RFC 3516).
                let mark = if item.form == BodyForm::Binary {
                    "~"
                } else {
                    ""
                };
                match body {
                    Body::Nothing => self.output.extend_from_slice(b"NIL"),
                    // None is left once the message was examined.
                    Body::Measured(_) => return Err(Halt::Broken),
                    Body::Size(size) => {
                        self.output.extend_from_slice(size.to_string().as_bytes());
                    }
                    Body::Whole(text) => {
                        let length = format!("{mark}{{{}}}\r\n", text.len());
                        self.output.extend_from_slice(length.as_bytes());
                        self.output.extend_from_slice(&text);
                    }
                    Body::Long(text) => {
                        let length = format!("{mark}{{{}}}\r\n", text.left);
                        self.output.extend_from_slice(length.as_bytes());
                        self.stream_body(current, place, text).await?;
                    }
                }
                self.send_full().await?;
            }
        }
        if is_first {
            // An answer has one item at least.
            self.output.truncate(start_of_answer);
        } else {
            line(&mut self.output, ")");
        }
        Ok(())
    }

    /// Gives the bytes of `text`, those of the body at `place` among what is
    /// asked for, a write at a time.
    async fn stream_body(
        &mut self,
        current: &Current,
        place: usize,
        mut text: Text,
    ) -> Result<(), Halt> {
        while text.left > 0 {
            self.send().await?;
            let wanted = Arc::clone(&current.wanted);
            let read = self.look_at_bytes(current, IMAP_BYTES_READ_BYTES, move |bytes| {
                let (mut given, mut is_over) = (Vec::new(), true);
                if let Some(item) = wanted.fetch.bodies().nth(place) {
                    match text.give(item, bytes, WRITE_BUFFER, &mut given) {
                        Ok(()) => {}
                        Err(Halted::Spent) => is_over = false,
                        Err(Halted::Failed(error)) => return Err(error),
                    }
                }
                Ok((given, text, is_over))
            });
            let (given, after, is_over) = read.await?;
            if given.is_empty() && is_over {
                // Shorter than it was: the client waits for the rest.
                return Err(Halt::Broken);
            }
            self.output.extend_from_slice(&given);
            text = after;
        }
        Ok(())
    }
}

/// Adds `item` to a list that starts at `first`.
fn put(output: &mut Vec<u8>, first: usize, item: &str) {
    if output.len() > first {
        output.push(b' ');
    }
    output.extend_from_slice(item.as_bytes());
}
