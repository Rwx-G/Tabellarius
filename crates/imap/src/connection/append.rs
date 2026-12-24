//! Takes the message of an `APPEND`: its bytes go to the spool as they come,
//! then to a Mailbox once the command ended.

use tabellarius_delivery::{AppendError, AppendTarget, AppendedBytes, DeliveryError};
use tabellarius_store::{Mailbox, MailboxKey, SpoolWriter};
use tabellarius_types::limits::{
    IMAP_APPEND_PATIENCE, IMAP_APPEND_SILENCE_MAX, IMAP_APPEND_SLOWEST_BYTES_PER_SECOND,
    IMAP_EXCESS_BYTES_MAX, SPOOL_PIECE_BYTES,
};
use tokio::time::Instant;

use super::mail::{Answer, Halt, Removals, UNAVAILABLE, refusal};
use super::message::TRY_CREATE;
use super::*;
use crate::append::{AppendHead, HeaderBytes};
use crate::message_change::Flags;
use crate::name::NameForm;
use crate::scanner::Scanner;

const TOO_BIG: Answer = Answer::Borrowed("NO [TOOBIG] The message is too large");
const TOO_MANY_KEYWORDS: Answer =
    Answer::Borrowed("NO [LIMIT] The message has more keywords than it may");

/// What came of the announcement of a message.
pub(super) enum Begun {
    /// The message comes next.
    Coming,
    /// It does not: the command is answered, from there on in what waits to be
    /// sent.
    Refused {
        turn: Turn,
        start: usize,
    },
    Ended(Ended),
}

/// An `APPEND` whose message comes.
pub(super) struct Incoming {
    tag: String,
    in_utf8: bool,
    message: Message,
    /// When its client had all the time it has for it.
    until: Instant,
}

/// What becomes of the message.
enum Message {
    Kept(Box<Kept>),
    /// Its bytes are read and dropped: the client did not wait.
    Refused(Refusal),
}

enum Refusal {
    Malformed,
    Because(Answer),
}

struct Kept {
    writer: SpoolWriter,
    /// Dropped after the one before.
    room: Room,
    mailbox: Mailbox,
    /// What the client called the Mailbox, when it is to be told its name.
    supplied: Option<String>,
    flags: Flags,
    received_at_unix_ms: Option<i64>,
    header: HeaderBytes,
}

/// What a message has of what the others wait for.
#[expect(dead_code, reason = "held, and given back once dropped")]
enum Room {
    /// Of the share its account has of the memory of the spool.
    Memory(OwnedSemaphorePermit),
    File(Places),
}

/// The place of a message that may go to a file, whose chunk takes as much as
/// a long command: the share of the account and that of all, among the
/// messages, then among the long commands.
type Places = ([OwnedSemaphorePermit; 2], [OwnedSemaphorePermit; 2]);

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// Says whether the message of `length` bytes that was announced may come.
    /// Its client `waits` for that, or sends it whatever it is told.
    pub(super) async fn begin_append(&mut self, length: usize, waits: bool) -> io::Result<Begun> {
        let so_far = self.commands.so_far();
        let tag = Scanner::new(so_far).head().map(|head| head.tag.to_owned());
        // The receiver finds a message after a head alone.
        let tag = tag.unwrap_or_else(|| "*".to_owned());
        let head = AppendHead::read(so_far);
        let in_utf8 = head.as_ref().is_some_and(|head| head.in_utf8);
        let message = match head {
            None => Message::Refused(Refusal::Malformed),
            Some(head) => {
                // The answers to the commands before do not wait with this
                // one.
                if self.flush().await? == Flushed::Late {
                    return Ok(Begun::Ended(self.close_late()));
                }
                let cut = self.visit.stop.cut.clone();
                let kept = tokio::select! {
                    biased;
                    () = cut.cancelled() => return Ok(Begun::Ended(self.say_goodbye())),
                    kept = Box::pin(self.accept(head, length)) => kept,
                };
                match kept {
                    Ok(Ok(kept)) => Message::Kept(Box::new(kept)),
                    Ok(Err(answer)) => Message::Refused(Refusal::Because(answer)),
                    Err(halt) => match self.answer_to(Err(halt))? {
                        Ok(answer) => Message::Refused(Refusal::Because(answer)),
                        Err(ended) => return Ok(Begun::Ended(ended)),
                    },
                }
            }
        };
        if let Message::Refused(refusal) = message {
            if waits {
                self.commands.abandon();
                let start = self.output.len();
                let turn = self.refuse_message(&tag, refusal);
                return Ok(Begun::Refused { turn, start });
            }
            let largest = self.server.site.max_message_size();
            if length > largest.saturating_add(IMAP_EXCESS_BYTES_MAX) {
                self.refuse_message(&tag, refusal);
                let ended = self.close_with(Event::CommandTooLong, "Message too large");
                return Ok(Begun::Ended(ended));
            }
            self.expect_message(tag, in_utf8, length, Message::Refused(refusal));
            return Ok(Begun::Coming);
        }
        self.expect_message(tag, in_utf8, length, message);
        if waits {
            line(&mut self.output, "+ Go on");
        }
        Ok(Begun::Coming)
    }

    fn expect_message(&mut self, tag: String, in_utf8: bool, length: usize, message: Message) {
        let seconds = length as u64 / IMAP_APPEND_SLOWEST_BYTES_PER_SECOND;
        let all_its_time = IMAP_COMMAND_TIMEOUT + Duration::from_secs(seconds);
        self.incoming = Some(Box::new(Incoming {
            tag,
            in_utf8,
            message,
            until: sleep(all_its_time).deadline(),
        }));
        self.commands.accept_message();
        // What came before is forgotten.
        self.long_command = None;
        self.commands.set_room(IMAP_STRANGER_COMMAND_MAX_BYTES);
        self.is_command_timed = true;
        self.visit.deadline.set(sleep(IMAP_APPEND_SILENCE_MAX));
    }

    fn refuse_message(&mut self, tag: &str, refusal: Refusal) -> Turn {
        let session = &mut self.visit.session;
        match refusal {
            Refusal::Malformed => session.refuse(tag, "Invalid arguments", &mut self.output),
            Refusal::Because(answer) => session.finish(tag, &answer, &mut self.output),
        }
    }

    /// Finds where the message goes and what it is kept in, or why it is not
    /// taken.
    async fn accept(
        &mut self,
        head: AppendHead,
        length: usize,
    ) -> Result<Result<Kept, Answer>, Halt> {
        self.go_on()?;
        let Some(account) = self.visit.session.account() else {
            // Nobody else has a message announced.
            return Ok(Err(Answer::Borrowed("NO Sign in first")));
        };
        if length > self.server.site.max_message_size() {
            self.server.site.count(Event::LiteralTooLarge);
            return Ok(Err(TOO_BIG));
        }
        if length == 0 {
            return Ok(Err(Answer::Borrowed("NO [CANNOT] The message is empty")));
        }
        let Ok(flags) = head.flags else {
            return Ok(Err(TOO_MANY_KEYWORDS));
        };
        let Some(mailbox) = self.find(account, &head.name).await? else {
            return Ok(Err(TRY_CREATE));
        };
        let spool = self.server.store.spool().clone();
        let in_memory = self.share_of_the_memory(length);
        let in_memory = in_memory.and_then(|share| Some((spool.receive_in_memory(length)?, share)));
        let (writer, room) = match in_memory {
            Some((writer, share)) => (writer, Room::Memory(share)),
            None => match self.places_of_a_message().await? {
                Some(places) => (spool.receive(), Room::File(places)),
                None => {
                    self.server.site.count(Event::TooManyAppends);
                    return Ok(Err(Answer::Borrowed(
                        "NO [LIMIT] Too many large messages at once; try again later",
                    )));
                }
            },
        };
        Ok(Ok(Kept {
            writer,
            room,
            mailbox,
            supplied: self.supplied(&head.name),
            flags,
            received_at_unix_ms: head.received_at_unix_ms,
            header: HeaderBytes::default(),
        }))
    }

    /// The part of a message of `length` bytes in what its account may take of
    /// the memory of the spool, unless its others have it.
    fn share_of_the_memory(&self, length: usize) -> Option<OwnedSemaphorePermit> {
        let place = self.visit.session.place.as_ref()?;
        let pieces = u32::try_from(length.div_ceil(SPOOL_PIECE_BYTES)).ok()?;
        let share = Arc::clone(&place.spool_pieces);
        share.try_acquire_many_owned(pieces).ok()
    }

    /// Waits a while for the place of a message that may go to a file.
    async fn places_of_a_message(&mut self) -> Result<Option<Places>, Halt> {
        let Some(place) = &self.visit.session.place else {
            return Ok(None);
        };
        let of_account = Arc::clone(&place.appends);
        let of_all = Arc::clone(&self.server.appends);
        if let Some(long_command) = self.long_command.take() {
            // Whoever holds a place of the long commands waits for none of the
            // messages, since those who hold one of these wait for the other.
            let taken = of_account.try_acquire_owned().ok();
            let taken = taken.and_then(|taken| Some([taken, of_all.try_acquire_owned().ok()?]));
            return Ok(taken.map(|taken| (taken, long_command)));
        }
        let Some(long_command) = self.long_places(1) else {
            return Ok(None);
        };
        let places = async {
            let of_account = of_account.acquire_owned().await?;
            let of_messages = [of_account, of_all.acquire_owned().await?];
            Ok::<_, AcquireError>((of_messages, long_command.await?))
        };
        let places = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Err(Halt::Stopping),
            () = self.visit.access.over() => return Err(Halt::SignedOut),
            places = timeout(IMAP_APPEND_PATIENCE, places) => places,
        };
        Ok(places.ok().and_then(Result::ok))
    }

    /// Takes the next bytes of the message. Says how the session ended if it
    /// did.
    pub(super) async fn take_part(&mut self, part: &[u8]) -> io::Result<Option<Ended>> {
        let Some(incoming) = &mut self.incoming else {
            return Ok(None);
        };
        let Message::Kept(kept) = &mut incoming.message else {
            self.wait_for_a_part();
            return Ok(None);
        };
        kept.header.look_at(part);
        let kept = tokio::select! {
            biased;
            () = self.visit.stop.cut.cancelled() => return Ok(Some(self.say_goodbye())),
            kept = kept.writer.append(part) => kept,
        };
        if let Err(error) = kept {
            incoming.message = Message::Refused(Refusal::Because(UNAVAILABLE));
            self.report(&error);
        }
        self.wait_for_a_part();
        Ok(None)
    }

    /// Gives the client the time to send more of the message, within what it
    /// has for the whole.
    fn wait_for_a_part(&mut self) {
        if let Some(incoming) = &self.incoming {
            let next = sleep(IMAP_APPEND_SILENCE_MAX).deadline();
            let deadline = next.min(incoming.until);
            self.visit.deadline.as_mut().reset(deadline);
        }
    }

    /// Ends `incoming` with what came after its message.
    pub(super) async fn end_append(
        &mut self,
        incoming: Incoming,
        received: Received,
    ) -> io::Result<Option<Ended>> {
        let Incoming {
            tag,
            in_utf8,
            message,
            ..
        } = incoming;
        let is_whole = match received {
            Received::Command(tail) => AppendHead::is_ended_by(in_utf8, &tail),
            // Several messages at once (RFC 3502) are not offered.
            Received::Literal
            | Received::Message { waits: true, .. }
            | Received::Full { waits: true, .. } => {
                self.commands.abandon();
                false
            }
            Received::InvalidFraming => {
                let why = "A bare CR or LF is not allowed";
                return Ok(Some(self.close_with(Event::InvalidFraming, why)));
            }
            Received::More | Received::Message { .. } | Received::Full { .. } => {
                return Ok(Some(
                    self.close_with(Event::CommandTooLong, "Command too long"),
                ));
            }
        };
        let refusal = match message {
            Message::Refused(refusal) => refusal,
            Message::Kept(_) if !is_whole => Refusal::Malformed,
            Message::Kept(kept)
                if kept.header.has_utf8 && !in_utf8 && self.form() != NameForm::Utf8 =>
            {
                // RFC 6855, section 4, and RFC 9755, section 4. RFC 9051 has
                // such headers.
                Refusal::Because(Answer::Borrowed(
                    "NO [CANNOT] The header is not in ASCII; enable IMAP4rev2 or UTF8=ACCEPT first",
                ))
            }
            Message::Kept(kept) => {
                let cut = self.visit.stop.cut.clone();
                let stored = tokio::select! {
                    biased;
                    () = cut.cancelled() => return Ok(Some(self.say_goodbye())),
                    stored = Box::pin(self.append(*kept)) => stored,
                };
                let answer = self.answer_to(stored)?;
                self.visit.session.settle(&mut self.output);
                match answer {
                    Ok(answer) => Refusal::Because(answer),
                    Err(ended) => return Ok(Some(ended)),
                }
            }
        };
        let turn = self.refuse_message(&tag, refusal);
        self.expect_command();
        Ok(match turn {
            Turn::Close(event) => {
                self.server.site.count(event);
                Some(Ended::ByServer)
            }
            _ => None,
        })
    }

    /// Puts the message in its Mailbox.
    async fn append(&mut self, kept: Kept) -> Result<Answer, Halt> {
        let Some(account) = self.visit.session.account() else {
            return Ok(Answer::Borrowed("NO Sign in first"));
        };
        let Kept {
            writer,
            room: _room,
            mailbox,
            supplied,
            flags,
            received_at_unix_ms,
            ..
        } = kept;
        let spooled = writer.finish().await?;
        let store = &self.server.store;
        let received_at_unix_ms = match received_at_unix_ms {
            Some(at) => at,
            None => store.wall_time_unix_ms()?,
        };
        let target = AppendTarget {
            actor: self.actor(account),
            account,
            mailbox: mailbox.id,
            keywords: flags.keywords,
            deleted: flags.deleted,
        };
        let message = AppendedBytes {
            received_at_unix_ms,
            size: spooled.size(),
            bytes: Box::new(spooled.reader()),
        };
        // Its size was looked at before it came.
        let size_max = spooled.size();
        let directory = &self.server.directory;
        let delivery = &self.server.delivery;
        let appended = delivery.append(store, directory, target, message, size_max);
        let answer = match appended.await {
            Ok(appended) => {
                if let Some(supplied) = supplied {
                    let key = MailboxKey::Id(mailbox.id);
                    self.tell_renamed(account, key, &supplied).await;
                }
                let uid_validity = mailbox.uid_validity;
                format!("OK [APPENDUID {uid_validity} {}] Added", appended.uid).into()
            }
            Err(AppendError::TooLarge) => TOO_BIG,
            Err(AppendError::NoSuchMailbox) => TRY_CREATE,
            Err(AppendError::TooManyKeywords) => TOO_MANY_KEYWORDS,
            Err(AppendError::Delivery(error)) => {
                let refused = match &error {
                    DeliveryError::NotStored(error) => error.mailbox_refusal().and_then(refusal),
                    _ => None,
                };
                match refused {
                    Some(refused) => refused.answer(),
                    None => {
                        self.report(&error);
                        UNAVAILABLE
                    }
                }
            }
        };
        self.catch_up(Removals::Told).await?;
        Ok(answer)
    }
}
