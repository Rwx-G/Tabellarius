//! Reads what a peer sends, writes the answers, and ends the session.

use std::future::{Future, pending, poll_fn};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tabellarius_store::StoreError;
use tabellarius_types::limits::{
    DRAIN_LINGER, IMAP_COMMAND_TIMEOUT, IMAP_IDLE_TIMEOUT, IMAP_LINGER, IMAP_LONG_COMMAND_TIMEOUT,
    IMAP_SIGN_IN_TIMEOUT, IMAP_STRANGER_COMMAND_MAX_BYTES, SESSION_READ_BUFFER_BYTES,
    SESSION_WRITE_BUFFER_BYTES,
};
use tabellarius_types::peer::Peer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::capability::Stage;
use crate::credential::SignInAttempt;
use crate::receiver::{CommandReceiver, ReadBuffer, Received};
use crate::server::{Event, Server, SignIn, SignInFailure, SignedIn, Until};
use crate::session::{Selected, Session, Turn, line};

use append::{Begun, Incoming};
use idle::Idling;

mod append;
mod arrangement;
mod fetch;
mod idle;
mod list;
mod mail;
mod message;
mod resync;
mod revision;
mod search;

use mail::Removals;

/// What a peer is told, and nothing else, when the server has no room for its
/// connection in plaintext.
pub const TURNED_AWAY: &[u8] = b"* BYE Too many connections; come back later\r\n";

/// One connection, from its opening on: the time its peer has to sign in runs
/// from [`Visit::new`], so it is made before a handshake.
pub struct Visit {
    peer: Peer,
    /// Dropped once the peer signed in.
    stranger: Option<Box<dyn Send>>,
    session: Session,
    is_greeted: bool,
    /// When the peer has to have signed in, then sent its next command.
    deadline: Pin<Box<Sleep>>,
    access: Access,
    stop: Stop,
}

impl Visit {
    /// The visit of `peer`. `stranger` is dropped as soon as the peer signs
    /// in, or with the session: it is its place among those that did not.
    ///
    /// Once `goodbye` is cancelled the peer is told and the session ends, at
    /// once unless a sign-in or a command on Mailboxes is under way, which is
    /// answered first. `cut` is cancelled after it, when the caller waits for no
    /// peer any more: what is under way is then given up, and the peer told so
    /// by one write that waits for nothing.
    pub fn new(
        peer: Peer,
        stranger: impl Send + 'static,
        goodbye: CancellationToken,
        cut: CancellationToken,
    ) -> Self {
        Self {
            peer,
            stranger: Some(Box::new(stranger)),
            session: Session::new(),
            is_greeted: false,
            deadline: Box::pin(sleep(IMAP_SIGN_IN_TIMEOUT)),
            access: Access::None,
            stop: Stop { goodbye, cut },
        }
    }

    /// What `handshake` gives, or nothing when it is given up: the server
    /// stops, the peer had its time to sign in, or the code failed. The last
    /// two are counted. The connection is then to be closed.
    pub async fn encrypt<T>(
        &mut self,
        server: &Server,
        handshake: impl Future<Output = T>,
    ) -> Option<T> {
        let event = tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => return None,
            () = &mut self.deadline => Event::TimedOut,
            made = unless_panic(handshake) => match made {
                Some(made) => return Some(made),
                None => Event::SessionPanicked,
            },
        };
        contain(|| server.site.count(event));
        None
    }
}

/// Serves `visit` over `stream`, a connection in plaintext, until one of its
/// ends closes it, or until the peer was told to start the handshake: both
/// are given back then, for the caller to make it through [`Visit::encrypt`]
/// and go on with [`serve`]. Nobody can sign in here.
///
/// It returns for a panic too, once the peer was told: only this session
/// ends.
pub async fn serve_plaintext<S>(
    stream: S,
    mut visit: Visit,
    server: &Arc<Server>,
) -> Option<(S, Visit)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = Connection::new(stream, &mut visit, server, None)
        .run()
        .await?;
    Some((stream, visit))
}

/// Serves `visit` over `stream`, a connection protected by TLS, to its end.
/// The peer is greeted unless [`serve_plaintext`] did it, and signs in through
/// `sign_in`, which is asked for nobody else.
///
/// It returns for a panic too, once the peer was told: only this session
/// ends, and its place among those of its account is free.
pub async fn serve<S>(stream: S, mut visit: Visit, server: &Arc<Server>, sign_in: &dyn SignIn)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    visit.session.encrypt();
    // `STARTTLS` is refused here, so nothing is given back.
    let _ = Connection::new(stream, &mut visit, server, Some(sign_in))
        .run()
        .await;
    if let Some(account) = visit.session.account() {
        contain(|| {
            let account = server.site.account_pseudonym(account);
            let client = &visit.session.client;
            tracing::info!(
                account,
                client = client.name,
                version = client.version,
                "IMAP session ended"
            );
        });
    }
}

/// How the server stops, as [`Visit::new`] says.
struct Stop {
    goodbye: CancellationToken,
    cut: CancellationToken,
}

/// Whether a session may go on with what its peer signed in with.
enum Access {
    /// The peer did not sign in: there is nothing to take back.
    None,
    Until(Until),
    Over,
}

impl Access {
    /// Waits until it is over. Nothing is lost when this is dropped.
    async fn over(&mut self) {
        match self {
            Access::None => pending().await,
            Access::Until(until) => until.await,
            Access::Over => return,
        }
        *self = Access::Over;
    }

    fn is_over(&mut self) -> bool {
        let mut context = Context::from_waker(Waker::noop());
        pin!(self.over()).poll(&mut context).is_ready()
    }
}

/// How a session ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The peer left, or does not read any more.
    ByPeer,
    /// The peer said `LOGOUT`.
    WithLogout,
    /// The server closes: the peer may be sending still.
    ByServer,
    /// The peer was told to start the handshake.
    InPlaintext,
}

/// What came of waiting for the peer.
enum Waited {
    /// So many bytes; none once the peer closed its side.
    Read(usize),
    TooLong,
    SignedOut,
    Stopping,
    /// Something was committed for the account of a session in `IDLE`, or
    /// nothing will be any more.
    Changed(Result<(), StoreError>),
}

/// Whether the peer read the answers in time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flushed {
    InTime,
    Late,
}

const READ_BUFFER: usize = SESSION_READ_BUFFER_BYTES as usize;
const WRITE_BUFFER: usize = SESSION_WRITE_BUFFER_BYTES as usize;

struct Connection<'a, S> {
    stream: S,
    visit: &'a mut Visit,
    server: &'a Arc<Server>,
    /// None in plaintext.
    sign_in: Option<&'a dyn SignIn>,
    commands: CommandReceiver,
    /// Held by a command longer than a stranger may send: its place among
    /// those of the account, and among all.
    long_command: Option<[OwnedSemaphorePermit; 2]>,
    /// The same for an answer longer than a write, until it is sent.
    long_answer: Option<[OwnedSemaphorePermit; 2]>,
    /// The `APPEND` whose message comes.
    incoming: Option<Box<Incoming>>,
    /// The `IDLE` whose client waits.
    idling: Option<Box<Idling>>,
    /// Whether the deadline is that of the command that comes.
    is_command_timed: bool,
    /// The answers not sent yet.
    output: Vec<u8>,
    unfinished: Unfinished,
}

/// How much of an answer whose end is not known yet the client may have: it
/// takes whatever comes next for the rest of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unfinished {
    /// Every answer is whole.
    No,
    /// Nothing of the one that starts there in what waits to be sent.
    From(usize),
    /// Some of it.
    Sent,
}

impl<'a, S: AsyncRead + AsyncWrite + Unpin> Connection<'a, S> {
    fn new(
        stream: S,
        visit: &'a mut Visit,
        server: &'a Arc<Server>,
        sign_in: Option<&'a dyn SignIn>,
    ) -> Self {
        Self {
            stream,
            visit,
            server,
            sign_in,
            commands: CommandReceiver::new(IMAP_STRANGER_COMMAND_MAX_BYTES),
            long_command: None,
            long_answer: None,
            incoming: None,
            idling: None,
            is_command_timed: false,
            output: Vec::new(),
            unfinished: Unfinished::No,
        }
    }

    /// Serves the peer to the end, or gives the stream back once the peer was
    /// told to start the handshake.
    async fn run(mut self) -> Option<S> {
        let ended = match unless_panic(self.converse()).await {
            Some(Ok(Ended::InPlaintext)) => return Some(self.stream),
            Some(Ok(ended)) => ended,
            // The stream failed: nobody is left to answer.
            Some(Err(_)) => Ended::ByPeer,
            None => {
                // The counters may be what fails.
                contain(|| self.server.site.count(Event::SessionPanicked));
                self.last_words("Internal error");
                Ended::ByServer
            }
        };
        self.close(ended).await;
        None
    }

    async fn converse(&mut self) -> io::Result<Ended> {
        if !std::mem::replace(&mut self.visit.is_greeted, true) {
            self.visit.session.greet(&mut self.output);
        }
        let mut buffer = ReadBuffer::new(READ_BUFFER);
        loop {
            let waited = match self.flush().await? {
                Flushed::InTime => self.wait(buffer.whole()).await?,
                Flushed::Late => Waited::TooLong,
            };
            let read = match waited {
                Waited::Read(0) => return Ok(Ended::ByPeer),
                Waited::Read(read) => read,
                Waited::TooLong => return Ok(self.close_late()),
                Waited::SignedOut => return Ok(self.sign_out()),
                Waited::Stopping => return Ok(self.say_goodbye()),
                Waited::Changed(changed) => match self.tell_idle(changed).await? {
                    None => continue,
                    Some(ended) => return Ok(ended),
                },
            };
            let mut bytes = buffer.read(read);
            // A step may be left to tell once every byte was taken.
            loop {
                // The commands sent ahead start nothing any more.
                if self.visit.stop.goodbye.is_cancelled() {
                    return Ok(self.say_goodbye());
                }
                if self.visit.access.is_over() {
                    return Ok(self.sign_out());
                }
                if let Some(part) = self.commands.message_part(&mut bytes) {
                    if let Some(ended) = self.take_part(part).await? {
                        return Ok(ended);
                    }
                    continue;
                }
                let received = self.commands.receive(&mut bytes);
                if received == Received::More {
                    break;
                }
                if let Some(ended) = self.take(received, bytes.is_empty()).await? {
                    return Ok(ended);
                }
                // Whatever the next command waits for, whoever has it may wait
                // for the places of a long answer.
                let is_to_send = self.output.len() >= WRITE_BUFFER || self.long_answer.is_some();
                if is_to_send && self.flush().await? == Flushed::Late {
                    return Ok(self.close_late());
                }
            }
            buffer.wipe(read);
        }
    }

    /// Goes on with what came of the bytes read, of which some are left unless
    /// `is_all_taken`. Says how the session ended if it did.
    async fn take(&mut self, received: Received, is_all_taken: bool) -> io::Result<Option<Ended>> {
        let mut start = self.output.len();
        if let Some(incoming) = self.incoming.take() {
            return self.end_append(*incoming, received).await;
        }
        if let Some(idling) = self.idling.take() {
            return self.end_idle(*idling, received).await;
        }
        let removals = Removals::after(match &received {
            Received::Command(command) => command,
            _ => self.commands.so_far(),
        });
        let session = &mut self.visit.session;
        let turn = match received {
            Received::More => return Ok(None),
            Received::Message { length, waits } => match self.begin_append(length, waits).await? {
                Begun::Coming => return Ok(None),
                Begun::Refused { turn, start: at } => {
                    start = at;
                    turn
                }
                Begun::Ended(ended) => return Ok(Some(ended)),
            },
            Received::Literal => {
                match session.refuse_literal(self.commands.so_far(), &mut self.output) {
                    Some(turn) => {
                        self.commands.abandon();
                        turn
                    }
                    None => {
                        line(&mut self.output, "+ Go on");
                        self.commands.accept_literal();
                        return Ok(None);
                    }
                }
            }
            Received::Full { needed, waits } if needed <= session.longest_command() => {
                // A literal nobody takes does not wait for a place first.
                let refused = if waits {
                    session.refuse_literal(self.commands.so_far(), &mut self.output)
                } else {
                    None
                };
                let Some(turn) = refused else {
                    return self.make_room().await;
                };
                self.commands.abandon();
                turn
            }
            Received::Full { waits: true, .. } => {
                self.server.site.count(Event::LiteralTooLarge);
                let turn = session.refuse_size(self.commands.so_far(), &mut self.output);
                self.commands.abandon();
                turn
            }
            Received::Full { waits: false, .. } => {
                return Ok(Some(
                    self.close_with(Event::CommandTooLong, "Command too long"),
                ));
            }
            Received::InvalidFraming => {
                let why = "A bare CR or LF is not allowed";
                return Ok(Some(self.close_with(Event::InvalidFraming, why)));
            }
            Received::Command(command) => session.answer(&command, &mut self.output),
        };
        let turn = match turn {
            Turn::SignIn { tag, attempt } => match self.sign_in(&tag, attempt).await? {
                Ok(turn) => turn,
                Err(ended) => return Ok(Some(ended)),
            },
            Turn::Mail { tag, command } => match self.work(&tag, command, removals).await? {
                None => Turn::Next,
                Some(ended) => return Ok(Some(ended)),
            },
            // Whatever the command was, its client is told what changed.
            Turn::Next if matches!(self.visit.session.selected, Selected::Open(_)) => {
                match self.keep_up(start, removals).await? {
                    None => Turn::Next,
                    Some(ended) => return Ok(Some(ended)),
                }
            }
            turn => turn,
        };
        self.expect_command();
        Ok(match turn {
            Turn::Next | Turn::SignIn { .. } | Turn::Mail { .. } => None,
            Turn::Idle { tag } => self.start_idle(tag).await?,
            Turn::Challenged => {
                self.commands.expect_response();
                None
            }
            Turn::StartTls { tag } => Some(self.start_tls(&tag, is_all_taken).await?),
            Turn::Logout => Some(Ended::WithLogout),
            Turn::Close(event) => {
                self.server.site.count(event);
                Some(Ended::ByServer)
            }
        })
    }

    /// Has the next command start, with the time and the room of one.
    fn expect_command(&mut self) {
        self.long_command = None;
        self.commands.set_room(IMAP_STRANGER_COMMAND_MAX_BYTES);
        self.is_command_timed = false;
        if self.visit.session.stage() == Stage::SignedIn {
            self.visit.deadline.set(sleep(IMAP_IDLE_TIMEOUT));
        }
    }

    /// Times the command that began, of a peer that signed in: one that did
    /// not has less than that for all it does.
    fn time_command(&mut self) {
        if self.visit.session.stage() == Stage::SignedIn
            && self.commands.has_begun()
            && !self.is_command_timed
        {
            self.is_command_timed = true;
            self.visit.deadline.set(sleep(IMAP_COMMAND_TIMEOUT));
        }
    }

    /// Waits until the command may take all the room its peer has a right to,
    /// then gives it [`IMAP_LONG_COMMAND_TIMEOUT`] to come: whatever it waited
    /// is not on its time. Nothing is read meanwhile. Says how the session
    /// ended if it did.
    async fn make_room(&mut self) -> io::Result<Option<Ended>> {
        // The answers to the commands before do not wait with this one.
        if self.flush().await? == Flushed::Late {
            return Ok(Some(self.close_late()));
        }
        let Some(places) = self.long_places(1) else {
            // A stranger has all its room from the start.
            return Ok(None);
        };
        let places = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Ok(Some(self.say_goodbye())),
            () = self.visit.access.over() => return Ok(Some(self.sign_out())),
            () = sleep(IMAP_COMMAND_TIMEOUT) => return Ok(Some(self.close_late())),
            places = places => places,
        };
        // Nobody closes the semaphores.
        self.long_command = places.ok();
        self.commands.set_room(self.visit.session.longest_command());
        self.is_command_timed = true;
        self.visit.deadline.set(sleep(IMAP_LONG_COMMAND_TIMEOUT));
        Ok(None)
    }

    /// Waits for `count` places among the long commands: of the share of the
    /// account first, since whoever waits for it holds no place the others
    /// could have. Nothing for a stranger, who has none.
    fn long_places(
        &self,
        count: u32,
    ) -> Option<impl Future<Output = Result<[OwnedSemaphorePermit; 2], AcquireError>> + use<S>>
    {
        let place = self.visit.session.place.as_ref()?;
        let of_account = Arc::clone(&place.long_commands);
        let of_all = Arc::clone(&self.server.long_commands);
        Some(async move {
            let of_account = of_account.acquire_many_owned(count).await?;
            Ok([of_account, of_all.acquire_many_owned(count).await?])
        })
    }

    /// Answers a sign-in, or ends the session when there is no time to.
    async fn sign_in(
        &mut self,
        tag: &str,
        attempt: SignInAttempt,
    ) -> io::Result<Result<Turn, Ended>> {
        // The answers to the commands before do not wait with this one.
        if self.flush().await? == Flushed::Late {
            return Ok(Err(self.close_late()));
        }
        let answer = match (attempt, self.sign_in) {
            (SignInAttempt::With(credential), Some(sign_in)) => {
                let peer = self.visit.peer.clone();
                let answer = sign_in.sign_in(credential, peer);
                tokio::select! {
                    biased;
                    () = self.visit.stop.cut.cancelled() => return Ok(Err(self.say_goodbye())),
                    answer = answer => answer,
                    () = &mut self.visit.deadline => return Ok(Err(self.close_late())),
                }
            }
            // The session refuses every attempt in plaintext before this.
            (SignInAttempt::Hopeless, _) | (_, None) => Err(SignInFailure::Refused),
        };
        let session = &mut self.visit.session;
        let SignedIn { account, until } = match answer {
            Ok(signed_in) => signed_in,
            Err(SignInFailure::Refused) => {
                self.server.site.count(Event::SignInRefused);
                return Ok(Ok(session.fail_sign_in(tag, &mut self.output)));
            }
            Err(SignInFailure::Unavailable) => {
                self.server.site.count(Event::SignInUnavailable);
                return Ok(Ok(session.put_off_sign_in(tag, &mut self.output)));
            }
            Err(SignInFailure::Limited { wait }) => {
                self.server.site.count(Event::SignInLimited);
                return Ok(Ok(session.limit_sign_in(tag, wait, &mut self.output)));
            }
        };
        let turn = session.sign_in(tag, self.server.sessions.enter(account), &mut self.output);
        if session.stage() == Stage::SignedIn {
            self.visit.stranger = None;
            self.visit.access = Access::Until(until);
            self.commands.take_messages();
        }
        Ok(Ok(turn))
    }

    fn say_goodbye(&mut self) -> Ended {
        self.last_words("The server is stopping");
        Ended::ByServer
    }

    /// Says why the session ends, unless the client would take it for the rest
    /// of a message.
    fn last_words(&mut self, why: &str) {
        match self.unfinished {
            Unfinished::No => {}
            Unfinished::From(start) => self.output.truncate(start),
            Unfinished::Sent => return,
        }
        line(&mut self.output, &format!("* BYE {why}"));
    }

    fn sign_out(&mut self) -> Ended {
        self.close_with(Event::SignedOut, "This sign-in was taken back")
    }

    fn close_late(&mut self) -> Ended {
        self.close_with(Event::TimedOut, "Too late")
    }

    fn close_with(&mut self, event: Event, why: &str) -> Ended {
        self.server.site.count(event);
        self.last_words(why);
        Ended::ByServer
    }

    /// Tells the peer to start the handshake, unless bytes of it are there
    /// already: they were not protected, whoever wrote them, and are no
    /// handshake.
    ///
    /// This finds what a peer that does not wait usually sends, not all of
    /// it: a socket may have bytes it does not show yet. Whatever is missed
    /// here goes to the handshake, which fails on it, and never to the
    /// commands: that is what keeps them from running, not this check.
    async fn start_tls(&mut self, tag: &str, is_all_taken: bool) -> io::Result<Ended> {
        // Those to the commands before are due whatever comes next.
        if self.flush().await? == Flushed::Late {
            return Ok(self.close_late());
        }
        let more = if is_all_taken {
            self.read_at_once().await?
        } else {
            None
        };
        if more == Some(0) {
            return Ok(Ended::ByPeer);
        }
        if !is_all_taken || more.is_some() {
            let why = "Nothing may follow STARTTLS";
            return Ok(self.close_with(Event::BytesBeforeTls, why));
        }
        line(&mut self.output, &format!("{tag} OK Begin the handshake"));
        if self.flush().await? == Flushed::Late {
            return Ok(self.close_late());
        }
        Ok(Ended::InPlaintext)
    }

    /// Reads a byte if the stream shows one now, or its end.
    async fn read_at_once(&mut self) -> io::Result<Option<usize>> {
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        poll_fn(|context| {
            let polled = Pin::new(&mut self.stream).poll_read(context, &mut read);
            Poll::Ready(match polled {
                Poll::Ready(result) => result.map(|()| Some(read.filled().len())),
                Poll::Pending => Ok(None),
            })
        })
        .await
    }

    /// Waits for the peer to send something. The read comes last: a peer whose
    /// bytes are always there would have neither the stop, nor the end of its
    /// sign-in, nor its deadline looked at.
    async fn wait(&mut self, buffer: &mut [u8]) -> io::Result<Waited> {
        self.time_command();
        let changed = async {
            match &mut self.idling {
                Some(idling) => idling.changed().await,
                None => pending().await,
            }
        };
        tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => Ok(Waited::Stopping),
            () = self.visit.access.over() => Ok(Waited::SignedOut),
            () = &mut self.visit.deadline => Ok(Waited::TooLong),
            changed = changed => Ok(Waited::Changed(changed)),
            read = self.stream.read(buffer) => Ok(Waited::Read(read?)),
        }
    }

    /// Sends the answers that wait. A peer that does not read them loses its
    /// session.
    async fn flush(&mut self) -> io::Result<Flushed> {
        if self.output.is_empty() {
            return Ok(Flushed::InTime);
        }
        if self.unfinished != Unfinished::No {
            self.unfinished = Unfinished::Sent;
        }
        let sent = send(
            &mut self.stream,
            &mut self.output,
            IMAP_COMMAND_TIMEOUT,
            &self.visit.stop,
            &mut self.visit.access,
        );
        let sent = tokio::select! {
            biased;
            () = &mut self.visit.deadline => return Ok(Flushed::Late),
            sent = sent => sent,
        };
        // A peer that reads nothing is cut without a word.
        if sent.is_err() && !self.visit.stop.goodbye.is_cancelled() && self.visit.access.is_over() {
            self.server.site.count(Event::SignedOut);
        }
        let flushed = sent?;
        if self.output.is_empty() {
            // A session that waits keeps no room for answers.
            self.output = Vec::new();
            self.long_answer = None;
        }
        Ok(flushed)
    }

    async fn close(mut self, ended: Ended) {
        if ended == Ended::ByPeer {
            return;
        }
        // The time to read the last answer is the same for every end.
        self.visit.access = Access::Over;
        let stop = &self.visit.stop;
        let access = &mut self.visit.access;
        let sent = send(
            &mut self.stream,
            &mut self.output,
            IMAP_LINGER,
            stop,
            access,
        );
        if !matches!(sent.await, Ok(Flushed::InTime)) {
            return;
        }
        let farewell = async {
            if self.stream.shutdown().await.is_err() || ended == Ended::WithLogout {
                return;
            }
            // Closed with bytes unread, a socket may drop the last answer
            // before the peer has it.
            let mut unread = ReadBuffer::new(READ_BUFFER);
            while matches!(self.stream.read(unread.whole()).await, Ok(1..)) {}
        };
        // The peer has had its time, or as much as is there at the cut.
        tokio::select! {
            biased;
            _ = timeout(IMAP_LINGER, farewell) => {}
            () = stop.cut.cancelled() => {}
            () = async {
                stop.goodbye.cancelled().await;
                sleep(DRAIN_LINGER).await;
            } => {}
        }
    }
}

/// Writes `output` to `stream`, and takes what was written off it, so that
/// another answer can still follow when this is given up. The peer has
/// `limit` to read it. Once the server stops or `access` is over it has
/// [`IMAP_LINGER`], and at the cut no time but for what is written at once:
/// past that the stream counts as failed, since the end is why, not the peer.
async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    output: &mut Vec<u8>,
    limit: Duration,
    stop: &Stop,
    access: &mut Access,
) -> io::Result<Flushed> {
    let sent = async {
        while !output.is_empty() {
            let written = stream.write(output).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            output.drain(..written);
        }
        stream.flush().await
    };
    let stopped = async {
        tokio::select! {
            () = stop.goodbye.cancelled() => {}
            () = access.over() => {}
        }
        tokio::select! {
            () = stop.cut.cancelled() => {}
            () = sleep(IMAP_LINGER) => {}
        }
    };
    tokio::select! {
        biased;
        sent = timeout(limit, sent) => match sent {
            Ok(sent) => sent.map(|()| Flushed::InTime),
            Err(_) => Ok(Flushed::Late),
        },
        () = stopped => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Does what may fail without a panic of it reaching the caller.
fn contain(act: impl FnOnce()) {
    // It was reported where it happened, and what it touched is not used
    // again.
    let _ = catch_unwind(AssertUnwindSafe(act));
}

/// What `future` gives, or `None` if it panics.
async fn unless_panic<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    poll_fn(|context| {
        // What the future left half done is its session, which ends.
        match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(context))) {
            Ok(Poll::Ready(output)) => Poll::Ready(Some(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(None),
        }
    })
    .await
}
