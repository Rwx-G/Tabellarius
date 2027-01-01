//! Reads what a peer sends, writes the replies, and ends the session.

use std::future::{Future, poll_fn};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{Error, Request};
use tabellarius_tls::{Accepted, HandshakeError, Negotiated, ServerStream, Serves};
use tabellarius_types::limits::{
    DRAIN_LINGER, SESSION_READ_BUFFER_BYTES, SESSION_WRITE_BUFFER_BYTES, SMTP_COMMAND_TIMEOUT,
    SMTP_DATA_READ_TIMEOUT, SMTP_GREETING_WAIT, SMTP_GUESS_WAIT, SMTP_LINGER,
    SMTP_LISTING_WAIT_MAX, SMTP_SESSION_TIMEOUT,
};
use tabellarius_types::peer::Peer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::extension::LONGEST_COMMAND_LINE;
use crate::reply::Reply;
use crate::server::{Event, Server};
use crate::session::{Place, Session, Turn, contain};

/// What a peer is told, and nothing else, when the server has no room for its
/// connection.
pub const TURNED_AWAY: &[u8] = b"421 4.7.0 Too many connections; come back later\r\n";

/// Serves the session of `peer` over `stream` until one of them ends it, or
/// `goodbye` is cancelled: a message under way is then received and answered
/// first, nothing else is, and the peer is told. A TLS handshake under way is
/// dropped.
///
/// `cut` is cancelled after `goodbye`, when the caller waits for no peer any
/// more. A message whose end did not come is then given up, and the peer told
/// so by one write that waits for nothing: one that has bytes under way may
/// find the connection closed instead. A message handed to the delivery still
/// gets the answer of the delivery, so whoever cancels `cut` sees to it that
/// the deliveries end.
///
/// `stream` is the connection in plaintext. After `STARTTLS` the session goes
/// on over TLS on it, for the whole of what is left; a handshake that fails
/// ends it.
///
/// `peer` is what [`TrustedRelays::peer`] says of the address of the
/// connection with the list in force when it opened. The caps on connections
/// are looked at before; the session holds every other limit.
///
/// The caller counts the connection until this returns, not until the peer
/// leaves: a peer whose refusal waits ([`SMTP_GUESS_WAIT`]) keeps its place to
/// the end of the wait, there or not. Guessing would else cost it a
/// connection and no time.
///
/// It returns for a panic too, once the peer has a `421`: only this session
/// ends. When the future is dropped, a message under way is not stored,
/// unless its delivery had come to its commit.
///
/// The session holds [`SMTP_SESSION_BYTES`] at most, the text of its message
/// aside.
///
/// [`SMTP_GUESS_WAIT`]: tabellarius_types::limits::SMTP_GUESS_WAIT
/// [`SMTP_SESSION_BYTES`]: tabellarius_types::limits::SMTP_SESSION_BYTES
/// [`TrustedRelays::peer`]: tabellarius_types::peer::TrustedRelays::peer
pub async fn serve<S>(
    stream: S,
    peer: Peer,
    server: Arc<Server>,
    goodbye: CancellationToken,
    cut: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    server.guesses.forget();
    let _place = server.open.enter();
    let session = Session::new(Arc::clone(&server), peer);
    let session_deadline = Box::pin(sleep(SMTP_SESSION_TIMEOUT));
    let stop = Stop { goodbye, cut };
    let connection = Connection::new(stream, session, session_deadline, stop);
    if let Some(connection) = connection.run().await
        && let Some(encrypted) = connection.encrypt().await
    {
        // `STARTTLS` is refused from here on.
        encrypted.run().await;
    }
}

/// How the server stops, as [`serve`] says.
struct Stop {
    goodbye: CancellationToken,
    cut: CancellationToken,
}

/// How a session ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The peer left, or does not read any more.
    ByPeer,
    /// The peer said `QUIT`.
    WithQuit,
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
    Stopping,
}

/// Whether the peer read the replies in time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flushed {
    InTime,
    Late,
}

/// What ended the wait before a reply.
enum Held {
    /// The wait is over.
    Out,
    TooLong,
    Stopping,
}

const READ_BUFFER: usize = SESSION_READ_BUFFER_BYTES as usize;
const WRITE_BUFFER: usize = SESSION_WRITE_BUFFER_BYTES as usize;

struct Connection<S> {
    stream: S,
    session: Session,
    commands: RequestReceiver,
    /// The replies not sent yet.
    output: Vec<u8>,
    /// When the command line waited for has to be whole.
    line_deadline: Option<Pin<Box<Sleep>>>,
    /// When the next message has to be stored.
    session_deadline: Pin<Box<Sleep>>,
    stop: Stop,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    fn new(stream: S, session: Session, session_deadline: Pin<Box<Sleep>>, stop: Stop) -> Self {
        Self {
            stream,
            session,
            commands: RequestReceiver::new(LONGEST_COMMAND_LINE),
            output: Vec::new(),
            line_deadline: None,
            session_deadline,
            stop,
        }
    }

    /// Serves the peer to the end, or gives the connection back once the
    /// peer was told to start the handshake.
    async fn run(mut self) -> Option<Self> {
        let ended = match unless_panic(self.converse()).await {
            Some(Ok(Ended::InPlaintext)) => return Some(self),
            Some(Ok(ended)) => ended,
            // The stream failed: nobody is left to answer.
            Some(Err(_)) => Ended::ByPeer,
            None => {
                // The counters or the logs may be what fails.
                contain(|| self.session.panicked());
                contain(|| self.session.server.site.count(Event::SessionPanicked));
                match Reply::BROKEN.write(&mut self.output) {
                    Ok(()) => Ended::ByServer,
                    Err(_) => Ended::ByPeer,
                }
            }
        };
        contain(|| self.session.give_up());
        self.close(ended).await;
        None
    }

    /// Makes the handshake. Only the session and its deadline go on after
    /// it: nothing read in plaintext does. One that fails is not answered:
    /// the peer does not read plaintext any more.
    async fn encrypt(self) -> Option<Connection<Box<ServerStream<S>>>> {
        let Self {
            stream,
            mut session,
            mut session_deadline,
            stop,
            ..
        } = self;
        let server = session.server.clone();
        let handshake = async {
            let mail_host = server.site.mail_host();
            let serves = Serves::Smtp {
                mail_host: &mail_host,
            };
            tokio::select! {
                biased;
                () = stop.goodbye.cancelled() => Err(None),
                () = &mut session_deadline => Err(Some(Event::TimedOut)),
                accepted = server.tls.accept(stream, serves) => match accepted {
                    Ok(Accepted::Stream(stream)) => {
                        let tls = Negotiated::of(&stream).ok_or(Some(Event::HandshakeFailed))?;
                        Ok((stream, tls))
                    }
                    Ok(Accepted::Challenge) => Err(Some(Event::HandshakeFailed)),
                    Err(error) => {
                        if server.tls.is_fault_to_log(serves, &error) {
                            // It names no peer: whoever connects runs into it.
                            tracing::error!(
                                %error,
                                "a TLS handshake of SMTP cannot be made; for a while, the metric of the failed handshakes alone counts the next ones"
                            );
                        }
                        Err(Some(event_of_failure(&error)))
                    }
                },
            }
        };
        let event = match unless_panic(handshake).await {
            Some(Ok((stream, tls))) => {
                session.encrypt(tls);
                let encrypted = Connection::new(stream, session, session_deadline, stop);
                return Some(encrypted);
            }
            Some(Err(event)) => event,
            None => {
                contain(|| session.panicked());
                Some(Event::SessionPanicked)
            }
        };
        if let Some(event) = event {
            contain(|| server.site.count(event));
        }
        None
    }

    async fn converse(&mut self) -> io::Result<Ended> {
        let mut buffer = vec![0; READ_BUFFER];
        // What came before the greeting.
        let mut early = 0;
        if !self.session.is_encrypted() {
            match self.let_talk_early(&mut buffer).await? {
                Some(Waited::Read(0)) => return Ok(Ended::ByPeer),
                Some(Waited::Read(read)) => early = read,
                Some(Waited::Stopping) => return self.say_goodbye(),
                Some(Waited::TooLong) | None => {}
            }
            self.session.greeting().write(&mut self.output)?;
        }
        loop {
            let waited = match self.flush().await? {
                Flushed::InTime if early > 0 => Waited::Read(std::mem::take(&mut early)),
                Flushed::InTime => self.wait(&mut buffer).await?,
                Flushed::Late => Waited::TooLong,
            };
            let read = match waited {
                Waited::Read(0) => return Ok(Ended::ByPeer),
                Waited::Read(read) => read,
                Waited::TooLong => return self.close_late(),
                Waited::Stopping => return self.say_goodbye(),
            };
            let mut bytes = buffer[..read].iter();
            while !bytes.as_slice().is_empty() {
                // The commands sent ahead start nothing any more.
                if self.stop.goodbye.is_cancelled() && !self.session.is_receiving() {
                    return self.say_goodbye();
                }
                let mut turn = self.take(&mut bytes).await?;
                if turn == Turn::WaitForLists {
                    // The replies before are not what has to wait.
                    if self.flush().await? == Flushed::Late {
                        return self.close_late();
                    }
                    match self.wait_for_lists().await {
                        Held::Out => turn = self.session.go_on(),
                        Held::TooLong => return self.close_late(),
                        Held::Stopping => return self.say_goodbye(),
                    }
                }
                if std::mem::take(&mut self.session.has_to_wait) {
                    // The replies before are not what has to wait.
                    if self.flush().await? == Flushed::Late {
                        return self.close_late();
                    }
                    match self.hold().await {
                        Held::Out => {}
                        Held::TooLong => return self.close_late(),
                        Held::Stopping => return self.say_goodbye(),
                    }
                }
                let is_waited_for = match turn {
                    // The lists are waited for once.
                    Turn::Quiet | Turn::WaitForLists => false,
                    Turn::Written => true,
                    Turn::Reply(reply) => {
                        reply.write(&mut self.output)?;
                        false
                    }
                    Turn::ReplyNow(reply) => {
                        reply.write(&mut self.output)?;
                        true
                    }
                    Turn::Stored(reply) => {
                        self.session_deadline.set(sleep(SMTP_SESSION_TIMEOUT));
                        reply.write(&mut self.output)?;
                        true
                    }
                    Turn::Close(reply, event) => return self.close_with(&reply, event),
                    Turn::StartTls => return self.start_tls(bytes.as_slice().is_empty()).await,
                    Turn::Quit => {
                        Reply::GOODBYE.write(&mut self.output)?;
                        return Ok(Ended::WithQuit);
                    }
                };
                if (is_waited_for || self.output.len() >= WRITE_BUFFER)
                    && self.flush().await? == Flushed::Late
                {
                    return self.close_late();
                }
            }
        }
    }

    fn say_goodbye(&mut self) -> io::Result<Ended> {
        let reply = self.session.last_reply(Reply::STOPPING);
        reply.write(&mut self.output)?;
        Ok(Ended::ByServer)
    }

    fn close_late(&mut self) -> io::Result<Ended> {
        let reply = self.session.last_reply(Reply::TIMED_OUT);
        self.close_with(&reply, Event::TimedOut)
    }

    fn close_with(&mut self, reply: &Reply, event: Event) -> io::Result<Ended> {
        self.session.server.site.count(event);
        reply.write(&mut self.output)?;
        Ok(Ended::ByServer)
    }

    /// Reads into `buffer` what a peer to judge says before it is greeted, if it
    /// does within [`SMTP_GREETING_WAIT`]. None for a peer that is not waited
    /// for.
    async fn let_talk_early(&mut self, buffer: &mut [u8]) -> io::Result<Option<Waited>> {
        if !self.session.is_to_wait_for_talk() {
            return Ok(None);
        }
        let waited = tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Waited::Stopping,
            read = self.stream.read(buffer) => Waited::Read(read?),
            () = sleep(SMTP_GREETING_WAIT) => Waited::TooLong,
        };
        if matches!(waited, Waited::Read(1..)) {
            self.session.talked_early();
        }
        Ok(Some(waited))
    }

    /// Lets the lists that refuse clients answer, for [`SMTP_LISTING_WAIT_MAX`]
    /// at most. Nothing is read meanwhile.
    async fn wait_for_lists(&mut self) -> Held {
        let Some(check) = self.session.client_check() else {
            return Held::Out;
        };
        tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Held::Stopping,
            () = &mut self.session_deadline => Held::TooLong,
            () = check.wait_for_lists() => Held::Out,
            () = sleep(SMTP_LISTING_WAIT_MAX) => Held::Out,
        }
    }

    /// Lets [`SMTP_GUESS_WAIT`] go by before the next reply. Nothing is read
    /// meanwhile, so a peer that leaves does not end it: the silence told it
    /// as much as the reply would, and its place is what it pays.
    async fn hold(&mut self) -> Held {
        tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Held::Stopping,
            () = &mut self.session_deadline => Held::TooLong,
            () = sleep(SMTP_GUESS_WAIT) => Held::Out,
        }
    }

    /// Tells the peer to start the handshake, unless bytes of it are there
    /// already: they were not protected, whoever wrote them, and are no
    /// handshake.
    ///
    /// This finds what a peer that does not wait usually sends, not all of
    /// it: a socket may have bytes it does not show yet. Whatever is missed
    /// here goes to the handshake, which fails on it, and never to the
    /// commands: that is what keeps them from running, not this check.
    async fn start_tls(&mut self, is_all_read: bool) -> io::Result<Ended> {
        // Those to the commands before are due whatever comes next.
        if self.flush().await? == Flushed::Late {
            return self.close_late();
        }
        let more = if is_all_read {
            self.read_at_once().await?
        } else {
            None
        };
        if more == Some(0) {
            return Ok(Ended::ByPeer);
        }
        if !is_all_read || more.is_some() {
            return self.close_with(&Reply::BYTES_BEFORE_TLS, Event::BytesBeforeTls);
        }
        Reply::START_TLS.write(&mut self.output)?;
        if self.flush().await? == Flushed::Late {
            return self.close_late();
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

    /// Takes one command from `bytes`, with the chunk it announces, or more
    /// of a message.
    async fn take(&mut self, bytes: &mut std::slice::Iter<'_, u8>) -> io::Result<Turn> {
        if self.session.place == Place::Command {
            let line = match self.commands.ingest(bytes).map(Request::into_owned) {
                Err(Error::NeedsMoreData) => match self.commands.refusal() {
                    // The end of such a line may never come.
                    Some(Error::InvalidFraming) => Err(Error::InvalidFraming),
                    _ => return Ok(Turn::Quiet),
                },
                line => line,
            };
            self.line_deadline = None;
            let turn = self.session.answer(line, &mut self.output)?;
            // A chunk may be empty, and is over at once then.
            if turn != Turn::Quiet || self.session.place == Place::Command {
                return Ok(turn);
            }
        }
        Ok(self.session.receive(bytes).await)
    }

    /// Waits for the peer to send something. Only a message under way goes on
    /// once the server stops, up to the cut. The read comes last: a peer whose bytes are
    /// always there would have neither the stop nor a deadline looked at.
    async fn wait(&mut self, buffer: &mut [u8]) -> io::Result<Waited> {
        let is_receiving = self.session.is_receiving();
        let next = if self.session.place == Place::Command {
            self.line_deadline
                .get_or_insert_with(|| Box::pin(sleep(SMTP_COMMAND_TIMEOUT)))
        } else {
            &mut Box::pin(sleep(SMTP_DATA_READ_TIMEOUT))
        };
        tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled(), if !is_receiving => Ok(Waited::Stopping),
            () = self.stop.cut.cancelled() => Ok(Waited::Stopping),
            () = next => Ok(Waited::TooLong),
            () = &mut self.session_deadline => Ok(Waited::TooLong),
            read = self.stream.read(buffer) => Ok(Waited::Read(read?)),
        }
    }

    /// Sends the replies that wait. A peer that does not read them loses its
    /// session.
    async fn flush(&mut self) -> io::Result<Flushed> {
        if self.output.is_empty() {
            return Ok(Flushed::InTime);
        }
        let sent = send(
            &mut self.stream,
            &mut self.output,
            SMTP_COMMAND_TIMEOUT,
            &self.stop,
        );
        tokio::select! {
            biased;
            () = &mut self.session_deadline => Ok(Flushed::Late),
            sent = sent => sent,
        }
    }

    async fn close(mut self, ended: Ended) {
        if ended == Ended::ByPeer {
            return;
        }
        let sent = send(&mut self.stream, &mut self.output, SMTP_LINGER, &self.stop);
        if !matches!(sent.await, Ok(Flushed::InTime)) {
            return;
        }
        let farewell = async {
            if self.stream.shutdown().await.is_err() || ended == Ended::WithQuit {
                return;
            }
            // Closed with bytes unread, a socket may drop the last reply
            // before the peer has it.
            let mut unread = vec![0; READ_BUFFER];
            while matches!(self.stream.read(&mut unread).await, Ok(1..)) {}
        };
        // The peer has had its time, or as much as is there at the cut.
        tokio::select! {
            biased;
            _ = timeout(SMTP_LINGER, farewell) => {}
            () = self.stop.cut.cancelled() => {}
            () = async {
                self.stop.goodbye.cancelled().await;
                sleep(DRAIN_LINGER).await;
            } => {}
        }
    }
}

/// What to count for a handshake that did not succeed.
fn event_of_failure(error: &HandshakeError) -> Event {
    match error {
        HandshakeError::TimedOut => Event::TimedOut,
        // Named one by one: another reason has to be thought about here.
        HandshakeError::Policy(_)
        | HandshakeError::NoCertificate
        | HandshakeError::NoName
        | HandshakeError::UnknownName
        | HandshakeError::NoChallenge
        | HandshakeError::Failed(_) => Event::HandshakeFailed,
    }
}

/// Writes `output` to `stream`, and takes what was written off it, so that
/// another reply can still follow when this is given up. The peer has `limit`
/// to read it. Once the server stops it has [`SMTP_LINGER`], and at the cut
/// no time but for what is written at once: past that the stream counts as
/// failed, since the stop is why, not the peer.
async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    output: &mut Vec<u8>,
    limit: Duration,
    stop: &Stop,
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
        stop.goodbye.cancelled().await;
        tokio::select! {
            () = stop.cut.cancelled() => {}
            () = sleep(SMTP_LINGER) => {}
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

/// What `future` gives, or `None` if it panics.
pub(crate) async fn unless_panic<F: Future>(future: F) -> Option<F::Output> {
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
