//! Reads what a peer sends, writes the replies, and ends the session.

use std::future::{Future, poll_fn};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::slice::Iter;
use std::task::Poll;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{Error, Request};
use tabellarius_tls::{Accepted, HandshakeError, Negotiated, ServerStream, TlsProof};
use tabellarius_types::limits::{
    DRAIN_LINGER, SESSION_READ_BUFFER_BYTES, SESSION_WRITE_BUFFER_BYTES, SMTP_COMMAND_TIMEOUT,
    SMTP_DATA_READ_TIMEOUT, SMTP_GREETING_WAIT, SMTP_GUESS_WAIT, SMTP_LINGER, SMTP_SESSION_TIMEOUT,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::reply::Reply;
use crate::session::{Place, Policy, Session, SharedEvent, Turn, contain};

/// What a peer is told, and nothing else, when the server has no room for its
/// connection.
pub const TURNED_AWAY: &[u8] = b"421 4.7.0 Too many connections; come back later\r\n";

/// What comes first on a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// The greeting. A handshake may follow `STARTTLS`.
    Plaintext,
    /// The handshake, and the greeting over TLS.
    Tls,
}

/// Serves `session` over `stream`, the connection before anything was said on
/// it, until the peer leaves or the server ends it.
pub(crate) async fn serve<S, P>(stream: S, session: Session<P>, start: Start, stop: Stop)
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
{
    let session_deadline = Box::pin(sleep(P::FIRST_TIMEOUT));
    let connection = Connection::new(stream, session, session_deadline, stop);
    let (connection, opening) = match start {
        Start::Plaintext => (connection.run(Opening::Greeted).await, Opening::Silent),
        Start::Tls => (Some(connection), Opening::Greeted),
    };
    if let Some(connection) = connection
        && let Some(encrypted) = connection.encrypt().await
    {
        // `STARTTLS` is refused from here on.
        encrypted.run(opening).await;
    }
}

/// Whether the server speaks first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    Greeted,
    /// The peer had its greeting before the handshake.
    Silent,
}

/// How the server stops: no command starts once `goodbye` is cancelled, and no
/// peer is waited for after `cut`.
pub(crate) struct Stop {
    pub(crate) goodbye: CancellationToken,
    pub(crate) cut: CancellationToken,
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
    /// The peer may not go on ([`Policy::ending`]).
    Ending,
}

/// Whether the peer read the replies in time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flushed {
    InTime,
    Late,
}

/// Why the wait before a reply came to no end.
enum Held {
    TooLong,
    Stopping,
}

const READ_BUFFER: usize = SESSION_READ_BUFFER_BYTES as usize;
const WRITE_BUFFER: usize = SESSION_WRITE_BUFFER_BYTES as usize;

struct Connection<S, P: Policy> {
    stream: S,
    session: Session<P>,
    commands: RequestReceiver,
    /// The replies not sent yet.
    output: Vec<u8>,
    /// When the command line waited for has to be whole.
    line_deadline: Option<Pin<Box<Sleep>>>,
    /// When the next message has to be stored.
    session_deadline: Pin<Box<Sleep>>,
    stop: Stop,
}

impl<S: AsyncRead + AsyncWrite + Unpin, P: Policy> Connection<S, P> {
    fn new(stream: S, session: Session<P>, session_deadline: Pin<Box<Sleep>>, stop: Stop) -> Self {
        Self {
            stream,
            session,
            commands: P::receiver(),
            output: Vec::new(),
            line_deadline: None,
            session_deadline,
            stop,
        }
    }

    /// Serves the peer to the end, or gives the connection back once the
    /// peer was told to start the handshake.
    async fn run(mut self, opening: Opening) -> Option<Self> {
        let ended = match unless_panic(self.converse(opening)).await {
            Some(Ok(Ended::InPlaintext)) => return Some(self),
            Some(Ok(ended)) => ended,
            // The stream failed: nobody is left to answer.
            Some(Err(_)) => Ended::ByPeer,
            None => {
                // The counters or the logs may be what fails.
                contain(|| self.session.panicked());
                contain(|| self.session.count(SharedEvent::SessionPanicked));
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
    async fn encrypt(self) -> Option<Connection<Box<ServerStream<S>>, P>> {
        let Self {
            stream,
            mut session,
            mut session_deadline,
            stop,
            ..
        } = self;
        let handshake = async {
            let mail_host = session.policy.mail_host();
            let tls = session.policy.tls();
            let serves = P::serves(&mail_host);
            tokio::select! {
                biased;
                () = stop.goodbye.cancelled() => Err(None),
                () = &mut session_deadline => Err(Some(SharedEvent::TimedOut)),
                accepted = tls.accept(stream, serves) => match accepted {
                    Ok(Accepted::Stream(stream)) => {
                        let settled = Negotiated::of(&stream).zip(TlsProof::of(&stream));
                        let settled = settled.ok_or(Some(SharedEvent::HandshakeFailed))?;
                        Ok((stream, settled))
                    }
                    Ok(Accepted::Challenge) => Err(Some(SharedEvent::HandshakeFailed)),
                    Err(error) => {
                        if tls.is_fault_to_log(serves, &error) {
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
            Some(Ok((stream, (tls, proof)))) => {
                session.encrypt(tls, proof);
                let encrypted = Connection::new(stream, session, session_deadline, stop);
                return Some(encrypted);
            }
            Some(Err(event)) => event,
            None => {
                contain(|| session.panicked());
                Some(SharedEvent::SessionPanicked)
            }
        };
        if let Some(event) = event {
            contain(|| session.count(event));
        }
        None
    }

    async fn converse(&mut self, opening: Opening) -> io::Result<Ended> {
        let mut buffer = Zeroizing::new(vec![0; READ_BUFFER]);
        // What came before the greeting.
        let mut early = 0;
        if opening == Opening::Greeted {
            match self.let_talk_early(&mut buffer).await? {
                Some(Waited::Read(0)) => return Ok(Ended::ByPeer),
                Some(Waited::Read(read)) => early = read,
                Some(Waited::Stopping) => return self.say_goodbye(),
                Some(Waited::TooLong | Waited::Ending) | None => {}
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
                Waited::Ending => return self.end_at_once(),
            };
            let mut bytes = buffer[..read].iter();
            while !bytes.as_slice().is_empty() {
                // The commands sent ahead start nothing any more.
                if self.stop.goodbye.is_cancelled() && !self.session.is_receiving() {
                    return self.say_goodbye();
                }
                if self.session.policy.ending().is_some() {
                    return self.end_at_once();
                }
                let mut turn = self.take(&mut bytes).await?;
                if matches!(turn, Turn::Wait) {
                    // The replies before are not what has to wait.
                    if self.flush().await? == Flushed::Late {
                        return self.close_late();
                    }
                    turn = match self.settle().await {
                        Ok(turn) => turn,
                        Err(Held::TooLong) => return self.close_late(),
                        Err(Held::Stopping) => return self.say_goodbye(),
                    };
                }
                if std::mem::take(&mut self.session.has_to_wait) {
                    // The replies before are not what has to wait.
                    if self.flush().await? == Flushed::Late {
                        return self.close_late();
                    }
                    match self.hold().await {
                        Ok(()) => {}
                        Err(Held::TooLong) => return self.close_late(),
                        Err(Held::Stopping) => return self.say_goodbye(),
                    }
                }
                let is_waited_for = match turn {
                    // What was waited for is there.
                    Turn::Quiet | Turn::Wait => false,
                    Turn::Written => true,
                    Turn::Reply(reply) => {
                        reply.write(&mut self.output)?;
                        false
                    }
                    Turn::ReplyNow(reply) => {
                        reply.write(&mut self.output)?;
                        true
                    }
                    Turn::Renewed(reply) => {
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
            if P::TAKES_SECRETS {
                buffer[..read].zeroize();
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
        self.close_with(&reply, SharedEvent::TimedOut.into())
    }

    /// Closes the session of a peer that may not go on. A message that still
    /// comes in is given up. One that is refused already is so for good: the
    /// peer hears it first, or it would send the message again.
    fn end_at_once(&mut self) -> io::Result<Ended> {
        let Some((reply, event)) = self.session.policy.ending() else {
            return self.say_goodbye();
        };
        if let Some(refusal) = self.session.refuse_at_once() {
            refusal.write(&mut self.output)?;
        }
        self.close_with(&reply, event)
    }

    fn close_with(&mut self, reply: &Reply, event: P::Event) -> io::Result<Ended> {
        self.session.policy.count(event);
        reply.write(&mut self.output)?;
        Ok(Ended::ByServer)
    }

    /// Reads into `buffer` what a peer to judge says before it is greeted, if it
    /// does within [`SMTP_GREETING_WAIT`]. None for a peer that is not waited
    /// for.
    async fn let_talk_early(&mut self, buffer: &mut [u8]) -> io::Result<Option<Waited>> {
        if !self.session.policy.is_to_wait_for_talk() {
            return Ok(None);
        }
        let waited = tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Waited::Stopping,
            read = self.stream.read(buffer) => Waited::Read(read?),
            () = sleep(SMTP_GREETING_WAIT) => Waited::TooLong,
        };
        if matches!(waited, Waited::Read(1..)) {
            self.session.policy.talked_early();
        }
        Ok(Some(waited))
    }

    /// Waits for what the reply to the last command needs. Nothing is read
    /// meanwhile.
    async fn settle(&mut self) -> Result<Turn<P::Event>, Held> {
        tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Err(Held::Stopping),
            () = &mut self.session_deadline => Err(Held::TooLong),
            turn = self.session.settle() => Ok(turn),
        }
    }

    /// Lets [`SMTP_GUESS_WAIT`] go by before the next reply. Nothing is read
    /// meanwhile, so a peer that leaves does not end it: the silence told it
    /// as much as the reply would, and its place is what it pays.
    async fn hold(&mut self) -> Result<(), Held> {
        tokio::select! {
            biased;
            () = self.stop.goodbye.cancelled() => Err(Held::Stopping),
            () = &mut self.session_deadline => Err(Held::TooLong),
            () = sleep(SMTP_GUESS_WAIT) => Ok(()),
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
            return self.close_with(&Reply::BYTES_BEFORE_TLS, SharedEvent::BytesBeforeTls.into());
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
    async fn take(&mut self, bytes: &mut Iter<'_, u8>) -> io::Result<Turn<P::Event>> {
        if let Some(turn) = P::take_response(&mut self.session, &mut self.commands, bytes) {
            if !matches!(turn, Turn::Quiet) {
                self.line_deadline = None;
            }
            return Ok(turn);
        }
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
            if !matches!(turn, Turn::Quiet) || self.session.place == Place::Command {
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
            () = self.session.policy.ended() => Ok(Waited::Ending),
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
fn event_of_failure(error: &HandshakeError) -> SharedEvent {
    match error {
        HandshakeError::TimedOut => SharedEvent::TimedOut,
        // Named one by one: another reason has to be thought about here.
        HandshakeError::Policy(_)
        | HandshakeError::NoCertificate
        | HandshakeError::NoName
        | HandshakeError::UnknownName
        | HandshakeError::NoChallenge
        | HandshakeError::Failed(_) => SharedEvent::HandshakeFailed,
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
