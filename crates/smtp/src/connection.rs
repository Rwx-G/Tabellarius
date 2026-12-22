//! Reads what a peer sends, writes the replies, and ends the session.

use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{Error, Request};
use tabellarius_types::limits::{
    SESSION_READ_BUFFER_BYTES, SESSION_WRITE_BUFFER_BYTES, SMTP_COMMAND_TIMEOUT,
    SMTP_DATA_READ_TIMEOUT, SMTP_LINGER, SMTP_SESSION_TIMEOUT,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::extension::LONGEST_COMMAND_LINE;
use crate::reply::Reply;
use crate::server::{Event, Server};
use crate::session::{Place, Session, Turn, contain};

/// Serves the session of `peer` over `stream` until one of them ends it, or
/// `goodbye` is cancelled: a message under way is then received and answered
/// first, nothing else is, and the peer is told.
///
/// It returns for a panic too, once the peer has a `421`: only this session
/// ends. When the future is dropped, a message under way is not stored,
/// unless its delivery had come to its commit.
///
/// The session holds [`SMTP_SESSION_BYTES`] at most, the text of its message
/// aside.
///
/// [`SMTP_SESSION_BYTES`]: tabellarius_types::limits::SMTP_SESSION_BYTES
pub async fn serve<S>(stream: S, peer: IpAddr, server: Arc<Server>, goodbye: CancellationToken)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut connection = Connection {
        stream,
        session: Session::new(server, peer),
        commands: RequestReceiver::new(LONGEST_COMMAND_LINE),
        output: Vec::new(),
        line_deadline: None,
        session_deadline: Box::pin(sleep(SMTP_SESSION_TIMEOUT)),
        goodbye,
    };
    let ended = match unless_panic(connection.converse()).await {
        Some(Ok(ended)) => ended,
        // The stream failed: nobody is left to answer.
        Some(Err(_)) => Ended::ByPeer,
        None => {
            // The counters or the logs may be what fails.
            contain(|| connection.session.panicked());
            contain(|| connection.session.server.site.count(Event::SessionPanicked));
            match Reply::BROKEN.write(&mut connection.output) {
                Ok(()) => Ended::ByServer,
                Err(_) => Ended::ByPeer,
            }
        }
    };
    contain(|| connection.session.give_up());
    connection.close(ended).await;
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
}

/// What came of waiting for the peer.
enum Waited {
    /// So many bytes; none once the peer closed its side.
    Read(usize),
    TooLong,
    Stopping,
}

/// Whether the replies went before the session came to its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flushed {
    InTime,
    Late,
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
    goodbye: CancellationToken,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    async fn converse(&mut self) -> io::Result<Ended> {
        self.session.greeting().write(&mut self.output)?;
        let mut buffer = vec![0; READ_BUFFER];
        loop {
            let waited = match self.flush().await? {
                Flushed::InTime => self.wait(&mut buffer).await?,
                Flushed::Late => Waited::TooLong,
            };
            let read = match waited {
                Waited::Read(0) => return Ok(Ended::ByPeer),
                Waited::Read(read) => read,
                Waited::TooLong => return self.close_late(),
                Waited::Stopping => return self.stop(),
            };
            let mut bytes = buffer[..read].iter();
            while !bytes.as_slice().is_empty() {
                // The commands sent ahead start nothing any more.
                if self.goodbye.is_cancelled() && !self.session.is_receiving() {
                    return self.stop();
                }
                let is_waited_for = match self.take(&mut bytes).await? {
                    Turn::Quiet => false,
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
                    Turn::Close(reply) => return self.close_with(reply),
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

    fn stop(&mut self) -> io::Result<Ended> {
        Reply::STOPPING.write(&mut self.output)?;
        Ok(Ended::ByServer)
    }

    fn close_late(&mut self) -> io::Result<Ended> {
        let reply = self.session.time_out();
        self.close_with(reply)
    }

    fn close_with(&mut self, reply: Reply) -> io::Result<Ended> {
        self.session.server.site.count(Event::SessionClosed);
        reply.write(&mut self.output)?;
        Ok(Ended::ByServer)
    }

    /// Takes one command from `bytes`, with the chunk it announces, or more
    /// of a message.
    async fn take(&mut self, bytes: &mut std::slice::Iter<'_, u8>) -> io::Result<Turn> {
        if self.session.place == Place::Command {
            let line = match self.commands.ingest(bytes).map(Request::into_owned) {
                Err(Error::NeedsMoreData) => return Ok(Turn::Quiet),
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
    /// once the server stops. The read comes last: a peer whose bytes are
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
            () = self.goodbye.cancelled(), if !is_receiving => Ok(Waited::Stopping),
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
            &self.goodbye,
        );
        tokio::select! {
            biased;
            () = &mut self.session_deadline => Ok(Flushed::Late),
            sent = sent => sent.map(|()| Flushed::InTime),
        }
    }

    async fn close(mut self, ended: Ended) {
        if ended == Ended::ByPeer {
            return;
        }
        let sent = send(
            &mut self.stream,
            &mut self.output,
            SMTP_LINGER,
            &self.goodbye,
        );
        if sent.await.is_err() {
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
        // The peer has had its time.
        let _ = timeout(SMTP_LINGER, farewell).await;
    }
}

/// Writes `output` to `stream`, and takes what was written off it, so that
/// another reply can still follow when this is given up. The peer has `limit`
/// to read it, or [`SMTP_LINGER`] once the server stops.
async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    output: &mut Vec<u8>,
    limit: Duration,
    goodbye: &CancellationToken,
) -> io::Result<()> {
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
        goodbye.cancelled().await;
        sleep(SMTP_LINGER).await;
    };
    tokio::select! {
        biased;
        sent = timeout(limit, sent) => sent?,
        () = stopped => Err(io::ErrorKind::TimedOut.into()),
    }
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
