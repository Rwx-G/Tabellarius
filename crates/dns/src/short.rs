//! Answers over TCP, none of them too long.
//!
//! An answer over TCP may have 64 KiB, and whoever owns a zone chooses what
//! its nameservers answer: `hickory-resolver` makes some hundred bytes of each
//! record, so one such answer took megabytes. It has no bound for that, so what
//! comes is looked at before it: one of more than
//! [`DNS_ANSWER_MAX_BYTES`] or [`DNS_ANSWER_RECORDS_MAX`] is replaced with a
//! failure of the nameserver for the same question, and the others on the
//! connection go on. Over UDP, [`DNS_UDP_ANSWER_MAX_BYTES`] bounds both.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioRuntimeProvider};
#[cfg(doc)]
use tabellarius_types::limits::DNS_UDP_ANSWER_MAX_BYTES;
use tabellarius_types::limits::{DNS_ANSWER_MAX_BYTES, DNS_ANSWER_RECORDS_MAX};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The length before each message (RFC 1035, section 4.2.2).
const LENGTH_BYTES: usize = 2;
/// The header of a message (RFC 1035, section 4.1.1).
const HEADER_BYTES: usize = 12;
/// The longest question: a name, its type and its class.
const QUESTION_MAX_BYTES: usize = 255 + 4;
/// The strings the texts of one answer may have.
const STRINGS_MAX: usize = DNS_ANSWER_RECORDS_MAX + DNS_ANSWER_MAX_BYTES / 64;
/// The most read at once.
const PIECE_BYTES: usize = 4 * 1024;

/// What a [`TokioRuntimeProvider`] provides, with connections that give no long
/// answer.
#[derive(Clone, Default)]
pub(crate) struct ShortAnswers(TokioRuntimeProvider);

impl RuntimeProvider for ShortAnswers {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = AsyncIoTokioAsStd<Short<TcpStream>>;

    fn create_handle(&self) -> Self::Handle {
        self.0.create_handle()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        local: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let connected = self.0.connect_tcp(server, local, timeout);
        Box::pin(async move { Ok(AsyncIoTokioAsStd(Short::new(connected.await?.0))) })
    }

    fn bind_udp(
        &self,
        local: SocketAddr,
        server: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        self.0.bind_udp(local, server)
    }
}

/// A connection whose messages are read whole, then given when they are short.
pub(crate) struct Short<S> {
    stream: S,
    /// The message that comes, behind its length: all of it, or its beginning
    /// when it is too long.
    coming: Vec<u8>,
    /// The bytes of it that came.
    came: usize,
    /// The message that is given, behind its length, and what was given of it.
    given: Vec<u8>,
    at: usize,
}

impl<S> Short<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            coming: Vec::new(),
            came: 0,
            given: Vec::new(),
            at: 0,
        }
    }

    /// The bytes of the message that comes, with its length.
    fn whole(&self) -> usize {
        match self.coming[..] {
            [high, low, ..] => LENGTH_BYTES + usize::from(u16::from_be_bytes([high, low])),
            _ => LENGTH_BYTES,
        }
    }

    /// Takes `piece` of the message that comes.
    fn take(&mut self, piece: &[u8]) {
        self.came += piece.len();
        let kept = if self.whole() > LENGTH_BYTES + DNS_ANSWER_MAX_BYTES {
            LENGTH_BYTES + HEADER_BYTES + QUESTION_MAX_BYTES
        } else {
            self.whole()
        };
        let room = kept.saturating_sub(self.coming.len()).min(piece.len());
        self.coming.extend_from_slice(&piece[..room]);
        if self.came >= LENGTH_BYTES && self.came == self.whole() {
            let message = std::mem::take(&mut self.coming);
            let is_short = message.len() == self.came && has_few_records(&message[LENGTH_BYTES..]);
            self.given = if is_short {
                message
            } else {
                refusal(&message[LENGTH_BYTES..])
            };
            (self.came, self.at) = (0, 0);
        }
    }
}

/// Whether `message` has at most [`DNS_ANSWER_RECORDS_MAX`] records, and at most as
/// many strings in its texts beside one for each 64 bytes of the longest
/// answer: one string of a byte takes as much as a long one. One that cannot be
/// read passes, for the resolver refuses it.
fn has_few_records(message: &[u8]) -> bool {
    let Some(header) = message.first_chunk::<HEADER_BYTES>() else {
        return true;
    };
    let count = |at: usize| usize::from(u16::from_be_bytes([header[at], header[at + 1]]));
    let records = count(6) + count(8) + count(10);
    records <= DNS_ANSWER_RECORDS_MAX
        && strings(message, count(4), records).is_none_or(|count| count <= STRINGS_MAX)
}

/// The strings in the texts of `message`, which has so many questions and records;
/// none when it cannot be read.
fn strings(message: &[u8], questions: usize, records: usize) -> Option<usize> {
    const TXT: [u8; 2] = [0, 16];
    let mut at = HEADER_BYTES;
    for _ in 0..questions {
        at = end_of_name(message, at)? + 4;
    }
    let mut count = 0;
    for _ in 0..records {
        let fields = end_of_name(message, at)?;
        let [high, low] = *message.get(fields + 8..fields + 10)?.first_chunk()?;
        let data = fields + 10;
        at = data + usize::from(u16::from_be_bytes([high, low]));
        if message[fields..fields + 2] == TXT {
            let mut string = data;
            while string < at {
                string += 1 + usize::from(*message.get(string)?);
                count += 1;
            }
        }
    }
    Some(count)
}

/// Where the name that starts at `at` ends.
fn end_of_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match usize::from(*message.get(at)?) {
            0 => return Some(at + 1),
            label @ 1..=63 => at += 1 + label,
            // It goes on elsewhere, or is none.
            _ => return Some(at + 2),
        }
    }
}

/// The answer SERVFAIL, behind its length, to the question of `message`, of which
/// the beginning is enough.
fn refusal(message: &[u8]) -> Vec<u8> {
    const SERVFAIL: u8 = 2;
    let mut answer = message[..HEADER_BYTES].to_vec();
    answer[3] = answer[3] & 0xf0 | SERVFAIL;
    answer[4..].fill(0);
    if message[4..6] == [0, 1]
        && let Some(end) = end_of_question(message)
    {
        answer[5] = 1;
        answer.extend_from_slice(&message[HEADER_BYTES..end]);
    }
    let length = answer.len() as u16;
    [&length.to_be_bytes(), &answer[..]].concat()
}

/// Where the question of `message` ends. Its name points to no other: nothing is
/// before it.
fn end_of_question(message: &[u8]) -> Option<usize> {
    let end = end_of_name(message, HEADER_BYTES)?;
    let is_whole = end + 4 <= message.len() && message[end - 1] == 0;
    is_whole.then_some(end + 4)
}

impl<S: AsyncRead + Unpin> AsyncRead for Short<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.at == this.given.len() {
            this.given = Vec::new();
            this.at = 0;
            // Nothing of the next message.
            let left = this.whole() - this.came;
            let mut piece = [0; PIECE_BYTES];
            let mut read = ReadBuf::new(&mut piece[..left.min(PIECE_BYTES)]);
            ready!(Pin::new(&mut this.stream).poll_read(context, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.take(read.filled());
        }
        let left = &this.given[this.at..];
        let part = left.len().min(buffer.remaining());
        buffer.put_slice(&left[..part]);
        this.at += part;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Short<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    const QUESTION: &[u8] = b"\x01a\x07example\x00\x00\x10\x00\x01";

    /// An answer of `size` bytes that says it has `records`, behind its length.
    fn answer(id: u8, size: usize, records: [u16; 3]) -> Vec<u8> {
        let mut message = vec![0, id, 0x81, 0x80, 0, 1];
        message.extend(records.iter().flat_map(|count| count.to_be_bytes()));
        message.extend_from_slice(QUESTION);
        message.resize(size, id);
        let length = u16::try_from(size).expect("a length");
        [&length.to_be_bytes(), &message[..]].concat()
    }

    fn failure(id: u8) -> Vec<u8> {
        let header = [0, id, 0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0];
        let length = (header.len() + QUESTION.len()) as u8;
        [&[0, length], &header[..], QUESTION].concat()
    }

    #[tokio::test]
    async fn a_long_answer_is_a_failure_and_the_others_go_on() {
        let most = u16::try_from(DNS_ANSWER_RECORDS_MAX).expect("few");
        let sent = [
            answer(1, 100, [1, 0, 0]),
            answer(2, 65_535, [1, 0, 0]),
            answer(3, DNS_ANSWER_MAX_BYTES, [most - 2, 1, 1]),
            answer(4, DNS_ANSWER_MAX_BYTES + 1, [1, 0, 0]),
            answer(5, 200, [most, 0, 1]),
            vec![0, 0],
            answer(6, 100, [0, 0, 0]),
        ];
        let expected = [
            sent[0].clone(),
            failure(2),
            sent[2].clone(),
            failure(4),
            failure(5),
            sent[5].clone(),
            sent[6].clone(),
        ];
        for size in [1, 7, 1 << 16] {
            let pieces = sent.concat();
            let (mut far, near) = tokio::io::duplex(size);
            let send = async move {
                use tokio::io::AsyncWriteExt;
                far.write_all(&pieces).await.expect("sent");
            };
            let mut near = Short::new(near);
            let mut heard = Vec::new();
            let (_, read) = tokio::join!(send, near.read_to_end(&mut heard));
            read.expect("read");
            assert!(heard == expected.concat(), "in pieces of {size}");
        }
    }

    #[tokio::test]
    async fn no_message_that_makes_no_sense_stops_the_connection() {
        // Too many records, with a question that points elsewhere, has no end, or
        // is one of two.
        let mut pointing = answer(1, 40, [u16::MAX; 3]);
        pointing[LENGTH_BYTES + HEADER_BYTES] = 0xc0;
        let mut endless = answer(1, 40, [u16::MAX; 3]);
        endless[LENGTH_BYTES + HEADER_BYTES] = 63;
        let mut two = answer(1, 40, [u16::MAX; 3]);
        two[LENGTH_BYTES + 5] = 2;
        for message in [pointing, endless, two] {
            let last = answer(2, 60, [1, 0, 0]);
            let sent = [&message[..], &last].concat();
            let mut near = Short::new(&sent[..]);
            let mut heard = Vec::new();
            near.read_to_end(&mut heard).await.expect("read");
            let without_question = [0, 12, 0, 1, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(heard, [&without_question[..], &last].concat());
        }
        for short in [&[0, 3, 1, 2, 3][..], &[0], &[0, 9, 1]] {
            let mut heard = Vec::new();
            let mut near = Short::new(short);
            near.read_to_end(&mut heard).await.expect("read");
            let is_whole = short.len() == 5;
            assert_eq!(heard, if is_whole { short } else { &[] });
        }
    }

    /// Whatever stands in a message, and wherever it is cut, one comes out of it, and
    /// the next one is read.
    #[test]
    fn any_message_gives_one() {
        let text = b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x00\x00\x06\x01x\x03abc";
        let alias = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x00\x00\x02\xc0\x0c";
        for count in [3, u16::MAX] {
            let header = answer(1, HEADER_BYTES + QUESTION.len(), [count, 0, 0]);
            let whole = [&header[LENGTH_BYTES..], text, alias, text].concat();
            let cut = (0..whole.len()).map(|end| whole[..end].to_vec());
            let changed = (0..whole.len()).flat_map(|at| {
                [0, 1, 0x3f, 0x40, 0xc0, 0xff].map(|byte| {
                    let mut message = whole.clone();
                    message[at] = byte;
                    message
                })
            });
            for message in cut.chain(changed) {
                let length = (message.len() as u16).to_be_bytes();
                let mut near = Short::new(());
                near.take(&length);
                near.take(&message);
                let given = &near.given;
                let [high, low] = [given[0], given[1]];
                let given_length = usize::from(u16::from_be_bytes([high, low]));
                assert_eq!(given.len(), LENGTH_BYTES + given_length, "{message:?}");
                assert!(given[LENGTH_BYTES..] == message || given[5] & 0xf == 2);
                assert_eq!((near.came, near.coming.len()), (0, 0));
            }
        }
    }
}
