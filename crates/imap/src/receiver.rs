//! Finds where each command ends in what a peer sends.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::append::announces_a_message;

/// The least a buffer grows to.
const LEAST_CAPACITY: usize = 256;

/// The bytes of a command, wiped when they are dropped.
pub type CommandBytes = Zeroizing<Vec<u8>>;

/// Cuts a stream into commands, with their literals (RFC 3501, section 4.3,
/// and RFC 7888), whatever the reads it comes in. Each byte is looked at once.
///
/// Only CRLF ends a line. A line that ends with `{n}` or `{n+}` announces a
/// literal, even inside a quoted string: no valid line ends so without one,
/// and a client that sends a literal all the same would else have its content
/// taken for commands.
///
/// ```
/// use tabellarius_imap::wire::{CommandReceiver, Received};
///
/// let mut receiver = CommandReceiver::new(100);
/// let mut sent: &[u8] = b"a LOGIN {1}\r\n";
/// assert!(matches!(receiver.receive(&mut sent), Received::Literal));
/// receiver.accept_literal();
/// let mut sent: &[u8] = b"b c\r\nb NOOP\r\n";
/// let Received::Command(login) = receiver.receive(&mut sent) else {
///     panic!("a command");
/// };
/// assert_eq!(*login, b"a LOGIN {1}\r\nb c\r\n");
/// assert_eq!(sent, b"b NOOP\r\n");
/// ```
pub struct CommandReceiver {
    command: CommandBytes,
    /// The longest command taken now.
    room: usize,
    step: Step,
    /// Whether what comes is one line without a literal.
    is_response: bool,
    /// Whether the message of an `APPEND` is given as it comes.
    takes_messages: bool,
}

/// What the next byte is of.
#[derive(Clone, Copy)]
enum Step {
    /// A line, which starts there in the command.
    Line { start: usize },
    /// A literal announced, of so many bytes, which may not be sent yet.
    Announced { length: usize, is_sent: bool },
    /// A literal, of which so many bytes are to come.
    Literal { left: usize },
    /// The message of an `APPEND`, of which so many bytes are to come.
    Message { left: usize },
}

/// What came of the bytes received.
#[derive(PartialEq, Eq)]
pub enum Received {
    /// They are all taken, and the command goes on.
    More,
    /// A command ended, with its last CRLF.
    Command(CommandBytes),
    /// The peer waits to be told to send a literal: either
    /// [`CommandReceiver::accept_literal`] or [`CommandReceiver::abandon`]
    /// comes next.
    Literal,
    /// An `APPEND` announced its message, whatever the room: either
    /// [`CommandReceiver::accept_message`] or [`CommandReceiver::abandon`]
    /// comes next, the second only when the peer waits.
    Message {
        /// How many bytes it has.
        length: usize,
        /// Whether the peer waits to be told to send it.
        waits: bool,
    },
    /// The command is longer than the room it has. It goes on after
    /// [`CommandReceiver::set_room`].
    Full {
        /// What the command takes as far as it is known.
        needed: usize,
        /// Whether the peer waits: nothing more of the command comes unless it
        /// is told to go on. Else what comes next is no command.
        waits: bool,
    },
    /// A bare CR or LF: where the command ends is not known, so what comes
    /// next is no command.
    InvalidFraming,
}

/// Shows no command: it may hold a password.
impl fmt::Debug for Received {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::More => formatter.write_str("More"),
            Self::Command(command) => write!(formatter, "Command({} bytes)", command.len()),
            Self::Literal => formatter.write_str("Literal"),
            Self::Message { length, waits } => formatter
                .debug_struct("Message")
                .field("length", length)
                .field("waits", waits)
                .finish(),
            Self::Full { needed, waits } => formatter
                .debug_struct("Full")
                .field("needed", needed)
                .field("waits", waits)
                .finish(),
            Self::InvalidFraming => formatter.write_str("InvalidFraming"),
        }
    }
}

impl CommandReceiver {
    /// Takes commands of `room` bytes at most.
    pub fn new(room: usize) -> Self {
        Self {
            command: CommandBytes::default(),
            room,
            step: Step::Line { start: 0 },
            is_response: false,
            takes_messages: false,
        }
    }

    /// Gives the messages of the `APPEND`s to come apart from their command
    /// from now on, as [`Received::Message`].
    pub fn take_messages(&mut self) {
        self.takes_messages = true;
    }

    /// Goes on with the message announced, whose bytes come from
    /// [`CommandReceiver::message_part`]. What came before it is forgotten:
    /// the command given next is what follows the message.
    pub fn accept_message(&mut self) {
        if let Step::Announced { length, .. } = self.step {
            drop(self.end());
            self.step = Step::Message { left: length };
        }
    }

    /// Takes the next bytes of the message off `bytes`, if some are there.
    pub fn message_part<'a>(&mut self, bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
        let Step::Message { left } = &mut self.step else {
            return None;
        };
        let (part, rest) = bytes.split_at((*left).min(bytes.len()));
        *left -= part.len();
        *bytes = rest;
        (!part.is_empty()).then_some(part)
    }

    /// Takes `room` bytes at most from now on.
    pub fn set_room(&mut self, room: usize) {
        self.room = room;
    }

    /// Takes the next line as the answer to a challenge of `AUTHENTICATE`,
    /// which has no literal.
    pub fn expect_response(&mut self) {
        self.is_response = true;
    }

    /// Whether a part of a command came.
    pub fn has_begun(&self) -> bool {
        !self.command.is_empty()
    }

    /// What came of the command.
    pub fn so_far(&self) -> &[u8] {
        &self.command
    }

    /// Goes on with the literal announced, once the peer is told to send it.
    pub fn accept_literal(&mut self) {
        if let Step::Announced { is_sent, .. } = &mut self.step {
            *is_sent = true;
        }
    }

    /// Forgets what came of the command, whose peer waits.
    pub fn abandon(&mut self) {
        drop(self.end());
    }

    /// Takes bytes off `bytes` up to the next thing to tell.
    pub fn receive(&mut self, bytes: &mut &[u8]) -> Received {
        loop {
            match self.step {
                Step::Line { start } => match self.receive_line(start, bytes) {
                    Some(LineEnd::Whole) => match self.announced(start) {
                        Some(announced) => self.step = announced,
                        None => return Received::Command(self.end()),
                    },
                    Some(LineEnd::Told(received)) => return received,
                    None => return Received::More,
                },
                Step::Announced { length, is_sent }
                    if self.takes_messages && announces_a_message(&self.command) =>
                {
                    let waits = !is_sent;
                    return Received::Message { length, waits };
                }
                Step::Message { left: 0 } => self.step = Step::Line { start: 0 },
                Step::Message { .. } => return Received::More,
                Step::Announced { length, is_sent } => {
                    // A line end follows at least.
                    let needed = self.command.len().saturating_add(length).saturating_add(2);
                    if needed > self.room {
                        let waits = !is_sent;
                        return Received::Full { needed, waits };
                    }
                    if !is_sent {
                        return Received::Literal;
                    }
                    self.step = Step::Literal { left: length };
                }
                Step::Literal { left: 0 } => {
                    let start = self.command.len();
                    self.step = Step::Line { start };
                }
                Step::Literal { left } => {
                    if bytes.is_empty() {
                        return Received::More;
                    }
                    let (literal, rest) = bytes.split_at(left.min(bytes.len()));
                    *bytes = rest;
                    self.keep(literal);
                    let left = left - literal.len();
                    self.step = Step::Literal { left };
                }
            }
        }
    }

    /// Takes the line that starts at `start` in the command up to its CRLF;
    /// nothing when it goes on.
    fn receive_line(&mut self, start: usize, bytes: &mut &[u8]) -> Option<LineEnd> {
        while let Some(&first) = bytes.first() {
            let follows_cr = self.command[start..].last() == Some(&b'\r');
            let taken = if follows_cr || matches!(first, b'\r' | b'\n') {
                if follows_cr != (first == b'\n') {
                    return Some(LineEnd::Told(Received::InvalidFraming));
                }
                1
            } else {
                let is_end = |byte: &u8| matches!(byte, b'\r' | b'\n');
                bytes.iter().position(is_end).unwrap_or(bytes.len())
            };
            let free = self.room.saturating_sub(self.command.len());
            let (line, rest) = bytes.split_at(taken.min(free));
            self.keep(line);
            *bytes = rest;
            if taken > free {
                return Some(LineEnd::Told(Received::Full {
                    needed: self.command.len() + 1,
                    waits: false,
                }));
            }
            if first == b'\n' {
                return Some(LineEnd::Whole);
            }
        }
        None
    }

    /// The literal the line that starts at `start` announces.
    fn announced(&self, start: usize) -> Option<Step> {
        if self.is_response {
            return None;
        }
        let line = self.command[start..].strip_suffix(b"}\r\n")?;
        let (line, is_sent) = match line.strip_suffix(b"+") {
            Some(line) => (line, true),
            None => (line, false),
        };
        let digits = line.iter().rev().take_while(|byte| byte.is_ascii_digit());
        let (line, digits) = line.split_at(line.len() - digits.count());
        if digits.is_empty() || line.last() != Some(&b'{') {
            return None;
        }
        // One no number holds has no room either.
        let length = digits.iter().fold(0_usize, |length, digit| {
            length
                .saturating_mul(10)
                .saturating_add(usize::from(digit - b'0'))
        });
        Some(Step::Announced { length, is_sent })
    }

    fn keep(&mut self, bytes: &[u8]) {
        let length = self.command.len() + bytes.len();
        if length > self.command.capacity() {
            // A vector that grows by itself leaves its bytes behind.
            let doubled = self.command.capacity().saturating_mul(2);
            let capacity = doubled.min(self.room).max(length).max(LEAST_CAPACITY);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.command);
            self.command = grown;
        }
        self.command.extend_from_slice(bytes);
    }

    /// Gives the command, and waits for the next one.
    fn end(&mut self) -> CommandBytes {
        self.step = Step::Line { start: 0 };
        self.is_response = false;
        std::mem::take(&mut self.command)
    }
}

/// Why a line is not read further.
enum LineEnd {
    /// Its CRLF came.
    Whole,
    Told(Received),
}

/// The bytes read last, wiped once they were taken.
pub(crate) struct ReadBuffer(Zeroizing<Vec<u8>>);

impl ReadBuffer {
    pub(crate) fn new(size: usize) -> Self {
        Self(Zeroizing::new(vec![0; size]))
    }

    pub(crate) fn whole(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// The first `read` bytes.
    pub(crate) fn read(&self, read: usize) -> &[u8] {
        &self.0[..read]
    }

    /// Wipes the first `read` bytes: a password must not stay there for as
    /// long as its session.
    pub(crate) fn wipe(&mut self, read: usize) {
        self.0[..read].zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vector that grew by itself would have moved without a wipe.
    #[test]
    fn a_command_grows_by_doubling_whatever_the_reads() {
        const ROOM: usize = 64 * 1024;
        let mut receiver = CommandReceiver::new(ROOM);
        let mut capacities = Vec::new();
        for _ in 0..ROOM {
            assert_eq!(receiver.receive(&mut b"x".as_slice()), Received::More);
            let capacity = receiver.command.capacity();
            if capacities.last() != Some(&capacity) {
                capacities.push(capacity);
            }
        }
        let doubled = std::iter::successors(Some(LEAST_CAPACITY), |capacity| Some(capacity * 2));
        let doubled: Vec<_> = doubled.take_while(|&capacity| capacity <= ROOM).collect();
        assert_eq!(capacities, doubled);
        let mut more = b"xy".as_slice();
        let full = Received::Full {
            needed: ROOM + 1,
            waits: false,
        };
        assert_eq!(receiver.receive(&mut more), full);
        assert_eq!((more, receiver.so_far().len()), (&b"xy"[..], ROOM));
    }

    #[test]
    fn a_command_goes_on_once_it_has_room() {
        let mut receiver = CommandReceiver::new(8);
        let mut sent = b"a X {3+}\r\n\r\n}\r\nb\r\n".as_slice();
        let full = |needed| Received::Full {
            needed,
            waits: false,
        };
        assert_eq!(receiver.receive(&mut sent), full(9));
        receiver.set_room(10);
        assert_eq!(receiver.receive(&mut sent), full(15));
        receiver.set_room(15);
        let command = Received::Command(b"a X {3+}\r\n\r\n}\r\n".to_vec().into());
        assert_eq!(receiver.receive(&mut sent), command);
        assert_eq!(format!("{command:?}"), "Command(15 bytes)");
        assert!(!receiver.has_begun());
        let command = Received::Command(b"b\r\n".to_vec().into());
        assert_eq!(receiver.receive(&mut sent), command);
        assert_eq!(receiver.receive(&mut sent), Received::More);
    }

    #[test]
    fn nothing_that_was_read_stays_once_it_is_wiped() {
        let mut buffer = ReadBuffer::new(8);
        buffer.whole()[..6].copy_from_slice(b"secret");
        assert_eq!(buffer.read(6), b"secret");
        buffer.wipe(6);
        assert_eq!(buffer.whole(), [0; 8]);
    }

    /// Whatever the reads, and whatever its size against the room.
    #[test]
    fn a_message_is_given_apart_from_its_command() {
        let sent = b"a APPEND {1}\r\nx {8+}\r\nabc\r\n{3}\r\nb NOOP\r\n";
        for size in 1..=sent.len() {
            let mut receiver = CommandReceiver::new(30);
            receiver.take_messages();
            let (mut message, mut commands) = (Vec::new(), Vec::new());
            for mut read in sent.chunks(size) {
                loop {
                    if let Some(part) = receiver.message_part(&mut read) {
                        message.extend_from_slice(part);
                        continue;
                    }
                    match receiver.receive(&mut read) {
                        Received::More => break,
                        Received::Literal => receiver.accept_literal(),
                        Received::Message { length, waits } => {
                            assert_eq!((length, waits), (8, false));
                            assert_eq!(receiver.so_far(), &sent[..22]);
                            receiver.accept_message();
                        }
                        Received::Command(command) => commands.push(command.to_vec()),
                        other => panic!("{other:?}"),
                    }
                }
                assert!(read.is_empty());
            }
            assert_eq!(message, b"abc\r\n{3}");
            assert_eq!(commands, [&b"\r\n"[..], b"b NOOP\r\n"]);
        }
    }
}
