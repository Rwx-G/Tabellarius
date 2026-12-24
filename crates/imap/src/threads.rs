//! The answer to a `SORT` or a `THREAD`, as small as it can be: a session holds
//! it while its client reads.

use std::num::NonZeroU32;

use tabellarius_query::Uid;
use tabellarius_search::ThreadedMessage;
use tabellarius_types::limits::{
    IMAP_APPENDS_PER_ACCOUNT_MAX, IMAP_COMMAND_MAX_BYTES, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX,
    IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX, REFERENCE_LARGEST_MAILBOX_MESSAGES,
};

const OPENS_BITS: u32 = 2;
const OPENS_MAX: u32 = (1 << OPENS_BITS) - 1;
/// What is left at least for those that close, of the bytes of a message.
const CLOSES_BITS_MIN: u32 = 4;

const fn bits_of(number: usize) -> u32 {
    usize::BITS - number.leading_zeros()
}

const fn bytes_of(bits: u32) -> usize {
    bits.div_ceil(8) as usize
}

const _: () = {
    let bits = bits_of(IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX) + OPENS_BITS + CLOSES_BITS_MIN;
    assert!(
        bytes_of(bits) <= size_of::<u32>(),
        "a message a session shows could have no number here"
    );
    // Beside as many messages as the account may be sending, and beside one.
    // Fewer than two lists end for each message on average, so those that end
    // 63 or more, the most that fits the bits left, are one in 31 at most.
    let messages = REFERENCE_LARGEST_MAILBOX_MESSAGES as usize;
    let sorted = messages * bytes_of(bits_of(messages));
    let threaded = messages * bytes_of(bits_of(messages) + OPENS_BITS + CLOSES_BITS_MIN)
        + messages.div_ceil(31) * size_of::<u32>();
    let places = IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX;
    assert!(
        sorted <= (places - IMAP_APPENDS_PER_ACCOUNT_MAX) * IMAP_COMMAND_MAX_BYTES
            && threaded <= (places - 1) * IMAP_COMMAND_MAX_BYTES,
        "the largest Mailbox of the reference is not put in order while a message comes"
    );
};

/// A message, and the parentheses around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Threaded {
    /// The sequence number.
    pub(crate) number: u32,
    pub(crate) opens: u32,
    pub(crate) closes: u32,
}

/// The messages in the order they are told in.
#[derive(Debug)]
pub(crate) struct Threads {
    /// The bytes of each message in `packed`.
    bytes: usize,
    /// The low bits of these that have its number. The next ones have what opens
    /// before it, and those that are left what closes after it.
    number_bits: u32,
    /// The message closes this many or more: `many` has the number.
    many_at: u32,
    packed: Vec<u8>,
    /// How many close after each of those that close many.
    many: Vec<u32>,
}

impl Threads {
    /// The messages `uids`, of a Mailbox that shows so many, by the numbers
    /// `number_of` gives. One that has none is left out.
    pub(crate) fn sorted(
        shown: usize,
        uids: &[Uid],
        number_of: impl Fn(Uid) -> Option<NonZeroU32>,
    ) -> Self {
        let number_bits = bits_of(shown);
        let bytes = bytes_of(number_bits);
        let mut packed = Vec::with_capacity(uids.len() * bytes);
        for number in uids.iter().filter_map(|uid| number_of(*uid)) {
            packed.extend_from_slice(&number.get().to_le_bytes()[..bytes]);
        }
        Self {
            bytes,
            number_bits,
            many_at: u32::MAX,
            packed,
            many: Vec::new(),
        }
    }

    /// Those of `threads`, in the same way: nothing when one has no number, for
    /// no message can be left out.
    pub(crate) fn of(
        shown: usize,
        threads: &[ThreadedMessage],
        number_of: impl Fn(Uid) -> Option<NonZeroU32>,
    ) -> Option<Self> {
        let number_bits = bits_of(shown);
        let closes_at = number_bits + OPENS_BITS;
        let bytes = bytes_of(closes_at + CLOSES_BITS_MIN);
        let many_at = (1 << (8 * bytes as u32 - closes_at)) - 1;
        let is_many = |message: &&ThreadedMessage| message.closes >= many_at;
        let mut all = Self {
            bytes,
            number_bits,
            many_at,
            packed: Vec::with_capacity(threads.len() * bytes),
            many: Vec::with_capacity(threads.iter().filter(is_many).count()),
        };
        for message in threads {
            let number = number_of(message.uid)?.get();
            let opens = u32::from(message.opens);
            if opens > OPENS_MAX {
                return None;
            }
            if message.closes >= many_at {
                all.many.push(message.closes);
            }
            let closes = message.closes.min(many_at);
            let packed = number | opens << number_bits | closes << closes_at;
            all.packed.extend_from_slice(&packed.to_le_bytes()[..bytes]);
        }
        Some(all)
    }

    /// The memory they take.
    pub(crate) fn bytes(&self) -> usize {
        self.packed.capacity() + self.many.capacity() * size_of::<u32>()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = Threaded> + '_ {
        let mut many = self.many.iter();
        let messages = self.packed.chunks_exact(self.bytes.max(1));
        messages.map(move |bytes| {
            let mut message = [0; size_of::<u32>()];
            message[..bytes.len()].copy_from_slice(bytes);
            let message = u32::from_le_bytes(message);
            let around = message >> self.number_bits;
            let closes = around >> OPENS_BITS;
            Threaded {
                number: message & ((1 << self.number_bits) - 1),
                opens: around & OPENS_MAX,
                closes: if closes == self.many_at {
                    many.next().copied().unwrap_or(closes)
                } else {
                    closes
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(uid: u32, opens: u8, closes: u32) -> ThreadedMessage {
        ThreadedMessage {
            uid: Uid::new(uid).expect("not zero"),
            opens,
            closes,
        }
    }

    /// At each number of messages shown where one more takes a bit more.
    #[test]
    fn what_goes_in_comes_out_in_as_few_bytes_as_can_be() {
        let number_of = |uid: Uid| NonZeroU32::new(uid.get());
        for bits in 4..=20 {
            let shown = (1 << bits) - 1;
            let last = shown as u32;
            let closed = [
                0, 1, 2, 14, 15, 16, 62, 63, 64, 1_022, 1_023, 1_024, 900_000,
            ];
            let mut threads = vec![message(1, 0, 0)];
            for closes in closed {
                threads.push(message(last, 3, closes));
                threads.push(message(1, 1, closes));
            }
            let expected = threads.iter().map(|message| Threaded {
                number: message.uid.get(),
                opens: message.opens.into(),
                closes: message.closes,
            });
            let expected = expected.collect::<Vec<_>>();
            let kept = Threads::of(shown, &threads, number_of).expect("numbers");
            assert_eq!(kept.iter().collect::<Vec<_>>(), expected, "{shown}");
            let each = if bits <= 10 {
                2
            } else if bits <= 18 {
                3
            } else {
                4
            };
            let left = 8 * each as u32 - bits - OPENS_BITS;
            let many = closed.iter().filter(|closes| **closes >= (1 << left) - 1);
            assert_eq!(kept.bytes(), each * threads.len() + 8 * many.count());

            let uids: Vec<_> = threads.iter().map(|message| message.uid).collect();
            let kept = Threads::sorted(shown, &uids, number_of);
            let expected = uids.iter().map(|uid| Threaded {
                number: uid.get(),
                opens: 0,
                closes: 0,
            });
            assert!(kept.iter().eq(expected), "{shown}");
            let each = if bits <= 8 {
                1
            } else if bits <= 16 {
                2
            } else {
                3
            };
            assert_eq!(kept.bytes(), each * uids.len());
        }
    }

    #[test]
    fn a_message_without_a_number_is_left_out_or_leaves_no_answer() {
        let threads = [message(1, 1, 1), message(2, 1, 1)];
        let known = |uid: Uid| NonZeroU32::new(uid.get()).filter(|number| number.get() < 2);
        assert!(Threads::of(1, &threads, known).is_none());
        let sorted = Threads::sorted(1, &threads.map(|message| message.uid), known);
        assert!(sorted.iter().map(|message| message.number).eq([1]));
    }

    #[test]
    fn no_message_is_shown() {
        let number_of = |_| None;
        assert_eq!(Threads::sorted(0, &[], number_of).iter().count(), 0);
        let none = Threads::of(0, &[], number_of).expect("empty");
        assert_eq!((none.iter().count(), none.bytes()), (0, 0));
    }
}
