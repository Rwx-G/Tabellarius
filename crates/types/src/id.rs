//! Typed entity ids (spine convention Identifiers): a newtype per entity,
//! never a raw integer across a crate boundary, allocated by the owning
//! store's writer in its `prepare` step and never reused. The external form
//! of every id is lowercase base32. The RFC 4648 alphabet puts its digits
//! after its letters, so that form does not sort like the value: order ids,
//! never their text.

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const BITS_PER_CHARACTER: u32 = 5;

/// Characters in the external form of a 64-bit id: 64 bits in 5-bit
/// characters, rounded up.
pub const ID_TEXT_LEN: usize = u64::BITS.div_ceil(BITS_PER_CHARACTER) as usize;

/// The bits the external form holds beyond the 64 of the id; they are
/// always zero.
const PADDING_BITS: u32 = ID_TEXT_LEN as u32 * BITS_PER_CHARACTER - u64::BITS;

/// An id a store's writer allocates from its per-database allocator. The
/// writer never hands out a value twice, even after the row that used it
/// is deleted.
pub trait AllocatedId: Copy {
    /// The id holding an allocated value.
    fn from_allocated(value: NonZeroU64) -> Self;

    /// The allocated value.
    fn allocated(self) -> NonZeroU64;
}

/// Why the external form of an id was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdParseError {
    /// The text does not have the length of an id.
    #[error("an id has {ID_TEXT_LEN} characters, not {0}")]
    Length(usize),

    /// A character outside the lowercase base32 alphabet.
    #[error("character {position} is not lowercase base32")]
    Character {
        /// Zero-based position of the character.
        position: usize,
    },

    /// The padding bits of the last character are not zero: not the
    /// one external form of an id.
    #[error("the last character carries padding bits")]
    Padding,

    /// The text encodes zero, which no allocator hands out.
    #[error("zero is not an id")]
    Zero,
}

/// The external form of `value`: [`ID_TEXT_LEN`] lowercase base32
/// characters (RFC 4648 alphabet, no padding), big-endian.
fn render(value: NonZeroU64, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let bits = u128::from(value.get()) << PADDING_BITS;
    (0..ID_TEXT_LEN as u32).rev().try_for_each(|position| {
        let index = (bits >> (position * BITS_PER_CHARACTER)) & 0x1f;
        fmt::Write::write_char(formatter, char::from(ALPHABET[index as usize]))
    })
}

fn parse(text: &str) -> Result<NonZeroU64, IdParseError> {
    if text.len() != ID_TEXT_LEN {
        return Err(IdParseError::Length(text.len()));
    }
    let mut bits = 0u128;
    for (position, character) in text.bytes().enumerate() {
        let value = ALPHABET
            .iter()
            .position(|&letter| letter == character)
            .ok_or(IdParseError::Character { position })?;
        bits = (bits << BITS_PER_CHARACTER) | value as u128;
    }
    if bits & ((1 << PADDING_BITS) - 1) != 0 {
        return Err(IdParseError::Padding);
    }
    // 65 bits less the padding bit: the value fits a u64.
    NonZeroU64::new((bits >> PADDING_BITS) as u64).ok_or(IdParseError::Zero)
}

/// Defines the id of an entity: a value its store's writer allocates, with
/// the one external form of [`render`] and [`parse`].
macro_rules! allocated_id {
    ($(#[$documentation:meta])* $name:ident) => {
        $(#[$documentation])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(NonZeroU64);

        impl AllocatedId for $name {
            fn from_allocated(value: NonZeroU64) -> Self {
                Self(value)
            }

            fn allocated(self) -> NonZeroU64 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                render(self.0, formatter)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, concat!(stringify!($name), "({})"), self)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                parse(text).map(Self)
            }
        }
    };
}

allocated_id! {
    /// The id of an account: the `accounts/<id>/` directory of the data
    /// directory is named by its external form.
    ///
    /// ```
    /// use std::num::NonZeroU64;
    ///
    /// use tabellarius_types::id::{AccountId, AllocatedId};
    ///
    /// let id = AccountId::from_allocated(NonZeroU64::MIN);
    /// assert_eq!(id.to_string(), "aaaaaaaaaaaac");
    /// assert_eq!("aaaaaaaaaaaac".parse::<AccountId>(), Ok(id));
    /// assert!("AAAAAAAAAAAAC".parse::<AccountId>().is_err());
    /// ```
    AccountId
}

allocated_id! {
    /// The id of a Hosted domain.
    DomainId
}

allocated_id! {
    /// The id of a Mailbox, among those of its account.
    MailboxId
}

allocated_id! {
    /// The id of a message, among those of its account. It is not the
    /// `Message-ID` its sender chose, which two messages may share.
    MessageId
}

allocated_id! {
    /// The id of an Alias.
    AliasId
}

allocated_id! {
    /// The id of an App password, among those of the server.
    AppPasswordId
}

allocated_id! {
    /// The id of a thread, a conversation, among those of its account.
    ThreadId
}

allocated_id! {
    /// The id of an address book, among those of its account.
    AddressBookId
}

allocated_id! {
    /// The id of a contact, among those of its account.
    ContactId
}

allocated_id! {
    /// The id of a Sending identity. A name is free again after a deletion,
    /// the id is not: what is kept of an identity names it by this id.
    SendingIdentityId
}

allocated_id! {
    /// The id of a Delivery record: one message on its way to one recipient.
    /// Never drawn again, it names both for as long as somebody may ask.
    DeliveryId
}

allocated_id! {
    /// The id of a recipient that one Sending identity sent List mail to. Never
    /// drawn again: the links of that mail name the recipient by it.
    SendingRecipientId
}

allocated_id! {
    /// The id of a credential of a Sending identity.
    SendingCredentialId
}

/// Bytes of a 256-bit id: a [`QueueBlobId`] here, and the content-keyed
/// blob id of `crypto`, which share one external form.
pub const ID256_BYTES: usize = 32;

/// Characters in the external form of a 256-bit id: its bits in 5-bit
/// characters, rounded up.
pub const ID256_TEXT_LEN: usize = base32_len(ID256_BYTES);

/// Characters of `bytes` bytes in lowercase base32, without padding.
pub(crate) const fn base32_len(bytes: usize) -> usize {
    (8 * bytes).div_ceil(BITS_PER_CHARACTER as usize)
}

/// Bytes of a [`QueueBlobId`].
pub const QUEUE_BLOB_ID_BYTES: usize = ID256_BYTES;

/// Characters in the external form of a [`QueueBlobId`].
pub const QUEUE_BLOB_ID_TEXT_LEN: usize = ID256_TEXT_LEN;

/// Why the external form of a 256-bit id was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Id256Error {
    /// The text does not have the length of a 256-bit id.
    #[error("a 256-bit id has {ID256_TEXT_LEN} characters, not {0}")]
    Length(usize),

    /// A character outside the lowercase base32 alphabet.
    #[error("character {position} is not lowercase base32")]
    Character {
        /// Zero-based position of the character.
        position: usize,
    },

    /// The padding bits of the last character are not zero: not the one
    /// external form of a 256-bit id.
    #[error("the last character carries padding bits")]
    Padding,
}

/// Writes the external form of the 256-bit id `bytes` to `output`:
/// [`ID256_TEXT_LEN`] lowercase base32 characters (RFC 4648 alphabet, no
/// padding), the padding bits of the last one clear.
pub fn write_id256(bytes: &[u8; ID256_BYTES], output: &mut impl fmt::Write) -> fmt::Result {
    write_base32(bytes, output)
}

/// Writes `bytes` in lowercase base32, [`base32_len`] characters, the padding
/// bits of the last one clear.
pub(crate) fn write_base32(bytes: &[u8], output: &mut impl fmt::Write) -> fmt::Result {
    let mut accumulator = 0u16;
    let mut pending_bits = 0;
    for &byte in bytes {
        accumulator = (accumulator << 8) | u16::from(byte);
        pending_bits += 8;
        while pending_bits >= BITS_PER_CHARACTER {
            pending_bits -= BITS_PER_CHARACTER;
            let index = usize::from((accumulator >> pending_bits) & 0x1f);
            output.write_char(char::from(ALPHABET[index]))?;
        }
    }
    if pending_bits > 0 {
        let index = usize::from((accumulator << (BITS_PER_CHARACTER - pending_bits)) & 0x1f);
        output.write_char(char::from(ALPHABET[index]))?;
    }
    Ok(())
}

/// The 256-bit id whose external form is `text`, accepting the form
/// [`write_id256`] writes and no other.
pub fn parse_id256(text: &str) -> Result<[u8; ID256_BYTES], Id256Error> {
    if text.len() != ID256_TEXT_LEN {
        return Err(Id256Error::Length(text.len()));
    }
    parse_base32(text).map_err(|error| match error {
        Base32Error::Character { position } => Id256Error::Character { position },
        Base32Error::Padding => Id256Error::Padding,
    })
}

/// Why a text of the right length is not what [`write_base32`] writes.
pub(crate) enum Base32Error {
    Character { position: usize },
    Padding,
}

/// The bytes [`write_base32`] writes as `text`, which has [`base32_len`]
/// characters for them: the caller checks it.
pub(crate) fn parse_base32<const LENGTH: usize>(text: &str) -> Result<[u8; LENGTH], Base32Error> {
    let mut bytes = [0u8; LENGTH];
    let mut next = bytes.iter_mut();
    let mut accumulator = 0u16;
    let mut pending_bits = 0;
    for (position, character) in text.bytes().enumerate() {
        let value = ALPHABET
            .iter()
            .position(|&letter| letter == character)
            .ok_or(Base32Error::Character { position })?;
        accumulator = (accumulator << BITS_PER_CHARACTER) | value as u16;
        pending_bits += BITS_PER_CHARACTER;
        if pending_bits >= 8 {
            pending_bits -= 8;
            if let Some(byte) = next.next() {
                *byte = (accumulator >> pending_bits) as u8;
            }
        }
        accumulator &= (1 << pending_bits) - 1;
    }
    if accumulator != 0 {
        return Err(Base32Error::Padding);
    }
    Ok(bytes)
}

/// The id of a queue blob, `queue/blobs/<id>` (AD-8): 32 random bytes
/// chosen by its writer, bound into the sealed blob's final chunk under
/// the server DEK. It is a type of its own, with no conversion to or from
/// an account blob id, so a `queue.db` row cannot name an account blob.
/// Its external form is the 256-bit one of [`write_id256`], the form
/// account blob ids have; parsing accepts that form only.
///
/// ```
/// use tabellarius_types::id::{QUEUE_BLOB_ID_BYTES, QUEUE_BLOB_ID_TEXT_LEN, QueueBlobId};
///
/// let id = QueueBlobId::from_bytes([7; QUEUE_BLOB_ID_BYTES]);
/// let text = id.to_string();
/// assert_eq!(text.len(), QUEUE_BLOB_ID_TEXT_LEN);
/// assert_eq!(text.parse::<QueueBlobId>(), Ok(id));
/// assert!(text.to_uppercase().parse::<QueueBlobId>().is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct QueueBlobId([u8; QUEUE_BLOB_ID_BYTES]);

impl QueueBlobId {
    /// The id holding `bytes`, which its writer draws at random.
    pub const fn from_bytes(bytes: [u8; QUEUE_BLOB_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; QUEUE_BLOB_ID_BYTES] {
        &self.0
    }
}

impl fmt::Display for QueueBlobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_id256(&self.0, formatter)
    }
}

impl fmt::Debug for QueueBlobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "QueueBlobId({self})")
    }
}

impl FromStr for QueueBlobId {
    type Err = Id256Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_id256(text).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_queue_blob_id_has_one_external_form() {
        for bytes in [
            [0u8; QUEUE_BLOB_ID_BYTES],
            [0xff; QUEUE_BLOB_ID_BYTES],
            std::array::from_fn(|index| index as u8),
        ] {
            let id = QueueBlobId::from_bytes(bytes);
            let text = id.to_string();
            assert_eq!(text.len(), QUEUE_BLOB_ID_TEXT_LEN);
            assert!(text.bytes().all(|byte| ALPHABET.contains(&byte)), "{text}");
            assert_eq!(text.parse::<QueueBlobId>(), Ok(id), "{text}");
            assert_eq!(id.as_bytes(), &bytes);
        }
        let text = QueueBlobId::from_bytes([0xa5; QUEUE_BLOB_ID_BYTES]).to_string();
        assert_eq!(
            text[1..].parse::<QueueBlobId>(),
            Err(Id256Error::Length(QUEUE_BLOB_ID_TEXT_LEN - 1))
        );
        assert_eq!(
            text.to_uppercase().parse::<QueueBlobId>(),
            Err(Id256Error::Character { position: 0 })
        );
        // The text holds more bits than the id, so the last character
        // parses only when the padding bits it carries are clear.
        let padding_bits =
            QUEUE_BLOB_ID_TEXT_LEN * BITS_PER_CHARACTER as usize - 8 * QUEUE_BLOB_ID_BYTES;
        let clear_padding: Vec<u8> = ALPHABET
            .iter()
            .enumerate()
            .filter(|(value, _)| value % (1 << padding_bits) == 0)
            .map(|(_, &letter)| letter)
            .collect();
        let valid_last: Vec<u8> = ALPHABET
            .iter()
            .copied()
            .filter(|&last| {
                let mut edited = text.clone().into_bytes();
                *edited.last_mut().expect("a last character") = last;
                String::from_utf8(edited)
                    .expect("ascii")
                    .parse::<QueueBlobId>()
                    .is_ok()
            })
            .collect();
        assert_eq!(valid_last, clear_padding);
        let mut padded = text.into_bytes();
        *padded.last_mut().expect("a last character") = b'b';
        assert_eq!(
            String::from_utf8(padded)
                .expect("ascii")
                .parse::<QueueBlobId>(),
            Err(Id256Error::Padding)
        );
    }

    fn id(value: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(value).expect("a non-zero value"))
    }

    fn same_form<Id>(text: &str, value: u64)
    where
        Id: AllocatedId + FromStr<Err = IdParseError> + fmt::Display,
    {
        let id: Id = text.parse().expect("the same form");
        assert_eq!(id.allocated().get(), value);
        assert_eq!(id.to_string(), text);
    }

    #[test]
    fn base32_round_trips_at_any_length() {
        fn round_trip<const LENGTH: usize>() {
            for bytes in [[0; LENGTH], [0xa5; LENGTH], [u8::MAX; LENGTH]] {
                let mut text = String::new();
                write_base32(&bytes, &mut text).expect("a String takes the text");
                assert_eq!(text.len(), base32_len(LENGTH));
                assert_eq!(parse_base32(&text).ok(), Some(bytes), "{text}");
            }
        }
        round_trip::<1>();
        round_trip::<27>();
        round_trip::<ID256_BYTES>();
        // No bit to spare in the last character.
        round_trip::<35>();
    }

    #[test]
    fn the_external_form_round_trips_at_the_edges() {
        for value in [1, 2, 31, 32, 1 << 32, u64::MAX - 1, u64::MAX] {
            let text = id(value).to_string();
            assert_eq!(text.len(), ID_TEXT_LEN);
            assert!(text.bytes().all(|byte| ALPHABET.contains(&byte)), "{text}");
            assert_eq!(text.parse::<AccountId>(), Ok(id(value)), "{text}");
            same_form::<AliasId>(&text, value);
            same_form::<AppPasswordId>(&text, value);
            same_form::<DeliveryId>(&text, value);
            same_form::<DomainId>(&text, value);
            same_form::<MailboxId>(&text, value);
            same_form::<MessageId>(&text, value);
            same_form::<SendingCredentialId>(&text, value);
            same_form::<SendingIdentityId>(&text, value);
            same_form::<SendingRecipientId>(&text, value);
            same_form::<ThreadId>(&text, value);
        }
    }

    #[test]
    fn only_the_one_external_form_parses() {
        let text = id(42).to_string();
        assert_eq!(
            text[1..].parse::<AccountId>(),
            Err(IdParseError::Length(ID_TEXT_LEN - 1))
        );
        assert_eq!(
            text.to_uppercase().parse::<AccountId>(),
            Err(IdParseError::Character { position: 0 })
        );
        let mut padded = text.into_bytes();
        let last = padded.len() - 1;
        padded[last] = b'b';
        let padded = String::from_utf8(padded).expect("ascii");
        assert_eq!(padded.parse::<AccountId>(), Err(IdParseError::Padding));
        assert_eq!(
            "a".repeat(ID_TEXT_LEN).parse::<AccountId>(),
            Err(IdParseError::Zero)
        );
    }
}
