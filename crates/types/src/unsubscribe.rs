//! The token of an unsubscribe: what the links of one copy of List mail carry,
//! to say which recipient of which message asks, and that this server wrote it.
//!
//! [`UnsubscribeToken::VERSION_BYTES`] and the constants beside it have the
//! layout, integers big-endian: the format, the version of the key, the id of
//! the recipient, the id of the delivery, then the start of an HMAC-SHA-256. The
//! id of the recipient outlives the Delivery record, which is why both are there.
//!
//! The MAC is of all that, then of the Sending identity and the address the
//! recipient is found by. Neither is in the token: whoever checks it looks up who
//! has the id now. A database that is put back gives its later ids again, and a
//! link of before is then of nobody, not of whoever has its number.

use std::fmt;
use std::num::NonZeroU64;

use crate::address::{LOCAL_PART_MAX_LEN, unquoted};
use crate::address_key::AddressKey;
use crate::bounce::BounceToken;
use crate::id::{
    AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId, base32_len, parse_base32,
    write_base32,
};

/// What a local part that is a token starts with. No address of a holder has
/// a `+`, and an account `u` whose tag has the structure of a token is nobody's
/// wish.
const PREFIX: &str = "u+";

/// The one format there is.
const FORMAT: u8 = 1;

const FORMAT_BYTES: usize = 1;
const ID_BYTES: usize = size_of::<u64>();
const TOKEN_BYTES: usize = UnsubscribeToken::NAMING_BYTES + UnsubscribeToken::MAC_BYTES;

/// Stands for the address of an id that nobody has, so that its MAC takes the
/// time of another one. No address is without a domain.
const NOBODY: &str = "nobody-has-this-id";

/// Where the page and the one-click request of a token are, on the Web host: its
/// text follows.
pub const UNSUBSCRIBE_PATH: &str = "/unsubscribe/";

/// Who asks to be written to no more: a recipient, by a copy of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsubscriber {
    /// The recipient, as one Sending identity knows it.
    pub recipient: SendingRecipientId,
    /// The Delivery record of the copy, which may be gone.
    pub delivery: DeliveryId,
}

/// What came of an unsubscribe, to be counted. None says of whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnsubscribeOutcome {
    /// The recipient is on the Suppression list from now on.
    Unsubscribed,
    /// They had unsubscribed before: nothing was written.
    Again,
    /// No key of this server signed the token for who has the id in it, or it is
    /// too old.
    Forged,
    /// The same, past what one network may ask for.
    TooManyForged,
    /// Nobody has the id in it, any more or ever, or their Sending identity is
    /// deleted.
    NotKnown,
    /// Too many others were being written: the client has to come again.
    Busy,
    /// It has to come again, for a fault of the store.
    StoreFailed,
    /// The request or the message was not there whole.
    NotReceived,
}

impl UnsubscribeOutcome {
    /// Every one of them.
    pub const ALL: &[Self] = &[
        Self::Unsubscribed,
        Self::Again,
        Self::Forged,
        Self::TooManyForged,
        Self::NotKnown,
        Self::Busy,
        Self::StoreFailed,
        Self::NotReceived,
    ];

    /// Its name in the logs and the metrics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unsubscribed => "unsubscribed",
            Self::Again => "again",
            Self::Forged => "forged",
            Self::TooManyForged => "too_many_forged",
            Self::NotKnown => "not_known",
            Self::Busy => "busy",
            Self::StoreFailed => "store_failed",
            Self::NotReceived => "not_received",
        }
    }
}

/// Who has the id of a recipient now.
#[derive(Clone, Copy)]
pub struct IdHolder<'a> {
    /// The Sending identity that knows the recipient.
    pub identity: SendingIdentityId,
    /// What the recipient is found by.
    pub address: &'a AddressKey,
}

/// Does not show the address.
impl fmt::Debug for IdHolder<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdHolder")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// A text with the structure of a token. Whoever asks the server chooses it: it
/// gives its [`Unsubscriber`] to [`UnsubscribeToken::verified`] alone.
///
/// ```
/// use std::num::NonZeroU64;
///
/// use tabellarius_types::address_key::AddressKey;
/// use tabellarius_types::id::{
///     AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId,
/// };
/// use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeToken, Unsubscriber};
///
/// let address = AddressKey::of("user01@example.net").expect("an address");
/// let holder = IdHolder {
///     identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
///     address: &address,
/// };
/// let of = Unsubscriber {
///     recipient: SendingRecipientId::from_allocated(NonZeroU64::MIN),
///     delivery: DeliveryId::from_allocated(NonZeroU64::MIN),
/// };
/// // `crypto` makes the MAC, and checks it.
/// let token =
///     UnsubscribeToken::signed(7, of, holder, |_signed| [0xa5; UnsubscribeToken::MAC_BYTES]);
///
/// // In a link, and as the local part of an address.
/// let read = UnsubscribeToken::read(&token.to_string().to_uppercase()).expect("a token");
/// let local_part = format!("{}", token.local_part());
/// assert_eq!(UnsubscribeToken::read_local_part(&local_part), Some(read));
/// assert_eq!(read.key_version(), 7);
/// assert_eq!(read.recipient(), of.recipient);
/// assert_eq!(read.verified(Some(holder), |_signed, mac| *mac == [0xa5; 16]), Some(of));
/// assert_eq!(read.verified(Some(holder), |_signed, _mac| false), None);
/// assert_eq!(read.verified(None, |_signed, _mac| true), None);
/// assert_eq!(UnsubscribeToken::read_local_part("u+news"), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnsubscribeToken {
    key_version: u16,
    of: Unsubscriber,
    mac: [u8; UnsubscribeToken::MAC_BYTES],
}

impl UnsubscribeToken {
    /// Bytes of the version of the key.
    pub const VERSION_BYTES: usize = size_of::<u16>();

    /// Bytes before the MAC, which is of them first.
    pub const NAMING_BYTES: usize = FORMAT_BYTES + Self::VERSION_BYTES + 2 * ID_BYTES;

    /// Bytes of the MAC.
    pub const MAC_BYTES: usize = 16;

    /// The characters of a token.
    pub const TEXT_LEN: usize = base32_len(TOKEN_BYTES);

    /// The characters of a token as a local part.
    pub const LOCAL_PART_LEN: usize = PREFIX.len() + Self::TEXT_LEN;

    /// The token of `of`, whose recipient is `holder`, under the version
    /// `key_version` of the key, by which `mac` signs the bytes it is given.
    pub fn signed(
        key_version: u16,
        of: Unsubscriber,
        holder: IdHolder<'_>,
        mac: impl FnOnce(&[u8]) -> [u8; Self::MAC_BYTES],
    ) -> Self {
        Self {
            key_version,
            of,
            mac: mac(&signed_bytes(key_version, of, Some(holder))),
        }
    }

    /// The token `text` is, in any case. `None` for another text.
    pub fn read(text: &str) -> Option<Self> {
        if text.len() != Self::TEXT_LEN {
            return None;
        }
        let bytes: [u8; TOKEN_BYTES] = parse_base32(&text.to_ascii_lowercase()).ok()?;
        let (&[format], rest) = bytes.split_first_chunk()?;
        let (key_version, rest) = rest.split_first_chunk()?;
        let (recipient, rest) = rest.split_first_chunk()?;
        let (delivery, mac) = rest.split_first_chunk()?;
        if format != FORMAT {
            return None;
        }
        Some(Self {
            key_version: u16::from_be_bytes(*key_version),
            of: Unsubscriber {
                recipient: SendingRecipientId::from_allocated(id(*recipient)?),
                delivery: DeliveryId::from_allocated(id(*delivery)?),
            },
            mac: mac.try_into().ok()?,
        })
    }

    /// The token `local_part` is written as, in any case and with or without
    /// quotes. `None` for an ordinary address.
    pub fn read_local_part(local_part: &str) -> Option<Self> {
        let written = unquoted(local_part);
        let (prefix, text) = written.split_at_checked(PREFIX.len())?;
        match prefix.eq_ignore_ascii_case(PREFIX) {
            true => Self::read(text),
            false => None,
        }
    }

    /// The token as a local part.
    pub fn local_part(&self) -> impl fmt::Display {
        LocalPart(*self)
    }

    /// The version of the key it says it is signed with.
    pub fn key_version(&self) -> u16 {
        self.key_version
    }

    /// The recipient it names, whoever wrote it: good to look up who has the id,
    /// and for nothing else.
    pub fn recipient(&self) -> SendingRecipientId {
        self.of.recipient
    }

    /// Whom it is of, once `is_right` finds that its MAC is that of the signed
    /// bytes, under the key of [`UnsubscribeToken::key_version`]. `holder` has the
    /// id [`UnsubscribeToken::recipient`] now. When nobody does, `is_right` is asked
    /// all the same, which takes as long, and it is of nobody.
    pub fn verified(
        &self,
        holder: Option<IdHolder<'_>>,
        is_right: impl FnOnce(&[u8], &[u8; Self::MAC_BYTES]) -> bool,
    ) -> Option<Unsubscriber> {
        let signed = signed_bytes(self.key_version, self.of, holder);
        (is_right(&signed, &self.mac) && holder.is_some()).then_some(self.of)
    }
}

fn id(bytes: [u8; ID_BYTES]) -> Option<NonZeroU64> {
    NonZeroU64::new(u64::from_be_bytes(bytes))
}

/// What the MAC is of. The address comes last, behind what has one length.
fn signed_bytes(key_version: u16, of: Unsubscriber, holder: Option<IdHolder<'_>>) -> Vec<u8> {
    let (identity, address) = holder.map_or((0, NOBODY), |holder| {
        let identity = holder.identity.allocated().get();
        (identity, holder.address.as_str())
    });
    let naming = naming_bytes(key_version, of);
    [&naming[..], &identity.to_be_bytes(), address.as_bytes()].concat()
}

fn naming_bytes(key_version: u16, of: Unsubscriber) -> [u8; UnsubscribeToken::NAMING_BYTES] {
    let mut bytes = [FORMAT; UnsubscribeToken::NAMING_BYTES];
    let (version, ids) = bytes[FORMAT_BYTES..].split_at_mut(UnsubscribeToken::VERSION_BYTES);
    version.copy_from_slice(&key_version.to_be_bytes());
    let (recipient, delivery) = ids.split_at_mut(ID_BYTES);
    recipient.copy_from_slice(&of.recipient.allocated().get().to_be_bytes());
    delivery.copy_from_slice(&of.delivery.allocated().get().to_be_bytes());
    bytes
}

const _: () = assert!(
    UnsubscribeToken::LOCAL_PART_LEN <= LOCAL_PART_MAX_LEN,
    "a token does not fit in a local part"
);

// So that no local part is a token of both sorts, whatever the prefixes are.
const _: () = assert!(UnsubscribeToken::LOCAL_PART_LEN != BounceToken::TEXT_LEN);

impl fmt::Display for UnsubscribeToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = [0; TOKEN_BYTES];
        let (naming, mac) = bytes.split_at_mut(Self::NAMING_BYTES);
        naming.copy_from_slice(&naming_bytes(self.key_version, self.of));
        mac.copy_from_slice(&self.mac);
        write_base32(&bytes, formatter)
    }
}

struct LocalPart(UnsubscribeToken);

impl fmt::Display for LocalPart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}{}", self.0)
    }
}

/// Shows neither the ids nor the MAC: whoever reads a token can use it.
impl fmt::Debug for UnsubscribeToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnsubscribeToken")
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; UnsubscribeToken::MAC_BYTES] = [0xa5; UnsubscribeToken::MAC_BYTES];

    fn of(recipient: u64, delivery: u64) -> Unsubscriber {
        let id = |value| NonZeroU64::new(value).expect("not zero");
        Unsubscriber {
            recipient: SendingRecipientId::from_allocated(id(recipient)),
            delivery: DeliveryId::from_allocated(id(delivery)),
        }
    }

    fn key(address: &str) -> AddressKey {
        AddressKey::of(address).expect("an address")
    }

    fn holder(identity: u64, address: &AddressKey) -> IdHolder<'_> {
        let identity = NonZeroU64::new(identity).expect("not zero");
        IdHolder {
            identity: SendingIdentityId::from_allocated(identity),
            address,
        }
    }

    fn token() -> UnsubscribeToken {
        let address = key("a@example.net");
        UnsubscribeToken::signed(0x0102, of(0x0304, 0x0506), holder(7, &address), |_| MAC)
    }

    /// `bytes` as a text, whatever they say.
    fn written(bytes: &[u8]) -> String {
        let mut text = String::new();
        write_base32(bytes, &mut text).expect("a String takes the text");
        text
    }

    #[test]
    fn a_token_is_read_as_it_was_written_in_any_case_and_in_quotes() {
        for (key_version, recipient, delivery) in [
            (0, 1, 2),
            (0x0102, 0x0304, 1),
            (u16::MAX, u64::MAX, u64::MAX),
        ] {
            let of = of(recipient, delivery);
            let address = key("a@example.net");
            let holder = holder(7, &address);
            let token = UnsubscribeToken::signed(key_version, of, holder, |_| MAC);
            let text = token.to_string();
            assert_eq!(text.len(), UnsubscribeToken::TEXT_LEN);
            assert_eq!(text, text.to_lowercase());
            for form in [text.clone(), text.to_uppercase()] {
                let read = UnsubscribeToken::read(&form).expect("a token");
                assert_eq!(read, token, "{form}");
                assert_eq!(read.to_string(), text);
                assert_eq!(read.key_version(), key_version);
                assert_eq!(read.recipient(), of.recipient);
                let verified = read.verified(Some(holder), |signed, mac| {
                    assert_eq!(signed, signed_bytes(key_version, of, Some(holder)));
                    *mac == MAC
                });
                assert_eq!(verified, Some(of));
            }
            let address = token.local_part().to_string();
            assert_eq!(address.len(), UnsubscribeToken::LOCAL_PART_LEN);
            let escaped = address.replace('+', "\\+");
            for form in [
                address.clone(),
                address.to_uppercase(),
                format!("\"{address}\""),
                format!("\"{escaped}\""),
            ] {
                let read = UnsubscribeToken::read_local_part(&form);
                assert_eq!(read, Some(token), "{form}");
            }
        }
    }

    #[test]
    fn the_signed_bytes_are_those_of_the_token_then_who_has_the_id() {
        let address = key("User01@EXAMPLE.net");
        UnsubscribeToken::signed(
            0x0102,
            of(0x0304, 0x0506),
            holder(0x0708, &address),
            |signed| {
                let ids = [1, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0, 0, 0, 0, 5, 6];
                let identity = [0, 0, 0, 0, 0, 0, 7, 8];
                let expected = [&ids[..], &identity, b"user01@example.net"].concat();
                assert_eq!(signed, expected);
                MAC
            },
        );
    }

    #[test]
    fn a_token_whose_mac_is_wrong_is_of_nobody() {
        let address = key("a@example.net");
        let holder = Some(holder(7, &address));
        assert_eq!(token().verified(holder, |_, _| false), None);
    }

    /// Nor does it take less work, which would tell that there is no such id.
    #[test]
    fn an_id_nobody_has_is_checked_all_the_same_and_is_of_nobody() {
        let mut asked = Vec::new();
        let verified = token().verified(None, |signed, _| {
            asked.push(signed.to_vec());
            true
        });
        assert_eq!(verified, None);
        let [signed] = &asked[..] else {
            panic!("once: {asked:?}");
        };
        let address = key("user01@example.net");
        let of_somebody = signed_bytes(1, of(1, 1), Some(holder(1, &address)));
        assert_eq!(signed.len(), of_somebody.len());
    }

    #[test]
    fn debug_of_a_holder_shows_no_address() {
        let address = key("a@example.net");
        let shown = format!("{:?}", holder(7, &address));
        assert!(!shown.contains("example"), "{shown}");
    }

    #[test]
    fn another_text_is_no_token() {
        let text = token().to_string();
        let naming = naming_bytes(0x0102, of(0x0304, 0x0506));
        let mut other_format = naming;
        other_format[0] = FORMAT + 1;
        let without = |place: usize| {
            let mut bytes = naming;
            bytes[FORMAT_BYTES + UnsubscribeToken::VERSION_BYTES + place * ID_BYTES..][..ID_BYTES]
                .fill(0);
            written(&[&bytes[..], &MAC].concat())
        };
        for other in [
            "",
            "news",
            &text[..text.len() - 1],
            &format!("{text}a"),
            &format!("{}1", &text[1..]),
            &format!("{}\u{e9}", &text[2..]),
            &written(&[&other_format[..], &MAC].concat()),
            &without(0),
            &without(1),
            &token().local_part().to_string(),
        ] {
            assert_eq!(UnsubscribeToken::read(other), None, "{other}");
            let address = format!("{PREFIX}{other}");
            assert_eq!(UnsubscribeToken::read_local_part(&address), None, "{other}");
        }
    }

    #[test]
    fn a_local_part_without_the_prefix_is_an_ordinary_one() {
        let text = token().to_string();
        for ordinary in [
            "",
            "u",
            "u+",
            "\u{e9}",
            "\"\"",
            &text,
            &format!("b+{text}"),
            &format!("u-{text}"),
            &format!("\"u+{text}"),
        ] {
            assert_eq!(
                UnsubscribeToken::read_local_part(ordinary),
                None,
                "{ordinary}"
            );
        }
    }

    #[test]
    fn no_token_is_read_as_one_of_the_other_sort() {
        let own = token().local_part().to_string();
        assert_eq!(BounceToken::read(&own), None);
        assert_eq!(BounceToken::read(&own.replacen('u', "b", 1)), None);
        let delivery = of(1, 1).delivery;
        let bounce = BounceToken::signed(1, delivery, |_| MAC).to_string();
        assert_eq!(UnsubscribeToken::read_local_part(&bounce), None);
        let under_the_prefix = bounce.replacen('b', "u", 1);
        assert_eq!(UnsubscribeToken::read_local_part(&under_the_prefix), None);
    }

    #[test]
    fn debug_shows_neither_the_token_nor_whom_it_is_of() {
        assert_eq!(
            format!("{:?}", token()),
            "UnsubscribeToken { key_version: 258, .. }"
        );
    }
}
