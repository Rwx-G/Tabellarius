//! The token of a return path: the local part of the envelope sender of one
//! message to one recipient. A bounce comes back to it, and nobody can make one
//! up without the key.
//!
//! [`BounceToken::VERSION_BYTES`] and the constants beside it have the layout,
//! integers big-endian: the format, the version of the key, the id of the
//! delivery, then the start of an HMAC-SHA-256 of all that.

use std::fmt;
use std::num::NonZeroU64;

use crate::address::{LOCAL_PART_MAX_LEN, unquoted};
use crate::id::{AllocatedId, DeliveryId, base32_len, parse_base32, write_base32};

/// What a local part that is a token starts with. No address of a holder has
/// a `+`, so none is taken for one.
const PREFIX: &str = "b+";

/// The one format there is.
const FORMAT: u8 = 1;

const FORMAT_BYTES: usize = 1;
const ID_BYTES: usize = size_of::<u64>();
const TOKEN_BYTES: usize = BounceToken::SIGNED_BYTES + BounceToken::MAC_BYTES;

/// A local part with the structure of a token. Whoever writes to the server
/// chooses it: it gives its [`DeliveryId`] to [`BounceToken::verified`] alone.
///
/// ```
/// use std::num::NonZeroU64;
///
/// use tabellarius_types::bounce::BounceToken;
/// use tabellarius_types::id::{AllocatedId, DeliveryId};
///
/// let delivery = DeliveryId::from_allocated(NonZeroU64::MIN);
/// // `crypto` makes the MAC, and checks it.
/// let token = BounceToken::signed(7, delivery, |_signed| [0xa5; BounceToken::MAC_BYTES]);
///
/// let read = BounceToken::read(&token.to_string().to_uppercase()).expect("a token");
/// assert_eq!(read.key_version(), 7);
/// assert_eq!(read.verified(|_signed, mac| *mac == [0xa5; 16]), Some(delivery));
/// assert_eq!(read.verified(|_signed, _mac| false), None);
/// assert_eq!(BounceToken::read("b+news"), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BounceToken {
    key_version: u16,
    delivery: DeliveryId,
    mac: [u8; BounceToken::MAC_BYTES],
}

impl BounceToken {
    /// Bytes of the version of the key.
    pub const VERSION_BYTES: usize = size_of::<u16>();

    /// Bytes the MAC is of.
    pub const SIGNED_BYTES: usize = FORMAT_BYTES + Self::VERSION_BYTES + ID_BYTES;

    /// Bytes of the MAC.
    pub const MAC_BYTES: usize = 16;

    /// The characters of a token as a local part.
    pub const TEXT_LEN: usize = PREFIX.len() + base32_len(TOKEN_BYTES);

    /// The token of `delivery` under the version `key_version` of the key, by
    /// which `mac` signs the bytes it is given.
    pub fn signed(
        key_version: u16,
        delivery: DeliveryId,
        mac: impl FnOnce(&[u8; Self::SIGNED_BYTES]) -> [u8; Self::MAC_BYTES],
    ) -> Self {
        Self {
            key_version,
            delivery,
            mac: mac(&signed_bytes(key_version, delivery)),
        }
    }

    /// The token `local_part` is written as, in any case and with or without
    /// quotes. `None` for an ordinary address.
    pub fn read(local_part: &str) -> Option<Self> {
        let written = unquoted(local_part);
        if written.len() != Self::TEXT_LEN {
            return None;
        }
        let written = written.to_ascii_lowercase();
        let bytes: [u8; TOKEN_BYTES] = parse_base32(written.strip_prefix(PREFIX)?).ok()?;
        let (&[format], rest) = bytes.split_first_chunk()?;
        let (key_version, rest) = rest.split_first_chunk()?;
        let (delivery, mac) = rest.split_first_chunk()?;
        if format != FORMAT {
            return None;
        }
        Some(Self {
            key_version: u16::from_be_bytes(*key_version),
            delivery: DeliveryId::from_allocated(NonZeroU64::new(u64::from_be_bytes(*delivery))?),
            mac: mac.try_into().ok()?,
        })
    }

    /// The version of the key it says it is signed with.
    pub fn key_version(&self) -> u16 {
        self.key_version
    }

    /// The delivery it is of, once `is_right` finds that its MAC is that of the
    /// signed bytes, under the key of [`BounceToken::key_version`].
    pub fn verified(
        &self,
        is_right: impl FnOnce(&[u8; Self::SIGNED_BYTES], &[u8; Self::MAC_BYTES]) -> bool,
    ) -> Option<DeliveryId> {
        is_right(&signed_bytes(self.key_version, self.delivery), &self.mac).then_some(self.delivery)
    }
}

fn signed_bytes(key_version: u16, delivery: DeliveryId) -> [u8; BounceToken::SIGNED_BYTES] {
    let mut bytes = [FORMAT; BounceToken::SIGNED_BYTES];
    let (version, id) = bytes[FORMAT_BYTES..].split_at_mut(BounceToken::VERSION_BYTES);
    version.copy_from_slice(&key_version.to_be_bytes());
    id.copy_from_slice(&delivery.allocated().get().to_be_bytes());
    bytes
}

const _: () = assert!(
    BounceToken::TEXT_LEN <= LOCAL_PART_MAX_LEN,
    "a token does not fit in a local part"
);

/// The local part.
impl fmt::Display for BounceToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = [0; TOKEN_BYTES];
        let (signed, mac) = bytes.split_at_mut(Self::SIGNED_BYTES);
        signed.copy_from_slice(&signed_bytes(self.key_version, self.delivery));
        mac.copy_from_slice(&self.mac);
        formatter.write_str(PREFIX)?;
        write_base32(&bytes, formatter)
    }
}

/// Shows neither the delivery nor the MAC: whoever reads a token can use it.
impl fmt::Debug for BounceToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BounceToken")
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; BounceToken::MAC_BYTES] = [0xa5; BounceToken::MAC_BYTES];

    fn delivery(value: u64) -> DeliveryId {
        DeliveryId::from_allocated(NonZeroU64::new(value).expect("not zero"))
    }

    fn token() -> BounceToken {
        BounceToken::signed(0x0102, delivery(0x0304), |_| MAC)
    }

    /// `bytes` as a local part, whatever they say.
    fn written(bytes: &[u8]) -> String {
        let mut text = PREFIX.to_owned();
        write_base32(bytes, &mut text).expect("a String takes the text");
        text
    }

    #[test]
    fn a_token_is_read_as_it_was_written_in_any_case_and_in_quotes() {
        for (key_version, id) in [(0, 1), (0x0102, 0x0304), (u16::MAX, u64::MAX)] {
            let token = BounceToken::signed(key_version, delivery(id), |_| MAC);
            let text = token.to_string();
            assert_eq!(text.len(), BounceToken::TEXT_LEN);
            assert_eq!(text, text.to_lowercase());
            let escaped = text.replace('+', "\\+");
            for form in [
                text.clone(),
                text.to_uppercase(),
                format!("\"{text}\""),
                format!("\"{escaped}\""),
            ] {
                let read = BounceToken::read(&form).expect("a token");
                assert_eq!(read, token, "{form}");
                assert_eq!(read.to_string(), text);
                assert_eq!(read.key_version(), key_version);
                let verified = read.verified(|signed, mac| {
                    assert_eq!(*signed, signed_bytes(key_version, delivery(id)));
                    *mac == MAC
                });
                assert_eq!(verified, Some(delivery(id)));
            }
        }
    }

    #[test]
    fn the_signed_bytes_are_the_format_the_version_and_the_id() {
        BounceToken::signed(0x0102, delivery(0x0304), |signed| {
            assert_eq!(*signed, [1, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4]);
            MAC
        });
    }

    #[test]
    fn a_token_whose_mac_is_wrong_gives_no_delivery() {
        assert_eq!(token().verified(|_, _| false), None);
    }

    #[test]
    fn an_ordinary_address_is_no_token() {
        let text = token().to_string();
        let signed = signed_bytes(0x0102, delivery(0x0304));
        let mut other_format = signed;
        other_format[0] = FORMAT + 1;
        // The last character has bits beyond the token, which are zero.
        let last = text.chars().last().expect("a character");
        let padding_set = char::from(last as u8 + 1);
        for ordinary in [
            "",
            "b",
            "b+",
            "b+news",
            "\"\"",
            &text[..text.len() - 1],
            &format!("{text}a"),
            &format!("\"{text}"),
            &format!("{}{padding_set}", &text[..text.len() - 1]),
            &text.replacen('b', "c", 1),
            &text.replacen('+', "-", 1),
            &format!("b+{}1", &text[2..text.len() - 1]),
            &format!("b+{}\u{e9}", &text[2..text.len() - 2]),
            &written(&[&other_format[..], &MAC].concat()),
            &written(&[&signed[..3], &[0; ID_BYTES], &MAC].concat()),
        ] {
            assert_eq!(BounceToken::read(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn debug_shows_neither_the_token_nor_its_delivery() {
        assert_eq!(
            format!("{:?}", token()),
            "BounceToken { key_version: 258, .. }"
        );
    }
}
