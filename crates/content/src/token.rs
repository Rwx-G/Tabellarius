//! What a URL of the Content origin says, in bytes of a fixed length: which
//! object of whom, as what, until when, and the MAC of all of it.

use std::num::NonZeroU64;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tabellarius_crypto::{KeyGeneration, MAC_TAG_LEN, MacKey};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::CONTENT_URL_LIFE;

/// The scope of the keys: a URL the server signs for something else has
/// another one, so that neither opens anything here nor the reverse.
pub(crate) const SCOPE: &[u8] = b"content";

/// The format of what follows it. Another one has another number.
const FORMAT: u8 = 1;

/// Its part when the URL names a whole message.
const WHOLE: u32 = u32::MAX;

/// The format, the generation of the key, the purpose, the kind of principal
/// and its id, the message, the part and the expiry.
const SIGNED_LEN: usize = 1 + 3 + 1 + 1 + 8 + 8 + 4 + 8;
const LEN: usize = SIGNED_LEN + MAC_TAG_LEN;
/// Its length in base64: a multiple of three bytes, so that every character
/// counts whole.
const TEXT_LEN: usize = LEN / 3 * 4;

const _: () = assert!(LEN.is_multiple_of(3));

/// Whose object a URL names. It opens nothing of another one: it names one,
/// and the MAC covers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Principal {
    /// An account, by its messages.
    Account(AccountId),
    /// The sample of the messages of the Shadow mode, which belongs to no
    /// account.
    ShadowSample,
}

impl From<AccountId> for Principal {
    fn from(account: AccountId) -> Self {
        Self::Account(account)
    }
}

/// What an object is served as. A URL for one is refused for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The body of a message, as a page to frame.
    Page,
    /// A picture of a message.
    Image,
    /// A file to save.
    Download,
}

impl Purpose {
    /// Every one of them.
    pub const ALL: [Self; 3] = [Self::Page, Self::Image, Self::Download];

    const fn number(self) -> u8 {
        match self {
            Self::Page => 1,
            Self::Image => 2,
            Self::Download => 3,
        }
    }
}

/// What a URL names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    /// What it is served as.
    pub purpose: Purpose,
    /// Whose it is.
    pub principal: Principal,
    /// The message.
    pub message: MessageId,
    /// The place of the part among those of the message; none for all of it.
    pub part: Option<u32>,
}

/// The kind of a principal and its id.
fn principal_fields(principal: Principal) -> (u8, u64) {
    match principal {
        Principal::Account(account) => (1, account.allocated().get()),
        Principal::ShadowSample => (2, 0),
    }
}

/// The text of a token for `object` until `expires_at` (UTC Unix
/// milliseconds), signed with `key`, which is of `generation`.
pub fn write(object: &Object, expires_at: i64, generation: KeyGeneration, key: &MacKey) -> String {
    let (kind, id) = principal_fields(object.principal);
    let mut bytes = Vec::with_capacity(LEN);
    bytes.push(FORMAT);
    bytes.extend(generation.to_be_bytes());
    bytes.push(object.purpose.number());
    bytes.push(kind);
    bytes.extend(id.to_be_bytes());
    bytes.extend(object.message.allocated().get().to_be_bytes());
    bytes.extend(object.part.unwrap_or(WHOLE).to_be_bytes());
    bytes.extend(expires_at.to_be_bytes());
    let tag = key.sign(&bytes);
    bytes.extend(tag);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The object `text` names and when that ends, once `is_signed` says that the
/// key of the generation it is given signed the bytes with the tag, and `now`
/// (UTC Unix milliseconds) is in its time. `None` for any other text, whatever
/// is wrong with it.
pub fn open(
    text: &str,
    now: i64,
    is_signed: impl FnOnce(KeyGeneration, &[u8], &[u8]) -> bool,
) -> Option<(Object, i64)> {
    if text.len() != TEXT_LEN {
        return None;
    }
    let mut bytes = [0; LEN];
    let read = URL_SAFE_NO_PAD.decode_slice(text, &mut bytes).ok()?;
    if read != LEN {
        return None;
    }
    let (signed, tag) = bytes.split_at(SIGNED_LEN);
    let mut fields = Fields(signed);
    let format = fields.take::<1>()?;
    let generation = KeyGeneration::from_be_bytes(fields.take()?);
    if !is_signed(generation, signed, tag) {
        return None;
    }

    // What follows was written by this server.
    if format != [FORMAT] {
        return None;
    }
    let [purpose] = fields.take()?;
    let purpose = Purpose::ALL
        .into_iter()
        .find(|known| known.number() == purpose)?;
    let [kind] = fields.take()?;
    let id = u64::from_be_bytes(fields.take()?);
    let principal = match (kind, NonZeroU64::new(id)) {
        (1, Some(id)) => Principal::Account(AccountId::from_allocated(id)),
        (2, None) => Principal::ShadowSample,
        _ => return None,
    };
    let message = NonZeroU64::new(u64::from_be_bytes(fields.take()?))?;
    let part = u32::from_be_bytes(fields.take()?);
    let expires_at = i64::from_be_bytes(fields.take()?);
    // One further than any is given is of a clock that was set back since.
    let left = expires_at.checked_sub(now)?;
    if left < 0 || u128::from(left.unsigned_abs()) > CONTENT_URL_LIFE.as_millis() {
        return None;
    }
    let object = Object {
        purpose,
        principal,
        message: MessageId::from_allocated(message),
        part: (part != WHOLE).then_some(part),
    };
    Some((object, expires_at))
}

struct Fields<'x>(&'x [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_156_800_000;

    fn message(number: u64) -> MessageId {
        MessageId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    fn account(number: u64) -> Principal {
        let number = NonZeroU64::new(number).expect("not zero");
        Principal::Account(AccountId::from_allocated(number))
    }

    fn generation(number: u32) -> KeyGeneration {
        KeyGeneration::new(number).expect("small")
    }

    fn objects() -> Vec<Object> {
        let mut objects = Vec::new();
        for purpose in Purpose::ALL {
            for principal in [account(1), account(u64::MAX), Principal::ShadowSample] {
                for part in [None, Some(0), Some(WHOLE - 1)] {
                    objects.push(Object {
                        purpose,
                        principal,
                        message: message(7),
                        part,
                    });
                }
            }
        }
        objects
    }

    fn opened(text: &str, now: i64, key: &MacKey) -> Option<Object> {
        let is_signed = |_, signed: &[u8], tag: &[u8]| key.verify(signed, tag).is_ok();
        open(text, now, is_signed).map(|(object, _)| object)
    }

    /// The text of `bytes`, signed whatever they say.
    fn signed(bytes: &[u8], key: &MacKey) -> String {
        URL_SAFE_NO_PAD.encode([bytes, &key.sign(bytes)].concat())
    }

    #[test]
    fn a_token_names_one_object_until_it_expires() {
        let key = MacKey::ephemeral().expect("drawn");
        let expires_at = NOW + 60_000;
        let mut texts = Vec::new();
        for object in objects() {
            let text = write(&object, expires_at, generation(3), &key);
            assert_eq!(text.len(), TEXT_LEN);
            for now in [NOW, expires_at] {
                assert_eq!(opened(&text, now, &key), Some(object));
            }
            assert_eq!(opened(&text, expires_at + 1, &key), None);
            let is_of_3 = |named, _: &[u8], _: &[u8]| named == generation(3);
            assert_eq!(open(&text, NOW, is_of_3), Some((object, expires_at)));
            texts.push(text);
        }
        let count = texts.len();
        texts.sort();
        texts.dedup();
        assert_eq!(texts.len(), count, "two objects have one name");
    }

    #[test]
    fn a_token_with_any_bit_changed_opens_nothing() {
        let key = MacKey::ephemeral().expect("drawn");
        let object = objects()[0];
        let text = write(&object, NOW + 1, generation(1), &key);
        let bytes = URL_SAFE_NO_PAD.decode(&text).expect("base64");
        for bit in 0..8 * bytes.len() {
            let mut other = bytes.clone();
            other[bit / 8] ^= 1 << (bit % 8);
            let other = URL_SAFE_NO_PAD.encode(other);
            assert_eq!(opened(&other, NOW, &key), None, "{bit}");
        }
        let other_key = MacKey::ephemeral().expect("drawn");
        assert_eq!(opened(&text, NOW, &other_key), None);
    }

    /// The length comes first: a longer text is not even decoded.
    #[test]
    fn what_is_no_token_is_not_verified() {
        let key = MacKey::ephemeral().expect("drawn");
        let text = write(&objects()[0], NOW + 1, generation(1), &key);
        for other in [
            "",
            "favicon.ico",
            &text[1..],
            &format!("{text}A"),
            &format!("{text}="),
            &text.replacen(&text[..1], "+", 1),
            &text.replacen(&text[..1], "%", 1),
            &"\u{e9}".repeat(TEXT_LEN / 2),
        ] {
            let opened = open(other, NOW, |_, _, _| panic!("it was verified: {other}"));
            assert_eq!(opened, None);
        }
    }

    /// Signed, as a later version of the server may have done.
    #[test]
    fn what_this_format_does_not_say_is_refused() {
        let key = MacKey::ephemeral().expect("drawn");
        let text = write(&objects()[0], NOW + 1, generation(1), &key);
        let bytes = URL_SAFE_NO_PAD.decode(&text).expect("base64");
        let bytes = &bytes[..SIGNED_LEN];
        assert_eq!(opened(&signed(bytes, &key), NOW, &key), Some(objects()[0]));
        // The format, the purpose, the kind of principal, a sample with an
        // id, an account and a message without one.
        for (place, values) in [
            (0, vec![0, 2]),
            (4, vec![0, 4, 255]),
            (5, vec![0, 2, 3]),
            (13, vec![0]),
            (21, vec![0]),
        ] {
            for value in values {
                let mut other = bytes.to_vec();
                other[place] = value;
                assert_eq!(opened(&signed(&other, &key), NOW, &key), None, "{place}");
            }
        }
    }

    #[test]
    fn a_token_of_a_clock_that_was_set_back_is_refused() {
        let key = MacKey::ephemeral().expect("drawn");
        let life = i64::try_from(CONTENT_URL_LIFE.as_millis()).expect("minutes");
        for (expires_at, is_open) in [
            (NOW + life, true),
            (NOW + life + 1, false),
            (i64::MAX, false),
            (i64::MIN, false),
        ] {
            let text = write(&objects()[0], expires_at, generation(1), &key);
            assert_eq!(opened(&text, NOW, &key).is_some(), is_open, "{expires_at}");
        }
    }
}
