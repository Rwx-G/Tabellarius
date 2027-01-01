//! MAC keys that outlive the DEK they are sealed under: drawn here, stored only
//! sealed, used through the same handle as the derived ones.

use aws_lc_rs::rand;
use zeroize::Zeroizing;

use crate::blob::{open_item, seal_item};
use crate::error::{BlobError, CryptoError};
use crate::handle::MacKey;
use crate::kdf::KEY_LEN;
use crate::keyring::Keyring;

impl MacKey {
    /// Draws a key and seals it under the newest generation of `keyring` for the
    /// record `context` names ([`seal_item`]). [`MacKey::open`] gives the key.
    pub fn new_sealed(keyring: &Keyring, context: &[u8]) -> Result<Vec<u8>, BlobError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rand::fill(bytes.as_mut()).map_err(CryptoError::from)?;
        seal_item(keyring, context, bytes.as_ref())
    }

    /// The key [`MacKey::new_sealed`] sealed with the same `context`.
    pub fn open(keyring: &Keyring, context: &[u8], sealed: &[u8]) -> Result<Self, BlobError> {
        Ok(Self::new(&*opened(keyring, context, sealed)?))
    }

    /// The same key sealed again, under the newest generation of `keyring`. The
    /// tags it made hold.
    pub fn seal_again(
        keyring: &Keyring,
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, BlobError> {
        let bytes = opened(keyring, context, sealed)?;
        seal_item(keyring, context, bytes.as_ref())
    }
}

fn opened(
    keyring: &Keyring,
    context: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, BlobError> {
    let item = Zeroizing::new(open_item(keyring, context, sealed)?);
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    if item.len() != KEY_LEN {
        return Err(CryptoError::NotAMacKey.into());
    }
    bytes.copy_from_slice(&item);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::BlobHeader;
    use crate::error::IntegrityError;
    use crate::working::Dek;
    use crate::wrapped::{KeyGeneration, KeyKind};

    fn generation(number: u32) -> KeyGeneration {
        KeyGeneration::new(number).expect("small")
    }

    fn keyring(generations: &[u32]) -> Keyring {
        let mut keyring = Keyring::new(KeyKind::ServerDek).expect("a DEK kind");
        for &number in generations {
            let key = Box::new(Zeroizing::new([number as u8; KEY_LEN]));
            let dek = Dek::new(KeyKind::ServerDek, generation(number), key);
            keyring.insert(dek).expect("inserted");
        }
        keyring
    }

    #[test]
    fn a_key_sealed_again_makes_the_same_tags_without_the_dek_it_had() {
        let sealed = MacKey::new_sealed(&keyring(&[1]), b"row 1").expect("sealed");
        let tag = MacKey::open(&keyring(&[1]), b"row 1", &sealed)
            .expect("opened")
            .sign_short(b"data");
        let again = MacKey::seal_again(&keyring(&[1, 2]), b"row 1", &sealed).expect("again");
        let header = BlobHeader::parse(&again).expect("a header");
        assert_eq!(header.key_generation(), generation(2));
        let key = MacKey::open(&keyring(&[2]), b"row 1", &again).expect("opened");
        assert!(key.verify_short(b"data", &tag).is_ok());
    }

    #[test]
    fn no_two_keys_are_the_same() {
        let keyring = keyring(&[1]);
        let tag = || {
            let sealed = MacKey::new_sealed(&keyring, b"row").expect("sealed");
            let key = MacKey::open(&keyring, b"row", &sealed).expect("opened");
            key.sign(b"data")
        };
        assert_ne!(tag(), tag());
    }

    #[test]
    fn a_sealed_key_opens_in_its_own_row_and_whole_only() {
        let keyring = keyring(&[1]);
        let sealed = MacKey::new_sealed(&keyring, b"row 1").expect("sealed");
        assert!(matches!(
            MacKey::open(&keyring, b"row 2", &sealed).err(),
            Some(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
        ));
        for at in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            let opened = MacKey::open(&keyring, b"row 1", &damaged);
            assert!(opened.is_err(), "byte {at}");
        }
    }

    #[test]
    fn an_item_of_another_length_is_no_key() {
        let keyring = keyring(&[1]);
        for length in [0, KEY_LEN - 1, KEY_LEN + 1] {
            let sealed = seal_item(&keyring, b"row", &vec![7; length]).expect("sealed");
            for refused in [
                MacKey::open(&keyring, b"row", &sealed).err(),
                MacKey::seal_again(&keyring, b"row", &sealed).err(),
            ] {
                let is_refused = matches!(refused, Some(BlobError::Key(CryptoError::NotAMacKey)));
                assert!(is_refused, "{length}");
            }
        }
    }
}
