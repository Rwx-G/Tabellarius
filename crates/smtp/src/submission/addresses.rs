//! Addresses as a client wrote them, each once.

use std::hash::{DefaultHasher, Hash, Hasher};

use tabellarius_types::address_key::AddressKey;

/// Some addresses, in the order they came. Each is held once, for the memory of
/// the session: its key is made again from it when its hash is that of the one
/// asked for.
#[derive(Default)]
pub(super) struct Addresses {
    written: Vec<String>,
    /// Those of the keys, in the same order.
    hashes: Vec<u64>,
}

fn hash_of(key: &AddressKey) -> u64 {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}

impl Addresses {
    pub(super) fn len(&self) -> usize {
        self.written.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.written.is_empty()
    }

    pub(super) fn contains(&self, key: &AddressKey) -> bool {
        let hash = hash_of(key);
        let mut known = self.written.iter().zip(&self.hashes);
        known
            .any(|(written, &known)| known == hash && AddressKey::of(written).as_ref() == Some(key))
    }

    /// Adds `address`, whose key is `key`, and which is not there yet.
    pub(super) fn push(&mut self, key: &AddressKey, address: String) {
        self.hashes.push(hash_of(key));
        self.written.push(address);
    }

    pub(super) fn written(&self) -> &[String] {
        &self.written
    }

    pub(super) fn into_written(self) -> Vec<String> {
        self.written
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(address: &str) -> AddressKey {
        AddressKey::of(address).expect("a key")
    }

    #[test]
    fn an_address_is_found_however_it_is_written() {
        let mut addresses = Addresses::default();
        addresses.push(
            &key("\"User01\"@EXAMPLE.net"),
            "\"User01\"@EXAMPLE.net".to_owned(),
        );
        assert!(addresses.contains(&key("user01@example.net")));
        assert!(!addresses.contains(&key("user02@example.net")));
        assert_eq!(addresses.written(), ["\"User01\"@EXAMPLE.net"]);
    }

    #[test]
    fn two_addresses_with_one_hash_are_two() {
        let (first, second) = (key("user01@example.net"), key("user02@example.net"));
        let addresses = Addresses {
            written: vec!["user01@example.net".to_owned()],
            hashes: vec![hash_of(&second)],
        };
        assert!(!addresses.contains(&second));
        assert!(!addresses.contains(&first), "its hash is another one");
    }
}
