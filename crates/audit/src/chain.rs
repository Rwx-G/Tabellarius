//! What the MACs of the log cover.
//!
//! Both encodings start with a text naming them and their version, so a MAC
//! of one never passes for the other. Integers are signed 64-bit big-endian,
//! as SQLite stores them; a text is one byte, 0 when it is absent and 1
//! otherwise, then its length on 32 bits and its bytes. So no two different
//! entries have the same encoding.

use tabellarius_crypto::MAC_TAG_LEN;

/// A MAC of the log.
pub(crate) type Mac = [u8; MAC_TAG_LEN];

/// The version of the encoding this build writes, stored with each entry.
pub(crate) const FORMAT: i64 = 1;

const ENTRY: &[u8] = b"tabellarius audit entry v1\0";
const END: &[u8] = b"tabellarius audit end v1\0";

/// What stands for the MAC before the first entry.
pub(crate) const GENESIS: Mac = [0; MAC_TAG_LEN];

/// The position of the first entry.
pub(crate) const FIRST: i64 = 1;

/// Every field of an entry but its MAC. Texts are bytes: a verification
/// reads what is stored, valid or not.
pub(crate) struct Fields<'a> {
    pub(crate) position: i64,
    pub(crate) generation: i64,
    pub(crate) at_unix_ms: i64,
    pub(crate) actor_kind: &'a [u8],
    pub(crate) actor: Option<&'a [u8]>,
    pub(crate) reason: Option<&'a [u8]>,
    pub(crate) client: Option<&'a [u8]>,
    pub(crate) action: &'a [u8],
    pub(crate) target_kind: &'a [u8],
    pub(crate) target: &'a [u8],
    pub(crate) old_value: Option<&'a [u8]>,
    pub(crate) new_value: Option<&'a [u8]>,
    pub(crate) weakens_security: i64,
}

impl Fields<'_> {
    /// What the MAC of the entry covers, `previous` being that of the entry
    /// before it.
    pub(crate) fn encode(&self, previous: &[u8]) -> Vec<u8> {
        let mut encoded = ENTRY.to_vec();
        push_text(&mut encoded, Some(previous));
        for number in [self.position, self.generation, self.at_unix_ms] {
            encoded.extend_from_slice(&number.to_be_bytes());
        }
        for text in [
            Some(self.actor_kind),
            self.actor,
            self.reason,
            self.client,
            Some(self.action),
            Some(self.target_kind),
            Some(self.target),
            self.old_value,
            self.new_value,
        ] {
            push_text(&mut encoded, text);
        }
        encoded.extend_from_slice(&self.weakens_security.to_be_bytes());
        encoded
    }
}

/// What the MAC of the row recording the last entry covers: the position,
/// the key generation and the MAC of that entry.
pub(crate) fn encode_end(position: i64, generation: i64, entry_mac: &[u8]) -> Vec<u8> {
    let mut encoded = END.to_vec();
    encoded.extend_from_slice(&position.to_be_bytes());
    encoded.extend_from_slice(&generation.to_be_bytes());
    push_text(&mut encoded, Some(entry_mac));
    encoded
}

fn push_text(encoded: &mut Vec<u8>, text: Option<&[u8]>) {
    let Some(text) = text else {
        encoded.push(0);
        return;
    };
    encoded.push(1);
    // SQLite stores no value of 4 GiB.
    encoded.extend_from_slice(&(text.len() as u32).to_be_bytes());
    encoded.extend_from_slice(text);
}
