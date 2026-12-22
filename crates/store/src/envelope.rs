//! The op envelope (AD-5): `(seq, family, variant, version, origin, actor,
//! client, at, payload)`, the actor carrying the principal, the reason and
//! the client. Its `postcard` encoding is the byte form the golden
//! fixtures pin; each `oplog` row holds the same fields in columns.

use serde::{Deserialize, Serialize};
use tabellarius_types::actor::{Actor, Origin};

use crate::ops::{CodecError, decode_payload, encode_payload};

/// One logged op.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    /// Its position in the database's `oplog`.
    pub(crate) seq: u64,
    /// The family's code.
    pub(crate) family: u16,
    /// The variant's number in the family.
    pub(crate) variant: u16,
    /// The payload version.
    pub(crate) version: u16,
    /// The path the change came through.
    pub(crate) origin: Origin,
    /// Who made it: principal, reason, client.
    pub(crate) actor: Actor,
    /// When the caller made it, UTC Unix milliseconds.
    pub(crate) at: i64,
    /// The prepared op, encoded by its family.
    pub(crate) payload: Vec<u8>,
}

impl Envelope {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, CodecError> {
        encode_payload(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        decode_payload(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::actor::Principal;
    use tabellarius_types::id::{AccountId, AllocatedId};

    use super::*;

    #[test]
    fn the_envelope_encodes_its_fields_in_order() {
        let envelope = Envelope {
            seq: 300,
            family: 1,
            variant: 2,
            version: 1,
            origin: Origin::Delivery,
            actor: Actor::new(Principal::Account(AccountId::from_allocated(
                NonZeroU64::MIN,
            )))
            .with_client("c"),
            at: -1,
            payload: vec![0xaa, 0xbb],
        };
        let encoded = envelope.encode().expect("encoded");
        let expected = [
            0xac,
            0x02, // seq 300, varint
            0x01, // family
            0x02, // variant
            0x01, // version
            Origin::Delivery.code(),
            0x01,
            0x01, // principal: account 1
            0x00, // no reason
            0x01,
            0x01,
            b'c', // client "c"
            0x01, // at -1, zigzag
            0x02,
            0xaa,
            0xbb, // payload
        ];
        assert_eq!(encoded, expected);
        assert_eq!(Envelope::decode(&encoded).expect("decoded"), envelope);
    }
}
