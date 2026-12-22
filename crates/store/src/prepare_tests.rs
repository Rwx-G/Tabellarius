//! What a `prepare` learns of its batch and of the server DEK (story 2.2).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::{KeyGeneration, MAC_TAG_LEN, MacLabel};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;

use crate::test_support::{Scratch, master_keys, runtime};
use crate::{
    Batch, CodecError, DatabaseKind, DatabaseName, KeyringFamily, OpFamily, Prepare, Registry,
    StorageEffect, Store, StoreError, Table, Tx, TxError, Variant, decode_payload, encode_payload,
};

const AT: i64 = 1_796_515_200_000;
const SIGNED: &[u8] = b"what the MAC covers";

/// What the `prepare` of a [`Probe`] was given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    actor: Actor,
    at_unix_ms: i64,
    generation: u32,
    mac: [u8; MAC_TAG_LEN],
}

/// An op whose `prepare` records what it sees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Probe {
    Global(Option<Seen>),
    Queue(Option<Seen>),
}

struct Probing;

const fn variant(number: u16, name: &'static str, database: DatabaseKind) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database,
        storage: StorageEffect::DoesNotGrow,
        derived: &[],
    }
}

fn look(prepare: &Prepare<'_>) -> Result<Seen, TxError> {
    let generation = prepare.newest_server_generation()?;
    let key = prepare.server_mac_key(generation, MacLabel::AuditMac, b"")?;
    let unknown = KeyGeneration::new(generation.get() + 1).map_err(TxError::ServerKey)?;
    assert!(matches!(
        prepare.server_mac_key(unknown, MacLabel::AuditMac, b""),
        Err(TxError::ServerKey(_))
    ));
    Ok(Seen {
        actor: prepare.actor().clone(),
        at_unix_ms: prepare.at_unix_ms(),
        generation: generation.get(),
        mac: key.sign(SIGNED),
    })
}

impl OpFamily for Probing {
    const ID: FamilyId = FamilyId::TEST_ETA;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "ProbeGlobal", DatabaseKind::Global),
        variant(2, "ProbeQueue", DatabaseKind::Queue),
    ];
    const TABLES: &'static [Table] = &[];

    type Op = Probe;
    type Error = TxError;

    fn variant(op: &Probe) -> u16 {
        match op {
            Probe::Global(_) => 1,
            Probe::Queue(_) => 2,
        }
    }

    fn encode(op: &Probe) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_: u16, _: u16, payload: &[u8]) -> Result<Probe, CodecError> {
        decode_payload(payload)
    }

    fn prepare(op: Probe, prepare: &mut Prepare<'_>) -> Result<Probe, TxError> {
        let seen = Some(look(prepare)?);
        Ok(match op {
            Probe::Global(_) => Probe::Global(seen),
            Probe::Queue(_) => Probe::Queue(seen),
        })
    }

    fn apply(_: &Probe, _: &Tx<'_>) -> Result<(), TxError> {
        Ok(())
    }

    fn golden_samples() -> Vec<Probe> {
        Vec::new()
    }
}

#[test]
fn a_prepare_sees_its_batch_and_signs_under_the_newest_server_generation() {
    let scratch = Scratch::new("prepare-context");
    let data = scratch.path().join("data");
    std::fs::create_dir_all(&data).expect("data directory");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<Probing>()
        .build()
        .expect("registry");
    runtime().block_on(async {
        let store = Store::open(
            data,
            Arc::new(master_keys(scratch.path(), &[1])),
            Arc::new(registry),
            Arc::new(ManualClock::new(AT)),
        )
        .await
        .expect("opened");
        let actor = Actor::new(Principal::LocalPeer { uid: 1000 })
            .with_reason("a reason")
            .expect("short")
            .with_client("a client");
        let batch = |op| {
            let mut batch = Batch::new(actor.clone(), Origin::Administrator, AT + 7);
            batch.push::<Probing>(op);
            batch
        };

        for generation in 1..=2 {
            let committed = store
                .submit(DatabaseName::Global, batch(Probe::Global(None)))
                .await
                .expect("committed");
            let Some(Probe::Global(Some(seen))) = committed.op::<Probing>(0) else {
                panic!("not prepared")
            };
            assert_eq!(seen.actor, actor);
            assert_eq!(seen.at_unix_ms, AT + 7);
            assert_eq!(seen.generation, generation);
            let named = KeyGeneration::new(generation).expect("a generation");
            store
                .audit_verification_key(named)
                .expect("live")
                .verify(SIGNED, &seen.mac)
                .expect("the key a verification derives");
            let next = KeyGeneration::new(generation + 1).expect("a generation");
            assert!(matches!(
                store.audit_verification_key(next),
                Err(StoreError::Key(_))
            ));
            store.rotate_server_dek().await.expect("rotated");
        }

        let refused = store
            .submit(DatabaseName::Queue, batch(Probe::Queue(None)))
            .await
            .map(drop)
            .expect_err("no server key outside global.db");
        assert!(
            matches!(&refused, StoreError::OpFailed { variant: 2, .. })
                && refused.to_string().contains("global.db only"),
            "{refused}"
        );
        store.close().await.expect("closed");
    });
}
