//! Server DEK rotation and retirement, keyed lookups across them, and KEK
//! re-wraps (matrix rows Rotation and Keyed lookups).

use std::collections::BTreeSet;

use tabellarius_crypto::{CredentialLabel, DkimKey, KekGeneration, KeyGeneration, KeyKind};
use tabellarius_types::Clock;
use tabellarius_types::actor::Origin;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::family::FamilyId;

use crate::account_tests::{AT_UNIX_MS, Fixture, account, actor, batch};
use crate::keyring::{self, KEYRING_TABLE};
use crate::registry::OPLOG_TABLE;
use crate::server_keys;
use crate::test_families::{
    Gamma, GammaOp, GammaTokens, KeyedLookupCase, RecordToken, keyed_lookups_survive_rotation,
};
use crate::{DatabaseName, NotRetirable, Store, StoreError};

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a generation")
}

fn server_dek_generations(fixture: &Fixture, keks: &[u32]) -> BTreeSet<KeyGeneration> {
    let bytes = std::fs::read(fixture.data().join("server.keys")).expect("server.keys");
    let decoded = server_keys::decode(&bytes, &fixture.keys(keks)).expect("decodes");
    decoded.server_deks.generations().collect()
}

fn keyring_ops(fixture: &Fixture, store: &Store) -> i64 {
    fixture.count(
        store,
        DatabaseName::Global,
        &format!(
            "SELECT count(*) FROM {OPLOG_TABLE} WHERE family = {}",
            FamilyId::KEYRING.code()
        ),
    )
}

#[test]
fn keyed_lookups_survive_a_server_dek_rotation_and_retirement() {
    let fixture = Fixture::new("keyed-lookups");
    let store = fixture.open();
    fixture
        .runtime
        .block_on(keyed_lookups_survive_rotation(
            &store,
            &GammaTokens,
            fixture.clock.now_unix_ms(),
        ))
        .expect("AD-9 keyed lookups hold");
    assert_eq!(
        keyring_ops(&fixture, &store),
        0,
        "no keyring op for the server DEK"
    );
    for name in DatabaseName::SERVER {
        let state = store.page_key_state(name).expect("open");
        assert!(state.retired.contains(&generation(1)), "{name}");
        assert!(!state.seals_made.contains_key(&generation(1)), "{name}");
    }
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );

    // Reopened, the store reads every page under the remaining generation.
    let store = fixture.open();
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            "SELECT count(*) FROM gamma_tokens"
        ),
        1
    );
    fixture.close(store);
}

/// The keys of a label are its own, whatever the generation: a hash made for
/// one credential never matches another.
#[test]
fn each_credential_label_has_its_own_hashes_under_every_live_generation() {
    const SCOPE: &[u8] = b"one scope";
    const SECRET: &[u8] = b"one secret";
    let fixture = Fixture::new("credential-labels");
    let store = fixture.open();
    let hashes = |label: CredentialLabel| -> Vec<_> {
        let hasher = store.keyed_hasher(label, SCOPE).expect("hasher");
        hasher.candidates(SECRET).collect()
    };
    let before: Vec<_> = CredentialLabel::ALL
        .iter()
        .map(|&label| hashes(label))
        .collect();
    let newest = fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let mut distinct = BTreeSet::new();
    for (&label, before) in CredentialLabel::ALL.iter().zip(before) {
        let after = hashes(label);
        assert_eq!(after[0].0, newest, "{label:?}");
        assert_eq!(after[1..], before, "{label:?}");
        let deks = crate::database::lock(&store.state().expect("open").server_deks).clone();
        for (generation, hash) in after {
            let key = deks
                .get(generation)
                .and_then(|dek| dek.mac_key(label.mac_label(), SCOPE))
                .expect("a key");
            assert_eq!(hash, key.sign(SECRET), "{label:?}");
            assert!(distinct.insert(hash), "{label:?} shares a hash");
        }
    }
    fixture.close(store);
}

/// What the owner of the keys does once the server DEK changed.
#[test]
fn a_dkim_key_sealed_again_opens_once_the_older_generation_is_retired() {
    let fixture = Fixture::new("dkim-keys");
    let store = fixture.open();
    let key = DkimKey::generate(DkimKeyType::Ed25519).expect("generated");
    let first = store.seal_dkim_key(&key, b"row 1").expect("sealed");
    assert_eq!(
        store.newest_server_dek_generation().expect("open"),
        first.generation
    );
    assert!(store.open_dkim_key(&first.sealed, b"row 2").is_err());
    assert!(store.open_signing_key(&first.sealed, b"row 1").is_err());

    let newest = fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let opened = store
        .open_dkim_key(&first.sealed, b"row 1")
        .expect("opened");
    let second = store.seal_dkim_key(&opened, b"row 1").expect("sealed");
    assert_eq!(second.generation, newest);
    fixture
        .runtime
        .block_on(store.retire_server_dek(first.generation))
        .expect("retired");
    assert!(store.open_dkim_key(&first.sealed, b"row 1").is_err());
    let opened = store
        .open_dkim_key(&second.sealed, b"row 1")
        .expect("opened");
    assert_eq!(opened.public_key(), key.public_key());
    fixture.close(store);
}

#[test]
fn an_expired_bounded_row_does_not_hold_a_generation() {
    let fixture = Fixture::new("expired-row");
    let store = fixture.open();
    let hasher = store
        .keyed_hasher(GammaTokens::LABEL, GammaTokens::SCOPE)
        .expect("hasher");
    let (first, hash) = hasher.newest(b"an expired token");
    let mut expired = batch();
    expired.push::<Gamma>(GammaOp::RecordToken(RecordToken {
        hash: hash.to_vec(),
        generation: first.get(),
        expires_at: fixture.clock.now_unix_ms(),
    }));
    fixture
        .runtime
        .block_on(store.submit(DatabaseName::Global, expired))
        .expect("recorded");
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    fixture
        .runtime
        .block_on(store.retire_server_dek(first))
        .expect("an expired row names no generation");
    fixture.close(store);
}

#[test]
fn a_named_generation_is_refused_naming_it() {
    let fixture = Fixture::new("named-generation");
    let store = fixture.open();
    let (first, hash) = store
        .keyed_hasher(GammaTokens::LABEL, GammaTokens::SCOPE)
        .expect("hasher")
        .newest(b"a live token");
    fixture
        .runtime
        .block_on(store.submit(
            DatabaseName::Global,
            GammaTokens.record_bounded(first, &hash, fixture.clock.now_unix_ms() + 1),
        ))
        .expect("recorded");
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let refused = fixture.runtime.block_on(store.retire_server_dek(first));
    let Err(error) = refused else {
        panic!("a named generation was retired");
    };
    assert!(
        matches!(&error, StoreError::ServerDekNamed { generation, table: "gamma_tokens", rows: 1 }
            if *generation == first),
        "{error}"
    );
    assert!(error.to_string().contains("generation 1"), "{error}");
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(1), generation(2)]),
        "both generations stay live"
    );
    fixture.close(store);
}

#[test]
fn a_row_expiry_is_judged_by_the_recorded_mark_whatever_the_clock_jumps() {
    const HOUR_MS: i64 = 60 * 60 * 1000;
    let fixture = Fixture::new("expiry-by-mark");
    let store = fixture.open();
    let (first, hash) = store
        .keyed_hasher(GammaTokens::LABEL, GammaTokens::SCOPE)
        .expect("hasher")
        .newest(b"a token for an hour");
    let start = fixture.clock.now_unix_ms();
    fixture
        .runtime
        .block_on(store.submit(
            DatabaseName::Global,
            GammaTokens.record_bounded(first, &hash, start + HOUR_MS),
        ))
        .expect("recorded");
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let retire = || fixture.runtime.block_on(store.retire_server_dek(first));
    let named = |result: Result<(), StoreError>| matches!(result, Err(StoreError::ServerDekNamed { generation, .. }) if generation == first);
    assert!(named(retire()), "live at the start");

    // Two days ahead with no time passed: the mark does not follow, and
    // the row is still live by it, where the clock alone would retire.
    fixture.clock.advance(48 * HOUR_MS);
    assert!(named(retire()), "live after the jump");
    // Back: the same answer.
    fixture.clock.advance(-48 * HOUR_MS);
    assert!(named(retire()), "live after the jump back");

    // Two hours pass: the mark follows, the row expired, the generation
    // retires.
    fixture
        .clock
        .elapse(std::time::Duration::from_secs(2 * 60 * 60));
    retire().expect("an expired row names no generation");
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );
    // Set back before the expiry: the mark stays, the retirement stands.
    fixture.clock.advance(-2 * HOUR_MS);
    assert!(matches!(
        retire(),
        Err(StoreError::ServerDekNotRetirable {
            reason: NotRetirable::NotLive,
            ..
        })
    ));
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );
}

#[test]
fn a_server_dek_rotation_replaces_server_keys_and_survives_a_restart() {
    let fixture = Fixture::new("server-rotation");
    let store = fixture.open();
    let mut note = batch();
    note.push::<crate::test_families::Beta>(crate::test_families::BetaOp::AddNote(
        crate::test_families::Note {
            text: "under generation 1".to_owned(),
        },
    ));
    fixture
        .runtime
        .block_on(store.submit(DatabaseName::Global, note))
        .expect("written");
    let rotated = fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    assert_eq!(rotated, generation(2));
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(1), generation(2)])
    );
    for name in DatabaseName::SERVER {
        let state = store.page_key_state(name).expect("open");
        assert!(
            state.seals_reserved.contains_key(&rotated),
            "{name}: no row recorded"
        );
    }
    assert_eq!(
        keyring_ops(&fixture, &store),
        0,
        "no keyring op for the server DEK"
    );
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            "SELECT count(*) FROM beta_notes"
        ),
        1
    );
    fixture.close(store);
}

#[test]
fn a_kek_rotation_rewraps_server_keys_and_adds_keyring_copies() {
    let fixture = Fixture::new("kek-rotation");
    let store = fixture.open_with_keys(&[1]).expect("opened");
    let id = account(21);
    fixture.create_account(&store, id);
    fixture.keep_note(&store, id, "before the KEK rotation");
    fixture
        .runtime
        .block_on(store.add_shadow_dek(actor(), Origin::System, AT_UNIX_MS))
        .expect("shadow");
    fixture.close(store);

    let store = fixture
        .open_with_keys(&[1, 2])
        .expect("opened with both KEKs");
    let before = keyring_ops(&fixture, &store);
    let added = fixture
        .runtime
        .block_on(store.rewrap_keys(actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("re-wrapped");
    assert_eq!(
        added, 3,
        "the account DEK, its blob-id key and the Shadow DEK"
    );
    assert_eq!(
        keyring_ops(&fixture, &store),
        before + 1,
        "one RewrapKeys op"
    );
    assert_eq!(
        fixture
            .runtime
            .block_on(store.rewrap_keys(actor(), Origin::Administrator, AT_UNIX_MS))
            .expect("again"),
        0,
        "nothing left to re-wrap"
    );
    let copies_under_2 = fixture.count(
        &store,
        DatabaseName::Global,
        &format!(
            "SELECT count(*) FROM {KEYRING_TABLE} WHERE kek_generation = {}",
            KekGeneration::new(2).get()
        ),
    );
    assert_eq!(copies_under_2, 3);
    fixture.close(store);

    // `server.keys` and the keyring now open with KEK generation 2 alone.
    let store = fixture
        .open_with_keys(&[2])
        .expect("opened with KEK 2 only");
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Account(id),
            "SELECT count(*) FROM beta_account_notes"
        ),
        1
    );
    let state = store.state().expect("open");
    {
        let global = crate::database::lock(&state.global.writer);
        let current_only = fixture.keys(&[2]);
        let copies = keyring::recorded_copies(&global, Some(id)).expect("read");
        keyring::account_keys(copies, &current_only, id)
            .expect("the account keys unwrap under KEK 2");
        let shadow =
            keyring::newest_generation(&global, state.global.path(), None, KeyKind::ShadowDek)
                .expect("read");
        assert_eq!(shadow, Some(generation(1)));
    }
    fixture.close(store);
}

#[test]
fn a_retirement_stopped_before_server_keys_was_rewritten_completes_when_run_again() {
    let fixture = Fixture::new("retire-again");
    let store = fixture.open();
    let first = generation(1);
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    // The databases retire it; the process stops before `server.keys` is
    // rewritten.
    let state = std::sync::Arc::clone(store.state().expect("open"));
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            for database in [&state.global, &state.queue] {
                database.retire_generation(on_pool, first, |_| Ok(()))?;
            }
            Ok(())
        }))
        .expect("retired in the databases");
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([first, generation(2)])
    );

    let store = fixture.open();
    fixture
        .runtime
        .block_on(store.retire_server_dek(first))
        .expect("run again");
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );
    fixture.close(fixture.open());
}

/// Story 1.20, found by the forced kills on a full ext4 volume: `vfs`
/// dropped the keys of a generation, then recording it retired failed;
/// the next retirement records it instead of asking `vfs` again.
#[test]
fn a_retirement_whose_record_failed_is_recorded_by_the_next_one() {
    let fixture = Fixture::new("retire-unrecorded");
    let store = fixture.open();
    let first = generation(1);
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let state = std::sync::Arc::clone(store.state().expect("open"));
    let run =
        |work: fn(&crate::pool::OnPool, &crate::database::Database) -> Result<(), StoreError>| {
            let state = std::sync::Arc::clone(&state);
            fixture
                .runtime
                .block_on(store.pool.run(move |on_pool| work(on_pool, &state.queue)))
        };
    // The row the record updates is gone, so the record fails after `vfs`
    // dropped the keys.
    run(|on_pool, queue| {
        queue.write(on_pool, |transaction| {
            transaction
                .execute("DELETE FROM store_page_keys WHERE generation = 1", [])
                .map_err(StoreError::sql(queue.path()))?;
            Ok(())
        })
    })
    .expect("row removed");
    let failed = run(|on_pool, queue| queue.retire_generation(on_pool, generation(1), |_| Ok(())));
    assert!(
        matches!(failed, Err(StoreError::Bookkeeping { .. })),
        "{failed:?}"
    );
    assert!(!state.queue.has_generation(first), "vfs dropped its keys");
    run(|on_pool, queue| {
        queue.write(on_pool, |transaction| {
            transaction
                .execute(
                    "INSERT INTO store_page_keys (generation, seals_reserved, retired)
                     VALUES (1, 0, 0)",
                    [],
                )
                .map_err(StoreError::sql(queue.path()))?;
            Ok(())
        })
    })
    .expect("row back");
    // The retry records nothing that its check refuses.
    let refused = run(|on_pool, queue| {
        queue.retire_generation(on_pool, generation(1), |_| Err(StoreError::Closed))
    });
    assert!(matches!(refused, Err(StoreError::Closed)), "{refused:?}");
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Queue,
            "SELECT retired FROM store_page_keys WHERE generation = 1"
        ),
        0
    );
    drop(state);

    fixture
        .runtime
        .block_on(store.retire_server_dek(first))
        .expect("the next retirement records it and completes");
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Queue,
            "SELECT retired FROM store_page_keys WHERE generation = 1"
        ),
        1
    );
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );
    fixture.close(fixture.open());
}

/// The account-DEK variant of the test above: the swept retirement.
#[test]
fn a_swept_account_retirement_whose_record_failed_is_recorded_by_the_next_one() {
    let fixture = Fixture::new("retire-unrecorded-account");
    let store = fixture.open();
    let id = account(7);
    fixture.create_account(&store, id);
    fixture
        .runtime
        .block_on(store.rotate_account_dek(id, actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("rotated");
    let database = fixture
        .runtime
        .block_on(store.account_database(id))
        .expect("open");
    let swept = std::sync::Arc::clone(&database);
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            while !swept.sweep_pass(on_pool, 64, 64)?.complete {}
            swept.write(on_pool, |transaction| {
                transaction
                    .execute("DELETE FROM store_page_keys WHERE generation = 1", [])
                    .map_err(StoreError::sql(swept.path()))?;
                Ok(())
            })
        }))
        .expect("swept, then the row removed");
    let retire = || {
        fixture.runtime.block_on(store.retire_account_dek(
            id,
            generation(1),
            actor(),
            Origin::Administrator,
            AT_UNIX_MS,
        ))
    };
    let failed = retire();
    assert!(
        matches!(failed, Err(StoreError::Bookkeeping { .. })),
        "{failed:?}"
    );
    assert!(
        !database.has_generation(generation(1)),
        "vfs dropped its keys"
    );
    let restored = std::sync::Arc::clone(&database);
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            restored.write(on_pool, |transaction| {
                transaction
                    .execute(
                        "INSERT INTO store_page_keys (generation, seals_reserved, retired)
                         VALUES (1, 0, 0)",
                        [],
                    )
                    .map_err(StoreError::sql(restored.path()))?;
                Ok(())
            })
        }))
        .expect("row back");
    drop(database);
    retire().expect("the next retirement records it and completes");
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Account(id),
            "SELECT retired FROM store_page_keys WHERE generation = 1"
        ),
        1
    );
    fixture.close(store);
    fixture.close(fixture.open());
}

#[test]
fn a_server_dek_rotation_that_failed_on_one_database_is_completed_by_the_retry() {
    let fixture = Fixture::new("rotate-retry");
    let store = fixture.open();
    let state = std::sync::Arc::clone(store.state().expect("open"));
    state.queue.stop_writes("forced".to_owned());
    let failed = fixture.runtime.block_on(store.rotate_server_dek());
    assert!(
        matches!(&failed, Err(StoreError::WritesStopped { database, .. })
            if database.ends_with(DatabaseName::Queue.relative_path())),
        "{failed:?}"
    );
    assert!(state.global.has_generation(generation(2)));
    assert!(!state.queue.has_generation(generation(2)));
    state.queue.resume_writes();
    let completed = fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("completed");
    assert_eq!(completed, generation(2), "the retry adds no other key");
    assert!(state.queue.has_generation(generation(2)));
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(1), generation(2)])
    );
    // `server.keys` refuses a second key under a generation it holds.
    let bytes = std::fs::read(fixture.data().join("server.keys")).expect("server.keys");
    assert!(matches!(
        server_keys::rewritten(&bytes, &fixture.keys(&[1]), None, Some(generation(2))),
        Err(crate::ServerKeysError::ServerDekExists(existing)) if existing == generation(2)
    ));
    drop(state);
    fixture.close(store);
    fixture.close(fixture.open());
}

#[test]
fn a_retirement_that_failed_on_one_database_is_completed_by_the_retry() {
    let fixture = Fixture::new("retire-retry");
    let store = fixture.open();
    let first = generation(1);
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let state = std::sync::Arc::clone(store.state().expect("open"));
    state.queue.stop_writes("forced".to_owned());
    assert!(matches!(
        fixture.runtime.block_on(store.retire_server_dek(first)),
        Err(StoreError::WritesStopped { .. })
    ));
    assert!(!state.global.has_generation(first), "global retired it");
    assert!(state.queue.has_generation(first));
    state.queue.resume_writes();
    fixture
        .runtime
        .block_on(store.retire_server_dek(first))
        .expect("completed");
    assert!(!state.queue.has_generation(first));
    drop(state);
    fixture.close(store);
    assert_eq!(
        server_dek_generations(&fixture, &[1]),
        BTreeSet::from([generation(2)])
    );
    fixture.close(fixture.open());
}

#[test]
fn an_older_live_generation_without_its_row_is_still_refused_after_a_rotation() {
    let fixture = Fixture::new("older-row");
    let store = fixture.open();
    fixture
        .runtime
        .block_on(store.rotate_server_dek())
        .expect("rotated");
    let state = std::sync::Arc::clone(store.state().expect("open"));
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            state.queue.write(on_pool, |transaction| {
                transaction
                    .execute("DELETE FROM store_page_keys WHERE generation = 1", [])
                    .map(drop)
                    .map_err(StoreError::sql(state.queue.path()))
            })
        }))
        .expect("row deleted");
    // Dropped without `close`, which would record the row again.
    drop(store);
    let refused = (0..1000)
        .map(|_| {
            let opened = fixture.open_with_keys(&[1]);
            if matches!(opened, Err(StoreError::Locked { .. })) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            opened
        })
        .find(|opened| !matches!(opened, Err(StoreError::Locked { .. })))
        .expect("the lock is released");
    assert!(
        matches!(&refused, Err(StoreError::Bookkeeping { reason, .. })
            if reason.contains("live DEK generation 1")),
        "{:?}",
        refused.err()
    );
}
