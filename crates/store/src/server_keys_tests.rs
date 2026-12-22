//! The `server.keys` codec and its atomic replacement: every decoder
//! refusal of the story 1.10 matrix, built with the encoder.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use tabellarius_crypto::{KekGeneration, KeyGeneration, KeyKind, MasterKeys, WrappedKey};

use super::*;
use crate::test_support::{Scratch, master_keys, on_pool};

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a 24-bit generation")
}

fn refusal(decoded: Result<ServerKeys, ServerKeysError>) -> ServerKeysError {
    match decoded {
        Ok(_) => panic!("the file decoded"),
        Err(error) => error,
    }
}

/// A file whose entries are `layout` (kind, key generation), each created
/// under the current KEK generation of `keys` with its own context.
fn file(keys: &MasterKeys, layout: &[(KeyKind, u32)]) -> Vec<u8> {
    let count = u16::try_from(layout.len()).expect("entry count");
    let entries: Vec<WrappedKey> = (0u16..)
        .zip(layout)
        .map(|(index, &(kind, key_generation))| {
            keys.create_key(
                kind,
                generation(key_generation),
                &entry_context(count, index, kind),
            )
            .expect("key created")
        })
        .collect();
    encode(&entries).expect("encoded")
}

/// A KEK rotation in progress: the server DEK and the lookup key under KEK
/// generation 1, then their copies re-wrapped under generation 2.
fn rotation_sample(first: &MasterKeys, both: &MasterKeys) -> Vec<u8> {
    let layout = [(KeyKind::ServerDek, 1), (KeyKind::ServerLookupKey, 0)];
    let count = u16::try_from(layout.len() * 2).expect("entry count");
    let mut entries = Vec::new();
    for (index, (kind, key_generation)) in (0u16..).zip(layout) {
        entries.push(
            first
                .create_key(
                    kind,
                    generation(key_generation),
                    &entry_context(count, index, kind),
                )
                .expect("key created"),
        );
    }
    let copies: Vec<WrappedKey> = (0u16..)
        .zip(&entries)
        .map(|(index, wrapped)| {
            let copy_index = index + u16::try_from(layout.len()).expect("entry count");
            both.rewrap(
                wrapped,
                &entry_context(count, index, wrapped.kind()),
                &entry_context(count, copy_index, wrapped.kind()),
            )
            .expect("copy re-wrapped")
        })
        .collect();
    entries.extend(copies);
    encode(&entries).expect("encoded")
}

/// The offset of entry `index`'s first byte.
fn entry_offset(index: usize) -> usize {
    HEADER_LEN + index * ENTRY_LEN
}

#[test]
fn a_new_file_holds_server_dek_generation_1_and_the_lookup_key() {
    let scratch = Scratch::new("codec-new");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    assert_eq!(bytes.len(), HEADER_LEN + NEW_FILE.len() * ENTRY_LEN);
    assert_eq!(&bytes[..MAGIC.len()], MAGIC);
    let decoded = decode(&bytes, &keys).expect("decoded");
    assert_eq!(
        decoded.server_deks.generations().collect::<Vec<_>>(),
        vec![generation(1)]
    );
    let again = decode(&bytes, &keys).expect("decoded again");
    assert_eq!(
        decoded.lookup_key.sign(b"lookup"),
        again.lookup_key.sign(b"lookup")
    );
}

#[test]
fn a_file_during_a_kek_rotation_decodes_with_both_generations_loaded() {
    let scratch = Scratch::new("codec-rotation");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let bytes = rotation_sample(&first, &both);
    let from_both = decode(&bytes, &both).expect("decoded");
    let from_first_file = decode(
        &file(
            &first,
            &[(KeyKind::ServerDek, 1), (KeyKind::ServerLookupKey, 0)],
        ),
        &first,
    )
    .expect("decoded");
    assert_eq!(
        from_both.server_deks.generations().collect::<Vec<_>>(),
        vec![generation(1)]
    );
    assert_ne!(
        from_both.lookup_key.sign(b"lookup"),
        from_first_file.lookup_key.sign(b"lookup"),
        "two files, two lookup keys"
    );
}

#[test]
fn several_server_dek_generations_all_reach_the_keyring() {
    let scratch = Scratch::new("codec-generations");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = file(
        &keys,
        &[
            (KeyKind::ServerDek, 1),
            (KeyKind::ServerDek, 2),
            (KeyKind::ServerLookupKey, 0),
        ],
    );
    let decoded = decode(&bytes, &keys).expect("decoded");
    assert_eq!(
        decoded.server_deks.generations().collect::<Vec<_>>(),
        vec![generation(1), generation(2)]
    );
}

#[test]
fn a_bad_magic_is_refused() {
    let scratch = Scratch::new("codec-magic");
    let keys = master_keys(scratch.path(), &[1]);
    let mut bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    bytes[0] ^= 0x20;
    assert!(matches!(
        refusal(decode(&bytes, &keys)),
        ServerKeysError::BadMagic
    ));
    assert!(matches!(
        refusal(decode(b"SQLite format 3\0", &keys)),
        ServerKeysError::BadMagic
    ));
}

#[test]
fn an_unknown_version_is_refused() {
    let scratch = Scratch::new("codec-version");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    for version in [0, FORMAT_VERSION + 1, u8::MAX] {
        let mut changed = bytes.clone();
        changed[MAGIC.len()] = version;
        assert!(
            matches!(refusal(decode(&changed, &keys)), ServerKeysError::UnknownVersion(found) if found == version),
            "version {version}"
        );
    }
}

#[test]
fn every_truncation_is_refused_as_truncated() {
    let scratch = Scratch::new("codec-truncation");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let bytes = rotation_sample(&first, &both);
    for length in 0..bytes.len() {
        assert!(
            matches!(
                refusal(decode(&bytes[..length], &both)),
                ServerKeysError::Truncated
            ),
            "length {length}"
        );
    }
}

#[test]
fn trailing_bytes_are_refused() {
    let scratch = Scratch::new("codec-trailing");
    let keys = master_keys(scratch.path(), &[1]);
    let mut bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    bytes.push(0);
    assert!(matches!(
        refusal(decode(&bytes, &keys)),
        ServerKeysError::TrailingBytes
    ));
}

#[test]
fn every_flipped_bit_is_refused_and_returns_no_key() {
    let scratch = Scratch::new("codec-flips");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let bytes = rotation_sample(&first, &both);
    for bit in 0..bytes.len() * 8 {
        let mut damaged = bytes.clone();
        damaged[bit / 8] ^= 1 << (bit % 8);
        assert!(
            decode(&damaged, &both).is_err(),
            "flipping bit {bit} still decodes"
        );
    }
}

#[test]
fn an_entry_that_does_not_authenticate_is_refused_by_index() {
    let scratch = Scratch::new("codec-authentication");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    for entry in 0..NEW_FILE.len() {
        let mut damaged = bytes.clone();
        damaged[entry_offset(entry + 1) - 1] ^= 1;
        assert!(
            matches!(refusal(decode(&damaged, &keys)), ServerKeysError::Authentication { entry: found } if found == entry),
            "entry {entry}"
        );
    }
}

#[test]
fn an_entry_moved_to_another_place_does_not_authenticate() {
    let scratch = Scratch::new("codec-moved");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = file(
        &keys,
        &[
            (KeyKind::ServerDek, 1),
            (KeyKind::ServerDek, 2),
            (KeyKind::ServerLookupKey, 0),
        ],
    );
    let mut swapped = bytes.clone();
    swapped[entry_offset(0)..entry_offset(1)]
        .copy_from_slice(&bytes[entry_offset(1)..entry_offset(2)]);
    swapped[entry_offset(1)..entry_offset(2)]
        .copy_from_slice(&bytes[entry_offset(0)..entry_offset(1)]);
    assert!(matches!(
        refusal(decode(&swapped, &keys)),
        ServerKeysError::Authentication { entry: 0 }
    ));
}

#[test]
fn a_duplicate_entry_is_refused() {
    let scratch = Scratch::new("codec-duplicate");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = file(
        &keys,
        &[
            (KeyKind::ServerDek, 1),
            (KeyKind::ServerLookupKey, 0),
            (KeyKind::ServerDek, 1),
        ],
    );
    assert!(matches!(
        refusal(decode(&bytes, &keys)),
        ServerKeysError::Duplicate { entry: 2 }
    ));
}

#[test]
fn a_key_missing_its_copy_under_one_kek_generation_is_refused() {
    let scratch = Scratch::new("codec-missing-copy");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    // The server DEK has copies under KEK generations 1 and 2, the lookup
    // key only under 1.
    let count = 3;
    let dek_context = |index| entry_context(count, index, KeyKind::ServerDek);
    let dek = first
        .create_key(KeyKind::ServerDek, generation(1), &dek_context(0))
        .expect("key created");
    let lookup_key = first
        .create_key(
            KeyKind::ServerLookupKey,
            generation(0),
            &entry_context(count, 1, KeyKind::ServerLookupKey),
        )
        .expect("key created");
    let dek_copy = both
        .rewrap(&dek, &dek_context(0), &dek_context(2))
        .expect("copy re-wrapped");
    let bytes = encode(&[dek, lookup_key, dek_copy]).expect("encoded");
    assert!(matches!(
        refusal(decode(&bytes, &both)),
        ServerKeysError::MissingCopy { kind: KeyKind::ServerLookupKey, key_generation, kek_generation }
            if key_generation == generation(0) && kek_generation == KekGeneration::new(2)
    ));
}

#[test]
fn a_kek_generation_that_is_not_loaded_is_named() {
    let scratch = Scratch::new("codec-kek-missing");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let second = master_keys(scratch.path(), &[2]);
    let bytes = rotation_sample(&first, &both);
    assert!(matches!(
        refusal(decode(&bytes, &first)),
        ServerKeysError::KekGenerationNotLoaded(missing) if missing == KekGeneration::new(2)
    ));
    assert!(matches!(
        refusal(decode(&bytes, &second)),
        ServerKeysError::KekGenerationNotLoaded(missing) if missing == KekGeneration::new(1)
    ));
}

#[test]
fn a_file_under_none_of_the_loaded_kek_generations_names_the_ones_it_needs() {
    let scratch = Scratch::new("codec-other-credential");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let third = master_keys(scratch.path(), &[3]);
    let error = refusal(decode(&rotation_sample(&first, &both), &third));
    assert!(
        matches!(&error, ServerKeysError::NoLoadedKekGeneration { needed } if *needed == [KekGeneration::new(1), KekGeneration::new(2)]),
        "{error}"
    );
    assert!(error.to_string().contains("1 or 2"), "{error}");
}

#[test]
fn a_file_without_a_server_dek_or_a_lookup_key_is_refused() {
    let scratch = Scratch::new("codec-missing-kind");
    let keys = master_keys(scratch.path(), &[1]);
    assert!(matches!(
        refusal(decode(
            &file(&keys, &[(KeyKind::ServerLookupKey, 0)]),
            &keys
        )),
        ServerKeysError::NoServerDek
    ));
    assert!(matches!(
        refusal(decode(&file(&keys, &[(KeyKind::ServerDek, 1)]), &keys)),
        ServerKeysError::NoLookupKey
    ));
    assert!(matches!(
        refusal(decode(&encode(&[]).expect("encoded"), &keys)),
        ServerKeysError::NoServerDek
    ));
}

#[test]
fn the_reserved_signer_kind_and_unknown_kinds_are_refused() {
    assert!(
        KeyKind::ALL
            .iter()
            .all(|kind| kind.code() != AUDIT_CHECKPOINT_SIGNER_CODE),
        "the signer got a KeyKind: server.keys must learn its entry layout"
    );
    let scratch = Scratch::new("codec-kinds");
    let keys = master_keys(scratch.path(), &[1]);
    let bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    let original = bytes[entry_offset(0)];
    for code in (0..=u8::MAX).filter(|&code| code != original) {
        let mut changed = bytes.clone();
        changed[entry_offset(0)] = code;
        let error = refusal(decode(&changed, &keys));
        if code == AUDIT_CHECKPOINT_SIGNER_CODE {
            assert!(
                matches!(error, ServerKeysError::ReservedKind { entry: 0, code: found } if found == code),
                "{error}"
            );
        } else if STORED_KINDS.iter().any(|kind| kind.code() == code) {
            assert!(
                matches!(error, ServerKeysError::KindMismatch { entry: 0 }),
                "code {code}: {error}"
            );
        } else {
            assert!(
                matches!(error, ServerKeysError::UnknownKind { entry: 0, code: found } if found == code),
                "code {code}: {error}"
            );
        }
    }
}

#[test]
fn an_unreadable_wrapped_key_is_refused_by_index() {
    let scratch = Scratch::new("codec-wrapped");
    let keys = master_keys(scratch.path(), &[1]);
    let mut bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    bytes[entry_offset(1) + 1] = 9;
    assert!(matches!(
        refusal(decode(&bytes, &keys)),
        ServerKeysError::WrappedKey {
            entry: 1,
            source: CryptoError::UnknownVersion(9)
        }
    ));
}

#[test]
fn a_lookup_key_with_a_generation_is_refused() {
    let scratch = Scratch::new("codec-lookup-generation");
    let keys = master_keys(scratch.path(), &[1]);
    let mut bytes = create(&keys, &scratch.path().join("server.keys")).expect("created");
    // The wrapped key's generation is its last header byte.
    bytes[entry_offset(1) + 1 + 9] = 1;
    assert!(matches!(
        refusal(decode(&bytes, &keys)),
        ServerKeysError::Key {
            entry: 1,
            source: CryptoError::NeverRotatedKeyGeneration { .. }
        }
    ));
}

// Atomic replacement

#[test]
fn write_atomic_replaces_the_file_with_mode_0600() {
    let scratch = Scratch::new("atomic-replace");
    let path = scratch.path().join("server.keys");
    fs::write(&path, b"old").expect("old file");
    let target = path.clone();
    on_pool(move |on_pool| write_atomic(on_pool, &target, b"new")).expect("replaced");
    assert_eq!(fs::read(&path).expect("read"), b"new");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o7777;
    assert_eq!(mode, FILE_MODE);
    assert!(!temporary_beside(&path).exists());
}

#[test]
fn write_atomic_removes_a_stale_temporary_file_and_a_planted_link() {
    let scratch = Scratch::new("atomic-planted");
    let path = scratch.path().join("server.keys");
    let temporary = temporary_beside(&path);
    fs::write(&temporary, b"stale").expect("stale file");
    let target = path.clone();
    on_pool(move |on_pool| write_atomic(on_pool, &target, b"first")).expect("written");
    assert_eq!(fs::read(&path).expect("read"), b"first");

    let victim = scratch.path().join("victim");
    fs::write(&victim, b"victim").expect("victim file");
    symlink(&victim, &temporary).expect("planted link");
    let target = path.clone();
    on_pool(move |on_pool| write_atomic(on_pool, &target, b"second")).expect("written");
    assert_eq!(fs::read(&path).expect("read"), b"second");
    assert_eq!(
        fs::read(&victim).expect("read"),
        b"victim",
        "the link was followed"
    );
    assert!(fs::symlink_metadata(&temporary).is_err());
}

#[test]
fn write_atomic_leaves_the_target_unchanged_on_error() {
    let scratch = Scratch::new("atomic-error");
    let path = scratch.path().join("server.keys");
    fs::create_dir(&path).expect("a directory where the file goes");
    fs::write(path.join("inside"), b"kept").expect("a file inside it");
    let target = path.clone();
    let failed = on_pool(move |on_pool| write_atomic(on_pool, &target, b"new"));
    assert!(
        matches!(
            failed,
            Err(StoreError::Io {
                action: "rename over",
                ..
            })
        ),
        "{failed:?}"
    );
    assert_eq!(fs::read(path.join("inside")).expect("read"), b"kept");
    assert!(!temporary_beside(&path).exists());
}

#[test]
fn copies_holding_different_keys_are_refused() {
    let scratch = Scratch::new("codec-copies-differ");
    let first = master_keys(scratch.path(), &[1]);
    let both = master_keys(scratch.path(), &[1, 2]);
    let layout = NEW_FILE;
    let count = u16::try_from(layout.len() * 2).expect("entry count");
    for differing in STORED_KINDS {
        let mut entries = Vec::new();
        for (index, (kind, key_generation)) in (0u16..).zip(layout) {
            entries.push(
                first
                    .create_key(
                        kind,
                        generation(key_generation),
                        &entry_context(count, index, kind),
                    )
                    .expect("key created"),
            );
        }
        let copies: Vec<WrappedKey> = (0u16..)
            .zip(&entries)
            .map(|(index, wrapped)| {
                let kind = wrapped.kind();
                let copy_index = index + u16::try_from(layout.len()).expect("entry count");
                let context = entry_context(count, copy_index, kind);
                if kind == differing {
                    // Another key of the same kind and generation.
                    both.create_key(kind, wrapped.key_generation(), &context)
                        .expect("key created")
                } else {
                    both.rewrap(wrapped, &entry_context(count, index, kind), &context)
                        .expect("copy re-wrapped")
                }
            })
            .collect();
        let differing_entry = layout.len()
            + layout
                .iter()
                .position(|&(kind, _)| kind == differing)
                .expect("a stored kind");
        entries.extend(copies);
        let bytes = encode(&entries).expect("encoded");
        let error = refusal(decode(&bytes, &both));
        assert!(
            matches!(error, ServerKeysError::CopiesDiffer { kind, entry, .. }
                if kind == differing && entry == differing_entry),
            "{differing}: {error}"
        );
    }
}
