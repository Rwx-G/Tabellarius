//! `server.keys`: the codec of its format version 1 and its atomic
//! replacement. The format is described on the crate root.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tabellarius_crypto::{
    CryptoError, KekGeneration, KeyGeneration, KeyKind, Keyring, MacKey, MasterKeys,
    WRAPPED_KEY_LEN, WrappedKey,
};

use crate::error::{ServerKeysError, StoreError};
use crate::pool::OnPool;
use crate::tree::FILE_MODE;

/// The first bytes of every `server.keys`.
pub(crate) const MAGIC: &[u8; 8] = b"TABKEYS\0";
/// The format version this build writes and reads.
pub(crate) const FORMAT_VERSION: u8 = 1;
pub(crate) const HEADER_LEN: usize = MAGIC.len() + 1 + 2;
/// An entry of a kind without a public key: the kind, then the wrapped key.
pub(crate) const ENTRY_LEN: usize = 1 + WRAPPED_KEY_LEN;
/// The kind code reserved for the audit checkpoint signing key (story
/// 12.8), whose entry will also carry its public key.
pub(crate) const AUDIT_CHECKPOINT_SIGNER_CODE: u8 = 3;
/// The kinds this build stores; their codes are the entry kinds.
pub(crate) const STORED_KINDS: [KeyKind; 2] = [KeyKind::ServerDek, KeyKind::ServerLookupKey];
/// The largest file the 16-bit entry count allows, read in full before a
/// larger file is refused as trailing bytes.
pub(crate) const MAX_FILE_LEN: usize = HEADER_LEN + u16::MAX as usize * ENTRY_LEN;

/// What a valid file yields: every server DEK generation and the lookup
/// key, as `crypto` handles.
pub(crate) struct ServerKeys {
    pub(crate) server_deks: Keyring,
    pub(crate) lookup_key: MacKey,
}

/// The file header: magic, version, entry count.
pub(crate) fn header(count: u16) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    header[MAGIC.len()] = FORMAT_VERSION;
    header[MAGIC.len() + 1..].copy_from_slice(&count.to_be_bytes());
    header
}

/// The wrapping context of entry `index` of a file of `count` entries: the
/// file header, the index, then the entry's clear fields (its kind; a kind
/// with a public key would add it). Every entry is thus bound to its file,
/// its place and its kind.
pub(crate) fn entry_context(count: u16, index: u16, kind: KeyKind) -> Vec<u8> {
    let mut context = Vec::with_capacity(HEADER_LEN + 2 + 1);
    context.extend_from_slice(&header(count));
    context.extend_from_slice(&index.to_be_bytes());
    context.push(kind.code());
    context
}

/// Encodes entries whose wrapped keys were made with [`entry_context`] for
/// their place in this list.
pub(crate) fn encode(entries: &[WrappedKey]) -> Result<Vec<u8>, ServerKeysError> {
    let count =
        u16::try_from(entries.len()).map_err(|_| ServerKeysError::TooManyEntries(entries.len()))?;
    let mut bytes = Vec::with_capacity(HEADER_LEN + entries.len() * ENTRY_LEN);
    bytes.extend_from_slice(&header(count));
    for wrapped in entries {
        bytes.push(wrapped.kind().code());
        bytes.extend_from_slice(&wrapped.to_bytes());
    }
    Ok(bytes)
}

/// The keys of a new file and their generations: server DEK generation 1
/// and the lookup key, which never rotates.
const NEW_FILE: [(KeyKind, u32); 2] = [(KeyKind::ServerDek, 1), (KeyKind::ServerLookupKey, 0)];
const NEW_FILE_COUNT: u16 = {
    assert!(NEW_FILE.len() <= u16::MAX as usize);
    NEW_FILE.len() as u16
};

/// A new file for `path`, its keys created under the current KEK
/// generation.
pub(crate) fn create(master_keys: &MasterKeys, path: &Path) -> Result<Vec<u8>, StoreError> {
    let refused = |source| StoreError::ServerKeys {
        path: path.to_path_buf(),
        source,
    };
    let mut entries = Vec::with_capacity(NEW_FILE.len());
    for (index, (kind, generation)) in (0u16..).zip(NEW_FILE) {
        let generation = KeyGeneration::new(generation).map_err(StoreError::Key)?;
        let context = entry_context(NEW_FILE_COUNT, index, kind);
        entries.push(
            master_keys
                .create_key(kind, generation, &context)
                .map_err(StoreError::Key)?,
        );
    }
    encode(&entries).map_err(refused)
}

/// One parsed entry, not yet authenticated.
struct Entry {
    kind: KeyKind,
    wrapped: WrappedKey,
}

/// Reads `length` bytes at `position`, or fails as truncated.
fn take<'a>(
    bytes: &'a [u8],
    position: &mut usize,
    length: usize,
) -> Result<&'a [u8], ServerKeysError> {
    let end = position
        .checked_add(length)
        .ok_or(ServerKeysError::Truncated)?;
    let taken = bytes
        .get(*position..end)
        .ok_or(ServerKeysError::Truncated)?;
    *position = end;
    Ok(taken)
}

fn entry_kind(entry: usize, code: u8) -> Result<KeyKind, ServerKeysError> {
    if code == AUDIT_CHECKPOINT_SIGNER_CODE {
        return Err(ServerKeysError::ReservedKind { entry, code });
    }
    STORED_KINDS
        .into_iter()
        .find(|kind| kind.code() == code)
        .ok_or(ServerKeysError::UnknownKind { entry, code })
}

/// The layout of the file: its entry count and entries, without
/// authentication.
fn parse(bytes: &[u8]) -> Result<(u16, Vec<Entry>), ServerKeysError> {
    let prefix = &bytes[..bytes.len().min(MAGIC.len())];
    if prefix != &MAGIC[..prefix.len()] {
        return Err(ServerKeysError::BadMagic);
    }
    let mut position = 0;
    take(bytes, &mut position, MAGIC.len())?;
    let version = take(bytes, &mut position, 1)?[0];
    if version != FORMAT_VERSION {
        return Err(ServerKeysError::UnknownVersion(version));
    }
    let count = take(bytes, &mut position, 2)?;
    let count = u16::from_be_bytes([count[0], count[1]]);
    let mut entries = Vec::with_capacity(usize::from(count));
    for entry in 0..usize::from(count) {
        let kind = entry_kind(entry, take(bytes, &mut position, 1)?[0])?;
        let wrapped = WrappedKey::from_bytes(take(bytes, &mut position, WRAPPED_KEY_LEN)?)
            .map_err(|source| ServerKeysError::WrappedKey { entry, source })?;
        if wrapped.kind() != kind {
            return Err(ServerKeysError::KindMismatch { entry });
        }
        entries.push(Entry { kind, wrapped });
    }
    if position != bytes.len() {
        return Err(ServerKeysError::TrailingBytes);
    }
    Ok((count, entries))
}

/// Every KEK generation of the file must be loaded; a file none of whose
/// generations is loaded belongs to another credential.
fn check_kek_generations(
    entries: &[Entry],
    master_keys: &MasterKeys,
) -> Result<BTreeSet<KekGeneration>, ServerKeysError> {
    let named: BTreeSet<KekGeneration> = entries
        .iter()
        .map(|entry| entry.wrapped.kek_generation())
        .collect();
    let loaded: BTreeSet<KekGeneration> = master_keys.generations().collect();
    if !named.is_empty() && named.is_disjoint(&loaded) {
        return Err(ServerKeysError::NoLoadedKekGeneration {
            needed: named.into_iter().collect(),
        });
    }
    if let Some(&missing) = named.difference(&loaded).next() {
        return Err(ServerKeysError::KekGenerationNotLoaded(missing));
    }
    Ok(named)
}

/// No key twice under one KEK generation, and every key under every KEK
/// generation the file names (a KEK rotation holds one copy per
/// generation).
fn check_copies(entries: &[Entry], named: &BTreeSet<KekGeneration>) -> Result<(), ServerKeysError> {
    let mut copies: BTreeMap<(KeyKind, KeyGeneration), BTreeSet<KekGeneration>> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let key = (entry.kind, entry.wrapped.key_generation());
        if !copies
            .entry(key)
            .or_default()
            .insert(entry.wrapped.kek_generation())
        {
            return Err(ServerKeysError::Duplicate { entry: index });
        }
    }
    for ((kind, key_generation), kek_generations) in copies {
        if let Some(&kek_generation) = named.difference(&kek_generations).next() {
            return Err(ServerKeysError::MissingCopy {
                kind,
                key_generation,
                kek_generation,
            });
        }
    }
    Ok(())
}

fn refused_key(entry: usize) -> impl FnOnce(CryptoError) -> ServerKeysError {
    move |source| match source {
        CryptoError::Authentication => ServerKeysError::Authentication { entry },
        source => ServerKeysError::Key { entry, source },
    }
}

/// Decodes a whole file. Every entry must authenticate under its loaded
/// KEK generation; any damage, unknown field, missing KEK generation or
/// missing key is an error and returns no key. The copies of one key (one
/// per KEK generation) must hold the same key, which `crypto` compares in
/// constant time without the key leaving it; the first is kept.
pub(crate) fn decode(
    bytes: &[u8],
    master_keys: &MasterKeys,
) -> Result<ServerKeys, ServerKeysError> {
    let (count, entries) = parse(bytes)?;
    let named = check_kek_generations(&entries, master_keys)?;
    check_copies(&entries, &named)?;
    let mut server_deks = Keyring::new(KeyKind::ServerDek).map_err(ServerKeysError::Keyring)?;
    let mut lookup_key = None;
    let mut first_copies: BTreeMap<(KeyKind, KeyGeneration), u16> = BTreeMap::new();
    for (index, entry) in (0u16..).zip(&entries) {
        let position = usize::from(index);
        let context = entry_context(count, index, entry.kind);
        let key = (entry.kind, entry.wrapped.key_generation());
        if let Some(&first) = first_copies.get(&key) {
            let same = master_keys
                .wrap_the_same_key(
                    &entries[usize::from(first)].wrapped,
                    &entry_context(count, first, entry.kind),
                    &entry.wrapped,
                    &context,
                )
                .map_err(refused_key(position))?;
            if !same {
                return Err(ServerKeysError::CopiesDiffer {
                    kind: key.0,
                    key_generation: key.1,
                    entry: position,
                });
            }
            continue;
        }
        first_copies.insert(key, index);
        if entry.kind == KeyKind::ServerLookupKey {
            let lookup = master_keys
                .unwrap_lookup_key(&entry.wrapped, &context)
                .map_err(refused_key(position))?;
            lookup_key = Some(lookup);
        } else {
            let dek = master_keys
                .unwrap_dek(&entry.wrapped, &context)
                .map_err(refused_key(position))?;
            server_deks
                .insert(dek)
                .map_err(|source| ServerKeysError::Key {
                    entry: position,
                    source,
                })?;
        }
    }
    if server_deks.newest_generation().is_none() {
        return Err(ServerKeysError::NoServerDek);
    }
    let lookup_key = lookup_key.ok_or(ServerKeysError::NoLookupKey)?;
    Ok(ServerKeys {
        server_deks,
        lookup_key,
    })
}

/// A new file holding every key of the valid file `bytes` but the server
/// DEK generation `without`, plus a new server DEK generation when `add` is
/// set, each with one copy under the current KEK generation, bound to its
/// place in the new file (a key cannot keep a copy under an older KEK
/// generation: its context changes with the entry count, and only the
/// current generation wraps). Returns the bytes and what they decode to.
pub(crate) fn rewritten(
    bytes: &[u8],
    master_keys: &MasterKeys,
    without: Option<KeyGeneration>,
    add: Option<KeyGeneration>,
) -> Result<(Vec<u8>, ServerKeys), ServerKeysError> {
    let current = decode(bytes, master_keys)?;
    if let Some(generation) = add
        && current.server_deks.get(generation).is_ok()
    {
        return Err(ServerKeysError::ServerDekExists(generation));
    }
    let (count, entries) = parse(bytes)?;
    // One copy per key, under the current KEK generation when the file
    // has one (every KEK generation it names is loaded, `decode` checked).
    let current_kek = master_keys.current_generation();
    let mut kept: Vec<(WrappedKey, Vec<u8>)> = Vec::new();
    for (index, entry) in (0u16..).zip(entries) {
        let key = (entry.kind, entry.wrapped.key_generation());
        if entry.kind == KeyKind::ServerDek && Some(key.1) == without {
            continue;
        }
        let context = entry_context(count, index, entry.kind);
        match kept
            .iter_mut()
            .find(|(wrapped, _)| (wrapped.kind(), wrapped.key_generation()) == key)
        {
            None => kept.push((entry.wrapped, context)),
            Some(copy) => {
                if entry.wrapped.kek_generation() == current_kek {
                    *copy = (entry.wrapped, context);
                }
            }
        }
    }
    let new_count = kept.len() + usize::from(add.is_some());
    let new_count =
        u16::try_from(new_count).map_err(|_| ServerKeysError::TooManyEntries(new_count))?;
    let mut rewrapped = Vec::with_capacity(usize::from(new_count));
    for (index, (wrapped, context)) in (0u16..).zip(&kept) {
        let target = entry_context(new_count, index, wrapped.kind());
        rewrapped.push(
            master_keys
                .rewrap(wrapped, context, &target)
                .map_err(|source| ServerKeysError::Key {
                    entry: usize::from(index),
                    source,
                })?,
        );
    }
    if let Some(generation) = add {
        let index = new_count - 1;
        let context = entry_context(new_count, index, KeyKind::ServerDek);
        rewrapped.push(
            master_keys
                .create_key(KeyKind::ServerDek, generation, &context)
                .map_err(|source| ServerKeysError::Key {
                    entry: usize::from(index),
                    source,
                })?,
        );
    }
    let new_bytes = encode(&rewrapped)?;
    let decoded = decode(&new_bytes, master_keys)?;
    Ok((new_bytes, decoded))
}

/// The temporary file beside `path`: its name with `.tmp` appended.
pub(crate) fn temporary_beside(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Replaces `path` atomically (AD-9): a temporary file beside it, created
/// exclusively with mode 0600 (a stale file or a link planted at that name
/// is removed first, never followed), written, fsynced, renamed over
/// `path`, then the directory fsynced. On any error before the rename the
/// temporary file is removed and `path` is left as it was.
pub(crate) fn write_atomic(_on_pool: &OnPool, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = temporary_beside(path);
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(StoreError::io("remove the stale", &temporary)(error));
        }
        _ => {}
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&temporary)
        .map_err(StoreError::io("create", &temporary))?;
    let written = file
        .set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map_err(StoreError::io("write", &temporary))
        .and_then(|()| fs::rename(&temporary, path).map_err(StoreError::io("rename over", path)));
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(StoreError::io("sync the directory", directory))
}

#[cfg(test)]
#[path = "server_keys_tests.rs"]
mod tests;
