//! The Master key (KEK) generations and everything done with them:
//! creating, unwrapping and re-wrapping keys.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::{constant_time, rand};
use zeroize::Zeroizing;

use crate::error::{CredentialError, CryptoError, InvalidCredentialName, MalformedLine};
use crate::handle::{MacKey, NONCE_LEN};
use crate::kdf::{KEY_LEN, hkdf_sha256};
use crate::working::Dek;
use crate::wrapped::{KeyGeneration, KeyKind, SEALED_LEN, WrappedKey};

/// The name of the systemd credential that holds the KEK generations,
/// unless the bootstrap file gives another ([`CredentialName`]).
pub const CREDENTIAL_NAME: &str = "tabellarius-master-key";

const CREDENTIALS_DIRECTORY_VARIABLE: &str = "CREDENTIALS_DIRECTORY";
const KEY_HEX_DIGITS: usize = 2 * KEY_LEN;

/// The longest credential name accepted, the longest file name Linux
/// allows.
pub const MAX_CREDENTIAL_NAME_LEN: usize = 255;

/// The name of a systemd credential: the file name it has in
/// `$CREDENTIALS_DIRECTORY`, always a single path component. The default is
/// [`CREDENTIAL_NAME`].
///
/// ```
/// use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName};
///
/// assert_eq!(CredentialName::default().as_str(), CREDENTIAL_NAME);
/// assert!(CredentialName::new("../other").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialName(String);

impl CredentialName {
    /// `name`, refused when it is not a name systemd gives a credential.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidCredentialName> {
        let name = name.into();
        let allowed = |byte: u8| matches!(byte, b' '..=b'~') && byte != b'/' && byte != b':';
        if name.is_empty()
            || name.len() > MAX_CREDENTIAL_NAME_LEN
            || name == "."
            || name == ".."
            || !name.bytes().all(allowed)
        {
            return Err(InvalidCredentialName);
        }
        Ok(Self(name))
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for CredentialName {
    fn default() -> Self {
        Self(CREDENTIAL_NAME.to_owned())
    }
}

impl fmt::Display for CredentialName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The largest credential accepted, far above any real one (a line is at
/// most 76 bytes).
pub const MAX_CREDENTIAL_LEN: usize = 64 * 1024;

// The one derivation from a KEK (AD-9: working keys never come from it).
const WRAPPING_SALT: &[u8] = b"tabellarius kek";
const WRAPPING_INFO: &[u8] = b"tabellarius key wrapping v1";

/// The id of a KEK generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KekGeneration(u32);

impl KekGeneration {
    /// A KEK generation id.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The id as a number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for KekGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Every KEK generation of the credential. Only the wrapping key derived
/// from each KEK is kept; the KEK bytes are zeroized as soon as it exists.
/// The type exposes no key bytes and implements neither `Debug` nor
/// `Clone`.
///
/// ```
/// fn takes_the_master_keys(_keys: &tabellarius_crypto::MasterKeys) {}
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(keys: &tabellarius_crypto::MasterKeys) -> String {
///     format!("{keys:?}")
/// }
/// ```
///
/// Reading key bytes does not compile:
///
/// ```compile_fail
/// fn bytes(keys: &tabellarius_crypto::MasterKeys) -> &[u8] {
///     keys.as_ref()
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(keys: &tabellarius_crypto::MasterKeys) -> tabellarius_crypto::MasterKeys {
///     keys.clone()
/// }
/// ```
pub struct MasterKeys {
    wrapping_keys: BTreeMap<KekGeneration, LessSafeKey>,
    current: KekGeneration,
}

impl MasterKeys {
    /// Loads the credential `name` from `$CREDENTIALS_DIRECTORY`, as
    /// systemd passes it to the service.
    pub fn load_from_environment(name: &CredentialName) -> Result<Self, CredentialError> {
        let directory = std::env::var_os(CREDENTIALS_DIRECTORY_VARIABLE);
        Self::load(directory.as_deref().map(Path::new), name)
    }

    /// Loads the credential `name` from `credentials_directory`, the value of
    /// `$CREDENTIALS_DIRECTORY` (`None` when it is unset). The credential
    /// must be a regular file of at most [`MAX_CREDENTIAL_LEN`] bytes, so a
    /// FIFO or a device cannot block or exhaust the startup.
    pub fn load(
        credentials_directory: Option<&Path>,
        name: &CredentialName,
    ) -> Result<Self, CredentialError> {
        let directory = credentials_directory
            .ok_or_else(|| CredentialError::DirectoryNotSet { name: name.clone() })?;
        if !directory.is_absolute() {
            return Err(CredentialError::DirectoryNotAbsolute {
                name: name.clone(),
                directory: directory.to_path_buf(),
            });
        }
        let path = directory.join(name.as_str());
        let unreadable = |source| CredentialError::Unreadable {
            name: name.clone(),
            path: path.clone(),
            source,
        };
        let metadata = fs::metadata(&path).map_err(unreadable)?;
        if !metadata.is_file() {
            return Err(CredentialError::NotAFile {
                name: name.clone(),
                path,
            });
        }
        if metadata.len() > MAX_CREDENTIAL_LEN as u64 {
            return Err(CredentialError::TooLarge {
                name: name.clone(),
                path,
            });
        }
        // One allocation large enough for the cap plus the byte that detects
        // growth, so reading never reallocates and leaves no unzeroized copy.
        let mut content = Zeroizing::new(Vec::with_capacity(MAX_CREDENTIAL_LEN + 1));
        fs::File::open(&path)
            .and_then(|file| {
                file.take(MAX_CREDENTIAL_LEN as u64 + 1)
                    .read_to_end(&mut content)
            })
            .map_err(unreadable)?;
        if content.len() > MAX_CREDENTIAL_LEN {
            return Err(CredentialError::TooLarge {
                name: name.clone(),
                path,
            });
        }
        Self::parse(&content, name)
    }

    pub(crate) fn parse(content: &[u8], name: &CredentialName) -> Result<Self, CredentialError> {
        let body = content.strip_suffix(b"\n").unwrap_or(content);
        if body.is_empty() {
            return Err(CredentialError::Malformed {
                name: name.clone(),
                line: 1,
                reason: MalformedLine::NoGeneration,
            });
        }
        let lines = || body.split(|&byte| byte == b'\n');
        let mut seen_keys: Zeroizing<Vec<[u8; KEY_LEN]>> =
            Zeroizing::new(Vec::with_capacity(lines().count()));
        let mut wrapping_keys = BTreeMap::new();
        // `split` yields at least one line, and each line either fails or
        // sets `current`, so the initial value is never returned.
        let mut current = KekGeneration(0);
        for (index, line) in lines().enumerate() {
            let malformed = |reason| CredentialError::Malformed {
                name: name.clone(),
                line: index + 1,
                reason,
            };
            let mut kek = Zeroizing::new([0u8; KEY_LEN]);
            let generation = parse_line(line, &mut kek).map_err(malformed)?;
            if index > 0 && generation <= current {
                return Err(malformed(MalformedLine::GenerationNotIncreasing));
            }
            if seen_keys
                .iter()
                .any(|seen| constant_time::verify_slices_are_equal(seen, kek.as_ref()).is_ok())
            {
                return Err(malformed(MalformedLine::RepeatedKey));
            }
            let wrapping_key = wrapping_key(&kek).map_err(|source| CredentialError::Provider {
                name: name.clone(),
                source,
            })?;
            wrapping_keys.insert(generation, wrapping_key);
            seen_keys.extend_from_slice(std::slice::from_ref(&*kek));
            current = generation;
        }
        Ok(Self {
            wrapping_keys,
            current,
        })
    }

    /// The highest loaded generation, under which new keys are wrapped and
    /// to which [`MasterKeys::rewrap`] moves keys.
    pub fn current_generation(&self) -> KekGeneration {
        self.current
    }

    /// Every loaded generation, in increasing order.
    pub fn generations(&self) -> impl Iterator<Item = KekGeneration> + '_ {
        self.wrapping_keys.keys().copied()
    }

    /// Creates a random 256-bit key of `kind` and `generation` and wraps
    /// it under the current KEK generation, bound to `context`. A key that
    /// is not a DEK (blob-id key, server lookup key) never rotates (AD-9),
    /// so its generation must be 0.
    pub fn create_key(
        &self,
        kind: KeyKind,
        generation: KeyGeneration,
        context: &[u8],
    ) -> Result<WrappedKey, CryptoError> {
        refuse_rotated_mac_key(kind, generation)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::fill(key.as_mut())?;
        self.wrap(kind, generation, self.current, &key, context)
    }

    /// Unwraps a DEK (server, account or shadow) wrapped with `context`.
    pub fn unwrap_dek(&self, wrapped: &WrappedKey, context: &[u8]) -> Result<Dek, CryptoError> {
        if !wrapped.kind().is_dek() {
            return Err(CryptoError::NotADek(wrapped.kind()));
        }
        let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        self.open(wrapped, context, &mut key)?;
        Ok(Dek::new(wrapped.kind(), wrapped.key_generation(), key))
    }

    /// Unwraps a blob-id key wrapped with `context` into the MAC handle
    /// that computes blob ids.
    pub fn unwrap_blob_id_key(
        &self,
        wrapped: &WrappedKey,
        context: &[u8],
    ) -> Result<MacKey, CryptoError> {
        if wrapped.kind() != KeyKind::BlobIdKey {
            return Err(CryptoError::NotABlobIdKey(wrapped.kind()));
        }
        self.unwrap_mac_key(wrapped, context)
    }

    /// Unwraps the server lookup key wrapped with `context` into the MAC
    /// handle of permanent lookup records (AD-9 Keyed lookups).
    pub fn unwrap_lookup_key(
        &self,
        wrapped: &WrappedKey,
        context: &[u8],
    ) -> Result<MacKey, CryptoError> {
        if wrapped.kind() != KeyKind::ServerLookupKey {
            return Err(CryptoError::NotALookupKey(wrapped.kind()));
        }
        self.unwrap_mac_key(wrapped, context)
    }

    /// Unwraps a key used directly as a MAC key. Its generation is checked
    /// although the seal authenticates it: only a KEK holder could have
    /// wrapped a key that never rotates under another generation.
    fn unwrap_mac_key(&self, wrapped: &WrappedKey, context: &[u8]) -> Result<MacKey, CryptoError> {
        refuse_rotated_mac_key(wrapped.kind(), wrapped.key_generation())?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        self.open(wrapped, context, &mut key)?;
        Ok(MacKey::new(&key))
    }

    /// Re-wraps a key under the current KEK generation, for a KEK rotation:
    /// the key itself, its kind and its generation stay the same, so every
    /// working key derived from it does too. There is no other target, so
    /// a rotation can never move a key back to an older KEK generation.
    /// `context` is the one it was wrapped with, `target_context` the one
    /// the new copy is bound to.
    pub fn rewrap(
        &self,
        wrapped: &WrappedKey,
        context: &[u8],
        target_context: &[u8],
    ) -> Result<WrappedKey, CryptoError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        self.open(wrapped, context, &mut key)?;
        self.wrap(
            wrapped.kind(),
            wrapped.key_generation(),
            self.current,
            &key,
            target_context,
        )
    }

    /// Whether two wrapped keys hold the same key: same kind, same
    /// generation and the same key bytes, compared in constant time after
    /// both are unwrapped with their own `context`. Neither key leaves the
    /// crate; a copy that does not open is an error, not `false`. Two copies
    /// of one key under different KEK generations (a KEK rotation) must
    /// compare equal.
    pub fn wrap_the_same_key(
        &self,
        first: &WrappedKey,
        first_context: &[u8],
        second: &WrappedKey,
        second_context: &[u8],
    ) -> Result<bool, CryptoError> {
        let mut first_key = Zeroizing::new([0u8; KEY_LEN]);
        self.open(first, first_context, &mut first_key)?;
        let mut second_key = Zeroizing::new([0u8; KEY_LEN]);
        self.open(second, second_context, &mut second_key)?;
        let same_bytes =
            constant_time::verify_slices_are_equal(&first_key[..], &second_key[..]).is_ok();
        Ok(same_bytes
            && first.kind() == second.kind()
            && first.key_generation() == second.key_generation())
    }

    fn wrapping_key(&self, generation: KekGeneration) -> Result<&LessSafeKey, CryptoError> {
        self.wrapping_keys
            .get(&generation)
            .ok_or(CryptoError::UnknownKekGeneration(generation))
    }

    fn wrap(
        &self,
        kind: KeyKind,
        key_generation: KeyGeneration,
        kek_generation: KekGeneration,
        key: &[u8; KEY_LEN],
        context: &[u8],
    ) -> Result<WrappedKey, CryptoError> {
        let wrapping_key = self.wrapping_key(kek_generation)?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce)?;
        let mut sealed = Zeroizing::new([0u8; SEALED_LEN]);
        let (ciphertext, tag_bytes) = sealed.split_at_mut(KEY_LEN);
        ciphertext.copy_from_slice(key);
        let tag = wrapping_key.seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(WrappedKey::associated_data(
                kind,
                kek_generation,
                key_generation,
                context,
            )),
            ciphertext,
        )?;
        tag_bytes.copy_from_slice(tag.as_ref());
        Ok(WrappedKey::from_parts(
            kind,
            kek_generation,
            key_generation,
            nonce,
            *sealed,
        ))
    }

    /// Opens `wrapped` into `key`, which the caller owns and zeroizes.
    fn open(
        &self,
        wrapped: &WrappedKey,
        context: &[u8],
        key: &mut [u8; KEY_LEN],
    ) -> Result<(), CryptoError> {
        let wrapping_key = self.wrapping_key(wrapped.kek_generation())?;
        let mut buffer = Zeroizing::new(wrapped.sealed());
        wrapping_key
            .open_in_place(
                Nonce::assume_unique_for_key(wrapped.nonce()),
                Aad::from(WrappedKey::associated_data(
                    wrapped.kind(),
                    wrapped.kek_generation(),
                    wrapped.key_generation(),
                    context,
                )),
                buffer.as_mut(),
            )
            .map_err(|_| CryptoError::Authentication)?;
        key.copy_from_slice(&buffer[..KEY_LEN]);
        Ok(())
    }
}

/// Keys that are not DEKs never rotate (AD-9): their generation is 0.
fn refuse_rotated_mac_key(kind: KeyKind, generation: KeyGeneration) -> Result<(), CryptoError> {
    if !kind.is_dek() && generation.get() != 0 {
        return Err(CryptoError::NeverRotatedKeyGeneration { kind, generation });
    }
    Ok(())
}

fn wrapping_key(kek: &[u8; KEY_LEN]) -> Result<LessSafeKey, Unspecified> {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    hkdf_sha256(WRAPPING_SALT, kek, &[WRAPPING_INFO], &mut bytes)?;
    Ok(LessSafeKey::new(UnboundKey::new(
        &AES_256_GCM_SIV,
        bytes.as_ref(),
    )?))
}

/// One line `<generation> <key>`, the key decoded straight into `key`. No
/// error carries any part of the line.
fn parse_line(line: &[u8], key: &mut [u8; KEY_LEN]) -> Result<KekGeneration, MalformedLine> {
    if line.is_empty() {
        return Err(MalformedLine::EmptyLine);
    }
    if line.ends_with(b"\r") {
        return Err(MalformedLine::CarriageReturn);
    }
    let space = line
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(MalformedLine::MissingKey)?;
    let (generation_digits, key_digits) = (&line[..space], &line[space + 1..]);
    let generation = parse_generation(generation_digits)?;
    if key_digits.first() == Some(&b' ') {
        return Err(MalformedLine::Separator);
    }
    if key_digits.contains(&b' ') {
        return Err(MalformedLine::TrailingField);
    }
    if key_digits.len() != KEY_HEX_DIGITS {
        return Err(MalformedLine::KeyLength);
    }
    let (digit_pairs, _) = key_digits.as_chunks::<2>();
    for (byte, &[high, low]) in key.iter_mut().zip(digit_pairs) {
        *byte = (lowercase_hex_digit(high)? << 4) | lowercase_hex_digit(low)?;
    }
    if key.iter().all(|&byte| byte == 0) {
        return Err(MalformedLine::ZeroKey);
    }
    Ok(generation)
}

fn parse_generation(digits: &[u8]) -> Result<KekGeneration, MalformedLine> {
    let canonical = match digits {
        [] => false,
        [b'0'] => true,
        [first, ..] => *first != b'0',
    };
    if !canonical || !digits.iter().all(u8::is_ascii_digit) {
        return Err(MalformedLine::Generation);
    }
    digits
        .iter()
        .try_fold(0u32, |value, &digit| {
            value.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
        })
        .map(KekGeneration)
        .ok_or(MalformedLine::Generation)
}

fn lowercase_hex_digit(digit: u8) -> Result<u8, MalformedLine> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(MalformedLine::KeyNotLowercaseHex),
    }
}
