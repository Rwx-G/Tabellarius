//! The story 1.7 matrix: credential loading, wrapping, rotation, labels,
//! and known answers for every persisted format. The compile-fail rows
//! live as doctests on the handle types.
//!
//! The known answers come from `crates/crypto/tests/kat/kat.py`, outside
//! this crate: HKDF-SHA-256 and HMAC-SHA-256 with the Python standard
//! library, AES-256-GCM and AES-256-GCM-SIV with pyca/cryptography on
//! OpenSSL; its header says how to run it.

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::rand;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use zeroize::Zeroizing;

use crate::error::{CredentialError, CryptoError, MalformedLine};
use crate::handle::{MacKey, SealAlgorithm, SealKey};
use crate::kdf::KEY_LEN;
use crate::master_key::{
    CREDENTIAL_NAME, CredentialName, KekGeneration, MAX_CREDENTIAL_LEN, MAX_CREDENTIAL_NAME_LEN,
    MasterKeys,
};
use crate::working::{Dek, LabelRule, MacLabel, SealLabel};
use crate::wrapped::{HEADER_LEN, KeyGeneration, KeyKind, WRAPPED_KEY_LEN, WrappedKey};

const CONTEXT: &[u8] = b"server.keys header and entry 0";

fn random_kek_hex() -> String {
    let mut kek = [0u8; KEY_LEN];
    rand::fill(&mut kek).expect("random KEK");
    hex(&kek)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

pub(crate) fn counting_from(first: u8) -> [u8; KEY_LEN] {
    std::array::from_fn(|index| first + index as u8)
}

fn credential(lines: &[(u32, &str)]) -> String {
    lines
        .iter()
        .map(|(generation, kek)| format!("{generation} {kek}\n"))
        .collect()
}

fn master_keys(text: &str) -> MasterKeys {
    MasterKeys::parse(text.as_bytes(), &CredentialName::default())
        .unwrap_or_else(|error| panic!("credential refused: {error}"))
}

fn parse_error(text: &str) -> CredentialError {
    match MasterKeys::parse(text.as_bytes(), &CredentialName::default()) {
        Ok(_) => panic!("a malformed credential was accepted"),
        Err(error) => error,
    }
}

fn load_error(directory: Option<&Path>) -> CredentialError {
    match MasterKeys::load(directory, &CredentialName::default()) {
        Ok(_) => panic!("the credential loaded"),
        Err(error) => error,
    }
}

pub(crate) fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a 24-bit generation")
}

/// A generation every kind accepts: 0 for the blob-id key, which never
/// rotates, 1 otherwise.
fn first_generation(kind: KeyKind) -> KeyGeneration {
    generation(u32::from(kind.is_dek()))
}

fn dek_kinds() -> impl Iterator<Item = KeyKind> {
    KeyKind::ALL.iter().copied().filter(|kind| kind.is_dek())
}

/// The kinds used directly as MAC keys, which never rotate.
fn mac_key_kinds() -> impl Iterator<Item = KeyKind> {
    KeyKind::ALL.iter().copied().filter(|kind| !kind.is_dek())
}

/// Unwraps a key that is not a DEK through the call of its kind.
fn unwrap_mac_key(
    keys: &MasterKeys,
    wrapped: &WrappedKey,
    context: &[u8],
) -> Result<MacKey, CryptoError> {
    match wrapped.kind() {
        KeyKind::ServerLookupKey => keys.unwrap_lookup_key(wrapped, context),
        _ => keys.unwrap_blob_id_key(wrapped, context),
    }
}

fn derived(dek: &Dek, rule: LabelRule, scope: &[u8]) -> [u8; KEY_LEN] {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    dek.derive(rule, scope, &mut bytes).expect("derivation");
    *bytes
}

fn page_key_bytes(dek: &Dek) -> [u8; KEY_LEN] {
    derived(dek, SealLabel::PageEncryption.value(), b"global.db")
}

fn fresh_dek(keys: &MasterKeys, kind: KeyKind) -> Dek {
    let wrapped = keys
        .create_key(kind, generation(1), CONTEXT)
        .expect("key created");
    keys.unwrap_dek(&wrapped, CONTEXT).expect("unwrapped")
}

/// A directory of its own under the system temporary directory, removed on
/// drop.
struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("tabellarius-crypto-{}-{name}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("stale scratch directory removed");
        }
        fs::create_dir_all(&path).expect("scratch directory created");
        Self(path)
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Load

#[test]
fn a_credential_with_two_generations_loads_both_and_the_highest_is_current() {
    let directory = ScratchDirectory::new("two-generations");
    let text = credential(&[(1, &random_kek_hex()), (2, &random_kek_hex())]);
    fs::write(directory.0.join(CREDENTIAL_NAME), text).expect("credential written");

    let keys = MasterKeys::load(Some(&directory.0), &CredentialName::default())
        .unwrap_or_else(|error| panic!("credential refused: {error}"));

    assert_eq!(
        keys.generations().collect::<Vec<_>>(),
        [KekGeneration::new(1), KekGeneration::new(2)]
    );
    assert_eq!(keys.current_generation(), KekGeneration::new(2));
    let wrapped = keys
        .create_key(KeyKind::AccountDek, generation(1), CONTEXT)
        .expect("key created");
    assert_eq!(wrapped.kek_generation(), KekGeneration::new(2));
}

#[test]
fn a_credential_without_a_final_line_feed_loads() {
    let text = credential(&[(1, &random_kek_hex())]);
    let keys = master_keys(text.trim_end_matches('\n'));
    assert_eq!(keys.current_generation(), KekGeneration::new(1));
}

// No credential

#[test]
fn an_unset_credentials_directory_fails_naming_the_credential() {
    let error = load_error(None);
    assert!(matches!(error, CredentialError::DirectoryNotSet { .. }));
    assert!(error.to_string().contains(CREDENTIAL_NAME), "{error}");
}

#[test]
fn a_relative_or_empty_credentials_directory_fails() {
    for directory in ["", "relative/credentials"] {
        let error = load_error(Some(Path::new(directory)));
        assert!(
            matches!(error, CredentialError::DirectoryNotAbsolute { .. }),
            "{error}"
        );
        assert!(error.to_string().contains(CREDENTIAL_NAME), "{error}");
    }
}

#[test]
fn a_missing_directory_or_file_fails_naming_the_credential() {
    let directory = ScratchDirectory::new("missing");
    let missing_directory = directory.0.join("absent");
    for candidate in [directory.0.as_path(), missing_directory.as_path()] {
        let error = load_error(Some(candidate));
        assert!(
            matches!(error, CredentialError::Unreadable { .. }),
            "{error}"
        );
        assert!(error.to_string().contains(CREDENTIAL_NAME), "{error}");
    }
}

#[test]
fn a_credential_that_is_not_a_regular_file_is_not_read() {
    let directory = ScratchDirectory::new("not-a-file");
    let path = directory.0.join(CREDENTIAL_NAME);
    fs::create_dir(&path).expect("directory in place of the file");
    let error = load_error(Some(&directory.0));
    assert!(matches!(error, CredentialError::NotAFile { .. }), "{error}");
    assert!(error.to_string().contains(CREDENTIAL_NAME), "{error}");
    fs::remove_dir(&path).expect("directory removed");

    // Opening a FIFO for reading blocks until a writer comes; the loader
    // must refuse it without opening it.
    let status = Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("mkfifo runs");
    assert!(status.success(), "mkfifo failed");
    let error = load_error(Some(&directory.0));
    assert!(matches!(error, CredentialError::NotAFile { .. }), "{error}");
}

#[test]
fn a_credential_above_the_size_cap_is_not_read() {
    let directory = ScratchDirectory::new("too-large");
    let line = credential(&[(1, &random_kek_hex())]);
    let mut text = line.repeat(MAX_CREDENTIAL_LEN / line.len() + 1);
    text.truncate(MAX_CREDENTIAL_LEN + 1);
    fs::write(directory.0.join(CREDENTIAL_NAME), text).expect("credential written");
    let error = load_error(Some(&directory.0));
    assert!(matches!(error, CredentialError::TooLarge { .. }), "{error}");
    assert!(error.to_string().contains(CREDENTIAL_NAME), "{error}");
}

// Malformed

#[test]
fn malformed_credentials_fail_naming_the_line_without_echoing_keys() {
    let kek = random_kek_hex();
    let other = random_kek_hex();
    let uppercase = format!("A{}", &kek[1..]);
    let zero = "0".repeat(2 * KEY_LEN);
    let cases: Vec<(&str, String, usize, MalformedLine)> = vec![
        ("empty file", String::new(), 1, MalformedLine::NoGeneration),
        (
            "line feed only",
            "\n".into(),
            1,
            MalformedLine::NoGeneration,
        ),
        (
            "short hex",
            format!("1 {}\n", &kek[..63]),
            1,
            MalformedLine::KeyLength,
        ),
        (
            "uppercase hex",
            format!("1 {uppercase}\n"),
            1,
            MalformedLine::KeyNotLowercaseHex,
        ),
        (
            "all-zero key",
            format!("1 {zero}\n"),
            1,
            MalformedLine::ZeroKey,
        ),
        (
            "repeated key",
            format!("1 {kek}\n2 {kek}\n"),
            2,
            MalformedLine::RepeatedKey,
        ),
        (
            "duplicate generation",
            format!("1 {kek}\n1 {other}\n"),
            2,
            MalformedLine::GenerationNotIncreasing,
        ),
        (
            "decreasing generation",
            format!("2 {kek}\n1 {other}\n"),
            2,
            MalformedLine::GenerationNotIncreasing,
        ),
        (
            "double space",
            format!("1  {kek}\n"),
            1,
            MalformedLine::Separator,
        ),
        (
            "trailing field",
            format!("1 {kek} spare\n"),
            1,
            MalformedLine::TrailingField,
        ),
        (
            "trailing characters",
            format!("1 {kek}0\n"),
            1,
            MalformedLine::KeyLength,
        ),
        (
            "trailing garbage line",
            format!("1 {kek}\ngarbage"),
            2,
            MalformedLine::MissingKey,
        ),
        (
            "empty line",
            format!("1 {kek}\n\n"),
            2,
            MalformedLine::EmptyLine,
        ),
        (
            "empty line between",
            format!("1 {kek}\n\n2 {other}\n"),
            2,
            MalformedLine::EmptyLine,
        ),
        (
            "CRLF",
            format!("1 {kek}\r\n"),
            1,
            MalformedLine::CarriageReturn,
        ),
        (
            "tab separator",
            format!("1\t{kek}\n"),
            1,
            MalformedLine::MissingKey,
        ),
        (
            "leading zero",
            format!("01 {kek}\n"),
            1,
            MalformedLine::Generation,
        ),
        (
            "signed generation",
            format!("+1 {kek}\n"),
            1,
            MalformedLine::Generation,
        ),
        (
            "non-digit generation",
            format!("x {kek}\n"),
            1,
            MalformedLine::Generation,
        ),
        (
            "empty generation",
            format!(" {kek}\n"),
            1,
            MalformedLine::Generation,
        ),
        (
            "generation above u32",
            format!("4294967296 {kek}\n"),
            1,
            MalformedLine::Generation,
        ),
        (
            "non-ASCII key",
            format!("1 {}\u{e9}\n", &kek[..62]),
            1,
            MalformedLine::KeyNotLowercaseHex,
        ),
    ];
    for (name, text, expected_line, expected_reason) in cases {
        let error = parse_error(&text);
        let CredentialError::Malformed { line, reason, .. } = error else {
            panic!("{name}: not a malformed-line error: {error}");
        };
        assert_eq!((line, reason), (expected_line, expected_reason), "{name}");
        let message = error.to_string();
        assert!(message.contains(CREDENTIAL_NAME), "{name}: {message}");
        assert!(
            message.contains(&format!("line {expected_line}")),
            "{name}: {message}"
        );
        for secret in [&kek, &other, &uppercase] {
            assert!(
                !message.contains(&secret[..16]),
                "{name}: the message echoes key material"
            );
        }
    }
}

#[test]
fn the_largest_u32_generation_is_accepted() {
    let keys = master_keys(&credential(&[
        (0, &random_kek_hex()),
        (u32::MAX, &random_kek_hex()),
    ]));
    assert_eq!(keys.current_generation(), KekGeneration::new(u32::MAX));
}

// Wrap and unwrap

#[test]
fn every_kind_round_trips_under_its_kek_generation() {
    let keys = master_keys(&credential(&[
        (1, &random_kek_hex()),
        (2, &random_kek_hex()),
    ]));
    for kind in dek_kinds() {
        let wrapped = keys
            .create_key(kind, generation(7), CONTEXT)
            .expect("key created");
        assert_eq!(wrapped.kind(), kind);
        assert_eq!(wrapped.key_generation(), generation(7));
        assert_eq!(wrapped.kek_generation(), KekGeneration::new(2));
        let decoded = WrappedKey::from_bytes(&wrapped.to_bytes()).expect("decoded");
        assert_eq!(decoded, wrapped);

        let first = keys.unwrap_dek(&decoded, CONTEXT).expect("unwrapped");
        let second = keys.unwrap_dek(&wrapped, CONTEXT).expect("unwrapped");
        assert_eq!(first.kind(), kind);
        assert_eq!(first.generation(), generation(7));
        assert_eq!(page_key_bytes(&first), page_key_bytes(&second));

        let unrelated = fresh_dek(&keys, kind);
        assert_ne!(page_key_bytes(&first), page_key_bytes(&unrelated));
    }

    for kind in mac_key_kinds() {
        let wrapped = keys
            .create_key(kind, generation(0), CONTEXT)
            .expect("MAC key created");
        assert_eq!(wrapped.kek_generation(), KekGeneration::new(2));
        let decoded = WrappedKey::from_bytes(&wrapped.to_bytes()).expect("decoded");
        let first = unwrap_mac_key(&keys, &decoded, CONTEXT).expect("unwrapped");
        let second = unwrap_mac_key(&keys, &wrapped, CONTEXT).expect("unwrapped");
        assert_eq!(first.sign(b"message"), second.sign(b"message"), "{kind}");
        let unrelated = keys
            .create_key(kind, generation(0), CONTEXT)
            .expect("MAC key created");
        let unrelated = unwrap_mac_key(&keys, &unrelated, CONTEXT).expect("unwrapped");
        assert_ne!(first.sign(b"message"), unrelated.sign(b"message"), "{kind}");
    }
}

#[test]
fn a_key_that_never_rotates_with_a_generation_is_refused() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    for kind in mac_key_kinds() {
        assert!(
            matches!(
                keys.create_key(kind, generation(1), CONTEXT),
                Err(CryptoError::NeverRotatedKeyGeneration { kind: found, generation: refused })
                    if found == kind && refused == generation(1)
            ),
            "{kind}"
        );
        let mut bytes = keys
            .create_key(kind, generation(0), CONTEXT)
            .expect("key created")
            .to_bytes();
        bytes[HEADER_LEN - 1] = 1;
        let stored = WrappedKey::from_bytes(&bytes).expect("decoded");
        assert!(
            matches!(
                unwrap_mac_key(&keys, &stored, CONTEXT),
                Err(CryptoError::NeverRotatedKeyGeneration { kind: found, generation: refused })
                    if found == kind && refused == generation(1)
            ),
            "{kind}: a stored generation other than 0"
        );
    }
}

#[test]
fn a_key_of_the_wrong_kind_is_refused() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    for kind in KeyKind::ALL.iter().copied() {
        let wrapped = keys
            .create_key(kind, first_generation(kind), CONTEXT)
            .expect("key created");
        if !kind.is_dek() {
            assert!(
                matches!(keys.unwrap_dek(&wrapped, CONTEXT), Err(CryptoError::NotADek(found)) if found == kind),
                "{kind}"
            );
        }
        if kind != KeyKind::BlobIdKey {
            assert!(
                matches!(keys.unwrap_blob_id_key(&wrapped, CONTEXT), Err(CryptoError::NotABlobIdKey(found)) if found == kind),
                "{kind}"
            );
        }
        if kind != KeyKind::ServerLookupKey {
            assert!(
                matches!(keys.unwrap_lookup_key(&wrapped, CONTEXT), Err(CryptoError::NotALookupKey(found)) if found == kind),
                "{kind}"
            );
        }
    }
}

#[test]
fn a_generation_wider_than_24_bits_is_refused() {
    assert_eq!(
        KeyGeneration::new(KeyGeneration::MAX)
            .map(KeyGeneration::get)
            .ok(),
        Some(KeyGeneration::MAX)
    );
    assert!(matches!(
        KeyGeneration::new(KeyGeneration::MAX + 1),
        Err(CryptoError::GenerationTooLarge(_))
    ));
}

#[test]
fn a_wrapped_key_of_the_wrong_length_is_refused() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let bytes = keys
        .create_key(KeyKind::ServerDek, generation(1), CONTEXT)
        .expect("key created")
        .to_bytes();
    for length in [0, WRAPPED_KEY_LEN - 1, WRAPPED_KEY_LEN + 1] {
        let mut candidate = bytes.to_vec();
        candidate.resize(length, 0);
        assert!(matches!(
            WrappedKey::from_bytes(&candidate),
            Err(CryptoError::WrappedKeyLength(found)) if found == length
        ));
    }
}

#[test]
fn an_unknown_version_algorithm_or_kind_is_refused_by_type() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let bytes = keys
        .create_key(KeyKind::ServerDek, generation(1), CONTEXT)
        .expect("key created")
        .to_bytes();

    let mut version = bytes;
    version[0] = 2;
    assert!(matches!(
        WrappedKey::from_bytes(&version),
        Err(CryptoError::UnknownVersion(2))
    ));

    let mut algorithm = bytes;
    algorithm[1] = 2;
    assert!(matches!(
        WrappedKey::from_bytes(&algorithm),
        Err(CryptoError::UnknownAlgorithm(2))
    ));

    let unknown_codes =
        (0..=u8::MAX).filter(|&code| KeyKind::ALL.iter().all(|kind| kind.code() != code));
    for code in unknown_codes {
        let mut kind = bytes;
        kind[2] = code;
        assert!(
            matches!(WrappedKey::from_bytes(&kind), Err(CryptoError::UnknownKind(found)) if found == code),
            "kind code {code} was accepted"
        );
    }
}

// Wrong KEK, wrong context, bit flips

#[test]
fn a_key_wrapped_under_another_kek_or_context_does_not_open() {
    let first_kek = random_kek_hex();
    let keys = master_keys(&credential(&[(1, &first_kek), (2, &random_kek_hex())]));
    let wrapped = keys
        .create_key(KeyKind::AccountDek, generation(1), CONTEXT)
        .expect("key created");
    assert_eq!(wrapped.kek_generation(), KekGeneration::new(2));

    let under_generation_one = WrappedKey::from_parts(
        wrapped.kind(),
        KekGeneration::new(1),
        wrapped.key_generation(),
        wrapped.nonce(),
        wrapped.sealed(),
    );
    assert!(matches!(
        keys.unwrap_dek(&under_generation_one, CONTEXT),
        Err(CryptoError::Authentication)
    ));

    let other_second_kek = master_keys(&credential(&[(1, &first_kek), (2, &random_kek_hex())]));
    assert!(matches!(
        other_second_kek.unwrap_dek(&wrapped, CONTEXT),
        Err(CryptoError::Authentication)
    ));

    let only_generation_one = master_keys(&credential(&[(1, &first_kek)]));
    assert!(matches!(
        only_generation_one.unwrap_dek(&wrapped, CONTEXT),
        Err(CryptoError::UnknownKekGeneration(missing)) if missing == KekGeneration::new(2)
    ));

    for context in [
        &b""[..],
        b"server.keys header and entry 1",
        b"server.keys header and entry 0 ",
    ] {
        assert!(matches!(
            keys.unwrap_dek(&wrapped, context),
            Err(CryptoError::Authentication)
        ));
    }
}

#[test]
fn every_flipped_bit_of_a_wrapped_key_fails() {
    let keys = master_keys(&credential(&[
        (1, &random_kek_hex()),
        (2, &random_kek_hex()),
    ]));
    for kind in KeyKind::ALL.iter().copied() {
        let bytes = keys
            .create_key(kind, first_generation(kind), CONTEXT)
            .expect("key created")
            .to_bytes();
        for bit in 0..bytes.len() * 8 {
            let mut damaged = bytes;
            damaged[bit / 8] ^= 1 << (bit % 8);
            let opened = WrappedKey::from_bytes(&damaged).and_then(|wrapped| {
                if wrapped.kind().is_dek() {
                    keys.unwrap_dek(&wrapped, CONTEXT).map(drop)
                } else {
                    unwrap_mac_key(&keys, &wrapped, CONTEXT).map(drop)
                }
            });
            assert!(opened.is_err(), "{kind}: flipping bit {bit} still opens");
        }
    }
}

// Rotation

#[test]
fn a_rewrap_to_the_new_kek_keeps_every_working_key() {
    let first_kek = random_kek_hex();
    let before_rotation = master_keys(&credential(&[(1, &first_kek)]));
    let during_rotation = master_keys(&credential(&[(1, &first_kek), (2, &random_kek_hex())]));
    let new_context = b"server.keys header and entry 1";

    let wrapped = before_rotation
        .create_key(KeyKind::AccountDek, generation(5), CONTEXT)
        .expect("key created");
    let dek = before_rotation
        .unwrap_dek(&wrapped, CONTEXT)
        .expect("unwrapped");
    let page_key = dek
        .seal_key(SealLabel::PageEncryption, b"account.db")
        .expect("derived");
    let mut page = b"a page sealed before the rotation".to_vec();
    let nonce = page_key.seal(b"page 1", &mut page).expect("sealed");
    let mask_tag = dek
        .mac_key(MacLabel::WalFrameMask, b"account.db")
        .expect("derived")
        .sign(b"frame");

    let rewrapped = during_rotation
        .rewrap(&wrapped, CONTEXT, new_context)
        .expect("rewrapped");
    assert_eq!(rewrapped.kek_generation(), KekGeneration::new(2));
    assert_eq!(rewrapped.kind(), wrapped.kind());
    assert_eq!(rewrapped.key_generation(), wrapped.key_generation());
    assert!(matches!(
        during_rotation.unwrap_dek(&rewrapped, CONTEXT),
        Err(CryptoError::Authentication)
    ));

    let rotated = during_rotation
        .unwrap_dek(&rewrapped, new_context)
        .expect("unwrapped");
    assert_eq!(rotated.generation(), generation(5));
    assert_eq!(page_key_bytes(&rotated), page_key_bytes(&dek));
    let rotated_page_key = rotated
        .seal_key(SealLabel::PageEncryption, b"account.db")
        .expect("derived");
    let opened = rotated_page_key
        .open(&nonce, b"page 1", &mut page)
        .expect("opened");
    assert_eq!(opened, b"a page sealed before the rotation");
    rotated
        .mac_key(MacLabel::WalFrameMask, b"account.db")
        .expect("derived")
        .verify(b"frame", &mask_tag)
        .expect("same WAL frame mask");
}

#[test]
fn a_rewrap_only_ever_moves_to_the_current_generation() {
    let first_kek = random_kek_hex();
    let second_kek = random_kek_hex();
    let both = master_keys(&credential(&[(1, &first_kek), (2, &second_kek)]));
    let wrapped = both
        .create_key(KeyKind::ServerDek, generation(1), CONTEXT)
        .expect("key created");
    assert_eq!(wrapped.kek_generation(), KekGeneration::new(2));
    let again = both.rewrap(&wrapped, CONTEXT, CONTEXT).expect("rewrapped");
    assert_eq!(again.kek_generation(), KekGeneration::new(2));

    let only_older = master_keys(&credential(&[(1, &first_kek)]));
    assert!(matches!(
        only_older.rewrap(&wrapped, CONTEXT, CONTEXT),
        Err(CryptoError::UnknownKekGeneration(missing)) if missing == KekGeneration::new(2)
    ));
}

#[test]
fn a_rewrapped_blob_id_key_computes_the_same_blob_ids() {
    let first_kek = random_kek_hex();
    let keys = master_keys(&credential(&[(1, &first_kek), (2, &random_kek_hex())]));
    let before_rotation = master_keys(&credential(&[(1, &first_kek)]));
    let wrapped = before_rotation
        .create_key(KeyKind::BlobIdKey, generation(0), CONTEXT)
        .expect("key created");
    let rewrapped = keys.rewrap(&wrapped, CONTEXT, CONTEXT).expect("rewrapped");
    assert_eq!(rewrapped.kek_generation(), KekGeneration::new(2));
    let before = keys
        .unwrap_blob_id_key(&wrapped, CONTEXT)
        .expect("unwrapped");
    let after = keys
        .unwrap_blob_id_key(&rewrapped, CONTEXT)
        .expect("unwrapped");
    assert_eq!(before.sign(b"message"), after.sign(b"message"));
}

// Labels

fn label_rules() -> Vec<(String, LabelRule)> {
    let seal = SealLabel::ALL
        .iter()
        .map(|label| (format!("{label:?}"), label.value()));
    let mac = MacLabel::ALL
        .iter()
        .map(|label| (format!("{label:?}"), label.value()));
    seal.chain(mac).collect()
}

#[test]
fn every_label_derives_a_deterministic_and_distinct_key() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let wrapped = keys
        .create_key(KeyKind::ServerDek, generation(1), CONTEXT)
        .expect("key created");
    let dek = keys.unwrap_dek(&wrapped, CONTEXT).expect("unwrapped");
    let again = keys.unwrap_dek(&wrapped, CONTEXT).expect("unwrapped");

    let mut seen = BTreeSet::new();
    for (name, rule) in label_rules() {
        assert!(
            !rule.info.is_empty() && !rule.info.contains('\0'),
            "{name}: info must be non-empty and NUL-free"
        );
        for scope in [&b"global.db"[..], b"queue.db"] {
            let key = derived(&dek, rule, scope);
            assert_eq!(
                key,
                derived(&again, rule, scope),
                "{name}: not deterministic"
            );
            assert!(seen.insert(key), "{name}: two labels or scopes share a key");
        }
    }
}

#[test]
fn each_label_is_derived_only_from_its_kinds_and_with_its_scope() {
    const EVERY_DEK: &[KeyKind] = &[KeyKind::ServerDek, KeyKind::AccountDek, KeyKind::ShadowDek];
    const SERVER_DEK: &[KeyKind] = &[KeyKind::ServerDek];
    let seal_table: [(SealLabel, &[KeyKind], bool); SealLabel::ALL.len()] = [
        (SealLabel::PageEncryption, EVERY_DEK, true),
        (SealLabel::BlobSealing, EVERY_DEK, true),
    ];
    let mac_table: [(MacLabel, &[KeyKind], bool); MacLabel::ALL.len()] = [
        (MacLabel::WalFrameMask, EVERY_DEK, true),
        (MacLabel::AuditMac, SERVER_DEK, false),
        (MacLabel::ServerTokenKey, SERVER_DEK, false),
        (MacLabel::ServerUrlKey, SERVER_DEK, false),
        (MacLabel::DailyLogPseudonym, SERVER_DEK, true),
        (MacLabel::AuditPseudonym, SERVER_DEK, false),
        (MacLabel::ActivationLink, SERVER_DEK, true),
        (MacLabel::AppPassword, SERVER_DEK, true),
        (MacLabel::SendingCredential, SERVER_DEK, true),
        (MacLabel::Greylist, SERVER_DEK, false),
        (MacLabel::BounceToken, SERVER_DEK, true),
    ];
    assert_eq!(
        seal_table.iter().map(|row| row.0).collect::<Vec<_>>(),
        SealLabel::ALL,
        "the table must name every seal label"
    );
    assert_eq!(
        mac_table.iter().map(|row| row.0).collect::<Vec<_>>(),
        MacLabel::ALL,
        "the table must name every MAC label"
    );

    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    for kind in dek_kinds() {
        let dek = fresh_dek(&keys, kind);
        for (label, kinds, scope_required) in seal_table {
            let result = dek.seal_key(label, b"scope").map(drop);
            check_label_rule(&format!("{label:?}"), kind, kinds, result);
            if kinds.contains(&kind) {
                let unscoped = dek.seal_key(label, b"").map(drop);
                check_scope_rule(&format!("{label:?}"), scope_required, unscoped);
            }
        }
        for (label, kinds, scope_required) in mac_table {
            let result = dek.mac_key(label, b"scope").map(drop);
            check_label_rule(&format!("{label:?}"), kind, kinds, result);
            if kinds.contains(&kind) {
                let unscoped = dek.mac_key(label, b"").map(drop);
                check_scope_rule(&format!("{label:?}"), scope_required, unscoped);
            }
        }
    }
}

fn check_label_rule(
    label: &str,
    kind: KeyKind,
    kinds: &[KeyKind],
    result: Result<(), CryptoError>,
) {
    if kinds.contains(&kind) {
        assert!(result.is_ok(), "{label} refused from a {kind}: {result:?}");
    } else {
        assert!(
            matches!(result, Err(CryptoError::LabelNotForKind { kind: refused, .. }) if refused == kind),
            "{label} derived from a {kind}: {result:?}"
        );
    }
}

fn check_scope_rule(label: &str, scope_required: bool, unscoped: Result<(), CryptoError>) {
    if scope_required {
        assert!(
            matches!(unscoped, Err(CryptoError::ScopeRequired { .. })),
            "{label} derived without a scope: {unscoped:?}"
        );
    } else {
        assert!(
            unscoped.is_ok(),
            "{label} refused an empty scope: {unscoped:?}"
        );
    }
}

#[test]
fn working_keys_are_separate_in_use() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let dek = fresh_dek(&keys, KeyKind::ServerDek);

    for &label in SealLabel::ALL {
        let key = dek.seal_key(label, b"global.db").expect("derived");
        assert_eq!(key.algorithm(), label.algorithm());
        let mut value = b"sealed value".to_vec();
        let nonce = key.seal(b"associated", &mut value).expect("sealed");
        for &other in SealLabel::ALL.iter().filter(|&&other| other != label) {
            let other_key = dek.seal_key(other, b"global.db").expect("derived");
            let mut copy = value.clone();
            assert!(other_key.open(&nonce, b"associated", &mut copy).is_err());
        }
        let other_scope = dek.seal_key(label, b"queue.db").expect("derived");
        assert!(
            other_scope
                .open(&nonce, b"associated", &mut value.clone())
                .is_err()
        );
        assert!(key.open(&nonce, b"other", &mut value.clone()).is_err());
        let opened = key.open(&nonce, b"associated", &mut value).expect("opened");
        assert_eq!(opened, b"sealed value");
    }

    for &label in MacLabel::ALL {
        let tag = dek.mac_key(label, b"scope").expect("derived").sign(b"data");
        for &other in MacLabel::ALL.iter().filter(|&&other| other != label) {
            let other_key = dek.mac_key(other, b"scope").expect("derived");
            assert!(other_key.verify(b"data", &tag).is_err());
        }
        let key = dek.mac_key(label, b"scope").expect("derived");
        key.verify(b"data", &tag).expect("verified");
        assert!(key.verify(b"datA", &tag).is_err());
    }
}

#[test]
fn a_sealed_value_shorter_than_its_tag_is_refused_by_type() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let dek = fresh_dek(&keys, KeyKind::AccountDek);
    let key = dek
        .seal_key(SealLabel::BlobSealing, b"blob")
        .expect("derived");
    let nonce = [0u8; crate::NONCE_LEN];
    for length in [0, crate::TAG_LEN - 1] {
        let mut value = vec![0u8; length];
        assert!(matches!(
            key.open(&nonce, b"", &mut value),
            Err(CryptoError::SealedTooShort(found)) if found == length
        ));
    }
    let mut tag_only = vec![0u8; crate::TAG_LEN];
    assert!(matches!(
        key.open(&nonce, b"", &mut tag_only),
        Err(CryptoError::Authentication)
    ));
}

// Known answers for the persisted formats

const KAT_SCOPE: &[u8] = b"kat scope";
const KAT_AAD: &[u8] = b"tabellarius known answer";
const KAT_PLAINTEXT: &[u8] = b"known answer plaintext";

/// The DEK of the HKDF known answers and of the wrapped-key fixture.
pub(crate) fn kat_dek_bytes() -> [u8; KEY_LEN] {
    counting_from(0x20)
}

fn expected_working_key(rule: LabelRule) -> &'static str {
    match rule.info {
        "tabellarius page v1" => "b2aa1fc5cc40f46e33d1d560d18e5799d9a28356a68204a4ade7c3ad6fddc898",
        "tabellarius blob sealing v1" => {
            "4f1a2e275b79398c85f4be1c1ade7321912a620cfb8b63c6c42ed96b19cdc9c9"
        }
        "tabellarius wal frame mask v1" => {
            "a96c96eba4131e26a81cc771787069a3e9676b32ebe2338556d4afa61e87b26e"
        }
        "tabellarius audit mac v1" => {
            "f67f585ac063d10cf9176a7d6999835cbb45e0dde1bdc0199efdaa4598ca86c3"
        }
        "tabellarius server token v1" => {
            "24f7945a374026e0808a1b5b0192928090284ea33785375312d5bc5a97c5bb5b"
        }
        "tabellarius server url v1" => {
            "be806edbc63e20e1f6149025b15075a453259d32a09490b79d653879dd65ce9c"
        }
        "tabellarius daily log pseudonym v1" => {
            "079bd746c2cd916c71ca04b7cdefb8d8b80023db3c64fd5da88e854a8e27723a"
        }
        "tabellarius audit pseudonym v1" => {
            "73a897994c534c8b6a6c3782dbad2f29cb2661a9ab1096214f3123890fe14243"
        }
        "tabellarius activation link v1" => {
            "f2d687e460d8615c33cb27b40b89d1cce247655f4de5d85748eb1810d23a401e"
        }
        "tabellarius app password v1" => {
            "335730edcf95c0b9996612c7672dafd144f34aaab4174dc7113714a8fb020257"
        }
        "tabellarius sending credential v1" => {
            "149d841a2f5f03134c7467dfc0bd3ec034f1a44d1d70a80e81089119624ec682"
        }
        "tabellarius greylist v1" => {
            "e479cecdb7a83d9cd3c78b85c8141ced753a0a25ce878704c1703c84ec105f10"
        }
        "tabellarius bounce token v1" => {
            "a081339b991317ab1dbc3783adb62fd68ba58a476e172ddefd82630ed2090e2f"
        }
        other => panic!("no known answer for the label `{other}`"),
    }
}

fn kat_dek() -> Dek {
    Dek::new(
        KeyKind::ServerDek,
        generation(1),
        Box::new(Zeroizing::new(kat_dek_bytes())),
    )
}

#[test]
fn every_label_derives_its_known_answer() {
    let dek = kat_dek();
    for (name, rule) in label_rules() {
        assert_eq!(
            hex(&derived(&dek, rule, KAT_SCOPE)),
            expected_working_key(rule),
            "{name}"
        );
    }
}

fn bounce_key(dek: &Dek, version: u16) -> MacKey {
    dek.mac_key(MacLabel::BounceToken, &version.to_be_bytes())
        .expect("derived")
}

fn bounce_token(key: &MacKey, version: u16) -> BounceToken {
    let delivery = DeliveryId::from_allocated(NonZeroU64::new(42).expect("not zero"));
    BounceToken::signed(version, delivery, |signed| key.sign_short(signed))
}

fn verified(token: &BounceToken, key: &MacKey) -> Option<u64> {
    let delivery = token.verified(|signed, mac| key.verify_short(signed, mac).is_ok());
    delivery.map(|delivery| delivery.allocated().get())
}

/// Tokens are out in the mail for as long as a bounce may take.
#[test]
fn the_token_of_a_return_path_keeps_its_known_answer() {
    let key = bounce_key(&kat_dek(), 1);
    let text = "b+aeaacaaaaaaaaaaafjn676wni2llyuhtzksvovqu5vzq";
    assert_eq!(bounce_token(&key, 1).to_string(), text);
    for form in [text.to_owned(), text.to_uppercase(), format!("\"{text}\"")] {
        let token = BounceToken::read(&form).expect("a token");
        assert_eq!(verified(&token, &key), Some(42), "{form}");
    }
}

#[test]
fn a_token_with_one_bit_altered_is_refused() {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let key = bounce_key(&kat_dek(), 1);
    let text = bounce_token(&key, 1).to_string().into_bytes();
    let start = text.len() - (8 * (BounceToken::SIGNED_BYTES + BounceToken::MAC_BYTES)).div_ceil(5);
    let mut with_the_structure = 0;
    for at in start..text.len() {
        for bit in 0..5 {
            let mut altered = text.clone();
            let value = ALPHABET.iter().position(|letter| *letter == text[at]);
            altered[at] = ALPHABET[value.expect("of the alphabet") ^ (1 << bit)];
            let altered = String::from_utf8(altered).expect("ASCII");
            if let Some(token) = BounceToken::read(&altered) {
                with_the_structure += 1;
                let key = bounce_key(&kat_dek(), token.key_version());
                assert_eq!(verified(&token, &key), None, "{altered}");
            }
        }
    }
    // All but those of the format and of the padding.
    let bits = 8 * (BounceToken::SIGNED_BYTES + BounceToken::MAC_BYTES);
    assert_eq!(with_the_structure, bits - 8);
}

#[test]
fn a_token_of_one_version_of_the_key_is_refused_under_another() {
    let dek = kat_dek();
    let token = bounce_token(&bounce_key(&dek, 1), 1);
    assert_eq!(verified(&token, &bounce_key(&dek, 1)), Some(42));
    assert_eq!(verified(&token, &bounce_key(&dek, 2)), None);
    // The version is signed too: naming the other one does not help.
    let renamed = bounce_token(&bounce_key(&dek, 1), 2);
    assert_eq!(verified(&renamed, &bounce_key(&dek, 2)), None);
}

#[test]
fn a_short_tag_is_the_start_of_the_whole_one() {
    let key = MacKey::new(&counting_from(0x40));
    let short = key.sign_short(KAT_PLAINTEXT);
    assert_eq!(short, key.sign(KAT_PLAINTEXT)[..crate::SHORT_MAC_TAG_LEN]);
    key.verify_short(KAT_PLAINTEXT, &short).expect("its tag");
    assert!(key.verify_short(b"another", &short).is_err());
    assert!(key.verify(KAT_PLAINTEXT, &short).is_err());
}

#[test]
fn each_seal_label_keeps_its_algorithm() {
    let table = [
        (SealLabel::PageEncryption, SealAlgorithm::Aes256GcmSiv),
        (SealLabel::BlobSealing, SealAlgorithm::Aes256Gcm),
    ];
    assert_eq!(
        table.iter().map(|row| row.0).collect::<Vec<_>>(),
        SealLabel::ALL
    );
    for (label, algorithm) in table {
        assert_eq!(label.algorithm(), algorithm, "{label:?}");
    }
}

#[test]
fn each_algorithm_seals_its_known_answer() {
    let key = counting_from(0x40);
    let nonce: [u8; crate::NONCE_LEN] = std::array::from_fn(|index| 0x60 + index as u8);
    let answers = [
        (
            SealAlgorithm::Aes256GcmSiv,
            "6698f0e523ecb5a096cb00c2b4c85986cec63302881afa956f0093fae02b7b0cf38c99bcc16a",
        ),
        (
            SealAlgorithm::Aes256Gcm,
            "c746667269b4f1c87af61c4425f6306a66429a746f4a9fbb645413cbce6389545359fadc17bc",
        ),
    ];
    for (algorithm, expected) in answers {
        let seal_key = SealKey::new(algorithm, &key).expect("key");
        let mut value = KAT_PLAINTEXT.to_vec();
        seal_key
            .seal_with_nonce(&nonce, KAT_AAD, &mut value)
            .expect("sealed");
        assert_eq!(hex(&value), expected, "{algorithm:?}");
        let opened = seal_key.open(&nonce, KAT_AAD, &mut value).expect("opened");
        assert_eq!(opened, KAT_PLAINTEXT);
    }
    assert_eq!(
        hex(&MacKey::new(&key).sign(KAT_PLAINTEXT)),
        "6d80018605363c9d0667c239a64c938321acc14e4c57c51a9081419fd94b9306"
    );
}

#[test]
fn the_wrapped_key_header_and_kind_codes_are_fixed() {
    assert_eq!(
        WrappedKey::header(
            KeyKind::AccountDek,
            KekGeneration::new(0x0102_0304),
            generation(0x0a_0b0c)
        ),
        [1, 1, 4, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c]
    );
    let codes = [
        (KeyKind::ServerDek, 1u8),
        (KeyKind::ServerLookupKey, 2),
        (KeyKind::AccountDek, 4),
        (KeyKind::ShadowDek, 5),
        (KeyKind::BlobIdKey, 6),
    ];
    assert_eq!(
        codes.iter().map(|row| row.0).collect::<Vec<_>>(),
        KeyKind::ALL
    );
    for (kind, code) in codes {
        assert_eq!(kind.value(), code, "{kind}");
    }
}

#[test]
fn the_checked_in_wrapped_key_keeps_unwrapping() {
    let kek = hex(&counting_from(0x00));
    let keys = master_keys(&credential(&[(7, &kek)]));
    let fixture = include_str!("../tests/fixtures/wrapped-account-dek-v1.hex").trim();
    let wrapped = WrappedKey::from_bytes(&unhex(fixture)).expect("decoded");
    assert_eq!(wrapped.kind(), KeyKind::AccountDek);
    assert_eq!(wrapped.kek_generation(), KekGeneration::new(7));
    assert_eq!(wrapped.key_generation(), generation(3));

    let dek = keys
        .unwrap_dek(&wrapped, b"wrapped key fixture v1")
        .expect("the fixture unwraps");
    let page = SealLabel::PageEncryption.value();
    assert_eq!(
        hex(&derived(&dek, page, KAT_SCOPE)),
        expected_working_key(page)
    );
}

#[test]
fn the_checked_in_wrapped_lookup_key_keeps_unwrapping() {
    let kek = hex(&counting_from(0x00));
    let keys = master_keys(&credential(&[(7, &kek)]));
    let fixture = include_str!("../tests/fixtures/wrapped-lookup-key-v1.hex").trim();
    let wrapped = WrappedKey::from_bytes(&unhex(fixture)).expect("decoded");
    assert_eq!(wrapped.kind(), KeyKind::ServerLookupKey);
    assert_eq!(wrapped.kek_generation(), KekGeneration::new(7));
    assert_eq!(wrapped.key_generation(), generation(0));

    let lookup_key = keys
        .unwrap_lookup_key(&wrapped, b"wrapped lookup key fixture v1")
        .expect("the fixture unwraps");
    assert_eq!(
        hex(&lookup_key.sign(KAT_PLAINTEXT)),
        "24072c1c07214e85a52f6e8f53fcfbdd053b61d11d11163587c6f4c3964908c5"
    );
}

#[test]
fn the_wrapped_key_debug_output_shows_no_key_bytes() {
    let keys = master_keys(&credential(&[(1, &random_kek_hex())]));
    let wrapped = keys
        .create_key(KeyKind::AccountDek, generation(9), CONTEXT)
        .expect("key created");
    assert_eq!(
        format!("{wrapped:?}"),
        "WrappedKey { kind: AccountDek, kek_generation: KekGeneration(1), key_generation: KeyGeneration(9), .. }"
    );
    assert_eq!(
        HEADER_LEN + crate::NONCE_LEN + KEY_LEN + crate::TAG_LEN,
        WRAPPED_KEY_LEN
    );
}

#[test]
fn copies_of_one_key_compare_equal_and_other_keys_do_not() {
    let both = master_keys(&credential(&[
        (1, &random_kek_hex()),
        (2, &random_kek_hex()),
    ]));
    let other_context: &[u8] = b"server.keys header and entry 2";
    for kind in KeyKind::ALL.iter().copied() {
        let generation = first_generation(kind);
        let key = both
            .create_key(kind, generation, CONTEXT)
            .expect("key created");
        let copy = both
            .rewrap(&key, CONTEXT, other_context)
            .expect("copy re-wrapped");
        assert!(
            both.wrap_the_same_key(&key, CONTEXT, &copy, other_context)
                .expect("compared"),
            "{kind}: a copy differs from its key"
        );
        let another = both
            .create_key(kind, generation, other_context)
            .expect("key created");
        assert!(
            !both
                .wrap_the_same_key(&key, CONTEXT, &another, other_context)
                .expect("compared"),
            "{kind}: two random keys compare equal"
        );
        assert!(matches!(
            both.wrap_the_same_key(&key, CONTEXT, &copy, CONTEXT),
            Err(CryptoError::Authentication)
        ));
    }
}

#[test]
fn a_credential_is_loaded_under_the_name_given() {
    let directory = ScratchDirectory::new("named-credential");
    let name = CredentialName::new("another-master-key").expect("a file name");
    let text = format!("7 {}\n", "5a".repeat(32));
    fs::write(directory.0.join(name.as_str()), text).expect("credential written");
    let keys = MasterKeys::load(Some(&directory.0), &name).expect("the named credential loads");
    assert_eq!(keys.current_generation(), KekGeneration::new(7));

    let error = load_error(Some(&directory.0));
    assert!(
        matches!(&error, CredentialError::Unreadable { name, .. } if name.as_str() == CREDENTIAL_NAME),
        "{error}"
    );
}

#[test]
fn a_credential_name_is_a_single_path_component() {
    let longest = "k".repeat(MAX_CREDENTIAL_NAME_LEN);
    for accepted in [CREDENTIAL_NAME, "a", "...", "key.v2", &longest] {
        let name = CredentialName::new(accepted).expect("a file name");
        assert_eq!(name.to_string(), accepted);
    }
    let too_long = "k".repeat(MAX_CREDENTIAL_NAME_LEN + 1);
    for refused in [
        "", ".", "..", "/", "/etc/key", "../key", "key/", "a:b", "a\0b", "a\nb", "cl\u{e9}",
        &too_long,
    ] {
        assert!(CredentialName::new(refused).is_err(), "{refused:?}");
    }
}

#[test]
fn an_ephemeral_key_is_like_no_other() {
    let keys = [(); 2].map(|()| crate::MacKey::ephemeral().expect("drawn"));
    let [first, second] = keys.each_ref().map(|key| key.sign(b"data"));
    assert_ne!(first, second);
    keys[0].verify(b"data", &first).expect("its own tag");
    let zero = crate::MacKey::new(&[0; 32]);
    assert_ne!(zero.sign(b"data"), first, "it was drawn");
}
