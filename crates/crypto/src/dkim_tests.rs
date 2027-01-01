//! The known answers come from `crates/crypto/tests/kat/dkim_kat.py`, and the
//! private keys of `crates/crypto/tests/fixtures/dkim-keys.txt` from OpenSSL.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::limits::{
    DKIM_KEY_FILE_MAX_BYTES, DKIM_RECORD_TEXT_MAX_BYTES, DKIM_RSA_BITS_MAX, DKIM_RSA_BITS_MIN,
};
use zeroize::Zeroizing;

use crate::error::IntegrityError;
use crate::kdf::KEY_LEN;
use crate::working::Dek;
use crate::wrapped::{KeyGeneration, KeyKind};
use crate::{
    BlobError, BlobHeader, CryptoError, DkimKey, DkimKeyRefused, DkimPublicKey, Keyring,
    SigningKey, SigningKeyType, open_item, seal_item,
};

const KEYS: &str = include_str!("../tests/fixtures/dkim-keys.txt");

/// The digest of the header of the message of RFC 8463, appendix A.3.
const DIGEST: [u8; 32] = [
    0x48, 0xce, 0x9a, 0x2c, 0x71, 0x0e, 0xce, 0x17, 0x10, 0xff, 0x15, 0x69, 0x96, 0xb8, 0x36, 0xa7,
    0xf4, 0x54, 0x70, 0xe4, 0x3e, 0xfe, 0x56, 0x43, 0x07, 0x4d, 0x6e, 0x16, 0x90, 0xed, 0x62, 0xe7,
];

/// The public key of that appendix, and its signature.
const ED25519_PUBLIC: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const ED25519_SIGNATURE: &str =
    "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==";

const RSA_PUBLIC: &str = "\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvF9r7saHbAuTddtUON9d/dGAZeQ55MdIemGtmIw3nE2a/mBMDSjD\
5e9jYgoavPc6iX1donI2bVMkyh3/LgzoTCONiMl0AcdWzEN7HcsyfwY88yEUvVF3H9f2XGgIRsXVyuN8QCJLdxEdY+pslhrS\
ywS8usJJSeWnLVis3b5QWAjtAJnFt04S8m55BQJgK+flzZfpCmVlBVeGQMZ1TUab3k7LbqCojh40bvD8kDfPIe1A98HFQO4L\
a1Of8MloYh+ovpSP0zRAu1sB2BsVObVxY47bPeAAnjKpYbInIPOKc3fISi6qifig7GGBjPCvmMCJWyebhX13r51F9u3bhTqV\
pQIDAQAB";
const RSA_SIGNATURE: &str = "\
cjQBK42nZCCbvcKGtINcSUw3s5frwMEcc/pdYIvPXWsMOBlPgGwTbqJASMVJF23iVqA5grlMeBVTPTQHm8oA7dNfYxDa/hxq\
RPNQvmTjZxcDXF0YW9pE8n6AEnz/4tnKhz1BoYz2VgRpAs25REGRqzy7Rl2GYgfiNxDTUh1r+pwuSBc0WonuU0t8BJrQxlq1\
2TZVG509s1pH9H4VnP0ZDJT/3r8fpORV7ky9mCyYfJRURBS8cn6Ckw3DNMJ2ZlYGd5d2KF0qC5/Wu6YroytX6+Cl/dkobIyL\
D0B/tDz+76kN52Qdb86AMELDZ2fR/SdxXAOdcT1HgWX4wEumR4eRJQ==";

fn file(name: &str) -> &'static str {
    let (_, after) = KEYS
        .split_once(&format!("== {name}\n"))
        .unwrap_or_else(|| panic!("no key {name}"));
    after.split("== ").next().unwrap_or_default()
}

fn read(name: &str) -> Result<DkimKey, DkimKeyRefused> {
    DkimKey::from_pem(file(name).as_bytes())
}

#[test]
fn the_longest_record_is_within_its_bound() {
    let key = read("rsa-4096-pkcs1").expect("a key");
    assert_eq!(key.bits(), DKIM_RSA_BITS_MAX);
    let text = key.public_key().record_text();
    assert!(text.len() <= DKIM_RECORD_TEXT_MAX_BYTES, "{}", text.len());
}

fn refused(file: &[u8]) -> DkimKeyRefused {
    DkimKey::from_pem(file).err().expect("refused")
}

fn dek(generation: u32) -> Dek {
    Dek::new(
        KeyKind::ServerDek,
        KeyGeneration::new(generation).expect("small"),
        Box::new(Zeroizing::new([generation as u8; KEY_LEN])),
    )
}

fn keyring() -> Keyring {
    let mut keyring = Keyring::new(KeyKind::ServerDek).expect("a DEK kind");
    keyring.insert(dek(1)).expect("inserted");
    keyring
}

fn made() -> [DkimKey; DkimKeyType::ALL.len()] {
    DkimKeyType::ALL.map(|key_type| DkimKey::generate(key_type).expect("generated"))
}

/// Whether `signature` is one of `signed` under `public_key`, as a receiver
/// that knows nothing of this crate finds.
fn verifies(public_key: &DkimPublicKey, signed: &[u8], signature: &[u8]) -> bool {
    let key = public_key.as_bytes();
    match public_key.key_type() {
        DkimKeyType::Ed25519 => UnparsedPublicKey::new(&ED25519, key)
            .verify(digest(&SHA256, signed).as_ref(), signature),
        DkimKeyType::Rsa => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key).verify(signed, signature)
        }
    }
    .is_ok()
}

#[test]
fn the_ed25519_key_of_rfc_8463_gives_its_signature() {
    let key = read("ed25519-pkcs8").expect("a key");
    assert_eq!((key.key_type(), key.bits()), (DkimKeyType::Ed25519, 256));
    let signature = key.sign_digest(&DIGEST).expect("signed");
    assert_eq!(STANDARD.encode(signature), ED25519_SIGNATURE);
    assert_eq!(
        key.public_key().record_text(),
        format!("v=DKIM1; k=ed25519; p={ED25519_PUBLIC}")
    );
}

#[test]
fn an_rsa_key_signs_and_is_published_as_openssl_has_it() {
    for name in ["rsa-2048-pkcs1", "rsa-2048-pkcs8"] {
        let key = read(name).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!((key.key_type(), key.bits()), (DkimKeyType::Rsa, 2_048));
        let signature = key.sign_digest(&DIGEST).expect("signed");
        assert_eq!(STANDARD.encode(signature), RSA_SIGNATURE, "{name}");
        assert_eq!(
            key.public_key().record_text(),
            format!("v=DKIM1; k=rsa; p={RSA_PUBLIC}")
        );
    }
}

#[test]
fn a_key_made_here_has_its_size_and_its_probe_verifies_under_it_alone() {
    for (key, other) in made().iter().zip(&made()) {
        let expected = match key.key_type() {
            DkimKeyType::Ed25519 => 256,
            DkimKeyType::Rsa => DKIM_RSA_BITS_MIN,
        };
        assert_eq!(key.bits(), expected);
        assert_eq!(key.key_type(), other.key_type());
        let probe = key.probe().expect("signed");
        assert_eq!(probe.key_type(), key.key_type());
        let is_of = |key: &DkimKey| verifies(key.public_key(), probe.signed(), probe.signature());
        assert!(is_of(key));
        assert!(!is_of(other), "two keys are the same");
        assert_ne!(key.probe().expect("signed").signed(), probe.signed());
    }
}

#[test]
fn a_key_opened_again_is_the_key_that_was_sealed() {
    let keyring = keyring();
    for key in made() {
        let sealed = key.seal(&keyring, b"row 1").expect("sealed");
        let opened = DkimKey::open(&keyring, b"row 1", &sealed).expect("opened");
        assert_eq!(opened.public_key(), key.public_key());
        assert_eq!(opened.bits(), key.bits());
        let signature = opened.sign_digest(&DIGEST).expect("signed");
        assert_eq!(signature, key.sign_digest(&DIGEST).expect("signed"));
    }
}

#[test]
fn a_sealed_key_opens_in_its_own_row_and_whole_only() {
    let keyring = keyring();
    let key = DkimKey::generate(DkimKeyType::Ed25519).expect("generated");
    let sealed = key.seal(&keyring, b"row 1").expect("sealed");
    let not_authentic = |opened: Result<DkimKey, BlobError>| {
        matches!(
            opened.err(),
            Some(BlobError::Integrity(IntegrityError::Chunk { index: 0 }))
        )
    };
    assert!(not_authentic(DkimKey::open(&keyring, b"row 2", &sealed)));
    for at in 0..sealed.len() {
        let mut damaged = sealed.clone();
        damaged[at] ^= 1;
        assert!(
            DkimKey::open(&keyring, b"row 1", &damaged).is_err(),
            "byte {at}"
        );
    }
}

/// The two are sealed under one DEK, and a row of one table could be put in the
/// place of one of the other.
#[test]
fn a_dkim_key_and_another_signing_key_of_one_row_never_open_as_each_other() {
    let keyring = keyring();
    let key = DkimKey::generate(DkimKeyType::Ed25519).expect("generated");
    let sealed = key.seal(&keyring, b"row").expect("sealed");
    assert!(matches!(
        SigningKey::open(&keyring, b"row", &sealed).err(),
        Some(BlobError::Integrity(_))
    ));
    let other = SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated");
    let sealed = other.seal(&keyring, b"row").expect("sealed");
    assert!(matches!(
        DkimKey::open(&keyring, b"row", &sealed).err(),
        Some(BlobError::Integrity(_))
    ));
}

#[test]
fn a_key_sealed_again_no_longer_needs_the_older_dek() {
    let mut keyring = keyring();
    let key = DkimKey::generate(DkimKeyType::Ed25519).expect("generated");
    let first = key.seal(&keyring, b"row").expect("sealed");
    keyring.insert(dek(2)).expect("inserted");
    let opened = DkimKey::open(&keyring, b"row", &first).expect("both are live");
    let second = opened.seal(&keyring, b"row").expect("sealed");
    let generation = |sealed: &[u8]| {
        let header = BlobHeader::parse(sealed).expect("a header");
        header.key_generation().get()
    };
    assert_eq!((generation(&first), generation(&second)), (1, 2));
    let retired = KeyGeneration::new(1).expect("small");
    keyring.retire(retired).expect("retired");
    assert!(DkimKey::open(&keyring, b"row", &first).is_err());
    let opened = DkimKey::open(&keyring, b"row", &second).expect("opened");
    assert_eq!(opened.public_key(), key.public_key());
}

#[test]
fn an_item_that_is_no_dkim_key_is_refused_and_codes_never_change() {
    let keyring = keyring();
    let context = b"tabellarius dkim key v1\0row";
    let mut items = vec![Vec::new(), b"\x00nothing".to_vec()];
    let mut codes = Vec::new();
    for key in made() {
        let sealed = key.seal(&keyring, b"row").expect("sealed");
        let item = open_item(&keyring, context, &sealed).expect("the context is stored so");
        codes.push(item[0]);
        items.push(vec![item[0]]);
        // The key of one type under the code of the other.
        items.push([&[3 - item[0]], &item[1..]].concat());
    }
    assert_eq!(codes, [1, 2]);
    for item in items {
        let sealed = seal_item(&keyring, context, &item).expect("sealed");
        assert!(matches!(
            DkimKey::open(&keyring, b"row", &sealed).err(),
            Some(BlobError::Key(CryptoError::NotADkimKey))
        ));
    }
}

#[test]
fn an_rsa_key_the_server_does_not_sign_with_is_refused_with_its_size() {
    assert_eq!(read("rsa-4096-pkcs1").expect("the largest").bits(), 4_096);
    let long = read("rsa-4104-pkcs1").err();
    assert_eq!(long, Some(DkimKeyRefused::LongRsa { bits: 4_104 }));
    for (name, bits, is_told_of_gmail) in [
        ("rsa-768-pkcs1", 768, true),
        ("rsa-1024-pkcs1", 1_024, false),
        ("rsa-1024-pkcs8", 1_024, false),
        ("rsa-2047-pkcs1", 2_047, false),
    ] {
        let refused = read(name).err().expect(name);
        assert_eq!(refused, DkimKeyRefused::ShortRsa { bits }, "{name}");
        let told = refused.to_string();
        assert!(told.contains(&bits.to_string()), "{told}");
        assert!(told.contains("create new keys"), "{told}");
        assert_eq!(told.contains("Gmail rejects"), is_told_of_gmail, "{told}");
    }
}

#[test]
fn a_file_without_one_readable_key_is_refused_for_its_own_reason() {
    for (name, reason) in [
        ("rsa-2048-pkcs1-encrypted", DkimKeyRefused::Encrypted),
        ("rsa-2048-pkcs8-encrypted", DkimKeyRefused::Encrypted),
        ("rsa-2048-public", DkimKeyRefused::OtherBlock),
        ("ec-pkcs8", DkimKeyRefused::OtherAlgorithm),
        ("ec-sec1", DkimKeyRefused::OtherAlgorithm),
    ] {
        assert_eq!(read(name).err(), Some(reason), "{name}");
    }
    assert!(
        DkimKeyRefused::Encrypted
            .to_string()
            .contains("decrypt it first")
    );

    let whole = file("rsa-2048-pkcs1");
    let two = [whole, file("ed25519-pkcs8")].concat();
    assert_eq!(refused(two.as_bytes()), DkimKeyRefused::SeveralBlocks);
    let (cut, _) = whole.split_once("-----END").expect("an end");
    assert_eq!(refused(cut.as_bytes()), DkimKeyRefused::Cut);
    for none in ["", "\n", "MIIB", "BEGIN PRIVATE KEY", "-----"] {
        assert_eq!(refused(none.as_bytes()), DkimKeyRefused::NoPem, "{none}");
    }

    let lines: Vec<&str> = whole.lines().collect();
    let without = |at: usize| {
        let mut lines = lines.clone();
        lines.remove(at);
        lines.join("\n")
    };
    let other_end = whole.replace("END RSA PRIVATE", "END PRIVATE");
    let as_pkcs8 = whole.replace("RSA PRIVATE", "PRIVATE");
    let no_base64 = whole.replace("MII", "M*I");
    let with_a_header = whole.replacen('\n', "\nComment: mine\n", 1);
    let empty = format!("{}\n{}", lines[0], lines[lines.len() - 1]);
    for damaged in [
        &without(3),
        &other_end,
        &as_pkcs8,
        &no_base64,
        &with_a_header,
        &empty,
    ] {
        assert_eq!(refused(damaged.as_bytes()), DkimKeyRefused::Malformed);
    }
}

#[test]
fn a_key_whose_numbers_do_not_belong_together_is_refused() {
    let mut document = STANDARD
        .decode(body("rsa-2048-pkcs1"))
        .expect("the base64 of OpenSSL");
    // Within the private exponent.
    document[300] ^= 1;
    let file = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
        STANDARD.encode(document)
    );
    assert_eq!(refused(file.as_bytes()), DkimKeyRefused::Inconsistent);
    let composite = read("rsa-2048-composite").err();
    assert_eq!(composite, Some(DkimKeyRefused::Inconsistent));
}

#[test]
fn a_file_in_utf_16_is_told_from_one_without_a_key() {
    let whole = file("ed25519-pkcs8");
    for of in [u16::to_le_bytes, u16::to_be_bytes] {
        for text in [format!("\u{feff}{whole}"), whole.to_owned()] {
            let bytes: Vec<u8> = text.encode_utf16().flat_map(of).collect();
            assert_eq!(refused(&bytes), DkimKeyRefused::Utf16);
        }
    }
}

fn body(name: &str) -> String {
    let lines = file(name).lines();
    lines.filter(|line| !line.starts_with("-----")).collect()
}

#[test]
fn a_file_is_read_whatever_its_line_ends_and_what_surrounds_the_block() {
    let whole = file("ed25519-pkcs8");
    let bag = format!("Bag Attributes\n    friendlyName: dkim\n{whole}\nthe end\n");
    let one_line = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        body("ed25519-pkcs8")
    );
    for text in [
        whole.replace('\n', "\r\n"),
        whole.replace('\n', " \n\n"),
        whole.trim_end().to_owned(),
        format!("\u{feff}{whole}"),
        bag,
        one_line,
    ] {
        let key = DkimKey::from_pem(text.as_bytes()).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(STANDARD.encode(key.public_key().as_bytes()), ED25519_PUBLIC);
    }
}

#[test]
fn a_file_is_no_longer_than_its_limit() {
    let whole = file("ed25519-pkcs8");
    let of_length = |length: usize| [whole, &" ".repeat(length - whole.len())].concat();
    let longest = of_length(DKIM_KEY_FILE_MAX_BYTES);
    assert!(DkimKey::from_pem(longest.as_bytes()).is_ok());
    let longer = of_length(DKIM_KEY_FILE_MAX_BYTES + 1);
    assert_eq!(refused(longer.as_bytes()), DkimKeyRefused::TooLong);
}
