//! Tests of the page keys, the nonce pool and the seal ceiling.

use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::handle::{NONCE_LEN, TAG_LEN};
use crate::keyring::Keyring;
use crate::page_key::{NoncePool, PageKey, SealCeiling};
use crate::tests::{counting_from, generation};
use crate::working::{Dek, SealLabel};
use crate::wrapped::KeyKind;

const SCOPE: &[u8] = b"account/42";
const AAD: &[u8] = b"format, generation, role, offset";

fn dek(generation_value: u32, first_byte: u8) -> Dek {
    Dek::new(
        KeyKind::AccountDek,
        generation(generation_value),
        Box::new(Zeroizing::new(counting_from(first_byte))),
    )
}

fn page_key(ceiling: u64, seals_made: u64) -> PageKey {
    dek(1, 3)
        .page_key(
            SCOPE,
            SealCeiling::new(ceiling).expect("ceiling"),
            seals_made,
        )
        .expect("page key")
}

fn sample_payload() -> Vec<u8> {
    (0..4064u32).map(|index| (index % 251) as u8).collect()
}

#[test]
fn a_ceiling_outside_one_to_the_budget_is_refused() {
    for seals in [0, SealCeiling::MAX + 1, u64::MAX] {
        assert!(
            matches!(
                SealCeiling::new(seals),
                Err(CryptoError::SealCeilingOutOfRange(value)) if value == seals
            ),
            "{seals}"
        );
    }
    assert_eq!(SealCeiling::new(1).expect("one").get(), 1);
    assert_eq!(
        SealCeiling::new(SealCeiling::MAX).expect("max").get(),
        SealCeiling::MAX
    );
    const { assert!(SealCeiling::DEFAULT.get() < SealCeiling::MAX) };
    const { assert!(SealCeiling::MAX < 1 << 32) };
}

#[test]
fn a_page_seals_under_the_page_encryption_key_of_its_scope() {
    let key = page_key(10, 0);
    let plain = sample_payload();
    let mut payload = plain.clone();
    let seal = key
        .seal(&mut NoncePool::new(), AAD, &mut payload)
        .expect("seal");
    assert_ne!(payload, plain);

    let mut sealed = payload.clone();
    sealed.extend_from_slice(&seal.tag);
    let same_derivation = dek(1, 3)
        .seal_key(SealLabel::PageEncryption, SCOPE)
        .expect("seal key");
    let opened = same_derivation
        .open(&seal.nonce, AAD, &mut sealed)
        .expect("Dek::seal_key(PageEncryption, scope) opens the page");
    assert_eq!(opened, &plain[..]);

    key.open(&seal.nonce, AAD, &seal.tag, &mut payload)
        .expect("open");
    assert_eq!(payload, plain);
}

#[test]
fn a_page_opens_only_with_its_scope_associated_data_nonce_and_tag() {
    let key = page_key(10, 0);
    let mut payload = sample_payload();
    let seal = key
        .seal(&mut NoncePool::new(), AAD, &mut payload)
        .expect("seal");
    let other_scope = dek(1, 3)
        .page_key(b"account/43", SealCeiling::DEFAULT, 0)
        .expect("other scope");
    let other_dek = dek(1, 4)
        .page_key(SCOPE, SealCeiling::DEFAULT, 0)
        .expect("other DEK");
    let mut other_nonce = seal.nonce;
    other_nonce[0] ^= 1;
    let mut other_tag = seal.tag;
    other_tag[TAG_LEN - 1] ^= 0x80;
    type Attempt<'a> = (
        &'a PageKey,
        &'a [u8; NONCE_LEN],
        &'a [u8],
        &'a [u8; TAG_LEN],
    );
    let attempts: [Attempt<'_>; 5] = [
        (&other_scope, &seal.nonce, AAD, &seal.tag),
        (&other_dek, &seal.nonce, AAD, &seal.tag),
        (&key, &other_nonce, AAD, &seal.tag),
        (&key, &seal.nonce, b"another slot", &seal.tag),
        (&key, &seal.nonce, AAD, &other_tag),
    ];
    for (index, (attempt_key, nonce, aad, tag)) in attempts.into_iter().enumerate() {
        let mut copy = payload.clone();
        assert!(
            matches!(
                attempt_key.open(nonce, aad, tag, &mut copy),
                Err(CryptoError::Authentication)
            ),
            "attempt {index}"
        );
    }
    let mut flipped = payload.clone();
    flipped[100] ^= 4;
    assert!(matches!(
        key.open(&seal.nonce, AAD, &seal.tag, &mut flipped),
        Err(CryptoError::Authentication)
    ));
}

#[test]
fn two_seals_of_one_page_use_different_nonces() {
    let key = page_key(10, 0);
    let mut pool = NoncePool::new();
    let mut first = sample_payload();
    let mut second = sample_payload();
    let first_seal = key.seal(&mut pool, AAD, &mut first).expect("seal");
    let second_seal = key.seal(&mut pool, AAD, &mut second).expect("seal");
    assert_ne!(first_seal.nonce, second_seal.nonce);
    assert_ne!(first, second);
}

#[test]
fn the_ceiling_stops_sealing_with_a_typed_error_and_no_wrap() {
    let key = page_key(3, 0);
    let mut pool = NoncePool::new();
    for expected in 1..=3 {
        key.seal(&mut pool, AAD, &mut sample_payload())
            .expect("under the ceiling");
        assert_eq!(key.seals(), expected);
    }
    for _ in 0..5 {
        let plain = sample_payload();
        let mut payload = plain.clone();
        assert!(matches!(
            key.seal(&mut pool, AAD, &mut payload),
            Err(CryptoError::SealCeilingReached { ceiling: 3 })
        ));
        assert_eq!(payload, plain, "a refused seal leaves the page untouched");
        assert_eq!(key.seals(), 3, "the count never passes the ceiling");
    }
    assert_eq!(key.ceiling().get(), 3);
}

#[test]
fn the_count_resumes_from_the_seals_already_made() {
    let key = page_key(5, 4);
    assert_eq!(key.seals(), 4);
    key.seal(&mut NoncePool::new(), AAD, &mut sample_payload())
        .expect("the fifth seal");
    assert!(matches!(
        key.seal(&mut NoncePool::new(), AAD, &mut sample_payload()),
        Err(CryptoError::SealCeilingReached { ceiling: 5 })
    ));
    let exhausted = page_key(5, 9);
    assert!(matches!(
        exhausted.seal(&mut NoncePool::new(), AAD, &mut sample_payload()),
        Err(CryptoError::SealCeilingReached { ceiling: 5 })
    ));
    assert_eq!(exhausted.seals(), 9);
}

#[test]
fn concurrent_writers_never_seal_past_the_ceiling() {
    let key = page_key(1_000, 0);
    let sealed: usize = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut pool = NoncePool::new();
                    (0..200)
                        .filter(|_| key.seal(&mut pool, AAD, &mut [0u8; 64]).is_ok())
                        .count()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("worker"))
            .sum()
    });
    assert_eq!(sealed, 1_000);
    assert_eq!(key.seals(), 1_000);
}

#[test]
fn a_keyring_hands_out_each_generation_it_holds() {
    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring.insert(dek(1, 3)).expect("insert 1");
    keyring.insert(dek(2, 5)).expect("insert 2");
    for value in [1, 2] {
        assert_eq!(
            keyring.get(generation(value)).expect("held").generation(),
            generation(value)
        );
    }
    assert!(matches!(
        keyring.get(generation(3)),
        Err(CryptoError::GenerationNotInKeyring { generation: missing, .. }) if missing == generation(3)
    ));
}
