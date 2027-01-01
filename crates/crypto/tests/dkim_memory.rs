//! What an open DKIM key takes of the memory: alone in its process, whose memory
//! it measures.

#![forbid(unsafe_code)]

#[path = "../../types/tests/support/memory.rs"]
mod memory;

use tabellarius_crypto::DkimKey;
use tabellarius_types::limits::{DKIM_OPEN_KEY_BYTES, DKIM_RSA_BITS_MAX};

/// Enough for what the process takes once to weigh little on each.
const KEYS: u64 = 256;

#[test]
fn an_open_key_that_signed_takes_no_more_than_its_line() {
    let keys = include_str!("fixtures/dkim-keys.txt");
    let (_, file) = keys.split_once("== rsa-4096-pkcs1\n").expect("there");
    let (file, _) = file.split_once("== ").expect("another follows");
    let open = || {
        let key = DkimKey::from_pem(file.as_bytes()).expect("a key");
        key.sign_digest(&[7; 32]).expect("signed");
        key
    };
    assert_eq!(open().bits(), DKIM_RSA_BITS_MAX);
    let before = memory::size("self", "RssAnon:").expect("Linux");
    let opened: Vec<DkimKey> = (0..KEYS).map(|_| open()).collect();
    let taken = memory::private_memory().saturating_sub(before) / KEYS;
    println!("an open key takes {taken} bytes");
    assert!(taken > 0, "nothing was measured");
    assert!(taken <= DKIM_OPEN_KEY_BYTES, "{taken}");
    drop(opened);
}
