//! Sealed blobs, items and queue blobs (`crypto`, blob format version 1):
//! the header parser and the three openers, on bytes read from disk or
//! from a database row.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::{BlobHeader, BlobId, open_blob, open_item, open_queue_blob};
use tabellarius_fuzz::{BLOB_PLAINTEXT, ITEM_CONTEXT, Keys, QUEUE_BLOB_ID};

fn expected_blob_id() -> &'static BlobId {
    static ID: OnceLock<BlobId> = OnceLock::new();
    ID.get_or_init(|| {
        BlobId::compute(&Keys::get().blob_id, BLOB_PLAINTEXT).expect("the seed blob id computes")
    })
}

fuzz_target!(|sealed: &[u8]| {
    let keys = Keys::get();
    if let Ok(header) = BlobHeader::parse(sealed) {
        assert_eq!(header.format_version(), sealed[0]);
    }

    let mut plaintext = Vec::new();
    if open_blob(&keys.account, expected_blob_id(), sealed, &mut plaintext).is_ok() {
        assert_eq!(plaintext, BLOB_PLAINTEXT, "a blob opened under the seed id");
    }

    if let Ok(item) = open_item(&keys.account, ITEM_CONTEXT, sealed) {
        assert!(item.len() <= sealed.len());
    }

    let mut plaintext = Vec::new();
    if let Ok(length) = open_queue_blob(&keys.server, &QUEUE_BLOB_ID, sealed, &mut plaintext) {
        assert_eq!(usize::try_from(length).ok(), Some(plaintext.len()));
    }
});
