//! Sealed blobs, items and queue blobs (`crypto`), sealed from a plaintext
//! the fuzzer chooses with the fixture keys and opened again: every chunk
//! layout an honest sealer writes, a single chunk or several, empty or
//! ending on a chunk boundary, must open to the plaintext it sealed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::{
    BlobId, open_blob, open_item, open_queue_blob, seal_blob, seal_item, seal_queue_blob,
};
use tabellarius_fuzz::{ITEM_CONTEXT, Keys, QUEUE_BLOB_ID, SealInput, SealedKind};

fuzz_target!(|input: SealInput<'_>| {
    let keys = Keys::get();
    let plaintext = input.sealed_plaintext();
    let mut opened = Vec::new();
    match input.kind {
        SealedKind::Blob => {
            let mut sealed = Vec::new();
            let blob_id = seal_blob(&keys.account, &keys.blob_id, &plaintext[..], &mut sealed)
                .expect("a blob seals");
            assert_eq!(
                Some(&blob_id),
                BlobId::compute(&keys.blob_id, &plaintext[..]).ok().as_ref(),
                "the sealer's blob id is the plaintext's"
            );
            open_blob(&keys.account, &blob_id, &sealed[..], &mut opened)
                .expect("a sealed blob opens");
        }
        SealedKind::Item => {
            let sealed = seal_item(&keys.account, ITEM_CONTEXT, &plaintext).expect("an item seals");
            opened = open_item(&keys.account, ITEM_CONTEXT, &sealed).expect("a sealed item opens");
        }
        SealedKind::QueueBlob => {
            let mut sealed = Vec::new();
            let length = seal_queue_blob(&keys.server, QUEUE_BLOB_ID, &plaintext[..], &mut sealed)
                .expect("a queue blob seals");
            assert_eq!(usize::try_from(length).ok(), Some(plaintext.len()));
            open_queue_blob(&keys.server, &QUEUE_BLOB_ID, &sealed[..], &mut opened)
                .expect("a sealed queue blob opens");
        }
    }
    assert_eq!(opened, plaintext, "a sealed value opens to its plaintext");
});
