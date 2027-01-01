//! Key hierarchy of Tabellarius (layer L2, AD-9 and AD-10).
//!
//! Only this crate ever holds key bytes, but for a new Master key on its way
//! to `systemd-creds` ([`NewMasterKey`]). Every other key it hands out is
//! either a wrapped key, which is ciphertext and safe to store, or an opaque
//! handle that exposes no bytes, implements neither `Debug` nor `Clone`,
//! and zeroizes its key on drop.
//!
//! # What zeroization covers
//!
//! Every key buffer is a `Zeroizing` buffer that stays in place: a DEK
//! lives in a heap box, derivations and unwrapping write into buffers the
//! caller owns, and the credential is read into one allocation that never
//! grows. aws-lc copies key material into its own contexts and cleanses
//! them when they are freed. What Rust does not promise is that the
//! compiler leaves no copy in registers or spilled stack slots, or that a
//! value moved by the language (a fixed-size array returned or passed by
//! value) leaves nothing behind; the crate avoids such moves of key bytes
//! but claims nothing beyond the buffers it owns.
//!
//! # Hierarchy
//!
//! - The Master key (KEK) has generations, read only from the systemd
//!   credential `tabellarius-master-key` ([`MasterKeys`]). Its bytes never
//!   leave the loader: each generation is turned at once into the one key
//!   derived from it, the wrapping key, and the KEK bytes are zeroized.
//! - The server DEK, per-account DEK generations, the `shadow/` DEK and the
//!   per-account blob-id key are random 256-bit keys
//!   ([`MasterKeys::create_key`]) that leave this crate only as a
//!   [`WrappedKey`]. A KEK rotation re-wraps them under the current KEK
//!   generation ([`MasterKeys::rewrap`]) and changes nothing below them. A
//!   blob-id key never rotates: its generation is always 0.
//! - The server lookup key is random too, wrapped like a DEK and stored
//!   only in `server.keys`; it never rotates (generation 0) and unwraps
//!   into the MAC handle of permanent lookup records
//!   ([`MasterKeys::unwrap_lookup_key`]).
//! - Working keys are derived from a DEK with HKDF-SHA-256 and a label from
//!   the closed lists [`SealLabel`] and [`MacLabel`], never from the KEK.
//!   Each label names the DEK kinds it belongs to and whether it needs a
//!   scope (the database, the blob, the day). They come out as [`SealKey`]
//!   and [`MacKey`] handles.
//!
//! # Credential format
//!
//! UTF-8 text, one KEK generation per line, `<generation> <key>`: the
//! generation is a `u32` in decimal without leading zeros, the key 64
//! lowercase hex digits (256 bits), separated by one space. Lines end with
//! LF, generations strictly increase, no key is all zeros or repeats an
//! earlier one, and there is at least one line. The file is a regular file
//! of at most [`MAX_CREDENTIAL_LEN`] bytes. The current KEK is the highest
//! generation. Any other content is refused with an error naming the
//! credential and the line, never the line's content.
//!
//! # Wrapped key format, version 1
//!
//! [`WRAPPED_KEY_LEN`] bytes, integers big-endian:
//!
//! ```text
//! version u8 || algorithm u8 || kind u8 || kek_generation u32
//!   || key_generation u24 || nonce (12 bytes) || ciphertext (32) || tag (16)
//! ```
//!
//! The first five fields are the header. The key is sealed with
//! AES-256-GCM-SIV under the wrapping key of its KEK generation, with the
//! header followed by a caller-supplied context as associated data, so a
//! wrapped key opens only under its own KEK generation, in its own context
//! (for `server.keys`, its file header and entry index), and with every
//! byte intact. The key generation is 24 bits wide, the width of the page
//! format's generation (spike S2).
//!
//! This format is the production one and supersedes the `server.keys`
//! version 1 entry of spike S2 where they differ (field order, HKDF info);
//! `store` builds `server.keys` from it.
//!
//! # Blob format, version 1
//!
//! Message bodies and attachments are sealed as blobs, small values as
//! in-memory items; both use this format and differ only in what the final
//! chunk binds. Integers are big-endian. The codes below are format
//! constants, pinned by the known-answer tests and the checked-in fixture
//! (`crates/crypto/tests/kat/blob_kat.py` recomputes them outside the
//! crate).
//!
//! The header, [`BLOB_HEADER_LEN`] bytes:
//!
//! | Offset | Length | Field |
//! |--------|--------|-------|
//! | 0 | 1 | format version, 1 |
//! | 1 | 1 | algorithm code ([`SealAlgorithm::code`]): 2, AES-256-GCM (1 is AES-256-GCM-SIV, the wrapped-key algorithm, refused here) |
//! | 2 | 1 | kind code of the DEK ([`KeyKind::code`]); a kind that is not a DEK ([`KeyKind::is_dek`]) never seals a blob |
//! | 3 | 3 | generation of the DEK (24 bits) |
//! | 6 | 32 | salt, random per blob |
//!
//! Then the chunks, each `ciphertext || tag (16 bytes)`, back to back.
//! Every chunk but the last carries exactly [`CHUNK_LEN`] (64 KiB) of
//! plaintext; the last carries 0 to 64 KiB, and an empty plaintext is one
//! empty final chunk. So a reader knows a chunk's extent from the stream
//! alone: a full sealed chunk followed by more bytes is not final; what
//! ends the stream is.
//!
//! **Key.** The blob's own AES-256-GCM key is HKDF-SHA-256 (RFC 5869) with
//! salt `"tabellarius dek"`, input key the 32-byte DEK the header names,
//! info `"tabellarius blob sealing v1" || 0x00 || salt` (the label of
//! [`SealLabel::BlobSealing`], a zero byte, then the header's 32-byte salt
//! as the scope), and 32 bytes of output.
//!
//! **Nonce.** Chunk `i` (counting from 0) uses the 12-byte nonce of four
//! zero bytes followed by `i` as a big-endian `u64`.
//!
//! **Associated data.** Every chunk: `header (38 bytes) || i (u64) ||
//! final flag (u8: 1 on the last chunk, 0 otherwise)`. The final chunk
//! appends `binding type (u8) || binding`: type 1 and the 32-byte MAC of
//! the blob id for a blob, type 2 and the caller's context (any length)
//! for an item, type 3 and the 32 bytes of the queue blob id for a queue
//! blob.
//!
//! Hence:
//!
//! - every chunk authenticates the whole header;
//! - a chunk removed, repeated, moved or appended, a stream cut at any
//!   byte, or a final flag anywhere but on the last chunk fails to open;
//! - a chunk taken from another blob fails even under the same DEK and at
//!   the same index, because the other blob's salt gives another key;
//! - a whole blob stored in place of another fails at its final chunk,
//!   since [`open_blob`] takes the expected id; an item opened with
//!   another context and a queue blob opened under another id
//!   ([`open_queue_blob`]) fail the same way, and the three never open as
//!   one another, since the binding type differs;
//! - a key seals one blob, so the counter nonce never repeats under a key
//!   and there is no random-nonce bound to respect.
//!
//! The streaming opener hands out a chunk's plaintext only once that chunk
//! authenticates; an error at any point means the whole blob is invalid,
//! including the plaintext of earlier chunks (a substituted blob is only
//! detected at its final chunk). [`open_item`] returns nothing unless
//! every chunk authenticates. Header fields are read before any chunk
//! authenticates, so a damaged version, algorithm, kind or generation is
//! reported as what it names ([`BlobError`]); any other damage is an
//! [`IntegrityError`].
//!
//! A blob id ([`BlobId`]) is the HMAC-SHA-256 of the plaintext under the
//! account's blob-id key, in lowercase base32 without padding (RFC 4648
//! alphabet); it does not depend on the DEK, so a re-seal
//! ([`reseal_blob`]) keeps it.
//!
//! A queue blob id ([`QueueBlobId`](tabellarius_types::id::QueueBlobId))
//! is not computed from the content: the writer draws it at random
//! ([`new_queue_blob_id`]) and seals under the server DEK with
//! [`QueueBlobSealer`], which binds it like a blob id. It has the 52
//! characters of a blob id, but it is a type of its own: a queue blob id
//! is never taken for an account blob id, nor the reverse.
//!
//! **What stays visible.** Within one account, equal blob ids mean equal
//! plaintexts: the id is deterministic so that a blob is stored once and
//! keeps its name across re-seals. The sealed length gives the exact
//! plaintext length (header, plaintext, 16 bytes per chunk). Neither
//! reveals anything else about the content, and ids of different accounts
//! are unrelated.
//!
//! # Spool files
//!
//! A message on its way in waits in a file that only this process can read
//! ([`SpoolKey`]): the key of the spool is random, made at the start, and
//! has no wrapped form. The key of a file is HKDF-SHA-256 of it with the
//! random id of the file, so the chunks of a file are numbered by a counter,
//! as those of a blob. The format is no format of this server's data: no
//! other process ever reads one.
//!
//! # Page keys
//!
//! Database pages (`vfs`, spike S2) are sealed through a [`PageKey`]:
//! [`Dek::page_key`] derives it with [`SealLabel::PageEncryption`] and the
//! database scope. It seals with a random 96-bit nonce taken from a
//! [`NoncePool`], which draws [`NONCE_POOL_BATCH`] nonces per call to the
//! random generator and wipes each slot once used; no API takes nonce
//! bytes from the caller for a page. A page key counts its seals and
//! refuses every seal once the count reaches its [`SealCeiling`], below
//! the 2^32 seals per key that random nonces allow, with
//! [`CryptoError::SealCeilingReached`]; the count can be resumed across
//! restarts.
//!
//! # Signing keys
//!
//! The private keys the server signs with ([`SigningKey`]) are made here
//! and stored only as items sealed under the server DEK
//! ([`SigningKey::seal`]), the context naming the row. They sign here too:
//! a library that takes a signer gets the handle, and one that insists on
//! a key of its own is lent the PKCS#8 form in a buffer wiped after the
//! call ([`SigningKey::lend_pkcs8`]).
//!
//! The keys that sign mail are a type of their own ([`DkimKey`]), since no
//! certificate is asked for one: Ed25519 and RSA, sealed the same way under a
//! label that keeps them apart from the others. One can also be read from a file
//! ([`DkimKey::from_pem`]). None leaves: a handle signs a digest, gives the public
//! key, and signs a [`DkimProbe`] that shows whether a DNS record is that of the
//! key.
//!
//! # Secrets that are no keys
//!
//! A [`RandomToken`] is a secret a person is handed once, of which the
//! server keeps a keyed hash under a [`CredentialLabel`]. Its text can be
//! read, since somebody has to be told it, and is wiped on drop. So can that
//! of an [`AppPasswordSecret`], which is made to be typed. [`password_salt`] draws the salts of the password hashes, which are no
//! secret.
//!
//! # Breached passwords
//!
//! The embedded list of breached passwords is indexed by SHA-1, the hash its
//! source publishes. [`BreachedPasswordHash`] computes it for a lookup in
//! that list and offers nothing else: SHA-1 has no other use here.
//!
//! # Public digests
//!
//! [`sha256`] and [`sha512`] hash what is public, such as the certificate a
//! server shows. Nothing secret goes through them.
//!
//! # No asymmetric wrapping
//!
//! This crate offers no asymmetric key-wrapping API: every stored key is
//! protected by symmetric 256-bit keys only. Any asymmetric wrapping added
//! later must be hybrid ML-KEM plus X25519 (FR-60, AD-10), never a
//! classical public-key scheme alone.
//!
//! # Example
//!
//! ```no_run
//! use tabellarius_crypto::{CredentialName, KeyGeneration, KeyKind, Keyring, MasterKeys, WrappedKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let master_keys = MasterKeys::load_from_environment(&CredentialName::default())?;
//! let dek_context = b"account 42 DEK";
//! let wrapped = master_keys.create_key(KeyKind::AccountDek, KeyGeneration::new(1)?, dek_context)?;
//! let stored: Vec<u8> = wrapped.to_bytes().to_vec();
//! let id_context = b"account 42 blob-id key";
//! let wrapped_id_key = master_keys.create_key(KeyKind::BlobIdKey, KeyGeneration::new(0)?, id_context)?;
//!
//! let mut keyring = Keyring::new(KeyKind::AccountDek)?;
//! keyring.insert(master_keys.unwrap_dek(&WrappedKey::from_bytes(&stored)?, dek_context)?)?;
//! let blob_id_key = master_keys.unwrap_blob_id_key(&wrapped_id_key, id_context)?;
//!
//! let mut sealed = Vec::new();
//! let blob_id = tabellarius_crypto::seal_blob(&keyring, &blob_id_key, &b"message body"[..], &mut sealed)?;
//! let mut opened = Vec::new();
//! tabellarius_crypto::open_blob(&keyring, &blob_id, &sealed[..], &mut opened)?;
//! assert_eq!(opened, b"message body");
//! println!("stored as blobs/{blob_id}");
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod app_password;
mod blob;
mod blob_id;
mod breached;
mod closed;
mod der;
mod digest;
mod dkim;
mod dkim_file;
mod error;
mod file_digest;
mod handle;
mod kdf;
mod keyring;
mod master_key;
mod new_master_key;
mod page_key;
mod random;
mod signing;
mod spool;
mod stored_mac;
mod working;
mod wrapped;

pub use app_password::AppPasswordSecret;
pub use blob::{
    BLOB_HEADER_LEN, BLOB_SALT_LEN, BlobHeader, BlobReader, BlobSealer, CHUNK_LEN, QueueBlobSealer,
    new_queue_blob_id, open_blob, open_item, open_queue_blob, reseal_blob, seal_blob, seal_item,
    seal_queue_blob,
};
pub use blob_id::{BLOB_ID_LEN, BlobId};
pub use breached::BreachedPasswordHash;
pub use digest::{Sha256Hasher, sha256, sha512};
pub use dkim::{DkimKey, DkimProbe, DkimPublicKey};
pub use dkim_file::DkimKeyRefused;
pub use error::{
    BlobError, BlobIdError, CredentialError, CryptoError, IntegrityError, InvalidCredentialName,
    MalformedLine,
};
pub use file_digest::{FileDigest, FileHasher};
pub use handle::{
    IncrementalMac, MAC_TAG_LEN, MacKey, NONCE_LEN, SHORT_MAC_TAG_LEN, SealAlgorithm, SealKey,
    TAG_LEN,
};
pub use keyring::Keyring;
pub use master_key::{
    CREDENTIAL_NAME, CredentialName, KekGeneration, MAX_CREDENTIAL_LEN, MAX_CREDENTIAL_NAME_LEN,
    MasterKeys,
};
pub use new_master_key::NewMasterKey;
pub use page_key::{NONCE_POOL_BATCH, NoncePool, PageKey, PageSeal, SealCeiling};
pub use random::{PASSWORD_SALT_LEN, RANDOM_TOKEN_LEN, RandomToken, password_salt, random_number};
pub use signing::{SigningKey, SigningKeyType};
pub use spool::{SpoolKey, SpoolOpener, SpoolSealer};
pub use working::{CredentialLabel, Dek, MacLabel, SealLabel};
pub use wrapped::{KEY_GENERATION_BYTES, KeyGeneration, KeyKind, WRAPPED_KEY_LEN, WrappedKey};

#[cfg(test)]
mod blob_tests;
#[cfg(test)]
mod dkim_tests;
#[cfg(test)]
mod page_key_tests;
#[cfg(test)]
mod tests;
