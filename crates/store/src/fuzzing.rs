//! Entry points for the fuzz targets of `fuzz/`, behind the `fuzzing`
//! feature, never on in a release build (the workspace policy test checks
//! that no production crate enables it). They expose the two decoders of
//! on-disk bytes that the public API reaches only through a whole
//! [`Store::open`](crate::Store::open) or [`Store::replay`](crate::Store::replay),
//! so a target spends its time in the parser rather than in setting up a
//! data directory.

use tabellarius_crypto::{KeyGeneration, MasterKeys};

use crate::envelope::Envelope;
use crate::{CodecError, ServerKeysError, server_keys};

/// Decodes the bytes of a `server.keys` file under `master_keys`, as
/// [`Store::open`](crate::Store::open) does, and returns the newest server
/// DEK generation it holds.
///
/// # Errors
///
/// The [`ServerKeysError`] the store would refuse the file with.
pub fn decode_server_keys(
    bytes: &[u8],
    master_keys: &MasterKeys,
) -> Result<KeyGeneration, ServerKeysError> {
    server_keys::decode(bytes, master_keys)?
        .server_deks
        .newest_generation()
        .ok_or(ServerKeysError::NoServerDek)
}

/// Decodes `bytes` as an op envelope, as a replay or a database read does,
/// and returns the envelope encoded again: its canonical form, which
/// decodes to the same envelope.
///
/// # Errors
///
/// The [`CodecError`] the envelope is refused with.
pub fn decode_envelope(bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
    Envelope::decode(bytes)?.encode()
}
