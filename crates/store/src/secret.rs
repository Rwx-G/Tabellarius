//! Secrets of others the server has to give back in clear, such as the key
//! of a service it asks: sealed under the server DEK as the signing keys are
//! ([`Store::seal_signing_key`]).

use serde::{Deserialize, Serialize};
use tabellarius_crypto::{BlobError, BlobHeader, KeyGeneration, Keyring, open_item, seal_item};
use zeroize::Zeroizing;

use crate::database::lock;
use crate::error::StoreError;
use crate::{Prepare, Store, TxError};

/// A secret in clear, wiped on drop. It has no `Debug` and no `Display`, so
/// nothing shows it by mistake:
///
/// ```compile_fail,E0277
/// format!("{:?}", tabellarius_store::Secret::new("a key".to_owned()));
/// ```
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Takes `text` over: no copy is made.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The secret in clear.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// A secret as an op and its row hold it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecret {
    /// The server DEK generation it is sealed under, which its row records
    /// in the column its table declares
    /// ([`KeyedHashColumns`](crate::KeyedHashColumns)), so the retirement of
    /// the generation waits for the row.
    pub key_generation: u32,
    /// The sealed form.
    pub sealed: Vec<u8>,
}

impl SealedSecret {
    fn seal(keyring: &Keyring, secret: &Secret, context: &[u8]) -> Result<Self, BlobError> {
        let sealed = seal_item(keyring, context, secret.expose().as_bytes())?;
        Ok(Self {
            key_generation: BlobHeader::parse(&sealed)?.key_generation().get(),
            sealed,
        })
    }
}

impl Store {
    /// Seals `secret` under the newest server DEK generation for the row
    /// `context` names. The op that stores it calls
    /// [`Prepare::check_sealed_secret`] in its `prepare`.
    pub fn seal_secret(&self, secret: &Secret, context: &[u8]) -> Result<SealedSecret, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        SealedSecret::seal(&server_deks, secret, context).map_err(StoreError::Secret)
    }

    /// Opens what [`Store::seal_secret`] sealed for the row `context` names.
    pub fn open_secret(&self, sealed: &[u8], context: &[u8]) -> Result<Secret, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        let clear = open_item(&server_deks, context, sealed).map_err(StoreError::Secret)?;
        String::from_utf8(clear).map(Secret::new).map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            StoreError::SecretNotText
        })
    }
}

impl Prepare<'_> {
    /// Refuses a `secret` sealed under a generation that is not live any
    /// more: it may have retired since, and the row would never open.
    pub fn check_sealed_secret(&self, secret: &SealedSecret) -> Result<(), TxError> {
        let generation = KeyGeneration::new(secret.key_generation).map_err(TxError::ServerKey)?;
        self.check_server_generation(generation)
    }
}
