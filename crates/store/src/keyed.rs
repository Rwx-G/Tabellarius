//! Keyed hashes for lookups under the server DEK (AD-9 Keyed lookups): a
//! row records the generation its hash was computed under; a lookup tries
//! every live generation, newest first, and the owning family re-hashes a
//! row found under an older generation with the newest on its next
//! successful use. The daily key of the log pseudonyms comes from the same
//! DEK, and so do the keys that check the audit log, those of the URLs the
//! server signs and those of the bounce tokens. The signing keys of the server,
//! those of its mail (DKIM) and those of what has to hold for longer than a DEK
//! are sealed under it: a row names the generation the same way.

use tabellarius_crypto::{
    BlobError, BlobHeader, CredentialLabel, DkimKey, KeyGeneration, Keyring, MAC_TAG_LEN, MacKey,
    MacLabel, SigningKey,
};

use crate::Store;
use crate::database::lock;
use crate::error::{ServerKeysError, StoreError};
use crate::tree;

/// The keyed-hash keys of one scope, one per live server DEK generation,
/// newest first. Taken when needed: a rotation or a retirement after it is
/// not seen.
pub struct KeyedHasher {
    newest: (KeyGeneration, MacKey),
    older: Vec<(KeyGeneration, MacKey)>,
}

impl KeyedHasher {
    /// The hash of `data` under the newest generation, which a new or
    /// re-hashed row records.
    pub fn newest(&self, data: &[u8]) -> (KeyGeneration, [u8; MAC_TAG_LEN]) {
        let (generation, key) = &self.newest;
        (*generation, key.sign(data))
    }

    /// The hash of `data` under every live generation, newest first: a
    /// lookup tries each against the rows naming that generation.
    pub fn candidates<'a>(
        &'a self,
        data: &'a [u8],
    ) -> impl Iterator<Item = (KeyGeneration, [u8; MAC_TAG_LEN])> + 'a {
        std::iter::once(&self.newest)
            .chain(&self.older)
            .map(move |(generation, key)| (*generation, key.sign(data)))
    }
}

/// A key that signs, as a row stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSigningKey {
    /// The server DEK generation it is sealed under, which its row records
    /// in the column its table declares
    /// ([`KeyedHashColumns`](crate::KeyedHashColumns)), so the retirement of
    /// the generation waits for the row.
    pub generation: KeyGeneration,
    /// The sealed form.
    pub sealed: Vec<u8>,
}

impl Store {
    /// Seals `key` under the newest server DEK generation for the row
    /// `context` names. The op that stores it checks in its `prepare` that
    /// the generation is still live
    /// ([`Prepare::check_server_generation`](crate::Prepare::check_server_generation)).
    pub fn seal_signing_key(
        &self,
        key: &SigningKey,
        context: &[u8],
    ) -> Result<SealedSigningKey, StoreError> {
        self.seal_key(|server_deks| key.seal(server_deks, context))
    }

    /// Opens what [`Store::seal_signing_key`] sealed for the row `context`
    /// names.
    pub fn open_signing_key(
        &self,
        sealed: &[u8],
        context: &[u8],
    ) -> Result<SigningKey, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        SigningKey::open(&server_deks, context, sealed).map_err(StoreError::SigningKey)
    }

    /// Seals `key`, which signs mail, as [`Store::seal_signing_key`] does.
    pub fn seal_dkim_key(
        &self,
        key: &DkimKey,
        context: &[u8],
    ) -> Result<SealedSigningKey, StoreError> {
        self.seal_key(|server_deks| key.seal(server_deks, context))
    }

    /// Opens what [`Store::seal_dkim_key`] sealed for the row `context` names.
    pub fn open_dkim_key(&self, sealed: &[u8], context: &[u8]) -> Result<DkimKey, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        DkimKey::open(&server_deks, context, sealed).map_err(StoreError::SigningKey)
    }

    /// Draws a MAC key and seals it for the row `context` names, as
    /// [`Store::seal_signing_key`] does. It is derived from nothing, so what it
    /// signs holds on when the DEK retires: its owner seals it again before
    /// ([`Store::seal_mac_key_again`]).
    pub fn new_mac_key(&self, context: &[u8]) -> Result<SealedSigningKey, StoreError> {
        self.seal_key(|server_deks| MacKey::new_sealed(server_deks, context))
    }

    /// Opens what [`Store::new_mac_key`] sealed for the row `context` names.
    pub fn open_mac_key(&self, sealed: &[u8], context: &[u8]) -> Result<MacKey, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        MacKey::open(&server_deks, context, sealed).map_err(StoreError::SigningKey)
    }

    /// The key `sealed` for the row `context` names, sealed again under the
    /// newest server DEK generation.
    pub fn seal_mac_key_again(
        &self,
        sealed: &[u8],
        context: &[u8],
    ) -> Result<SealedSigningKey, StoreError> {
        self.seal_key(|server_deks| MacKey::seal_again(server_deks, context, sealed))
    }

    fn seal_key(
        &self,
        seal: impl FnOnce(&Keyring) -> Result<Vec<u8>, BlobError>,
    ) -> Result<SealedSigningKey, StoreError> {
        let server_deks = lock(&self.state()?.server_deks).clone();
        seal(&server_deks)
            .and_then(|sealed| {
                Ok(SealedSigningKey {
                    generation: BlobHeader::parse(&sealed)?.key_generation(),
                    sealed,
                })
            })
            .map_err(StoreError::SigningKey)
    }

    /// The generation [`Store::seal_signing_key`] and those beside it seal under: the
    /// owner of a key sealed under an older one seals it again, which lets the
    /// older one retire.
    pub fn newest_server_dek_generation(&self) -> Result<KeyGeneration, StoreError> {
        let state = self.state()?;
        lock(&state.server_deks)
            .newest_generation()
            .ok_or_else(|| StoreError::ServerKeys {
                path: state.data_directory.join(tree::SERVER_KEYS),
                source: ServerKeysError::NoServerDek,
            })
    }

    /// The key of the pseudonyms the logs give peers and accounts on `day`
    /// (days since 1970-01-01, UTC), from the newest server DEK generation:
    /// a pseudonym links the log lines of one day and no two days (NFR-24).
    pub fn log_pseudonym_key(&self, day: i64) -> Result<MacKey, StoreError> {
        self.newest_mac_key(MacLabel::DailyLogPseudonym, day.to_string().as_bytes())
    }

    /// The hashes the greylist has in place of clients, senders and recipients,
    /// under the newest server DEK generation alone. Those under an older one
    /// match nothing any more: a sender then waits once more.
    pub fn greylist_hasher(&self) -> Result<KeyedHasher, StoreError> {
        let generation = self.newest_server_dek_generation()?;
        let key = self.newest_mac_key(MacLabel::Greylist, b"")?;
        Ok(KeyedHasher {
            newest: (generation, key),
            older: Vec::new(),
        })
    }

    fn newest_mac_key(&self, label: MacLabel, scope: &[u8]) -> Result<MacKey, StoreError> {
        let state = self.state()?;
        let server_deks = lock(&state.server_deks);
        let newest = server_deks
            .newest_generation()
            .ok_or_else(|| StoreError::ServerKeys {
                path: state.data_directory.join(tree::SERVER_KEYS),
                source: ServerKeysError::NoServerDek,
            })?;
        server_deks
            .get(newest)
            .and_then(|dek| dek.mac_key(label, scope))
            .map_err(StoreError::Key)
    }

    /// The key of the audit log's MACs under server DEK generation
    /// `generation`, to verify the entries naming it (AD-18). A generation
    /// that is not live is refused ([`StoreError::Key`]); the retirement
    /// leaves those an entry names. The MACs are computed in the writer
    /// ([`Prepare::server_mac_key`](crate::Prepare::server_mac_key)), never
    /// with this key.
    pub fn audit_verification_key(&self, generation: KeyGeneration) -> Result<MacKey, StoreError> {
        lock(&self.state()?.server_deks)
            .get(generation)
            .and_then(|dek| dek.mac_key(MacLabel::AuditMac, b""))
            .map_err(StoreError::Key)
    }

    /// The key that signs the URLs of `scope` under server DEK generation
    /// `generation`: that of a new URL is [`Store::newest_server_dek_generation`],
    /// which the URL names. A generation that is not live is refused
    /// ([`StoreError::Key`]): its retirement ends the URLs it signed. The key of
    /// one scope verifies no URL of another.
    pub fn url_key(&self, generation: KeyGeneration, scope: &[u8]) -> Result<MacKey, StoreError> {
        lock(&self.state()?.server_deks)
            .get(generation)
            .and_then(|dek| dek.mac_key(MacLabel::ServerUrlKey, scope))
            .map_err(StoreError::Key)
    }

    /// The key `version` of the bounce tokens, under server DEK generation
    /// `generation`, which the row of that version names
    /// ([`KeyedHashColumns`](crate::KeyedHashColumns)): the generation is live as
    /// long as the row is there. One that is not is refused
    /// ([`StoreError::Key`]).
    pub fn bounce_key(
        &self,
        generation: KeyGeneration,
        version: u16,
    ) -> Result<MacKey, StoreError> {
        lock(&self.state()?.server_deks)
            .get(generation)
            .and_then(|dek| dek.mac_key(MacLabel::BounceToken, &version.to_be_bytes()))
            .map_err(StoreError::Key)
    }

    /// The keyed-hash keys of the credentials of `label` within `scope` (a
    /// non-empty name of what is hashed, such as a token kind), derived from
    /// every live server DEK generation.
    ///
    /// The keys of the other uses of the server DEK cannot be asked for:
    ///
    /// ```
    /// use tabellarius_crypto::CredentialLabel;
    /// use tabellarius_store::{KeyedHasher, Store, StoreError};
    ///
    /// fn hasher(store: &Store) -> Result<KeyedHasher, StoreError> {
    ///     store.keyed_hasher(CredentialLabel::ServerToken, b"session")
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use tabellarius_crypto::MacLabel;
    /// use tabellarius_store::{KeyedHasher, Store, StoreError};
    ///
    /// fn hasher(store: &Store) -> Result<KeyedHasher, StoreError> {
    ///     store.keyed_hasher(MacLabel::AuditMac, b"session")
    /// }
    /// ```
    pub fn keyed_hasher(
        &self,
        label: CredentialLabel,
        scope: &[u8],
    ) -> Result<KeyedHasher, StoreError> {
        let state = self.state()?;
        let server_deks = lock(&state.server_deks);
        let key = |generation| {
            server_deks
                .get(generation)
                .and_then(|dek| dek.mac_key(label.mac_label(), scope))
                .map(|key| (generation, key))
                .map_err(StoreError::Key)
        };
        let newest = server_deks
            .newest_generation()
            .ok_or_else(|| StoreError::ServerKeys {
                path: state.data_directory.join(tree::SERVER_KEYS),
                source: ServerKeysError::NoServerDek,
            })?;
        let mut older = Vec::new();
        for generation in server_deks
            .generations()
            .filter(|&generation| generation != newest)
        {
            older.push(key(generation)?);
        }
        older.sort_by_key(|(generation, _)| std::cmp::Reverse(*generation));
        Ok(KeyedHasher {
            newest: key(newest)?,
            older,
        })
    }
}
