//! What `global.db` holds of the family, read and written.

use std::collections::BTreeMap;
use std::sync::Arc;

use tabellarius_crypto::{KeyGeneration, SigningKey, SigningKeyType};
use tabellarius_store::{Batch, DatabaseName, SealedSigningKey, Store, StoreError};
use tabellarius_tls::{Certificate, ChainError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::host::DomainName;

use crate::groups::GroupId;
use crate::{
    AcmeFamily, AcmeOp, AttemptOutcome, RemoveAccount, RemoveAttempt, RemoveCertificate,
    StoreAccount, StoreAttempt, StoreCertificate,
};

/// The certificate of a group, with its key.
pub(crate) struct Held {
    pub(crate) names: Vec<DomainName>,
    pub(crate) key: Arc<SigningKey>,
    pub(crate) row: HeldRow,
    pub(crate) chain: String,
    pub(crate) certificate: Certificate,
    /// The directory of the certification authority it comes from.
    pub(crate) directory: String,
    pub(crate) issued_at_unix_ms: i64,
}

/// What the store has of a certificate in use.
pub(crate) enum HeldRow {
    /// Its row, which seals the key under this generation.
    Stored(KeyGeneration),
    /// Nothing yet. The attempt that gave it is committed with it.
    Pending(StoreAttempt),
}

/// Why a stored certificate cannot be used.
#[derive(Debug, thiserror::Error)]
enum Unusable {
    #[error("its group cannot be read")]
    Group,
    #[error("its names cannot be read")]
    Names,
    #[error("the generation of its key cannot be read")]
    Generation,
    #[error("its key cannot be opened: {0}")]
    Key(#[source] StoreError),
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// A row, each column in whatever type it has.
struct Row {
    domain: String,
    part: i64,
    names: String,
    key_generation: i64,
    sealed_key: Vec<u8>,
    chain: String,
    directory: String,
    issued_at_unix_ms: i64,
}

/// The certificates of a store.
#[derive(Default)]
pub(crate) struct Certificates {
    pub(crate) held: BTreeMap<GroupId, Held>,
    /// The last attempt for each group.
    pub(crate) attempts: BTreeMap<GroupId, StoreAttempt>,
    /// What deletes the rows that cannot be used: a key among them would
    /// keep its generation from retiring for good.
    pub(crate) unusable: Vec<AcmeOp>,
}

/// The certificates `store` holds. One that cannot be used is logged: its
/// group is ordered again.
pub(crate) async fn certificates(store: &Store) -> Result<Certificates, StoreError> {
    let (rows, attempts) = store
        .read(DatabaseName::Global, |connection| {
            let rows = connection
                .prepare(
                    "SELECT domain, part, names, key_generation, sealed_key, chain, directory,
                            issued_at
                     FROM acme_certificates ORDER BY domain, part",
                )?
                .query_map([], |row| {
                    // One column that cannot be read costs its row alone.
                    let read = || {
                        Some(Row {
                            domain: row.get(0).ok()?,
                            part: row.get(1).ok()?,
                            names: row.get(2).ok()?,
                            key_generation: row.get(3).ok()?,
                            sealed_key: row.get(4).ok()?,
                            chain: row.get(5).ok()?,
                            directory: row.get(6).ok()?,
                            issued_at_unix_ms: row.get(7).ok()?,
                        })
                    };
                    Ok(read())
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let attempts = connection
                .prepare("SELECT domain, part, directory, at, outcome, error FROM acme_attempts")?
                .query_map([], |row| {
                    let read = || {
                        Some(ReadAttempt {
                            domain: row.get(0).ok()?,
                            part: row.get(1).ok()?,
                            directory: row.get(2).ok()?,
                            at_unix_ms: row.get(3).ok()?,
                            outcome: row.get(4).ok()?,
                            error: row.get(5).ok()?,
                        })
                    };
                    Ok(read())
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok((rows, attempts))
        })
        .await?;
    let mut certificates = Certificates::default();
    for row in rows {
        let Some(row) = row else {
            tracing::error!("a stored certificate cannot be read and is ignored");
            continue;
        };
        let (domain, part) = (row.domain.clone(), row.part);
        let opened = GroupId::from_stored(&row.domain, row.part)
            .ok_or(Unusable::Group)
            .and_then(|id| Ok((id.clone(), open(store, &id, row)?)));
        match opened {
            Ok((id, held)) => {
                certificates.held.insert(id, held);
            }
            Err(reason) => {
                tracing::error!(
                    domain,
                    part,
                    "a stored certificate cannot be used and is deleted: {reason}"
                );
                certificates
                    .unusable
                    .push(remove_certificate(&domain, part));
            }
        }
    }
    for row in attempts.into_iter().flatten() {
        match GroupId::from_stored(&row.domain, row.part) {
            Some(id) => {
                let attempt = StoreAttempt {
                    domain: id.stored_domain(),
                    part: id.part,
                    directory: row.directory,
                    at_unix_ms: row.at_unix_ms,
                    outcome: AttemptOutcome::from_stored(&row.outcome, row.error),
                };
                certificates.attempts.insert(id, attempt);
            }
            None => certificates
                .unusable
                .push(AcmeOp::RemoveAttempt(RemoveAttempt {
                    domain: domain_of_row(&row.domain),
                    part: row.part,
                })),
        }
    }
    Ok(certificates)
}

/// A row of the attempts.
struct ReadAttempt {
    domain: String,
    part: i64,
    directory: String,
    at_unix_ms: i64,
    outcome: String,
    error: Option<String>,
}

fn domain_of_row(domain: &str) -> Option<String> {
    (!domain.is_empty()).then(|| domain.to_owned())
}

fn remove_certificate(domain: &str, part: i64) -> AcmeOp {
    AcmeOp::RemoveCertificate(RemoveCertificate {
        domain: domain_of_row(domain),
        part,
    })
}

/// What deletes the certificate of the group `id`.
pub(crate) fn certificate_removal(id: &GroupId) -> AcmeOp {
    let domain = id.domain.as_ref().map_or("", DomainName::as_str);
    remove_certificate(domain, id.part.into())
}

/// What deletes the last attempt of the group `id`.
pub(crate) fn attempt_removal(id: &GroupId) -> AcmeOp {
    AcmeOp::RemoveAttempt(RemoveAttempt {
        domain: id.stored_domain(),
        part: id.part.into(),
    })
}

fn open(store: &Store, id: &GroupId, row: Row) -> Result<Held, Unusable> {
    let names = row
        .names
        .split(' ')
        .map(DomainName::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Unusable::Names)?;
    let generation = generation(row.key_generation).ok_or(Unusable::Generation)?;
    let key = store
        .open_signing_key(&row.sealed_key, &certificate_context(id))
        .map(Arc::new)
        .map_err(Unusable::Key)?;
    let certificate = Certificate::from_chain(row.chain.as_bytes(), Arc::clone(&key), &names)?;
    Ok(Held {
        names,
        key,
        row: HeldRow::Stored(generation),
        chain: row.chain,
        certificate,
        directory: row.directory,
        issued_at_unix_ms: row.issued_at_unix_ms,
    })
}

fn generation(stored: i64) -> Option<KeyGeneration> {
    KeyGeneration::new(u32::try_from(stored).ok()?).ok()
}

/// The row a certificate key is bound to.
pub(crate) fn certificate_context(id: &GroupId) -> Vec<u8> {
    let domain = id.domain.as_ref().map_or("", DomainName::as_str);
    format!("acme_certificates\0{domain}\0{}", id.part).into_bytes()
}

/// The row an account key is bound to.
pub(crate) fn account_context(directory: &str) -> Vec<u8> {
    format!("acme_accounts\0{directory}").into_bytes()
}

/// Commits the certificate of the group `id`, its chain and its sealed key
/// in one op, sealed under the newest generation, and with it the attempt
/// that gave it when it was not stored before.
pub(crate) async fn store_certificate(
    store: &Store,
    id: &GroupId,
    held: &mut Held,
    now_unix_ms: i64,
) -> Result<(), StoreError> {
    let SealedSigningKey { generation, sealed } =
        store.seal_signing_key(&held.key, &certificate_context(id))?;
    let op = AcmeOp::StoreCertificate(StoreCertificate {
        domain: id.stored_domain(),
        part: id.part,
        names: held
            .names
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect(),
        key_type: held.key.key_type().name().to_owned(),
        key_generation: generation.get(),
        sealed_key: sealed,
        chain: held.chain.clone(),
        directory: held.directory.clone(),
        issued_at_unix_ms: held.issued_at_unix_ms,
    });
    let attempt = match &held.row {
        HeldRow::Stored(_) => None,
        HeldRow::Pending(attempt) => Some(AcmeOp::StoreAttempt(attempt.clone())),
    };
    submit(store, [op].into_iter().chain(attempt), now_unix_ms).await?;
    held.row = HeldRow::Stored(generation);
    Ok(())
}

/// The key of the account at the certification authority of `directory`:
/// made and committed when there is none, so that whatever happens next the
/// account is never lost.
pub(crate) async fn account_key(
    store: &Store,
    directory: &str,
    now_unix_ms: i64,
) -> Result<SigningKey, StoreError> {
    let asked = directory.to_owned();
    let sealed: Option<Vec<u8>> = store
        .read(DatabaseName::Global, move |connection| {
            connection
                .prepare("SELECT sealed_key FROM acme_accounts WHERE directory = ?1")?
                .query_map([asked], |row| row.get(0))?
                .next()
                .transpose()
        })
        .await?;
    if let Some(sealed) = sealed {
        match store.open_signing_key(&sealed, &account_context(directory)) {
            Ok(key) => return Ok(key),
            Err(reason) => tracing::error!(
                directory,
                "the stored key of the ACME account cannot be used, another account is made: {reason}"
            ),
        }
    }
    new_account_key(store, directory, now_unix_ms).await
}

/// Another key for an account at the certification authority of
/// `directory`, committed in the place of the one before.
pub(crate) async fn new_account_key(
    store: &Store,
    directory: &str,
    now_unix_ms: i64,
) -> Result<SigningKey, StoreError> {
    // The one type of key every ACME server knows (RFC 8555, section 6.2).
    let key = SigningKey::generate(SigningKeyType::EcdsaP256).map_err(StoreError::Key)?;
    store_account(store, directory, &key, now_unix_ms).await?;
    Ok(key)
}

async fn store_account(
    store: &Store,
    directory: &str,
    key: &SigningKey,
    now_unix_ms: i64,
) -> Result<(), StoreError> {
    let SealedSigningKey { generation, sealed } =
        store.seal_signing_key(key, &account_context(directory))?;
    let op = AcmeOp::StoreAccount(StoreAccount {
        directory: directory.to_owned(),
        key_generation: generation.get(),
        sealed_key: sealed,
    });
    submit(store, [op], now_unix_ms).await
}

/// Seals every account key that is under another generation than `newest`
/// again, so that one can retire. One that does not open is deleted: no
/// generation opens it, and an account is made again when it is needed.
pub(crate) async fn reseal_accounts(
    store: &Store,
    newest: KeyGeneration,
    now_unix_ms: i64,
) -> Result<(), StoreError> {
    let others: Vec<(String, Vec<u8>)> = store
        .read(DatabaseName::Global, move |connection| {
            connection
                .prepare(
                    "SELECT directory, sealed_key FROM acme_accounts WHERE key_generation <> ?1",
                )?
                .query_map([newest.get()], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .await?;
    for (directory, sealed) in others {
        match store.open_signing_key(&sealed, &account_context(&directory)) {
            Ok(key) => store_account(store, &directory, &key, now_unix_ms).await?,
            Err(reason) => {
                tracing::error!(
                    directory,
                    "the stored key of an ACME account cannot be used and is deleted: {reason}"
                );
                let op = AcmeOp::RemoveAccount(RemoveAccount { directory });
                submit(store, [op], now_unix_ms).await?;
            }
        }
    }
    Ok(())
}

/// Commits `ops`, all of them or none.
pub(crate) async fn submit(
    store: &Store,
    ops: impl IntoIterator<Item = AcmeOp>,
    now_unix_ms: i64,
) -> Result<(), StoreError> {
    let actor = Actor::new(Principal::System);
    let mut batch = Batch::new(actor, Origin::System, now_unix_ms);
    for op in ops {
        batch.push::<AcmeFamily>(op);
    }
    store.submit(DatabaseName::Global, batch).await.map(drop)
}
