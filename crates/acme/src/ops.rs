//! The `acme` op family and its tables in `global.db`.

use serde::{Deserialize, Serialize};
use tabellarius_crypto::{CryptoError, KeyGeneration, SigningKeyType};
use tabellarius_store::{
    CodecError, DatabaseKind, KeyedHashColumns, OpFamily, Prepare, StorageEffect, Table,
    TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};

/// The account at each certification authority.
const ACCOUNTS: &str = "acme_accounts";
/// The certificate of each group.
const CERTIFICATES: &str = "acme_certificates";
/// The last attempt at a certificate for each group.
const ATTEMPTS: &str = "acme_attempts";

const SEALED_UNDER: KeyedHashColumns = KeyedHashColumns {
    generation: "key_generation",
    expires_at: None,
};

/// Why an op of the family failed.
#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The key generation an op names cannot exist.
    #[error(transparent)]
    Generation(#[from] CryptoError),
}

/// Stores the key of the account at a certification authority, in the place
/// of the one before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreAccount {
    /// The URL of the directory of the certification authority.
    pub directory: String,
    /// The server DEK generation the key is sealed under.
    pub key_generation: u32,
    /// The sealed key.
    pub sealed_key: Vec<u8>,
}

/// Stores the certificate of a group with its chain and its key, in the
/// place of the one before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreCertificate {
    /// The Hosted domain whose names the group has; none for the names of
    /// the server itself.
    pub domain: Option<String>,
    /// Which of the groups of these names it is, from 0.
    pub part: u32,
    /// The names of the certificate.
    pub names: Vec<String>,
    /// The type of its key, by its stored name.
    pub key_type: String,
    /// The server DEK generation the key is sealed under.
    pub key_generation: u32,
    /// The sealed key.
    pub sealed_key: Vec<u8>,
    /// The certificate and its chain, as the certification authority sent
    /// them.
    pub chain: String,
    /// The URL of the directory of that certification authority.
    pub directory: String,
    /// When it was issued, UTC Unix milliseconds.
    pub issued_at_unix_ms: i64,
}

/// Deletes a certificate with its key: that of a group that is no more, or
/// one that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveCertificate {
    /// As in [`StoreCertificate`], or what the row holds in its place.
    pub domain: Option<String>,
    /// As in [`StoreCertificate`], or what the row holds in its place.
    pub part: i64,
}

/// Deletes the key of an account that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveAccount {
    /// As in [`StoreAccount`].
    pub directory: String,
}

/// What came of an attempt at a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptOutcome {
    /// Nothing yet: the server that began it may have stopped.
    Begun,
    /// A certificate with every name asked for.
    Obtained,
    /// A certificate without the names the certification authority refused.
    ObtainedInPart,
    /// None, for the reason held. It does not name the contact.
    Failed(String),
}

/// Stores the last attempt at a certificate for a group: before it is made,
/// so that a server that stops in the middle does not make it again at each
/// start, and once it ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreAttempt {
    /// As in [`StoreCertificate`].
    pub domain: Option<String>,
    /// As in [`StoreCertificate`].
    pub part: u32,
    /// The URL of the directory of the certification authority asked.
    pub directory: String,
    /// When it began, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// What came of it.
    pub outcome: AttemptOutcome,
}

/// Deletes the last attempt of a group that is no more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveAttempt {
    /// As in [`RemoveCertificate`].
    pub domain: Option<String>,
    /// As in [`RemoveCertificate`].
    pub part: i64,
}

/// The ops of [`AcmeFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcmeOp {
    /// Variant 1.
    StoreAccount(StoreAccount),
    /// Variant 2.
    StoreCertificate(StoreCertificate),
    /// Variant 3.
    RemoveCertificate(RemoveCertificate),
    /// Variant 4.
    RemoveAccount(RemoveAccount),
    /// Variant 5.
    StoreAttempt(StoreAttempt),
    /// Variant 6.
    RemoveAttempt(RemoveAttempt),
}

impl AttemptOutcome {
    /// Its columns: what it is, and the reason of a failure.
    fn stored(&self) -> (&'static str, Option<&str>) {
        match self {
            AttemptOutcome::Begun => ("begun", None),
            AttemptOutcome::Obtained => ("obtained", None),
            AttemptOutcome::ObtainedInPart => ("obtained-in-part", None),
            AttemptOutcome::Failed(reason) => ("failed", Some(reason)),
        }
    }

    /// The outcome of the columns `outcome` and `error`. What another build
    /// wrote is taken for an attempt that did not end.
    pub(crate) fn from_stored(outcome: &str, error: Option<String>) -> Self {
        match (outcome, error) {
            ("obtained", _) => AttemptOutcome::Obtained,
            ("obtained-in-part", _) => AttemptOutcome::ObtainedInPart,
            ("failed", Some(reason)) => AttemptOutcome::Failed(reason),
            _ => AttemptOutcome::Begun,
        }
    }
}

/// The family owning the certificates and the accounts they come from.
pub struct AcmeFamily;

const fn variant(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Global,
        storage,
        derived: &[],
    }
}

/// Names of hosts and keys of the server: nothing about a person. The
/// contact given to a certification authority is a setting, not kept here.
const fn of_the_server(table: &'static str) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    }
}

/// A `domain` column: a table key cannot be NULL.
fn stored_domain(domain: Option<&String>) -> &str {
    domain.map_or("", String::as_str)
}

impl OpFamily for AcmeFamily {
    const ID: FamilyId = FamilyId::ACME;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "StoreAccount", StorageEffect::Grows),
        variant(2, "StoreCertificate", StorageEffect::Grows),
        variant(3, "RemoveCertificate", StorageEffect::DoesNotGrow),
        variant(4, "RemoveAccount", StorageEffect::DoesNotGrow),
        variant(5, "StoreAttempt", StorageEffect::Grows),
        variant(6, "RemoveAttempt", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: ACCOUNTS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE acme_accounts (
                         directory TEXT PRIMARY KEY NOT NULL,
                         key_generation INTEGER NOT NULL,
                         sealed_key BLOB NOT NULL
                     ) STRICT;",
            keyed_hash: Some(SEALED_UNDER),
        },
        Table {
            name: CERTIFICATES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE acme_certificates (
                         domain TEXT NOT NULL,
                         part INTEGER NOT NULL,
                         names TEXT NOT NULL,
                         key_type TEXT NOT NULL,
                         key_generation INTEGER NOT NULL,
                         sealed_key BLOB NOT NULL,
                         chain TEXT NOT NULL,
                         directory TEXT NOT NULL,
                         issued_at INTEGER NOT NULL,
                         PRIMARY KEY (domain, part)
                     ) STRICT;",
            keyed_hash: Some(SEALED_UNDER),
        },
        Table {
            name: ATTEMPTS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE acme_attempts (
                         domain TEXT NOT NULL,
                         part INTEGER NOT NULL,
                         directory TEXT NOT NULL,
                         at INTEGER NOT NULL,
                         outcome TEXT NOT NULL,
                         error TEXT,
                         PRIMARY KEY (domain, part)
                     ) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        of_the_server(ACCOUNTS),
        of_the_server(CERTIFICATES),
        of_the_server(ATTEMPTS),
    ];

    type Op = AcmeOp;
    type Error = AcmeError;

    fn variant(op: &AcmeOp) -> u16 {
        match op {
            AcmeOp::StoreAccount(_) => 1,
            AcmeOp::StoreCertificate(_) => 2,
            AcmeOp::RemoveCertificate(_) => 3,
            AcmeOp::RemoveAccount(_) => 4,
            AcmeOp::StoreAttempt(_) => 5,
            AcmeOp::RemoveAttempt(_) => 6,
        }
    }

    fn encode(op: &AcmeOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AcmeOp::StoreAccount(payload) => encode_payload(payload),
            AcmeOp::StoreCertificate(payload) => encode_payload(payload),
            AcmeOp::RemoveCertificate(payload) => encode_payload(payload),
            AcmeOp::RemoveAccount(payload) => encode_payload(payload),
            AcmeOp::StoreAttempt(payload) => encode_payload(payload),
            AcmeOp::RemoveAttempt(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<AcmeOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(AcmeOp::StoreAccount),
            (2, 1) => decode_payload(payload).map(AcmeOp::StoreCertificate),
            (3, 1) => decode_payload(payload).map(AcmeOp::RemoveCertificate),
            (4, 1) => decode_payload(payload).map(AcmeOp::RemoveAccount),
            (5, 1) => decode_payload(payload).map(AcmeOp::StoreAttempt),
            (6, 1) => decode_payload(payload).map(AcmeOp::RemoveAttempt),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AcmeOp, prepare: &mut Prepare<'_>) -> Result<AcmeOp, AcmeError> {
        let sealed_under = match &op {
            AcmeOp::StoreAccount(store) => Some(store.key_generation),
            AcmeOp::StoreCertificate(store) => Some(store.key_generation),
            AcmeOp::RemoveCertificate(_)
            | AcmeOp::RemoveAccount(_)
            | AcmeOp::StoreAttempt(_)
            | AcmeOp::RemoveAttempt(_) => None,
        };
        if let Some(generation) = sealed_under {
            prepare.check_server_generation(KeyGeneration::new(generation)?)?;
        }
        Ok(op)
    }

    fn apply(op: &AcmeOp, tx: &Tx<'_>) -> Result<(), AcmeError> {
        match op {
            AcmeOp::StoreAccount(store) => tx.execute(
                "INSERT INTO acme_accounts (directory, key_generation, sealed_key)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT (directory) DO UPDATE SET
                     key_generation = excluded.key_generation,
                     sealed_key = excluded.sealed_key",
                (&store.directory, store.key_generation, &store.sealed_key),
            )?,
            AcmeOp::StoreCertificate(store) => tx.execute(
                "INSERT INTO acme_certificates
                     (domain, part, names, key_type, key_generation, sealed_key, chain, directory,
                      issued_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (domain, part) DO UPDATE SET
                     names = excluded.names,
                     key_type = excluded.key_type,
                     key_generation = excluded.key_generation,
                     sealed_key = excluded.sealed_key,
                     chain = excluded.chain,
                     directory = excluded.directory,
                     issued_at = excluded.issued_at",
                (
                    stored_domain(store.domain.as_ref()),
                    store.part,
                    store.names.join(" "),
                    &store.key_type,
                    store.key_generation,
                    &store.sealed_key,
                    &store.chain,
                    &store.directory,
                    store.issued_at_unix_ms,
                ),
            )?,
            AcmeOp::RemoveCertificate(remove) => tx.execute(
                "DELETE FROM acme_certificates WHERE domain = ?1 AND part = ?2",
                (stored_domain(remove.domain.as_ref()), remove.part),
            )?,
            AcmeOp::RemoveAccount(remove) => tx.execute(
                "DELETE FROM acme_accounts WHERE directory = ?1",
                (&remove.directory,),
            )?,
            AcmeOp::StoreAttempt(store) => {
                let (outcome, error) = store.outcome.stored();
                tx.execute(
                    "INSERT INTO acme_attempts (domain, part, directory, at, outcome, error)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (domain, part) DO UPDATE SET
                         directory = excluded.directory,
                         at = excluded.at,
                         outcome = excluded.outcome,
                         error = excluded.error",
                    (
                        stored_domain(store.domain.as_ref()),
                        store.part,
                        &store.directory,
                        store.at_unix_ms,
                        outcome,
                        error,
                    ),
                )?
            }
            AcmeOp::RemoveAttempt(remove) => tx.execute(
                "DELETE FROM acme_attempts WHERE domain = ?1 AND part = ?2",
                (stored_domain(remove.domain.as_ref()), remove.part),
            )?,
        };
        Ok(())
    }

    fn golden_samples() -> Vec<AcmeOp> {
        vec![
            AcmeOp::StoreAccount(StoreAccount {
                directory: "https://acme.example.com/directory".to_owned(),
                key_generation: 1,
                sealed_key: vec![1, 2, 3],
            }),
            AcmeOp::StoreCertificate(StoreCertificate {
                domain: Some("example.org".to_owned()),
                part: 1,
                names: vec![
                    "autoconfig.example.org".to_owned(),
                    "mta-sts.example.org".to_owned(),
                ],
                key_type: SigningKeyType::EcdsaP256.name().to_owned(),
                key_generation: 1,
                sealed_key: vec![4, 5, 6],
                chain: "-----BEGIN CERTIFICATE-----\n".to_owned(),
                directory: "https://acme.example.com/directory".to_owned(),
                issued_at_unix_ms: 1_796_515_200_000,
            }),
            AcmeOp::RemoveCertificate(RemoveCertificate {
                domain: None,
                part: 0,
            }),
            AcmeOp::RemoveAccount(RemoveAccount {
                directory: "https://acme.example.com/directory".to_owned(),
            }),
            AcmeOp::StoreAttempt(StoreAttempt {
                domain: Some("example.org".to_owned()),
                part: 1,
                directory: "https://acme.example.com/directory".to_owned(),
                at_unix_ms: 1_796_515_200_000,
                outcome: AttemptOutcome::Failed("no address".to_owned()),
            }),
            AcmeOp::RemoveAttempt(RemoveAttempt {
                domain: Some("example.org".to_owned()),
                part: 1,
            }),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_outcome_is_read_back_from_its_columns() {
        for outcome in [
            AttemptOutcome::Begun,
            AttemptOutcome::Obtained,
            AttemptOutcome::ObtainedInPart,
            AttemptOutcome::Failed("why".to_owned()),
        ] {
            let (kind, error) = outcome.stored();
            let read = AttemptOutcome::from_stored(kind, error.map(str::to_owned));
            assert_eq!(read, outcome);
        }
        assert_eq!(
            AttemptOutcome::from_stored("of another build", None),
            AttemptOutcome::Begun
        );
    }
}
