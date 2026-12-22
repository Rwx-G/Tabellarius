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
/// The certificates that others took the place of, without a name they have.
const KEPT_CERTIFICATES: &str = "acme_kept_certificates";
/// The order of each group that waits for DNS records.
const ORDERS: &str = "acme_orders";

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

/// Deletes a certificate kept beside the one that took its place, with its
/// key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveKeptCertificate {
    /// As in [`RemoveCertificate`].
    pub domain: Option<String>,
    /// As in [`RemoveCertificate`].
    pub part: i64,
    /// As in [`StoreCertificate`].
    pub issued_at_unix_ms: i64,
}

/// A DNS record that answers a DNS-01 challenge (RFC 8555, section 8.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// The name it is about, without the label of the challenge.
    pub host: String,
    /// The text to publish. It is public, and what it is made from is not
    /// stored.
    pub value: String,
}

/// Stores the order of a group that waits until its DNS records are
/// published, in the place of the one before: a server that stops in between
/// asks for the same records again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreOrder {
    /// As in [`StoreCertificate`].
    pub domain: Option<String>,
    /// As in [`StoreCertificate`].
    pub part: u32,
    /// The URL of the directory of the certification authority it is at.
    pub directory: String,
    /// Its own URL.
    pub url: String,
    /// The names it is for.
    pub names: Vec<String>,
    /// The records it waits for.
    pub records: Vec<DnsRecord>,
    /// When it was made, UTC Unix milliseconds.
    pub made_at_unix_ms: i64,
    /// Whether it follows one whose records nobody published in time, so that
    /// what may be published is of no use.
    pub replaces_records: bool,
}

/// Deletes the order of a group, which waits no more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOrder {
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
    /// Variant 7. Keeps a certificate another one takes the place of: it
    /// serves the names the other one lacks until it expires.
    KeepCertificate(StoreCertificate),
    /// Variant 8.
    RemoveKeptCertificate(RemoveKeptCertificate),
    /// Variant 9.
    StoreOrder(StoreOrder),
    /// Variant 10.
    RemoveOrder(RemoveOrder),
}

impl StoreOrder {
    /// The column of its records.
    fn stored_records(&self) -> String {
        let records = self.records.iter();
        let records: Vec<_> = records
            .map(|record| format!("{} {}", record.host, record.value))
            .collect();
        records.join("\n")
    }

    /// The records of that column; nothing when it is none.
    pub(crate) fn records_of(column: &str) -> Option<Vec<DnsRecord>> {
        let record = |line: &str| {
            let (host, value) = line.split_once(' ')?;
            Some(DnsRecord {
                host: host.to_owned(),
                value: value.to_owned(),
            })
        };
        column.lines().map(record).collect()
    }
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

/// Runs `statement` with the columns of `certificate`, which both tables of
/// them take in one order.
fn store_row(
    tx: &Tx<'_>,
    statement: &str,
    certificate: &StoreCertificate,
) -> Result<usize, TxError> {
    tx.execute(
        statement,
        (
            stored_domain(certificate.domain.as_ref()),
            certificate.part,
            certificate.names.join(" "),
            &certificate.key_type,
            certificate.key_generation,
            &certificate.sealed_key,
            &certificate.chain,
            &certificate.directory,
            certificate.issued_at_unix_ms,
        ),
    )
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
        variant(7, "KeepCertificate", StorageEffect::Grows),
        variant(8, "RemoveKeptCertificate", StorageEffect::DoesNotGrow),
        variant(9, "StoreOrder", StorageEffect::Grows),
        variant(10, "RemoveOrder", StorageEffect::DoesNotGrow),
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
        Table {
            name: KEPT_CERTIFICATES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE acme_kept_certificates (
                         domain TEXT NOT NULL,
                         part INTEGER NOT NULL,
                         names TEXT NOT NULL,
                         key_type TEXT NOT NULL,
                         key_generation INTEGER NOT NULL,
                         sealed_key BLOB NOT NULL,
                         chain TEXT NOT NULL,
                         directory TEXT NOT NULL,
                         issued_at INTEGER NOT NULL,
                         PRIMARY KEY (domain, part, issued_at)
                     ) STRICT;",
            keyed_hash: Some(SEALED_UNDER),
        },
        Table {
            name: ORDERS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE acme_orders (
                         domain TEXT NOT NULL,
                         part INTEGER NOT NULL,
                         directory TEXT NOT NULL,
                         url TEXT NOT NULL,
                         names TEXT NOT NULL,
                         records TEXT NOT NULL,
                         made_at INTEGER NOT NULL,
                         replaces_records INTEGER NOT NULL,
                         PRIMARY KEY (domain, part)
                     ) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        of_the_server(ACCOUNTS),
        of_the_server(CERTIFICATES),
        of_the_server(ATTEMPTS),
        of_the_server(KEPT_CERTIFICATES),
        of_the_server(ORDERS),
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
            AcmeOp::KeepCertificate(_) => 7,
            AcmeOp::RemoveKeptCertificate(_) => 8,
            AcmeOp::StoreOrder(_) => 9,
            AcmeOp::RemoveOrder(_) => 10,
        }
    }

    fn encode(op: &AcmeOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AcmeOp::StoreAccount(payload) => encode_payload(payload),
            AcmeOp::StoreCertificate(payload) | AcmeOp::KeepCertificate(payload) => {
                encode_payload(payload)
            }
            AcmeOp::RemoveCertificate(payload) => encode_payload(payload),
            AcmeOp::RemoveAccount(payload) => encode_payload(payload),
            AcmeOp::StoreAttempt(payload) => encode_payload(payload),
            AcmeOp::RemoveAttempt(payload) => encode_payload(payload),
            AcmeOp::RemoveKeptCertificate(payload) => encode_payload(payload),
            AcmeOp::StoreOrder(payload) => encode_payload(payload),
            AcmeOp::RemoveOrder(payload) => encode_payload(payload),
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
            (7, 1) => decode_payload(payload).map(AcmeOp::KeepCertificate),
            (8, 1) => decode_payload(payload).map(AcmeOp::RemoveKeptCertificate),
            (9, 1) => decode_payload(payload).map(AcmeOp::StoreOrder),
            (10, 1) => decode_payload(payload).map(AcmeOp::RemoveOrder),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AcmeOp, prepare: &mut Prepare<'_>) -> Result<AcmeOp, AcmeError> {
        let sealed_under = match &op {
            AcmeOp::StoreAccount(store) => Some(store.key_generation),
            AcmeOp::StoreCertificate(store) | AcmeOp::KeepCertificate(store) => {
                Some(store.key_generation)
            }
            AcmeOp::RemoveCertificate(_)
            | AcmeOp::RemoveAccount(_)
            | AcmeOp::StoreAttempt(_)
            | AcmeOp::RemoveAttempt(_)
            | AcmeOp::RemoveKeptCertificate(_)
            | AcmeOp::StoreOrder(_)
            | AcmeOp::RemoveOrder(_) => None,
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
            AcmeOp::StoreCertificate(store) => store_row(
                tx,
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
                store,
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
            AcmeOp::KeepCertificate(keep) => store_row(
                tx,
                "INSERT INTO acme_kept_certificates
                     (domain, part, names, key_type, key_generation, sealed_key, chain, directory,
                      issued_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (domain, part, issued_at) DO UPDATE SET
                     names = excluded.names,
                     key_type = excluded.key_type,
                     key_generation = excluded.key_generation,
                     sealed_key = excluded.sealed_key,
                     chain = excluded.chain,
                     directory = excluded.directory",
                keep,
            )?,
            AcmeOp::RemoveKeptCertificate(remove) => tx.execute(
                "DELETE FROM acme_kept_certificates
                 WHERE domain = ?1 AND part = ?2 AND issued_at = ?3",
                (
                    stored_domain(remove.domain.as_ref()),
                    remove.part,
                    remove.issued_at_unix_ms,
                ),
            )?,
            AcmeOp::StoreOrder(store) => tx.execute(
                "INSERT INTO acme_orders
                     (domain, part, directory, url, names, records, made_at, replaces_records)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (domain, part) DO UPDATE SET
                     directory = excluded.directory,
                     url = excluded.url,
                     names = excluded.names,
                     records = excluded.records,
                     made_at = excluded.made_at,
                     replaces_records = excluded.replaces_records",
                (
                    stored_domain(store.domain.as_ref()),
                    store.part,
                    &store.directory,
                    &store.url,
                    store.names.join(" "),
                    store.stored_records(),
                    store.made_at_unix_ms,
                    store.replaces_records,
                ),
            )?,
            AcmeOp::RemoveOrder(remove) => tx.execute(
                "DELETE FROM acme_orders WHERE domain = ?1 AND part = ?2",
                (stored_domain(remove.domain.as_ref()), remove.part),
            )?,
        };
        Ok(())
    }

    fn golden_samples() -> Vec<AcmeOp> {
        let directory = "https://acme.example.com/directory".to_owned();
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
            AcmeOp::KeepCertificate(StoreCertificate {
                domain: Some("example.org".to_owned()),
                part: 1,
                names: vec!["imap.example.org".to_owned()],
                key_type: SigningKeyType::EcdsaP384.name().to_owned(),
                key_generation: 1,
                sealed_key: vec![7, 8, 9],
                chain: "-----BEGIN CERTIFICATE-----\n".to_owned(),
                directory: directory.clone(),
                issued_at_unix_ms: 1_796_515_200_000,
            }),
            AcmeOp::RemoveKeptCertificate(RemoveKeptCertificate {
                domain: Some("example.org".to_owned()),
                part: 1,
                issued_at_unix_ms: 1_796_515_200_000,
            }),
            AcmeOp::StoreOrder(StoreOrder {
                domain: Some("example.org".to_owned()),
                part: 1,
                directory,
                url: "https://acme.example.com/order/1".to_owned(),
                names: vec![
                    "imap.example.org".to_owned(),
                    "mta-sts.example.org".to_owned(),
                ],
                records: vec![DnsRecord {
                    host: "imap.example.org".to_owned(),
                    value: "gfj9Xq...Rg85nM".to_owned(),
                }],
                made_at_unix_ms: 1_796_515_200_000,
                replaces_records: true,
            }),
            AcmeOp::RemoveOrder(RemoveOrder {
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
    fn the_records_of_an_order_are_read_back_from_their_column() {
        let record = |host: &str, value: &str| DnsRecord {
            host: host.to_owned(),
            value: value.to_owned(),
        };
        let records = vec![
            record("a.example.org", "x"),
            record("b.example.org", "y_-9"),
        ];
        let order = StoreOrder {
            domain: None,
            part: 0,
            directory: String::new(),
            url: String::new(),
            names: Vec::new(),
            records: records.clone(),
            made_at_unix_ms: 0,
            replaces_records: false,
        };
        let column = order.stored_records();
        assert_eq!(StoreOrder::records_of(&column), Some(records));
        assert_eq!(StoreOrder::records_of("a.example.org"), None);
    }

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
