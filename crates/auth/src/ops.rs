//! The `auth` op family, its tables in `global.db` and its journal.

use std::fmt;
use std::num::NonZeroU64;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tabellarius_crypto::{CryptoError, KeyGeneration, MAC_TAG_LEN};
use tabellarius_store::{
    CodecError, DatabaseKind, JournalTable, KeyedHashColumns, OpFamily, Prepare, StorageEffect,
    Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::ACTIVATION_LINK_ISSUED_AHEAD_MAX;

/// The password hash of each account that has one.
pub(crate) const PASSWORDS: &str = "auth_passwords";
/// What each account proves its second factor with.
pub(crate) const SECOND_FACTORS: &str = "auth_second_factors";
/// The pending Activation link of each account that has one.
pub(crate) const ACTIVATION_LINKS: &str = "auth_activation_links";
/// The sign-ins.
pub(crate) const SIGN_INS: &str = "auth_sign_ins";

/// Why an op of the family failed, or a write to its journal.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The link is no longer there, or is no longer good.
    #[error("the Activation link is not good any more")]
    LinkGone,
    /// The password was changed since it was verified.
    #[error("the password is another one than the one that was verified")]
    PasswordChanged,
    /// A replacement of a hash does not say which one it replaces.
    #[error("the replacement of a password hash names no hash that was verified")]
    NothingVerified,
    /// The key of the pseudonyms of the journal cannot be drawn.
    #[error("the key of the pseudonyms cannot be drawn: {0}")]
    Key(#[from] CryptoError),
}

/// What an account is, as far as signing in goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalType {
    /// Who has a Mailbox.
    User,
    /// Who administers the server.
    Administrator,
}

impl PrincipalType {
    /// Every type.
    pub const ALL: [PrincipalType; 2] = [PrincipalType::User, PrincipalType::Administrator];

    /// The code the tables and the ops hold.
    pub(crate) const fn code(self) -> u8 {
        match self {
            PrincipalType::User => 1,
            PrincipalType::Administrator => 2,
        }
    }

    /// The scope the links for this type are hashed in: the hash of one is
    /// found by the surface of its own type only.
    pub(crate) const fn link_scope(self) -> &'static [u8] {
        match self {
            PrincipalType::User => b"user",
            PrincipalType::Administrator => b"administrator",
        }
    }
}

/// What a second factor is proved with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecondFactorKind {
    /// The seed of the codes that change with time (RFC 6238).
    Totp,
    /// A code that works once, for who lost the seed.
    RecoveryCode,
}

impl SecondFactorKind {
    /// Every kind.
    pub const ALL: [SecondFactorKind; 2] = [SecondFactorKind::Totp, SecondFactorKind::RecoveryCode];

    /// The code the table and the ops hold.
    pub(crate) const fn code(self) -> u8 {
        match self {
            SecondFactorKind::Totp => 1,
            SecondFactorKind::RecoveryCode => 2,
        }
    }
}

/// Reads and writes a type by the codes of its values, never by their order.
macro_rules! by_code {
    ($type:ty) => {
        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_u8(self.code())
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let code = u8::deserialize(deserializer)?;
                Self::ALL
                    .into_iter()
                    .find(|value| value.code() == code)
                    .ok_or_else(|| D::Error::custom(format_args!("nothing has code {code}")))
            }
        }
    };
}

by_code!(PrincipalType);
by_code!(SecondFactorKind);

/// Gives an account an Activation link, in the place of the one it had.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueActivationLink {
    /// The account.
    pub account: AccountId,
    /// The type of principal it is for.
    pub principal: PrincipalType,
    /// The server DEK generation of `hash`.
    pub generation: u32,
    /// The keyed hash of the token.
    pub hash: [u8; MAC_TAG_LEN],
    /// When it was issued, UTC Unix milliseconds.
    pub issued_at_unix_ms: i64,
    /// When it stops working, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
}

/// Sets the password of an account and spends its Activation link.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemActivationLink {
    /// The account the link was found to be for.
    pub account: AccountId,
    /// The type of principal it was presented for.
    pub principal: PrincipalType,
    /// The server DEK generation of `hash`.
    pub generation: u32,
    /// The keyed hash of the token.
    pub hash: [u8; MAC_TAG_LEN],
    /// The hash of the new password, as a PHC string.
    pub password: String,
}

/// Replaces the hash of a password by another of the same password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacePasswordHash {
    /// The account.
    pub account: AccountId,
    /// The hash the password was verified against, which `prepare` compares
    /// with the one there is and does not log.
    pub verified: Option<String>,
    /// The new one, as a PHC string.
    pub password: String,
}

/// Deletes the Activation links that expired up to a time, and those issued
/// while the clock was ahead: they do not work, and would again once their
/// time comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneActivationLinks {
    /// The time, UTC Unix milliseconds, which the caller computed.
    pub expired_by_unix_ms: i64,
    /// The latest a link that works was issued, UTC Unix milliseconds.
    pub issued_by_unix_ms: i64,
}

/// Stores something an account proves its second factor with. No command
/// does so before epic 11: the format is here since the redemption of a link
/// has to leave these rows alone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSecondFactor {
    /// The account.
    pub account: AccountId,
    /// What it is.
    pub kind: SecondFactorKind,
    /// Its place among those of its kind.
    pub slot: u16,
    /// The server DEK generation `secret` is sealed or hashed under, if it
    /// is.
    pub generation: Option<u32>,
    /// What is stored of it.
    pub secret: Vec<u8>,
}

/// Deletes the password hash of an account, if it has one.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokePassword {
    /// The account.
    pub account: AccountId,
}

/// Shows which account the op is about, and nothing it holds of a
/// credential.
macro_rules! shows_its_account {
    ($($type:ident),+) => {$(
        impl fmt::Debug for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($type))
                    .field("account", &self.account)
                    .finish_non_exhaustive()
            }
        }
    )+};
}

shows_its_account!(
    IssueActivationLink,
    RedeemActivationLink,
    ReplacePasswordHash,
    StoreSecondFactor,
    RevokePassword
);

/// The ops of [`AuthFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthOp {
    /// Variant 1.
    IssueActivationLink(IssueActivationLink),
    /// Variant 2.
    RedeemActivationLink(RedeemActivationLink),
    /// Variant 3.
    ReplacePasswordHash(ReplacePasswordHash),
    /// Variant 4.
    PruneActivationLinks(PruneActivationLinks),
    /// Variant 5.
    StoreSecondFactor(StoreSecondFactor),
    /// Variant 6.
    RevokePassword(RevokePassword),
}

/// The family owning the credentials (AD-12).
pub struct AuthFamily;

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

const fn credentials(
    table: &'static str,
    retention: Retention,
    deletion: &'static [DeletionHook],
    residue: &'static str,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Credentials,
            retention,
            deletion,
        },
        residue: Some(OpLogResidue {
            what: residue,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

impl OpFamily for AuthFamily {
    const ID: FamilyId = FamilyId::AUTH;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "IssueActivationLink", StorageEffect::Grows),
        variant(2, "RedeemActivationLink", StorageEffect::Grows),
        variant(3, "ReplacePasswordHash", StorageEffect::Grows),
        variant(4, "PruneActivationLinks", StorageEffect::DoesNotGrow),
        variant(5, "StoreSecondFactor", StorageEffect::Grows),
        variant(6, "RevokePassword", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: PASSWORDS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE auth_passwords (
                         account INTEGER PRIMARY KEY,
                         hash TEXT NOT NULL
                     ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: SECOND_FACTORS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE auth_second_factors (
                         account INTEGER NOT NULL,
                         kind INTEGER NOT NULL,
                         slot INTEGER NOT NULL,
                         key_generation INTEGER,
                         secret BLOB NOT NULL,
                         PRIMARY KEY (account, kind, slot)
                     ) STRICT;",
            keyed_hash: Some(KeyedHashColumns {
                generation: "key_generation",
                expires_at: None,
            }),
        },
        Table {
            name: ACTIVATION_LINKS,
            database: DatabaseKind::Global,
            // One row for each account: a new link takes the place of the
            // one before.
            schema: "CREATE TABLE auth_activation_links (
                         account INTEGER PRIMARY KEY,
                         principal INTEGER NOT NULL,
                         key_generation INTEGER NOT NULL,
                         hash BLOB NOT NULL UNIQUE,
                         issued_at INTEGER NOT NULL,
                         expires_at INTEGER NOT NULL
                     ) STRICT;",
            keyed_hash: Some(KeyedHashColumns {
                generation: "key_generation",
                expires_at: Some("expires_at"),
            }),
        },
    ];
    const JOURNAL: &'static [JournalTable] = &[JournalTable {
        name: SIGN_INS,
        database: DatabaseKind::Global,
        // `account` is none for an address no account has. The failures of an
        // hour that were too many to be told apart have no account, no
        // protocol and no peer, and are dated from its start. `peer` is the
        // address, or for a failure the IPv6 network it is in, until
        // `peer_pseudonym` takes its place.
        schema: "CREATE TABLE auth_sign_ins (
                     id INTEGER PRIMARY KEY,
                     at INTEGER NOT NULL,
                     succeeded INTEGER NOT NULL,
                     account INTEGER,
                     protocol TEXT,
                     peer TEXT,
                     peer_pseudonym TEXT,
                     count INTEGER NOT NULL
                 ) STRICT;
                 CREATE INDEX auth_sign_ins_at ON auth_sign_ins (at);
                 CREATE INDEX auth_sign_ins_peer ON auth_sign_ins (at) WHERE peer IS NOT NULL;",
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        credentials(
            PASSWORDS,
            Retention::WhileAccountExists,
            &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            "the ops that set, rehashed and revoked a password, with the id of the account and each hash it had",
        ),
        credentials(
            SECOND_FACTORS,
            Retention::WhileAccountExists,
            &[DeletionHook::AccountDestruction],
            "the ops that stored a second factor, with the id of the account and what was stored",
        ),
        credentials(
            ACTIVATION_LINKS,
            Retention::UntilUsedOrExpired,
            &[
                DeletionHook::OwningOp,
                DeletionHook::RetentionPrune,
                DeletionHook::AccountDestruction,
            ],
            "the ops that issued and redeemed an Activation link, with their actor, the id of the account and the keyed hash",
        ),
        TableLifecycle {
            table: SIGN_INS,
            database: DatabaseKind::Global,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Activity,
                retention: Retention::SECURITY_EVENTS,
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: None,
        },
    ];

    type Op = AuthOp;
    type Error = AuthError;

    fn variant(op: &AuthOp) -> u16 {
        match op {
            AuthOp::IssueActivationLink(_) => 1,
            AuthOp::RedeemActivationLink(_) => 2,
            AuthOp::ReplacePasswordHash(_) => 3,
            AuthOp::PruneActivationLinks(_) => 4,
            AuthOp::StoreSecondFactor(_) => 5,
            AuthOp::RevokePassword(_) => 6,
        }
    }

    fn encode(op: &AuthOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AuthOp::IssueActivationLink(payload) => encode_payload(payload),
            AuthOp::RedeemActivationLink(payload) => encode_payload(payload),
            AuthOp::ReplacePasswordHash(payload) => encode_payload(payload),
            AuthOp::PruneActivationLinks(payload) => encode_payload(payload),
            AuthOp::StoreSecondFactor(payload) => encode_payload(payload),
            AuthOp::RevokePassword(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<AuthOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(AuthOp::IssueActivationLink),
            (2, 1) => decode_payload(payload).map(AuthOp::RedeemActivationLink),
            (3, 1) => decode_payload(payload).map(AuthOp::ReplacePasswordHash),
            (4, 1) => decode_payload(payload).map(AuthOp::PruneActivationLinks),
            (5, 1) => decode_payload(payload).map(AuthOp::StoreSecondFactor),
            (6, 1) => decode_payload(payload).map(AuthOp::RevokePassword),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AuthOp, prepare: &mut Prepare<'_>) -> Result<AuthOp, AuthError> {
        match op {
            AuthOp::IssueActivationLink(issue) => {
                check_generation(prepare, issue.generation)?;
                Ok(AuthOp::IssueActivationLink(issue))
            }
            // Looked for again here, where no other redemption can come in
            // between: of two of one link, the second finds nothing.
            AuthOp::RedeemActivationLink(redeem) => prepare
                .query_optional(
                    "SELECT 1 FROM auth_activation_links
                     WHERE account = ?1 AND principal = ?2 AND key_generation = ?3
                         AND hash = ?4 AND expires_at > ?5 AND issued_at <= ?6",
                    (
                        number(redeem.account),
                        redeem.principal.code(),
                        redeem.generation,
                        redeem.hash,
                        prepare.at_unix_ms(),
                        issued_by(prepare.at_unix_ms()),
                    ),
                    |_| Ok(()),
                )?
                .map(|()| AuthOp::RedeemActivationLink(redeem))
                .ok_or(AuthError::LinkGone),
            AuthOp::ReplacePasswordHash(mut replace) => {
                let verified = replace.verified.take().ok_or(AuthError::NothingVerified)?;
                let stored: Option<String> = prepare.query_optional(
                    "SELECT hash FROM auth_passwords WHERE account = ?1",
                    [number(replace.account)],
                    |row| row.get(0),
                )?;
                if stored != Some(verified) {
                    return Err(AuthError::PasswordChanged);
                }
                Ok(AuthOp::ReplacePasswordHash(replace))
            }
            AuthOp::StoreSecondFactor(store) => {
                if let Some(generation) = store.generation {
                    check_generation(prepare, generation)?;
                }
                Ok(AuthOp::StoreSecondFactor(store))
            }
            op @ (AuthOp::PruneActivationLinks(_) | AuthOp::RevokePassword(_)) => Ok(op),
        }
    }

    fn apply(op: &AuthOp, tx: &Tx<'_>) -> Result<(), AuthError> {
        match op {
            AuthOp::IssueActivationLink(issue) => {
                tx.execute(
                    "INSERT INTO auth_activation_links
                         (account, principal, key_generation, hash, issued_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (account) DO UPDATE SET principal = excluded.principal,
                         key_generation = excluded.key_generation,
                         hash = excluded.hash, issued_at = excluded.issued_at,
                         expires_at = excluded.expires_at",
                    (
                        number(issue.account),
                        issue.principal.code(),
                        issue.generation,
                        issue.hash,
                        issue.issued_at_unix_ms,
                        issue.expires_at_unix_ms,
                    ),
                )?;
            }
            AuthOp::RedeemActivationLink(redeem) => {
                tx.execute(
                    "DELETE FROM auth_activation_links WHERE account = ?1",
                    [number(redeem.account)],
                )?;
                set_password(tx, redeem.account, &redeem.password)?;
            }
            AuthOp::ReplacePasswordHash(replace) => {
                set_password(tx, replace.account, &replace.password)?;
            }
            AuthOp::PruneActivationLinks(prune) => {
                tx.execute(
                    "DELETE FROM auth_activation_links WHERE expires_at <= ?1 OR issued_at > ?2",
                    (prune.expired_by_unix_ms, prune.issued_by_unix_ms),
                )?;
            }
            AuthOp::StoreSecondFactor(store) => {
                tx.execute(
                    "INSERT INTO auth_second_factors (account, kind, slot, key_generation, secret)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (account, kind, slot) DO UPDATE SET
                         key_generation = excluded.key_generation, secret = excluded.secret",
                    (
                        number(store.account),
                        store.kind.code(),
                        store.slot,
                        store.generation,
                        &store.secret,
                    ),
                )?;
            }
            AuthOp::RevokePassword(revoke) => {
                tx.execute(
                    "DELETE FROM auth_passwords WHERE account = ?1",
                    [number(revoke.account)],
                )?;
            }
        }
        Ok(())
    }

    fn golden_samples() -> Vec<AuthOp> {
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        // The form of a hash; no password was ever given to make it.
        let password = "$argon2id$v=19$m=19456,t=2,p=1$AAECAwQFBgcICQoLDA0ODw$\
                        AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
            .to_owned();
        vec![
            AuthOp::IssueActivationLink(IssueActivationLink {
                account,
                principal: PrincipalType::User,
                generation: 1,
                hash: [0x11; MAC_TAG_LEN],
                issued_at_unix_ms: 1_796_515_200_000,
                expires_at_unix_ms: 1_796_774_400_000,
            }),
            AuthOp::RedeemActivationLink(RedeemActivationLink {
                account,
                principal: PrincipalType::Administrator,
                generation: 1,
                hash: [0x22; MAC_TAG_LEN],
                password: password.clone(),
            }),
            AuthOp::ReplacePasswordHash(ReplacePasswordHash {
                account,
                verified: None,
                password,
            }),
            AuthOp::PruneActivationLinks(PruneActivationLinks {
                expired_by_unix_ms: 1_796_515_200_000,
                issued_by_unix_ms: 1_796_515_500_000,
            }),
            AuthOp::StoreSecondFactor(StoreSecondFactor {
                account,
                kind: SecondFactorKind::RecoveryCode,
                slot: 9,
                generation: Some(1),
                secret: vec![0x33; MAC_TAG_LEN],
            }),
            AuthOp::RevokePassword(RevokePassword { account }),
        ]
    }
}

/// Refuses a hash made under a generation that retired since: its row would
/// be found by nobody.
fn check_generation(prepare: &Prepare<'_>, generation: u32) -> Result<(), AuthError> {
    let generation = KeyGeneration::new(generation).map_err(TxError::ServerKey)?;
    Ok(prepare.check_server_generation(generation)?)
}

/// The latest a link was issued that works at `now_unix_ms`.
pub(crate) fn issued_by(now_unix_ms: i64) -> i64 {
    let ahead = ACTIVATION_LINK_ISSUED_AHEAD_MAX.as_millis();
    now_unix_ms.saturating_add(i64::try_from(ahead).unwrap_or(i64::MAX))
}

fn set_password(tx: &Tx<'_>, account: AccountId, hash: &str) -> Result<(), TxError> {
    tx.execute(
        "INSERT INTO auth_passwords (account, hash) VALUES (?1, ?2)
         ON CONFLICT (account) DO UPDATE SET hash = excluded.hash",
        (number(account), hash),
    )?;
    Ok(())
}

/// An account as the tables name it: SQLite allocates ids as `i64`.
pub(crate) fn number(account: AccountId) -> i64 {
    account.allocated().get().cast_signed()
}
