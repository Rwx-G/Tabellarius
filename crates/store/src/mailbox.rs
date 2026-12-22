//! The mailbox family (AD-7), owned by the store: the Mailboxes of an
//! account and the messages in them, in its `account.db`. One op gives a new
//! account the Mailboxes that have a role, the other puts a message in one
//! of them ([`DeliverMessage`]).

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

use crate::Store;
use crate::database::DatabaseName;
use crate::deliver_message::{self, DeliverMessage, NewMessage};
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::ops::{
    BlobReference, CodecError, DatabaseKind, OpFamily, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
use crate::tx::{Prepare, Tx, TxError};

const MAILBOXES: &str = "mailboxes";
/// The one row holding the last UIDVALIDITY given in the account.
const UID_VALIDITY: &str = "mailbox_uid_validity";

/// The UID the first message of a Mailbox gets (RFC 9051, section 2.3.1.1).
const FIRST_UID: u32 = 1;

/// What a Mailbox is for, which clients read to find it whatever its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailboxRole {
    /// Where mail arrives.
    Inbox,
    /// Where mail taken for spam arrives.
    Junk,
    /// The mail the account sent.
    Sent,
    /// The mail being written.
    Drafts,
    /// The mail about to be destroyed.
    Trash,
    /// The mail kept out of the way.
    Archive,
}

impl MailboxRole {
    /// Every role; an account has one Mailbox of each.
    pub const ALL: [MailboxRole; 6] = [
        MailboxRole::Inbox,
        MailboxRole::Junk,
        MailboxRole::Sent,
        MailboxRole::Drafts,
        MailboxRole::Trash,
        MailboxRole::Archive,
    ];

    /// The role as stored, in the form of the mailbox name attributes IANA
    /// registers, which JMAP gives as it is.
    pub const fn as_str(self) -> &'static str {
        match self {
            MailboxRole::Inbox => "inbox",
            MailboxRole::Junk => "junk",
            MailboxRole::Sent => "sent",
            MailboxRole::Drafts => "drafts",
            MailboxRole::Trash => "trash",
            MailboxRole::Archive => "archive",
        }
    }

    /// The name a new account's Mailbox of this role has.
    pub const fn mailbox_name(self) -> &'static str {
        match self {
            MailboxRole::Inbox => "Inbox",
            MailboxRole::Junk => "Junk",
            MailboxRole::Sent => "Sent",
            MailboxRole::Drafts => "Drafts",
            MailboxRole::Trash => "Trash",
            MailboxRole::Archive => "Archive",
        }
    }
}

/// A Mailbox as the op creating it stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NewMailbox {
    id: MailboxId,
    name: String,
    role: String,
    uid_validity: u32,
    highest_modseq: u64,
}

/// Creates a Mailbox of each [`MailboxRole`] in an account that has none.
/// Its `prepare` resolves them, so it has a payload only once prepared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateRoleMailboxes(Stage);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Asked {
        first_uid_validity: u32,
    },
    /// None when the account got them from the same request before.
    Prepared(Vec<NewMailbox>),
}

impl Serialize for CreateRoleMailboxes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Stage::Asked { .. } => Err(ser::Error::custom(MailboxError::NotPrepared)),
            Stage::Prepared(mailboxes) => mailboxes.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for CreateRoleMailboxes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::deserialize(deserializer).map(|mailboxes| Self(Stage::Prepared(mailboxes)))
    }
}

/// The ops of [`MailboxFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxOp {
    /// Variant 1.
    CreateRoleMailboxes(CreateRoleMailboxes),
    /// Variant 2.
    DeliverMessage(DeliverMessage),
}

impl MailboxOp {
    /// The op that gives a new account its Mailboxes, the first one the
    /// UIDVALIDITY `first_uid_validity` and each other one more than the one
    /// before. Asked again of the same account with the same value, it
    /// changes nothing.
    pub fn create_role_mailboxes(first_uid_validity: u32) -> Self {
        MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Asked { first_uid_validity }))
    }

    /// The op that puts `message` in the Inbox of the account. Only the
    /// crate `delivery` calls it (AD-28), so that no message skips a step of
    /// the pipeline: a policy test finds any other caller.
    pub fn deliver_message(message: NewMessage) -> Self {
        MailboxOp::DeliverMessage(DeliverMessage::asked(message))
    }
}

/// Why an op of the Mailboxes failed.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The account has Mailboxes already, from another request.
    #[error("the account has its Mailboxes already")]
    MailboxesExist,
    /// The account gave its last UIDVALIDITY, which has 32 bits.
    #[error("the account has no UIDVALIDITY left to give")]
    UidValidityExhausted,
    /// The op reached `apply` without what its `prepare` resolves.
    #[error("the op was not prepared")]
    NotPrepared,
    /// An op read from a log was submitted as a new one.
    #[error("the Mailboxes were created already")]
    CreatedAlready,
    /// A delivery read from a log was submitted as a new one.
    #[error("the message was delivered already")]
    DeliveredAlready,
    /// The account has no Mailbox to deliver to: what creates them did not
    /// complete yet.
    #[error("the account has no Mailboxes yet")]
    NoMailboxes,
    /// The Mailbox gave its last UID, which has 32 bits.
    #[error("the Mailbox has no UID left to give")]
    UidsExhausted,
    /// What the row of a message holds could not be encoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// The UIDVALIDITY to give when `wanted` is asked for: that one, or the first
/// above `last`, the last one given in the account, when it is not above it.
fn next_uid_validity(wanted: u32, last: Option<u32>) -> Option<u32> {
    let above_last = last.unwrap_or(0).checked_add(1)?;
    Some(wanted.max(above_last))
}

fn prepare_role_mailboxes(
    first_uid_validity: u32,
    prepare: &mut Prepare<'_>,
) -> Result<Vec<NewMailbox>, MailboxError> {
    // Only this very request gave a Mailbox the value it asks for.
    let from_this_request = prepare.query_optional(
        "SELECT max(uid_validity = ?1) FROM mailboxes HAVING count(*) > 0",
        [first_uid_validity],
        |row| row.get(0),
    )?;
    match from_this_request {
        None => {}
        Some(true) => return Ok(Vec::new()),
        Some(false) => return Err(MailboxError::MailboxesExist),
    }
    let mut last = prepare.query_optional("SELECT last FROM mailbox_uid_validity", [], |row| {
        row.get::<_, u32>(0)
    })?;
    let mut mailboxes = Vec::with_capacity(MailboxRole::ALL.len());
    for role in MailboxRole::ALL {
        let uid_validity = next_uid_validity(first_uid_validity, last)
            .ok_or(MailboxError::UidValidityExhausted)?;
        last = Some(uid_validity);
        mailboxes.push(NewMailbox {
            id: prepare.allocate(MAILBOXES)?,
            name: role.mailbox_name().to_owned(),
            role: role.as_str().to_owned(),
            uid_validity,
            highest_modseq: prepare.seq().get(),
        });
    }
    Ok(mailboxes)
}

impl Store {
    /// Whether the database of `account` holds its Mailboxes. One that is not
    /// there is not created.
    pub async fn has_mailboxes(&self, account: AccountId) -> Result<bool, StoreError> {
        let name = DatabaseName::Account(account);
        let path = self.state()?.data_directory.join(name.relative_path());
        let created = self
            .pool
            .run(move |_| Ok(std::fs::metadata(path).is_ok_and(|file| file.len() > 0)))
            .await?;
        if !created {
            return Ok(false);
        }
        self.read(name, |connection| {
            connection.query_row("SELECT EXISTS (SELECT 1 FROM mailboxes)", [], |row| {
                row.get(0)
            })
        })
        .await
    }
}

const MAILBOX_TABLES: [Table; 2] = [
    Table {
        name: MAILBOXES,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mailboxes (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name TEXT NOT NULL UNIQUE,
                     role TEXT UNIQUE,
                     uid_validity INTEGER NOT NULL UNIQUE
                         CHECK (uid_validity BETWEEN 1 AND 4294967295),
                     uid_next INTEGER NOT NULL
                         CHECK (uid_next BETWEEN 1 AND 4294967295),
                     highest_modseq INTEGER NOT NULL CHECK (highest_modseq > 0)
                 ) STRICT;",
        keyed_hash: None,
    },
    // Apart from the Mailboxes, whose deletion must not give a value
    // back.
    Table {
        name: UID_VALIDITY,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mailbox_uid_validity (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     last INTEGER NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    },
];

const MAILBOX_LIFECYCLE: [TableLifecycle; 2] = [
    TableLifecycle {
        table: MAILBOXES,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::WhileAccountExists,
            deletion: &[DeletionHook::AccountDestruction],
        },
        residue: Some(OpLogResidue {
            what: "the op that created the Mailboxes of a destroyed account, with their names",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    },
    TableLifecycle {
        table: UID_VALIDITY,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    },
];

/// Both lists in one: a family names all it owns in one place.
const fn joined<T: Copy, const FIRST: usize, const SECOND: usize, const ALL: usize>(
    first: [T; FIRST],
    second: [T; SECOND],
) -> [T; ALL] {
    assert!(FIRST + SECOND == ALL);
    let mut all = [first[0]; ALL];
    let mut index = 0;
    while index < ALL {
        all[index] = if index < FIRST {
            first[index]
        } else {
            second[index - FIRST]
        };
        index += 1;
    }
    all
}

/// The store's mailbox family.
pub struct MailboxFamily;

impl OpFamily for MailboxFamily {
    const ID: FamilyId = FamilyId::MAILBOX;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "CreateRoleMailboxes",
            version: 1,
            database: DatabaseKind::Account,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "DeliverMessage",
            version: 1,
            database: DatabaseKind::Account,
            storage: StorageEffect::Grows,
            derived: &[],
        },
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = deliver_message::BLOB_REFERENCES;
    const TABLES: &'static [Table] = &joined::<_, 2, 5, 7>(MAILBOX_TABLES, deliver_message::TABLES);
    const LIFECYCLE: &'static [TableLifecycle] =
        &joined::<_, 2, 5, 7>(MAILBOX_LIFECYCLE, deliver_message::LIFECYCLE);

    type Op = MailboxOp;
    type Error = MailboxError;

    fn variant(op: &MailboxOp) -> u16 {
        match op {
            MailboxOp::CreateRoleMailboxes(_) => 1,
            MailboxOp::DeliverMessage(_) => 2,
        }
    }

    fn encode(op: &MailboxOp) -> Result<Vec<u8>, CodecError> {
        match op {
            MailboxOp::CreateRoleMailboxes(payload) => encode_payload(payload),
            MailboxOp::DeliverMessage(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<MailboxOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(MailboxOp::CreateRoleMailboxes),
            (2, 1) => decode_payload(payload).map(MailboxOp::DeliverMessage),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: MailboxOp, prepare: &mut Prepare<'_>) -> Result<MailboxOp, MailboxError> {
        match op {
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Asked {
                first_uid_validity,
            })) => {
                let mailboxes = prepare_role_mailboxes(first_uid_validity, prepare)?;
                let prepared = CreateRoleMailboxes(Stage::Prepared(mailboxes));
                Ok(MailboxOp::CreateRoleMailboxes(prepared))
            }
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Prepared(_))) => {
                Err(MailboxError::CreatedAlready)
            }
            MailboxOp::DeliverMessage(delivery) => {
                delivery.prepare(prepare).map(MailboxOp::DeliverMessage)
            }
        }
    }

    fn apply(op: &MailboxOp, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let stage = match op {
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(stage)) => stage,
            MailboxOp::DeliverMessage(delivery) => return delivery.apply(tx),
        };
        let Stage::Prepared(mailboxes) = stage else {
            return Err(MailboxError::NotPrepared);
        };
        let last = mailboxes.iter().map(|mailbox| mailbox.uid_validity).max();
        let Some(last) = last else {
            return Ok(());
        };
        for mailbox in mailboxes {
            tx.execute(
                "INSERT INTO mailboxes (id, name, role, uid_validity, uid_next, highest_modseq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    mailbox.id.allocated().get().cast_signed(),
                    &mailbox.name,
                    &mailbox.role,
                    mailbox.uid_validity,
                    FIRST_UID,
                    mailbox.highest_modseq.cast_signed(),
                ),
            )?;
        }
        tx.execute(
            "INSERT INTO mailbox_uid_validity (id, last) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET last = excluded.last",
            [last],
        )?;
        Ok(())
    }

    fn golden_samples() -> Vec<MailboxOp> {
        let first = std::num::NonZeroU64::MIN;
        let mailboxes = [MailboxRole::Inbox, MailboxRole::Junk]
            .into_iter()
            .zip(0u32..)
            .map(|(role, place)| NewMailbox {
                id: MailboxId::from_allocated(first.saturating_add(u64::from(place))),
                name: role.mailbox_name().to_owned(),
                role: role.as_str().to_owned(),
                uid_validity: 1_796_515_200 + place, // 2026-12-06T00:00:00Z
                highest_modseq: 1,
            })
            .collect();
        vec![
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Prepared(mailboxes))),
            MailboxOp::DeliverMessage(DeliverMessage::golden_sample()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::path::PathBuf;
    use std::sync::Arc;

    use tabellarius_types::actor::{Actor, Origin, Principal};
    use tabellarius_types::{Clock, ManualClock};

    use super::*;
    use crate::test_families::{create_test_account, test_master_keys};
    use crate::{Batch, KeyringFamily, OpFailure, Registry, SequenceFamily};

    const AT: i64 = 1_796_515_200_000;

    /// Never zero, never a value again.
    #[test]
    fn a_uid_validity_is_the_one_asked_for_unless_a_later_one_was_given() {
        for (wanted, last, given) in [
            (0, None, Some(1)),
            (5, None, Some(5)),
            (5, Some(4), Some(5)),
            (5, Some(5), Some(6)),
            (5, Some(7), Some(8)),
            (5, Some(u32::MAX), None),
        ] {
            assert_eq!(next_uid_validity(wanted, last), given, "{wanted} {last:?}");
        }
    }

    struct Site {
        root: PathBuf,
        store: Option<Store>,
    }

    impl Drop for Site {
        fn drop(&mut self) {
            drop(self.store.take());
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The Mailboxes of the one account, a line each.
    type Listed = Vec<(String, String, u32, u32, i64)>;

    impl Site {
        async fn open(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("tabellarius-{label}-{}", std::process::id()));
            let data = root.join("data");
            std::fs::create_dir_all(&data).expect("created");
            let registry = Registry::builder()
                .family::<KeyringFamily>()
                .family::<SequenceFamily>()
                .family::<MailboxFamily>()
                .build()
                .expect("families");
            let keys = test_master_keys(&root.join("credentials")).expect("the test KEK");
            let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
            let store = Store::open(data, keys, Arc::new(registry), clock)
                .await
                .expect("opened");
            create_test_account(&store, account())
                .await
                .expect("created");
            Self {
                root,
                store: Some(store),
            }
        }

        fn store(&self) -> &Store {
            self.store.as_ref().expect("open")
        }

        async fn create(&self, first_uid_validity: u32) -> Result<(), StoreError> {
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
            batch.push::<MailboxFamily>(MailboxOp::create_role_mailboxes(first_uid_validity));
            self.store().submit(database(), batch).await.map(drop)
        }

        async fn listed(&self) -> Listed {
            self.store()
                .read(database(), |connection| {
                    connection
                        .prepare(
                            "SELECT name, role, uid_validity, uid_next, highest_modseq
                             FROM mailboxes ORDER BY id",
                        )?
                        .query_map([], |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                            ))
                        })?
                        .collect()
                })
                .await
                .expect("read")
        }
    }

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(test);
    }

    fn account() -> AccountId {
        AccountId::from_allocated(NonZeroU64::MIN)
    }

    fn database() -> DatabaseName {
        DatabaseName::Account(account())
    }

    #[test]
    fn an_account_gets_a_mailbox_of_each_role_once() {
        run(async {
            let site = Site::open("role-mailboxes").await;
            let has = async || site.store().has_mailboxes(account()).await.expect("read");
            assert!(!has().await);
            let open = site.store().open_accounts().expect("open");
            let nobody = AccountId::from_allocated(NonZeroU64::MAX);
            let there = site.store().has_mailboxes(nobody).await;
            assert!(!there.expect("answered"));
            assert_eq!(
                site.store().open_accounts().expect("open"),
                open,
                "asking creates no store"
            );
            site.create(7).await.expect("created");
            assert!(has().await);
            let listed = site.listed().await;
            let roles: Vec<(&str, &str)> = listed
                .iter()
                .map(|(name, role, ..)| (name.as_str(), role.as_str()))
                .collect();
            let expected = MailboxRole::ALL.map(|role| (role.mailbox_name(), role.as_str()));
            assert_eq!(roles, expected);
            let validities = listed.iter().map(|mailbox| mailbox.2);
            assert!(validities.eq((7..).take(listed.len())), "{listed:?}");
            assert!(listed.iter().all(|mailbox| mailbox.3 == FIRST_UID));
            let seq: i64 = site
                .store()
                .read(database(), |connection| {
                    connection.query_row("SELECT max(seq) FROM oplog", [], |row| row.get(0))
                })
                .await
                .expect("read");
            assert!(listed.iter().all(|mailbox| mailbox.4 == seq), "{listed:?}");

            site.create(7).await.expect("the same request");
            assert_eq!(site.listed().await, listed);
            let error = site.create(6).await.expect_err("refused");
            let StoreError::OpFailed {
                source: OpFailure::Prepare(source),
                ..
            } = error
            else {
                panic!("another failure: {error}");
            };
            assert!(matches!(
                source.downcast_ref(),
                Some(MailboxError::MailboxesExist)
            ));
            assert_eq!(site.listed().await, listed);
        });
    }

    /// Nothing deletes a Mailbox yet: the rows go by hand.
    #[test]
    fn a_uid_validity_is_not_given_again_once_its_mailbox_went() {
        run(async {
            let site = Site::open("uid-validity").await;
            site.create(7).await.expect("created");
            let first = site.listed().await;
            site.store()
                .tamper(database(), "DELETE FROM mailboxes")
                .await
                .expect("deleted");
            site.create(7).await.expect("created");
            let last = first.iter().map(|mailbox| mailbox.2).max();
            let second = site.listed().await;
            assert!(
                second.iter().all(|mailbox| Some(mailbox.2) > last),
                "{first:?} then {second:?}"
            );
        });
    }
}
