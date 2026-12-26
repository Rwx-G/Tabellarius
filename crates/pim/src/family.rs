//! The `pim` op family and its tables in each `account.db`.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, DerivedForm, DerivedTable, OpFamily, Prepare, Rebuild, Seq,
    StorageEffect, Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AddressBookId, AllocatedId, ContactId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{PIM_COLLECTED_MAX, PIM_NAME_MAX_BYTES, PIM_RECIPIENTS_PER_OP};
use tabellarius_types::lookalike::KEYS_VERSION;
use tabellarius_types::text::one_line;

use crate::index::{self, CONTACT_INDEX};

const ADDRESS_BOOKS: &str = "address_books";
const CONTACTS: &str = "contacts";
const CONTACT_ADDRESSES: &str = "contact_addresses";

/// The role of the book of Collected recipients.
const COLLECTED: &str = "collected";

/// Why an op of the family failed.
#[derive(Debug, thiserror::Error)]
pub enum PimError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// Recipients reached `apply` without the ids `prepare` gives them.
    #[error("the recipients of a message have no contacts to go to")]
    MissingIds,
}

/// Somebody a User wrote to.
///
/// `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    pub(crate) key: AddressKey,
    address: String,
    pub(crate) name: Option<String>,
}

impl Recipient {
    /// The recipient at `address`, which the message gives `name`. The name is
    /// kept on one line and cut to [`PIM_NAME_MAX_BYTES`]. There is none when
    /// the address has no [key](AddressKey::of): nobody could be found by it.
    ///
    /// ```
    /// use tabellarius_pim::Recipient;
    ///
    /// assert!(Recipient::new("alice@example.org", Some("Alice")).is_some());
    /// assert!(Recipient::new("alice@[192.0.2.1]", None).is_none());
    /// ```
    pub fn new(address: &str, name: Option<&str>) -> Option<Self> {
        let name = name.map(one_line).and_then(|name| {
            let name = name.trim();
            let cut = &name[..name.floor_char_boundary(PIM_NAME_MAX_BYTES)];
            Some(cut.trim_end().to_owned()).filter(|name| !name.is_empty())
        });
        Some(Self {
            key: AddressKey::of(address)?,
            address: address.to_owned(),
            name,
        })
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Recipient").finish_non_exhaustive()
    }
}

/// Where the recipients of an op go, which `prepare` finds out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Placed {
    /// The position of the op itself.
    seq: u64,
    at_unix_ms: i64,
    book: AddressBookId,
    /// The contact of each recipient, in their order: the one it has in the
    /// book, or a new one.
    contacts: Vec<ContactId>,
    /// The contacts that leave the book for them.
    leaving: Vec<ContactId>,
}

/// Adds the recipients of a message to the Collected recipients of its author,
/// and vouches for all of them. Past [`PIM_COLLECTED_MAX`] contacts, those
/// vouched for longest ago leave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRecipients {
    /// Each address once.
    recipients: Vec<Recipient>,
    placed: Option<Placed>,
}

impl RecordRecipients {
    /// Each recipient with its contact, once the op is prepared.
    pub(crate) fn recorded(&self) -> impl Iterator<Item = (i64, &Recipient)> {
        let contacts = self.placed.iter().flat_map(|placed| &placed.contacts);
        contacts
            .map(|&contact| stored(contact))
            .zip(&self.recipients)
    }

    /// The contacts that leave the book, once the op is prepared.
    pub(crate) fn leaving(&self) -> impl Iterator<Item = i64> {
        let leaving = self.placed.iter().flat_map(|placed| &placed.leaving);
        leaving.map(|&contact| stored(contact))
    }
}

/// Takes the status of Known correspondent from an address whose message a
/// User moved to Junk, unless the User wrote to it since. It deletes no entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoteAddress {
    address: AddressKey,
    /// The position of the op that moved the message.
    moved_seq: u64,
}

/// Gives the status of Known correspondent back to an address, whose message a User
/// took out of Junk. One that no book has stays unknown: whose mail is wanted is not
/// yet somebody the User wrote to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreAddress {
    address: AddressKey,
    /// The position of the op that moved the message.
    moved_seq: u64,
}

/// The ops of [`PimFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PimOp {
    /// Variant 1.
    RecordRecipients(RecordRecipients),
    /// Variant 2.
    DemoteAddress(DemoteAddress),
    /// Variant 3.
    RestoreAddress(RestoreAddress),
}

impl PimOp {
    /// The ops that add `recipients` to the Collected recipients of an account,
    /// for the batch that sends their message: one for each
    /// [`PIM_RECIPIENTS_PER_OP`] of them, none for nobody. An address that is
    /// there twice counts once, with the first name it is given.
    ///
    /// ```
    /// use tabellarius_pim::{PimOp, Recipient};
    ///
    /// let written_to = ["alice@example.org", "Alice@example.org"];
    /// let recipients = written_to.iter().filter_map(|to| Recipient::new(to, None));
    /// assert_eq!(PimOp::record(recipients).len(), 1);
    /// assert!(PimOp::record([]).is_empty());
    /// ```
    pub fn record(recipients: impl IntoIterator<Item = Recipient>) -> Vec<Self> {
        let mut places = BTreeMap::new();
        let mut distinct: Vec<Recipient> = Vec::new();
        for recipient in recipients {
            let place = *places
                .entry(recipient.key.clone())
                .or_insert(distinct.len());
            match distinct.get_mut(place) {
                Some(first) => first.name = first.name.take().or(recipient.name),
                None => distinct.push(recipient),
            }
        }
        let ops = distinct.chunks(PIM_RECIPIENTS_PER_OP).map(|recipients| {
            Self::RecordRecipients(RecordRecipients {
                recipients: recipients.to_vec(),
                placed: None,
            })
        });
        ops.collect()
    }

    /// The op that takes the status of Known correspondent from `address`, for
    /// the move to Junk that was logged at `moved`. It may be applied long
    /// after the move: what the User sent since then counts more.
    pub fn demote(address: AddressKey, moved: Seq) -> Self {
        Self::DemoteAddress(DemoteAddress {
            address,
            moved_seq: moved.get(),
        })
    }

    /// The op that gives the status back to `address`, for the move out of Junk that
    /// was logged at `moved`. As for [`PimOp::demote`], a later act counts more.
    pub fn restore(address: AddressKey, moved: Seq) -> Self {
        Self::RestoreAddress(RestoreAddress {
            address,
            moved_seq: moved.get(),
        })
    }
}

/// The family that owns the address books of an account.
pub struct PimFamily;

/// Each makes rows longer at least: a position takes the more bytes the higher
/// it is.
const fn variant(number: u16, name: &'static str, derived: &'static [&'static str]) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Account,
        storage: StorageEffect::Grows,
        derived,
    }
}

const fn table(name: &'static str, schema: &'static str) -> Table {
    Table {
        name,
        database: DatabaseKind::Account,
        schema,
        keyed_hash: None,
    }
}

/// An entry goes with its account, or before when its book is full
/// ([`PIM_COLLECTED_MAX`]). Epic 10 lets a User edit the books: its op
/// that deletes a contact joins these hooks.
const fn lifecycle(table: &'static str, what: &'static str) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Identity,
            retention: Retention::WhileAccountExists,
            deletion: &[DeletionHook::AccountDestruction],
        },
        residue: Some(OpLogResidue {
            what,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

/// Allocated from SQLite's high-water mark, an `i64`.
fn stored(id: impl AllocatedId) -> i64 {
    id.allocated().get() as i64
}

impl OpFamily for PimFamily {
    const ID: FamilyId = FamilyId::PIM;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "RecordRecipients", &[CONTACT_INDEX]),
        variant(2, "DemoteAddress", &[]),
        variant(3, "RestoreAddress", &[]),
    ];
    const TABLES: &'static [Table] = &[
        // `role` says what the server does with a book, and is null for one
        // the User made.
        table(
            ADDRESS_BOOKS,
            "CREATE TABLE address_books (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 role TEXT UNIQUE
             ) STRICT;",
        ),
        // `changed_seq` is the position of the last op that changed what a
        // client sees of the contact.
        table(
            CONTACTS,
            "CREATE TABLE contacts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 book_id INTEGER NOT NULL REFERENCES address_books (id),
                 name TEXT,
                 added_at INTEGER NOT NULL,
                 changed_seq INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX contacts_book ON contacts (book_id);",
        ),
        // `key` is what an address is found by, `address` how it was first
        // written. `vouched_seq` is the position of the last op that vouched
        // for it, `junked_seq` that of the last move of its mail to Junk, zero
        // for never: the later one counts, in whatever order they are applied.
        table(
            CONTACT_ADDRESSES,
            "CREATE TABLE contact_addresses (
                 key TEXT NOT NULL,
                 contact_id INTEGER NOT NULL REFERENCES contacts (id),
                 address TEXT NOT NULL,
                 vouched_seq INTEGER NOT NULL,
                 junked_seq INTEGER NOT NULL,
                 PRIMARY KEY (key, contact_id)
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX contact_addresses_contact
                 ON contact_addresses (contact_id, vouched_seq);",
        ),
    ];
    // What the names (`kind` 0) and the domains (`kind` 1) of the contacts are
    // compared by. `value` is the domain itself. A name that is not compared has an
    // empty key.
    const DERIVED: &'static [DerivedTable<PimError>] = &[DerivedTable {
        name: CONTACT_INDEX,
        companions: &[],
        database: DatabaseKind::Account,
        form: DerivedForm::Rows,
        schema: "CREATE TABLE contact_index (
                     kind INTEGER NOT NULL CHECK (kind IN (0, 1)),
                     key TEXT NOT NULL,
                     value TEXT NOT NULL,
                     contact_id INTEGER NOT NULL,
                     PRIMARY KEY (kind, key, value, contact_id)
                 ) STRICT, WITHOUT ROWID;
                 CREATE INDEX contact_index_contact ON contact_index (contact_id, kind);",
        builder: "contact-index",
        builder_version: KEYS_VERSION,
        rebuild: Rebuild::AtOnce(index::rebuild),
        carried_by: &[],
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        lifecycle(
            ADDRESS_BOOKS,
            "the op that created the book of Collected recipients of a destroyed account",
        ),
        lifecycle(
            CONTACTS,
            "the ops that recorded whom a destroyed account wrote to, with the names",
        ),
        lifecycle(
            CONTACT_ADDRESSES,
            "the ops that recorded whom a destroyed account wrote to and whose mail it moved to Junk or out of it, with the addresses",
        ),
        TableLifecycle {
            table: CONTACT_INDEX,
            database: DatabaseKind::Account,
            class: LifecycleClass::Derived,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            },
            residue: None,
        },
    ];

    type Op = PimOp;
    type Error = PimError;

    fn variant(op: &PimOp) -> u16 {
        match op {
            PimOp::RecordRecipients(_) => 1,
            PimOp::DemoteAddress(_) => 2,
            PimOp::RestoreAddress(_) => 3,
        }
    }

    fn encode(op: &PimOp) -> Result<Vec<u8>, CodecError> {
        match op {
            PimOp::RecordRecipients(payload) => encode_payload(payload),
            PimOp::DemoteAddress(payload) => encode_payload(payload),
            PimOp::RestoreAddress(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<PimOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(PimOp::RecordRecipients),
            (2, 1) => decode_payload(payload).map(PimOp::DemoteAddress),
            (3, 1) => decode_payload(payload).map(PimOp::RestoreAddress),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: PimOp, prepare: &mut Prepare<'_>) -> Result<PimOp, PimError> {
        match op {
            PimOp::RecordRecipients(record) => {
                let placed = Some(place(&record.recipients, prepare)?);
                Ok(PimOp::RecordRecipients(RecordRecipients {
                    placed,
                    ..record
                }))
            }
            PimOp::DemoteAddress(_) | PimOp::RestoreAddress(_) => Ok(op),
        }
    }

    fn apply(op: &PimOp, tx: &Tx<'_>) -> Result<(), PimError> {
        match op {
            PimOp::RecordRecipients(record) => add(record, tx),
            PimOp::DemoteAddress(demoted) => {
                tx.execute(DEMOTE, (demoted.address.as_str(), demoted.moved_seq as i64))?;
                Ok(())
            }
            PimOp::RestoreAddress(restored) => {
                let restored = (restored.address.as_str(), restored.moved_seq as i64);
                tx.execute(RESTORE, restored)?;
                Ok(())
            }
        }
    }

    fn golden_samples() -> Vec<PimOp> {
        let recipients = [
            ("User01@example.org", Some("User One")),
            ("user02@example.net", None),
        ];
        let recipients = recipients
            .into_iter()
            .filter_map(|(address, name)| Recipient::new(address, name));
        let (first, second) = (NonZeroU64::MIN, NonZeroU64::MIN.saturating_add(1));
        let mut samples = vec![PimOp::RecordRecipients(RecordRecipients {
            recipients: recipients.collect(),
            placed: Some(Placed {
                seq: 7,
                at_unix_ms: 1_796_515_200_000,
                book: AddressBookId::from_allocated(first),
                contacts: [first, second].map(ContactId::from_allocated).to_vec(),
                leaving: vec![ContactId::from_allocated(second.saturating_add(1))],
            }),
        })];
        samples.extend(AddressKey::of("user01@example.org").map(|address| {
            PimOp::DemoteAddress(DemoteAddress {
                address,
                moved_seq: 9,
            })
        }));
        samples.extend(AddressKey::of("user01@example.org").map(|address| {
            PimOp::RestoreAddress(RestoreAddress {
                address,
                moved_seq: 300,
            })
        }));
        samples
    }
}

pub(crate) const DEMOTE: &str =
    "UPDATE contact_addresses SET junked_seq = ?2 WHERE key = ?1 AND junked_seq < ?2";

pub(crate) const RESTORE: &str =
    "UPDATE contact_addresses SET vouched_seq = ?2 WHERE key = ?1 AND vouched_seq < ?2";

/// The contacts of a book, those vouched for longest ago first.
pub(crate) const OLDEST_IN_BOOK: &str = "SELECT contacts.id
     FROM contacts JOIN contact_addresses ON contact_addresses.contact_id = contacts.id
     WHERE contacts.book_id = ?1
     GROUP BY contacts.id ORDER BY max(vouched_seq), contacts.id LIMIT ?2";

pub(crate) const COUNT_OF_BOOK: &str = "SELECT count(*) FROM contacts WHERE book_id = ?1";

pub(crate) const CONTACT_IN_BOOK: &str = "SELECT contacts.id
     FROM contact_addresses JOIN contacts ON contacts.id = contact_addresses.contact_id
     WHERE contact_addresses.key = ?1 AND contacts.book_id = ?2
     ORDER BY contacts.id LIMIT 1";

/// Finds the book and the contacts `recipients` have, and gives ids to those
/// there are not yet.
fn place(recipients: &[Recipient], prepare: &mut Prepare<'_>) -> Result<Placed, PimError> {
    let id = |stored: Option<i64>| {
        let stored = u64::try_from(stored?).ok()?;
        NonZeroU64::new(stored)
    };
    let book = prepare.query_optional(
        "SELECT id FROM address_books WHERE role = ?1",
        [COLLECTED],
        |row| row.get(0),
    )?;
    let book = match id(book) {
        Some(book) => AddressBookId::from_allocated(book),
        None => prepare.allocate(ADDRESS_BOOKS)?,
    };
    let mut found = Vec::with_capacity(recipients.len());
    {
        let mut contacts = prepare.statement(CONTACT_IN_BOOK)?;
        for recipient in recipients {
            let of = (recipient.key.as_str(), stored(book));
            found.push(id(contacts.query_optional(of, |row| row.get(0))?));
        }
    }
    let added = found.iter().filter(|contact| contact.is_none()).count();
    let leaving = leaving(book, &found, added, prepare)?;
    let contacts = found.into_iter().map(|contact| match contact {
        Some(contact) => Ok(ContactId::from_allocated(contact)),
        None => prepare.allocate(CONTACTS),
    });
    let contacts = contacts.collect::<Result<_, TxError>>()?;
    Ok(Placed {
        seq: prepare.seq().get(),
        at_unix_ms: prepare.at_unix_ms(),
        book,
        contacts,
        leaving,
    })
}

/// The contacts of the Collected recipients past [`PIM_COLLECTED_MAX`] once `added`
/// are there: those the User has not written to for the longest time, and none of
/// `written_to`. What the User adds is in books of its own, which nothing leaves by
/// itself.
fn leaving(
    book: AddressBookId,
    written_to: &[Option<NonZeroU64>],
    added: usize,
    prepare: &Prepare<'_>,
) -> Result<Vec<ContactId>, PimError> {
    let book = stored(book);
    let count: Option<i64> = prepare.query_optional(COUNT_OF_BOOK, [book], |row| row.get(0))?;
    let count = usize::try_from(count.unwrap_or(0)).unwrap_or(0);
    let excess = (count + added).saturating_sub(PIM_COLLECTED_MAX);
    if excess == 0 {
        return Ok(Vec::new());
    }
    let most = (excess + written_to.len()) as i64;
    let oldest: Vec<i64> = prepare.query_rows(OLDEST_IN_BOOK, (book, most), |row| row.get(0))?;
    let oldest = oldest.into_iter().filter_map(|contact| {
        let contact = NonZeroU64::new(u64::try_from(contact).ok()?)?;
        (!written_to.contains(&Some(contact))).then(|| ContactId::from_allocated(contact))
    });
    Ok(oldest.take(excess).collect())
}

/// Adds what the book lacks and vouches for the rest. A name fills an empty
/// one, and never replaces that of an entry.
fn add(record: &RecordRecipients, tx: &Tx<'_>) -> Result<(), PimError> {
    let placed = record.placed.as_ref().ok_or(PimError::MissingIds)?;
    if placed.contacts.len() != record.recipients.len() {
        return Err(PimError::MissingIds);
    }
    let (book, seq) = (stored(placed.book), placed.seq as i64);
    tx.execute(
        "INSERT INTO address_books (id, role) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        (book, COLLECTED),
    )?;
    let mut contacts = tx.statement(
        "INSERT INTO contacts (id, book_id, name, added_at, changed_seq)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (id) DO UPDATE
             SET name = excluded.name, changed_seq = excluded.changed_seq
             WHERE name IS NULL AND excluded.name IS NOT NULL",
    )?;
    let mut addresses = tx.statement(
        "INSERT INTO contact_addresses (key, contact_id, address, vouched_seq, junked_seq)
         VALUES (?1, ?2, ?3, ?4, 0)
         ON CONFLICT (key, contact_id) DO UPDATE
             SET vouched_seq = excluded.vouched_seq
             WHERE excluded.vouched_seq > vouched_seq",
    )?;
    for (recipient, contact) in record.recipients.iter().zip(&placed.contacts) {
        let contact = stored(*contact);
        contacts.execute((contact, book, &recipient.name, placed.at_unix_ms, seq))?;
        addresses.execute((recipient.key.as_str(), contact, &recipient.address, seq))?;
    }
    let mut addresses = tx.statement("DELETE FROM contact_addresses WHERE contact_id = ?1")?;
    let mut contacts = tx.statement("DELETE FROM contacts WHERE id = ?1")?;
    for contact in record.leaving() {
        addresses.execute([contact])?;
        contacts.execute([contact])?;
    }
    Ok(())
}
