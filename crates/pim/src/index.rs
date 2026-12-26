//! The contacts by what their names and their domains are compared by.

use std::fmt;

use tabellarius_store::{Batch, DatabaseName, DerivedTx, Store, StoreError};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::PIM_NAMESAKES_READ_MAX;
use tabellarius_types::lookalike::{DomainKey, NameKey};
use tabellarius_types::registered::registered;

use crate::family::{PimError, PimFamily, PimOp};

pub(crate) const CONTACT_INDEX: &str = "contact_index";

const OF_A_NAME: i64 = 0;
const OF_A_DOMAIN: i64 = 1;

const INSERT: &str = "INSERT INTO contact_index (kind, key, value, contact_id)
     VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING";

/// Whether a contact of the index is a Known correspondent.
macro_rules! is_known {
    () => {
        "EXISTS (SELECT 1 FROM contact_addresses AS known
                 WHERE known.contact_id = contact_index.contact_id
                   AND known.vouched_seq > known.junked_seq)"
    };
}

pub(crate) const NAMESAKES: &str = concat!(
    "SELECT contact_id FROM contact_index WHERE kind = 0 AND key = ?1 AND ",
    is_known!(),
    " LIMIT ?2"
);

pub(crate) const HAS_DOMAIN: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM contact_index
                    WHERE kind = 1 AND key = ?1 AND value = ?2 AND ",
    is_known!(),
    ")"
);

pub(crate) const LOOKS_LIKE_DOMAIN: &str = concat!(
    "SELECT value FROM contact_index WHERE kind = 1 AND key = ?1 AND ",
    is_known!(),
    " LIMIT 1"
);

pub(crate) const OF_NAMESAKE: &str = "SELECT contacts.added_at, value
     FROM contact_index JOIN contacts ON contacts.id = contact_index.contact_id
     WHERE contact_id = ?1 AND kind = 1 AND key = ?2 LIMIT 1";

/// Has `batch` carry the rows of the index of the contacts for the
/// [`PimOp::record`] it holds. The store refuses such a batch without them.
///
/// ```
/// use tabellarius_pim::{PimFamily, PimOp, Recipient, carry};
/// use tabellarius_store::Batch;
/// # use tabellarius_types::actor::{Actor, Origin, Principal};
///
/// # let actor = Actor::new(Principal::System);
/// let mut batch = Batch::new(actor, Origin::User, 1_796_515_200_000);
/// for op in PimOp::record(Recipient::new("alice@example.org", Some("Alice"))) {
///     batch.push::<PimFamily>(op);
/// }
/// carry(&mut batch);
/// ```
pub fn carry(batch: &mut Batch) {
    batch.derive::<PimFamily>(CONTACT_INDEX, |committed, tx| {
        for index in 0..committed.len() {
            let Some(PimOp::RecordRecipients(record)) = committed.op::<PimFamily>(index) else {
                continue;
            };
            for contact in record.leaving() {
                tx.execute("DELETE FROM contact_index WHERE contact_id = ?1", [contact])?;
            }
            for (contact, recipient) in record.recorded() {
                add_domain(tx, contact, &recipient.key)?;
                if let Some(name) = &recipient.name {
                    add_first_name(tx, contact, name)?;
                }
            }
        }
        Ok(())
    });
}

fn add_domain(tx: &DerivedTx<'_>, contact: i64, key: &AddressKey) -> Result<(), PimError> {
    if let Ok(domain) = DomainName::parse(key.domain()) {
        let key = DomainKey::of(&domain);
        let value = registered(domain.as_str());
        tx.execute(INSERT, (OF_A_DOMAIN, key.as_str(), value, contact))?;
    }
    Ok(())
}

fn add_name(tx: &DerivedTx<'_>, contact: i64, name: &str) -> Result<(), PimError> {
    let key = NameKey::of(name);
    let key = key.as_ref().map_or("", NameKey::as_str);
    tx.execute(INSERT, (OF_A_NAME, key, "", contact))?;
    Ok(())
}

/// Adds `name` unless the contact has one, as the book does.
fn add_first_name(tx: &DerivedTx<'_>, contact: i64, name: &str) -> Result<(), PimError> {
    let named = "SELECT 1 FROM contact_index WHERE contact_id = ?1 AND kind = 0";
    let named = tx.query_optional(named, [contact], |row| row.get::<_, i64>(0))?;
    match named {
        Some(_) => Ok(()),
        None => add_name(tx, contact, name),
    }
}

/// Writes the rows of all the contacts there are.
pub(crate) fn rebuild(tx: &DerivedTx<'_>) -> Result<(), PimError> {
    let names = "SELECT id, name FROM contacts WHERE name IS NOT NULL";
    let names = tx.query_rows(names, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    for (contact, name) in names {
        let name: String = name;
        add_name(tx, contact, &name)?;
    }
    let addresses = "SELECT contact_id, address FROM contact_addresses";
    let addresses = tx.query_rows(addresses, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    for (contact, address) in addresses {
        let address: String = address;
        if let Some(key) = AddressKey::of(&address) {
            add_domain(tx, contact, &key)?;
        }
    }
    Ok(())
}

/// What a domain is beside those of the Known correspondents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resemblance {
    /// The domain of one of them.
    Same,
    /// Another domain, which a reader takes for that of one.
    Alike(Likeness),
    /// Nothing.
    None,
}

/// The domain another one looks like.
#[derive(Clone, PartialEq, Eq)]
pub struct Likeness {
    /// What somebody registered of it.
    pub domain: String,
    /// Since when (UTC Unix milliseconds) somebody of it with the name that was asked
    /// about is known; none when nobody is.
    pub namesake_since: Option<i64>,
}

/// Without the domain, which says whom the account knows.
impl fmt::Debug for Likeness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Likeness")
            .field("namesake_since", &self.namesake_since)
            .finish_non_exhaustive()
    }
}

/// What [`resembling`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resembling {
    /// Whether the name is that of a Known correspondent.
    pub name: bool,
    /// What each domain is, in their order.
    pub domains: Vec<Resemblance>,
}

/// Tells whether `name` is that of a Known correspondent of `account`, and which of
/// `domains` are or look like that of one.
pub async fn resembling(
    store: &Store,
    account: AccountId,
    name: Option<NameKey>,
    domains: Vec<DomainName>,
) -> Result<Resembling, StoreError> {
    let read = store.read(DatabaseName::Account(account), move |connection| {
        let mut namesakes: Vec<i64> = Vec::new();
        if let Some(name) = &name {
            let most = PIM_NAMESAKES_READ_MAX as i64;
            let mut statement = connection.prepare(NAMESAKES)?;
            let found = statement.query_map((name.as_str(), most), |row| row.get(0))?;
            namesakes = found.collect::<Result<_, _>>()?;
        }
        let mut has_domain = connection.prepare(HAS_DOMAIN)?;
        let mut looks_like = connection.prepare(LOOKS_LIKE_DOMAIN)?;
        let mut of_namesake = connection.prepare(OF_NAMESAKE)?;
        let mut resemblances = Vec::with_capacity(domains.len());
        for domain in &domains {
            let key = DomainKey::of(domain);
            let (key, value) = (key.as_str(), registered(domain.as_str()));
            resemblances.push(if has_domain.query_row((key, value), |row| row.get(0))? {
                Resemblance::Same
            } else if let Some(row) = looks_like.query([key])?.next()? {
                let domain: String = row.get(0)?;
                let mut oldest: Option<(i64, String)> = None;
                for &contact in &namesakes {
                    if let Some(row) = of_namesake.query((contact, key))?.next()? {
                        let found = (row.get(0)?, row.get(1)?);
                        oldest = oldest.into_iter().chain([found]).min();
                    }
                }
                let (namesake_since, domain) = match oldest {
                    Some((since, domain)) => (Some(since), domain),
                    None => (None, domain),
                };
                Resemblance::Alike(Likeness {
                    domain,
                    namesake_since,
                })
            } else {
                Resemblance::None
            });
        }
        Ok(Resembling {
            name: !namesakes.is_empty(),
            domains: resemblances,
        })
    });
    read.await
}
