//! The ids of the Hosted domains, for a crate that keeps what belongs to one: a
//! domain that is removed and added again is another one.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::DomainId;

use crate::ops::{id_of, number};

/// The ids of those of `names` that are Hosted domains now.
pub async fn hosted_ids(
    store: &Store,
    names: Vec<DomainName>,
) -> Result<BTreeMap<DomainName, DomainId>, StoreError> {
    let found: Vec<(DomainName, i64)> = store
        .read(DatabaseName::Global, move |connection| {
            let mut statement = connection.prepare("SELECT id FROM domains WHERE name = ?1")?;
            let mut found = Vec::new();
            for name in names {
                let mut rows = statement.query([name.as_str()])?;
                if let Some(row) = rows.next()? {
                    found.push((name, row.get(0)?));
                }
            }
            Ok(found)
        })
        .await?;
    let found = found.into_iter();
    Ok(found
        .filter_map(|(name, id)| Some((name, id_of(id)?)))
        .collect())
}

/// Those of `ids` whose domain is hosted now.
pub async fn still_hosted(
    store: &Store,
    ids: BTreeSet<DomainId>,
) -> Result<BTreeSet<DomainId>, StoreError> {
    store
        .read(DatabaseName::Global, move |connection| {
            let mut statement = connection.prepare("SELECT 1 FROM domains WHERE id = ?1")?;
            let mut hosted = BTreeSet::new();
            for id in ids {
                if statement.exists([number(id)])? {
                    hosted.insert(id);
                }
            }
            Ok(hosted)
        })
        .await
}
