//! What the tables hold when the server starts, each row checked.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::address::{Address, InvalidAddress};
use tabellarius_types::host::{DomainName, InvalidDomainName};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::ACCOUNT_QUOTA_MAX_BYTES;

use crate::accounts::account_id;
use crate::mta_sts::MtaStsMode;
use crate::snapshot::{Account, Contents, Domains, MtaStsModes, is_reserved};

/// The directory cannot be loaded, so the server must not start.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// This build refuses a row: mail for the domain it is about would be
    /// refused for good if the server went without it.
    #[error("the stored {what} `{}` is refused: {problem}", text.escape_debug())]
    Row {
        /// What the row is about.
        what: &'static str,
        /// The name it holds.
        text: String,
        /// What is wrong with it.
        problem: RowProblem,
    },
    /// This build refuses a row about an account. It is named by its id,
    /// which a log line shows as a pseudonym, and its address is left out.
    #[error("the stored {what} {account} is refused: {problem}")]
    AccountRow {
        /// What the row is about.
        what: &'static str,
        /// The id of the account.
        account: String,
        /// What is wrong with it.
        problem: RowProblem,
    },
}

/// What is wrong with a stored row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RowProblem {
    /// It is not a name, or leaves no room for the names derived from it.
    #[error(transparent)]
    Name(#[from] InvalidDomainName),
    /// It is a name in another form than the one stored.
    #[error("it is not in the form the DNS holds")]
    Form,
    /// It is about no Hosted domain.
    #[error("its Hosted domain is not stored")]
    NoDomain,
    /// It is no mode of an MTA-STS policy.
    #[error("it is no mode of an MTA-STS policy")]
    Mode,
    /// It is a client host name outside its Hosted domain.
    #[error("it is not inside its Hosted domain")]
    OutsideDomain,
    /// Its address is not one.
    #[error(transparent)]
    Address(#[from] InvalidAddress),
    /// Its address is in another form than the one stored.
    #[error("its local part is not in the form addresses are stored in")]
    LocalPartForm,
    /// Its address is one every Hosted domain has.
    #[error("its address is a reserved one")]
    Reserved,
    /// Its quota is outside what an account can have.
    #[error("its quota is not between 0 and {ACCOUNT_QUOTA_MAX_BYTES} bytes")]
    Quota,
    /// It is about no account.
    #[error("its account is not stored")]
    NoAccount,
    /// Its number is not one the server gives an account.
    #[error("its number is not the id of an account")]
    Id,
}

const DOMAIN_ROW: &str = "Hosted domain";
const HOST_NAME_ROW: &str = "client host name";
const MTA_STS_ROW: &str = "MTA-STS mode";
const POSTMASTER_ROW: &str = "choice of a postmaster account for the Hosted domain";
const ACCOUNT_ROW: &str = "account";
const SEND_AS_ROW: &str = "Send-as grant of the account";

/// The rows of a table, names as bytes: one that is not UTF-8 is a row to
/// name, not a table that cannot be read.
type Rows = Vec<(Vec<u8>, i64)>;

/// A row of `accounts`.
struct AccountRow {
    id: i64,
    local_part: Vec<u8>,
    domain: i64,
    suspended: bool,
    closed_at_unix_ms: Option<i64>,
    quota_bytes: Option<i64>,
}

/// A row of `account_send_as`.
struct SendAsRow {
    account: i64,
    local_part: Vec<u8>,
    domain: i64,
}

struct Stored {
    domains: Rows,
    host_names: Rows,
    accounts: Vec<AccountRow>,
    send_as: Vec<SendAsRow>,
    mta_sts: Rows,
    /// Domain and account.
    postmasters: Vec<(i64, i64)>,
}

/// The name `bytes` hold, which must be as this crate stores one.
fn stored_name(what: &'static str, bytes: &[u8]) -> Result<DomainName, LoadError> {
    let text = String::from_utf8_lossy(bytes);
    let refused = |problem| LoadError::Row {
        what,
        text: text.clone().into_owned(),
        problem,
    };
    let name = DomainName::parse_typed(&text).map_err(|rule| refused(rule.into()))?;
    if name.as_str().as_bytes() != bytes {
        return Err(refused(RowProblem::Form));
    }
    Ok(name)
}

/// The address of `local_part`, as this crate stores one, in the domain
/// numbered `domain`.
fn stored_address(
    local_part: &[u8],
    domain: i64,
    domains: &BTreeMap<i64, DomainName>,
) -> Result<Address, RowProblem> {
    let domain = domains.get(&domain).ok_or(RowProblem::NoDomain)?;
    let address = Address::new(&String::from_utf8_lossy(local_part), domain.clone())?;
    if address.local_part().as_bytes() != local_part {
        return Err(RowProblem::LocalPartForm);
    }
    Ok(address)
}

fn stored_account(
    row: &AccountRow,
    domains: &BTreeMap<i64, DomainName>,
) -> Result<(AccountId, Account), RowProblem> {
    let id = account_id(row.id).ok_or(RowProblem::Id)?;
    let address = stored_address(&row.local_part, row.domain, domains)?;
    if is_reserved(address.local_part()) {
        return Err(RowProblem::Reserved);
    }
    let quota_bytes = row
        .quota_bytes
        .map(|bytes| {
            u64::try_from(bytes)
                .ok()
                .filter(|&bytes| bytes <= ACCOUNT_QUOTA_MAX_BYTES)
                .ok_or(RowProblem::Quota)
        })
        .transpose()?;
    let account = Account {
        suspended: row.suspended,
        closed_at_unix_ms: row.closed_at_unix_ms,
        quota_bytes,
        ..Account::new(address)
    };
    Ok((id, account))
}

/// The refusal of a row about the account numbered `number`.
fn refused_account(what: &'static str, number: i64, problem: RowProblem) -> LoadError {
    let account = account_id(number).map_or_else(|| number.to_string(), |id| id.to_string());
    LoadError::AccountRow {
        what,
        account,
        problem,
    }
}

async fn read(store: &Store) -> Result<Stored, StoreError> {
    store
        .read(DatabaseName::Global, |connection| {
            let rows = |sql: &str| -> Result<Rows, _> {
                connection
                    .prepare(sql)?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            };
            Ok(Stored {
                domains: rows("SELECT CAST(name AS BLOB), id FROM domains ORDER BY id")?,
                host_names: rows(
                    "SELECT CAST(name AS BLOB), domain FROM domain_host_names ORDER BY name",
                )?,
                accounts: connection
                    .prepare(
                        "SELECT id, CAST(local_part AS BLOB), domain, suspended,
                             closed_at_unix_ms, quota_bytes
                         FROM accounts ORDER BY id",
                    )?
                    .query_map([], |row| {
                        Ok(AccountRow {
                            id: row.get(0)?,
                            local_part: row.get(1)?,
                            domain: row.get(2)?,
                            suspended: row.get(3)?,
                            closed_at_unix_ms: row.get(4)?,
                            quota_bytes: row.get(5)?,
                        })
                    })?
                    .collect::<Result<_, _>>()?,
                send_as: connection
                    .prepare(
                        "SELECT account, CAST(local_part AS BLOB), domain
                         FROM account_send_as ORDER BY account, domain, local_part",
                    )?
                    .query_map([], |row| {
                        Ok(SendAsRow {
                            account: row.get(0)?,
                            local_part: row.get(1)?,
                            domain: row.get(2)?,
                        })
                    })?
                    .collect::<Result<_, _>>()?,
                mta_sts: rows(
                    "SELECT CAST(mode AS BLOB), domain FROM domain_mta_sts ORDER BY domain",
                )?,
                postmasters: connection
                    .prepare("SELECT domain, account FROM domain_postmasters ORDER BY domain")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()?,
            })
        })
        .await
}

/// What the tables of `store` hold.
pub(crate) async fn contents(store: &Store) -> Result<Contents, LoadError> {
    let stored = read(store).await?;
    let mut names = BTreeMap::new();
    let mut domains = Domains::new();
    for (text, id) in stored.domains {
        let name = stored_name(DOMAIN_ROW, &text)?;
        domains.insert(name.clone(), BTreeSet::new());
        names.insert(id, name);
    }
    for (text, id) in stored.host_names {
        let name = stored_name(HOST_NAME_ROW, &text)?;
        let refused = |problem| LoadError::Row {
            what: HOST_NAME_ROW,
            text: name.to_string(),
            problem,
        };
        let domain = names
            .get(&id)
            .ok_or_else(|| refused(RowProblem::NoDomain))?;
        if !name.is_below(domain) {
            return Err(refused(RowProblem::OutsideDomain));
        }
        domains.entry(domain.clone()).or_default().insert(name);
    }
    let mut accounts = BTreeMap::new();
    for row in stored.accounts {
        let (id, account) = stored_account(&row, &names)
            .map_err(|problem| refused_account(ACCOUNT_ROW, row.id, problem))?;
        accounts.insert(id, account);
    }
    for row in stored.send_as {
        let refused = |problem| refused_account(SEND_AS_ROW, row.account, problem);
        let address = stored_address(&row.local_part, row.domain, &names).map_err(refused)?;
        account_id(row.account)
            .and_then(|id| accounts.get_mut(&id))
            .ok_or_else(|| refused(RowProblem::NoAccount))?
            .send_as
            .insert(address);
    }
    let mut mta_sts = MtaStsModes::new();
    for (text, id) in stored.mta_sts {
        let text = String::from_utf8_lossy(&text);
        let refused = |problem| LoadError::Row {
            what: MTA_STS_ROW,
            text: text.clone().into_owned(),
            problem,
        };
        let mode = MtaStsMode::from_name(&text).ok_or_else(|| refused(RowProblem::Mode))?;
        let domain = names.get(&id);
        let domain = domain.ok_or_else(|| refused(RowProblem::NoDomain))?;
        mta_sts.insert(domain.clone(), mode);
    }
    let mut postmasters = BTreeMap::new();
    for (domain, account) in stored.postmasters {
        let name = names.get(&domain);
        let refused = |problem| LoadError::Row {
            what: POSTMASTER_ROW,
            text: name.map_or_else(|| domain.to_string(), DomainName::to_string),
            problem,
        };
        let name = name.ok_or_else(|| refused(RowProblem::NoDomain))?;
        let account = account_id(account)
            .filter(|id| accounts.contains_key(id))
            .ok_or_else(|| refused(RowProblem::NoAccount))?;
        postmasters.insert(name.clone(), account);
    }
    Ok(Contents {
        domains,
        postmasters,
        accounts,
        mta_sts,
    })
}

/// The refusal of `domain`, a derived name of which breaks `rule`.
pub(crate) fn no_derived_name(domain: &DomainName, rule: InvalidDomainName) -> LoadError {
    LoadError::Row {
        what: DOMAIN_ROW,
        text: domain.to_string(),
        problem: rule.into(),
    }
}
