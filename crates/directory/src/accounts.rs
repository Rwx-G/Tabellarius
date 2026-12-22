//! The ops and tables of the accounts.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, DatabaseName, MailboxRole, Prepare, Store, StoreError, Table,
    TableLifecycle, Tx, TxError, decode_payload, encode_payload,
};
use tabellarius_types::address::Address;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId, DomainId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{
    ACCOUNT_QUOTA_MAX_BYTES, DOMAIN_USES_LISTED_MAX, SEND_AS_GRANTS_MAX,
};

use crate::aliases;
use crate::ops::{DirectoryError, Refusal, Uses, hosted_or_refused, number};
use crate::snapshot::is_reserved;

const ACCOUNTS: &str = "accounts";
const SEND_AS: &str = "account_send_as";
const POSTMASTERS: &str = "domain_postmasters";
/// The one row holding the last UIDVALIDITY set apart for an account.
const UID_VALIDITY: &str = "account_uid_validity";

/// The UIDVALIDITY values an account is created with, one for each Mailbox.
const UID_VALIDITIES: u32 = MailboxRole::ALL.len() as u32;

/// What an account is, as far as mail for it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountState {
    /// It is used.
    Active,
    /// Nobody signs in to it; mail still arrives.
    Suspended,
    /// It is about to be destroyed: no mail arrives, and its address is kept
    /// from another holder.
    Closed,
}

impl AccountState {
    pub(crate) const fn new(suspended: bool, closed: bool) -> Self {
        match (closed, suspended) {
            (true, _) => AccountState::Closed,
            (false, true) => AccountState::Suspended,
            (false, false) => AccountState::Active,
        }
    }

    /// The word for it.
    pub const fn as_str(self) -> &'static str {
        match self {
            AccountState::Active => "active",
            AccountState::Suspended => "suspended",
            AccountState::Closed => "closed",
        }
    }
}

impl fmt::Display for AccountState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A change of one account somebody asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountChange {
    /// Suspends an active account.
    Suspend,
    /// Makes a suspended account active.
    Resume,
    /// Closes an account that is not closed.
    Delete,
    /// Gives a closed account the state it had when it was closed.
    Undelete,
    /// Gives it another address. The one before goes to a new holder once no
    /// account may send as it.
    Rename(Address),
    /// Gives it a quota in bytes, or none.
    SetQuota(Option<u64>),
    /// Lets it send as an address of a Hosted domain beside its own.
    GrantSendAs(Address),
    /// Takes that back.
    RevokeSendAs(Address),
}

impl AccountChange {
    /// Whether an account in `state` can have it. A closed one keeps what it
    /// has until it is destroyed, but for a grant, which holds back the
    /// removal of a domain that may be another's.
    pub(crate) const fn possible_in(&self, state: AccountState) -> bool {
        match self {
            AccountChange::Suspend => matches!(state, AccountState::Active),
            AccountChange::Resume => matches!(state, AccountState::Suspended),
            AccountChange::Undelete => matches!(state, AccountState::Closed),
            AccountChange::Delete
            | AccountChange::Rename(_)
            | AccountChange::SetQuota(_)
            | AccountChange::GrantSendAs(_) => !matches!(state, AccountState::Closed),
            AccountChange::RevokeSendAs(_) => true,
        }
    }

    /// What the account cannot be, in a refusal.
    const fn refused_as(&self) -> &'static str {
        match self {
            AccountChange::Suspend => "suspended",
            AccountChange::Resume => "resumed",
            AccountChange::Delete => "deleted",
            AccountChange::Undelete => "undeleted",
            AccountChange::Rename(_) => "renamed",
            AccountChange::SetQuota(_) => "given a quota",
            AccountChange::GrantSendAs(_) => "granted an address to send as",
            AccountChange::RevokeSendAs(_) => "changed",
        }
    }
}

/// A change about an account, with what the snapshot it was decided on says.
/// The writer checks that the tables say the same, so that the snapshot made
/// for after the change, and its audit entries, tell what was committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Create {
        /// The id the account gets: its keys are wrapped for it before the
        /// batch is made.
        account: AccountId,
        address: Address,
        /// The UIDVALIDITY of its first Mailbox.
        first_uid_validity: u32,
        /// Whether it becomes the postmaster account of its domain.
        postmaster: bool,
    },
    Change {
        account: AccountId,
        address: Address,
        change: AccountChange,
        /// Whether it becomes the postmaster account of the domain it has an
        /// address in afterwards.
        postmaster: bool,
    },
    SetPostmaster {
        domain: DomainName,
        account: AccountId,
        address: Address,
    },
}

impl Asked {
    /// The domain that gets another postmaster account by it, and that
    /// account.
    pub(crate) fn new_postmaster(&self) -> Option<(&DomainName, AccountId)> {
        match self {
            Asked::Create {
                account,
                address,
                postmaster: true,
                ..
            } => Some((address.domain(), *account)),
            Asked::Change {
                account,
                address,
                change,
                postmaster: true,
            } => {
                let address = match change {
                    AccountChange::Rename(to) => to,
                    _ => address,
                };
                Some((address.domain(), *account))
            }
            Asked::SetPostmaster {
                domain, account, ..
            } => Some((domain, *account)),
            Asked::Create { .. } | Asked::Change { .. } => None,
        }
    }

    /// The number of the variant it is logged as.
    pub(crate) const fn variant(&self) -> u16 {
        match self {
            Asked::Create { .. } => 5,
            Asked::Change { change, .. } => match change {
                AccountChange::Suspend => 6,
                AccountChange::Resume => 7,
                AccountChange::Delete => 8,
                AccountChange::Undelete => 9,
                AccountChange::Rename(_) => 10,
                AccountChange::SetQuota(_) => 11,
                AccountChange::GrantSendAs(_) => 12,
                AccountChange::RevokeSendAs(_) => 13,
            },
            Asked::SetPostmaster { .. } => 14,
        }
    }
}

/// A change about an account as logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Logged {
    CreateAccount(CreateAccount),
    SuspendAccount(OfAccount),
    ResumeAccount(OfAccount),
    CloseAccount(CloseAccount),
    ReopenAccount(ReopenAccount),
    RenameAccount(RenameAccount),
    SetAccountQuota(SetAccountQuota),
    GrantSendAs(SendAs),
    RevokeSendAs(SendAs),
    SetPostmaster(SetPostmaster),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CreateAccount {
    id: AccountId,
    domain: DomainId,
    local_part: String,
    /// The last UIDVALIDITY set apart for its Mailboxes.
    last_uid_validity: u32,
    /// Whether it becomes the postmaster account of `domain`.
    postmaster: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfAccount {
    id: AccountId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloseAccount {
    id: AccountId,
    at_unix_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReopenAccount {
    id: AccountId,
    /// The domain it becomes the postmaster account of.
    postmaster_of: Option<DomainId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RenameAccount {
    id: AccountId,
    domain: DomainId,
    local_part: String,
    /// Whether it becomes the postmaster account of `domain`.
    postmaster: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SetAccountQuota {
    id: AccountId,
    bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SendAs {
    account: AccountId,
    domain: DomainId,
    local_part: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SetPostmaster {
    domain: DomainId,
    account: AccountId,
}

pub(crate) fn account_number(id: AccountId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The account id `number` is, when it is one.
pub(crate) fn account_id(number: i64) -> Option<AccountId> {
    u64::try_from(number)
        .ok()
        .and_then(NonZeroU64::new)
        .map(AccountId::from_allocated)
}

/// What the next account gets. The writer refuses to create it with anything
/// else ([`DirectoryError::Outdated`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Next {
    pub(crate) account: AccountId,
    /// None once the last UIDVALIDITY there is was given.
    pub(crate) first_uid_validity: Option<u32>,
}

/// The last id given to a row of the table `?1`, which never gives one twice.
pub(crate) const LAST_ALLOCATED: &str =
    "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = ?1";

const LAST_UID_VALIDITY: &str = "SELECT last FROM account_uid_validity";

/// The first UIDVALIDITY of an account created at `at_unix_ms`, `last` being
/// the last one set apart for the account before: the time in seconds, or one
/// more than `last` when that is higher. An address may pass from an account
/// to another, and a client that knows it must not take the Mailboxes of the
/// second for those of the first. The time keeps that true in a data
/// directory made anew, which has no `last`.
fn first_uid_validity(at_unix_ms: i64, last: Option<u32>) -> Option<u32> {
    let seconds = u32::try_from(at_unix_ms / 1000).unwrap_or(0);
    let first = seconds.max(last.unwrap_or(0).checked_add(1)?);
    last_uid_validity(first).map(|_| first)
}

/// The last UIDVALIDITY of an account whose first one is `first`.
fn last_uid_validity(first: u32) -> Option<u32> {
    first.checked_add(UID_VALIDITIES - 1)
}

/// What the next account gets, created at `at_unix_ms`.
pub(crate) async fn next_account(store: &Store, at_unix_ms: i64) -> Result<Next, StoreError> {
    let (last, last_uid_validity) = store
        .read(DatabaseName::Global, |connection| {
            let last: i64 = connection.query_row(LAST_ALLOCATED, [ACCOUNTS], |row| row.get(0))?;
            let last_uid_validity: Option<u32> =
                connection.query_row(&format!("SELECT ({LAST_UID_VALIDITY})"), [], |row| {
                    row.get(0)
                })?;
            Ok((last, last_uid_validity))
        })
        .await?;
    // Past the last id, the allocation in the writer says there is none.
    let last = u64::try_from(last).unwrap_or(0);
    Ok(Next {
        account: AccountId::from_allocated(NonZeroU64::MIN.saturating_add(last)),
        first_uid_validity: first_uid_validity(at_unix_ms, last_uid_validity),
    })
}

/// The account whose address is `address`.
fn holder(
    prepare: &Prepare<'_>,
    address: &Address,
) -> Result<Option<(i64, AccountState)>, TxError> {
    prepare.query_optional(
        "SELECT accounts.id, accounts.suspended, accounts.closed_at_unix_ms IS NOT NULL
         FROM accounts JOIN domains ON domains.id = accounts.domain
         WHERE domains.name = ?1 AND accounts.local_part = ?2",
        (address.domain().as_str(), address.local_part()),
        |row| Ok((row.get(0)?, AccountState::new(row.get(1)?, row.get(2)?))),
    )
}

/// The state of the account whose address is `address`, which must be
/// `account`.
pub(crate) fn state_of(
    prepare: &Prepare<'_>,
    account: AccountId,
    address: &Address,
) -> Result<AccountState, DirectoryError> {
    match holder(prepare, address)? {
        None => Err(Refusal::NoSuchAccount {
            address: address.clone(),
        }
        .into()),
        Some((id, state)) if id == account_number(account) => Ok(state),
        Some(_) => Err(DirectoryError::Outdated),
    }
}

/// Refuses `account`, whose address must be `address`, when it is closed: it
/// is then nothing that mail is led to, such as `refused_as`.
pub(crate) fn check_open(
    prepare: &Prepare<'_>,
    account: AccountId,
    address: &Address,
    refused_as: &'static str,
) -> Result<(), DirectoryError> {
    let state = state_of(prepare, account, address)?;
    if state != AccountState::Closed {
        return Ok(());
    }
    Err(Refusal::NotInState {
        address: address.clone(),
        state,
        refused_as,
    }
    .into())
}

/// Refuses `address` while an account may send as it: the grant would go on
/// for the address of whoever gets it now, who did not make it.
fn check_not_granted(
    prepare: &Prepare<'_>,
    domain: DomainId,
    address: &Address,
) -> Result<(), DirectoryError> {
    let (domain, local_part) = (number(domain), address.local_part());
    let count = prepare.query_optional(
        "SELECT count(*) FROM account_send_as WHERE domain = ?1 AND local_part = ?2",
        (domain, local_part),
        |row| row.get(0),
    )?;
    let accounts = prepare.query_rows(
        "SELECT accounts.local_part || '@' || domains.name
         FROM account_send_as
         JOIN accounts ON accounts.id = account_send_as.account
         JOIN domains ON domains.id = accounts.domain
         WHERE account_send_as.domain = ?1 AND account_send_as.local_part = ?2
         ORDER BY domains.name, accounts.local_part LIMIT ?3",
        (domain, local_part, LISTED),
        |row| row.get(0),
    )?;
    let granted_to = counted(count, accounts);
    if granted_to.is_none() {
        return Ok(());
    }
    let address = address.clone();
    Err(Refusal::AddressGranted {
        address,
        granted_to,
    }
    .into())
}

/// The id of the domain of `address`, refused when no account nor Alias can
/// get that address.
pub(crate) fn free(prepare: &Prepare<'_>, address: &Address) -> Result<DomainId, DirectoryError> {
    if is_reserved(address.local_part()) {
        let address = address.clone();
        return Err(Refusal::ReservedAddress { address }.into());
    }
    let domain = hosted_or_refused(prepare, address.domain())?;
    if let Some((_, state)) = holder(prepare, address)? {
        let address = address.clone();
        return Err(Refusal::AddressTaken { address, state }.into());
    }
    if aliases::holder(prepare, address)?.is_some() {
        let address = address.clone();
        return Err(Refusal::AddressOfAlias { address }.into());
    }
    check_not_granted(prepare, domain, address)?;
    Ok(domain)
}

/// Whether the reserved addresses of `domain` lead nowhere: it has no
/// postmaster account, or a closed one.
fn lacks_postmaster(prepare: &Prepare<'_>, domain: DomainId) -> Result<bool, TxError> {
    let serves = prepare.query_optional(
        "SELECT accounts.closed_at_unix_ms IS NULL
         FROM domain_postmasters JOIN accounts ON accounts.id = domain_postmasters.account
         WHERE domain_postmasters.domain = ?1",
        [number(domain)],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(serves != Some(true))
}

/// Refuses `asked`, whether an account becomes the postmaster account of
/// `domain`, when the tables say otherwise.
fn check_postmaster(
    prepare: &Prepare<'_>,
    domain: DomainId,
    asked: bool,
) -> Result<(), DirectoryError> {
    if lacks_postmaster(prepare, domain)? == asked {
        Ok(())
    } else {
        Err(DirectoryError::Outdated)
    }
}

/// Refuses to close `account` while it is the postmaster account of a domain
/// that another account can serve: for its own domain another account of that
/// domain, for any other domain another account of the server, neither
/// closed. The last account of a domain can thus be closed.
fn check_replaced(
    prepare: &Prepare<'_>,
    account: AccountId,
    address: &Address,
) -> Result<(), DirectoryError> {
    const SERVED: &str = "domain_postmasters
         JOIN domains ON domains.id = domain_postmasters.domain
         JOIN accounts ON accounts.id = domain_postmasters.account
         WHERE domain_postmasters.account = ?1 AND EXISTS (
             SELECT 1 FROM accounts AS other
             WHERE other.id <> ?1 AND other.closed_at_unix_ms IS NULL
                 AND (other.domain = domains.id OR accounts.domain <> domains.id))";
    let account = account_number(account);
    let count = prepare.query_optional(
        &format!("SELECT count(*) FROM {SERVED}"),
        [account],
        |row| row.get(0),
    )?;
    let names = prepare.query_rows(
        &format!("SELECT domains.name FROM {SERVED} ORDER BY domains.name LIMIT ?2"),
        (account, LISTED),
        |row| row.get(0),
    )?;
    let domains = counted(count, names);
    if domains.is_none() {
        return Ok(());
    }
    let address = address.clone();
    Err(Refusal::ServesDomains { address, domains }.into())
}

fn is_granted(prepare: &Prepare<'_>, grant: &SendAs) -> Result<bool, TxError> {
    let found = prepare.query_optional(
        "SELECT 1 FROM account_send_as WHERE account = ?1 AND domain = ?2 AND local_part = ?3",
        (
            account_number(grant.account),
            number(grant.domain),
            &grant.local_part,
        ),
        |_| Ok(()),
    )?;
    Ok(found.is_some())
}

fn change_account(
    account: AccountId,
    address: &Address,
    change: AccountChange,
    postmaster: bool,
    prepare: &Prepare<'_>,
) -> Result<Logged, DirectoryError> {
    let state = state_of(prepare, account, address)?;
    if !change.possible_in(state) {
        return Err(Refusal::NotInState {
            address: address.clone(),
            state,
            refused_as: change.refused_as(),
        }
        .into());
    }
    let grant = |send_as: &Address| -> Result<SendAs, DirectoryError> {
        Ok(SendAs {
            account,
            domain: hosted_or_refused(prepare, send_as.domain())?,
            local_part: send_as.local_part().to_owned(),
        })
    };
    Ok(match change {
        AccountChange::Suspend => Logged::SuspendAccount(OfAccount { id: account }),
        AccountChange::Resume => Logged::ResumeAccount(OfAccount { id: account }),
        AccountChange::Delete => {
            check_replaced(prepare, account, address)?;
            Logged::CloseAccount(CloseAccount {
                id: account,
                at_unix_ms: prepare.at_unix_ms(),
            })
        }
        AccountChange::Undelete => {
            let domain = hosted_or_refused(prepare, address.domain())?;
            check_postmaster(prepare, domain, postmaster)?;
            Logged::ReopenAccount(ReopenAccount {
                id: account,
                postmaster_of: postmaster.then_some(domain),
            })
        }
        AccountChange::Rename(to) => {
            let domain = free(prepare, &to)?;
            check_postmaster(prepare, domain, postmaster)?;
            Logged::RenameAccount(RenameAccount {
                id: account,
                domain,
                local_part: to.local_part().to_owned(),
                postmaster,
            })
        }
        AccountChange::SetQuota(bytes) => {
            if bytes.is_some_and(|bytes| bytes > ACCOUNT_QUOTA_MAX_BYTES) {
                return Err(Refusal::QuotaTooLarge.into());
            }
            Logged::SetAccountQuota(SetAccountQuota { id: account, bytes })
        }
        AccountChange::GrantSendAs(send_as) => {
            let grant = grant(&send_as)?;
            let address = address.clone();
            if send_as == address {
                return Err(Refusal::OwnAddress { address }.into());
            }
            if is_granted(prepare, &grant)? {
                return Err(Refusal::GrantedAlready { address, send_as }.into());
            }
            let count = prepare.query_optional(
                "SELECT count(*) FROM account_send_as WHERE account = ?1",
                [account_number(account)],
                |row| row.get::<_, i64>(0),
            )?;
            let count = usize::try_from(count.unwrap_or_default()).unwrap_or(usize::MAX);
            if count >= SEND_AS_GRANTS_MAX {
                return Err(Refusal::TooManyGrants { address }.into());
            }
            Logged::GrantSendAs(grant)
        }
        AccountChange::RevokeSendAs(send_as) => {
            let grant = grant(&send_as)?;
            if !is_granted(prepare, &grant)? {
                let address = address.clone();
                return Err(Refusal::NotGranted { address, send_as }.into());
            }
            Logged::RevokeSendAs(grant)
        }
    })
}

pub(crate) fn prepare(asked: Asked, prepare: &mut Prepare<'_>) -> Result<Logged, DirectoryError> {
    match asked {
        Asked::Create {
            account,
            address,
            first_uid_validity,
            postmaster,
        } => {
            let domain = free(prepare, &address)?;
            check_postmaster(prepare, domain, postmaster)?;
            if prepare.allocate::<AccountId>(ACCOUNTS)? != account {
                return Err(DirectoryError::Outdated);
            }
            let last = prepare.query_optional(LAST_UID_VALIDITY, [], |row| row.get::<_, u32>(0))?;
            let last_uid_validity = last_uid_validity(first_uid_validity)
                .filter(|_| last.is_none_or(|last| last < first_uid_validity))
                .ok_or(DirectoryError::Outdated)?;
            Ok(Logged::CreateAccount(CreateAccount {
                id: account,
                domain,
                local_part: address.local_part().to_owned(),
                last_uid_validity,
                postmaster,
            }))
        }
        Asked::Change {
            account,
            address,
            change,
            postmaster,
        } => change_account(account, &address, change, postmaster, prepare),
        Asked::SetPostmaster {
            domain,
            account,
            address,
        } => {
            let domain = hosted_or_refused(prepare, &domain)?;
            check_open(prepare, account, &address, "a postmaster account")?;
            Ok(Logged::SetPostmaster(SetPostmaster { domain, account }))
        }
    }
}

/// The rows a query lists at most.
pub(crate) const LISTED: i64 = DOMAIN_USES_LISTED_MAX as i64;

/// The `count` rows a query found, `texts` telling the first [`LISTED`].
pub(crate) fn counted(count: Option<i64>, texts: Vec<String>) -> Uses {
    Uses::new(count.map_or(0, i64::cast_unsigned), texts)
}

/// What uses the domain `domain` in the tables here. The choice of its
/// postmaster account is none: it goes with the domain.
pub(crate) fn uses(prepare: &Prepare<'_>, domain: DomainId) -> Result<Uses, TxError> {
    let mut uses = Uses::default();
    for (count, list) in [
        (
            "SELECT count(*) FROM accounts WHERE domain = ?1",
            "SELECT CASE WHEN closed_at_unix_ms IS NULL THEN 'the account ' ELSE 'the closed account ' END
                 || accounts.local_part || '@' || domains.name
             FROM accounts JOIN domains ON domains.id = accounts.domain
             WHERE accounts.domain = ?1 ORDER BY accounts.local_part LIMIT ?2",
        ),
        (
            "SELECT count(*) FROM account_send_as WHERE domain = ?1",
            "SELECT 'the Send-as grant of ' || accounts.local_part || '@' || of_account.name
                 || ' for ' || account_send_as.local_part || '@' || domains.name
             FROM account_send_as
             JOIN domains ON domains.id = account_send_as.domain
             JOIN accounts ON accounts.id = account_send_as.account
             JOIN domains AS of_account ON of_account.id = accounts.domain
             WHERE account_send_as.domain = ?1
             ORDER BY account_send_as.local_part, accounts.id LIMIT ?2",
        ),
    ] {
        let count = prepare.query_optional(count, [number(domain)], |row| row.get(0))?;
        let texts = prepare.query_rows(list, (number(domain), LISTED), |row| row.get(0))?;
        uses.add(counted(count, texts));
    }
    Ok(uses)
}

/// Takes back the choice of the postmaster account of `domain`, which is
/// being removed.
pub(crate) fn forget_postmaster(tx: &Tx<'_>, domain: DomainId) -> Result<(), TxError> {
    tx.execute(
        "DELETE FROM domain_postmasters WHERE domain = ?1",
        [number(domain)],
    )?;
    Ok(())
}

impl Logged {
    pub(crate) const fn variant(&self) -> u16 {
        match self {
            Logged::CreateAccount(_) => 5,
            Logged::SuspendAccount(_) => 6,
            Logged::ResumeAccount(_) => 7,
            Logged::CloseAccount(_) => 8,
            Logged::ReopenAccount(_) => 9,
            Logged::RenameAccount(_) => 10,
            Logged::SetAccountQuota(_) => 11,
            Logged::GrantSendAs(_) => 12,
            Logged::RevokeSendAs(_) => 13,
            Logged::SetPostmaster(_) => 14,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            Logged::CreateAccount(payload) => encode_payload(payload),
            Logged::SuspendAccount(payload) | Logged::ResumeAccount(payload) => {
                encode_payload(payload)
            }
            Logged::CloseAccount(payload) => encode_payload(payload),
            Logged::ReopenAccount(payload) => encode_payload(payload),
            Logged::RenameAccount(payload) => encode_payload(payload),
            Logged::SetAccountQuota(payload) => encode_payload(payload),
            Logged::GrantSendAs(payload) | Logged::RevokeSendAs(payload) => encode_payload(payload),
            Logged::SetPostmaster(payload) => encode_payload(payload),
        }
    }

    pub(crate) fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<Self, CodecError> {
        match (variant, version) {
            (5, 1) => decode_payload(payload).map(Logged::CreateAccount),
            (6, 1) => decode_payload(payload).map(Logged::SuspendAccount),
            (7, 1) => decode_payload(payload).map(Logged::ResumeAccount),
            (8, 1) => decode_payload(payload).map(Logged::CloseAccount),
            (9, 1) => decode_payload(payload).map(Logged::ReopenAccount),
            (10, 1) => decode_payload(payload).map(Logged::RenameAccount),
            (11, 1) => decode_payload(payload).map(Logged::SetAccountQuota),
            (12, 1) => decode_payload(payload).map(Logged::GrantSendAs),
            (13, 1) => decode_payload(payload).map(Logged::RevokeSendAs),
            (14, 1) => decode_payload(payload).map(Logged::SetPostmaster),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let serve = |domain: DomainId, account: AccountId| {
            tx.execute(
                "INSERT INTO domain_postmasters (domain, account) VALUES (?1, ?2)
                 ON CONFLICT (domain) DO UPDATE SET account = excluded.account",
                (number(domain), account_number(account)),
            )
        };
        match self {
            Logged::CreateAccount(CreateAccount {
                id,
                domain,
                local_part,
                last_uid_validity,
                postmaster,
            }) => {
                tx.execute(
                    "INSERT INTO accounts (id, domain, local_part, suspended)
                     VALUES (?1, ?2, ?3, 0)",
                    (account_number(*id), number(*domain), local_part),
                )?;
                tx.execute(
                    "INSERT INTO account_uid_validity (id, last) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET last = excluded.last",
                    [last_uid_validity],
                )?;
                if *postmaster {
                    serve(*domain, *id)?;
                }
            }
            Logged::SuspendAccount(OfAccount { id }) => {
                tx.execute(
                    "UPDATE accounts SET suspended = 1 WHERE id = ?1",
                    [account_number(*id)],
                )?;
            }
            Logged::ResumeAccount(OfAccount { id }) => {
                tx.execute(
                    "UPDATE accounts SET suspended = 0 WHERE id = ?1",
                    [account_number(*id)],
                )?;
            }
            Logged::CloseAccount(CloseAccount { id, at_unix_ms }) => {
                tx.execute(
                    "UPDATE accounts SET closed_at_unix_ms = ?2 WHERE id = ?1",
                    (account_number(*id), at_unix_ms),
                )?;
            }
            Logged::ReopenAccount(ReopenAccount { id, postmaster_of }) => {
                tx.execute(
                    "UPDATE accounts SET closed_at_unix_ms = NULL WHERE id = ?1",
                    [account_number(*id)],
                )?;
                if let Some(domain) = postmaster_of {
                    serve(*domain, *id)?;
                }
            }
            Logged::RenameAccount(RenameAccount {
                id,
                domain,
                local_part,
                postmaster,
            }) => {
                tx.execute(
                    "UPDATE accounts SET domain = ?2, local_part = ?3 WHERE id = ?1",
                    (account_number(*id), number(*domain), local_part),
                )?;
                if *postmaster {
                    serve(*domain, *id)?;
                }
            }
            Logged::SetAccountQuota(SetAccountQuota { id, bytes }) => {
                tx.execute(
                    "UPDATE accounts SET quota_bytes = ?2 WHERE id = ?1",
                    (account_number(*id), bytes.map(u64::cast_signed)),
                )?;
            }
            Logged::GrantSendAs(SendAs {
                account,
                domain,
                local_part,
            }) => {
                tx.execute(
                    "INSERT INTO account_send_as (account, domain, local_part)
                     VALUES (?1, ?2, ?3)",
                    (account_number(*account), number(*domain), local_part),
                )?;
            }
            Logged::RevokeSendAs(SendAs {
                account,
                domain,
                local_part,
            }) => {
                tx.execute(
                    "DELETE FROM account_send_as
                     WHERE account = ?1 AND domain = ?2 AND local_part = ?3",
                    (account_number(*account), number(*domain), local_part),
                )?;
            }
            Logged::SetPostmaster(SetPostmaster { domain, account }) => {
                serve(*domain, *account)?;
            }
        }
        Ok(())
    }

    /// One of each, for the golden fixtures.
    pub(crate) fn samples() -> Vec<Self> {
        let id = AccountId::from_allocated(NonZeroU64::MIN);
        let domain = DomainId::from_allocated(NonZeroU64::MIN);
        let local_part = || "user01".to_owned();
        let grant = || SendAs {
            account: id,
            domain,
            local_part: "sales".to_owned(),
        };
        vec![
            Logged::CreateAccount(CreateAccount {
                id,
                domain,
                local_part: local_part(),
                last_uid_validity: 1_796_515_205,
                postmaster: true,
            }),
            Logged::SuspendAccount(OfAccount { id }),
            Logged::ResumeAccount(OfAccount { id }),
            Logged::CloseAccount(CloseAccount {
                id,
                at_unix_ms: 1_796_515_200_000, // 2026-12-06T00:00:00Z
            }),
            Logged::ReopenAccount(ReopenAccount {
                id,
                postmaster_of: Some(domain),
            }),
            Logged::RenameAccount(RenameAccount {
                id,
                domain,
                local_part: local_part(),
                postmaster: false,
            }),
            Logged::SetAccountQuota(SetAccountQuota {
                id,
                bytes: Some(1 << 30),
            }),
            Logged::GrantSendAs(grant()),
            Logged::RevokeSendAs(grant()),
            Logged::SetPostmaster(SetPostmaster {
                domain,
                account: id,
            }),
        ]
    }
}

/// The accounts. A closed one keeps `suspended`, the state it gets back.
pub(crate) const ACCOUNTS_TABLE: Table = Table {
    name: ACCOUNTS,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE accounts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 domain INTEGER NOT NULL,
                 local_part TEXT NOT NULL,
                 suspended INTEGER NOT NULL CHECK (suspended IN (0, 1)),
                 closed_at_unix_ms INTEGER,
                 quota_bytes INTEGER,
                 UNIQUE (domain, local_part)
             ) STRICT;",
    keyed_hash: None,
};

pub(crate) const SEND_AS_TABLE: Table = Table {
    name: SEND_AS,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE account_send_as (
                 account INTEGER NOT NULL,
                 domain INTEGER NOT NULL,
                 local_part TEXT NOT NULL,
                 PRIMARY KEY (account, domain, local_part)
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX account_send_as_address ON account_send_as (domain, local_part);",
    keyed_hash: None,
};

/// The account the reserved addresses of each domain lead to.
pub(crate) const POSTMASTERS_TABLE: Table = Table {
    name: POSTMASTERS,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE domain_postmasters (
                 domain INTEGER PRIMARY KEY,
                 account INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX domain_postmasters_account ON domain_postmasters (account);",
    keyed_hash: None,
};

/// Apart from the accounts, whose destruction must not give a value back.
pub(crate) const UID_VALIDITY_TABLE: Table = Table {
    name: UID_VALIDITY,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE account_uid_validity (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 last INTEGER NOT NULL
             ) STRICT;",
    keyed_hash: None,
};

pub(crate) const UID_VALIDITY_LIFECYCLE: TableLifecycle = TableLifecycle {
    table: UID_VALIDITY,
    database: DatabaseKind::Global,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle::NO_PERSONAL_DATA,
    residue: None,
};

const fn about_accounts(
    table: &'static str,
    deletion: &'static [DeletionHook],
    residue: &'static str,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Identity,
            retention: Retention::WhileAccountExists,
            deletion,
        },
        residue: Some(OpLogResidue {
            what: residue,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

pub(crate) const ACCOUNTS_LIFECYCLE: TableLifecycle = about_accounts(
    ACCOUNTS,
    &[DeletionHook::AccountDestruction],
    "the ops that created, renamed and changed a destroyed account, with its id and each local part it had",
);

pub(crate) const SEND_AS_LIFECYCLE: TableLifecycle = about_accounts(
    SEND_AS,
    &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    "the ops that granted and revoked a Send-as address, with its local part and the id of the account",
);

pub(crate) const POSTMASTERS_LIFECYCLE: TableLifecycle = about_accounts(
    POSTMASTERS,
    &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    "the ops that made an account the postmaster account of a domain, with its id",
);
