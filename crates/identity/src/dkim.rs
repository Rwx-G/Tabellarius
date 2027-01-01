//! The DKIM keys of a running server: made, confirmed, retired, opened to sign.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_audit::{Action, AuditFamily, DkimKeyNamed, Target};
use tabellarius_crypto::{CryptoError, DkimKey, DkimProbe, DkimPublicKey, KeyGeneration};
use tabellarius_directory::{Changed, hosted_ids, still_hosted};
use tabellarius_store::{Batch, DatabaseName, OpFailure, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::dkim::{DkimKeyType, DkimRecord, Selector};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::DomainId;
use tabellarius_types::limits::{
    DKIM_OPEN_DOMAINS_MAX, DKIM_RETIRED_KEYS_MAX, DKIM_RETIRED_RECORD_KEPT,
};
use tokio::sync::watch;

use crate::changes::Changes;
use crate::dkim_ops::{id_of, number};
use crate::{
    AddDkimKeys, ChangeError, ConfirmDkimKeys, DiscardDkimKeys, DkimKeyState, DkimRefusal,
    IdentityError, IdentityFamily, IdentityOp, OfDomain, PruneDkimKeys, Refusal, SealDkimKey,
    StoredDkimKey,
};

/// The state of a key that signs, as the table has it.
const SIGNING: &str = "signing";
/// That of a retired one.
const RETIRED: &str = "retired";

const RECORD_KEPT_MS: i64 = DKIM_RETIRED_RECORD_KEPT.as_millis() as i64;

/// A DKIM key as it is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimKeyShown {
    /// Its selector.
    pub selector: Selector,
    /// Its type.
    pub key_type: DkimKeyType,
    /// Its size in bits.
    pub bits: u32,
    /// Where it stands.
    pub state: DkimKeyState,
    /// Whether it can sign. A retired key cannot; another one that cannot has a
    /// private key that does not open.
    pub is_usable: bool,
    /// When it was made or imported, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
    /// Its DNS record.
    pub record: DkimRecord,
}

impl DkimKeyShown {
    fn named(&self) -> DkimKeyNamed {
        DkimKeyNamed {
            selector: self.selector.clone(),
            key_type: self.key_type,
        }
    }
}

/// A DKIM key that signs.
pub struct DkimSigner {
    /// Its selector, for the tag `s=`.
    pub selector: Selector,
    /// The key.
    pub key: DkimKey,
}

/// What the mail of a domain is signed with.
#[derive(Clone)]
pub enum DkimSigning {
    /// Nothing: the domain is not hosted.
    NotHosted,
    /// Nothing: the domain has no key that signs.
    NoKey {
        /// Whether keys wait for their records.
        has_waiting: bool,
    },
    /// Nothing: none of the keys that sign opens.
    NoneOpens {
        /// Whether others wait for their records.
        has_waiting: bool,
    },
    /// These keys, one of a type at most.
    With(Arc<[DkimSigner]>),
    /// The same, without another one that is to sign and cannot be used.
    Partly {
        /// The keys.
        signers: Arc<[DkimSigner]>,
        /// Whether others wait for their records.
        has_waiting: bool,
    },
}

/// The keys of a domain that wait, each with what tells whether its record is
/// published: for [`DkimKeys::confirm`], which has these sign and no others.
pub struct WaitingKeys {
    domain: DomainName,
    keys: Vec<(DkimKeyShown, DkimPublicKey, DkimProbe)>,
}

impl WaitingKeys {
    /// The name of the record of each, and a probe its key made.
    pub fn probes(&self) -> Vec<(String, DkimProbe)> {
        let keys = self.keys.iter();
        keys.map(|(key, _, probe)| (key.record.name().to_owned(), probe.clone()))
            .collect()
    }
}

/// A row of the table.
struct Row {
    domain: DomainId,
    selector: Selector,
    bits: u32,
    public_key: DkimPublicKey,
    state: DkimKeyState,
    created_at_unix_ms: i64,
    sealed_key: Option<Vec<u8>>,
}

/// A row as SQLite has it.
type Columns = (
    i64,
    String,
    String,
    u32,
    Vec<u8>,
    String,
    i64,
    Option<i64>,
    Option<Vec<u8>>,
);

/// A row this build cannot read: an earlier or a later one may.
struct UnreadRow {
    selector: String,
    key_type: String,
    state: String,
    retired_at_unix_ms: Option<i64>,
}

/// The keys of a domain, in the order they were made in. Those that cannot be
/// read keep no command from the others, and no key that cannot be read goes
/// unless the log says so.
struct Rows {
    read: Vec<Row>,
    unread: Vec<UnreadRow>,
}

impl Rows {
    fn of(columns: Vec<Columns>) -> Self {
        let (mut read, mut unread) = (Vec::new(), Vec::new());
        for columns in columns {
            let of_unread = UnreadRow {
                selector: columns.1.clone(),
                key_type: columns.2.clone(),
                state: columns.5.clone(),
                retired_at_unix_ms: columns.7,
            };
            match Row::of(columns) {
                Ok(row) => read.push(row),
                Err(error) => {
                    tracing::error!("{error}: it is passed over");
                    unread.push(of_unread);
                }
            }
        }
        Self { read, unread }
    }

    fn unread_in(&self, state: DkimKeyState) -> impl Iterator<Item = &UnreadRow> {
        let unread = self.unread.iter();
        unread.filter(move |row| row.state == state.name())
    }

    /// Refuses when a key of `domain` that waits cannot be read: it cannot be had
    /// sign, and those that wait sign together.
    fn check_waiting(&self, domain: &DomainName) -> Result<(), DkimRefusal> {
        let first = self.unread_in(DkimKeyState::Waiting).next();
        first.map_or(Ok(()), |row| {
            Err(DkimRefusal::Unreadable {
                domain: domain.clone(),
                selector: row.selector.clone(),
            })
        })
    }

    fn has_selector(&self, selector: &Selector) -> bool {
        let is_it = |row: &UnreadRow| row.selector.eq_ignore_ascii_case(selector.as_str());
        self.read.iter().any(|row| row.selector == *selector) || self.unread.iter().any(is_it)
    }

    /// Whether a key that is to sign does not, when those of `types` do. One
    /// whose type this build does not know is not missed beside one of each type
    /// it knows.
    fn lacks_a_signer(&self, types: &[DkimKeyType]) -> bool {
        let signing = self.read.iter();
        let mut signing = signing.filter(|row| row.state == DkimKeyState::Signing);
        signing.any(|row| !types.contains(&row.key_type()))
            || self.unread_in(DkimKeyState::Signing).any(|row| {
                match DkimKeyType::from_name(&row.key_type) {
                    Ok(key_type) => !types.contains(&key_type),
                    Err(_) => types.len() < DkimKeyType::ALL.len(),
                }
            })
    }
}

/// Says that keys nobody could read, those of `selectors`, were given up.
fn log_unread_gone(domain: &DomainName, selectors: &[String], what: &str) {
    for selector in selectors {
        tracing::warn!(%domain, ?selector, "a DKIM key that cannot be read was {what}");
    }
}

impl Row {
    fn of(columns: Columns) -> Result<Self, ChangeError> {
        let (domain, selector, key_type, bits, public_key, state, created_at, retired_at, sealed) =
            columns;
        let refused = |problem: String| ChangeError::Row(format!("{selector}: {problem}"));
        let key_type =
            DkimKeyType::from_name(&key_type).map_err(|error| refused(error.to_string()))?;
        let state = match (state.as_str(), retired_at) {
            ("waiting", None) => DkimKeyState::Waiting,
            (SIGNING, None) => DkimKeyState::Signing,
            (RETIRED, Some(at)) => DkimKeyState::Retired {
                record_until_unix_ms: at.saturating_add(RECORD_KEPT_MS),
            },
            _ => return Err(refused(format!("`{state}` is none of its states"))),
        };
        Ok(Self {
            domain: id_of(domain).ok_or_else(|| refused("its domain has no id".to_owned()))?,
            selector: Selector::parse(&selector).map_err(|error| refused(error.to_string()))?,
            bits,
            public_key: DkimPublicKey::new(key_type, public_key),
            state,
            created_at_unix_ms: created_at,
            sealed_key: sealed,
        })
    }

    fn key_type(&self) -> DkimKeyType {
        self.public_key.key_type()
    }

    fn is_retired(&self) -> bool {
        matches!(self.state, DkimKeyState::Retired { .. })
    }

    /// Its key, unless it is retired or does not open, which the log then says.
    fn open(&self, store: &Store) -> Result<Option<DkimKey>, StoreError> {
        let Some(sealed) = &self.sealed_key else {
            return Ok(None);
        };
        let problem = match store.open_dkim_key(sealed, &context(self.domain, &self.selector)) {
            Ok(key) if *key.public_key() == self.public_key => return Ok(Some(key)),
            Ok(_) => "it is not the one of its record".to_owned(),
            Err(StoreError::SigningKey(error)) => error.to_string(),
            Err(error) => return Err(error),
        };
        tracing::error!(
            selector = self.selector.as_str(),
            "the private key of a DKIM key cannot be used: {problem}"
        );
        Ok(None)
    }

    fn shown(&self, domain: &DomainName, is_usable: bool) -> Result<DkimKeyShown, ChangeError> {
        let record = DkimRecord::new(&self.selector, domain, self.public_key.record_text())
            .map_err(|error| ChangeError::Row(error.to_string()))?;
        Ok(DkimKeyShown {
            selector: self.selector.clone(),
            key_type: self.key_type(),
            bits: self.bits,
            state: self.state,
            is_usable,
            created_at_unix_ms: self.created_at_unix_ms,
            record,
        })
    }
}

/// The row a sealed key is bound to.
fn context(domain: DomainId, selector: &Selector) -> Vec<u8> {
    let selector = selector.as_str().to_ascii_lowercase();
    format!("dkim_keys\0{}\0{selector}", number(domain)).into_bytes()
}

/// The DKIM keys of the Hosted domains.
#[derive(Default)]
pub struct DkimKeys {
    state: Arc<State>,
    changes: Changes,
}

#[derive(Default)]
struct State {
    /// Told of every change.
    changed: watch::Sender<()>,
    /// Held from the look at the keys to the commit of what is decided on it.
    turn: tokio::sync::Mutex<()>,
    open: Mutex<Open>,
    /// Held while the keys of a domain are read and opened to sign: one domain
    /// at a time, and once for all who ask for it meanwhile.
    opening: tokio::sync::Mutex<()>,
    /// The newest generation every key that opens is sealed under.
    sealed_under: Mutex<Option<KeyGeneration>>,
}

/// The keys in memory.
#[derive(Default)]
struct Open {
    /// Goes up whenever `domains` is emptied: what was read before is not put
    /// there afterwards.
    emptied: u64,
    /// The domains that sent last, the last one first.
    domains: VecDeque<(DomainName, DkimSigning)>,
}

/// Empties the keys in memory when it is dropped, whatever a change came to.
struct EmptiesOpen<'a>(&'a State);

impl Drop for EmptiesOpen<'_> {
    fn drop(&mut self) {
        let mut open = self.0.open();
        open.emptied += 1;
        open.domains.clear();
        drop(open);
        self.0.changed.send_replace(());
    }
}

impl State {
    /// The keys of `domain` that are in memory, or how often that was emptied.
    fn kept(&self, domain: &DomainName) -> Result<DkimSigning, u64> {
        let mut open = self.open();
        let found = open.domains.iter().position(|(name, _)| name == domain);
        let found = found.and_then(|at| open.domains.remove(at));
        let found = found.ok_or(open.emptied)?;
        let signing = found.1.clone();
        open.domains.push_front(found);
        Ok(signing)
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sealed_under(&self) -> MutexGuard<'_, Option<KeyGeneration>> {
        self.sealed_under
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The turn of a change, after which nothing opened before is used again.
    async fn turn(&self) -> (EmptiesOpen<'_>, tokio::sync::MutexGuard<'_, ()>) {
        let turn = self.turn.lock().await;
        (EmptiesOpen(self), turn)
    }
}

/// On whose behalf a change is made, and when (UTC Unix milliseconds).
struct By {
    actor: Actor,
    at_unix_ms: i64,
}

impl DkimKeys {
    /// Makes a key of each type `domain` has neither waiting nor signing, on
    /// behalf of `actor`, at `at_unix_ms` (UTC Unix milliseconds). Gives those
    /// keys, which wait for their records: none when nothing was missing.
    ///
    /// The change goes to its end whether or not this future is still polled;
    /// so do the changes below. [`DkimKeys::finish`] waits for those left that
    /// way.
    pub async fn create(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<Vec<DkimKeyShown>, ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn().await;
            let (id, rows) = keys_of(&store, &domain).await?;
            rows.check_waiting(&domain)?;
            let has = |key_type| {
                let mut rows = rows.read.iter();
                rows.any(|row| row.key_type() == key_type && !row.is_retired())
            };
            let missing = DkimKeyType::ALL.into_iter().filter(|it| !has(*it));
            let missing: Vec<DkimKeyType> = missing.collect();
            if missing.is_empty() {
                return Ok(Vec::new());
            }
            let by = By { actor, at_unix_ms };
            let new = make(&store, &domain, id, &rows, missing, at_unix_ms).await?;
            let keys = named(&new.shown);
            new.commit(&store, by, Vec::new(), Action::DkimKeysCreate { keys })
                .await
        })
        .await
    }

    /// Makes a key of each type for `domain`, which wait for their records while
    /// those that sign go on. Deletes the retired keys whose records need not
    /// stay published any more.
    pub async fn rotate(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<Vec<DkimKeyShown>, ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn().await;
            let (id, mut rows) = keys_of(&store, &domain).await?;
            rows.check_waiting(&domain)?;
            let waits = |row: &Row| row.state == DkimKeyState::Waiting;
            if rows.read.iter().any(waits) {
                return Err(DkimRefusal::Waits { domain }.into());
            }
            let count = rows.read.len();
            rows.read.retain(|row| {
                !matches!(row.state, DkimKeyState::Retired { record_until_unix_ms }
                    if record_until_unix_ms < at_unix_ms)
            });
            let retired_before_unix_ms = at_unix_ms.saturating_sub(RECORD_KEPT_MS);
            let prune = IdentityOp::PruneDkimKeys(PruneDkimKeys {
                domain: id,
                retired_before_unix_ms,
            });
            let pruned: Vec<String> = rows
                .unread
                .iter()
                .filter(|row| {
                    let is_before = |at| at < retired_before_unix_ms;
                    row.state == RETIRED && row.retired_at_unix_ms.is_some_and(is_before)
                })
                .map(|row| row.selector.clone())
                .collect();
            let before = if rows.read.len() < count || !pruned.is_empty() {
                vec![prune]
            } else {
                Vec::new()
            };
            // Those the new ones take the place of are retired with the others.
            let unread = rows.unread_in(DkimKeyState::Signing).count();
            check_room(&domain, &rows.read, unread)?;
            let all = DkimKeyType::ALL.into();
            let by = By { actor, at_unix_ms };
            let new = make(&store, &domain, id, &rows, all, at_unix_ms).await?;
            let keys = named(&new.shown);
            let action = Action::DkimKeysRotate { keys };
            let shown = new.commit(&store, by, before, action).await?;
            log_unread_gone(&domain, &pruned, "deleted, long retired");
            Ok(shown)
        })
        .await
    }

    /// The keys of `domain` that wait, for whoever looks for their records.
    pub async fn waiting(
        &self,
        store: &Arc<Store>,
        domain: DomainName,
    ) -> Result<WaitingKeys, ChangeError> {
        let (_, rows) = keys_of(store, &domain).await?;
        rows.check_waiting(&domain)?;
        let mut rows = rows.read;
        rows.retain(|row| row.state == DkimKeyState::Waiting);
        if rows.is_empty() {
            return Err(DkimRefusal::NoneWaits { domain }.into());
        }
        let opened = opened(store, rows, |key| key).await?;
        let mut keys = Vec::new();
        for (row, key) in opened {
            let Some(key) = key else {
                let selector = row.selector;
                return Err(DkimRefusal::Unusable { domain, selector }.into());
            };
            let probe = key.probe()?;
            keys.push((row.shown(&domain, true)?, row.public_key, probe));
        }
        Ok(WaitingKeys { domain, keys })
    }

    /// Has the keys of `waiting` sign, and retires those of their types that
    /// signed, in one batch: whatever stops the server, the domain signs with
    /// the ones or with the others. `is_checked` says whether the records were
    /// found right, for the audit log. Gives the keys that sign now, then those
    /// that are retired.
    pub async fn confirm(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        waiting: WaitingKeys,
        is_checked: bool,
    ) -> Result<Vec<DkimKeyShown>, ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn().await;
            let WaitingKeys { domain, keys } = waiting;
            let (id, rows) = keys_of(&store, &domain).await?;
            rows.check_waiting(&domain)?;
            let signing = rows.unread_in(DkimKeyState::Signing);
            let unread: Vec<(String, String)> = signing
                .map(|row| (row.key_type.clone(), row.selector.clone()))
                .collect();
            let (now, others): (Vec<Row>, Vec<Row>) = rows
                .read
                .into_iter()
                .partition(|row| row.state == DkimKeyState::Waiting);
            let is_one = |row: &Row| {
                let mut keys = keys.iter();
                keys.any(|(key, public_key, _)| {
                    key.selector == row.selector && *public_key == row.public_key
                })
            };
            if now.len() != keys.len() || !now.iter().all(is_one) {
                return Err(DkimRefusal::Changed { domain }.into());
            }
            let mut sign = Vec::new();
            for mut row in now {
                row.state = DkimKeyState::Signing;
                sign.push(row.shown(&domain, true)?);
            }
            let is_replaced = |row: &Row| {
                let mut sign = sign.iter();
                row.state == DkimKeyState::Signing && sign.any(|key| key.key_type == row.key_type())
            };
            let mut retired = Vec::new();
            for mut row in others.into_iter().filter(is_replaced) {
                row.state = DkimKeyState::Retired {
                    record_until_unix_ms: at_unix_ms.saturating_add(RECORD_KEPT_MS),
                };
                retired.push(row.shown(&domain, false)?);
            }
            let op = IdentityOp::ConfirmDkimKeys(ConfirmDkimKeys {
                domain: id,
                selectors: selectors(&sign),
                at_unix_ms,
            });
            let action = Action::DkimKeysConfirm {
                retired: named(&retired),
                keys: named(&sign),
                is_checked,
            };
            commit(&store, By { actor, at_unix_ms }, [op], action, &domain).await?;
            let is_replaced =
                |key_type: &str| sign.iter().any(|key| key.key_type.name() == key_type);
            let unread = unread
                .into_iter()
                .filter(|(key_type, _)| is_replaced(key_type));
            let unread: Vec<String> = unread.map(|(_, selector)| selector).collect();
            log_unread_gone(&domain, &unread, "retired, and its private key deleted");
            sign.append(&mut retired);
            Ok(sign)
        })
        .await
    }

    /// Deletes the keys of `domain` that wait, and gives those that could be
    /// read; the log names the others.
    pub async fn discard(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<Vec<DkimKeyShown>, ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn().await;
            let (id, rows) = keys_of(&store, &domain).await?;
            let unread = rows.unread_in(DkimKeyState::Waiting);
            let unread: Vec<String> = unread.map(|row| row.selector.clone()).collect();
            let mut rows = rows.read;
            rows.retain(|row| row.state == DkimKeyState::Waiting);
            let keys: Result<Vec<DkimKeyShown>, ChangeError> =
                rows.iter().map(|row| row.shown(&domain, false)).collect();
            let keys = keys?;
            if keys.is_empty() && unread.is_empty() {
                return Err(DkimRefusal::NoneWaits { domain }.into());
            }
            let of_read = keys.iter().map(|key| key.selector.to_string());
            let op = IdentityOp::DiscardDkimKeys(DiscardDkimKeys {
                domain: id,
                selectors: of_read.chain(unread.iter().cloned()).collect(),
            });
            let action = Action::DkimKeysDiscard { keys: named(&keys) };
            commit(&store, By { actor, at_unix_ms }, [op], action, &domain).await?;
            log_unread_gone(&domain, &unread, "deleted");
            Ok(keys)
        })
        .await
    }

    /// Stores `key`, which was made elsewhere and whose record is published for
    /// `selector`, as one that signs for `domain`. Nothing is to be done when
    /// the domain has that key under that selector, a retired one too.
    pub async fn import(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        selector: Selector,
        key: DkimKey,
    ) -> Result<Changed, ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn().await;
            let (id, rows) = keys_of(&store, &domain).await?;
            if let Some(row) = rows.read.iter().find(|row| row.selector == selector) {
                if row.public_key == *key.public_key() {
                    return Ok(Changed::AsItWas);
                }
                return Err(DkimRefusal::SelectorTaken { domain, selector }.into());
            }
            let key_type = key.key_type();
            let mut unread = rows.unread_in(DkimKeyState::Signing);
            let signs_unread = unread.find(|row| row.key_type == key_type.name());
            if signs_unread.is_some() || rows.has_selector(&selector) {
                let selector =
                    signs_unread.map_or(selector.to_string(), |row| row.selector.clone());
                return Err(DkimRefusal::Unreadable { domain, selector }.into());
            }
            let signs =
                |row: &&Row| row.state == DkimKeyState::Signing && row.key_type() == key_type;
            if let Some(row) = rows.read.iter().find(signs) {
                let selector = row.selector.clone();
                return Err(DkimRefusal::Signs {
                    domain,
                    key_type,
                    selector,
                }
                .into());
            }
            selector.record_name(&domain).map_err(DkimRefusal::from)?;
            check_room(&domain, &rows.read, 1)?;
            let op = IdentityOp::ImportDkimKey(AddDkimKeys {
                domain: id,
                keys: vec![stored(&store, id, selector.clone(), &key)?],
                created_at_unix_ms: at_unix_ms,
            });
            let action = Action::DkimKeyImport {
                key: DkimKeyNamed { selector, key_type },
            };
            commit(&store, By { actor, at_unix_ms }, [op], action, &domain).await?;
            Ok(Changed::Made)
        })
        .await
    }

    /// The keys of each of `domains`, in the order they were made in; a domain
    /// that is not hosted has no entry. The log names those that cannot be read.
    pub async fn shown(
        &self,
        store: &Arc<Store>,
        domains: Vec<DomainName>,
    ) -> Result<BTreeMap<DomainName, Vec<DkimKeyShown>>, ChangeError> {
        let ids = hosted_ids(store, domains).await?;
        let rows = rows_of(store, ids.values().copied().collect()).await?.read;
        let names: BTreeMap<DomainId, &DomainName> =
            ids.iter().map(|(name, id)| (*id, name)).collect();
        let mut shown: BTreeMap<DomainName, Vec<DkimKeyShown>> =
            ids.keys().map(|name| (name.clone(), Vec::new())).collect();
        for (row, is_usable) in opened(store, rows, |key| key.is_some()).await? {
            if let Some(&name) = names.get(&row.domain)
                && let Some(keys) = shown.get_mut(name)
            {
                keys.push(row.shown(name, is_usable)?);
            }
        }
        Ok(shown)
    }

    /// What the mail of `domain` is signed with now. The keys of the domains
    /// that were asked for last are in memory; those of another are read and
    /// opened first. Whoever holds them may go on with them after a change.
    pub async fn signing(
        &self,
        store: &Arc<Store>,
        domain: &DomainName,
    ) -> Result<DkimSigning, ChangeError> {
        if let Ok(signing) = self.state.kept(domain) {
            return Ok(signing);
        }
        let _opening = self.state.opening.lock().await;
        let emptied = match self.state.kept(domain) {
            Ok(signing) => return Ok(signing),
            Err(emptied) => emptied,
        };
        let Some(id) = id_of_hosted(store, domain).await? else {
            return Ok(DkimSigning::NotHosted);
        };
        let mut rows = rows_of(store, [id].into()).await?;
        let has_waiting = rows
            .read
            .iter()
            .any(|row| row.state == DkimKeyState::Waiting);
        rows.read.retain(|row| row.state == DkimKeyState::Signing);
        // One that cannot be read is as one that does not open.
        if rows.read.is_empty() && rows.unread_in(DkimKeyState::Signing).next().is_none() {
            return Ok(DkimSigning::NoKey { has_waiting });
        }
        let mut signers = Vec::new();
        let read = std::mem::take(&mut rows.read);
        for (row, key) in opened(store, read, |key| key).await? {
            let selector = row.selector.clone();
            signers.extend(key.map(|key| DkimSigner { selector, key }));
            rows.read.push(row);
        }
        let types: Vec<DkimKeyType> = signers.iter().map(|it| it.key.key_type()).collect();
        let is_one_lacking = rows.lacks_a_signer(&types);
        let signers: Arc<[DkimSigner]> = signers.into();
        let signing = if signers.is_empty() {
            DkimSigning::NoneOpens { has_waiting }
        } else if is_one_lacking {
            DkimSigning::Partly {
                signers,
                has_waiting,
            }
        } else {
            DkimSigning::With(signers)
        };
        let mut open = self.state.open();
        if open.emptied == emptied {
            open.domains.push_front((domain.clone(), signing.clone()));
            open.domains.truncate(DKIM_OPEN_DOMAINS_MAX);
        }
        Ok(signing)
    }

    /// Told after every change that may have a domain signed otherwise.
    pub fn changes(&self) -> watch::Receiver<()> {
        self.state.changed.subscribe()
    }

    /// Deletes the keys of the domains that are hosted no longer, at
    /// `at_unix_ms` (UTC Unix milliseconds).
    pub async fn forget_removed(
        &self,
        store: &Arc<Store>,
        at_unix_ms: i64,
    ) -> Result<(), ChangeError> {
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn.lock().await;
            let with_keys: BTreeSet<DomainId> = store
                .read(DatabaseName::Global, |connection| {
                    connection
                        .prepare("SELECT DISTINCT domain FROM dkim_keys")?
                        .query_map([], |row| row.get(0))?
                        .collect::<Result<Vec<i64>, _>>()
                })
                .await?
                .into_iter()
                .filter_map(id_of)
                .collect();
            let hosted = still_hosted(&store, with_keys.clone()).await?;
            let gone: Vec<_> = with_keys
                .difference(&hosted)
                .map(|&domain| IdentityOp::DeleteDkimKeys(OfDomain { domain }))
                .collect();
            if gone.is_empty() {
                return Ok(());
            }
            let _empties = EmptiesOpen(&state);
            submit(&store, by_the_server(at_unix_ms), gone).await
        })
        .await
    }

    /// Seals every private key under the newest generation of the server DEK,
    /// so that the older ones can retire. One that does not open, or whose row
    /// this build refuses, stays as it is and holds its generation back.
    pub async fn seal_again(&self, store: &Arc<Store>, at_unix_ms: i64) -> Result<(), ChangeError> {
        let newest = store.newest_server_dek_generation()?;
        if *self.state.sealed_under() == Some(newest) {
            return Ok(());
        }
        let store = Arc::clone(store);
        self.change(async move |state| {
            let _turn = state.turn.lock().await;
            // One at a time: a server may have any number of them.
            let mut after = (0, String::new());
            while let Some(columns) = sealed_before(&store, newest, after).await? {
                after = (columns.0, columns.1.clone());
                let row = match Row::of(columns) {
                    Ok(row) => row,
                    Err(error) => {
                        tracing::error!("a stored DKIM key is not sealed again: {error}");
                        continue;
                    }
                };
                for (row, key) in opened(&store, vec![row], |key| key).await? {
                    let Some(key) = key else {
                        continue;
                    };
                    let sealed = store.seal_dkim_key(&key, &context(row.domain, &row.selector))?;
                    let op = IdentityOp::SealDkimKey(SealDkimKey {
                        domain: row.domain,
                        selector: row.selector,
                        key_generation: sealed.generation.get(),
                        sealed_key: sealed.sealed,
                    });
                    submit(&store, by_the_server(at_unix_ms), [op]).await?;
                }
            }
            *state.sealed_under() = Some(newest);
            Ok(())
        })
        .await
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        self.changes.finish().await;
    }

    /// Runs `change` to its end, whoever still waits for it.
    async fn change<T: Send + 'static, C>(
        &self,
        change: impl FnOnce(Arc<State>) -> C,
    ) -> Result<T, ChangeError>
    where
        C: Future<Output = Result<T, ChangeError>> + Send + 'static,
    {
        self.changes
            .to_its_end(change(Arc::clone(&self.state)))
            .await
            .unwrap_or(Err(ChangeError::Died))
    }
}

/// The columns of a [`Row`], in the order of [`Columns`].
const SELECT: &str = "SELECT domain, selector, type, bits, public_key, state, created_at,
                             retired_at, sealed_key
                      FROM dkim_keys";

async fn id_of_hosted(store: &Store, domain: &DomainName) -> Result<Option<DomainId>, StoreError> {
    let ids = hosted_ids(store, vec![domain.clone()]).await?;
    Ok(ids.get(domain).copied())
}

/// The id of `domain` and its keys, or the refusal when it is not hosted.
async fn keys_of(store: &Store, domain: &DomainName) -> Result<(DomainId, Rows), ChangeError> {
    let Some(id) = id_of_hosted(store, domain).await? else {
        let domain = domain.clone();
        return Err(DkimRefusal::NotHosted { domain }.into());
    };
    Ok((id, rows_of(store, [id].into()).await?))
}

/// The keys of `domains`, in the order they were made in.
async fn rows_of(store: &Store, domains: BTreeSet<DomainId>) -> Result<Rows, StoreError> {
    let columns = store
        .read(DatabaseName::Global, move |connection| {
            let sql = format!("{SELECT} WHERE domain = ?1 ORDER BY created_at, type, selector");
            let mut statement = connection.prepare(&sql)?;
            let mut columns = Vec::new();
            for domain in domains {
                for row in statement.query_map([number(domain)], |row| row.try_into())? {
                    columns.push(row?);
                }
            }
            Ok(columns)
        })
        .await?;
    Ok(Rows::of(columns))
}

/// The first key after the domain and the selector `after` that is sealed under
/// another generation than `newest`.
async fn sealed_before(
    store: &Store,
    newest: KeyGeneration,
    after: (i64, String),
) -> Result<Option<Columns>, StoreError> {
    let columns: Vec<Columns> = store
        .read(DatabaseName::Global, move |connection| {
            let sql = format!(
                "{SELECT} WHERE key_generation <> ?1 AND (domain, selector) > (?2, ?3)
                 ORDER BY domain, selector LIMIT 1"
            );
            connection
                .prepare(&sql)?
                .query_map((newest.get(), after.0, after.1), |row| row.try_into())?
                .collect()
        })
        .await?;
    Ok(columns.into_iter().next())
}

/// Each of `rows` with what `of_key` makes of its private key, which is opened
/// where that may take its time. What it does not give back is gone before the
/// next one is opened.
async fn opened<T: Send + 'static>(
    store: &Arc<Store>,
    rows: Vec<Row>,
    of_key: fn(Option<DkimKey>) -> T,
) -> Result<Vec<(Row, T)>, StoreError> {
    let on = Arc::clone(store);
    let open = move || {
        let rows = rows.into_iter().map(|row| {
            let of_key = of_key(row.open(&on)?);
            Ok((row, of_key))
        });
        rows.collect()
    };
    store.blocking().run(open).await?
}

/// Refuses when the keys `rows` of `domain` that are retired or will be, and
/// `more` of them, are too many.
fn check_room(domain: &DomainName, rows: &[Row], more: usize) -> Result<(), DkimRefusal> {
    let signing = rows.iter().filter(|row| row.state == DkimKeyState::Signing);
    let to_retire = signing.count() + more;
    let mut until: Vec<i64> = rows
        .iter()
        .filter_map(|row| match row.state {
            DkimKeyState::Retired {
                record_until_unix_ms,
            } => Some(record_until_unix_ms),
            _ => None,
        })
        .collect();
    until.sort_unstable();
    let too_many = (until.len() + to_retire).saturating_sub(DKIM_RETIRED_KEYS_MAX);
    match too_many.checked_sub(1).and_then(|last| until.get(last)) {
        None => Ok(()),
        Some(&until) => Err(DkimRefusal::TooManyRetired {
            domain: domain.clone(),
            // Past that moment, as `rotate` counts.
            from_unix_ms: until.saturating_add(1_000),
        }),
    }
}

/// New keys of a domain that are not stored yet.
struct NewKeys {
    domain: DomainName,
    op: AddDkimKeys,
    shown: Vec<DkimKeyShown>,
}

impl NewKeys {
    /// Commits them in one batch after the ops `before`, as keys that wait.
    async fn commit(
        self,
        store: &Store,
        by: By,
        mut before: Vec<IdentityOp>,
        action: Action,
    ) -> Result<Vec<DkimKeyShown>, ChangeError> {
        before.push(IdentityOp::CreateDkimKeys(self.op));
        commit(store, by, before, action, &self.domain).await?;
        Ok(self.shown)
    }
}

/// Makes a key of each of `types` for `domain`, which has the keys `rows`.
async fn make(
    store: &Arc<Store>,
    domain: &DomainName,
    id: DomainId,
    rows: &Rows,
    types: Vec<DkimKeyType>,
    at_unix_ms: i64,
) -> Result<NewKeys, ChangeError> {
    let mut selectors = Vec::new();
    for &key_type in &types {
        let selector = Selector::of_day(at_unix_ms, key_type, |it| rows.has_selector(it));
        selector.record_name(domain).map_err(DkimRefusal::from)?;
        selectors.push(selector);
    }
    let blocking = store.blocking();
    let made = blocking.run(move || {
        let made = types.into_iter().map(DkimKey::generate);
        made.collect::<Result<Vec<DkimKey>, CryptoError>>()
    });
    let made = made.await??;
    let (mut keys, mut shown) = (Vec::new(), Vec::new());
    for (selector, key) in selectors.into_iter().zip(made) {
        let record = DkimRecord::new(&selector, domain, key.public_key().record_text());
        shown.push(DkimKeyShown {
            selector: selector.clone(),
            key_type: key.key_type(),
            bits: key.bits(),
            state: DkimKeyState::Waiting,
            is_usable: true,
            created_at_unix_ms: at_unix_ms,
            record: record.map_err(DkimRefusal::from)?,
        });
        keys.push(stored(store, id, selector, &key)?);
    }
    Ok(NewKeys {
        domain: domain.clone(),
        op: AddDkimKeys {
            domain: id,
            keys,
            created_at_unix_ms: at_unix_ms,
        },
        shown,
    })
}

/// `key` as the op that stores it for `selector` of the domain `id` has it.
fn stored(
    store: &Store,
    id: DomainId,
    selector: Selector,
    key: &DkimKey,
) -> Result<StoredDkimKey, StoreError> {
    let sealed = store.seal_dkim_key(key, &context(id, &selector))?;
    Ok(StoredDkimKey {
        selector,
        key_type: key.key_type(),
        bits: key.bits(),
        public_key: key.public_key().as_bytes().to_vec(),
        key_generation: sealed.generation.get(),
        sealed_key: sealed.sealed,
    })
}

fn named(keys: &[DkimKeyShown]) -> Vec<DkimKeyNamed> {
    keys.iter().map(DkimKeyShown::named).collect()
}

fn selectors(keys: &[DkimKeyShown]) -> Vec<Selector> {
    keys.iter().map(|key| key.selector.clone()).collect()
}

fn by_the_server(at_unix_ms: i64) -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms)
}

/// Commits `ops` with the entry of `action` on `domain`. The domain may go
/// between the look at it and the commit, and then the change is refused.
async fn commit(
    store: &Store,
    by: By,
    ops: impl IntoIterator<Item = IdentityOp>,
    action: Action,
    domain: &DomainName,
) -> Result<(), ChangeError> {
    let mut batch = Batch::new(by.actor, Origin::Administrator, by.at_unix_ms);
    let target = Target::Domain(domain.to_string());
    batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
    submit(store, batch, ops)
        .await
        .map_err(|error| match error {
            ChangeError::Store(error) if is_outdated(&error) => {
                let domain = domain.clone();
                DkimRefusal::Changed { domain }.into()
            }
            error => error,
        })
}

fn is_outdated(error: &StoreError) -> bool {
    matches!(error, StoreError::OpFailed { source: OpFailure::Prepare(source), .. }
        if matches!(source.downcast_ref(), Some(IdentityError::Outdated)))
}

/// Commits `ops` in `batch`.
async fn submit(
    store: &Store,
    mut batch: Batch,
    ops: impl IntoIterator<Item = IdentityOp>,
) -> Result<(), ChangeError> {
    for op in ops {
        batch.push::<IdentityFamily>(op);
    }
    match store.submit(DatabaseName::Global, batch).await {
        Ok(_) => Ok(()),
        Err(error) if error.nothing_persists() => Err(error.into()),
        Err(error) => Err(ChangeError::Unknown(error.into())),
    }
}

impl From<DkimRefusal> for ChangeError {
    fn from(refusal: DkimRefusal) -> Self {
        Self::Refused(Refusal::Dkim(refusal))
    }
}
