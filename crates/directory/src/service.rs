//! The directory of a running server: loaded, read, changed.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use tabellarius_audit::{Action, AuditFamily, OwnedAddress, Target};
use tabellarius_store::{
    Batch, DatabaseName, IntentFailure, IntentHandler, IntentIdError, IntentStart, KeyringFamily,
    OpFailure, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostRole, HostSet};
use tabellarius_types::id::{AccountId, AliasId};
use tabellarius_types::mta_sts::MtaStsMode;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::account_store::{CreateAccountStore, NewAccountStore, intent_id};
use crate::accounts::{self, AccountChange, AccountState, Asked, Next};
use crate::aliases::{self, AliasChange};
use crate::load::{self, LoadError};
use crate::ops::{Change, DirectoryError, DirectoryFamily, DirectoryOp, Refusal, Rules, UsageHook};
use crate::snapshot::{Account, Contents, Domains, Snapshot};

/// The Hosted domains, the accounts and the Aliases of a running server.
pub struct Directory {
    state: Arc<State>,
    /// The changes under way, each in a task of its own.
    changes: Mutex<JoinSet<()>>,
}

struct State {
    rules: Arc<Rules>,
    snapshot: RwLock<Arc<Snapshot>>,
    hosts: watch::Sender<Arc<HostSet>>,
    /// Held from the reading of a snapshot to the publication of the one
    /// after it, so they are published in the order of the commits.
    turn: tokio::sync::Mutex<()>,
    on_stop: RwLock<Vec<OnStop>>,
}

/// What is told of an account that stops being active.
type OnStop = Box<dyn Fn(AccountId) + Send + Sync>;

/// Why another crate has nothing to join to the batch of an account.
pub type JoinError = Box<dyn std::error::Error + Send + Sync>;

/// Why the directory was not changed.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// The change is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The change was not committed.
    #[error("the change was not stored: {0}")]
    Store(#[source] StoreError),
    /// The commit failed when the change may be stored: the next start tells.
    /// The accounts it stops are stopped until then.
    #[error("it is not known whether the change was stored: {0}")]
    Unknown(#[source] Box<StoreError>),
    /// The creation of the store of an account has no id to go by.
    #[error("the creation of the store of the account cannot be recorded: {0}")]
    Intent(#[from] IntentIdError),
    /// Every UIDVALIDITY the Mailboxes of an account can have was given.
    #[error("the server has no UIDVALIDITY left for the Mailboxes of another account")]
    NoUidValidity,
    /// The creation of a store is recorded for the id the account was to
    /// get, though no account had it.
    #[error("the store of the account was asked for before the account")]
    StoreAskedBefore,
    /// What another crate joins to the creation of an account failed:
    /// nothing was committed.
    #[error("what goes with the account could not be made: {0}")]
    Joined(#[source] JoinError),
    /// The task making the change died; whether it was committed is not
    /// known here.
    #[error("the change did not come to its end")]
    Died,
}

impl From<StoreError> for ChangeError {
    fn from(error: StoreError) -> Self {
        if let StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } = &error
            && let Some(DirectoryError::Refused(refusal)) = source.downcast_ref()
        {
            return ChangeError::Refused(refusal.clone());
        }
        ChangeError::Store(error)
    }
}

/// Why a batch that failed with `error` changed nothing, if it did not.
fn uncommitted(error: StoreError) -> ChangeError {
    if error.nothing_persists() {
        error.into()
    } else {
        ChangeError::Unknown(error.into())
    }
}

/// What came of a change that can ask for what is already so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// It is made.
    Made,
    /// Everything was as asked: nothing was committed.
    AsItWas,
}

/// What came of a change, with the snapshot it was decided on and the one it
/// left, which are the same when nothing was committed.
struct Outcome {
    before: Arc<Snapshot>,
    after: Arc<Snapshot>,
    changed: Changed,
}

/// An account a change was asked for.
#[derive(Clone, Debug)]
pub struct ChangedAccount {
    /// Its id, which never changes.
    pub id: AccountId,
    /// What came of the change.
    pub changed: Changed,
    /// The directory as the change left it, whatever came after.
    pub snapshot: Arc<Snapshot>,
}

/// An account that was created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewAccount {
    /// Its id, which never changes.
    pub id: AccountId,
    /// Whether its store holds its Mailboxes. If not, the log says why, and
    /// the maintenance of the store and the next start try again.
    pub store_ready: bool,
}

impl Directory {
    /// Loads what `store` holds of the directory, for a server whose own
    /// names are `server`. `usage` finds what uses a domain in the tables of
    /// other crates. Called once, before any service starts.
    pub async fn load(
        server: HostSet,
        usage: Vec<UsageHook>,
        store: &Store,
    ) -> Result<Self, LoadError> {
        Self::load_with_content_host(server, |_| None, usage, store).await
    }

    /// The same with the content of messages under the name `content_host`
    /// gives, of every name the server has, those of the Hosted domains
    /// included. One of them is not taken for it: the default stays, as it does
    /// for `None`.
    pub async fn load_with_content_host(
        mut server: HostSet,
        content_host: impl FnOnce(&HostSet) -> Option<DomainName>,
        usage: Vec<UsageHook>,
        store: &Store,
    ) -> Result<Self, LoadError> {
        let contents = load::contents(store).await?;
        let mut all = server.clone();
        for (domain, host_names) in &contents.domains {
            all.add_domain(domain, host_names)
                .map_err(|rule| load::no_derived_name(domain, rule))?;
        }
        if let Some(name) = content_host(&all)
            && all.with_content_host(name.clone()).is_some()
        {
            server = server.clone().with_content_host(name).unwrap_or(server);
        }
        warn_of_names_kept_by_the_server(&server, &contents.domains);
        let snapshot = Snapshot::new(&server, contents)
            .map_err(|(domain, rule)| load::no_derived_name(&domain, rule))?;
        let (hosts, _) = watch::channel(Arc::clone(snapshot.hosts()));
        Ok(Self {
            state: Arc::new(State {
                rules: Arc::new(Rules { server, usage }),
                snapshot: RwLock::new(Arc::new(snapshot)),
                hosts,
                turn: tokio::sync::Mutex::new(()),
                on_stop: RwLock::default(),
            }),
            changes: Mutex::new(JoinSet::new()),
        })
    }

    /// The directory in use.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.state.snapshot()
    }

    /// Calls `told` with each account that is suspended or closed from now on,
    /// once [`Directory::snapshot`] says so and before the change is answered.
    /// The other changes wait while it runs, so it does nothing long.
    pub fn on_stop(&self, told: impl Fn(AccountId) + Send + Sync + 'static) {
        self.state
            .on_stop
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Box::new(told));
    }

    /// The names of the server, now and after each change. The value of a
    /// receiver is never older than the last change answered.
    pub fn hosts(&self) -> watch::Receiver<Arc<HostSet>> {
        self.state.hosts.subscribe()
    }

    /// Adds the Hosted domain `domain`, on behalf of `actor`, at `at_unix_ms`
    /// (UTC Unix milliseconds). It is in use before this returns. The mail of
    /// its reserved addresses goes to the account `postmaster`; without one,
    /// to the first account created in it.
    ///
    /// The change goes to its end whether or not this future is still
    /// polled, so nothing committed stays unpublished; so do the changes
    /// below. [`Directory::finish`] waits for those left that way.
    pub async fn create_domain(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        postmaster: Option<Address>,
    ) -> Result<(), ChangeError> {
        self.change(store, actor, at_unix_ms, |before| {
            let mut changes = vec![Change::CreateDomain(domain.clone())];
            if let Some(address) = postmaster {
                changes.push(set_postmaster(before, domain, address)?);
            }
            Ok(changes)
        })
        .await
        .map(drop)
    }

    /// Removes the Hosted domain `domain`, its client host names, the choice
    /// of its postmaster account, the mode of its MTA-STS policy and its
    /// Catch-all, once nothing uses it, as [`Directory::create_domain`] adds
    /// one.
    pub async fn remove_domain(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<(), ChangeError> {
        let change = Change::RemoveDomain(domain);
        self.change(store, actor, at_unix_ms, |_| Ok(vec![change]))
            .await
            .map(drop)
    }

    /// Adds `host_name` to the names mail clients of the Hosted domain
    /// `domain` connect to, as [`Directory::create_domain`] adds a domain.
    pub async fn add_host_name(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        host_name: DomainName,
    ) -> Result<(), ChangeError> {
        let change = Change::AddHostName { domain, host_name };
        self.change(store, actor, at_unix_ms, |_| Ok(vec![change]))
            .await
            .map(drop)
    }

    /// Removes a name [`Directory::add_host_name`] added.
    pub async fn remove_host_name(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        host_name: DomainName,
    ) -> Result<(), ChangeError> {
        let change = Change::RemoveHostName { domain, host_name };
        self.change(store, actor, at_unix_ms, |_| Ok(vec![change]))
            .await
            .map(drop)
    }

    /// Serves the MTA-STS policy of the Hosted domain `domain` with `mode`, as
    /// [`Directory::create_domain`] adds a domain.
    pub async fn set_mta_sts_mode(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        mode: MtaStsMode,
    ) -> Result<Changed, ChangeError> {
        self.change(store, actor, at_unix_ms, move |before| {
            if before.mta_sts_mode(&domain) == Some(mode) {
                return Ok(Vec::new());
            }
            Ok(vec![Change::SetMtaStsMode { domain, mode }])
        })
        .await
    }

    /// Gives the mail of the reserved addresses of the Hosted domain `domain`
    /// to the account whose address is `address`, in any Hosted domain.
    pub async fn set_postmaster(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        address: Address,
    ) -> Result<Changed, ChangeError> {
        self.change(store, actor, at_unix_ms, |before| {
            let serves = before.open_postmaster(&domain);
            let asked = before.account_at(&address).map(|(id, _)| id);
            if serves.is_some() && serves == asked {
                return Ok(Vec::new());
            }
            Ok(vec![set_postmaster(before, domain, address)?])
        })
        .await
    }

    /// The accounts whose store `store` does not hold yet, or not with its
    /// Mailboxes: their creation goes on by itself.
    pub async fn accounts_without_store(
        &self,
        store: &Store,
    ) -> Result<BTreeSet<AccountId>, StoreError> {
        let mut without = BTreeSet::new();
        for NewAccountStore { account, .. } in store.open_flows::<CreateAccountStore>().await? {
            // The flow of one that is there can be open too, for want of
            // being recorded as complete.
            if !matches!(store.has_mailboxes(account).await, Ok(true)) {
                without.insert(account);
            }
        }
        Ok(without)
    }

    /// Creates an account whose primary address is `address`, with its store
    /// and its Mailboxes. It exists once its batch is committed: what fails
    /// after that is told in the answer and made up for later.
    ///
    /// `join` adds what other crates keep of an account to that batch, once
    /// its id is known: the ops commit with the account or not at all. When
    /// it fails, or the writer refuses one of its ops, there is no account,
    /// and the id goes to the next one. The other changes wait while it
    /// runs, so it does nothing long.
    pub async fn create_account(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        address: Address,
        join: impl FnOnce(AccountId, &mut Batch) -> Result<(), JoinError> + Send + 'static,
    ) -> Result<NewAccount, ChangeError> {
        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        self.to_its_end(async move {
            state
                .create_account(&store, actor, at_unix_ms, address, join)
                .await
        })
        .await
    }

    /// Makes `change` to the account whose primary address is `address`.
    pub async fn change_account(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        address: Address,
        change: AccountChange,
    ) -> Result<ChangedAccount, ChangeError> {
        let named = address.clone();
        let outcome = self
            .change_whole(store, actor, at_unix_ms, |before| {
                change_account(before, address, change)
            })
            .await?;
        Ok(ChangedAccount {
            id: account_at(&outcome.before, &named)?,
            changed: outcome.changed,
            snapshot: outcome.after,
        })
    }

    /// Creates an Alias at `address` that leads to the accounts whose primary
    /// addresses are `targets`. Gives the directory as this left it, whatever
    /// came after.
    pub async fn create_alias(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        address: Address,
        targets: Vec<Address>,
    ) -> Result<Arc<Snapshot>, ChangeError> {
        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        self.to_its_end(async move {
            let _turn = state.turn.lock().await;
            let before = state.snapshot();
            let alias = aliases::next_alias(&store).await?;
            let change = aliases::create(&before, alias, address, targets)?;
            let changes = vec![change];
            state
                .commit(&store, &before, actor, at_unix_ms, changes)
                .await
        })
        .await
    }

    /// Makes `change` to the Alias whose address is `address`. Gives the
    /// directory as this left it, whatever came after.
    pub async fn change_alias(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        address: Address,
        change: AliasChange,
    ) -> Result<Arc<Snapshot>, ChangeError> {
        self.change_whole(store, actor, at_unix_ms, |before| {
            aliases::change(before, address, change)
        })
        .await
        .map(|outcome| outcome.after)
    }

    /// Gives the mail for the addresses of the Hosted domain `domain` that
    /// lead nowhere to the account whose address is `address`, in any Hosted
    /// domain. It replaces the Catch-all the domain has.
    pub async fn set_catch_all(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
        address: Address,
    ) -> Result<Changed, ChangeError> {
        self.change(store, actor, at_unix_ms, |before| {
            aliases::set_catch_all(before, domain, address)
        })
        .await
    }

    /// Takes the Catch-all of the Hosted domain `domain` away.
    pub async fn clear_catch_all(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<Changed, ChangeError> {
        self.change(store, actor, at_unix_ms, |before| {
            aliases::clear_catch_all(before, domain)
        })
        .await
    }

    /// Commits what `decide` makes of the snapshot in use, and publishes it.
    async fn change(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        decide: impl FnOnce(&Snapshot) -> Result<Vec<Change>, Refusal> + Send + 'static,
    ) -> Result<Changed, ChangeError> {
        self.change_whole(store, actor, at_unix_ms, decide)
            .await
            .map(|outcome| outcome.changed)
    }

    /// [`Directory::change`], with the snapshots around the change.
    async fn change_whole(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        decide: impl FnOnce(&Snapshot) -> Result<Vec<Change>, Refusal> + Send + 'static,
    ) -> Result<Outcome, ChangeError> {
        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        self.to_its_end(async move { state.change(&store, actor, at_unix_ms, decide).await })
            .await
    }

    /// Runs `change` in a task, so that it goes on without its caller.
    async fn to_its_end<T: Send + 'static>(
        &self,
        change: impl Future<Output = Result<T, ChangeError>> + Send + 'static,
    ) -> Result<T, ChangeError> {
        let (answer, outcome) = oneshot::channel();
        {
            let mut changes = lock(&self.changes);
            while changes.try_join_next().is_some() {}
            changes.spawn(async move {
                // The caller may be gone.
                let _ = answer.send(change.await);
            });
        }
        outcome.await.unwrap_or(Err(ChangeError::Died))
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        let mut changes = std::mem::take(&mut *lock(&self.changes));
        while changes.join_next().await.is_some() {}
    }
}

impl State {
    fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn publish(&self, after: Snapshot) -> Arc<Snapshot> {
        let hosts = Arc::clone(after.hosts());
        let after = Arc::new(after);
        let before = std::mem::replace(
            &mut *self
                .snapshot
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            Arc::clone(&after),
        );
        self.tell_of_stops(&before, &after);
        // An account, an Alias or a mode changes no name.
        self.hosts.send_if_modified(|current| {
            let changed = **current != *hosts;
            if changed {
                *current = hosts;
            }
            changed
        });
        after
    }

    fn tell_of_stops(&self, before: &Snapshot, after: &Snapshot) {
        let on_stop = self.on_stop.read().unwrap_or_else(PoisonError::into_inner);
        for id in stopped(before, after) {
            for told in on_stop.iter() {
                told(id);
            }
        }
    }

    /// The snapshot after `changes`, and the batch that makes them with their
    /// audit entries. Made before the commit, so that nothing can fail after
    /// it. The writer refuses the changes that make no sense here.
    fn planned(
        &self,
        before: &Snapshot,
        actor: Actor,
        at_unix_ms: i64,
        changes: Vec<Change>,
    ) -> Result<(Snapshot, Batch), Refusal> {
        let mut contents = before.contents().clone();
        let mut entries = Vec::new();
        for change in &changes {
            entries.extend(audited(change, &contents));
            make(&mut contents, change, at_unix_ms);
        }
        let after = Snapshot::new(&self.rules.server, contents)
            .map_err(|(domain, rule)| Refusal::NoDerivedName { domain, rule })?;
        let deleted: Vec<AliasId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Alias(asked) => asked.deleted(),
                _ => None,
            })
            .collect();

        let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
        for change in changes {
            batch.push::<DirectoryFamily>(DirectoryOp::new(change, Arc::clone(&self.rules)));
        }
        for (action, target) in entries {
            batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
        }
        // After the entry of the deletion, which names the Alias.
        for alias in deleted {
            batch.push::<AuditFamily>(tabellarius_audit::delete_alias_pseudonym(alias));
        }
        Ok((after, batch))
    }

    /// Commits `changes`, decided on `before`, the snapshot in use, and
    /// publishes the one after them, which it gives. It does so too when it is
    /// not known whether they are stored and they stop an account: nobody goes
    /// on in one that may be closed. The caller holds the turn.
    async fn commit(
        &self,
        store: &Store,
        before: &Snapshot,
        actor: Actor,
        at_unix_ms: i64,
        changes: Vec<Change>,
    ) -> Result<Arc<Snapshot>, ChangeError> {
        let (after, batch) = self.planned(before, actor, at_unix_ms, changes)?;
        match store.submit(DatabaseName::Global, batch).await {
            Ok(_) => Ok(self.publish(after)),
            Err(error) => {
                if !error.nothing_persists() && stopped(before, &after).next().is_some() {
                    self.publish(after);
                }
                Err(uncommitted(error))
            }
        }
    }

    async fn change(
        &self,
        store: &Store,
        actor: Actor,
        at_unix_ms: i64,
        decide: impl FnOnce(&Snapshot) -> Result<Vec<Change>, Refusal>,
    ) -> Result<Outcome, ChangeError> {
        let _turn = self.turn.lock().await;
        let before = self.snapshot();
        let changes = decide(&before)?;
        let (after, changed) = if changes.is_empty() {
            (Arc::clone(&before), Changed::AsItWas)
        } else {
            let after = self
                .commit(store, &before, actor, at_unix_ms, changes)
                .await?;
            (after, Changed::Made)
        };
        Ok(Outcome {
            before,
            after,
            changed,
        })
    }

    async fn create_account(
        &self,
        store: &Store,
        actor: Actor,
        at_unix_ms: i64,
        address: Address,
        join: impl FnOnce(AccountId, &mut Batch) -> Result<(), JoinError>,
    ) -> Result<NewAccount, ChangeError> {
        let turn = self.turn.lock().await;
        let before = self.snapshot();
        let Next {
            account,
            first_uid_validity,
        } = accounts::next_account(store, at_unix_ms).await?;
        let first_uid_validity = first_uid_validity.ok_or(ChangeError::NoUidValidity)?;
        let intent = intent_id(store, account)?;
        let postmaster = before.open_postmaster(address.domain()).is_none();
        let change = Change::Account(Asked::Create {
            account,
            address,
            first_uid_validity,
            postmaster,
        });
        let (after, mut batch) = self.planned(&before, actor, at_unix_ms, vec![change])?;
        batch.push::<KeyringFamily>(store.new_account_keys(account)?);
        join(account, &mut batch).map_err(ChangeError::Joined)?;
        let flow = NewAccountStore {
            account,
            first_uid_validity,
        };
        let started = store
            .start_intent::<CreateAccountStore>(intent.clone(), &flow, batch)
            .await
            .map_err(uncommitted)?;
        if let IntentStart::Existing(_) = started {
            return Err(ChangeError::StoreAskedBefore);
        }
        self.publish(after);
        // The rest is about this account alone.
        drop(turn);

        let ran = store.run_intent(CreateAccountStore::KIND, &intent).await;
        let store_ready = match &ran {
            Ok(_) => true,
            Err(StoreError::IntentFailed(failed)) => {
                // Only what records that the store is there failed.
                matches!(failed.failure, IntentFailure::Completion(_))
            }
            Err(_) => false,
        };
        if let Err(error) = &ran {
            let left = if store_ready {
                "is created, and not recorded as such yet"
            } else {
                "is not created yet"
            };
            tracing::error!(
                "the store of the new account {account} {left}, which is tried again: {error}"
            );
        }
        Ok(NewAccount {
            id: account,
            store_ready,
        })
    }
}

/// The accounts that are active in `before` and not in `after`.
fn stopped<'a>(before: &'a Snapshot, after: &'a Snapshot) -> impl Iterator<Item = AccountId> + 'a {
    let is_active = |account: &Account| account.state() == AccountState::Active;
    before
        .accounts()
        .iter()
        .filter(move |(id, account)| {
            is_active(account) && !after.account(**id).is_some_and(is_active)
        })
        .map(|(id, _)| *id)
}

/// The id of the account whose primary address is `address`.
fn account_at(snapshot: &Snapshot, address: &Address) -> Result<AccountId, Refusal> {
    let found = snapshot.account_at(address).map(|(id, _)| id);
    found.ok_or_else(|| Refusal::NoSuchAccount {
        address: address.clone(),
    })
}

fn set_postmaster(
    before: &Snapshot,
    domain: DomainName,
    address: Address,
) -> Result<Change, Refusal> {
    Ok(Change::Account(Asked::SetPostmaster {
        domain,
        account: account_at(before, &address)?,
        address,
    }))
}

/// What `change` to the account at `address` takes: nothing when all is as it
/// asks.
fn change_account(
    before: &Snapshot,
    address: Address,
    change: AccountChange,
) -> Result<Vec<Change>, Refusal> {
    let id = account_at(before, &address)?;
    if let Some(account) = before.account(id)
        && change.possible_in(account.state())
    {
        let as_it_is = match &change {
            AccountChange::Rename(to) => *to == account.address,
            AccountChange::SetQuota(bytes) => *bytes == account.quota_bytes,
            _ => false,
        };
        if as_it_is {
            return Ok(Vec::new());
        }
    }
    let gets_address_in = match &change {
        AccountChange::Rename(to) => Some(to.domain()),
        AccountChange::Undelete => Some(address.domain()),
        _ => None,
    };
    let postmaster = gets_address_in.is_some_and(|domain| before.open_postmaster(domain).is_none());
    Ok(vec![Change::Account(Asked::Change {
        account: id,
        address,
        change,
        postmaster,
    })])
}

/// Makes `change` in `contents`, at `at_unix_ms`.
fn make(contents: &mut Contents, change: &Change, at_unix_ms: i64) {
    match change {
        Change::CreateDomain(domain) => {
            contents.domains.entry(domain.clone()).or_default();
        }
        Change::RemoveDomain(domain) => {
            contents.domains.remove(domain);
            contents.postmasters.remove(domain);
            contents.mta_sts.remove(domain);
            contents.catch_alls.remove(domain);
        }
        Change::AddHostName { domain, host_name } => {
            if let Some(host_names) = contents.domains.get_mut(domain) {
                host_names.insert(host_name.clone());
            }
        }
        Change::RemoveHostName { domain, host_name } => {
            if let Some(host_names) = contents.domains.get_mut(domain) {
                host_names.remove(host_name);
            }
        }
        Change::SetMtaStsMode { domain, mode } => {
            contents.mta_sts.insert(domain.clone(), *mode);
        }
        Change::Account(asked) => {
            if let Asked::Create {
                account, address, ..
            } = asked
            {
                contents
                    .accounts
                    .insert(*account, Account::new(address.clone()));
            }
            if let Asked::Change {
                account, change, ..
            } = asked
                && let Some(account) = contents.accounts.get_mut(account)
            {
                make_in(account, change, at_unix_ms);
            }
            if let Some((domain, account)) = asked.new_postmaster() {
                contents.postmasters.insert(domain.clone(), account);
            }
        }
        Change::Alias(asked) => asked.make(contents),
    }
}

fn make_in(account: &mut Account, change: &AccountChange, at_unix_ms: i64) {
    match change {
        AccountChange::Suspend => account.suspended = true,
        AccountChange::Resume => account.suspended = false,
        AccountChange::Delete => account.closed_at_unix_ms = Some(at_unix_ms),
        AccountChange::Undelete => account.closed_at_unix_ms = None,
        AccountChange::Rename(to) => account.address = to.clone(),
        AccountChange::SetQuota(bytes) => account.quota_bytes = *bytes,
        AccountChange::GrantSendAs(address) => {
            account.send_as.insert(address.clone());
        }
        AccountChange::RevokeSendAs(address) => {
            account.send_as.remove(address);
        }
    }
}

/// Says in the log which names of `domains` are names of `server` itself, so
/// serve nothing for their domain. A change of a domain is refused for that, but
/// the names of the server change at a start: another mail host in the bootstrap
/// file, or the content of messages back under its default name, which a domain
/// took before.
fn warn_of_names_kept_by_the_server(server: &HostSet, domains: &Domains) {
    for (domain, host_names) in domains {
        // One without derived names stops the start.
        let derived = HostSet::derived(domain).into_iter().flatten();
        let clients = host_names
            .iter()
            .map(|host_name| (host_name.clone(), HostRole::Client));
        for (host_name, role) in derived.chain(clients) {
            if server.get(&host_name).is_none() {
                continue;
            }
            let lost = match role {
                HostRole::MtaSts => "serves no MTA-STS policy",
                HostRole::Autoconfig => "gives mail clients no settings",
                HostRole::Client | HostRole::Mail | HostRole::Content => "is no client host name",
            };
            tracing::warn!(
                "{host_name} is a name of the server itself, so it {lost} for the Hosted domain {domain} any more"
            );
        }
    }
}

/// What the audit log says of `change`, made in `contents`.
fn audited(change: &Change, contents: &Contents) -> Vec<(Action, Target)> {
    let (action, domain) = match change {
        Change::CreateDomain(domain) => (Action::DomainCreate, domain),
        Change::RemoveDomain(domain) => {
            let host_names = contents.domains.get(domain).into_iter().flatten();
            let host_names = host_names.map(DomainName::to_string).collect();
            (Action::DomainRemove { host_names }, domain)
        }
        Change::AddHostName { domain, host_name } => {
            let host_name = host_name.to_string();
            (Action::DomainHostNameAdd { host_name }, domain)
        }
        Change::RemoveHostName { domain, host_name } => {
            let host_name = host_name.to_string();
            (Action::DomainHostNameRemove { host_name }, domain)
        }
        Change::Account(asked) => return audited_account(asked, contents),
        Change::SetMtaStsMode { domain, mode } => {
            let old = contents.mta_sts.get(domain).copied().unwrap_or_default();
            let action = Action::DomainMtaStsMode {
                old: old.to_string(),
                new: mode.to_string(),
                weakens_security: old.is_stricter_than(*mode),
            };
            (action, domain)
        }
        Change::Alias(asked) => return vec![asked.audited()],
    };
    vec![(action, Target::Domain(domain.to_string()))]
}

fn audited_account(asked: &Asked, contents: &Contents) -> Vec<(Action, Target)> {
    let mut entries = Vec::new();
    match asked {
        Asked::Create { account, .. } => {
            entries.push((Action::AccountCreate, Target::Account(*account)));
        }
        Asked::Change {
            account,
            address,
            change,
            ..
        } => {
            let of_account = |address: &Address| OwnedAddress {
                account: *account,
                address: address.clone(),
            };
            let action = match change {
                AccountChange::Suspend => Action::AccountSuspend,
                AccountChange::Resume => Action::AccountResume,
                AccountChange::Delete => Action::AccountDelete,
                AccountChange::Undelete => Action::AccountUndelete,
                AccountChange::Rename(to) => Action::AccountRename {
                    old: of_account(address),
                    new: of_account(to),
                },
                AccountChange::SetQuota(new) => Action::AccountQuotaSet {
                    old: contents
                        .accounts
                        .get(account)
                        .and_then(|account| account.quota_bytes),
                    new: *new,
                },
                AccountChange::GrantSendAs(send_as) => Action::AccountSendAsGrant {
                    send_as: of_account(send_as),
                },
                AccountChange::RevokeSendAs(send_as) => Action::AccountSendAsRevoke {
                    send_as: of_account(send_as),
                },
            };
            entries.push((action, Target::Account(*account)));
        }
        Asked::SetPostmaster { .. } => {}
    }
    if let Some((domain, new)) = asked.new_postmaster() {
        let old = contents.postmasters.get(domain).copied();
        // A closed one that comes back serves again without a new choice.
        if old != Some(new) {
            let action = Action::DomainPostmasterSet { old, new };
            entries.push((action, Target::Domain(domain.to_string())));
        }
    }
    entries
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
