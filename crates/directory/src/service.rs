//! The Hosted domains of a running server: loaded, read, changed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_store::{Batch, DatabaseName, OpFailure, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::host::{DomainName, HostRole, HostSet, InvalidDomainName};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::ops::{Change, DirectoryError, DirectoryFamily, DirectoryOp, Refusal, Rules, UsageHook};
use crate::snapshot::{Domains, Snapshot};

/// The Hosted domains of a running server.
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
}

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
}

/// What is wrong with a stored name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RowProblem {
    /// It is not a name, or leaves no room for the names derived from it.
    #[error(transparent)]
    Name(#[from] InvalidDomainName),
    /// It is a name in another form than the one stored.
    #[error("it is not in the form the DNS holds")]
    Form,
    /// It is a client host name of no Hosted domain.
    #[error("its Hosted domain is not stored")]
    NoDomain,
    /// It is a client host name outside its Hosted domain.
    #[error("it is not inside its Hosted domain")]
    OutsideDomain,
}

/// Why the Hosted domains were not changed.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// The change is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The change was not committed.
    #[error("the change was not stored: {0}")]
    Store(#[source] StoreError),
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

/// The rows of a table, names as bytes: one that is not UTF-8 is a row to
/// name, not a table that cannot be read.
type Rows = Vec<(Vec<u8>, i64)>;

const DOMAIN_ROW: &str = "Hosted domain";
const HOST_NAME_ROW: &str = "client host name";

impl Directory {
    /// Loads the Hosted domains `store` holds, for a server whose own names
    /// are `server`. `usage` finds what uses a domain in the tables of other
    /// crates. Called once, before any service starts.
    pub async fn load(
        server: HostSet,
        usage: Vec<UsageHook>,
        store: &Store,
    ) -> Result<Self, LoadError> {
        let (domain_rows, host_name_rows) = store
            .read(DatabaseName::Global, |connection| {
                let rows = |sql: &str| -> Result<Rows, _> {
                    connection
                        .prepare(sql)?
                        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                        .collect()
                };
                Ok((
                    rows("SELECT CAST(name AS BLOB), id FROM domains ORDER BY id")?,
                    rows("SELECT CAST(name AS BLOB), domain FROM domain_host_names ORDER BY name")?,
                ))
            })
            .await?;
        let mut by_id = BTreeMap::new();
        for (text, id) in domain_rows {
            by_id.insert(id, (stored_name(DOMAIN_ROW, &text)?, BTreeSet::new()));
        }
        for (text, id) in host_name_rows {
            let name = stored_name(HOST_NAME_ROW, &text)?;
            let refused = |problem| LoadError::Row {
                what: HOST_NAME_ROW,
                text: name.to_string(),
                problem,
            };
            let Some((domain, host_names)) = by_id.get_mut(&id) else {
                return Err(refused(RowProblem::NoDomain));
            };
            if !name.is_below(domain) {
                return Err(refused(RowProblem::OutsideDomain));
            }
            host_names.insert(name);
        }
        let domains: Domains = by_id.into_values().collect();
        warn_of_names_kept_by_the_server(&server, &domains);
        let snapshot =
            Snapshot::new(&server, domains).map_err(|(domain, rule)| LoadError::Row {
                what: DOMAIN_ROW,
                text: domain.to_string(),
                problem: rule.into(),
            })?;
        let (hosts, _) = watch::channel(Arc::clone(snapshot.hosts()));
        Ok(Self {
            state: Arc::new(State {
                rules: Arc::new(Rules { server, usage }),
                snapshot: RwLock::new(Arc::new(snapshot)),
                hosts,
                turn: tokio::sync::Mutex::new(()),
            }),
            changes: Mutex::new(JoinSet::new()),
        })
    }

    /// The Hosted domains in use.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.state.snapshot()
    }

    /// The names of the server, now and after each change. The value of a
    /// receiver is never older than the last change answered.
    pub fn hosts(&self) -> watch::Receiver<Arc<HostSet>> {
        self.state.hosts.subscribe()
    }

    /// Adds the Hosted domain `domain`, on behalf of `actor`, at `at_unix_ms`
    /// (UTC Unix milliseconds). It is in use before this returns.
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
    ) -> Result<(), ChangeError> {
        self.change(store, actor, at_unix_ms, Change::CreateDomain(domain))
            .await
    }

    /// Removes the Hosted domain `domain` and its client host names, once
    /// nothing uses it, as [`Directory::create_domain`] adds one.
    pub async fn remove_domain(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        domain: DomainName,
    ) -> Result<(), ChangeError> {
        self.change(store, actor, at_unix_ms, Change::RemoveDomain(domain))
            .await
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
        self.change(store, actor, at_unix_ms, change).await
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
        self.change(store, actor, at_unix_ms, change).await
    }

    async fn change(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        change: Change,
    ) -> Result<(), ChangeError> {
        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        let (answer, outcome) = oneshot::channel();
        {
            let mut changes = lock(&self.changes);
            while changes.try_join_next().is_some() {}
            changes.spawn(async move {
                let changed = state.change(&store, actor, at_unix_ms, change).await;
                // The caller may be gone.
                let _ = answer.send(changed);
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

    async fn change(
        &self,
        store: &Store,
        actor: Actor,
        at_unix_ms: i64,
        change: Change,
    ) -> Result<(), ChangeError> {
        let _turn = self.turn.lock().await;
        // Made before the commit, so that nothing can fail after it. The
        // writer refuses the changes that make no sense here.
        let before = self.snapshot();
        let (action, target) = audited(&change, before.domains());
        let mut domains = before.domains().clone();
        make(&mut domains, &change);
        let after = Snapshot::new(&self.rules.server, domains)
            .map_err(|(domain, rule)| Refusal::NoDerivedName { domain, rule })?;

        let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
        batch.push::<DirectoryFamily>(DirectoryOp::new(change, Arc::clone(&self.rules)));
        batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
        store.submit(DatabaseName::Global, batch).await?;

        let hosts = Arc::clone(after.hosts());
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(after);
        self.hosts.send_replace(hosts);
        Ok(())
    }
}

/// Makes `change` in `domains`.
fn make(domains: &mut Domains, change: &Change) {
    match change {
        Change::CreateDomain(domain) => {
            domains.entry(domain.clone()).or_default();
        }
        Change::RemoveDomain(domain) => {
            domains.remove(domain);
        }
        Change::AddHostName { domain, host_name } => {
            if let Some(host_names) = domains.get_mut(domain) {
                host_names.insert(host_name.clone());
            }
        }
        Change::RemoveHostName { domain, host_name } => {
            if let Some(host_names) = domains.get_mut(domain) {
                host_names.remove(host_name);
            }
        }
    }
}

/// Says in the log which names of `domains` are names of `server` itself, so
/// serve nothing for their domain: no change can bring that about, only
/// another mail host in the bootstrap file.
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

/// What the audit log says of `change`, made in `domains`.
fn audited(change: &Change, domains: &Domains) -> (Action, Target) {
    let (action, domain) = match change {
        Change::CreateDomain(domain) => (Action::DomainCreate, domain),
        Change::RemoveDomain(domain) => {
            let host_names = domains.get(domain).into_iter().flatten();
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
    };
    (action, Target::Domain(domain.to_string()))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
