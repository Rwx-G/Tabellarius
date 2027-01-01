//! The directory over a real store: what a change commits and publishes, what
//! it is refused for, what a start makes of what is stored.

mod accounts;
mod aliases;

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_audit::{AuditFamily, Verification};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    Batch, CodecError, DatabaseKind, DatabaseName, IntentRegistry, KeyringFamily, MailboxFamily,
    OpFamily, PausePoint, Prepare, Registry, SequenceFamily, StorageEffect, Store, StoreError,
    Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::family::FamilyId;
use tabellarius_types::host::{DomainName, HostRole, HostSet};
use tabellarius_types::id::DomainId;
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};
use tabellarius_types::limits::{CLIENT_HOST_NAMES_MAX, DOMAIN_USES_LISTED_MAX};
use tabellarius_types::mta_sts::MtaStsMode;

use crate::ids::{hosted_ids, still_hosted};
use crate::{
    ChangeError, Changed, CreateAccountStore, Directory, DirectoryFamily, LoadError,
    RESERVED_LOCAL_PARTS, Refusal, Resolution, RowProblem, Snapshot, UsageHook, Uses,
};

const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;
const MAIL_HOST: &str = "mail.example.com";

/// A family of another crate, whose rows use a domain by its name.
struct Users;

#[derive(Debug, thiserror::Error)]
enum UsersError {
    #[error("the domain is not there")]
    NoDomain,
    #[error(transparent)]
    Tx(#[from] TxError),
}

impl OpFamily for Users {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "UseDomain",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[Table {
        name: "test_users",
        database: DatabaseKind::Global,
        schema: "CREATE TABLE test_users (domain TEXT NOT NULL) STRICT;",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[TableLifecycle {
        table: "test_users",
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    }];

    type Op = String;
    type Error = UsersError;

    fn variant(_: &String) -> u16 {
        1
    }

    fn encode(op: &String) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_: u16, _: u16, payload: &[u8]) -> Result<String, CodecError> {
        decode_payload(payload)
    }

    fn prepare(op: String, prepare: &mut Prepare<'_>) -> Result<String, UsersError> {
        prepare
            .query_optional("SELECT 1 FROM domains WHERE name = ?1", [&op], |_| Ok(()))?
            .ok_or(UsersError::NoDomain)?;
        Ok(op)
    }

    fn apply(op: &String, tx: &Tx<'_>) -> Result<(), UsersError> {
        tx.execute("INSERT INTO test_users (domain) VALUES (?1)", [op])?;
        Ok(())
    }

    fn golden_samples() -> Vec<String> {
        vec!["example.org".to_owned()]
    }
}

fn users_of(prepare: &Prepare<'_>, _: DomainId, domain: &DomainName) -> Result<Uses, TxError> {
    let total = prepare.query_optional(
        "SELECT count(*) FROM test_users WHERE domain = ?1",
        [domain.as_str()],
        |row| row.get::<_, i64>(0),
    )?;
    let listed = prepare.query_rows(
        &format!(
            "SELECT rowid FROM test_users WHERE domain = ?1
             ORDER BY rowid LIMIT {DOMAIN_USES_LISTED_MAX}"
        ),
        [domain.as_str()],
        |row| row.get::<_, i64>(0).map(|id| format!("user {id}")),
    )?;
    let total = total.unwrap_or_default().cast_unsigned();
    Ok(Uses::new(total, listed))
}

/// A hook whose list has no end.
fn endless_uses(_: &Prepare<'_>, _: DomainId, _: &DomainName) -> Result<Uses, TxError> {
    let texts = (1_u64..).map(|id| format!("list {id}"));
    Ok(Uses::new(1_000_000, texts))
}

/// A data directory, removed on drop.
struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Site {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tabellarius-directory-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root)
    }

    async fn open(&self) -> Arc<Store> {
        self.open_at(Arc::new(ManualClock::new(AT))).await
    }

    async fn open_at(&self, clock: Arc<ManualClock>) -> Arc<Store> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .family::<Users>()
            .build()
            .expect("registry");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .build()
            .expect("handlers");
        let store = Store::open_with_intents(
            self.0.join("data"),
            test_master_keys(&self.0.join("credentials")).expect("KEK"),
            Arc::new(registry),
            Arc::new(intents),
            clock,
        )
        .await
        .expect("opened");
        Arc::new(store)
    }

    async fn start(&self) -> (Arc<Store>, Directory) {
        let store = self.open().await;
        let directory = load(&store).await.expect("loaded");
        (store, directory)
    }
}

async fn load(store: &Store) -> Result<Directory, LoadError> {
    load_as(MAIL_HOST, vec![users_of], store).await
}

/// The directory of a server whose mail host is `mail_host`.
async fn load_as(
    mail_host: &str,
    usage: Vec<UsageHook>,
    store: &Store,
) -> Result<Directory, LoadError> {
    let server = HostSet::new(name(mail_host)).expect("short enough");
    Directory::load(server, usage, store).await
}

async fn stop(store: Arc<Store>, directory: Directory) {
    directory.finish().await;
    let store = Arc::into_inner(store).expect("the directory let the store go");
    store.close().await.expect("closed");
}

fn name(text: &str) -> DomainName {
    DomainName::parse_typed(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn peer() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

async fn add(directory: &Directory, store: &Arc<Store>, domain: &str) -> Result<(), ChangeError> {
    directory
        .create_domain(store, peer(), AT, name(domain), None)
        .await
}

async fn remove(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
) -> Result<(), ChangeError> {
    directory
        .remove_domain(store, peer(), AT, name(domain))
        .await
}

async fn add_host(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    host: &str,
) -> Result<(), ChangeError> {
    directory
        .add_host_name(store, peer(), AT, name(domain), name(host))
        .await
}

async fn remove_host(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    host: &str,
) -> Result<(), ChangeError> {
    directory
        .remove_host_name(store, peer(), AT, name(domain), name(host))
        .await
}

/// Makes `domain` used by one more row of [`Users`].
async fn use_domain(store: &Store, domain: &str) -> Result<(), StoreError> {
    let mut batch = Batch::new(peer(), Origin::Administrator, AT);
    batch.push::<Users>(domain.to_owned());
    store.submit(GLOBAL, batch).await.map(|_| ())
}

#[track_caller]
fn refusal(outcome: Result<(), ChangeError>) -> Refusal {
    match outcome {
        Err(ChangeError::Refused(refusal)) => refusal,
        other => panic!("not refused: {other:?}"),
    }
}

/// Each domain with its client host names, as text.
fn listed(snapshot: &Snapshot) -> Vec<(String, Vec<String>)> {
    snapshot
        .domains()
        .iter()
        .map(|(domain, host_names)| {
            let host_names = host_names.iter().map(DomainName::to_string).collect();
            (domain.to_string(), host_names)
        })
        .collect()
}

fn domain(name: &str, host_names: &[&str]) -> (String, Vec<String>) {
    let host_names = host_names.iter().map(|&name| name.to_owned()).collect();
    (name.to_owned(), host_names)
}

/// The names of the host set that belong to `domain`.
fn names_of(hosts: &HostSet, domain: &str) -> Vec<(String, HostRole)> {
    let domain = name(domain);
    hosts
        .iter()
        .filter(|(_, host)| host.domain.as_ref() == Some(&domain))
        .map(|(name, host)| (name.to_string(), host.role))
        .collect()
}

/// Action, target, old and new value of an entry.
type Entry = (String, String, Option<String>, Option<String>);

async fn audited(store: &Store) -> Vec<Entry> {
    assert!(matches!(
        tabellarius_audit::verify(store).await.expect("read"),
        Verification::Intact { .. }
    ));
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT action, target, old_value, new_value FROM audit_entries
                     WHERE target_kind = 'domain' AND actor = '1000'
                         AND weakens_security = 0
                     ORDER BY position",
                )?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect()
        })
        .await
        .expect("read")
}

fn entry(action: &str, target: &str, old: Option<&str>, new: Option<&str>) -> Entry {
    (
        action.to_owned(),
        target.to_owned(),
        old.map(str::to_owned),
        new.map(str::to_owned),
    )
}

async fn log_length(store: &Store) -> usize {
    store.recorded_oplog(GLOBAL).await.expect("read").len()
}

#[tokio::test]
async fn a_domain_is_added_audited_and_in_use_at_once() {
    let site = Site::new("add");
    let (store, directory) = site.start().await;
    let mut hosts = directory.hosts();
    let before = log_length(&store).await;
    add(&directory, &store, "Example.ORG.")
        .await
        .expect("added");
    assert_eq!(log_length(&store).await, before + 2, "the op and its entry");
    assert_eq!(
        audited(&store).await,
        [entry("domain.create", "example.org", None, None)]
    );
    assert_eq!(
        listed(&directory.snapshot()),
        [domain("example.org", &[])],
        "in the form the DNS holds"
    );
    assert!(hosts.has_changed().expect("open"));
    let published = Arc::clone(&hosts.borrow_and_update());
    assert_eq!(
        names_of(&published, "example.org"),
        [
            ("autoconfig.example.org".to_owned(), HostRole::Autoconfig),
            ("mta-sts.example.org".to_owned(), HostRole::MtaSts),
        ]
    );
    assert_eq!(published.mail_host(), &name(MAIL_HOST));
    assert_eq!(*directory.snapshot().hosts(), published);
    stop(store, directory).await;
}

#[tokio::test]
async fn both_forms_of_an_internationalized_domain_are_the_same_domain() {
    let site = Site::new("idn");
    let (store, directory) = site.start().await;
    add(&directory, &store, "B\u{dc}cher.example")
        .await
        .expect("added");
    let stored = "xn--bcher-kva.example";
    assert_eq!(listed(&directory.snapshot()), [domain(stored, &[])]);
    let refused = refusal(add(&directory, &store, stored).await);
    assert_eq!(
        refused,
        Refusal::AlreadyHosted {
            domain: name(stored)
        }
    );
    remove(&directory, &store, "b\u{fc}cher.example")
        .await
        .expect("removed");
    assert_eq!(listed(&directory.snapshot()), []);
    stop(store, directory).await;
}

/// Its holder sees nothing of a change that is refused.
#[tokio::test]
async fn a_domain_added_twice_is_refused_and_commits_nothing() {
    let site = Site::new("twice");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    let before = log_length(&store).await;
    let snapshot = directory.snapshot();
    let hosts = directory.hosts();
    let refused = refusal(add(&directory, &store, "EXAMPLE.org").await);
    assert_eq!(
        refused.to_string(),
        "example.org is a Hosted domain already"
    );
    assert_eq!(log_length(&store).await, before);
    assert!(Arc::ptr_eq(&snapshot, &directory.snapshot()));
    assert!(!hosts.has_changed().expect("open"));
    stop(store, directory).await;
}

/// Two directories over one store stand for two commands that both looked
/// before either committed: the writer decides, not what each has in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_additions_at_once_one_wins() {
    let site = Site::new("two-at-once");
    let (store, one) = site.start().await;
    let two = load(&store).await.expect("loaded");
    for round in 0..20 {
        let domain = format!("d{round}.example.org");
        let (first, second) = tokio::join!(add(&one, &store, &domain), add(&two, &store, &domain));
        let refused = match (first, second) {
            (Ok(()), refused) | (refused, Ok(())) => refusal(refused),
            both => panic!("{both:?}"),
        };
        assert!(matches!(refused, Refusal::AlreadyHosted { .. }));
    }
    assert_eq!(audited(&store).await.len(), 20);
    two.finish().await;
    stop(store, one).await;
}

#[tokio::test]
async fn a_domain_whose_derived_names_cannot_exist_is_refused() {
    let site = Site::new("too-long");
    let (store, directory) = site.start().await;
    let before = log_length(&store).await;
    // A name itself, but not with another label before it.
    let longest = format!("{}org", "a.".repeat(125));
    let refused = refusal(add(&directory, &store, &longest).await);
    assert!(
        matches!(refused, Refusal::NoDerivedName { .. }),
        "{refused}"
    );
    assert!(refused.to_string().contains("characters"), "{refused}");
    assert_eq!(log_length(&store).await, before);
    stop(store, directory).await;
}

/// Its mail would be taken for copies.
#[tokio::test]
async fn a_domain_that_ends_as_the_copies_do_is_refused() {
    let site = Site::new("mark");
    let (store, directory) = site.start().await;
    let marked = format!("org{}", tabellarius_types::shadow::COPY_SUFFIX);
    let refused = refusal(add(&directory, &store, &marked).await);
    let expected = Refusal::MarkOfCopies {
        domain: name(&marked),
    };
    assert_eq!(refused, expected);
    add(&directory, &store, "shadow.example")
        .await
        .expect("added");
    stop(store, directory).await;
}

#[tokio::test]
async fn an_address_leads_where_its_domain_and_local_part_say() {
    let site = Site::new("resolve");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    let snapshot = directory.snapshot();
    let hosted = "Example.Org";
    for reserved in RESERVED_LOCAL_PARTS {
        let mut capitalized = reserved.to_uppercase();
        capitalized.replace_range(1.., &reserved[1..]);
        let tagged = format!("{reserved}+tag");
        for local_part in [*reserved, &reserved.to_uppercase(), &capitalized, &tagged] {
            let resolution = snapshot.resolve(local_part, hosted);
            assert_eq!(resolution, Resolution::NoPostmaster, "{local_part}");
            assert!(resolution.exempt_from_content_refusal());
            assert_eq!(
                snapshot.resolve(local_part, "example.com"),
                Resolution::NotLocal
            );
        }
    }
    for local_part in ["alice", "", "+postmaster", "xpostmaster"] {
        let resolution = snapshot.resolve(local_part, hosted);
        assert_eq!(resolution, Resolution::Unknown, "{local_part}");
        assert!(!resolution.exempt_from_content_refusal());
    }
    for other in ["sub.example.org", "org.example", MAIL_HOST] {
        let resolution = snapshot.resolve("alice", other);
        assert_eq!(resolution, Resolution::NotLocal, "{other}");
        assert!(!resolution.exempt_from_content_refusal());
    }
    stop(store, directory).await;
}

#[tokio::test]
async fn an_unused_domain_goes_with_its_host_names() {
    let site = Site::new("remove");
    let (store, directory) = site.start().await;
    for domain in ["example.org", "example.net"] {
        add(&directory, &store, domain).await.expect("added");
        let host = format!("imap.{domain}");
        add_host(&directory, &store, domain, &host)
            .await
            .expect("added");
    }
    add_host(&directory, &store, "example.org", "pop.example.org")
        .await
        .expect("added");
    let mut hosts = directory.hosts();
    remove(&directory, &store, "example.org")
        .await
        .expect("removed");
    assert_eq!(
        listed(&directory.snapshot()),
        [domain("example.net", &["imap.example.net"])]
    );
    let published = Arc::clone(&hosts.borrow_and_update());
    assert_eq!(names_of(&published, "example.org"), []);
    assert_eq!(names_of(&published, "example.net").len(), 3);
    assert_eq!(
        audited(&store).await.last(),
        Some(&entry(
            "domain.remove",
            "example.org",
            Some("imap.example.org, pop.example.org"),
            None
        )),
        "it holds what went with it"
    );
    let refused = refusal(remove(&directory, &store, "example.org").await);
    assert_eq!(refused.to_string(), "example.org is not a Hosted domain");

    // Its host names went too: the domain comes back without them.
    add(&directory, &store, "example.org").await.expect("added");
    let shown = listed(&directory.snapshot());
    assert_eq!(shown[1], domain("example.org", &[]));
    remove(&directory, &store, "example.org")
        .await
        .expect("removed");
    assert_eq!(
        audited(&store).await.last(),
        Some(&entry("domain.remove", "example.org", None, None)),
        "nothing went with it"
    );
    add(&directory, &store, "example.org").await.expect("added");
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(listed(&directory.snapshot()), shown);
    stop(store, directory).await;
}

#[tokio::test]
async fn a_used_domain_stays_and_its_uses_are_listed() {
    let site = Site::new("used");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    add(&directory, &store, "example.net").await.expect("added");
    use_domain(&store, "example.org").await.expect("used");
    use_domain(&store, "example.org").await.expect("used");
    let before = log_length(&store).await;
    let hosts = directory.hosts();
    let refused = refusal(remove(&directory, &store, "example.org").await);
    assert_eq!(
        refused.to_string(),
        "example.org is still used by user 1, user 2"
    );
    assert_eq!(log_length(&store).await, before);
    assert!(!hosts.has_changed().expect("open"));
    assert_eq!(directory.snapshot().domains().len(), 2);
    remove(&directory, &store, "example.net")
        .await
        .expect("nothing uses it");

    for _ in 2..DOMAIN_USES_LISTED_MAX + 3 {
        use_domain(&store, "example.org").await.expect("used");
    }
    let refused = refusal(remove(&directory, &store, "example.org").await).to_string();
    let last = format!("user {DOMAIN_USES_LISTED_MAX} and 3 more");
    assert!(refused.ends_with(&last), "{refused}");

    // What each hook finds shows, with its own count.
    let both = load_as(MAIL_HOST, vec![users_of, endless_uses], &store)
        .await
        .expect("loaded");
    let refused = refusal(remove(&both, &store, "example.org").await).to_string();
    let each = DOMAIN_USES_LISTED_MAX / 2;
    let users = format!(
        "user {each} and {} more, list 1,",
        DOMAIN_USES_LISTED_MAX + 3 - each
    );
    assert!(refused.contains(&users), "{refused}");
    let lists = format!("list {each} and {} more", 1_000_000 - each);
    assert!(refused.ends_with(&lists), "{refused}");
    both.finish().await;
    stop(store, directory).await;
}

/// Whatever a hook gives, the writer holds a short list.
#[test]
fn uses_are_a_short_list_and_a_count() {
    let texts = |uses: &Uses| uses.to_string().matches("list ").count();
    let endless = Uses::new(0, (1_u64..).map(|id| format!("list {id}")));
    assert_eq!(texts(&endless), DOMAIN_USES_LISTED_MAX);
    assert!(!endless.is_none());
    assert!(Uses::new(0, []).is_none());
    assert_eq!(Uses::new(3, []).to_string(), "3 that are not listed");
    let two = ["a", "b"].map(str::to_owned);
    assert_eq!(Uses::new(2, two.clone()).to_string(), "a, b");
    assert_eq!(Uses::new(5, two).to_string(), "a, b and 3 more");
}

/// However many there are of one kind, each other kind shows.
#[test]
fn uses_of_several_kinds_show_one_of_each_at_least() {
    let of_kind = |kind: &'static str, total: u64| {
        Uses::new(total, (1..=total).map(move |id| format!("{kind} {id}")))
    };
    let together = |kinds: Vec<Uses>| {
        let mut uses = Uses::default();
        for kind in kinds {
            uses.add(kind);
        }
        uses
    };
    let none = together(vec![Uses::new(0, []), of_kind("a", 0)]);
    assert!(none.is_none());

    let most = DOMAIN_USES_LISTED_MAX as u64;
    let uses = together(vec![
        of_kind("a", 10 * most),
        of_kind("b", 1),
        Uses::new(0, []),
        of_kind("c", 2),
        Uses::new(7, []),
    ]);
    let listed: Vec<String> = (1..=most - 3).map(|id| format!("a {id}")).collect();
    assert_eq!(
        uses.to_string(),
        format!(
            "{} and {} more, b 1, c 1, c 2, 7 that are not listed",
            listed.join(", "),
            10 * most - (most - 3)
        )
    );

    // More kinds than are listed: one of each.
    let kinds = 2 * DOMAIN_USES_LISTED_MAX;
    let many = together((0..kinds).map(|_| of_kind("a", 2)).collect());
    assert_eq!(many.to_string().matches("a 1 and 1 more").count(), kinds);
}

/// The hook runs in the writer: whichever comes first, no row is left using a
/// domain that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_and_a_use_at_once_never_both_win() {
    let site = Site::new("remove-against-use");
    let (store, directory) = site.start().await;
    let mut kept = 0;
    for round in 0..50 {
        let domain = format!("d{round}.example.org");
        add(&directory, &store, &domain).await.expect("added");
        // Which goes first is left to chance here.
        let (removed, used) = if round % 2 == 0 {
            tokio::join!(
                remove(&directory, &store, &domain),
                use_domain(&store, &domain)
            )
        } else {
            let (used, removed) = tokio::join!(
                use_domain(&store, &domain),
                remove(&directory, &store, &domain)
            );
            (removed, used)
        };
        assert_ne!(removed.is_ok(), used.is_ok(), "{removed:?} {used:?}");
        if let Err(error) = removed {
            assert!(matches!(error, ChangeError::Refused(Refusal::InUse { .. })));
            kept += 1;
        }
    }
    assert_eq!(directory.snapshot().domains().len(), kept);
    stop(store, directory).await;
}

/// Each order, forced: the writer holds the first submission while the
/// second is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_a_removal_and_a_use_wins() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("remove-then-use");
    let (store, directory) = site.start().await;
    for removal_first in [true, false] {
        add(&directory, &store, "example.org").await.expect("added");
        store.arm_pause(POINT).expect("armed");
        let mut removal = std::pin::pin!(remove(&directory, &store, "example.org"));
        let mut using = std::pin::pin!(use_domain(&store, "example.org"));
        let (mut removed, mut used) = (None, None);
        // Polls the first until the writer has it, then both.
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let moment = tokio::time::sleep(Duration::from_millis(1));
            tokio::select! {
                outcome = &mut removal, if removal_first => panic!("early: {outcome:?}"),
                outcome = &mut using, if !removal_first => panic!("early: {outcome:?}"),
                () = moment => {}
            }
        }
        let moment = tokio::time::sleep(Duration::from_millis(20));
        tokio::select! {
            outcome = &mut removal => panic!("answered before a commit: {outcome:?}"),
            outcome = &mut using => panic!("answered before a commit: {outcome:?}"),
            () = moment => {}
        }
        store.release_pause(POINT).expect("released");
        while removed.is_none() || used.is_none() {
            tokio::select! {
                outcome = &mut removal, if removed.is_none() => removed = Some(outcome),
                outcome = &mut using, if used.is_none() => used = Some(outcome),
            }
        }
        let (removed, used) = (removed.expect("answered"), used.expect("answered"));
        if removal_first {
            removed.expect("nothing used it yet");
            used.expect_err("the domain is gone");
            assert_eq!(listed(&directory.snapshot()), []);
        } else {
            used.expect("the domain was there");
            assert!(matches!(refusal(removed), Refusal::InUse { .. }));
            assert_eq!(listed(&directory.snapshot()), [domain("example.org", &[])]);
        }
    }
    stop(store, directory).await;
}

#[tokio::test]
async fn a_client_host_name_is_added_and_removed() {
    let site = Site::new("host-name");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    let mut hosts = directory.hosts();
    add_host(&directory, &store, "example.org", "IMAP.example.org.")
        .await
        .expect("added");
    assert_eq!(
        listed(&directory.snapshot()),
        [domain("example.org", &["imap.example.org"])]
    );
    let host = |hosts: &HostSet| hosts.get(&name("imap.example.org")).map(|host| host.role);
    assert_eq!(host(&hosts.borrow_and_update()), Some(HostRole::Client));
    remove_host(&directory, &store, "example.org", "imap.example.org")
        .await
        .expect("removed");
    assert_eq!(listed(&directory.snapshot()), [domain("example.org", &[])]);
    assert_eq!(host(&hosts.borrow_and_update()), None);
    let host_name = Some("imap.example.org");
    assert_eq!(
        audited(&store).await[1..],
        [
            entry("domain.host_name.add", "example.org", None, host_name),
            entry("domain.host_name.remove", "example.org", host_name, None),
        ]
    );
    stop(store, directory).await;
}

#[tokio::test]
async fn a_client_host_name_that_breaks_a_rule_is_refused_with_it() {
    let site = Site::new("host-name-rules");
    let (store, directory) = site.start().await;
    for domain in ["example.org", "sub.example.org", "example.com"] {
        add(&directory, &store, domain).await.expect("added");
    }
    add_host(&directory, &store, "example.org", "imap.sub.example.org")
        .await
        .expect("inside both");
    let before = log_length(&store).await;
    let hosts = directory.hosts();
    for (domain, host, named) in [
        ("example.net", "imap.example.net", "not a Hosted domain"),
        ("example.org", "imap.example.net", "inside it"),
        ("example.org", "example.org", "inside it"),
        ("example.org", "notexample.org", "inside it"),
        (
            "example.org",
            "imap.sub.example.org",
            "a client host name of example.org already",
        ),
        (
            "sub.example.org",
            "imap.sub.example.org",
            "a client host name of example.org already",
        ),
        ("example.org", "mta-sts.example.org", "by itself"),
        ("example.org", "autoconfig.sub.example.org", "by itself"),
        ("example.com", MAIL_HOST, "by itself"),
    ] {
        let refused = refusal(add_host(&directory, &store, domain, host).await).to_string();
        assert!(refused.contains(named), "{host}: {refused}");
    }
    for (domain, host, named) in [
        ("example.net", "imap.example.net", "not a Hosted domain"),
        ("example.org", "pop.example.org", "not a client host name"),
        // It is one of the other domain.
        (
            "sub.example.org",
            "imap.sub.example.org",
            "not a client host name",
        ),
        (
            "example.org",
            "mta-sts.example.org",
            "not a client host name",
        ),
    ] {
        let refused = refusal(remove_host(&directory, &store, domain, host).await).to_string();
        assert!(refused.contains(named), "{host}: {refused}");
    }
    assert_eq!(log_length(&store).await, before);
    assert!(!hosts.has_changed().expect("open"));
    stop(store, directory).await;
}

#[tokio::test]
async fn a_domain_has_so_many_client_host_names_and_no_more() {
    let site = Site::new("host-name-limit");
    let (store, directory) = site.start().await;
    for domain in ["example.org", "example.net"] {
        add(&directory, &store, domain).await.expect("added");
    }
    for index in 0..CLIENT_HOST_NAMES_MAX {
        add_host(
            &directory,
            &store,
            "example.org",
            &format!("h{index}.example.org"),
        )
        .await
        .expect("within the limit");
    }
    let refused = refusal(add_host(&directory, &store, "example.org", "one.example.org").await);
    assert_eq!(
        refused,
        Refusal::TooManyHostNames {
            domain: name("example.org")
        }
    );
    let limit = CLIENT_HOST_NAMES_MAX.to_string();
    assert!(refused.to_string().contains(&limit), "{refused}");
    add_host(&directory, &store, "example.net", "one.example.net")
        .await
        .expect("each domain has its own");
    remove_host(&directory, &store, "example.org", "h0.example.org")
        .await
        .expect("removed");
    add_host(&directory, &store, "example.org", "one.example.org")
        .await
        .expect("there is room again");
    stop(store, directory).await;
}

/// Otherwise the server would not serve the policy of the new domain, or
/// would stop serving the clients of the other, depending on the order.
#[tokio::test]
async fn a_domain_whose_derived_name_is_a_client_host_name_is_refused() {
    let site = Site::new("derived-taken");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    let taken = "mta-sts.sub.example.org";
    add_host(&directory, &store, "example.org", taken)
        .await
        .expect("added");
    let refused = refusal(add(&directory, &store, "sub.example.org").await).to_string();
    for part in [taken, "sub.example.org,", "client host name of example.org"] {
        assert!(refused.contains(part), "{part}: {refused}");
    }
    remove_host(&directory, &store, "example.org", taken)
        .await
        .expect("removed");
    add(&directory, &store, "sub.example.org")
        .await
        .expect("the name is free");
    stop(store, directory).await;
}

/// Otherwise the derived name would keep what it serves for the server, and
/// the domain would have none without a word.
#[tokio::test]
async fn a_domain_whose_derived_name_is_one_of_the_server_is_refused() {
    let site = Site::new("derived-of-server");
    let store = site.open().await;
    let before = log_length(&store).await;
    for label in ["mta-sts", "autoconfig"] {
        let mail_host = format!("{label}.example.org");
        let directory = load_as(&mail_host, Vec::new(), &store)
            .await
            .expect("loaded");
        let refused = refusal(add(&directory, &store, "example.org").await);
        assert_eq!(
            refused,
            Refusal::DerivedNameOfServer {
                domain: name("example.org"),
                host_name: name(&mail_host),
            }
        );
        assert!(refused.to_string().contains(&mail_host), "{refused}");
        directory.finish().await;
    }
    assert_eq!(log_length(&store).await, before);
    let directory = load(&store).await.expect("loaded");
    stop(store, directory).await;
}

/// Keeps what is logged on the thread of a test.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("sound").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What stops the logging when dropped.
type Logging = (tracing::subscriber::DefaultGuard, tracing::Dispatch);

impl Log {
    fn start(&self) -> Logging {
        let log = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || log.clone())
            .finish();
        // With one subscriber alive, `tracing` disables for good a log line
        // that a thread without it, that of another test, comes to first.
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        (tracing::subscriber::set_default(subscriber), second)
    }
}

/// The mail host changed in the bootstrap file to a name of a domain.
#[tokio::test]
async fn a_name_that_became_one_of_the_server_is_logged_with_what_it_lost() {
    let site = Site::new("shadowed");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.org").await.expect("added");
    add_host(&directory, &store, "example.org", "imap.example.org")
        .await
        .expect("added");
    directory.finish().await;

    let log = Log::default();
    let _logging = log.start();
    for (mail_host, lost) in [
        (MAIL_HOST, None),
        ("mta-sts.example.org", Some("MTA-STS policy")),
        ("autoconfig.example.org", Some("settings")),
        ("imap.example.org", Some("client host name")),
    ] {
        log.0.lock().expect("sound").clear();
        let directory = load_as(mail_host, Vec::new(), &store)
            .await
            .expect("it does not stop the start");
        let logged = String::from_utf8(log.0.lock().expect("sound").clone()).expect("text");
        let Some(lost) = lost else {
            assert_eq!(logged, "");
            continue;
        };
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for part in [mail_host, lost, "WARN", "domain example.org"] {
            assert!(logged.contains(part), "{part}: {logged}");
        }
        let hosts = directory.hosts();
        let host = hosts.borrow().get(&name(mail_host)).cloned();
        assert_eq!(host.expect("in the set").role, HostRole::Mail);
        directory.finish().await;
    }
    // Such a client host name can still be removed.
    let renamed = load_as("imap.example.org", Vec::new(), &store)
        .await
        .expect("loaded");
    remove_host(&renamed, &store, "example.org", "imap.example.org")
        .await
        .expect("removed");
    stop(store, renamed).await;
}

#[tokio::test]
async fn a_commit_that_fails_publishes_nothing() {
    let site = Site::new("failed");
    let (store, directory) = site.start().await;
    let hosts = directory.hosts();
    store.stop_writer(GLOBAL, "a test").expect("stopped");
    let failed = add(&directory, &store, "example.org")
        .await
        .expect_err("failed");
    assert!(matches!(&failed, ChangeError::Unknown(error)
        if matches!(**error, StoreError::WriterStopped { .. })));
    assert_eq!(listed(&directory.snapshot()), []);
    assert!(!hosts.has_changed().expect("open"));
}

/// The audit entry and the change are one batch: without the one, not the
/// other.
#[tokio::test]
async fn a_change_the_audit_log_refuses_is_not_stored() {
    let site = Site::new("unaudited");
    let (store, directory) = site.start().await;
    add(&directory, &store, "example.net").await.expect("added");
    store
        .tamper(GLOBAL, "DELETE FROM audit_end")
        .await
        .expect("tampered");
    let refused = add(&directory, &store, "example.org")
        .await
        .expect_err("refused");
    let ChangeError::Store(error) = &refused else {
        panic!("{refused:?}")
    };
    assert!(tabellarius_audit::refuses_for_its_end(error), "{refused}");
    let stays = [domain("example.net", &[])];
    assert_eq!(listed(&directory.snapshot()), stays);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(listed(&directory.snapshot()), stays);
    stop(store, directory).await;
}

/// The caller goes away while the writer holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_caller_left_is_still_published() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("caller-left");
    let (store, directory) = site.start().await;
    let hosts = directory.hosts();
    store.arm_pause(POINT).expect("armed");
    {
        let mut change = std::pin::pin!(add(&directory, &store, "example.org"));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let early = tokio::time::timeout(Duration::from_millis(1), change.as_mut()).await;
            assert!(early.is_err(), "answered before the commit");
        }
    }
    assert_eq!(listed(&directory.snapshot()), [], "not committed yet");
    assert!(!hosts.has_changed().expect("open"));
    store.release_pause(POINT).expect("released");
    directory.finish().await;
    assert_eq!(listed(&directory.snapshot()), [domain("example.org", &[])]);
    assert!(hosts.has_changed().expect("open"));
    assert_eq!(audited(&store).await.len(), 1);
    stop(store, directory).await;
}

#[tokio::test]
async fn a_restart_finds_the_same_domains_and_hosts() {
    let site = Site::new("restart");
    let (store, directory) = site.start().await;
    for domain in ["example.org", "b\u{fc}cher.example"] {
        add(&directory, &store, domain).await.expect("added");
    }
    add_host(&directory, &store, "example.org", "imap.example.org")
        .await
        .expect("added");
    let before = directory.snapshot();
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    let after = directory.snapshot();
    assert_eq!(after.domains(), before.domains());
    assert_eq!(after.hosts(), before.hosts());
    assert_eq!(*directory.hosts().borrow(), *before.hosts());
    stop(store, directory).await;
}

#[tokio::test]
async fn a_stored_row_this_build_refuses_stops_the_start_and_is_named() {
    let too_long = format!("{}org", "a.".repeat(125));
    for (index, (sql, named, expected)) in [
        (
            "INSERT INTO domains VALUES (9, 'localhost')".to_owned(),
            "`localhost`",
            None,
        ),
        (
            "INSERT INTO domains VALUES (9, 'Example.org')".to_owned(),
            "`Example.org`",
            Some(RowProblem::Form),
        ),
        (
            "INSERT INTO domains VALUES (9, 'b\u{fc}cher.example')".to_owned(),
            "`b\u{fc}cher.example`",
            Some(RowProblem::Form),
        ),
        (
            "INSERT INTO domains VALUES (9, 'xn--a.example')".to_owned(),
            "`xn--a.example`",
            None,
        ),
        (
            "INSERT INTO domains VALUES (9, CAST(x'ff2e6f7267' AS TEXT))".to_owned(),
            "\u{fffd}.org",
            None,
        ),
        (
            format!("INSERT INTO domains VALUES (9, '{too_long}')"),
            &too_long,
            None,
        ),
        (
            "INSERT INTO domain_host_names VALUES ('imap.example.net', 1)".to_owned(),
            "`imap.example.net`",
            Some(RowProblem::OutsideDomain),
        ),
        (
            "INSERT INTO domain_host_names VALUES ('imap.example.org', 9)".to_owned(),
            "`imap.example.org`",
            Some(RowProblem::NoDomain),
        ),
        (
            "INSERT INTO domain_mta_sts VALUES (1, 'Enforce')".to_owned(),
            "`Enforce`",
            Some(RowProblem::Mode),
        ),
        (
            "INSERT INTO domain_mta_sts VALUES (9, 'enforce')".to_owned(),
            "`enforce`",
            Some(RowProblem::NoDomain),
        ),
        (
            "INSERT INTO domain_host_names VALUES ('i_map.example.org', 1)".to_owned(),
            "`i_map.example.org`",
            None,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("refused-row-{index}"));
        let (store, directory) = site.start().await;
        add(&directory, &store, "example.org").await.expect("added");
        store.tamper(GLOBAL, sql).await.expect("written");
        let refused = load(&store).await.err().expect("refused");
        let LoadError::Row { problem, .. } = &refused else {
            panic!("{refused:?}")
        };
        if let Some(expected) = expected {
            assert_eq!(*problem, expected);
        }
        assert!(refused.to_string().contains(named), "{named}: {refused}");
        stop(store, directory).await;
    }
}

/// A resolution holds one snapshot, so the domain and its host names come
/// and go together, and the host set is the one of its domains.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_sees_a_change_whole_or_not_at_all() {
    let site = Site::new("whole");
    let (store, directory) = site.start().await;
    let directory = Arc::new(directory);
    let done = Arc::new(AtomicBool::new(false));
    let reading = std::thread::spawn({
        let (directory, done) = (Arc::clone(&directory), Arc::clone(&done));
        move || {
            let hosted = name("example.org");
            let (mut with, mut without) = (0_u32, 0_u32);
            while !done.load(Ordering::Relaxed) {
                let snapshot = directory.snapshot();
                let names = names_of(snapshot.hosts(), "example.org").len();
                match snapshot.resolve("postmaster", hosted.as_str()) {
                    Resolution::NoPostmaster => {
                        let host_names = snapshot.domains()[&hosted].len();
                        assert_eq!(names, 2 + host_names);
                        with += 1;
                    }
                    Resolution::NotLocal => {
                        assert_eq!(names, 0);
                        without += 1;
                    }
                    other => panic!("a Hosted domain without a postmaster: {other:?}"),
                }
            }
            (with, without)
        }
    });
    for _ in 0..60 {
        add(&directory, &store, "example.org").await.expect("added");
        add_host(&directory, &store, "example.org", "imap.example.org")
            .await
            .expect("added");
        remove(&directory, &store, "example.org")
            .await
            .expect("removed");
    }
    done.store(true, Ordering::Relaxed);
    let (with, without) = reading.join().expect("each snapshot was whole");
    assert!(with > 0 && without > 0, "{with} with, {without} without");
    let directory = Arc::into_inner(directory).expect("the last holder");
    stop(store, directory).await;
}

/// Changes at once are published in the order of their commits: the last
/// host set published has every domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_at_once_are_all_published() {
    let site = Site::new("at-once");
    let (store, directory) = site.start().await;
    let directory = Arc::new(directory);
    let mut adding = tokio::task::JoinSet::new();
    for index in 0..20 {
        let (directory, store) = (Arc::clone(&directory), Arc::clone(&store));
        adding.spawn(async move {
            let domain = format!("d{index}.example.org");
            add(&directory, &store, &domain).await.expect("added");
            let hosted = name(&domain);
            assert!(directory.snapshot().domains().contains_key(&hosted));
            let hosts = directory.hosts();
            assert_eq!(names_of(&hosts.borrow(), &domain).len(), 2);
        });
    }
    while let Some(done) = adding.join_next().await {
        done.expect("in use once answered");
    }
    assert_eq!(directory.snapshot().domains().len(), 20);
    assert_eq!(*directory.hosts().borrow(), *directory.snapshot().hosts());
    let directory = Arc::into_inner(directory).expect("the last holder");
    stop(store, directory).await;
}

/// The id of a domain that went is not given again: a row left behind by a
/// crate without a hook would point to the wrong domain.
#[tokio::test]
async fn the_id_of_a_domain_is_never_given_again() {
    let site = Site::new("ids");
    let (store, directory) = site.start().await;
    let id = async |store: &Store| -> i64 {
        store
            .read(GLOBAL, |connection| {
                connection.query_row("SELECT id FROM domains", [], |row| row.get(0))
            })
            .await
            .expect("one domain")
    };
    add(&directory, &store, "example.org").await.expect("added");
    let first = id(&store).await;
    let hosted = async || {
        let names = ["example.net", "example.org"].map(name).into();
        hosted_ids(&store, names).await.expect("read")
    };
    let before = hosted().await;
    assert_eq!(before.keys().collect::<Vec<_>>(), [&name("example.org")]);
    remove(&directory, &store, "example.org")
        .await
        .expect("removed");
    assert!(hosted().await.is_empty());
    add(&directory, &store, "example.org").await.expect("added");
    assert_ne!(id(&store).await, first);
    let after = hosted().await;
    let ids = [&before, &after].map(|ids| ids[&name("example.org")]);
    assert_ne!(ids[0], ids[1]);
    let still = still_hosted(&store, ids.into()).await.expect("read");
    assert_eq!(still, [ids[1]].into());
    stop(store, directory).await;
}

async fn set_mode(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    mode: MtaStsMode,
) -> Result<Changed, ChangeError> {
    let domain = name(domain);
    directory
        .set_mta_sts_mode(store, peer(), AT, domain, mode)
        .await
}

#[tokio::test]
async fn the_mode_of_a_policy_is_set_audited_kept_and_goes_with_its_domain() {
    let site = Site::new("mta-sts");
    let (store, directory) = site.start().await;
    let org = name("example.org");
    assert_eq!(directory.snapshot().mta_sts_mode(&org), None);
    let refused = refusal(
        set_mode(&directory, &store, "example.org", MtaStsMode::Enforce)
            .await
            .map(drop),
    );
    assert_eq!(
        refused,
        Refusal::NotHosted {
            domain: org.clone()
        }
    );
    for domain in ["example.org", "example.net"] {
        add(&directory, &store, domain).await.expect("added");
    }
    assert_eq!(
        directory.snapshot().mta_sts_mode(&org),
        Some(MtaStsMode::Testing)
    );

    let hosts = directory.hosts();
    let audited = async || -> i64 {
        store
            .read(GLOBAL, |connection| {
                let sql = "SELECT count(*) FROM audit_entries";
                connection.query_row(sql, [], |row| row.get(0))
            })
            .await
            .expect("read")
    };
    let mut before = MtaStsMode::Testing;
    // From each mode to each other one, and to itself.
    let to_each = MtaStsMode::ALL.into_iter().flat_map(|from| {
        let others = MtaStsMode::ALL.into_iter();
        others.flat_map(move |to| [from, to])
    });
    for mode in to_each {
        let entries = audited().await;
        let set = set_mode(&directory, &store, "example.org", mode).await;
        if mode == before {
            assert_eq!(set.expect("allowed"), Changed::AsItWas);
            assert_eq!(audited().await, entries, "{mode}: nothing is committed");
            continue;
        }
        assert_eq!(set.expect("set"), Changed::Made);
        assert_eq!(audited().await, entries + 1);
        assert_eq!(directory.snapshot().mta_sts_mode(&org), Some(mode));
        let last: (String, String, String, bool) = store
            .read(GLOBAL, |connection| {
                connection.query_row(
                    "SELECT target, old_value, new_value, weakens_security FROM audit_entries
                     WHERE action = 'domain.mta_sts_mode.set'
                     ORDER BY position DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
            })
            .await
            .expect("read");
        let expected = (
            org.to_string(),
            before.to_string(),
            mode.to_string(),
            before == MtaStsMode::Enforce,
        );
        assert_eq!(last, expected);
        before = mode;
    }
    assert!(!hosts.has_changed().expect("open"), "no name came or went");
    stop(store, directory).await;

    let (store, directory) = site.start().await;
    let snapshot = directory.snapshot();
    assert_eq!(snapshot.mta_sts_mode(&org), Some(before));
    let other = snapshot.mta_sts_mode(&name("example.net"));
    assert_eq!(other, Some(MtaStsMode::Testing));
    remove(&directory, &store, "example.org")
        .await
        .expect("removed");
    assert_eq!(directory.snapshot().mta_sts_mode(&org), None);
    add(&directory, &store, "example.org").await.expect("added");
    assert_eq!(
        directory.snapshot().mta_sts_mode(&org),
        Some(MtaStsMode::Testing),
        "it does not come back with it"
    );
    stop(store, directory).await;
    // Nor from what is stored.
    let (store, directory) = site.start().await;
    let mode = directory.snapshot().mta_sts_mode(&org);
    assert_eq!(mode, Some(MtaStsMode::Testing));
    stop(store, directory).await;
}
