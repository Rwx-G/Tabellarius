//! The accounts: what creates one leaves behind whatever interrupts it, and
//! what each change of one makes of its address, its state and its domain.

use std::path::Path;

use tabellarius_store::{MailboxRole, OpFailure, WalSync};
use tabellarius_types::address::InvalidAddress;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ACCOUNT_QUOTA_MAX_BYTES, INTENT_APPLIED_RETENTION, INTENT_RUN_WINDOW, SEND_AS_GRANTS_MAX,
};

use super::*;
use crate::accounts::Asked;
use crate::ops::{Change, DirectoryError, DirectoryOp, Rules};
use crate::{
    Account, AccountChange, AccountState, Alias, Changed, JoinError, NewAccount, Recipient,
    Recipients, Step,
};

pub(super) fn address(text: &str) -> Address {
    Address::parse_typed(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

pub(super) async fn create(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
) -> Result<NewAccount, ChangeError> {
    directory
        .create_account(store, peer(), AT, address(text), |_, _| Ok(()))
        .await
}

/// Creates the account of `text`, which must work, and gives its id.
pub(super) async fn created(directory: &Directory, store: &Arc<Store>, text: &str) -> AccountId {
    let account = create(directory, store, text).await.expect("created");
    assert!(account.store_ready, "{text}");
    account.id
}

pub(super) async fn change(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
    change: AccountChange,
) -> Result<Changed, ChangeError> {
    directory
        .change_account(store, peer(), AT, address(text), change)
        .await
        .map(|account| account.changed)
}

pub(super) async fn serve(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    text: &str,
) -> Result<Changed, ChangeError> {
    directory
        .set_postmaster(store, peer(), AT, name(domain), address(text))
        .await
}

#[track_caller]
pub(super) fn refused<T: std::fmt::Debug>(outcome: Result<T, ChangeError>) -> Refusal {
    refusal(outcome.map(|made| panic!("not refused: {made:?}")))
}

/// Whether the writer refused a change decided on what is no longer so.
#[track_caller]
pub(super) fn assert_outdated(error: &StoreError) {
    let StoreError::OpFailed {
        source: OpFailure::Prepare(source),
        ..
    } = error
    else {
        panic!("{error:?}")
    };
    assert!(
        matches!(source.downcast_ref(), Some(DirectoryError::Outdated)),
        "{source:?}"
    );
}

#[track_caller]
pub(super) fn outdated<T: std::fmt::Debug>(outcome: Result<T, ChangeError>) -> String {
    let error = outcome.expect_err("not stored");
    let ChangeError::Store(source) = &error else {
        panic!("{error:?}")
    };
    assert_outdated(source);
    error.to_string()
}

/// What `text`, as a peer writes it, leads to.
pub(super) fn resolved(directory: &Directory, text: &str) -> Resolution {
    let (local_part, domain) = text.rsplit_once('@').expect("an address");
    directory.snapshot().resolve(local_part, domain)
}

/// The resolution of the primary address of the account `id`.
fn account_found(id: AccountId, state: AccountState) -> Resolution {
    Resolution::Found(Recipients {
        step: Step::Account,
        tag: None,
        accounts: vec![Recipient { id, state }],
    })
}

/// The account whose primary address is `text`.
#[track_caller]
fn account_of(directory: &Directory, text: &str) -> AccountId {
    match resolved(directory, text) {
        Resolution::Found(Recipients {
            step: Step::Account,
            accounts,
            ..
        }) => accounts[0].id,
        other => panic!("{text}: {other:?}"),
    }
}

/// The account the reserved addresses of `domain` lead to.
pub(super) fn postmaster_of(directory: &Directory, domain: &str) -> Option<AccountId> {
    let snapshot = directory.snapshot();
    let targets = RESERVED_LOCAL_PARTS
        .iter()
        .map(|local_part| match snapshot.resolve(local_part, domain) {
            Resolution::NoPostmaster => None,
            Resolution::Found(Recipients {
                step: Step::Reserved,
                accounts,
                ..
            }) => Some(accounts[0].id),
            other => panic!("{other:?}"),
        })
        .collect::<Vec<_>>();
    assert!(targets.windows(2).all(|two| two[0] == two[1]));
    targets[0]
}

/// Role, name and UIDVALIDITY of each Mailbox of `account`.
async fn mailboxes(store: &Store, account: AccountId) -> Vec<(String, String, u32)> {
    store
        .read(DatabaseName::Account(account), |connection| {
            connection
                .prepare("SELECT role, name, uid_validity FROM mailboxes ORDER BY id")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .await
        .expect("read")
}

async fn assert_whole(store: &Store, account: AccountId) {
    let found = mailboxes(store, account).await;
    let found: Vec<(&str, &str)> = found
        .iter()
        .map(|(role, name, _)| (role.as_str(), name.as_str()))
        .collect();
    let expected = MailboxRole::ALL.map(|role| (role.as_str(), role.mailbox_name()));
    assert_eq!(found, expected);
}

/// The directories of accounts under the data directory.
fn account_directories(site: &Site) -> usize {
    std::fs::read_dir(accounts_directory(site)).map_or(0, Iterator::count)
}

fn accounts_directory(site: &Site) -> std::path::PathBuf {
    site.0.join("data").join("accounts")
}

/// Everything the directory says, to compare two of them.
#[derive(Debug, PartialEq)]
pub(super) struct Everything {
    domains: Vec<(String, Vec<String>)>,
    accounts: Vec<(AccountId, Account)>,
    postmasters: Vec<Option<AccountId>>,
    aliases: Vec<Alias>,
    catch_alls: Vec<Option<AccountId>>,
    modes: Vec<Option<MtaStsMode>>,
}

pub(super) fn all(directory: &Directory) -> Everything {
    let snapshot = directory.snapshot();
    let accounts = snapshot.accounts().iter();
    let accounts = accounts.map(|(id, account)| (*id, account.clone()));
    let postmasters = snapshot
        .domains()
        .keys()
        .map(|domain| postmaster_of(directory, domain.as_str()))
        .collect();
    let catch_alls = snapshot.domains().keys();
    let catch_alls = catch_alls.map(|domain| Some(snapshot.catch_all(domain)?.0));
    let modes = snapshot.domains().keys();
    let modes = modes.map(|domain| snapshot.mta_sts_mode(domain));
    Everything {
        domains: listed(&snapshot),
        accounts: accounts.collect(),
        postmasters,
        aliases: snapshot.aliases().values().cloned().collect(),
        catch_alls: catch_alls.collect(),
        modes: modes.collect(),
    }
}

/// Every entry: action, target kind, target, old and new value.
pub(super) async fn entries(store: &Store) -> Vec<[Option<String>; 5]> {
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT action, target_kind, target, old_value, new_value
                     FROM audit_entries ORDER BY position",
                )?
                .query_map([], |row| {
                    Ok([
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ])
                })?
                .collect()
        })
        .await
        .expect("read")
}

/// The action and the values of the entries after the first `skipped`.
pub(super) async fn actions(
    store: &Store,
    skipped: usize,
) -> Vec<(String, Option<String>, Option<String>)> {
    entries(store)
        .await
        .into_iter()
        .skip(skipped)
        .map(|[action, _, _, old, new]| (action.expect("an action"), old, new))
        .collect()
}

/// The account and the address the pseudonym `shown` of an entry stands for.
async fn named(store: &Store, shown: &Option<String>) -> (AccountId, String) {
    let pseudonym = shown.clone().expect("a pseudonym");
    let (account, address) = store
        .read(GLOBAL, |connection| {
            connection.query_row(
                "SELECT account, address FROM audit_address_pseudonyms WHERE pseudonym = ?1",
                [pseudonym],
                |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)),
            )
        })
        .await
        .expect("read");
    (account_number(account.cast_unsigned()), address)
}

pub(super) async fn with_domains(site: &Site, domains: &[&str]) -> (Arc<Store>, Directory) {
    let (store, directory) = site.start().await;
    for domain in domains {
        add(&directory, &store, domain).await.expect("added");
    }
    (store, directory)
}

#[tokio::test]
async fn an_account_is_created_with_its_store_and_its_mailboxes() {
    let site = Site::new("account-create");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let hosts = directory.hosts();
    let id = created(&directory, &store, "User01@Example.org").await;
    assert_whole(&store, id).await;
    assert_eq!(account_directories(&site), 1);
    assert_eq!(
        resolved(&directory, "USER01@example.org"),
        account_found(id, AccountState::Active)
    );
    assert_eq!(
        resolved(&directory, "user02@example.org"),
        Resolution::Unknown
    );
    let snapshot = directory.snapshot();
    let account = snapshot.account(id).expect("there");
    assert_eq!(account.address.to_string(), "user01@example.org");
    assert_eq!(
        (account.quota_bytes, account.closed_at_unix_ms),
        (None, None)
    );
    assert!(!hosts.has_changed().expect("open"), "no name changed");
    assert_eq!(store.open_intents().await.expect("read"), 0);
    assert_eq!(postmaster_of(&directory, "example.org"), Some(id));

    let entries = entries(&store).await;
    let [_, created, postmaster] = &entries[..] else {
        panic!("{entries:?}")
    };
    let text = |text: &str| Some(text.to_owned());
    assert_eq!(created[..2], [text("account.create"), text("account")]);
    let pseudonym = created[2].clone();
    assert_eq!(
        postmaster[..],
        [
            text("domain.postmaster.set"),
            text("domain"),
            text("example.org"),
            None,
            pseudonym.clone(),
        ],
        "the first account of the domain"
    );
    let shown = pseudonym.expect("a target");
    assert!(!shown.contains(&id.to_string()), "{shown}");
    assert!(!format!("{entries:?}").contains("user01"), "{entries:?}");
    stop(store, directory).await;
}

#[tokio::test]
async fn an_address_has_one_account_and_the_second_commits_nothing() {
    let site = Site::new("account-twice");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    created(&directory, &store, "user01@example.org").await;
    let before = log_length(&store).await;
    let snapshot = directory.snapshot();
    let taken = refused(create(&directory, &store, "USER01@example.org").await);
    assert_eq!(
        taken.to_string(),
        "user01@example.org is the address of an account already, which is active"
    );
    assert_eq!(log_length(&store).await, before);
    assert!(Arc::ptr_eq(&snapshot, &directory.snapshot()));
    assert_eq!(account_directories(&site), 1);
    stop(store, directory).await;
}

/// Two commands at once, which the directory takes one after the other, then
/// two directories over one store, which both looked before either committed:
/// the writer is alone to decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_creations_at_once_one_wins() {
    const ROUNDS: usize = 10;
    let site = Site::new("account-two-at-once");
    let (store, one) = with_domains(&site, &["example.org"]).await;
    created(&one, &store, "first@example.org").await;
    let two = load(&store).await.expect("loaded");
    for round in 0..ROUNDS {
        let text = format!("user{round}@example.org");
        let other = if round % 2 == 0 { &one } else { &two };
        let (first, second) =
            tokio::join!(create(&one, &store, &text), create(other, &store, &text));
        let lost = match (first, second) {
            (Ok(won), lost) | (lost, Ok(won)) => {
                assert!(won.store_ready);
                lost
            }
            both => panic!("{both:?}"),
        };
        match lost {
            // Both took the same id for the account, whose flow started once.
            Err(ChangeError::StoreAskedBefore) => assert!(std::ptr::eq(other, &two)),
            lost => assert!(matches!(refused(lost), Refusal::AddressTaken { .. })),
        }
    }
    let created = actions(&store, 0).await;
    let created = created.iter().filter(|entry| entry.0 == "account.create");
    assert_eq!(created.count(), ROUNDS + 1);
    assert_eq!(account_directories(&site), ROUNDS + 1);
    two.finish().await;
    stop(store, one).await;
}

/// What is published and audited is decided on the snapshot, so the writer
/// refuses what the tables do not agree with.
#[tokio::test]
async fn a_change_decided_on_an_old_snapshot_is_not_stored() {
    let site = Site::new("account-outdated");
    let (store, directory) = with_domains(&site, &["example.org", "example.net"]).await;
    let behind = load(&store).await.expect("loaded");
    created(&directory, &store, "user01@example.org").await;
    let before = log_length(&store).await;
    // It would make itself the postmaster account of a domain that has one.
    let outcome = create(&behind, &store, "user02@example.org").await;
    let told = outdated(outcome);
    assert!(told.contains("ask for it again"), "{told}");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(account_directories(&site), 1);

    // The address went to another account.
    let behind = load(&store).await.expect("loaded");
    let rename = AccountChange::Rename(address("moved@example.org"));
    change(&directory, &store, "user01@example.org", rename)
        .await
        .expect("renamed");
    created(&directory, &store, "user01@example.org").await;
    let before = log_length(&store).await;
    let suspend = AccountChange::Suspend;
    outdated(change(&behind, &store, "user01@example.org", suspend).await);
    assert_eq!(log_length(&store).await, before);
    stop(store, directory).await;
}

/// The keys of a new account are wrapped for the id read before the batch,
/// and the flow that creates its store carries the UIDVALIDITY read then, so
/// no account is created under others.
#[tokio::test]
async fn an_account_gets_the_id_and_the_uid_validity_read_before_or_none() {
    let site = Site::new("account-id");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let first = created(&directory, &store, "first@example.org").await;
    let validities = validities(&mailboxes(&store, first).await);
    let last = *validities.last().expect("one");
    let before = log_length(&store).await;
    let rules = Rules {
        server: HostSet::new(name(MAIL_HOST)).expect("short enough"),
        usage: Vec::new(),
    };
    let rules = Arc::new(rules);
    let submit = async |account, first_uid_validity| {
        let change = Change::Account(Asked::Create {
            account: account_number(account),
            address: address("user01@example.org"),
            first_uid_validity,
            postmaster: false,
        });
        let mut batch = Batch::new(peer(), Origin::Administrator, AT);
        batch.push::<DirectoryFamily>(DirectoryOp::new(change, Arc::clone(&rules)));
        store.submit(GLOBAL, batch).await.map(drop)
    };
    for (account, first_uid_validity) in [(3, last + 1), (2, last), (2, u32::MAX)] {
        let refused = submit(account, first_uid_validity).await;
        assert_outdated(&refused.expect_err("refused"));
    }
    assert_eq!(log_length(&store).await, before);
    submit(2, last + 1).await.expect("both as they were read");
    stop(store, directory).await;
}

/// A script that creates accounts is done with several within a second, and
/// an address can pass from one to the other.
#[tokio::test]
async fn no_two_accounts_share_a_uid_validity() {
    const ACCOUNTS: usize = 5;
    let site = Site::new("account-validities");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let mut given = Vec::new();
    for index in 0..ACCOUNTS {
        // The clock goes back for the last one.
        let at = if index + 1 < ACCOUNTS {
            AT
        } else {
            AT - 60_000
        };
        let text = address(&format!("user{index}@example.org"));
        let account = directory
            .create_account(&store, peer(), at, text, |_, _| Ok(()))
            .await;
        let id = account.expect("created").id;
        given.extend(validities(&mailboxes(&store, id).await));
    }
    let first = u32::try_from(AT / 1000).expect("in range");
    let expected: Vec<u32> = (first..).take(given.len()).collect();
    assert_eq!(given, expected);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    let id = created(&directory, &store, "last@example.org").await;
    let after_all = validities(&mailboxes(&store, id).await);
    assert!(after_all[0] > expected[expected.len() - 1]);

    // The last ones there are, then too few for an account, then none.
    let of_an_account = u32::try_from(MailboxRole::ALL.len()).expect("small");
    let given_up_to = async |last: u32| {
        let sql = format!("UPDATE account_uid_validity SET last = {last}");
        store.tamper(GLOBAL, sql).await.expect("written");
    };
    given_up_to(u32::MAX - of_an_account).await;
    created(&directory, &store, "full@example.org").await;
    let before = log_length(&store).await;
    for last in [u32::MAX - of_an_account + 1, u32::MAX] {
        given_up_to(last).await;
        let none = create(&directory, &store, "none@example.org").await;
        assert!(matches!(none, Err(ChangeError::NoUidValidity)), "{none:?}");
    }
    assert_eq!(log_length(&store).await, before);
    stop(store, directory).await;
}

#[tokio::test]
async fn an_address_no_account_can_have_is_refused_with_its_rule() {
    let site = Site::new("account-elsewhere");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let before = log_length(&store).await;
    let mut cases = vec![("user01@example.net".to_owned(), "is not a Hosted domain")];
    for reserved in RESERVED_LOCAL_PARTS {
        cases.push((format!("{reserved}@example.org"), "is reserved"));
        cases.push((
            format!("{}@example.org", reserved.to_uppercase()),
            "is reserved",
        ));
    }
    for (text, rule) in cases {
        let refused = refused(create(&directory, &store, &text).await).to_string();
        assert!(refused.contains(rule), "{text}: {refused}");
    }
    assert_eq!(log_length(&store).await, before);
    assert_eq!(account_directories(&site), 0);
    stop(store, directory).await;
}

/// Each order, forced: the writer holds the first submission while the
/// second is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_a_domain_removal_and_an_account_creation_wins() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("account-against-removal");
    let (store, one) = with_domains(&site, &["example.org"]).await;
    let two = load(&store).await.expect("loaded");
    for removal_first in [true, false] {
        store.arm_pause(POINT).expect("armed");
        let mut removal = std::pin::pin!(remove(&one, &store, "example.org"));
        let mut creation = std::pin::pin!(create(&two, &store, "user01@example.org"));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let moment = tokio::time::sleep(Duration::from_millis(1));
            tokio::select! {
                outcome = &mut removal, if removal_first => panic!("early: {outcome:?}"),
                outcome = &mut creation, if !removal_first => panic!("early: {outcome:?}"),
                () = moment => {}
            }
        }
        let moment = tokio::time::sleep(Duration::from_millis(20));
        tokio::select! {
            outcome = &mut removal => panic!("answered before a commit: {outcome:?}"),
            outcome = &mut creation => panic!("answered before a commit: {outcome:?}"),
            () = moment => {}
        }
        store.release_pause(POINT).expect("released");
        let (removed, created) = tokio::join!(removal, creation);
        if removal_first {
            removed.expect("nothing used it yet");
            assert!(matches!(refused(created), Refusal::NotHosted { .. }));
            assert_eq!(account_directories(&site), 0);
            add(&one, &store, "example.org").await.expect("added");
        } else {
            created.expect("the domain was there");
            let used = refusal(removed).to_string();
            assert!(used.contains("the account user01@example.org"), "{used}");
        }
    }
    two.finish().await;
    stop(store, one).await;
}

/// Puts a file where the store of the account that is created next goes, so
/// that it cannot be created.
fn block_store(site: &Site, account: AccountId) -> std::path::PathBuf {
    let place = accounts_directory(site).join(account.to_string());
    std::fs::create_dir_all(accounts_directory(site)).expect("created");
    std::fs::write(&place, "in the way").expect("written");
    place
}

fn unblock(place: &Path) {
    std::fs::remove_file(place).expect("removed");
}

pub(super) fn account_number(number: u64) -> AccountId {
    AccountId::from_allocated(std::num::NonZeroU64::new(number).expect("not zero"))
}

/// The moment of the command, later than the clock of the store: what the
/// follow-up writes comes from the first, whenever it runs.
const LATER: i64 = AT + 5_000;

async fn create_blocked(
    site: &Site,
    directory: &Directory,
    store: &Arc<Store>,
) -> (AccountId, std::path::PathBuf) {
    let id = account_number(1);
    let place = block_store(site, id);
    let account = directory
        .create_account(
            store,
            peer(),
            LATER,
            address("user01@example.org"),
            |_, _| Ok(()),
        )
        .await
        .expect("the account exists");
    assert_eq!(
        account,
        NewAccount {
            id,
            store_ready: false
        }
    );
    assert_eq!(store.open_intents().await.expect("read"), 1);
    assert_eq!(account_of(directory, "user01@example.org"), id);
    (id, place)
}

fn validities(mailboxes: &[(String, String, u32)]) -> Vec<u32> {
    mailboxes.iter().map(|mailbox| mailbox.2).collect()
}

fn assert_validities_of(at: i64, mailboxes: &[(String, String, u32)]) {
    let first = u32::try_from(at / 1000).expect("in range");
    let expected: Vec<u32> = (first..).take(MailboxRole::ALL.len()).collect();
    assert_eq!(validities(mailboxes), expected);
}

async fn without_store(directory: &Directory, store: &Store) -> Vec<AccountId> {
    let without = directory.accounts_without_store(store).await;
    without.expect("read").into_iter().collect()
}

#[tokio::test]
async fn a_store_that_cannot_be_created_is_created_by_the_maintenance() {
    let site = Site::new("account-blocked");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let log = Log::default();
    let logging = log.start();
    let (id, place) = create_blocked(&site, &directory, &store).await;
    drop(logging);
    let logged = String::from_utf8(log.0.lock().expect("sound").clone()).expect("text");
    assert_eq!(logged.lines().count(), 1, "{logged}");
    for part in ["ERROR", "is not created yet", &id.to_string()] {
        assert!(logged.contains(part), "{part}: {logged}");
    }
    assert!(!logged.contains("user01"), "{logged}");
    assert_eq!(without_store(&directory, &store).await, [id]);
    // Its Mailboxes keep the UIDVALIDITY it was given before this one.
    let next = created(&directory, &store, "user02@example.org").await;
    let next = validities(&mailboxes(&store, next).await);
    assert_eq!(without_store(&directory, &store).await, [id]);

    let alerts = RecordingAlerts::default();
    let report = store.maintain(&alerts).await.expect("maintained");
    assert_eq!(report.intents.failed.len(), 1, "still in the way");
    unblock(&place);
    let report = store.maintain(&alerts).await.expect("maintained");
    assert_eq!(report.intents.completed, 1);
    assert_eq!(store.open_intents().await.expect("read"), 0);
    assert_eq!(without_store(&directory, &store).await, []);
    assert_whole(&store, id).await;
    let made = mailboxes(&store, id).await;
    assert_validities_of(LATER, &made);
    assert!(validities(&made).iter().all(|given| *given < next[0]));
    stop(store, directory).await;
}

/// The flow does not expire: its follow-up can run at any age, also once the
/// record that it was applied is gone.
#[tokio::test]
async fn a_store_is_created_however_long_it_took() {
    let site = Site::new("account-late");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    let directory = load(&store).await.expect("loaded");
    add(&directory, &store, "example.org").await.expect("added");
    let (id, place) = create_blocked(&site, &directory, &store).await;
    let alerts = RecordingAlerts::default();
    let pass = async |time: Duration| {
        clock.elapse(time);
        store.maintain(&alerts).await.expect("maintained").intents
    };
    assert_eq!(pass(INTENT_RUN_WINDOW).await.failed.len(), 1);
    assert_eq!(pass(INTENT_APPLIED_RETENTION).await.failed.len(), 1);
    unblock(&place);

    // It is created, and not recorded as such.
    refuse_completions(&store).await;
    assert_eq!(pass(Duration::ZERO).await.failed.len(), 1);
    assert_whole(&store, id).await;
    let made = mailboxes(&store, id).await;
    let applied = async || -> i64 {
        store
            .read(DatabaseName::Account(id), |connection| {
                connection.query_row("SELECT count(*) FROM store_applied_intents", [], |row| {
                    row.get(0)
                })
            })
            .await
            .expect("read")
    };
    assert_eq!(applied().await, 1);
    pass(INTENT_APPLIED_RETENTION).await;
    clock.elapse(Duration::from_secs(1));
    store
        .prune_intents(DatabaseName::Account(id))
        .await
        .expect("pruned");
    assert_eq!(applied().await, 0);
    accept_completions(&store).await;
    assert_eq!(pass(Duration::ZERO).await.completed, 1);
    assert_eq!(mailboxes(&store, id).await, made);
    stop(store, directory).await;
}

/// Makes the store fail to record that a flow is complete.
async fn refuse_completions(store: &Store) {
    let trigger = "CREATE TRIGGER refused BEFORE UPDATE OF completed_at ON store_intents
                   BEGIN SELECT RAISE(ABORT, 'refused'); END";
    store.tamper(GLOBAL, trigger).await.expect("made");
}

async fn accept_completions(store: &Store) {
    let dropped = store.tamper(GLOBAL, "DROP TRIGGER refused").await;
    dropped.expect("dropped");
}

#[tokio::test]
async fn a_store_whose_creation_is_not_recorded_is_there() {
    let site = Site::new("account-unrecorded");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    refuse_completions(&store).await;
    let log = Log::default();
    let logging = log.start();
    let id = created(&directory, &store, "user01@example.org").await;
    drop(logging);
    let logged = String::from_utf8(log.0.lock().expect("sound").clone()).expect("text");
    assert_eq!(logged.lines().count(), 1, "{logged}");
    assert!(logged.contains("not recorded as such yet"), "{logged}");
    assert_whole(&store, id).await;
    assert_eq!(store.open_intents().await.expect("read"), 1);
    assert_eq!(without_store(&directory, &store).await, []);
    accept_completions(&store).await;
    let report = store.maintain(&RecordingAlerts::default()).await;
    assert_eq!(report.expect("maintained").intents.completed, 1);
    stop(store, directory).await;
}

/// The store of one account can take its time: the directory is not held
/// for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_being_created_holds_nothing_else_back() {
    const POINT: PausePoint = PausePoint::AccountWriterCommit;
    let site = Site::new("account-slow-store");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    store.arm_pause(POINT).expect("armed");
    let mut creation = Box::pin(create(&directory, &store, "user01@example.org"));
    while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
        let early = tokio::time::timeout(Duration::from_millis(1), creation.as_mut()).await;
        assert!(early.is_err(), "answered before its store is there");
    }
    let id = account_of(&directory, "user01@example.org");
    let suspend = change(
        &directory,
        &store,
        "user01@example.org",
        AccountChange::Suspend,
    );
    let made = tokio::time::timeout(Duration::from_secs(30), suspend).await;
    let made = made.expect("it does not wait for the store");
    assert_eq!(made.expect("suspended"), Changed::Made);
    assert_eq!(without_store(&directory, &store).await, [id]);
    store.release_pause(POINT).expect("released");
    let account = creation.await.expect("created");
    assert_eq!(
        account,
        NewAccount {
            id,
            store_ready: true
        }
    );
    assert_whole(&store, id).await;
    stop(store, directory).await;
}

#[tokio::test]
async fn an_account_the_audit_log_refuses_is_not_created_at_all() {
    let site = Site::new("account-unaudited");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    store
        .tamper(GLOBAL, "DELETE FROM audit_end")
        .await
        .expect("written");
    let before = log_length(&store).await;
    let snapshot = directory.snapshot();
    let refused = create(&directory, &store, "user01@example.org").await;
    let Err(ChangeError::Store(error)) = refused else {
        panic!("{refused:?}")
    };
    assert!(tabellarius_audit::refuses_for_its_end(&error), "{error:?}");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(store.open_intents().await.expect("read"), 0);
    assert_eq!(account_directories(&site), 0);
    assert!(Arc::ptr_eq(&snapshot, &directory.snapshot()));
    stop(store, directory).await;
}

/// The domains the rows of [`Users`] name.
async fn used(store: &Store) -> Vec<String> {
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT domain FROM test_users ORDER BY rowid")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read")
}

#[tokio::test]
async fn what_is_joined_to_an_account_is_stored_with_it() {
    let site = Site::new("account-joined");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let (told, id) = std::sync::mpsc::channel();
    let account = directory
        .create_account(
            &store,
            peer(),
            AT,
            address("user01@example.org"),
            move |account, batch| {
                batch.push::<Users>("example.org".to_owned());
                Ok(told.send(account)?)
            },
        )
        .await
        .expect("created");
    assert_eq!(id.try_recv(), Ok(account.id));
    assert_eq!(used(&store).await, ["example.org"]);
    assert_whole(&store, account.id).await;
    stop(store, directory).await;
}

/// What joins an account fails before the batch, is refused by the writer, or
/// panics: there is no account, and the next one is created as if nobody had
/// asked.
#[tokio::test]
async fn an_account_whose_joined_part_fails_is_not_created_at_all() {
    type Join = fn(AccountId, &mut Batch) -> Result<(), JoinError>;
    type Expected = fn(&ChangeError) -> bool;
    let cases: [(Join, Expected); 3] = [
        (
            |_, batch| {
                batch.push::<Users>("example.org".to_owned());
                Err("it has none".into())
            },
            |error| matches!(error, ChangeError::Joined(why) if why.to_string() == "it has none"),
        ),
        (
            |_, batch| {
                batch.push::<Users>("example.net".to_owned());
                Ok(())
            },
            |error| {
                matches!(
                    error,
                    ChangeError::Store(StoreError::OpFailed {
                        source: OpFailure::Prepare(source),
                        ..
                    }) if matches!(source.downcast_ref(), Some(UsersError::NoDomain))
                )
            },
        ),
        (
            |_, _| panic!("a join that panics"),
            |error| matches!(error, ChangeError::Died),
        ),
    ];
    let site = Site::new("account-not-joined");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let before = log_length(&store).await;
    let snapshot = directory.snapshot();
    for (join, expected) in cases {
        let asked = address("user01@example.org");
        let failed = directory
            .create_account(&store, peer(), AT, asked, join)
            .await
            .expect_err("not created");
        assert!(expected(&failed), "{failed:?}");
        assert_eq!(log_length(&store).await, before);
        assert_eq!(store.open_intents().await.expect("read"), 0);
        assert_eq!(account_directories(&site), 0);
        assert!(Arc::ptr_eq(&snapshot, &directory.snapshot()));
    }
    assert_eq!(used(&store).await, [""; 0]);
    let next = create(&directory, &store, "user01@example.org");
    let next = tokio::time::timeout(Duration::from_secs(30), next).await;
    let next = next.expect("nobody holds the turn").expect("created");
    assert_eq!(next.id, account_number(1));
    stop(store, directory).await;
}

/// The same as a server killed after the batch: only the batch is there.
#[tokio::test]
async fn a_store_that_was_not_created_is_created_by_the_next_start() {
    let site = Site::new("account-sweep");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let (id, place) = create_blocked(&site, &directory, &store).await;
    let before = all(&directory);
    stop(store, directory).await;
    unblock(&place);
    let (store, directory) = site.start().await;
    assert_eq!(store.intent_sweep().completed, 1);
    assert_whole(&store, id).await;
    let first = mailboxes(&store, id).await;
    assert_validities_of(LATER, &first);
    assert_eq!(all(&directory), before);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(mailboxes(&store, id).await, first);
    assert_eq!(account_directories(&site), 1);
    stop(store, directory).await;
}

/// The caller goes away while the writer holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_creation_whose_caller_left_goes_to_its_end() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("account-caller-left");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    store.arm_pause(POINT).expect("armed");
    {
        let mut creation = std::pin::pin!(create(&directory, &store, "user01@example.org"));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let early = tokio::time::timeout(Duration::from_millis(1), creation.as_mut()).await;
            assert!(early.is_err(), "answered before the commit");
        }
    }
    store.release_pause(POINT).expect("released");
    directory.finish().await;
    let id = account_of(&directory, "user01@example.org");
    assert_whole(&store, id).await;
    stop(store, directory).await;
}

/// Every change of state from every state.
#[tokio::test]
async fn a_state_takes_the_changes_that_make_sense_in_it() {
    use AccountChange::{Delete, Resume, Suspend, Undelete};
    use AccountState::{Active, Closed, Suspended};
    let site = Site::new("account-states");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let text = "user01@example.org";
    let id = created(&directory, &store, text).await;
    let before = mailboxes(&store, id).await;
    // The state before it was closed comes back, so the order matters.
    for (asked, leads_to) in [
        (Resume, Err("active, so it cannot be resumed")),
        (Undelete, Err("active, so it cannot be undeleted")),
        (Suspend, Ok(Suspended)),
        (Suspend, Err("suspended, so it cannot be suspended")),
        (Undelete, Err("suspended, so it cannot be undeleted")),
        (Delete, Ok(Closed)),
        (Delete, Err("closed, so it cannot be deleted")),
        (Suspend, Err("closed, so it cannot be suspended")),
        (Resume, Err("closed, so it cannot be resumed")),
        (Undelete, Ok(Suspended)),
        (Resume, Ok(Active)),
        (Delete, Ok(Closed)),
        (Undelete, Ok(Active)),
        (Suspend, Ok(Suspended)),
    ] {
        let shown = format!("{asked:?}");
        let held = resolved(&directory, text);
        let length = log_length(&store).await;
        let outcome = change(&directory, &store, text, asked).await;
        match leads_to {
            Ok(state) => {
                assert_eq!(outcome.expect("made"), Changed::Made, "{shown}");
                assert_eq!(
                    resolved(&directory, text),
                    account_found(id, state),
                    "{shown}"
                );
                let snapshot = directory.snapshot();
                let closed_at = snapshot.account(id).expect("there").closed_at_unix_ms;
                assert_eq!(closed_at, (state == Closed).then_some(AT));
            }
            Err(named) => {
                let refused = refused(outcome).to_string();
                assert_eq!(refused, format!("{text} is {named}"));
                assert_eq!(resolved(&directory, text), held);
                assert_eq!(log_length(&store).await, length);
            }
        }
    }
    assert_eq!(mailboxes(&store, id).await, before);
    let entries: Vec<String> = actions(&store, 3)
        .await
        .into_iter()
        .map(|entry| entry.0)
        .collect();
    assert_eq!(
        entries,
        [
            "account.suspend",
            "account.delete",
            "account.undelete",
            "account.resume",
            "account.delete",
            "account.undelete",
            "account.suspend"
        ]
    );
    let nobody = refused(change(&directory, &store, "user02@example.org", Suspend).await);
    assert_eq!(
        nobody.to_string(),
        "no account has the address user02@example.org"
    );
    let before = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), before);
    stop(store, directory).await;
}

/// Whoever is told finds the new state in the directory.
#[tokio::test]
async fn an_account_that_stops_being_active_is_told_once() {
    use AccountChange::{Delete, Resume, SetQuota, Suspend, Undelete};
    let site = Site::new("account-told");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let directory = Arc::new(directory);
    let one = "user01@example.org";
    let account = created(&directory, &store, one).await;
    let told = Arc::new(Mutex::new(Vec::new()));
    directory.on_stop({
        let (directory, told) = (Arc::downgrade(&directory), Arc::clone(&told));
        move |id| {
            let directory = directory.upgrade().expect("in use");
            let state = directory.snapshot().account(id).expect("there").state();
            told.lock().expect("sound").push((id, state));
        }
    });
    for (made, state) in [
        (SetQuota(Some(42)), None),
        (Suspend, Some(AccountState::Suspended)),
        // Nobody was signed in to it any more.
        (Delete, None),
        (Undelete, None),
        (Resume, None),
        (Delete, Some(AccountState::Closed)),
    ] {
        change(&directory, &store, one, made.clone())
            .await
            .expect("changed");
        let told = std::mem::take(&mut *told.lock().expect("sound"));
        let expected: Vec<_> = state.map(|state| (account, state)).into_iter().collect();
        assert_eq!(told, expected, "{made:?}");
    }
}

/// The commit fails at its last sync, so the next start may find it. Nobody
/// goes on until then in an account that may be stopped, and nothing else is
/// taken for done.
#[tokio::test]
async fn an_account_that_may_be_stopped_is_until_the_next_start() {
    use AccountChange::{Delete, SetQuota, Suspend};
    for (index, (asked, state)) in [
        (Suspend, Some(AccountState::Suspended)),
        (Delete, Some(AccountState::Closed)),
        (SetQuota(Some(42)), None),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("account-unknown-{index}"));
        let (store, directory) = with_domains(&site, &["example.org"]).await;
        let one = "user01@example.org";
        let account = created(&directory, &store, one).await;
        let before = directory.snapshot();
        let told = Arc::new(Mutex::new(Vec::new()));
        directory.on_stop({
            let told = Arc::clone(&told);
            move |id| told.lock().expect("sound").push(id)
        });
        store.fail_wal_sync(GLOBAL, WalSync::File).expect("open");
        let error = change(&directory, &store, one, asked.clone())
            .await
            .expect_err("the sync failed");
        assert!(
            matches!(&error, ChangeError::Unknown(error)
                if matches!(**error, StoreError::CommitUnknown { .. })),
            "{asked:?}: {error:?}"
        );
        let told = std::mem::take(&mut *told.lock().expect("sound"));
        let after = directory.snapshot();
        if let Some(state) = state {
            assert_eq!(told, [account], "{asked:?}");
            assert_eq!(after.account(account).expect("there").state(), state);
        } else {
            assert_eq!(told, [], "{asked:?}");
            assert!(Arc::ptr_eq(&before, &after), "{asked:?}");
        }
    }
}

#[tokio::test]
async fn a_closed_account_keeps_its_address_and_takes_no_attribute() {
    let site = Site::new("account-closed");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let text = "user01@example.org";
    created(&directory, &store, text).await;
    let sales = || address("sales@example.org");
    change(
        &directory,
        &store,
        text,
        AccountChange::GrantSendAs(sales()),
    )
    .await
    .expect("granted");
    change(&directory, &store, text, AccountChange::Delete)
        .await
        .expect("closed");
    let taken = refused(create(&directory, &store, text).await).to_string();
    assert!(taken.ends_with("already, which is closed"), "{taken}");
    let before = log_length(&store).await;
    for asked in [
        AccountChange::Rename(address(text)),
        AccountChange::Rename(address("user02@example.org")),
        AccountChange::SetQuota(None),
        AccountChange::SetQuota(Some(1)),
        AccountChange::GrantSendAs(address("info@example.org")),
    ] {
        let shown = format!("{asked:?}");
        let refused = refused(change(&directory, &store, text, asked).await);
        assert!(
            matches!(
                refused,
                Refusal::NotInState {
                    state: AccountState::Closed,
                    ..
                }
            ),
            "{shown}: {refused}"
        );
    }
    assert_eq!(log_length(&store).await, before);
    change(
        &directory,
        &store,
        text,
        AccountChange::RevokeSendAs(sales()),
    )
    .await
    .expect("it no longer holds the domain back");
    stop(store, directory).await;
}

#[tokio::test]
async fn a_renamed_account_is_the_same_account() {
    let site = Site::new("account-rename");
    let (store, directory) = with_domains(&site, &["example.org", "example.net"]).await;
    let id = created(&directory, &store, "user01@example.org").await;
    created(&directory, &store, "user02@example.org").await;
    created(&directory, &store, "user03@example.net").await;
    change(
        &directory,
        &store,
        "user03@example.net",
        AccountChange::Delete,
    )
    .await
    .expect("closed");
    for asked in [
        AccountChange::SetQuota(Some(1 << 30)),
        AccountChange::GrantSendAs(address("sales@example.net")),
    ] {
        change(&directory, &store, "user01@example.org", asked)
            .await
            .expect("changed");
    }
    let kept = mailboxes(&store, id).await;
    let before = log_length(&store).await;
    let rename = |to: &str| AccountChange::Rename(address(to));
    for (to, named) in [
        ("user02@example.org", "an account already, which is active"),
        ("user03@example.net", "an account already, which is closed"),
        ("user01@example.com", "is not a Hosted domain"),
        ("Postmaster@example.net", "is reserved"),
    ] {
        let refused = refused(change(&directory, &store, "user01@example.org", rename(to)).await);
        let refused = refused.to_string();
        assert!(refused.contains(named), "{to}: {refused}");
    }
    let same = change(
        &directory,
        &store,
        "user01@example.org",
        rename("USER01@example.org"),
    )
    .await;
    assert_eq!(same.expect("answered"), Changed::AsItWas);
    assert_eq!(log_length(&store).await, before);

    let account = directory.snapshot().account(id).expect("there").clone();
    let skipped = entries(&store).await.len();
    let renamed = change(
        &directory,
        &store,
        "user01@example.org",
        rename("moved@example.net"),
    )
    .await;
    assert_eq!(renamed.expect("renamed"), Changed::Made);
    assert_eq!(
        directory.snapshot().account(id),
        Some(&Account {
            address: address("moved@example.net"),
            ..account
        })
    );
    assert_eq!(mailboxes(&store, id).await, kept);
    assert_eq!(
        resolved(&directory, "user01@example.org"),
        Resolution::Unknown
    );
    assert_eq!(account_of(&directory, "moved@example.net"), id);
    assert_eq!(
        postmaster_of(&directory, "example.org"),
        Some(id),
        "it still serves the domain it left"
    );
    assert_eq!(
        postmaster_of(&directory, "example.net"),
        Some(id),
        "the one it had is closed"
    );
    let entries = actions(&store, skipped).await;
    let (action, old, new) = &entries[0];
    assert_eq!(action, "account.rename");
    assert_eq!(
        named(&store, old).await,
        (id, "user01@example.org".to_owned())
    );
    assert_eq!(
        named(&store, new).await,
        (id, "moved@example.net".to_owned())
    );
    assert_eq!(entries[1].0, "domain.postmaster.set");
    let other = created(&directory, &store, "user01@example.org").await;
    assert_ne!(other, id, "the address is free, the id is not");
    let before = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), before);
    stop(store, directory).await;
}

#[tokio::test]
async fn a_quota_is_a_number_of_bytes_or_none() {
    let site = Site::new("account-quota");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let text = "user01@example.org";
    let id = created(&directory, &store, text).await;
    let skipped = entries(&store).await.len();
    let largest = Some(ACCOUNT_QUOTA_MAX_BYTES);
    for (quota, changed) in [
        (None, Changed::AsItWas),
        (Some(1 << 30), Changed::Made),
        (Some(1 << 30), Changed::AsItWas),
        (largest, Changed::Made),
        (Some(0), Changed::Made),
        (None, Changed::Made),
    ] {
        let outcome = change(&directory, &store, text, AccountChange::SetQuota(quota)).await;
        assert_eq!(outcome.expect("answered"), changed, "{quota:?}");
        let snapshot = directory.snapshot();
        assert_eq!(snapshot.account(id).expect("there").quota_bytes, quota);
    }
    for above in [ACCOUNT_QUOTA_MAX_BYTES + 1, u64::MAX] {
        let quota = AccountChange::SetQuota(Some(above));
        let refused = refused(change(&directory, &store, text, quota).await);
        assert_eq!(refused, Refusal::QuotaTooLarge);
        assert!(
            refused
                .to_string()
                .contains(&ACCOUNT_QUOTA_MAX_BYTES.to_string())
        );
    }
    let shown = |bytes: u64| Some(bytes.to_string());
    let none = || Some("none".to_owned());
    let set = |old, new| ("account.quota.set".to_owned(), old, new);
    assert_eq!(
        actions(&store, skipped).await,
        [
            set(none(), shown(1 << 30)),
            set(shown(1 << 30), shown(ACCOUNT_QUOTA_MAX_BYTES)),
            set(shown(ACCOUNT_QUOTA_MAX_BYTES), shown(0)),
            set(shown(0), none()),
        ]
    );
    stop(store, directory).await;
}

#[tokio::test]
async fn an_account_sends_as_addresses_of_hosted_domains_only() {
    let site = Site::new("account-send-as");
    let (store, directory) = with_domains(&site, &["example.org", "example.net"]).await;
    let text = "user01@example.org";
    let id = created(&directory, &store, text).await;
    let skipped = entries(&store).await.len();
    let grant = |to: &str| AccountChange::GrantSendAs(address(to));
    let revoke = |to: &str| AccountChange::RevokeSendAs(address(to));
    change(&directory, &store, text, grant("Sales@example.net"))
        .await
        .expect("granted");
    let granted = |directory: &Directory| {
        let snapshot = directory.snapshot();
        let send_as = &snapshot.account(id).expect("there").send_as;
        send_as.iter().map(Address::to_string).collect::<Vec<_>>()
    };
    assert_eq!(granted(&directory), ["sales@example.net"]);
    let before = log_length(&store).await;
    for (asked, named) in [
        (
            grant("sales@example.net"),
            "may send as sales@example.net already",
        ),
        (grant("sales@example.com"), "is not a Hosted domain"),
        (revoke("sales@example.com"), "is not a Hosted domain"),
        (
            grant("USER01@example.org"),
            "the address of the account itself",
        ),
        (
            revoke("sales@example.org"),
            "no Send-as grant for sales@example.org",
        ),
    ] {
        let refused = refused(change(&directory, &store, text, asked).await).to_string();
        assert!(refused.contains(named), "{named}: {refused}");
    }
    assert_eq!(log_length(&store).await, before);
    assert_eq!(granted(&directory), ["sales@example.net"]);
    let held = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), held);
    change(&directory, &store, text, revoke("sales@example.net"))
        .await
        .expect("revoked");
    assert_eq!(granted(&directory), [""; 0]);
    let entries = actions(&store, skipped).await;
    let send_as = entries[0].2.clone();
    assert_eq!(
        named(&store, &send_as).await,
        (id, "sales@example.net".to_owned())
    );
    assert_eq!(
        entries,
        [
            ("account.send_as.grant".to_owned(), None, send_as.clone()),
            ("account.send_as.revoke".to_owned(), send_as, None),
        ]
    );

    for index in 0..SEND_AS_GRANTS_MAX {
        change(
            &directory,
            &store,
            text,
            grant(&format!("a{index}@example.net")),
        )
        .await
        .expect("within the limit");
    }
    let refused = refused(change(&directory, &store, text, grant("one@example.net")).await);
    assert!(matches!(refused, Refusal::TooManyGrants { .. }));
    assert!(
        refused
            .to_string()
            .contains(&SEND_AS_GRANTS_MAX.to_string())
    );
    stop(store, directory).await;
}

/// A grant is about whoever has the address when it is made: nobody gets an
/// address that others already send as.
#[tokio::test]
async fn an_address_that_is_granted_is_nobodys_to_get() {
    let site = Site::new("account-granted");
    let (store, directory) = with_domains(&site, &["example.org", "example.net"]).await;
    let (one, two) = ("user01@example.org", "user02@example.org");
    created(&directory, &store, one).await;
    created(&directory, &store, two).await;
    let sales = "sales@example.net";
    let grant = || AccountChange::GrantSendAs(address(sales));
    let revoke = || AccountChange::RevokeSendAs(address(sales));
    let rename = || AccountChange::Rename(address(sales));
    for text in [two, one] {
        change(&directory, &store, text, grant())
            .await
            .expect("granted");
    }
    let before = log_length(&store).await;
    let told = format!(
        "{sales} is an address to send as, granted to {one}, {two}: revoke that first with \
         `tabellarius admin account revoke-send-as`"
    );
    assert_eq!(
        refused(create(&directory, &store, sales).await).to_string(),
        told
    );
    assert_eq!(
        refused(change(&directory, &store, one, rename()).await).to_string(),
        told
    );
    assert_eq!(log_length(&store).await, before);
    change(&directory, &store, two, revoke())
        .await
        .expect("revoked");
    let own = refused(change(&directory, &store, one, rename()).await).to_string();
    assert!(own.contains(&format!("granted to {one}: ")), "{own}");
    change(&directory, &store, one, revoke())
        .await
        .expect("revoked");
    change(&directory, &store, one, rename())
        .await
        .expect("renamed");

    // The holder of an address can let another send as it.
    change(&directory, &store, two, grant())
        .await
        .expect("granted");
    let away = AccountChange::Rename(address(one));
    change(&directory, &store, sales, away)
        .await
        .expect("renamed");
    let taken = refused(create(&directory, &store, sales).await);
    assert!(matches!(taken, Refusal::AddressGranted { .. }), "{taken}");
    stop(store, directory).await;
}

/// What each change of an account is about, by the pseudonym its creation
/// gave it, while another account is there.
#[tokio::test]
async fn every_entry_about_an_account_names_that_account() {
    let site = Site::new("account-targets");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    let (one, two) = ("user01@example.org", "user02@example.org");
    created(&directory, &store, one).await;
    created(&directory, &store, two).await;
    let send_as = || address("sales@example.org");
    let all = [
        AccountChange::Suspend,
        AccountChange::Resume,
        AccountChange::Delete,
        AccountChange::Undelete,
        AccountChange::SetQuota(Some(1)),
        AccountChange::GrantSendAs(send_as()),
        AccountChange::RevokeSendAs(send_as()),
        AccountChange::Rename(address("moved@example.org")),
    ];
    let made = all.len();
    for asked in all {
        let shown = format!("{asked:?}");
        let made = change(&directory, &store, two, asked).await;
        assert_eq!(made.expect(&shown), Changed::Made, "{shown}");
    }
    let entries = entries(&store).await;
    let of_accounts: Vec<_> = entries
        .iter()
        .filter(|entry| entry[1].as_deref() == Some("account"))
        .collect();
    let (first, rest) = of_accounts.split_first().expect("entries");
    let (second, changes) = rest.split_first().expect("entries");
    assert_eq!(first[0], second[0], "two creations");
    assert_ne!(first[2], second[2]);
    assert_eq!(changes.len(), made);
    let kinds: std::collections::BTreeSet<_> = changes.iter().map(|entry| &entry[0]).collect();
    assert_eq!(kinds.len(), changes.len());
    for entry in changes {
        assert_eq!(entry[2], second[2], "{entry:?}");
    }
    stop(store, directory).await;
}

#[tokio::test]
async fn a_domain_with_accounts_or_grants_stays() {
    let site = Site::new("account-uses");
    let domains = ["example.org", "example.net", "sub.example.org"];
    let (store, directory) = with_domains(&site, &domains).await;
    created(&directory, &store, "user01@example.org").await;
    created(&directory, &store, "user02@example.org").await;
    change(
        &directory,
        &store,
        "user02@example.org",
        AccountChange::Delete,
    )
    .await
    .expect("closed");
    let grant = AccountChange::GrantSendAs(address("sales@example.net"));
    change(&directory, &store, "user01@example.org", grant)
        .await
        .expect("granted");
    serve(&directory, &store, "sub.example.org", "user01@example.org")
        .await
        .expect("chosen");
    let before = log_length(&store).await;
    for (domain, uses) in [
        (
            "example.org",
            "the account user01@example.org, the closed account user02@example.org",
        ),
        (
            "example.net",
            "the Send-as grant of user01@example.org for sales@example.net",
        ),
    ] {
        assert_eq!(
            refusal(remove(&directory, &store, domain).await).to_string(),
            format!("{domain} is still used by {uses}")
        );
    }
    assert_eq!(log_length(&store).await, before);
    let revoke = AccountChange::RevokeSendAs(address("sales@example.net"));
    change(&directory, &store, "user01@example.org", revoke)
        .await
        .expect("revoked");
    remove(&directory, &store, "example.net")
        .await
        .expect("nothing uses it");

    // The choice of the postmaster account goes with the domain.
    remove(&directory, &store, "sub.example.org")
        .await
        .expect("nothing uses it");
    add(&directory, &store, "sub.example.org")
        .await
        .expect("added");
    assert_eq!(postmaster_of(&directory, "sub.example.org"), None);
    let before = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), before);
    stop(store, directory).await;
}

#[tokio::test]
async fn the_uses_of_a_domain_are_counted_and_a_few_listed() {
    let site = Site::new("account-many-uses");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    created(&directory, &store, "a@example.org").await;
    store
        .tamper(
            GLOBAL,
            "WITH RECURSIVE more(n) AS (SELECT 10 UNION ALL SELECT n + 1 FROM more WHERE n < 509)
             INSERT INTO accounts (id, domain, local_part, suspended)
             SELECT n, 1, 'b' || n, 0 FROM more;
             INSERT INTO account_send_as (account, domain, local_part)
             SELECT 1, 1, local_part FROM accounts WHERE id > 1;
             INSERT INTO aliases (id, domain, local_part) VALUES (1, 1, 'team');
             INSERT INTO alias_targets (alias, account) VALUES (1, 1)",
        )
        .await
        .expect("written");
    let used = refusal(remove(&directory, &store, "example.org").await).to_string();
    let accounts = used.matches("the account ").count();
    let grants = used.matches("the Send-as grant ").count();
    let shown = |more, next| format!(" and {more} more, {next}");
    let after_accounts = shown(501 - accounts, "the Send-as grant ");
    assert!(used.contains(&after_accounts), "{after_accounts}: {used}");
    // However many the others are, the one Alias shows.
    let after_grants = shown(500 - grants, "the Alias team@example.org");
    assert!(used.ends_with(&after_grants), "{after_grants}: {used}");
    assert_eq!(accounts + grants + 1, DOMAIN_USES_LISTED_MAX);
    assert!(accounts.abs_diff(grants) <= 1, "{accounts} {grants}");
    stop(store, directory).await;
}

#[tokio::test]
async fn a_domain_is_served_by_the_account_chosen_for_it() {
    let site = Site::new("postmaster-chosen");
    let (store, directory) = with_domains(&site, &["example.org"]).await;
    assert_eq!(postmaster_of(&directory, "example.org"), None);
    let first = created(&directory, &store, "user01@example.org").await;
    let second = created(&directory, &store, "user02@example.org").await;
    assert_eq!(
        postmaster_of(&directory, "example.org"),
        Some(first),
        "the first one, not the last"
    );
    let skipped = entries(&store).await.len();
    let add_with = async |domain: &str, postmaster: &str| {
        directory
            .create_domain(&store, peer(), AT, name(domain), Some(address(postmaster)))
            .await
    };
    let before = log_length(&store).await;
    let nobody = refusal(add_with("example.net", "user01@example.net").await);
    assert!(matches!(nobody, Refusal::NoSuchAccount { .. }), "{nobody}");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(directory.snapshot().domains().len(), 1);
    add_with("example.net", "user02@example.org")
        .await
        .expect("added");
    assert_eq!(postmaster_of(&directory, "example.net"), Some(second));
    created(&directory, &store, "user03@example.net").await;
    assert_eq!(postmaster_of(&directory, "example.net"), Some(second));

    let serve = async |domain: &str, text: &str| serve(&directory, &store, domain, text).await;
    assert_eq!(
        serve("example.org", "user02@example.org")
            .await
            .expect("chosen"),
        Changed::Made
    );
    assert_eq!(
        serve("example.org", "user02@example.org")
            .await
            .expect("answered"),
        Changed::AsItWas
    );
    assert_eq!(postmaster_of(&directory, "example.org"), Some(second));
    for (domain, text, named) in [
        (
            "example.com",
            "user01@example.org",
            "is not a Hosted domain",
        ),
        ("example.org", "user09@example.org", "no account has"),
        ("example.org", "postmaster@example.org", "no account has"),
    ] {
        let refused = refused(serve(domain, text).await).to_string();
        assert!(refused.contains(named), "{text}: {refused}");
    }
    let entries = actions(&store, skipped).await;
    let made: Vec<&str> = entries.iter().map(|entry| entry.0.as_str()).collect();
    assert_eq!(
        made,
        [
            "domain.create",
            "domain.postmaster.set",
            "account.create",
            "domain.postmaster.set"
        ]
    );
    let (added, chosen) = (&entries[1], &entries[3]);
    assert_eq!(added.1, None);
    assert_eq!(added.2, chosen.2, "the same account under one pseudonym");
    assert!(chosen.1.is_some() && chosen.1 != chosen.2, "{chosen:?}");
    let before = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), before);
    stop(store, directory).await;
}

#[tokio::test]
async fn a_postmaster_account_is_closed_last() {
    use AccountChange::{Delete, Suspend, Undelete};
    let site = Site::new("postmaster-closed");
    let (store, directory) = with_domains(&site, &["example.org", "example.net"]).await;
    let (one, two) = ("user01@example.org", "user02@example.org");
    let first = created(&directory, &store, one).await;
    let second = created(&directory, &store, two).await;
    let close = async |text: &str| change(&directory, &store, text, Delete).await;
    let before = log_length(&store).await;
    let held = refused(close(one).await).to_string();
    for part in [
        one,
        "postmaster account of example.org, which",
        "name that one first",
    ] {
        assert!(held.contains(part), "{part}: {held}");
    }
    assert_eq!(log_length(&store).await, before);

    // A suspended account still receives mail.
    change(&directory, &store, one, Suspend)
        .await
        .expect("suspended");
    assert_eq!(postmaster_of(&directory, "example.org"), Some(first));

    // A domain it serves from outside can be served by anyone, and all it
    // could leave to another are named.
    serve(&directory, &store, "example.net", one)
        .await
        .expect("chosen");
    let held = refused(close(one).await).to_string();
    let both = "postmaster account of example.net, example.org, which";
    assert!(held.contains(both), "{held}");
    close(two).await.expect("it serves nothing");
    let outside = created(&directory, &store, "user03@example.net").await;
    let held = refused(close(one).await).to_string();
    assert!(
        held.contains("postmaster account of example.net, which"),
        "nobody else has an address in example.org: {held}"
    );
    serve(&directory, &store, "example.net", "user03@example.net")
        .await
        .expect("chosen");
    close(one).await.expect("the last one");
    assert_eq!(postmaster_of(&directory, "example.org"), None, "for now");
    assert_eq!(postmaster_of(&directory, "example.net"), Some(outside));
    let closed = refused(serve(&directory, &store, "example.org", one).await);
    assert!(matches!(closed, Refusal::NotInState { .. }), "{closed}");

    // Whichever comes back first serves again, and the other does not take
    // its place.
    change(&directory, &store, two, Undelete)
        .await
        .expect("undeleted");
    assert_eq!(postmaster_of(&directory, "example.org"), Some(second));
    change(&directory, &store, one, Undelete)
        .await
        .expect("undeleted");
    assert_eq!(postmaster_of(&directory, "example.org"), Some(second));

    // The one that was chosen serves again without another entry.
    close(one).await.expect("it serves nothing");
    close(two).await.expect("the last one");
    let skipped = entries(&store).await.len();
    change(&directory, &store, two, Undelete)
        .await
        .expect("undeleted");
    assert_eq!(postmaster_of(&directory, "example.org"), Some(second));
    assert_eq!(
        actions(&store, skipped).await,
        [("account.undelete".to_owned(), None, None)]
    );

    // So does the first account created once all are closed.
    close(two).await.expect("the last one");
    let new = created(&directory, &store, "user04@example.org").await;
    assert_eq!(postmaster_of(&directory, "example.org"), Some(new));
    stop(store, directory).await;
}

#[tokio::test]
async fn a_refused_account_row_stops_the_start_and_shows_no_address() {
    let quota = ACCOUNT_QUOTA_MAX_BYTES + 1;
    let account = |values: &str| format!("INSERT INTO accounts VALUES ({values})");
    let id = account_number(9).to_string();
    for (index, (sql, what, expected)) in [
        (
            account("9, 7, 'secret', 0, NULL, NULL"),
            format!("account {id}"),
            RowProblem::NoDomain,
        ),
        (
            account("9, 1, 'Secret', 0, NULL, NULL"),
            format!("account {id}"),
            RowProblem::LocalPartForm,
        ),
        (
            account("9, 1, 'secret+tag', 0, NULL, NULL"),
            format!("account {id}"),
            RowProblem::Address(InvalidAddress::Tag),
        ),
        (
            account("9, 1, CAST(x'736563726574ff' AS TEXT), 0, NULL, NULL"),
            format!("account {id}"),
            RowProblem::Address(InvalidAddress::LocalPartCharacter),
        ),
        (
            account(&format!(
                "9, 1, '{}', 0, NULL, NULL",
                RESERVED_LOCAL_PARTS[0]
            )),
            format!("account {id}"),
            RowProblem::Reserved,
        ),
        (
            account(&format!("9, 1, 'secret', 0, NULL, {quota}")),
            format!("account {id}"),
            RowProblem::Quota,
        ),
        (
            account("9, 1, 'secret', 0, NULL, -1"),
            format!("account {id}"),
            RowProblem::Quota,
        ),
        (
            account("-9, 1, 'secret', 0, NULL, NULL"),
            "account -9".to_owned(),
            RowProblem::Id,
        ),
        (
            "INSERT INTO account_send_as VALUES (9, 1, 'secret')".to_owned(),
            format!("Send-as grant of the account {id}"),
            RowProblem::NoAccount,
        ),
        (
            "INSERT INTO account_send_as VALUES (1, 7, 'secret')".to_owned(),
            format!("Send-as grant of the account {}", account_number(1)),
            RowProblem::NoDomain,
        ),
        (
            "UPDATE domain_postmasters SET account = 9".to_owned(),
            "the Hosted domain `example.org`".to_owned(),
            RowProblem::NoAccount,
        ),
        (
            "INSERT INTO domain_postmasters VALUES (7, 1)".to_owned(),
            "the Hosted domain `7`".to_owned(),
            RowProblem::NoDomain,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("refused-account-{index}"));
        let (store, directory) = with_domains(&site, &["example.org"]).await;
        created(&directory, &store, "user01@example.org").await;
        store.tamper(GLOBAL, sql).await.expect("written");
        let refused = load(&store).await.err().expect("refused");
        let (LoadError::Row { problem, .. } | LoadError::AccountRow { problem, .. }) = &refused
        else {
            panic!("{refused:?}")
        };
        assert_eq!(*problem, expected);
        let text = refused.to_string();
        assert!(text.contains(&what), "{what}: {text}");
        assert!(!text.to_lowercase().contains("secret"), "{text}");
        stop(store, directory).await;
    }
}
