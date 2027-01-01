//! The log over a real store: what it records, and what [`verify`] says of
//! a store somebody changed behind the server's back.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{KeyringFamily, LifecycleRegistry, Registry, SequenceFamily};
use tabellarius_types::actor::Principal;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::AUDIT_VERIFY_PAGE_ENTRIES;
use tabellarius_types::{Clock, ManualClock, SystemClock};

use super::*;
use crate::family::{ADDRESSES, ALIASES, END, ENTRIES, PSEUDONYMS};

const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

/// A store with the families the log needs, removed on drop.
struct Site {
    root: PathBuf,
    registry: Arc<Registry>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(name: &str) -> (Self, Store) {
        let root =
            std::env::temp_dir().join(format!("tabellarius-audit-{}-{name}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).expect("created");
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .build()
            .expect("registry");
        let site = Self {
            root,
            registry: Arc::new(registry),
        };
        let store = site.open().await;
        (site, store)
    }

    async fn open(&self) -> Store {
        Store::open(
            self.root.join("data"),
            test_master_keys(&self.root.join("credentials")).expect("KEK"),
            Arc::clone(&self.registry),
            Arc::new(ManualClock::new(AT)),
        )
        .await
        .expect("opened")
    }
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn change(new: &str) -> Action {
    Action::SettingChange {
        old: Some("old".to_owned()),
        new: Some(new.to_owned()),
        weakens_security: false,
    }
}

fn a_setting() -> Target {
    Target::Setting("test.setting".to_owned())
}

async fn record_as(store: &Store, principal: Principal, new: &str, target: Target) {
    let actor = Actor::new(principal)
        .with_reason("a test")
        .expect("short")
        .with_client("tests");
    record(store, actor, Origin::Administrator, AT, change(new), target)
        .await
        .expect("recorded");
}

async fn record_settings(store: &Store, count: usize) {
    for number in 0..count {
        let principal = Principal::LocalPeer { uid: 1000 };
        record_as(store, principal, &number.to_string(), a_setting()).await;
    }
}

async fn tamper(store: &Store, sql: &str) {
    store.tamper(GLOBAL, sql).await.expect("tampered");
}

async fn verified(store: &Store) -> Verification {
    verify(store).await.expect("read")
}

/// The column `column` of every entry, in order.
async fn column(store: &Store, column: &'static str) -> Vec<Option<String>> {
    store
        .read(GLOBAL, move |connection| {
            connection
                .prepare(&format!(
                    "SELECT CAST({column} AS TEXT) FROM {ENTRIES} ORDER BY position"
                ))?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read")
}

#[tokio::test]
async fn an_empty_log_is_intact() {
    let (_site, store) = Site::new("empty").await;
    assert!(end_verifies(&store).await.expect("read"));
    assert_eq!(verified(&store).await, Verification::Intact { entries: 0 });
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_entry_holds_what_its_batch_says() {
    let (_site, store) = Site::new("fields").await;
    let peer = Principal::LocalPeer { uid: 1000 };
    let mut batch = Batch::new(
        Actor::new(peer).with_reason("why").expect("short"),
        Origin::Administrator,
        AT,
    );
    // The second sees the first, not committed yet.
    batch.push::<AuditFamily>(entry(change("one"), a_setting()));
    batch.push::<AuditFamily>(entry(
        Action::SettingChange {
            old: Some("one".to_owned()),
            new: Some("two".to_owned()),
            weakens_security: true,
        },
        a_setting(),
    ));
    store.submit(GLOBAL, batch).await.expect("committed");
    record(
        &store,
        Actor::new(Principal::System).with_client("a client"),
        Origin::System,
        AT + 1,
        Action::SettingChange {
            old: None,
            new: Some("three".to_owned()),
            weakens_security: false,
        },
        a_setting(),
    )
    .await
    .expect("recorded");

    let at = AT.to_string();
    let later = (AT + 1).to_string();
    for (name, expected) in [
        ("position", [Some("1"), Some("2"), Some("3")]),
        ("at_unix_ms", [Some(&*at), Some(&*at), Some(&*later)]),
        (
            "actor_kind",
            [Some("local_peer"), Some("local_peer"), Some("system")],
        ),
        ("actor", [Some("1000"), Some("1000"), None]),
        ("reason", [Some("why"), Some("why"), None]),
        ("client", [None, None, Some("a client")]),
        ("action", [Some("setting.change"); 3]),
        ("target_kind", [Some("setting"); 3]),
        ("target", [Some("test.setting"); 3]),
        ("old_value", [Some("old"), Some("one"), None]),
        ("new_value", [Some("one"), Some("two"), Some("three")]),
        ("weakens_security", [Some("0"), Some("1"), Some("0")]),
    ] {
        let found = column(&store, name).await;
        assert_eq!(
            found,
            expected.map(|text| text.map(str::to_owned)),
            "{name}"
        );
    }
    assert_eq!(verified(&store).await, Verification::Intact { entries: 3 });
    store.close().await.expect("closed");
}

#[tokio::test]
async fn a_log_of_several_pages_verifies() {
    let (_site, store) = Site::new("pages").await;
    let entries = u64::from(AUDIT_VERIFY_PAGE_ENTRIES) * 2 + 3;
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    for number in 0..entries {
        batch.push::<AuditFamily>(entry(change(&number.to_string()), a_setting()));
    }
    store.submit(GLOBAL, batch).await.expect("committed");
    assert_eq!(verified(&store).await, Verification::Intact { entries });
    let last_page = entries - 1;
    tamper(
        &store,
        &format!("UPDATE {ENTRIES} SET new_value = 'x' WHERE position = {last_page}"),
    )
    .await;
    assert_eq!(
        verified(&store).await,
        Verification::Broken(Failure::Altered { entry: last_page })
    );
    store.close().await.expect("closed");
}

/// Changes one byte, or one unit of a number, in each column of the table,
/// whatever columns it has.
#[tokio::test]
async fn an_entry_altered_in_any_column_fails_at_its_position() {
    const ALTERED: u64 = 2;
    let (_site, store) = Site::new("altered").await;
    record_settings(&store, 4).await;
    tamper(
        &store,
        &format!("CREATE TABLE kept AS SELECT * FROM {ENTRIES}"),
    )
    .await;
    let columns: Vec<(String, String)> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT name, type FROM pragma_table_info(?1)")?
                .query_map([ENTRIES], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .await
        .expect("read");
    assert!(!columns.is_empty());
    for (name, kind) in columns {
        let altered = match kind.as_str() {
            // The last position is 4: no other entry is in the way.
            "INTEGER" if name == "position" => "position + 10".to_owned(),
            "INTEGER" => format!("{name} + 1"),
            "TEXT" => format!("ifnull('~' || substr({name}, 2), '~')"),
            "BLOB" => format!(
                "CAST(CASE substr({name}, 1, 1) WHEN x'ff' THEN x'fe' ELSE x'ff' END
                     || substr({name}, 2) AS BLOB)"
            ),
            other => panic!("no way to alter {name}, a {other}"),
        };
        tamper(
            &store,
            &format!("UPDATE {ENTRIES} SET {name} = {altered} WHERE position = {ALTERED}"),
        )
        .await;
        let expected = match name.as_str() {
            "position" => Failure::Missing {
                first: ALTERED,
                last: ALTERED,
            },
            "key_generation" => Failure::UnknownKey { entry: ALTERED },
            _ => Failure::Altered { entry: ALTERED },
        };
        assert_eq!(
            verified(&store).await,
            Verification::Broken(expected),
            "{name}"
        );
        assert!(expected.to_string().contains(&ALTERED.to_string()));
        tamper(
            &store,
            &format!("DELETE FROM {ENTRIES}; INSERT INTO {ENTRIES} SELECT * FROM kept"),
        )
        .await;
        assert_eq!(verified(&store).await, Verification::Intact { entries: 4 });
    }
    store.close().await.expect("closed");
}

#[tokio::test]
async fn a_text_that_is_no_longer_utf8_is_an_altered_entry() {
    let (_site, store) = Site::new("utf8").await;
    record_settings(&store, 1).await;
    tamper(
        &store,
        &format!("UPDATE {ENTRIES} SET reason = CAST(x'ff' AS TEXT)"),
    )
    .await;
    assert_eq!(
        verified(&store).await,
        Verification::Broken(Failure::Altered { entry: 1 })
    );
    store.close().await.expect("closed");
}

#[tokio::test]
async fn a_missing_entry_is_named_wherever_it_was() {
    for (name, removed, first, last) in [
        ("first", "position = 1", 1, 1),
        ("middle", "position = 3", 3, 3),
        ("run", "position IN (2, 3)", 2, 3),
        ("last", "position = 5", 5, 5),
        ("tail", "position >= 4", 4, 5),
        ("all", "true", 1, 5),
    ] {
        let (_site, store) = Site::new(&format!("missing-{name}")).await;
        record_settings(&store, 5).await;
        tamper(&store, &format!("DELETE FROM {ENTRIES} WHERE {removed}")).await;
        let expected = Verification::Broken(Failure::Missing { first, last });
        assert_eq!(verified(&store).await, expected, "{name}");
        // The next entry does not hide the gap.
        record_settings(&store, 1).await;
        assert_eq!(verified(&store).await, expected, "{name}");
        store.close().await.expect("closed");
    }
}

#[tokio::test]
async fn an_end_that_does_not_match_is_found_and_nothing_is_appended_to_it() {
    let end_altered = Failure::End { last_found: 3 };
    for (name, sql, expected) in [
        ("gone", format!("DELETE FROM {END}"), end_altered),
        (
            "moved",
            format!("UPDATE {END} SET position = 2"),
            end_altered,
        ),
        // What someone cutting the last entry off would have to forge.
        (
            "cut",
            format!(
                "DELETE FROM {ENTRIES} WHERE position = 3;
                 UPDATE {END} SET position = 2,
                     entry_mac = (SELECT mac FROM {ENTRIES} WHERE position = 2)"
            ),
            Failure::End { last_found: 2 },
        ),
        (
            "emptied",
            format!("DELETE FROM {ENTRIES}; UPDATE {END} SET position = 0"),
            Failure::End { last_found: 0 },
        ),
        (
            "unknown-key",
            format!("UPDATE {END} SET key_generation = 9"),
            end_altered,
        ),
    ] {
        let (_site, store) = Site::new(&format!("end-{name}")).await;
        record_settings(&store, 3).await;
        assert!(end_verifies(&store).await.expect("read"), "{name}");
        tamper(&store, &sql).await;
        assert_eq!(
            verified(&store).await,
            Verification::Broken(expected),
            "{name}"
        );
        assert!(!expected.to_string().contains("entry 0"), "{expected}");
        assert_nothing_is_appended(&store).await;
        assert_eq!(
            verified(&store).await,
            Verification::Broken(expected),
            "{name}"
        );
        store.close().await.expect("closed");
    }
}

async fn assert_nothing_is_appended(store: &Store) {
    assert!(!end_verifies(store).await.expect("read"));
    let NotRecorded(refused) = record(
        store,
        Actor::new(Principal::System),
        Origin::System,
        AT,
        change("more"),
        a_setting(),
    )
    .await
    .expect_err("refused");
    assert!(refuses_for_its_end(&refused), "{refused}");
}

/// The row of an older end verifies, but entries come after it: the next
/// one would take the place of one of them.
#[tokio::test]
async fn an_older_end_before_later_entries_is_found_and_not_appended_to() {
    let (_site, store) = Site::new("older-end").await;
    record_settings(&store, 2).await;
    tamper(&store, &format!("CREATE TABLE kept AS SELECT * FROM {END}")).await;
    record_settings(&store, 2).await;
    tamper(
        &store,
        &format!("DELETE FROM {END}; INSERT INTO {END} SELECT * FROM kept"),
    )
    .await;
    assert_eq!(
        verified(&store).await,
        Verification::Broken(Failure::End { last_found: 4 })
    );
    assert_nothing_is_appended(&store).await;
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_entry_before_the_first_position_is_found() {
    let (_site, store) = Site::new("before-first").await;
    record_settings(&store, 2).await;
    for position in [0, -7] {
        tamper(
            &store,
            &format!(
                "PRAGMA ignore_check_constraints = ON;
                 CREATE TABLE added AS SELECT * FROM {ENTRIES} WHERE position = 1;
                 UPDATE added SET position = {position};
                 INSERT INTO {ENTRIES} SELECT * FROM added;
                 DROP TABLE added;
                 PRAGMA ignore_check_constraints = OFF;"
            ),
        )
        .await;
        let failure = Failure::BeforeFirst { position };
        assert_eq!(verified(&store).await, Verification::Broken(failure));
        assert!(failure.to_string().contains(&position.to_string()));
    }
    store.close().await.expect("closed");
}

/// Reading the end of the log and its entries is not one transaction: an
/// entry appended between two pages must not look like an alteration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_verifies_at_any_moment_while_entries_are_appended() {
    const APPENDED: usize = 300;
    let (_site, store) = Site::new("appending").await;
    let store = Arc::new(store);
    let appending = tokio::spawn({
        let store = Arc::clone(&store);
        async move { record_settings(&store, APPENDED).await }
    });
    let mut walks = 0;
    let mut most = 0;
    while !appending.is_finished() {
        let found = verified(&store).await;
        let Verification::Intact { entries } = found else {
            panic!("walk {walks}: {found:?}");
        };
        assert!(entries >= most, "{entries} after {most}");
        most = entries;
        assert!(end_verifies(&store).await.expect("read"));
        walks += 1;
    }
    appending.await.expect("appended");
    assert!(walks > 10, "{walks} walks met no append");
    let entries = u64::try_from(APPENDED).expect("small");
    assert_eq!(verified(&store).await, Verification::Intact { entries });
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
}

/// The limits `docs/security/threat-model.md` states: without anything kept
/// off the host, an earlier state of the log looks like the log.
#[tokio::test]
async fn an_earlier_state_put_back_whole_is_not_found() {
    let (_site, store) = Site::new("earlier").await;
    record_settings(&store, 2).await;
    tamper(&store, &format!("CREATE TABLE kept AS SELECT * FROM {END}")).await;
    record_settings(&store, 1).await;
    tamper(
        &store,
        &format!(
            "DELETE FROM {ENTRIES} WHERE position = 3; DELETE FROM {END};
             INSERT INTO {END} SELECT * FROM kept"
        ),
    )
    .await;
    assert_eq!(verified(&store).await, Verification::Intact { entries: 2 });
    tamper(&store, &format!("DELETE FROM {ENTRIES}; DELETE FROM {END}")).await;
    assert_eq!(verified(&store).await, Verification::Intact { entries: 0 });
    store.close().await.expect("closed");
}

/// Another limit the threat model states: the entries verify, and stand for
/// another account.
#[tokio::test]
async fn a_pseudonym_given_to_another_account_is_not_found() {
    let (_site, store) = Site::new("reassigned").await;
    record_as(&store, Principal::System, "1", Target::Account(account(41))).await;
    tamper(&store, &format!("UPDATE {PSEUDONYMS} SET account = 42")).await;
    assert_eq!(verified(&store).await, Verification::Intact { entries: 1 });
    record_as(&store, Principal::System, "2", Target::Account(account(42))).await;
    let targets = column(&store, "target").await;
    assert_eq!(targets[0], targets[1]);
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_entry_added_by_hand_is_found() {
    let (_site, store) = Site::new("added").await;
    record_settings(&store, 2).await;
    tamper(
        &store,
        &format!(
            "CREATE TABLE added AS SELECT * FROM {ENTRIES} WHERE position = 2;
             UPDATE added SET position = 3;
             INSERT INTO {ENTRIES} SELECT * FROM added"
        ),
    )
    .await;
    assert_eq!(
        verified(&store).await,
        Verification::Broken(Failure::Altered { entry: 3 })
    );
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_account_keeps_its_pseudonym_until_its_row_goes() {
    let (_site, store) = Site::new("pseudonyms").await;
    let (first, second) = (account(41), account(42));
    record_as(
        &store,
        Principal::Account(first),
        "1",
        Target::Account(first),
    )
    .await;
    record_as(
        &store,
        Principal::Account(first),
        "2",
        Target::Account(second),
    )
    .await;
    store.rotate_server_dek().await.expect("rotated");
    record_as(&store, Principal::System, "3", Target::Account(first)).await;

    let actors = column(&store, "actor").await;
    let targets = column(&store, "target").await;
    assert_eq!(actors[0], targets[0]);
    assert_eq!(actors[1], actors[0]);
    assert_ne!(targets[1], targets[0]);
    assert_eq!(targets[2], targets[0], "kept across a rotation of the key");

    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    batch.push::<AuditFamily>(delete_pseudonym(first));
    batch.push::<AuditFamily>(delete_pseudonym(account(43)));
    store.submit(GLOBAL, batch).await.expect("deleted");
    assert_eq!(verified(&store).await, Verification::Intact { entries: 3 });
    record_as(&store, Principal::System, "4", Target::Account(first)).await;
    record_as(&store, Principal::System, "5", Target::Account(second)).await;
    let targets = column(&store, "target").await;
    assert_ne!(targets[3], targets[0], "a forgotten account gets another");
    assert_eq!(targets[4], targets[1]);
    assert_eq!(verified(&store).await, Verification::Intact { entries: 5 });
    store.close().await.expect("closed");
}

/// The values of an entry about accounts are pseudonyms too, those of its
/// targets, and one the entry is the first to name gets its row.
#[tokio::test]
async fn the_accounts_among_the_values_of_an_entry_are_pseudonyms() {
    let (_site, store) = Site::new("values").await;
    let (first, second) = (account(41), account(42));
    let record_action = async |action, target| {
        let actor = Actor::new(Principal::System);
        record(&store, actor, Origin::Administrator, AT, action, target)
            .await
            .expect("recorded");
    };
    let domain = || Target::Domain("example.org".to_owned());
    for (old, new) in [(None, first), (Some(first), second)] {
        record_action(Action::DomainPostmasterSet { old, new }, domain()).await;
    }
    for named in [first, second] {
        record_action(Action::AccountCreate, Target::Account(named)).await;
    }
    for (old, new) in [(None, Some(0)), (Some(u64::MAX), None)] {
        let action = Action::AccountQuotaSet { old, new };
        record_action(action, Target::Account(first)).await;
    }
    let targets = column(&store, "target").await;
    assert_ne!(targets[2], targets[3]);
    let some = |text: &str| Some(text.to_owned());
    assert_eq!(
        column(&store, "old_value").await,
        [
            None,
            targets[2].clone(),
            None,
            None,
            some("none"),
            some("18446744073709551615")
        ]
    );
    assert_eq!(
        column(&store, "new_value").await,
        [
            targets[2].clone(),
            targets[3].clone(),
            None,
            None,
            some("0"),
            some("none")
        ]
    );
    assert_eq!(verified(&store).await, Verification::Intact { entries: 6 });
    store.close().await.expect("closed");
}

/// Which address each pseudonym stands for, and for which account.
async fn addresses(store: &Store) -> Vec<(i64, String, String)> {
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(&format!(
                    "SELECT account, address, pseudonym FROM {ADDRESSES} ORDER BY account, address"
                ))?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .await
        .expect("read")
}

#[tokio::test]
async fn an_address_has_a_pseudonym_for_each_account_that_goes_with_the_account() {
    let (_site, store) = Site::new("addresses").await;
    let (first, second) = (account(41), account(42));
    let of = |account, text: &str| OwnedAddress {
        account,
        address: Address::parse_typed(text).expect("an address"),
    };
    let record_action = async |action, account| {
        let actor = Actor::new(Principal::System);
        let target = Target::Account(account);
        record(&store, actor, Origin::Administrator, AT, action, target)
            .await
            .expect("recorded");
    };
    let (one, two) = ("user01@example.org", "user02@example.org");
    let rename = |old, new| Action::AccountRename {
        old: of(first, old),
        new: of(first, new),
    };
    record_action(rename(one, two), first).await;
    record_action(rename(two, one), first).await;
    let send_as = of(first, two);
    record_action(Action::AccountSendAsGrant { send_as }, first).await;
    let send_as = of(second, two);
    record_action(Action::AccountSendAsGrant { send_as }, second).await;
    let send_as = of(second, two);
    record_action(Action::AccountSendAsRevoke { send_as }, second).await;

    let rows = addresses(&store).await;
    let named: Vec<(i64, &str)> = rows.iter().map(|row| (row.0, row.1.as_str())).collect();
    assert_eq!(named, [(41, one), (41, two), (42, two)]);
    let pseudonym = |row: usize| Some(rows[row].2.clone());
    let distinct: std::collections::BTreeSet<_> = rows.iter().map(|row| &row.2).collect();
    assert_eq!(distinct.len(), rows.len());
    assert_eq!(
        column(&store, "old_value").await,
        [pseudonym(0), pseudonym(1), None, None, pseudonym(2)]
    );
    assert_eq!(
        column(&store, "new_value").await,
        [pseudonym(1), pseudonym(0), pseudonym(1), pseudonym(2), None]
    );
    let targets = column(&store, "target").await;
    assert!(
        !rows
            .iter()
            .any(|row| targets.contains(&Some(row.2.clone())))
    );

    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    batch.push::<AuditFamily>(delete_pseudonym(first));
    store.submit(GLOBAL, batch).await.expect("committed");
    assert_eq!(
        addresses(&store).await,
        rows[2..],
        "those of the other stay"
    );
    record_action(rename(one, two), first).await;
    let again = addresses(&store).await;
    assert!(
        rows[..2].iter().all(|row| !again.contains(row)),
        "{again:?}"
    );
    assert_eq!(verified(&store).await, Verification::Intact { entries: 6 });
    store.close().await.expect("closed");
}

/// The Alias and the account of one entry have the same number here, and
/// different pseudonyms.
#[tokio::test]
async fn an_alias_has_a_pseudonym_that_goes_with_the_alias() {
    let (_site, store) = Site::new("aliases").await;
    let alias = |number| AliasId::from_allocated(NonZeroU64::new(number).expect("not zero"));
    let (first, second) = (alias(41), alias(42));
    let accounts = vec![account(41), account(42), account(43)];
    let submit = async |ops: Vec<AuditOp>| {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::Administrator, AT);
        for op in ops {
            batch.push::<AuditFamily>(op);
        }
        store.submit(GLOBAL, batch).await.expect("committed");
    };
    let create = |alias| {
        let accounts = accounts.clone();
        entry(Action::AliasCreate { accounts }, Target::Alias(alias))
    };
    let pseudonyms = async |table: &str, of: &str| -> Vec<(i64, String)> {
        let sql = format!("SELECT {of}, pseudonym FROM {table} ORDER BY {of}");
        store
            .read(GLOBAL, move |connection| {
                connection
                    .prepare(&sql)?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .await
            .expect("read")
    };
    let rows = async || pseudonyms(ALIASES, "alias").await;
    submit(vec![create(first)]).await;
    submit(vec![create(second)]).await;
    let removal = Action::AliasTargetRemove {
        account: account(42),
    };
    submit(vec![entry(removal, Target::Alias(first))]).await;
    let addition = Action::AliasTargetAdd {
        account: account(43),
    };
    submit(vec![entry(addition, Target::Alias(first))]).await;
    let named = rows().await;
    assert_eq!(named.iter().map(|row| row.0).collect::<Vec<_>>(), [41, 42]);
    let of = |row: usize| Some(named[row].1.clone());
    assert_eq!(column(&store, "target").await, [of(0), of(1), of(0), of(0)]);
    assert!(
        column(&store, "target_kind")
            .await
            .iter()
            .all(|kind| kind.as_deref() == Some("alias"))
    );

    let of_accounts = pseudonyms(PSEUDONYMS, "account").await;
    let ids: Vec<i64> = of_accounts.iter().map(|row| row.0).collect();
    assert_eq!(ids, [41, 42, 43]);
    let distinct: std::collections::BTreeSet<_> =
        of_accounts.iter().chain(&named).map(|row| &row.1).collect();
    assert_eq!(distinct.len(), 5, "{of_accounts:?} {named:?}");
    let led_to: Vec<&str> = of_accounts.iter().map(|row| row.1.as_str()).collect();
    let all = Some(led_to.join(", "));
    let one = |row: usize| Some(led_to[row].to_owned());
    assert_eq!(
        column(&store, "new_value").await,
        [all.clone(), all.clone(), None, one(2)]
    );
    assert_eq!(
        column(&store, "old_value").await,
        [None, None, one(1), None]
    );

    // The entry of the deletion still names it, by the pseudonym that goes.
    let deletion = Action::AliasDelete {
        accounts: accounts.clone(),
    };
    submit(vec![
        entry(deletion, Target::Alias(first)),
        delete_alias_pseudonym(first),
    ])
    .await;
    assert_eq!(rows().await, named[1..]);
    assert_eq!(column(&store, "target").await[4], of(0));
    assert_eq!(column(&store, "old_value").await[4], all);
    assert_eq!(column(&store, "new_value").await[4], None);
    submit(vec![create(first)]).await;
    assert_ne!(rows().await[0], named[0]);
    assert_eq!(verified(&store).await, Verification::Intact { entries: 6 });
    store.close().await.expect("closed");
}

/// The entries of an older build, as an op log keeps them, are the entries
/// they were. A version added since writes one more table.
#[tokio::test]
async fn an_entry_of_each_version_replays_to_what_it_held() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../store/tests/fixtures/ops/audit");
    let pseudonym = "00112233445566778899aabbccddeeff";
    let of_address = "ffeeddccbbaa99887766554433221100";
    let of_alias = "0123456789abcdef0123456789abcdef";
    let tables = [
        (PSEUDONYMS, "account, pseudonym", format!("1 {pseudonym}")),
        (
            ADDRESSES,
            "account, address, pseudonym",
            format!("1 user01@example.org {of_address}"),
        ),
        (ALIASES, "alias, pseudonym", format!("1 {of_alias}")),
    ];
    for version in 1..=tables.len() {
        let (_site, store) = Site::new(&format!("version-{version}")).await;
        let fixture = fixtures.join(format!("RecordEntry.v{version}.hex"));
        let fixture = std::fs::read_to_string(fixture).expect("committed");
        let envelope: Vec<u8> = fixture
            .trim()
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ASCII");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect();
        store
            .replay(GLOBAL, vec![envelope])
            .await
            .expect("replayed");
        for (name, expected) in [
            ("position", Some("2")),
            ("key_generation", Some("1")),
            ("at_unix_ms", Some("1796515200000")),
            ("actor_kind", Some("account")),
            ("actor", Some(pseudonym)),
            ("reason", Some("golden fixture")),
            ("client", Some("tabellarius tests")),
            ("action", Some("setting.change")),
            ("target_kind", Some("account")),
            ("target", Some(pseudonym)),
            ("old_value", Some("1500ms")),
            ("new_value", Some("3s")),
            ("weakens_security", Some("1")),
            ("hex(mac)", Some(&*"5A".repeat(32))),
        ] {
            let found = column(&store, name).await;
            assert_eq!(found, [expected.map(str::to_owned)], "{version}: {name}");
        }
        for (index, (table, columns, row)) in tables.iter().enumerate() {
            let sql = format!("SELECT concat_ws(' ', {columns}) FROM {table}");
            let found: Vec<String> = store
                .read(GLOBAL, move |connection| {
                    connection
                        .prepare(&sql)?
                        .query_map([], |row| row.get(0))?
                        .collect()
                })
                .await
                .expect("read");
            let expected: Vec<_> = (index < version).then(|| row.clone()).into_iter().collect();
            assert_eq!(found, expected, "{version}: {table}");
        }
        store.close().await.expect("closed");
    }
}

/// Without the server DEK nobody can compute which account a pseudonym
/// stands for: two servers give one account, first named by the entry of
/// the same position, unrelated ones.
#[tokio::test]
async fn a_pseudonym_depends_on_the_key_of_the_server() {
    let mut pseudonyms = Vec::new();
    for name in ["keyed-1", "keyed-2"] {
        let (_site, store) = Site::new(name).await;
        record_as(&store, Principal::System, "1", Target::Account(account(41))).await;
        pseudonyms.extend(column(&store, "target").await);
        store.close().await.expect("closed");
    }
    assert_eq!(pseudonyms.len(), 2);
    assert_ne!(pseudonyms[0], pseudonyms[1]);
}

/// The op log does hold the id, as the lifecycle registry declares: in the
/// actor of the batch and beside the pseudonym the op created.
#[tokio::test]
async fn an_entry_never_holds_an_account_id() {
    let (site, store) = Site::new("ids").await;
    // Long enough that its digits are in no MAC by chance.
    let named = account(0x0123_4567_89ab_cdef);
    let id = named.allocated().to_string();
    let hexadecimal = format!("{:x}", named.allocated());
    record_as(
        &store,
        Principal::Account(named),
        "1",
        Target::Account(named),
    )
    .await;

    let lifecycle = LifecycleRegistry::builder(&site.registry)
        .build()
        .expect("lifecycle");
    let dump = store.logical_dump(GLOBAL, &lifecycle).await.expect("dump");
    let table = |name: &str| {
        let start = dump.find(&format!("table {name} ")).expect("dumped");
        let rest = &dump[start + 1..];
        &rest[..rest.find("\ntable ").unwrap_or(rest.len())]
    };
    for name in [ENTRIES, END] {
        let table = table(name).to_lowercase();
        assert!(!table.contains(&id), "{table}");
        assert!(!table.contains(&hexadecimal), "{table}");
    }
    assert!(table(PSEUDONYMS).contains(&id), "{}", table(PSEUDONYMS));

    let log = store.recorded_oplog(GLOBAL).await.expect("read");
    let decoded = log.iter().any(|envelope| {
        // The id as postcard writes it: seven bits a byte, the lowest first.
        let mut encoded = Vec::new();
        let mut rest = named.allocated().get();
        while rest >= 0x80 {
            encoded.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        encoded.push(rest as u8);
        envelope
            .windows(encoded.len())
            .any(|window| window == encoded)
    });
    assert!(decoded, "the residue the registry declares is there");
    for name in [ENTRIES, PSEUDONYMS] {
        let table = lifecycle
            .table(tabellarius_store::DatabaseKind::Global, name)
            .expect("registered");
        let residue = table.registration.residue.as_ref().expect("declared");
        assert!(residue.what.contains("id"), "{}", residue.what);
    }
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_entry_of_the_delivery_history_names_an_identity_or_a_record_by_its_id() {
    let (_site, store) = Site::new("delivery-history").await;
    let one = std::num::NonZeroU64::MIN;
    let identity = tabellarius_types::id::SendingIdentityId::from_allocated(one);
    let record = DeliveryId::from_allocated(one);
    for (action, target) in [
        (Action::DeliveryHistorySearch, Target::DeliveryHistory(None)),
        (
            Action::DeliveryHistorySearch,
            Target::DeliveryHistory(Some(identity)),
        ),
        (Action::DeliveryRecordRead, Target::DeliveryRecord(record)),
    ] {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::Administrator, 1);
        batch.push::<AuditFamily>(entry(action, target));
        let committed = store.submit(DatabaseName::Global, batch).await;
        committed.expect("committed");
    }
    let (search, read) = ("delivery_history.search", "delivery_record.read");
    let actions = [search, search, read].map(|name| Some(name.to_owned()));
    assert_eq!(column(&store, "action").await, actions);
    let targets = ["all".to_owned(), identity.to_string(), record.to_string()];
    assert_eq!(column(&store, "target").await, targets.map(Some));
    for other in ["old_value", "new_value"] {
        assert_eq!(column(&store, other).await, [None, None, None]);
    }
}

/// The name is no person's; how many senders and sources there are is told,
/// and none of them.
#[tokio::test]
async fn an_entry_of_a_sending_identity_names_it_and_tells_when_it_opens_to_all() {
    let (_site, store) = Site::new("sending-identity").await;
    let one = std::num::NonZeroU64::MIN;
    let id = tabellarius_types::id::SendingIdentityId::from_allocated(one);
    let name = SendingIdentityName::parse_typed("shop").expect("a name");
    let of = |sources| SendingIdentityDescribed {
        kind: SendingIdentityType::Transactional,
        senders: 2,
        sources,
        limits: SendingLimits::default(),
    };
    let change = |old, new| Action::SendingIdentityChange {
        old: of(old),
        new: of(new),
    };
    for action in [
        Action::SendingIdentityCreate { new: of(0) },
        change(0, 3),
        change(3, 1),
        change(1, 0),
        change(0, 0),
        Action::SendingIdentityDelete { old: of(0) },
        Action::SendingSuppressionListRead,
        Action::SendingSuppressionRemove {
            delivery: DeliveryId::from_allocated(one),
        },
    ] {
        let target = Target::SendingIdentity {
            id,
            name: name.clone(),
        };
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 1);
        batch.push::<AuditFamily>(entry(action, target));
        let committed = store.submit(DatabaseName::Global, batch).await;
        committed.expect("committed");
    }
    let named = Some(format!("{id} shop"));
    assert_eq!(column(&store, "target").await, vec![named; 8]);
    let weakens = ["0", "0", "0", "1", "0", "0", "0", "0"].map(|told| Some(told.to_owned()));
    assert_eq!(column(&store, "weakens_security").await, weakens);
    let told = |sources| Some(of(sources).to_string());
    assert_eq!(
        column(&store, "new_value").await,
        [
            told(0),
            told(3),
            told(1),
            told(0),
            told(0),
            None,
            None,
            None
        ]
    );
    let old = column(&store, "old_value").await;
    let delivery = DeliveryId::from_allocated(one).to_string();
    assert_eq!(old[6..], [None, Some(delivery)]);
    let any = of(0).to_string();
    assert!(
        any.starts_with("transactional, senders: 2, sources: any, "),
        "{any}"
    );
    assert!(matches!(
        verified(&store).await,
        Verification::Intact { .. }
    ));
}

#[tokio::test]
async fn an_entry_of_dkim_keys_names_each_and_says_when_nobody_looked_for_the_records() {
    let (_site, store) = Site::new("dkim").await;
    let key = |selector, key_type| DkimKeyNamed {
        selector: Selector::parse(selector).expect("a selector"),
        key_type,
    };
    let old = || vec![key("old", DkimKeyType::Rsa)];
    let new = || vec![key("e1", DkimKeyType::Ed25519), key("r1", DkimKeyType::Rsa)];
    let confirm = |retired, is_checked| Action::DkimKeysConfirm {
        retired,
        keys: new(),
        is_checked,
    };
    let both = "e1 (ed25519), r1 (rsa)";
    let cases = [
        (Action::DkimKeysCreate { keys: new() }, None, Some(both)),
        (Action::DkimKeysRotate { keys: new() }, None, Some(both)),
        (confirm(Vec::new(), true), None, Some(both)),
        (
            confirm(old(), false),
            Some("old (rsa)"),
            Some("e1 (ed25519), r1 (rsa), records not checked"),
        ),
        (Action::DkimKeysDiscard { keys: new() }, Some(both), None),
        (
            Action::DkimKeyImport {
                key: key("Modoboa", DkimKeyType::Rsa),
            },
            None,
            Some("Modoboa (rsa)"),
        ),
    ];
    let mut expected = [Vec::new(), Vec::new()];
    for (action, old, new) in cases {
        for (told, value) in expected.iter_mut().zip([old, new]) {
            told.push(value.map(str::to_owned));
        }
        let target = Target::Domain("example.org".to_owned());
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 1);
        batch.push::<AuditFamily>(entry(action, target));
        let committed = store.submit(DatabaseName::Global, batch).await;
        committed.expect("committed");
    }
    assert_eq!(column(&store, "old_value").await, expected[0]);
    assert_eq!(column(&store, "new_value").await, expected[1]);
}

#[tokio::test]
async fn an_entry_of_the_bounce_keys_names_their_versions() {
    let (_site, store) = Site::new("bounce-keys").await;
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 1);
    let action = Action::BounceKeyRotate { old: 1, new: 2 };
    batch.push::<AuditFamily>(entry(action, Target::BounceKeys));
    let committed = store.submit(DatabaseName::Global, batch).await;
    committed.expect("committed");
    for (named, told) in [
        ("action", "bounce_key.rotate"),
        ("target", "bounce"),
        ("old_value", "version 1"),
        ("new_value", "version 2"),
    ] {
        assert_eq!(column(&store, named).await, [Some(told.to_owned())]);
    }
}

#[tokio::test]
async fn a_rotation_of_the_server_key_leaves_the_chain_whole_and_the_old_key_live() {
    let (_site, store) = Site::new("rotation").await;
    record_settings(&store, 2).await;
    store.rotate_server_dek().await.expect("rotated");
    record_settings(&store, 2).await;
    assert_eq!(verified(&store).await, Verification::Intact { entries: 4 });
    let generations = column(&store, "key_generation").await;
    assert_eq!(generations[0], generations[1]);
    assert_ne!(generations[1], generations[2]);

    // The log needs the old generation, which is no failure.
    let report = store.maintain(&NoAlerts).await.expect("maintained");
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(
        report
            .retirements_waiting
            .iter()
            .any(|waiting| matches!(waiting.reason, StoreError::ServerDekNamed { .. })),
        "{:?}",
        report.retirements_waiting
    );
    assert_eq!(verified(&store).await, Verification::Intact { entries: 4 });
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_action_that_is_not_recorded_is_told_so() {
    let (_site, store) = Site::new("refused").await;
    store.stop_writer(GLOBAL, "a test").expect("stopped");
    let mut acted = false;
    let recorded = record(
        &store,
        Actor::new(Principal::System),
        Origin::System,
        AT,
        change("new"),
        a_setting(),
    )
    .await
    .map(|()| acted = true);
    assert!(matches!(
        recorded,
        Err(NotRecorded(StoreError::WriterStopped { .. }))
    ));
    assert!(!acted);
    assert_eq!(verified(&store).await, Verification::Intact { entries: 0 });
}

/// Not a test: times [`verify`] on a large log, for the figure
/// `docs/testing.md` gives.
#[tokio::test]
#[ignore = "a measurement, on a release build: see docs/testing.md"]
async fn the_verification_of_a_large_log_is_timed() {
    const ENTRIES: u64 = 100_000;
    const BATCH: u64 = 1000;
    let (site, store) = Site::new("large").await;
    for first in (0..ENTRIES).step_by(usize::try_from(BATCH).expect("small")) {
        let actor = Actor::new(Principal::LocalPeer { uid: 1000 })
            .with_reason("a reason as long as the ones people write")
            .expect("short")
            .with_client("tabellarius/0.1.0");
        let mut batch = Batch::new(actor, Origin::Administrator, AT);
        for number in first..first + BATCH {
            batch.push::<AuditFamily>(entry(change(&number.to_string()), a_setting()));
        }
        store.submit(GLOBAL, batch).await.expect("committed");
    }
    store.close().await.expect("closed");
    // Opened again, so no page is in the cache of the store.
    let store = site.open().await;
    let clock = SystemClock;
    let started = clock.monotonic();
    let found = verified(&store).await;
    let elapsed = clock.monotonic() - started;
    assert_eq!(found, Verification::Intact { entries: ENTRIES });
    println!(
        "{ENTRIES} entries verified in {elapsed:?}, {:.0} a second",
        f64::from(u32::try_from(ENTRIES).expect("small")) / elapsed.as_secs_f64()
    );
    store.close().await.expect("closed");
}
