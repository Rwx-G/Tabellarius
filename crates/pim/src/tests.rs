//! The books of accounts of a real store.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_store::test_families::{create_test_account, test_master_keys};
use tabellarius_store::{Batch, KeyringFamily, OpFamily, Registry, Seq, SequenceFamily};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::DeletionHook;
use tabellarius_types::limits::{PIM_COLLECTED_MAX, PIM_NAME_MAX_BYTES, PIM_RECIPIENTS_PER_OP};
use tabellarius_types::lookalike::NameKey;

use super::*;
use crate::family::{CONTACT_IN_BOOK, COUNT_OF_BOOK, DEMOTE, OLDEST_IN_BOOK, RESTORE};
use crate::index::{CONTACT_INDEX, HAS_DOMAIN, LOOKS_LIKE_DOMAIN, NAMESAKES, OF_NAMESAKE, rebuild};

const AT: i64 = 1_796_515_200_000;
const ALICE: &str = "alice@example.org";
const BOB: &str = "bob@example.net";

/// A store with two accounts, in a directory of its own, removed on drop.
struct Site {
    root: PathBuf,
    store: Option<Store>,
}

impl Drop for Site {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn key(address: &str) -> AddressKey {
    AddressKey::of(address).expect("a key")
}

/// What an address book shows of a contact, with the position of its last
/// change.
type Row = (String, Option<String>, u64);

impl Site {
    async fn open(name: &str) -> Self {
        let root = format!("tabellarius-pim-{}-{name}", std::process::id());
        let root = std::env::temp_dir().join(root);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<PimFamily>()
            .build()
            .expect("registry");
        let keys = test_master_keys(&root.join("credentials")).expect("KEK");
        let clock = Arc::new(ManualClock::new(AT));
        let store = Store::open(root.join("data"), keys, Arc::new(registry), clock).await;
        let store = store.expect("opened");
        for number in [1, 2] {
            let created = create_test_account(&store, account(number)).await;
            created.expect("an account");
        }
        Self {
            root,
            store: Some(store),
        }
    }

    fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    /// Commits `ops` in the first account, and gives the position of the last.
    async fn commit(&self, ops: Vec<PimOp>) -> Seq {
        let mut batch = Batch::new(Actor::new(Principal::Account(account(1))), Origin::User, AT);
        let count = ops.len();
        let records = ops
            .iter()
            .any(|op| matches!(op, PimOp::RecordRecipients(_)));
        for op in ops {
            batch.push::<PimFamily>(op);
        }
        if records {
            carry(&mut batch);
        }
        let committed = self
            .store()
            .submit(DatabaseName::Account(account(1)), batch)
            .await;
        committed.expect("committed").seq(count - 1).expect("an op")
    }

    async fn record(&self, recipients: &[(&str, Option<&str>)]) -> Seq {
        let recipients = recipients.iter();
        let recipients = recipients.filter_map(|(address, name)| Recipient::new(address, *name));
        self.commit(PimOp::record(recipients)).await
    }

    async fn demote(&self, address: &str, moved: Seq) {
        self.commit(vec![PimOp::demote(key(address), moved)]).await;
    }

    async fn restore(&self, address: &str, moved: Seq) {
        self.commit(vec![PimOp::restore(key(address), moved)]).await;
    }

    async fn knows(&self, address: &str) -> bool {
        let known = is_known(self.store(), account(1), key(address)).await;
        known.expect("read")
    }

    /// Runs `sql` in the first account, as the ops of a later version would.
    async fn run(&self, sql: &str) {
        let of = DatabaseName::Account(account(1));
        self.store().tamper(of, sql).await.expect("run");
    }

    /// Has a book the User made, with `count` contacts: `user00000` and those
    /// after it at `example.org`.
    async fn add_a_book(&self, count: usize) {
        self.run(&format!(
            "INSERT INTO address_books (id, role) VALUES (50, NULL);
             WITH RECURSIVE number (n) AS
                 (SELECT 0 UNION ALL SELECT n + 1 FROM number WHERE n + 1 < {count})
             INSERT INTO contacts (id, book_id, name, added_at, changed_seq)
                 SELECT 100000 + n, 50, NULL, 0, 1 FROM number;
             INSERT INTO contact_addresses (key, contact_id, address, vouched_seq, junked_seq)
                 SELECT address, id, address, 1, 0
                 FROM (SELECT id, printf('user%05d@example.org', id - 100000) AS address
                       FROM contacts WHERE book_id = 50);"
        ))
        .await;
    }

    /// What a message under `name` from each of `domains` looks like.
    async fn resembling(&self, name: &str, domains: &[&str]) -> Resembling {
        let domains = domains.iter();
        let domains = domains.map(|name| DomainName::parse_typed(name).expect("a name"));
        let found = resembling(
            self.store(),
            account(1),
            NameKey::of(name),
            domains.collect(),
        );
        found.await.expect("read")
    }

    async fn index(&self) -> Vec<(i64, String, String, i64)> {
        let read = self.store().read(DatabaseName::Account(account(1)), |of| {
            let mut statement = of.prepare("SELECT * FROM contact_index")?;
            let rows = statement.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        });
        read.await.expect("read")
    }

    async fn count_of(&self, book: &str) -> usize {
        let count = format!(
            "SELECT count(*) FROM contacts JOIN address_books ON address_books.id = book_id
             WHERE role IS {book}"
        );
        let count = self
            .store()
            .read(DatabaseName::Account(account(1)), move |of| {
                of.query_row(&count, [], |row| row.get::<_, i64>(0))
            });
        usize::try_from(count.await.expect("read")).expect("not negative")
    }

    async fn rows(&self) -> Vec<Row> {
        let read = self.store().read(DatabaseName::Account(account(1)), |of| {
            let mut statement = of.prepare(
                "SELECT address, name, changed_seq FROM contacts
                 JOIN contact_addresses ON contact_id = contacts.id ORDER BY contacts.id",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        });
        let rows = read.await.expect("read").into_iter();
        rows.map(|(address, name, seq)| (address, name, seq.unsigned_abs()))
            .collect()
    }
}

#[tokio::test]
async fn whom_a_user_wrote_to_is_known_to_that_account_alone() {
    let site = Site::open("known").await;
    assert!(!site.knows(ALICE).await);
    site.record(&[("Alice@EXAMPLE.org", None), ("bob@[192.0.2.1]", None)])
        .await;
    assert!(site.knows(ALICE).await);
    for stranger in [BOB, "alice+tag@example.org", "alice@example.net"] {
        assert!(!site.knows(stranger).await, "{stranger}");
    }
    let other = is_known(site.store(), account(2), key(ALICE)).await;
    assert!(!other.expect("read"));
    assert_eq!(site.rows().await.len(), 1);
}

#[tokio::test]
async fn an_entry_keeps_its_first_address_and_its_first_name() {
    let site = Site::open("names").await;
    let first = site
        .record(&[("Alice@example.org", None), (BOB, None)])
        .await;
    let row = |address: &str, name: Option<&str>, seq: Seq| {
        (address.to_owned(), name.map(str::to_owned), seq.get())
    };
    let nameless = [row("Alice@example.org", None, first), row(BOB, None, first)];
    assert_eq!(site.rows().await, nameless);
    // Nothing a client sees changes.
    site.record(&[(ALICE, None), (BOB, Some(" "))]).await;
    assert_eq!(site.rows().await, nameless);
    let named = site.record(&[(ALICE, Some("Alice"))]).await;
    let expected = [
        row("Alice@example.org", Some("Alice"), named),
        row(BOB, None, first),
    ];
    assert_eq!(site.rows().await, expected);
    site.record(&[(ALICE, Some("Mallory")), (BOB, None)]).await;
    assert_eq!(site.rows().await, expected);
}

#[tokio::test]
async fn a_move_to_junk_takes_the_status_until_the_user_writes_again() {
    let site = Site::open("junk").await;
    let moved = site.record(&[(BOB, None)]).await;
    site.demote(ALICE, moved).await;
    assert_eq!(site.rows().await.len(), 1);

    let written = site.record(&[(ALICE, None)]).await;
    // A move from before the message, which the learner comes to late.
    site.demote(ALICE, moved).await;
    assert!(site.knows(ALICE).await);

    let moved_again = site.record(&[(BOB, None)]).await;
    assert!(moved_again > written);
    site.demote(ALICE, moved_again).await;
    site.demote(ALICE, moved).await;
    assert!(!site.knows(ALICE).await && site.knows(BOB).await);
    assert_eq!(site.rows().await.len(), 2);

    site.record(&[(ALICE, None)]).await;
    assert!(site.knows(ALICE).await);
}

/// A small seeded generator (SplitMix64).
struct Generator(u64);

impl Generator {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % bound as u64) as usize
    }
}

/// The mail of whom the User never wrote to is wanted, which vouches for nobody.
#[tokio::test]
async fn a_move_out_of_junk_gives_the_status_back_and_to_nobody_new() {
    let site = Site::open("back").await;
    site.record(&[(ALICE, None)]).await;
    let moved = site.record(&[(ALICE, None)]).await;
    let back = site.record(&[(BOB, None)]).await;
    site.demote(ALICE, moved).await;
    assert!(!site.knows(ALICE).await);
    site.restore(ALICE, back).await;
    site.demote(ALICE, moved).await;
    assert!(site.knows(ALICE).await);
    site.restore("carol@example.org", back).await;
    assert!(!site.knows("carol@example.org").await);
    assert_eq!(site.rows().await.len(), 2);
}

/// The last thing a User did decides, however late and in whatever order the
/// demotions are applied.
#[tokio::test]
async fn the_last_act_of_the_user_decides_in_whatever_order_the_ops_come() {
    let seed = RandomState::new().hash_one("pim");
    let mut generator = Generator(seed);
    let site = Site::open("model").await;
    let people: Vec<_> = (0..6).map(|n| format!("user{n:02}@example.org")).collect();
    // Whether the last act for each was to write or to take mail out of Junk, for
    // those that are in the book, and the moves whose op is yet to come.
    let mut is_known: BTreeMap<_, bool> = BTreeMap::new();
    let mut learned_late = Vec::new();
    for _ in 0..400 {
        let who = &people[generator.below(people.len())];
        match generator.below(4) {
            0 => {
                let other = &people[generator.below(people.len())];
                site.record(&[(who, None), (other, None)]).await;
                is_known.extend([(who, true), (other, true)]);
            }
            1 => {
                // Any op has a position a move could have.
                let moved = site.record(&[(BOB, None)]).await;
                let is_junk = generator.below(2) == 0;
                if let Some(known) = is_known.get_mut(who) {
                    *known = !is_junk;
                }
                learned_late.push((who, moved, is_junk));
            }
            _ if !learned_late.is_empty() => {
                let next = generator.below(learned_late.len());
                let (of, moved, is_junk) = learned_late.swap_remove(next);
                match is_junk {
                    true => site.demote(of, moved).await,
                    false => site.restore(of, moved).await,
                }
            }
            _ => {}
        }
        if generator.below(20) == 0 {
            while !learned_late.is_empty() {
                let next = generator.below(learned_late.len());
                let (of, moved, is_junk) = learned_late.swap_remove(next);
                match is_junk {
                    true => site.demote(of, moved).await,
                    false => site.restore(of, moved).await,
                }
            }
            for person in &people {
                let expected = is_known.get(person).copied().unwrap_or(false);
                assert_eq!(site.knows(person).await, expected, "{person}, seed {seed}");
            }
        }
    }
}

#[tokio::test]
async fn an_address_is_found_among_50_000_by_the_index_alone() {
    const OF_THE_ADDRESSES: &str = "SEARCH contact_addresses USING PRIMARY KEY (key=?";
    const OF_THE_BOOK: &str = "SEARCH contacts USING COVERING INDEX contacts_book (book_id=?)";
    const OF_THE_INDEX: &str = "SEARCH contact_index USING PRIMARY KEY (kind=? AND key=?";
    let site = Site::open("many").await;
    site.add_a_book(50_000).await;
    assert!(site.knows("user49999@example.org").await);
    assert!(!site.knows("user50000@example.org").await);
    for (sql, index) in [
        (IS_KNOWN, OF_THE_ADDRESSES),
        (CONTACT_IN_BOOK, OF_THE_ADDRESSES),
        (DEMOTE, OF_THE_ADDRESSES),
        (RESTORE, OF_THE_ADDRESSES),
        (OLDEST_IN_BOOK, OF_THE_BOOK),
        (COUNT_OF_BOOK, OF_THE_BOOK),
        (NAMESAKES, OF_THE_INDEX),
        (HAS_DOMAIN, OF_THE_INDEX),
        (LOOKS_LIKE_DOMAIN, OF_THE_INDEX),
        (
            OF_NAMESAKE,
            "SEARCH contact_index USING COVERING INDEX contact_index_contact",
        ),
    ] {
        let given = sql
            .replace("?1", "'user00001@example.org'")
            .replace("?2", "1");
        let plan = site
            .store()
            .read(DatabaseName::Account(account(1)), move |of| {
                let mut statement = of.prepare(&format!("EXPLAIN QUERY PLAN {given}"))?;
                let steps = statement.query_map([], |row| row.get(3))?;
                steps.collect::<Result<Vec<String>, _>>()
            });
        let steps = plan.await.expect("a plan");
        let is_found = steps.iter().any(|step| step.starts_with(index));
        assert!(is_found, "{sql}: {steps:?}");
        assert!(
            !steps
                .iter()
                .any(|step| step.contains("SCAN ") && !step.contains("CONSTANT")),
            "{sql}: {steps:?}"
        );
    }
}

/// An entry of a book the User made is not the one of the collected book: what
/// is sent goes there, and each keeps its own.
#[tokio::test]
async fn an_address_of_two_books_has_a_contact_in_each() {
    let site = Site::open("books").await;
    site.add_a_book(1).await;
    let of_both = "user00000@example.org";
    assert!(site.knows(of_both).await);
    for _ in 0..2 {
        site.record(&[(of_both, Some("User"))]).await;
        assert_eq!(
            [
                site.count_of("NULL").await,
                site.count_of("'collected'").await
            ],
            [1, 1]
        );
    }
    let names: Vec<_> = site.rows().await.into_iter().map(|row| row.1).collect();
    assert_eq!(names, [None, Some("User".to_owned())]);
    // A move to Junk counts in both.
    let moved = site.record(&[(BOB, None)]).await;
    site.demote(of_both, moved).await;
    assert!(!site.knows(of_both).await);
}

/// Whom the User has not written to for the longest time leaves, whenever they
/// were first written to, and never what the User put in a book.
#[tokio::test]
async fn a_full_book_keeps_whom_the_user_wrote_to_last() {
    let site = Site::open("full").await;
    site.add_a_book(3).await;
    let person = |n: usize| format!("person{n:05}@example.net");
    let people = |of: std::ops::Range<usize>| {
        let people = of.filter_map(|n| Recipient::new(&person(n), None));
        PimOp::record(people)
    };
    site.commit(people(0..PIM_COLLECTED_MAX)).await;
    assert_eq!(site.count_of("'collected'").await, PIM_COLLECTED_MAX);
    // The first one is written to again, and two new ones come.
    let written_again = site.commit(people(0..1)).await;
    site.commit(people(PIM_COLLECTED_MAX..PIM_COLLECTED_MAX + 2))
        .await;
    assert_eq!(site.count_of("'collected'").await, PIM_COLLECTED_MAX);
    assert_eq!(site.count_of("NULL").await, 3);
    for (n, is_there) in [(0, true), (1, false), (2, false), (3, true)] {
        assert_eq!(site.knows(&person(n)).await, is_there, "{n}");
    }
    assert!(site.knows(&person(PIM_COLLECTED_MAX + 1)).await);
    assert!(site.knows("user00000@example.org").await);
    // One that left comes back as anybody, and a late move of its mail counts.
    let back = site.commit(people(1..2)).await;
    assert!(back > written_again && site.knows(&person(1)).await);
    site.demote(&person(1), written_again).await;
    assert!(site.knows(&person(1)).await);
    site.demote(&person(1), site.record(&[(BOB, None)]).await)
        .await;
    assert!(!site.knows(&person(1)).await);
}

fn alike(domain: &str, namesake_since: Option<i64>) -> Resemblance {
    Resemblance::Alike(Likeness {
        domain: domain.to_owned(),
        namesake_since,
    })
}

#[tokio::test]
async fn who_looks_like_a_known_correspondent_is_told() {
    let site = Site::open("alike").await;
    let supplier = "marie@example.org";
    site.record(&[
        (supplier, Some("Marie Martin")),
        ("bob@mail.example.net", Some("Bob Brown")),
        ("help@example.com", Some("Support")),
    ])
    .await;
    let domains = [
        "example.org",
        "mail.example.org",
        "examp1e.org",
        "exarnple.net",
        "other.example",
    ];
    let found = site.resembling("MARTIN Marie", &domains).await;
    assert!(found.name);
    let expected = [
        Resemblance::Same,
        Resemblance::Same,
        alike("example.org", Some(AT)),
        alike("example.net", None),
        Resemblance::None,
    ];
    assert_eq!(found.domains, expected);
    let shown = format!("{found:?}");
    assert!(!shown.contains("example"), "{shown}");
    // Of two of a name, the one that is known for longer.
    site.run(
        "INSERT INTO contacts VALUES (90, 1, 'Marie Martin', 7, 1);
         INSERT INTO contact_addresses VALUES ('m@ex\u{e6}mple.example', 90, 'm', 1, 0);
         INSERT INTO contact_index SELECT kind, key, value, 90 FROM contact_index
             WHERE contact_id = 1;",
    )
    .await;
    let found = site.resembling("MARTIN Marie", &["examp1e.org"]).await;
    assert_eq!(found.domains, [alike("example.org", Some(7))]);
    site.run(
        "DELETE FROM contact_index WHERE contact_id = 90;
         DELETE FROM contact_addresses WHERE contact_id = 90;
         DELETE FROM contacts WHERE id = 90;",
    )
    .await;
    assert!(!site.resembling("Mary Martin", &[]).await.name);
    assert!(!site.resembling("Support", &[]).await.name);

    // The name it had first is the one the book keeps.
    site.record(&[
        (supplier, Some("Mary Martin")),
        ("help@example.com", Some("Hal Orr")),
    ])
    .await;
    assert!(!site.resembling("Mary Martin", &[]).await.name);
    assert!(!site.resembling("Hal Orr", &[]).await.name);

    let moved = site.record(&[(BOB, None)]).await;
    site.demote(supplier, moved).await;
    let found = site.resembling("Marie Martin", &["examp1e.org"]).await;
    assert_eq!(
        (found.name, &found.domains[..]),
        (false, &[Resemblance::None][..])
    );
    let other = resembling(
        site.store(),
        account(2),
        NameKey::of("Bob Brown"),
        Vec::new(),
    );
    assert!(!other.await.expect("read").name);
}

/// What the batches carry is what the builder writes of the same books, those who left
/// included.
#[tokio::test]
async fn the_index_follows_the_books() {
    let site = Site::open("index").await;
    let person = |n: usize| (format!("person{n:05}@d{:03}.example", n % 400), n);
    let people = |of: std::ops::Range<usize>| {
        let people = of.map(person).filter_map(|(address, n)| {
            let name = format!("Person N{n}");
            Recipient::new(&address, (n % 3 > 0).then_some(&name))
        });
        PimOp::record(people)
    };
    site.commit(people(0..PIM_COLLECTED_MAX)).await;
    site.commit(people(5..9)).await;
    site.commit(people(PIM_COLLECTED_MAX..PIM_COLLECTED_MAX + 50))
        .await;
    let last = person(PIM_COLLECTED_MAX + 49).0;
    let named = "Another Name";
    site.record(&[
        (&last, Some(named)),
        ("person00006@d006.example", Some(named)),
    ])
    .await;
    let carried = site.index().await;
    let count = |kind| carried.iter().filter(|row| row.0 == kind).count();
    assert_eq!(count(1), PIM_COLLECTED_MAX);
    let of = DatabaseName::Account(account(1));
    let built = site
        .store()
        .tend_derived::<PimFamily, _>(of, CONTACT_INDEX, |tx| {
            tx.execute("DELETE FROM contact_index", [])?;
            rebuild(tx)
        });
    built.await.expect("built");
    assert!(site.index().await == carried);
    // Other keys make it again.
    let built = site.store().read(of, |of| {
        let version = "SELECT builder_version FROM store_derived_builders WHERE derived_table = ?1";
        of.query_row(version, [CONTACT_INDEX], |row| row.get::<_, u32>(0))
    });
    assert_eq!(
        built.await.expect("read"),
        tabellarius_types::lookalike::KEYS_VERSION
    );
}

#[tokio::test]
async fn a_row_nothing_changes_in_is_not_written() {
    let site = Site::open("unwritten").await;
    let moved = site.record(&[(ALICE, Some("Alice"))]).await;
    site.demote(ALICE, moved).await;
    let watched = |table: &str| {
        format!(
            "CREATE TRIGGER of_{table} BEFORE UPDATE ON {table}
             BEGIN SELECT RAISE(ABORT, 'written'); END;"
        )
    };
    site.run(&watched("contacts")).await;
    site.record(&[(ALICE, Some("Alice")), (ALICE, None)]).await;
    site.run(&watched("contact_addresses")).await;
    site.demote(ALICE, moved).await;
    // Nor does an act that is not the last one, which only this can make here.
    site.run(
        "DROP TRIGGER of_contact_addresses;
         UPDATE contact_addresses SET vouched_seq = 1000000;",
    )
    .await;
    site.run(&watched("contact_addresses")).await;
    site.record(&[(ALICE, None)]).await;
}

#[test]
fn a_message_to_many_takes_several_ops_and_an_address_counts_once() {
    let person = |n: usize| format!("user{n:03}@example.org");
    let many = (0..=PIM_RECIPIENTS_PER_OP).map(person);
    let recipients = many.filter_map(|person| Recipient::new(&person, None));
    assert_eq!(PimOp::record(recipients).len(), 2);

    let twice = [(ALICE, None), ("ALICE@example.org", Some("Alice"))];
    let recorded = |of: &[(&str, Option<&str>)]| {
        let recipients = of.iter();
        PimOp::record(recipients.filter_map(|(address, name)| Recipient::new(address, *name)))
    };
    assert_eq!(recorded(&twice), recorded(&[(ALICE, Some("Alice"))]));
}

#[test]
fn a_name_is_one_short_line() {
    let named = |name: &str| Recipient::new(ALICE, Some(name));
    assert_eq!(named(" Al\nice "), named("Al ice"));
    assert_eq!(named(" \t"), Recipient::new(ALICE, None));
    let long = "\u{e9}".repeat(PIM_NAME_MAX_BYTES);
    let cut = "\u{e9}".repeat(PIM_NAME_MAX_BYTES / 2);
    assert_eq!(named(&long), named(&cut));
    assert_ne!(named(&cut), named(&cut[2..]));
}

/// Destroying an account removes its database, and its books with it.
#[test]
fn the_books_of_an_account_are_in_its_own_database_and_go_with_it() {
    let tables = PimFamily::TABLES;
    let kinds = tables.iter().map(|table| table.database);
    let kind = tabellarius_store::DatabaseKind::Account;
    assert!(
        kinds
            .chain(PimFamily::VARIANTS.iter().map(|op| op.database))
            .all(|of| of == kind)
    );
    for table in tables {
        let mut registered = PimFamily::LIFECYCLE.iter();
        let registered = registered.find(|of| of.table == table.name).expect("one");
        let deletion = registered.lifecycle.deletion;
        assert!(deletion.contains(&DeletionHook::AccountDestruction));
    }
}

#[test]
fn no_debug_form_shows_an_address_or_a_name() {
    for op in PimFamily::golden_samples() {
        let shown = format!("{op:?}").to_lowercase();
        assert!(
            !shown.contains("user") && !shown.contains("example"),
            "{shown}"
        );
    }
}
