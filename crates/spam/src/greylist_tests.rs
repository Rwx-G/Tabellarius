use std::time::Duration;

use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::limits::JOURNAL_PENDING_ROWS_MAX;

use super::*;
use crate::compute::now;
use crate::test_support::{AT, Site};

const WAIT: i64 = milliseconds(GREYLIST_WAIT);
const SENDER: Option<&str> = Some("sender@example.net");
const USER: &str = "user01@example.org";

fn client(address: &str) -> Client {
    Client::new(
        address.parse().expect("an address"),
        &ReverseName::Unavailable,
    )
}

fn named(address: &str, name: &str, is_dynamic: bool) -> Client {
    let name = ReverseName::Confirmed {
        name: DomainName::parse(name).expect("a name"),
        is_dynamic,
    };
    Client::new(address.parse().expect("an address"), &name)
}

fn attempt(site: &Site, client: &Client, sender: Option<&str>, to: &[&str]) -> Attempt {
    let recipients = to.iter().copied();
    Attempt::new(site.store(), client, sender, recipients).expect("the keys")
}

async fn patience(site: &Site, attempt: &Attempt, now: i64) -> Patience {
    let found = attempt.patience(site.store(), now);
    found.await.expect("read")
}

async fn wait(site: &Site, attempt: &Attempt, now: i64) {
    let noted = attempt.note_wait(site.store(), now);
    noted.await.expect("journaled");
    site.commit().await;
}

struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _: Alert) {}
    fn clear(&self, _: &AlertKey) {}
}

/// One round of the maintenance of the server.
async fn maintain(site: &Site) {
    let report = site.store().maintain(&NoAlerts).await.expect("ran");
    assert!(report.wall_clock_high_water_unix_ms.is_some());
    prune_greylist(site.store()).await.expect("pruned");
    site.commit().await;
}

async fn take(site: &Site, attempt: &Attempt, now: i64) {
    let noted = attempt.note_taken(site.store(), now);
    noted.await.expect("journaled");
    site.commit().await;
}

/// The attempts and the clients in the table.
async fn rows(site: &Site) -> (u32, u32) {
    let read = site.store().read(DatabaseName::Global, |connection| {
        connection.query_row(
            "SELECT count(*) FILTER (WHERE network IS NOT NULL),
                    count(*) FILTER (WHERE network IS NULL) FROM spam_greylist",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    });
    read.await.expect("read")
}

#[tokio::test]
async fn a_sender_that_comes_back_is_taken_and_does_not_wait_again() {
    let mut site = Site::open("greylist").await;
    let first = attempt(&site, &client("198.51.100.7"), SENDER, &[USER]);
    assert_eq!(patience(&site, &first, AT).await, Patience::HasToWait);
    // To look changes nothing.
    assert_eq!(rows(&site).await, (0, 0));
    wait(&site, &first, AT).await;
    assert_eq!(rows(&site).await, (1, 0));
    // Another try does not start the wait again.
    assert_eq!(
        patience(&site, &first, AT + WAIT - 1).await,
        Patience::HasToWait
    );
    wait(&site, &first, AT + WAIT - 1).await;
    site.start_again().await;
    assert_eq!(patience(&site, &first, AT + WAIT).await, Patience::Waited);
    take(&site, &first, AT + WAIT).await;
    assert_eq!(rows(&site).await, (0, 1));

    let other = attempt(
        &site,
        &client("198.51.100.7"),
        Some("other@example.com"),
        &["user02@example.org"],
    );
    assert_eq!(patience(&site, &other, AT + WAIT).await, Patience::Known);
    // From its last message, and not from its first.
    let day = milliseconds(GREYLIST_SEEN_INTERVAL);
    let kept = milliseconds(GREYLIST_CLIENT_RETENTION);
    let last = AT + WAIT + 2 * day;
    take(&site, &other, last).await;
    assert_eq!(
        patience(&site, &other, last + kept - 1).await,
        Patience::Known
    );
    let after = patience(&site, &other, last + kept).await;
    assert_eq!(after, Patience::HasToWait);
}

#[tokio::test]
async fn an_attempt_is_forgotten_after_its_time() {
    let site = Site::open("greylist-old").await;
    let first = attempt(&site, &client("198.51.100.7"), SENDER, &[USER]);
    wait(&site, &first, AT).await;
    let kept = milliseconds(GREYLIST_ATTEMPT_RETENTION);
    assert_eq!(
        patience(&site, &first, AT + kept - 1).await,
        Patience::Waited
    );
    let late = AT + kept;
    assert_eq!(patience(&site, &first, late).await, Patience::HasToWait);
    // It starts anew.
    wait(&site, &first, late).await;
    assert_eq!(
        patience(&site, &first, late + WAIT - 1).await,
        Patience::HasToWait
    );
    assert_eq!(patience(&site, &first, late + WAIT).await, Patience::Waited);
}

#[tokio::test]
async fn an_attempt_is_of_its_client_its_sender_and_its_recipient() {
    let site = Site::open("greylist-key").await;
    let of = |client: &Client, sender, to: &[&str]| attempt(&site, client, sender, to);
    let known = client("198.51.100.7");
    wait(&site, &of(&known, SENDER, &[USER]), AT).await;
    let large = "mail-1.out.provider.example";
    wait(
        &site,
        &of(&named("192.0.2.1", large, false), None, &[USER]),
        AT,
    )
    .await;
    let v6 = client("2001:db8:0:1::1");
    wait(&site, &of(&v6, SENDER, &[USER]), AT).await;
    let line = "192-0-2-9.isp.example";
    wait(
        &site,
        &of(&named("192.0.2.9", line, true), SENDER, &[USER]),
        AT,
    )
    .await;

    let waited = [
        of(&known, Some("Sender@Example.NET"), &["User01@example.org"]),
        // From its network.
        of(&client("198.51.100.200"), SENDER, &[USER]),
        of(&client("2001:db8:0:1:ffff::1"), SENDER, &[USER]),
        // One of its recipients is enough.
        of(&known, SENDER, &["user02@example.org", USER]),
        // From another network, under the same name.
        of(
            &named("203.0.113.1", "mail-2.out.provider.example", false),
            None,
            &[USER],
        ),
        // The name of a line is that of nobody.
        of(&client("192.0.2.77"), SENDER, &[USER]),
    ];
    for (place, waited) in waited.iter().enumerate() {
        let found = patience(&site, waited, AT + WAIT).await;
        assert_eq!(found, Patience::Waited, "{place}");
    }
    let others = [
        of(&known, None, &[USER]),
        of(&known, Some("other@example.net"), &[USER]),
        of(&known, SENDER, &["user02@example.org"]),
        of(&client("203.0.113.7"), SENDER, &[USER]),
        of(&client("2001:db8:0:2::1"), SENDER, &[USER]),
        of(
            &named("203.0.113.1", "a.provider.example", false),
            None,
            &[USER],
        ),
        // Two labels are the least a name stands for others with.
        of(&named("203.0.113.9", "isp.example", false), SENDER, &[USER]),
        of(
            &named("203.0.113.9", "203-0-113-9.isp.example", true),
            SENDER,
            &[USER],
        ),
    ];
    for (place, other) in others.iter().enumerate() {
        let found = patience(&site, other, AT + WAIT).await;
        assert_eq!(found, Patience::HasToWait, "{place}");
    }

    // A client that came back is its address, and not its network.
    take(&site, &waited[0], AT + WAIT).await;
    let neighbour = of(&client("198.51.100.8"), None, &["user03@example.org"]);
    let found = patience(&site, &neighbour, AT + WAIT).await;
    assert_eq!(found, Patience::HasToWait);
}

#[tokio::test]
async fn the_first_recipients_of_a_message_are_remembered() {
    let site = Site::open("greylist-many").await;
    let all: Vec<_> = (0..100)
        .map(|user| format!("user{user}@example.org"))
        .collect();
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    let many = attempt(&site, &client("198.51.100.7"), SENDER, &all);
    wait(&site, &many, AT).await;
    let most = u32::try_from(GREYLIST_RECIPIENTS_MAX).expect("a few");
    assert_eq!(rows(&site).await, (most, 0));
}

/// Writes `count` attempts from networks of their own, `each` from one.
async fn flood(site: &Site, count: u32, each: u32, now: i64) {
    for number in 0..count {
        let network = 0x0b00_0000 + ((number / each) << 8);
        let address = std::net::Ipv4Addr::from_bits(network + number % 200);
        let to = format!("user{number}@example.org");
        let one = attempt(site, &client(&address.to_string()), None, &[&to]);
        let noted = one.note_wait(site.store(), now);
        noted.await.expect("journaled");
        if (number as usize).is_multiple_of(JOURNAL_PENDING_ROWS_MAX / 2) {
            site.commit().await;
        }
    }
    site.commit().await;
}

#[tokio::test]
async fn a_network_past_its_share_forgets_nothing_and_has_nobody_new_wait() {
    let site = Site::open("greylist-share").await;
    let oldest = attempt(&site, &client("11.0.0.1"), SENDER, &[USER]);
    wait(&site, &oldest, AT - 1).await;
    let share = GREYLIST_ATTEMPTS_PER_NETWORK_MAX;
    let next = attempt(&site, &client("11.0.0.2"), SENDER, &["next@example.org"]);
    flood(&site, share - 2, share, AT).await;
    assert_eq!(patience(&site, &next, AT).await, Patience::HasToWait);
    flood(&site, share - 1, share, AT).await;
    // Nobody passes before the first of them could.
    let first = AT - 1 + WAIT;
    assert_eq!(patience(&site, &next, first - 1).await, Patience::HasToWait);
    assert_eq!(patience(&site, &next, first).await, Patience::NoRoom);
    // Those that are written past it are of messages judged before.
    flood(&site, 5 * share, 5 * share, AT + 1).await;
    assert_eq!(rows(&site).await, (WRITTEN_PER_NETWORK, 0));
    assert_eq!(patience(&site, &oldest, AT).await, Patience::HasToWait);
    assert_eq!(patience(&site, &oldest, AT + WAIT).await, Patience::Waited);
    // Nobody else has less room for it.
    let of_another = attempt(&site, &client("192.0.2.1"), SENDER, &[USER]);
    let found = patience(&site, &of_another, AT).await;
    assert_eq!(found, Patience::HasToWait);
    // The share is there again with the time.
    let after = AT + 1 + milliseconds(GREYLIST_ATTEMPT_RETENTION);
    assert_eq!(patience(&site, &next, after).await, Patience::HasToWait);
    wait(&site, &next, after).await;
    let found = patience(&site, &next, after + WAIT).await;
    assert_eq!(found, Patience::Waited);

    // Of an IPv6 subscriber, all its networks.
    let of_subscriber = |number: u32| {
        let address = format!("2001:db8:7:{number:x}::1");
        attempt(&site, &client(&address), SENDER, &[USER])
    };
    for number in 0..share {
        let noted = of_subscriber(number).note_wait(site.store(), after).await;
        noted.expect("journaled");
    }
    site.commit().await;
    let found = patience(&site, &of_subscriber(share), after + WAIT).await;
    assert_eq!(found, Patience::NoRoom);
}

/// How many of `count` messages, each with a sender of its own, are taken in each
/// of twelve tries five minutes apart, in the same order. Their rows are in the
/// table after each `batch` of them, and no try makes the client known.
async fn queue_of(site: &Site, count: u32, batch: u32) -> Vec<u32> {
    let mut taken = Vec::new();
    for round in 0..12 {
        let now = AT + round * 5 * 60 * 1000;
        let mut passed = 0;
        for number in 0..count {
            let sender = format!("list+{number}@example.net");
            let one = attempt(site, &client("198.51.100.7"), Some(&sender), &[USER]);
            let at = now + i64::from(number);
            match patience(site, &one, at).await {
                Patience::HasToWait => one.note_wait(site.store(), at).await.expect("journaled"),
                _ => passed += 1,
            }
            if number % batch == batch - 1 {
                site.commit().await;
            }
        }
        site.commit().await;
        taken.push(passed);
    }
    taken
}

/// Whatever its size, a queue goes through at its second try.
#[tokio::test]
async fn a_queue_larger_than_the_share_goes_through() {
    let share = GREYLIST_ATTEMPTS_PER_NETWORK_MAX;
    for (count, batch) in [
        (share, 1),
        (share + 1, 1),
        (120, 1),
        (120, 10),
        (300, 50),
        // All judged before any is in the table.
        (300, 300),
    ] {
        let site = Site::open(&format!("greylist-queue-{count}-{batch}")).await;
        let taken = queue_of(&site, count, batch).await;
        println!("a queue of {count}, written by {batch}: taken at each try {taken:?}");
        assert_eq!(taken[0], 0);
        assert!(taken[1..].iter().all(|taken| *taken == count), "{taken:?}");
    }
}

/// A program that never comes back has none of its messages taken, however many it
/// brings at once.
#[tokio::test]
async fn a_flood_that_never_comes_back_has_nothing_taken() {
    for each in [1, GREYLIST_RECIPIENTS_MAX] {
        let site = Site::open(&format!("greylist-flood-{each}")).await;
        for number in 0..1_000 {
            let to: Vec<_> = (0..each)
                .map(|user| format!("user{number}-{user}@example.org"))
                .collect();
            let to: Vec<_> = to.iter().map(String::as_str).collect();
            let sender = format!("s{number}@spam.example");
            let one = attempt(&site, &client("203.0.113.9"), Some(&sender), &to);
            let at = AT + i64::from(number);
            let found = patience(&site, &one, at).await;
            assert_eq!(found, Patience::HasToWait, "{number}");
            one.note_wait(site.store(), at).await.expect("journaled");
            if number % 25 == 24 {
                site.commit().await;
            }
        }
    }
}

/// The maintenance deletes no attempt that may still count, whatever the clock did:
/// the mark of the store, which it prunes by, is then not the clock that dates them.
#[tokio::test]
async fn a_sender_waits_once_whatever_the_clock_did() {
    const HOUR: i64 = 3_600_000;
    let mut waited = Vec::new();
    for (what, ahead_at_first, step) in [
        ("no step", 0, 0),
        ("a host suspended for 30 minutes", 0, HOUR / 2),
        ("a host suspended for 2 hours", 0, 2 * HOUR),
        ("a host suspended for 3 days", 0, 72 * HOUR),
        ("a host suspended for 40 days", 0, 40 * 24 * HOUR),
        (
            "first started 3 days ahead, then set right",
            72 * HOUR,
            -72 * HOUR,
        ),
        ("set back by an hour and a half", 0, -HOUR * 3 / 2),
    ] {
        let site = Site::open("greylist-mark").await;
        let clock = site.clock();
        clock.set(AT + ahead_at_first);
        maintain(&site).await;
        clock.set(clock.now_unix_ms() + step);
        let honest = attempt(&site, &client("198.51.100.7"), SENDER, &[USER]);
        let (mut waits, mut taken) = (0, 0);
        // A try every 30 minutes for two days.
        for _ in 0..96 {
            let at = clock.now_unix_ms();
            match patience(&site, &honest, at).await {
                Patience::HasToWait => {
                    waits += 1;
                    wait(&site, &honest, at).await;
                }
                _ => {
                    taken += 1;
                    take(&site, &honest, at).await;
                }
            }
            for _ in 0..3 {
                clock.elapse(Duration::from_secs(600));
                maintain(&site).await;
            }
        }
        println!("{what}: deferred {waits} times of 96, taken {taken}");
        waited.push((what, waits));
    }
    assert!(waited.iter().all(|(_, waits)| *waits == 1), "{waited:?}");
}

/// A neighbour that fills the share of the network between two tries.
#[tokio::test]
async fn a_noisy_neighbour_has_nobody_wait_for_ever() {
    let to: Vec<_> = (0..GREYLIST_RECIPIENTS_MAX)
        .map(|user| format!("user{user}@example.org"))
        .collect();
    let to: Vec<_> = to.iter().map(String::as_str).collect();
    for is_first in [true, false] {
        let site = Site::open(&format!("greylist-neighbour-{is_first}")).await;
        let honest = attempt(&site, &client("198.51.100.7"), SENDER, &[USER]);
        let mut waits = 0;
        // Two days and a half, one try an hour.
        for round in 0..60 {
            let now = AT + round * 3_600_000;
            if (is_first || round > 0) && patience(&site, &honest, now).await == Patience::HasToWait
            {
                waits += 1;
                wait(&site, &honest, now).await;
            }
            for number in 0..13 {
                let sender = format!("s{round}-{number}@spam.example");
                let one = attempt(&site, &client("198.51.100.99"), Some(&sender), &to);
                if patience(&site, &one, now + 1_000).await == Patience::HasToWait {
                    let noted = one.note_wait(site.store(), now + 1_000).await;
                    noted.expect("journaled");
                }
            }
            site.commit().await;
        }
        println!("beside a noisy neighbour a sender waits {waits} times of 60");
        // Once more when its first attempt is past its time.
        assert!(waits <= 2, "{waits}");
    }
}

/// What a clock that was a year ahead wrote holds nobody, once it is right.
#[tokio::test]
async fn a_clock_that_was_ahead_has_nobody_wait_until_its_date() {
    let ahead = AT + 365 * 86_400_000;
    let honest = client("198.51.100.7");
    for is_pruned in [false, true] {
        let site = Site::open(&format!("greylist-clock-{is_pruned}")).await;
        let one = attempt(&site, &honest, SENDER, &[USER]);
        wait(&site, &one, ahead).await;
        // Those of its network then do not count either.
        for number in 0..GREYLIST_ATTEMPTS_PER_NETWORK_MAX {
            let to = format!("user{number}@example.net");
            let other = attempt(&site, &honest, None, &[&to]);
            let noted = other.note_wait(site.store(), ahead).await;
            noted.expect("journaled");
        }
        let back = attempt(&site, &client("192.0.2.200"), None, &["user02@example.org"]);
        take(&site, &back, ahead).await;
        if is_pruned {
            maintain(&site).await;
            assert_eq!(rows(&site).await, (0, 0));
        }
        assert_eq!(patience(&site, &one, AT).await, Patience::HasToWait);
        wait(&site, &one, AT).await;
        assert_eq!(patience(&site, &one, AT + WAIT).await, Patience::Waited);
        // Nor is a client known until then.
        assert_eq!(patience(&site, &back, AT).await, Patience::HasToWait);
        take(&site, &back, AT).await;
        let kept = AT + milliseconds(GREYLIST_CLIENT_RETENTION);
        assert_eq!(patience(&site, &back, kept - 1).await, Patience::Known);
        assert_eq!(patience(&site, &back, kept).await, Patience::HasToWait);
    }
}

/// Of messages judged at the same time, one that came first sees what a later one
/// left.
#[tokio::test]
async fn a_row_of_the_same_moment_counts() {
    let site = Site::open("greylist-moment").await;
    let known = attempt(&site, &client("198.51.100.7"), SENDER, &[USER]);
    take(&site, &known, AT + 5_000).await;
    assert_eq!(patience(&site, &known, AT).await, Patience::Known);
    let one = attempt(&site, &client("203.0.113.7"), SENDER, &[USER]);
    wait(&site, &one, AT + 5_000).await;
    wait(&site, &one, AT).await;
    let first = AT + 5_000 + WAIT;
    assert_eq!(patience(&site, &one, first - 1).await, Patience::HasToWait);
    assert_eq!(patience(&site, &one, first).await, Patience::Waited);
}

/// Where one part of a name ends and the next begins is in the hash.
#[tokio::test]
async fn two_attempts_written_alike_are_two() {
    let site = Site::open("greylist-parts").await;
    let of = |sender, to| attempt(&site, &client("198.51.100.7"), Some(sender), &[to]);
    let one = of("a@example.net", "user01@example.org");
    let other = of("a@example.netuser", "01@example.org");
    assert_eq!(one.client, other.client);
    assert_ne!(one.names, other.names);
}

#[tokio::test]
async fn a_full_table_forgets_nobody_and_has_nobody_new_wait() {
    let site = Site::open("greylist-full").await;
    let before = attempt(&site, &client("192.0.2.1"), SENDER, &[USER]);
    wait(&site, &before, AT).await;
    let back = attempt(&site, &client("192.0.2.200"), None, &["user02@example.org"]);
    take(&site, &back, AT).await;
    let most = GREYLIST_ATTEMPTS_MAX + GREYLIST_ATTEMPTS_SPARE;
    // Twice as many: each part has more than it takes.
    flood(&site, 2 * most, 50, AT).await;
    let (attempts, clients) = rows(&site).await;
    assert!(attempts > GREYLIST_ATTEMPTS_MAX && attempts <= most);
    assert_eq!(clients, 1);

    let began = now();
    assert_eq!(patience(&site, &before, AT + WAIT).await, Patience::Waited);
    let late = attempt(&site, &client("203.0.113.7"), SENDER, &[USER]);
    assert_eq!(patience(&site, &late, AT + WAIT).await, Patience::NoRoom);
    let took = now() - began;
    let size = site.store().read(DatabaseName::Global, |connection| {
        connection.query_row(
            "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
            [],
            |row| row.get::<_, i64>(0),
        )
    });
    let size = size.await.expect("read");
    println!(
        "two looks at a greylist of {attempts} attempts took {took:?}; its database has {size} bytes"
    );
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert_eq!(patience(&site, &back, AT + WAIT).await, Patience::Known);

    // There is room again once they are past their time, before they are pruned.
    maintain(&site).await;
    site.clock().elapse(GREYLIST_ATTEMPT_RETENTION);
    let after = AT + milliseconds(GREYLIST_ATTEMPT_RETENTION);
    assert_eq!(patience(&site, &late, after).await, Patience::HasToWait);
    wait(&site, &late, after).await;
    let found = patience(&site, &late, after + WAIT).await;
    assert_eq!(found, Patience::Waited);

    let mut slices = 0;
    while rows(&site).await.0 > 1 {
        let before = rows(&site).await.0;
        maintain(&site).await;
        let left = rows(&site).await.0;
        assert!(left < before && before - left <= GREYLIST_ROWS_PER_PRUNE);
        slices += 1;
    }
    assert!(slices > 1);
    assert_eq!(rows(&site).await, (1, 1));
    site.clock().elapse(GREYLIST_CLIENT_RETENTION);
    maintain(&site).await;
    assert_eq!(rows(&site).await, (0, 0));
}

#[tokio::test]
async fn the_client_seen_longest_ago_leaves_first() {
    let site = Site::open("greylist-clients").await;
    let seen = |number: u32| {
        let address = std::net::Ipv4Addr::from_bits(0x0b00_0000 + number);
        attempt(&site, &client(&address.to_string()), None, &[])
    };
    let last = 2 * GREYLIST_CLIENTS_MAX;
    for number in 0..=last {
        let noted = seen(number)
            .note_taken(site.store(), AT + i64::from(number))
            .await;
        noted.expect("journaled");
        if (number as usize).is_multiple_of(JOURNAL_PENDING_ROWS_MAX / 2) {
            site.commit().await;
        }
    }
    site.commit().await;
    let (_, clients) = rows(&site).await;
    assert!(clients > GREYLIST_CLIENTS_MAX * 9 / 10 && clients <= GREYLIST_CLIENTS_MAX);
    let now = AT + i64::from(last);
    let nobody = attempt(&site, &client("203.0.113.7"), None, &[]);
    assert_ne!(patience(&site, &nobody, now).await, Patience::Known);
    assert_ne!(patience(&site, &seen(0), now).await, Patience::Known);
    assert_eq!(patience(&site, &seen(last), now).await, Patience::Known);
}

/// What the rows hold is a hash and times.
#[tokio::test]
async fn nothing_of_a_message_is_in_the_table() {
    let site = Site::open("greylist-names").await;
    let sender = named("198.51.100.7", "mail.provider.example", false);
    let one = attempt(&site, &sender, SENDER, &[USER]);
    wait(&site, &one, AT).await;
    take(&site, &attempt(&site, &sender, None, &[]), AT).await;
    let read = site.store().read(DatabaseName::Global, |connection| {
        let mut select = connection.prepare("SELECT name, network FROM spam_greylist")?;
        let rows = select.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
    });
    let rows = read.await.expect("read");
    assert_eq!(rows.len(), 2);
    for (name, network) in rows {
        assert_eq!(name.len(), Name::default().len());
        assert!(network.is_none_or(|network| network.len() == Name::default().len()));
        // The same without the key is another one.
        assert_ne!(name, [0; 16]);
    }
    // Another server gives it another name.
    let other = Site::open("greylist-names-other").await;
    assert_ne!(attempt(&other, &sender, SENDER, &[USER]), one);
    assert!(!format!("{one:?} {sender:?}").contains("provider"));
}
