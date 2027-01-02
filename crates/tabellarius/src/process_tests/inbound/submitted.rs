//! Mail submitted to a server that is killed: what it acknowledged is there
//! once, and what it counted is counted after its next start.

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;

use super::super::submission::{self, Application, Desk};
use super::*;

/// A kill lands within this time of the first message, but for the first one of
/// a data directory. Mail is accepted faster than its copies are made, and all
/// that is left over is made again for the look after each kill, which takes most
/// of the time of the loop.
const KILLED_WITHIN_MS: u64 = 250;
/// What a kill may take of the counts: what came within the time a journal
/// waits, and the time its commit takes on a slow disk.
const COUNTED_AFTER: Duration = Duration::from_secs(JOURNAL_COMMIT_INTERVAL.as_secs() * 2);
/// How long the first server of a data directory lives at least, so that it has
/// counts that must be there: those of the first message of each client, which
/// waits as long before the next.
const LIVES_AT_LEAST: Duration = Duration::from_secs(3);

const _: () = assert!(
    COUNTED_AFTER.as_millis() < LIVES_AT_LEAST.as_millis(),
    "no count is old enough at a kill"
);

/// What was acknowledged, when and for how many recipients.
type Acknowledged = Mutex<Vec<(Duration, usize)>>;

/// The body of message `number`.
fn body_in_loop(number: u64) -> String {
    let text = text_in_loop(number);
    let (_, body) = text.split_once("\r\n\r\n").expect("a header");
    body.to_owned()
}

/// Submits one message after another until the server is gone, and waits for
/// `after_the_first`.
async fn submit_all(
    client: &mut Application,
    ledger: &Ledger,
    acknowledged: &Acknowledged,
    after_the_first: Duration,
) -> Option<()> {
    let mut wait = after_the_first;
    loop {
        let number = ledger.next.fetch_add(1, Ordering::Relaxed);
        let sender = submission::SENDER;
        let text = format!(
            "Message-ID: <{number}@mail.example.net>\r\nFrom: <{sender}>\r\nSubject: Mail\r\n\r\n{}",
            body_in_loop(number)
        );
        let recipients = recipients_of(number).0;
        ledger.note(number, Known::Begun);
        client.begin(recipients).await?;
        ledger.note(number, Known::UnderWay);
        let reply = client.say(&on_the_wire(&text)).await?;
        assert!(reply.starts_with("250 "), "{reply}");
        ledger.note(number, Known::Acknowledged);
        let at = now();
        {
            let mut acknowledged = acknowledged.lock().expect("no client panicked");
            acknowledged.push((at, recipients.len()));
        }
        sleep(std::mem::take(&mut wait)).await;
    }
}

/// The recipients the data directory of `site` counts.
fn counted(site: &Site) -> usize {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
        let sql = "SELECT coalesce(sum(recipients), 0) FROM sending_counts";
        let count: i64 = store
            .read(DatabaseName::Queue, move |reader| {
                reader.query_row(sql, [], |row| row.get(0))
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        usize::try_from(count).expect("a count")
    })
}

/// NFR-11, for the mail that is submitted.
#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn submitted_mail_survives_forced_kills() {
    let kills = count(KILLS, DEFAULT_KILLS);
    let mut rng = seeded("submitted mail");
    let (mut total, mut counted_in_all, mut kill) = (Seen::default(), 0, 0);
    while kill < kills {
        let site = Site::new();
        let desk = Arc::new(Desk::open(&site, ""));
        let accounts = add_users(&site);
        let mut server = site.serve();
        server.wait_ready();
        let secret = submission::add_the_shop(&site);
        server.stop();
        let ledger = Arc::new(Ledger::default());
        let acknowledged = Arc::new(Acknowledged::default());
        let (mut seen, mut at_least) = (Seen::default(), 0);
        let until = kills.min(kill + KILLS_PER_DIRECTORY);
        while kill < until {
            let after = Duration::from_millis(rng.below(KILLED_WITHIN_MS));
            let is_first = kill.is_multiple_of(KILLS_PER_DIRECTORY);
            let at_least_for = if is_first {
                LIVES_AT_LEAST
            } else {
                Duration::ZERO
            };
            let after = at_least_for + after;
            println!("kill {kill}: after {after:?}");
            let mut server = site.serve();
            server.wait_ready();
            let clients: Vec<_> = (0..PEERS)
                .map(|_| {
                    let (desk, secret) = (Arc::clone(&desk), secret.clone());
                    let (ledger, acknowledged) = (Arc::clone(&ledger), Arc::clone(&acknowledged));
                    std::thread::spawn(move || {
                        current_thread().block_on(async {
                            if let Some(mut client) = desk.sign_in(&secret).await {
                                let wait = at_least_for;
                                submit_all(&mut client, &ledger, &acknowledged, wait).await;
                            }
                        });
                    })
                })
                .collect();
            std::thread::sleep(after);
            let killed_at = now();
            server.signal(Signal::KILL);
            let (status, log) = server.wait_exit();
            for client in clients {
                client.join().expect("a client");
            }
            assert_eq!(status.signal(), Some(Signal::KILL.as_raw()), "{log}");
            assert!(!log.contains("not stored"), "{log}");

            let mut acknowledged = acknowledged.lock().expect("no client panicked");
            let old = acknowledged
                .drain(..)
                .filter(|(at, _)| *at + COUNTED_AFTER <= killed_at);
            at_least += old.map(|(_, recipients)| recipients).sum::<usize>();
            let counted = counted(&site);
            assert!(counted >= at_least, "{counted} counted, {at_least} sent");
            let found = found_in(&site.data(), &accounts);
            total.in_the_fan_out += usize::from(found.open_records > 0);
            seen = ledger.check(&found.mail(), body_in_loop);
            kill += 1;
        }
        counted_in_all += at_least;
        total.add(&seen);
    }
    println!(
        "submitted mail: {kill} kills, {} messages acknowledged and there; {} cut in their text \
         or before the answer are there, {} are not; {} kills left a record with copies to make; \
         {counted_in_all} recipients had to be counted, and were",
        total.acknowledged, total.committed, total.lost, total.in_the_fan_out
    );
    assert!(
        total.acknowledged > 0 && total.committed + total.lost > 0 && counted_in_all > 0,
        "no kill landed in a message, or none left a count that is old enough"
    );
}
