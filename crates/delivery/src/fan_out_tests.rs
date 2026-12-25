//! The fan-out one pass or one turn at a time, and with more open records
//! than it remembers. What it promises as a whole is tested from outside, in
//! `tests/fan_out.rs`.

use std::io::Cursor;
use std::path::PathBuf;

use tabellarius_spam::Refusals;
use tabellarius_store::{DatabaseName, Hanging};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    FAN_OUT_RETRY_MAX, FAN_OUTS_REMEMBERED_MAX, INBOUND_OPEN_RECORDS_MAX,
};

use super::*;
use crate::flows::tests::record as other_record;
use crate::reception::{Destination, Receipt, ReceivedMail, Reception};

#[path = "../tests/support/mod.rs"]
#[expect(dead_code, reason = "the integration tests use the rest")]
mod support;

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(120);

/// A server with two accounts, whose fan-out nobody runs.
struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    accounts: [AccountId; 2],
    /// Records the messages, and shares nothing else with `fan_outs`.
    reception: Reception,
    fan_outs: FanOuts,
    alerts: RecordingAlerts,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(label: &str) -> Self {
        let name = format!("tabellarius-fan-outs-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = support::start(&root, clock.clone()).await;
        let accounts = [
            support::add_account(&store, &directory, AT, "user01").await,
            support::add_account(&store, &directory, AT, "user02").await,
        ];
        let (directory, delivery) = (Arc::new(directory), Delivery::new(clock.clone()));
        let delivery = Arc::new(delivery);
        Self {
            root,
            store,
            accounts,
            reception: Reception::new(clock.clone(), Arc::clone(&delivery), Arc::clone(&directory)),
            fan_outs: FanOuts::new(clock.clone(), delivery, directory),
            clock,
            alerts: RecordingAlerts::default(),
        }
    }

    /// A record for both accounts.
    async fn record(&self) -> InboundId {
        const TEXT: &[u8] = b"Subject: Hello\r\n\r\nAt noon\r\n";
        let mail = ReceivedMail {
            envelope: support::envelope(TEXT.len()),
            destinations: vec![Destination {
                accounts: self.accounts.to_vec(),
                tag: None,
            }],
            received_at_unix_ms: AT,
            text: || Cursor::new(TEXT),
            refusals: Refusals::Made,
            may_be_stored: Box::new(|| true),
        };
        match self.reception.receive(&self.store, mail).await {
            Ok(Receipt::Recorded(record)) => record,
            other => panic!("not recorded: {other:?}"),
        }
    }

    async fn pass(&self) -> Result<(), StoreError> {
        self.fan_outs.pass(&self.store, &self.alerts).await
    }

    /// Whether a pass gives a turn to the one record there is.
    async fn has_a_turn(&self) -> bool {
        self.pass().await.expect("read");
        let is_known = self.fan_outs.flows().known() == 1;
        self.fan_outs.flows().clear();
        is_known
    }

    /// The flow of `record`, with its first turn.
    async fn flow(&self, record: InboundId) -> Flow {
        self.fan_outs.flows().add_new(record);
        self.fan_outs.flows().next(Line::New).await
    }

    fn last_end(&self, record: InboundId) -> LastEnd {
        self.fan_outs.tries().last_end(record)
    }
}

/// They have a turn together, and are counted: what an earlier run said of
/// one of them goes.
#[tokio::test(flavor = "multi_thread")]
async fn the_records_past_those_remembered_wait_together() {
    let site = Site::new("past").await;
    for number in 0..FAN_OUTS_REMEMBERED_MAX {
        let mut tries = site.fan_outs.tries();
        tries.see(other_record(number), Duration::ZERO);
    }
    let record = site.record().await;
    let tamper = async |sql: &str| {
        let tampered = site.store.tamper(DatabaseName::Queue, sql).await;
        tampered.expect("open");
    };
    tamper("ALTER TABLE store_intents RENAME TO away").await;
    assert!(site.pass().await.is_err());
    tamper("ALTER TABLE away RENAME TO store_intents").await;
    assert!(site.has_a_turn().await, "the pass that failed gave it none");
    assert!(!site.has_a_turn().await, "it had one");
    site.clock.elapse(FAN_OUT_RETRY_MAX);
    assert!(site.has_a_turn().await);
    assert_eq!(site.alerts.raised(), []);

    site.clock.elapse(INBOUND_WAIT_ALERT);
    let of_record = AlertKey::intent_open(FanOut::KIND, &record.to_string());
    assert!(!site.alerts.cleared().contains(&of_record));
    site.pass().await.expect("read");
    let counted = Alert::InboundRecordsWait { unnamed: 1 };
    assert_eq!(site.alerts.raised(), [counted]);
    assert!(site.alerts.cleared().contains(&of_record));
}

/// The other accounts of the record wait until other records had their turn.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_ends_with_a_copy_that_took_all_its_time() {
    let site = Site::new("turn").await;
    let hung = Hanging::AccountBlobs(site.accounts[0]);
    site.store.hang(hung).expect("open");
    let record = site.record().await;
    let mut flow = site.flow(record).await;
    let runs_out = async {
        while site.store.stopped(hung).expect("open") == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        site.clock.elapse(FAN_OUT_COPY_TIME_MAX);
    };
    let turn = async { tokio::join!(site.fan_outs.turn(&site.store, &mut flow), runs_out).0 };
    let turn = timeout(WAIT, turn).await.expect("it ends");
    assert!(matches!(turn, Ok(Turn::GoesOn)));
    assert_eq!(flow.after, Some(site.accounts[0]));
    assert_eq!(flow.cause, Some(Cause::TooLong));
    assert_eq!(site.last_end(record), LastEnd::None, "it is known now");

    let turn = site.fan_outs.turn(&site.store, &mut flow).await;
    assert!(matches!(turn, Ok(Turn::GoesOn)));
    assert_eq!(flow.after, Some(site.accounts[1]));
    site.store.answer(hung).expect("open");
    site.fan_outs.stop_copies().await;
}

/// A pass may serve a record before the reception says that it was accepted.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_remembered_of_a_record_that_ended() {
    let site = Site::new("ended").await;
    let record = site.record().await;
    let mut flow = site.flow(record).await;
    let turn = site.fan_outs.turn(&site.store, &mut flow).await;
    assert!(matches!(turn, Ok(Turn::Done)));
    site.fan_outs.end(&site.alerts, record);
    site.fan_outs.flows().forget(record);
    let change = site.fan_outs.gauge().change().await;
    site.fan_outs.begin(record, change);
    let mut flow = site.fan_outs.flows().next(Line::New).await;
    let turn = site.fan_outs.turn(&site.store, &mut flow).await;
    assert!(matches!(turn, Ok(Turn::Gone)));
    assert_eq!(site.last_end(record), LastEnd::Unknown);
}

/// The number of open records is what `queue.db` has at the pass; a message
/// that was refused since the one before is no less a reason.
#[tokio::test(flavor = "multi_thread")]
async fn an_alert_says_that_mail_for_several_accounts_is_put_off() {
    let site = Site::new("full").await;
    let clears = || {
        let cleared = site.alerts.cleared();
        let full = AlertKey::inbound_records_full();
        cleared.iter().filter(|key| **key == full).count()
    };
    let full = || Alert::InboundRecordsFull;
    let open = async |count: u64| {
        let sql = format!(
            "DELETE FROM inbound_records;
             INSERT INTO inbound_records (id, accepted_at, body, envelope)
             WITH RECURSIVE counter(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counter)
             SELECT 'record ' || n, 0, 'body ' || n, x'' FROM counter LIMIT {count}"
        );
        let tampered = site.store.tamper(DatabaseName::Queue, sql).await;
        tampered.expect("open");
    };
    assert!(site.fan_outs.has_room());
    open(INBOUND_OPEN_RECORDS_MAX - 1).await;
    site.pass().await.expect("read");
    assert_eq!((site.alerts.raised(), clears()), (vec![], 1));
    assert!(site.fan_outs.has_room());

    open(INBOUND_OPEN_RECORDS_MAX).await;
    site.pass().await.expect("read");
    assert_eq!((site.alerts.raised(), clears()), (vec![full()], 1));
    assert!(!site.fan_outs.has_room());

    open(INBOUND_OPEN_RECORDS_MAX - 1).await;
    site.pass().await.expect("read");
    assert_eq!((site.alerts.raised(), clears()), (vec![full(), full()], 1));
    site.pass().await.expect("read");
    assert_eq!((site.alerts.raised(), clears()), (vec![full(), full()], 2));
}

/// Its copies are made all the same: the message was accepted.
#[test]
fn findings_this_build_cannot_read_are_those_of_nothing() {
    let nothing = ServerFindings::default();
    for bytes in [vec![], vec![u8::MAX, 1], vec![1]] {
        assert_eq!(findings_of(other_record(1), &Findings(bytes)), nothing);
    }
    let report = tabellarius_spam::ServerReport::new().file_to_junk("listed", None);
    let found = ServerFindings::of_one_layer("lists", report);
    let bytes = found.to_bytes().expect("encoded");
    assert_eq!(findings_of(other_record(1), &Findings(bytes)), found);
}
