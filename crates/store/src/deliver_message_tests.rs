//! `DeliverMessage` in the store: what its `prepare` refuses, what bounds
//! the choice of a thread, and the change log. What a delivery gives whole
//! is tested in the crate `delivery`.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::peer::OriginalClient;

use crate::deliver_message::{THREAD_CANDIDATES_MAX, THREAD_OF};
use crate::test_families::{create_test_account, test_master_keys};
use crate::{
    Batch, DatabaseName, DeliveredMessage, KeyringFamily, MailboxError, MailboxFamily, MailboxOp,
    MessageFields, MessageMetadata, NewMessage, OpFailure, OpFamily, Registry, SequenceFamily,
    Store, StoreError,
};

const AT: i64 = 1_796_515_200_000;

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

fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

fn database() -> DatabaseName {
    DatabaseName::Account(account())
}

impl Site {
    /// A store with one account, which has no Mailbox yet.
    async fn open(label: &str) -> Self {
        let name = format!("tabellarius-deliver-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let data = root.join("data");
        std::fs::create_dir_all(&data).expect("created");
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<MailboxFamily>()
            .build()
            .expect("families");
        let keys = test_master_keys(&root.join("credentials")).expect("the test KEK");
        let clock = Arc::new(ManualClock::new(AT));
        let store = Store::open(data, keys, Arc::new(registry), clock)
            .await
            .expect("opened");
        create_test_account(&store, account())
            .await
            .expect("created");
        Self {
            root,
            store: Some(store),
        }
    }

    fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    async fn submit(&self, op: MailboxOp) -> Result<Option<DeliveredMessage>, StoreError> {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::Delivery, AT + 5);
        batch.push::<MailboxFamily>(op);
        let committed = self.store().submit(database(), batch).await?;
        Ok(match committed.op::<MailboxFamily>(0) {
            Some(MailboxOp::DeliverMessage(delivery)) => delivery.place(),
            _ => None,
        })
    }

    async fn deliver(&self) -> Result<DeliveredMessage, StoreError> {
        self.deliver_with(None, Vec::new()).await
    }

    async fn deliver_with(
        &self,
        message_id: Option<&str>,
        answers: Vec<String>,
    ) -> Result<DeliveredMessage, StoreError> {
        let message = self.message(message_id, answers).await?;
        let place = self.submit(MailboxOp::deliver_message(message)).await?;
        Ok(place.expect("a prepared delivery has a place"))
    }

    async fn message(
        &self,
        message_id: Option<&str>,
        answers: Vec<String>,
    ) -> Result<NewMessage, StoreError> {
        let blob = self
            .store()
            .write_account_blob(account(), &b"Subject: x\r\n"[..])
            .await?;
        Ok(NewMessage {
            blob,
            received_at_unix_ms: AT,
            client: OriginalClient::default(),
            metadata: MessageMetadata::fit(MessageFields {
                message_id: message_id.map(str::to_owned),
                ..MessageFields::default()
            }),
            answers,
        })
    }

    /// The rows of `sql`, whose parameters, if any, are null.
    async fn rows(&self, sql: impl Into<String>) -> Vec<Vec<String>> {
        let sql = sql.into();
        self.store()
            .read(database(), move |connection| {
                let mut statement = connection.prepare(&sql)?;
                let columns = statement.column_count();
                statement
                    .raw_query()
                    .mapped(|row| {
                        (0..columns)
                            .map(|index| {
                                row.get::<_, rusqlite::types::Value>(index)
                                    .map(|value| match value {
                                        rusqlite::types::Value::Text(text) => text,
                                        rusqlite::types::Value::Integer(number) => {
                                            number.to_string()
                                        }
                                        other => format!("{other:?}"),
                                    })
                            })
                            .collect()
                    })
                    .collect()
            })
            .await
            .expect("read")
    }

    /// The steps SQLite takes for `sql`: a time would depend on the machine.
    async fn plan(&self, sql: &str) -> Vec<String> {
        let plan = self.rows(format!("EXPLAIN QUERY PLAN {sql}")).await;
        plan.into_iter().map(|step| step[3].clone()).collect()
    }
}

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(test);
}

#[track_caller]
fn refusal(outcome: Result<impl std::fmt::Debug, StoreError>) -> MailboxError {
    match outcome.expect_err("refused") {
        StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } => *source.downcast().expect("an error of the family"),
        other => panic!("another failure: {other}"),
    }
}

#[test]
fn an_account_without_mailboxes_takes_no_message() {
    run(async {
        let site = Site::open("no-mailboxes").await;
        assert!(matches!(
            refusal(site.deliver().await),
            MailboxError::NoMailboxes
        ));
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        site.deliver().await.expect("delivered");
    });
}

/// `UIDNEXT` is announced, so it must stay a value a UID can have.
#[test]
fn a_mailbox_gives_no_uid_past_the_last_one() {
    run(async {
        let site = Site::open("uids").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        site.store()
            .tamper(database(), "UPDATE mailboxes SET uid_next = 4294967294")
            .await
            .expect("changed");
        let last = site.deliver().await.expect("delivered");
        assert_eq!(last.uid, u32::MAX - 1);
        assert!(matches!(
            refusal(site.deliver().await),
            MailboxError::UidsExhausted
        ));
        let count = site.rows("SELECT count(*) FROM messages").await;
        assert_eq!(count, [["1"]]);
    });
}

/// What is not known of the client is not made up.
#[test]
fn a_message_keeps_what_is_known_of_its_client() {
    run(async {
        let site = Site::open("client").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        let addresses = [None, Some("192.0.2.7"), Some("2001:db8::7")];
        for address in addresses.map(|text| text.map(|text| text.parse().expect("an address"))) {
            for helo in [None, Some("client.example.net".to_owned())] {
                let client = OriginalClient { address, helo };
                let mut message = site.message(None, Vec::new()).await.expect("written");
                message.client = client.clone();
                let place = site.submit(MailboxOp::deliver_message(message)).await;
                let id = place.expect("delivered").expect("prepared").id;
                let stored = site.store().message(account(), id).await;
                assert!(stored.expect("read").expect("it is there").client == client);
            }
        }
    });
}

/// Whoever reads an op from a log can build one, but not submit it.
#[test]
fn a_delivery_read_from_a_log_is_not_a_new_one() {
    run(async {
        let site = Site::open("decoded").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        for sample in MailboxFamily::golden_samples() {
            if matches!(sample, MailboxOp::DeliverMessage(_)) {
                assert!(matches!(
                    refusal(site.submit(sample).await),
                    MailboxError::DeliveredAlready
                ));
            }
        }
    });
}

#[test]
fn the_debug_form_of_a_delivery_tells_nothing_of_the_message() {
    const TOLD: &str = "whisper";
    run(async {
        let site = Site::open("debug").await;
        let message = site.message(Some(TOLD), vec![TOLD.to_owned()]).await;
        let op = MailboxOp::deliver_message(message.expect("written"));
        let form = format!("{op:?}");
        assert!(!form.contains(TOLD), "{form}");
        assert!(form.contains("answers: 1"), "{form}");
    });
}

/// Each identifier is one lookup in the transaction of the delivery.
#[test]
fn so_many_identifiers_are_looked_up_and_no_more() {
    run(async {
        let site = Site::open("candidates").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        let named = site.deliver_with(Some("known"), Vec::new()).await;
        let thread = named.expect("delivered").thread;
        for (before, joins) in [
            (THREAD_CANDIDATES_MAX - 1, true),
            (THREAD_CANDIDATES_MAX, false),
        ] {
            let mut answers: Vec<String> = (0..before).map(|number| number.to_string()).collect();
            answers.push("known".to_owned());
            let reply = site.deliver_with(None, answers).await.expect("delivered");
            assert_eq!(reply.thread == thread, joins, "after {before} others");
        }
    });
}

#[test]
fn each_identifier_costs_one_search_of_an_index() {
    run(async {
        let site = Site::open("plan").await;
        assert_eq!(
            site.plan(THREAD_OF).await,
            [
                "SEARCH messages USING INDEX messages_by_message_id (header_message_id=? AND base_subject=?)"
            ]
        );
    });
}

/// What a client shows first. A sort would read every row of the Mailbox.
#[test]
fn a_page_of_a_mailbox_by_date_is_read_in_the_order_of_an_index() {
    run(async {
        let site = Site::open("by-date").await;
        let page = "SELECT message_id FROM memberships WHERE mailbox_id = ?1
                    ORDER BY received_at DESC, message_id DESC LIMIT 50";
        assert_eq!(
            site.plan(page).await,
            ["SEARCH memberships USING COVERING INDEX memberships_by_date (mailbox_id=?)"]
        );
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        site.deliver().await.expect("delivered");
        assert_eq!(
            site.rows("SELECT received_at FROM memberships").await,
            [[AT.to_string()]]
        );
    });
}

#[test]
fn a_keyword_is_kept_in_lower_case_alone() {
    run(async {
        let site = Site::open("keywords").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        site.deliver().await.expect("delivered");
        for (keyword, is_taken) in [("$seen", true), ("$Seen", false)] {
            let sql = format!("INSERT INTO keywords SELECT id, '{keyword}' FROM messages");
            let outcome = site.store().tamper(database(), sql).await;
            assert_eq!(outcome.is_ok(), is_taken, "{keyword}: {outcome:?}");
        }
    });
}

#[test]
fn each_delivery_enters_the_change_log() {
    run(async {
        let site = Site::open("changelog").await;
        site.submit(MailboxOp::create_role_mailboxes(1))
            .await
            .expect("created");
        let first = site.deliver_with(Some("known"), Vec::new()).await;
        let first = first.expect("delivered");
        let reply = site.deliver_with(None, vec!["known".to_owned()]).await;
        let reply = reply.expect("delivered");
        assert_eq!(reply.thread, first.thread);
        let entries = site
            .rows(
                "SELECT type, object_id, change, seq, changed_at FROM changelog
                 ORDER BY seq, type",
            )
            .await;
        let entry = |place: &DeliveredMessage, kind: &str, id: NonZeroU64, change: &str| {
            [
                kind.to_owned(),
                id.to_string(),
                change.to_owned(),
                place.modseq.to_string(),
                (AT + 5).to_string(),
            ]
        };
        let of = |place: &DeliveredMessage, thread_change| {
            [
                entry(place, "Email", place.id.allocated(), "created"),
                entry(place, "Mailbox", place.mailbox.allocated(), "updated"),
                entry(place, "Thread", place.thread.allocated(), thread_change),
            ]
        };
        assert_eq!(
            entries,
            [of(&first, "created"), of(&reply, "updated")].concat()
        );
    });
}
