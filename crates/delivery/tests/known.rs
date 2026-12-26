//! Whom a User writes to is known to the spam filter, from the message sent to
//! the copy of the answer.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{
    Delivery, Destination, FanOut, OutgoingMail, OutgoingOrigin, Receipt, ReceivedMail, Reception,
};
use tabellarius_directory::Directory;
use tabellarius_pim::PimFamily;
use tabellarius_spam::{
    AlignedBy, AuthorProof, Cause, Compute, Decision, Filter, KnownCorrespondents, Layers, Mail,
    Refusals, Score, ServerFindings, ServerLayer, ServerReport, ServerRound, Standing, Thresholds,
    VerdictRecord,
};
use tabellarius_store::{Batch, DatabaseName, Store, WhichMessage};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::AccountId;
use tabellarius_types::{Clock, SystemClock};
use tokio::time::{sleep, timeout};

mod support;

use support::{add_account, envelope, start};

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(60);
const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);

/// Gives each message 40 points and the same proof.
struct Proves(AuthorProof);

impl ServerLayer for Proves {
    const NAME: &'static str = "proves";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let report = ServerReport::new().signal("points", Score::points(40), None);
        Ok(report.author_proof(self.0))
    }
}

/// Removed on drop.
struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The deliveries of a server whose filter finds `proof` in every message.
fn reception(store: &Arc<Store>, directory: &Arc<Directory>, proof: AuthorProof) -> Reception {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(Proves(proof)))
        .protected_by(KnownCorrespondents::new(store));
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let delivery = Delivery::with_filter(Arc::clone(&clock), filter, Arc::new(()));
    Reception::new(clock, Arc::new(delivery), Arc::clone(directory))
}

/// Commits what sending a message to `recipient` commits.
async fn writes_to(store: &Store, account: AccountId, recipient: &str) {
    let text = format!("To: {recipient}\r\nSubject: Lunch\r\n\r\nAt noon?\r\n");
    let sent = OutgoingMail {
        origin: OutgoingOrigin::UserSubmission,
        sender: Some("user01@example.org"),
        recipients: &[recipient.to_owned()],
        bytes: text.as_bytes(),
        message: &tabellarius_mime::read(text.as_bytes()),
    };
    let actor = Actor::new(Principal::Account(account));
    let mut batch = Batch::new(actor, Origin::User, AT);
    for op in sent.correspondents() {
        batch.push::<PimFamily>(op);
    }
    assert!(!batch.is_empty());
    tabellarius_pim::carry(&mut batch);
    let committed = store.submit(DatabaseName::Account(account), batch).await;
    committed.expect("committed");
}

/// The proof is that of the message as it came: the filter of the next run
/// would find another one.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_to_a_message_is_protected_though_its_copies_wait_for_a_restart() {
    let name = format!("tabellarius-known-{}", std::process::id());
    let root = Root(std::env::temp_dir().join(name));
    let (store, directory) = start(&root.0, Arc::new(SystemClock)).await;
    let directory = Arc::new(directory);
    let writer = add_account(&store, &directory, AT, "user01").await;
    let other = add_account(&store, &directory, AT, "user02").await;
    writes_to(&store, writer, "Friend@example.net").await;

    let text = "Message-ID: <1@example.net>\r\nFrom: friend@example.net\r\n\r\nYes\r\n";
    let mail = ReceivedMail {
        session: None,
        envelope: envelope(text.len()),
        destinations: vec![Destination {
            accounts: vec![other, writer],
            tag: None,
        }],
        received_at_unix_ms: AT,
        text: move || Cursor::new(text),
        refusals: Refusals::Made,
        may_be_stored: Box::new(|| true),
    };
    let before = reception(&store, &directory, ALIGNED);
    let received = before.receive(&store, mail).await;
    assert!(matches!(received, Ok(Receipt::Recorded(_))), "{received:?}");
    before.finish().await;
    directory.finish().await;
    drop((before, directory));
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");

    let (store, directory) = start(&root.0, Arc::new(SystemClock)).await;
    let after = reception(&store, &Arc::new(directory), AuthorProof::NotAligned);
    let are_made = async {
        let flows = async || store.owned_flows::<FanOut>(None).await.expect("read");
        while !flows().await.is_empty() {
            sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        () = after.run(&store, &NoAlerts, Duration::from_millis(10)) => {
            unreachable!("it never ends")
        }
        made = timeout(WAIT, are_made) => made.expect("the copies are made"),
    }
    for (account, decision, standing) in [
        (writer, Decision::Inbox, Standing::Known(ALIGNED)),
        (other, Decision::Junk, Standing::NotKnown),
    ] {
        let which = WhichMessage::Identifier("1@example.net".to_owned());
        let found = store.judged_messages(account, which).await.expect("read");
        let verdict = found[0].verdict.as_deref().expect("judged");
        let verdict = VerdictRecord::from_bytes(verdict).expect("a verdict");
        assert_eq!(verdict.decision, decision);
        assert_eq!(verdict.standing, Some(standing));
        assert_eq!(verdict.is_protected, decision == Decision::Inbox);
    }
}
