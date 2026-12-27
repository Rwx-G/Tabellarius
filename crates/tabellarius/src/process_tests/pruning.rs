//! The old changes of every account, which the shipped server prunes: it
//! finds the accounts in its directory, one after the other.

use tabellarius_directory::AccountChange;
use tabellarius_spam::learning::Learner;
use tabellarius_store::{MailboxFamily, MailboxName, MailboxOp, MailboxRole};
use tabellarius_types::limits::MAINTENANCE_INTERVAL;
use tokio::sync::Notify;

use super::*;
use crate::spam::{silence_the_stopped, teachers};
use crate::supervisor::account_after;

const COUNT_CHANGES: &str = "SELECT count(*) FROM changelog";

async fn changes(store: &Store, account: AccountId) -> i64 {
    let count = store.read(DatabaseName::Account(account), |reader| {
        reader.query_row(COUNT_CHANGES, [], |row| row.get(0))
    });
    count.await.expect("read")
}

/// An account at `address`, whose Archive got another name long ago.
async fn account_with_an_old_change(
    store: &Arc<Store>,
    directory: &Directory,
    address: Address,
) -> AccountId {
    let actor = Actor::new(Principal::System);
    let created = directory.create_account(store, actor.clone(), 0, address, |_, _| Ok(()));
    let account = created.await.expect("created").id;
    let mailboxes = store.mailboxes(account).await.expect("read");
    let mut mailboxes = mailboxes.iter();
    let archive = mailboxes.find(|found| found.role == Some(MailboxRole::Archive));
    let name = MailboxName::parse("Old mail").expect("a name");
    let rename = MailboxOp::rename_mailbox(archive.expect("every account has it").id, name);
    let mut batch = Batch::new(actor, Origin::System, 0);
    batch.push::<MailboxFamily>(rename);
    let renamed = store.submit(DatabaseName::Account(account), batch).await;
    renamed.expect("renamed");
    account
}

#[test]
fn the_server_prunes_the_old_changes_of_every_account_it_has() {
    let site = Site::new();
    site.configure("");
    let accounts = current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store).await;
        let directory = directory.expect("loaded");
        assert_eq!(account_after(&directory, None), None);
        let domain = DomainName::parse(DOMAIN).expect("a name");
        let actor = Actor::new(Principal::System);
        let added = directory.create_domain(&store, actor, 0, domain.clone(), None);
        added.await.expect("added");
        let address = |name| Address::new(name, domain.clone()).expect("an address");
        let first = account_with_an_old_change(&store, &directory, address("user01")).await;
        // The ids of accounts that were destroyed are not given again.
        let destroyed = "UPDATE sqlite_sequence SET seq = seq + 5 WHERE name = 'accounts'";
        let skipped = store.tamper(DatabaseName::Global, destroyed).await;
        skipped.expect("skipped");
        let second = account_with_an_old_change(&store, &directory, address("user02")).await;
        assert!(second.allocated().get() > first.allocated().get() + 1);

        assert_eq!(account_after(&directory, None), Some(first));
        assert_eq!(account_after(&directory, Some(first)), Some(second));
        assert_eq!(account_after(&directory, Some(second)), None);
        assert!(changes(&store, first).await > 0);
        // A closed account keeps its turn, and teaches the filter of nobody else, nor
        // does one that is suspended. Whoever has to know is told.
        assert_eq!(teachers(&directory), [first, second]);
        let reading = Arc::new(Delivery::new(Arc::new(SystemClock)));
        let learner = Learner::new(Arc::clone(&store), reading, || 1, |_, _| ());
        let (learner, forgot) = (Arc::new(learner), Arc::new(Notify::new()));
        silence_the_stopped(&directory, &learner, &forgot);
        drop(learner);
        let actor = Actor::new(Principal::System);
        for (change, open, is_told) in [
            (AccountChange::Suspend, vec![first], true),
            (AccountChange::Resume, vec![first, second], false),
        ] {
            let changed =
                directory.change_account(&store, actor.clone(), 0, address("user02"), change);
            changed.await.expect("changed");
            assert_eq!(teachers(&directory), open);
            let told = tokio::time::timeout(Duration::ZERO, forgot.notified()).await;
            assert_eq!(told.is_ok(), is_told);
        }
        let closed = AccountChange::Delete;
        let closed = directory.change_account(&store, actor, 0, address("user02"), closed);
        closed.await.expect("closed");
        assert_eq!(teachers(&directory), [first]);
        assert_eq!(account_after(&directory, Some(first)), Some(second));
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
        [first, second]
    });
    site.hand_over();

    // Nobody signs in and no mail comes: what prunes an account is its turn,
    // of which each round of the maintenance has one. Its files can be looked
    // at once the server ended, so a machine that is slow gets longer runs.
    let rounds = u32::try_from(accounts.len() + 1).expect("few");
    let shortest = MAINTENANCE_INTERVAL * rounds;
    let is_pruned = [1, 2, 4].into_iter().any(|times| {
        let mut server = site.serve();
        server.wait_ready();
        std::thread::sleep(shortest * times);
        server.stop();
        let copy = copy_of(&site);
        current_thread().block_on(async {
            let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
            let mut left = 0;
            for account in accounts {
                left += changes(&store, account).await;
            }
            store.close().await.expect("closed");
            left == 0
        })
    });
    assert!(is_pruned, "some old changes are still there");
}
