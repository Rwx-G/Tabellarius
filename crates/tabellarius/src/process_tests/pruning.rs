//! The old changes of every account, which the shipped server prunes: it
//! finds the accounts in its directory, one after the other.

use tabellarius_store::{MailboxFamily, MailboxName, MailboxOp, MailboxRole};

use super::*;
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
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
        [first, second]
    });
    site.hand_over();

    // Nobody signs in and no mail comes: what opens an account is its turn.
    let mut server = site.serve();
    server.wait_ready();
    for open in 1..=accounts.len() {
        wait_until("the next account has its turn", || {
            let status = site.administer(&["status"]);
            status.contains(&format!("account databases  {open} open\n"))
        });
    }
    server.stop();
    let copy = copy_of(&site);
    current_thread().block_on(async {
        let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
        // The stop may have come within the turn of the last one.
        assert_eq!(changes(&store, accounts[0]).await, 0);
        store.close().await.expect("closed");
    });
}
