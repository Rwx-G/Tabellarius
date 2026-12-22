//! What a peer is answered for each kind of address the directory knows.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::sync::Arc;

use scratch::Scratch;
use support::{NOW_UNIX_MS, Stage};
use tabellarius_audit::AuditFamily;
use tabellarius_directory::{
    AccountChange, CreateAccountStore, Directory, DirectoryFamily, Resolution, Snapshot,
};
use tabellarius_smtp::{Recipient, resolve};
use tabellarius_store::{IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::AccountId;

const TAKEN: &str = "250 2.1.5";

fn name(text: &str) -> DomainName {
    DomainName::parse_typed(text).expect("a domain name")
}

fn address(text: &str) -> Address {
    Address::parse_typed(text).expect("an address")
}

fn operator() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

/// The directory of a server, over a store.
struct Site {
    scratch: Scratch,
    directory: Directory,
}

impl Site {
    async fn new(test: &str, mail_host: &str) -> Self {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .build()
            .expect("a registry");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .build()
            .expect("a handler");
        let scratch = Scratch::open_with(std::env::temp_dir(), test, registry, intents).await;
        let server = HostSet::new(name(mail_host)).expect("short enough");
        let directory = Directory::load(server, Vec::new(), &scratch.store)
            .await
            .expect("loaded");
        Self { scratch, directory }
    }

    async fn domain(&self, domain: &str) {
        self.directory
            .create_domain(
                &self.scratch.store,
                operator(),
                NOW_UNIX_MS,
                name(domain),
                None,
            )
            .await
            .expect("a domain");
    }

    async fn account(&self, text: &str) -> AccountId {
        self.directory
            .create_account(&self.scratch.store, operator(), NOW_UNIX_MS, address(text))
            .await
            .expect("an account")
            .id
    }

    async fn change(&self, text: &str, change: AccountChange) {
        self.directory
            .change_account(
                &self.scratch.store,
                operator(),
                NOW_UNIX_MS,
                address(text),
                change,
            )
            .await
            .expect("changed");
    }

    async fn alias(&self, text: &str, targets: &[&str]) {
        let targets = targets.iter().map(|target| address(target)).collect();
        self.directory
            .create_alias(
                &self.scratch.store,
                operator(),
                NOW_UNIX_MS,
                address(text),
                targets,
            )
            .await
            .expect("an Alias");
    }

    /// The code the peer gets for `recipient`, and the account and the tag
    /// its message is delivered with when it is taken.
    async fn answer(&self, recipient: &str) -> (String, Option<(AccountId, Option<String>)>) {
        let stage = Stage::new(self.scratch.store.spool().clone());
        let snapshot: Arc<Snapshot> = self.directory.snapshot();
        stage.resolve_with(move |local_part, domain| resolve(&snapshot, local_part, domain));
        let heard = stage
            .say(&format!(
                "EHLO a\r\nMAIL FROM:<> SMTPUTF8\r\nRCPT TO:<{recipient}>\r\nDATA\r\n.\r\n"
            ))
            .await;
        let delivered = heard.delivered.first().map(|message| {
            let [Recipient { address, tag, .. }] = message.envelope.recipients.as_slice() else {
                panic!("one recipient: {message:?}");
            };
            assert_eq!(address, recipient);
            (message.envelope.account, tag.clone())
        });
        let code = heard.codes()[3].clone();
        assert_eq!(delivered.is_some(), code == TAKEN, "{recipient}: {code}");
        (code, delivered)
    }

    #[track_caller]
    fn assert_kind(&self, recipient: &str, kind: fn(&Resolution) -> bool) {
        let (local_part, domain) = match recipient.rsplit_once('@') {
            Some((local_part, domain)) => (local_part, Some(domain)),
            None => (recipient, None),
        };
        let found = resolve(&self.directory.snapshot(), local_part, domain);
        assert!(kind(&found), "{recipient}: {found:?}");
    }
}

#[tokio::test]
async fn each_kind_of_address_has_its_reply() {
    let site = Site::new("directory-kinds", "mail.example.org").await;
    site.domain("example.org").await;
    site.domain("caf\u{e9}.example").await;
    let first = site.account("user01@example.org").await;
    let second = site.account("user02@example.org").await;
    let other = site.account("user01@caf\u{e9}.example").await;
    for closed in ["closed1@example.org", "closed2@example.org"] {
        site.account(closed).await;
    }
    site.alias("one@example.org", &["user02@example.org"]).await;
    site.alias(
        "several@example.org",
        &["user01@example.org", "user02@example.org"],
    )
    .await;
    site.alias(
        "gone@example.org",
        &["closed1@example.org", "closed2@example.org"],
    )
    .await;
    site.alias(
        "mix@example.org",
        &["closed1@example.org", "user02@example.org"],
    )
    .await;
    site.alias(
        "large-mix@example.org",
        &[
            "user01@example.org",
            "closed1@example.org",
            "user02@example.org",
        ],
    )
    .await;
    site.change("closed1@example.org", AccountChange::Delete)
        .await;
    site.change("closed2@example.org", AccountChange::Delete)
        .await;
    site.change("user02@example.org", AccountChange::Suspend)
        .await;

    const CLOSED: &str = "550 5.2.1";
    const LATER: &str = "451 4.3.0";
    const UNKNOWN: &str = "550 5.1.1";
    const NO_RELAY: &str = "550 5.7.1";
    for (recipient, code, account, tag) in [
        ("user01@example.org", TAKEN, Some(first), None),
        ("USER01@Example.ORG", TAKEN, Some(first), None),
        ("\"user01\"@example.org", TAKEN, Some(first), None),
        // Suspended.
        ("user02@example.org", TAKEN, Some(second), None),
        ("closed1@example.org", CLOSED, None, None),
        ("one@example.org", TAKEN, Some(second), None),
        ("several@example.org", LATER, None, None),
        ("gone@example.org", CLOSED, None, None),
        ("mix@example.org", TAKEN, Some(second), None),
        ("large-mix@example.org", LATER, None, None),
        ("user01+Shop@example.org", TAKEN, Some(first), Some("Shop")),
        ("one+Shop@example.org", TAKEN, Some(second), Some("Shop")),
        ("closed1+Shop@example.org", CLOSED, None, None),
        ("nobody+Shop@example.org", UNKNOWN, None, None),
        ("nobody@example.org", UNKNOWN, None, None),
        // The domain is after the last at sign.
        ("\"user01@example.net\"@example.org", UNKNOWN, None, None),
        ("user01@caf\u{e9}.example", TAKEN, Some(other), None),
        ("user01@xn--caf-dma.example", TAKEN, Some(other), None),
        ("nobody@caf\u{e9}.example", UNKNOWN, None, None),
        ("abuse@example.org", TAKEN, Some(first), None),
        ("user01@example.net", NO_RELAY, None, None),
        ("user01@sub.example.org", NO_RELAY, None, None),
        ("user01@[192.0.2.1]", NO_RELAY, None, None),
        ("\"user01@example.org\"@example.net", NO_RELAY, None, None),
    ] {
        let expected = account.map(|account| (account, tag.map(str::to_owned)));
        let answered = site.answer(recipient).await;
        assert_eq!(answered, (code.to_owned(), expected), "{recipient}");
    }

    // A Catch-all takes what nothing else knows, and nothing else.
    site.directory
        .set_catch_all(
            &site.scratch.store,
            operator(),
            NOW_UNIX_MS,
            name("example.org"),
            address("user02@example.org"),
        )
        .await
        .expect("a Catch-all");
    for (recipient, code, account) in [
        ("nobody@example.org", TAKEN, Some(second)),
        ("user01@example.org", TAKEN, Some(first)),
        ("closed1@example.org", CLOSED, None),
        ("nobody@caf\u{e9}.example", UNKNOWN, None),
        ("nobody@example.net", NO_RELAY, None),
    ] {
        let answered = site.answer(recipient).await;
        let expected = account.map(|account| (account, None));
        assert_eq!(answered, (code.to_owned(), expected), "{recipient}");
    }
    // One whose account is closed takes nothing.
    site.change("user02@example.org", AccountChange::Delete)
        .await;
    let answered = site.answer("nobody@example.org").await;
    assert_eq!(answered, (UNKNOWN.to_owned(), None));
}

#[tokio::test]
async fn postmaster_without_a_domain_is_that_of_one_hosted_domain() {
    let later = || ("451 4.3.0".to_owned(), None);
    let taken = |account| (TAKEN.to_owned(), Some((account, None)));

    // In the domain of the mail host, though another one comes before it.
    let site = Site::new("postmaster-hosted", "mail.example.org").await;
    for recipient in ["postmaster", "PostMaster"] {
        site.assert_kind(recipient, |found| matches!(found, Resolution::NoPostmaster));
        assert_eq!(site.answer(recipient).await, later(), "no Hosted domain");
    }
    site.domain("a.example").await;
    let first = site.account("user01@a.example").await;
    assert_eq!(site.answer("postmaster").await, taken(first), "the first");
    site.domain("example.org").await;
    site.assert_kind("postmaster", |found| {
        matches!(found, Resolution::NoPostmaster)
    });
    assert_eq!(site.answer("postmaster").await, later(), "nobody there yet");
    let own = site.account("user01@example.org").await;
    assert_eq!(site.answer("postmaster").await, taken(own));
    assert_eq!(site.answer("PostMaster").await, taken(own));
    site.change("user01@example.org", AccountChange::Delete)
        .await;
    assert_eq!(site.answer("postmaster").await, later(), "closed");

    // The domain of the mail host is not hosted: the first one, in order.
    let site = Site::new("postmaster-elsewhere", "mail.example.net").await;
    site.domain("example.org").await;
    site.account("user01@example.org").await;
    site.domain("a.example").await;
    let first = site.account("user01@a.example").await;
    assert_eq!(site.answer("postmaster").await, taken(first));
}
