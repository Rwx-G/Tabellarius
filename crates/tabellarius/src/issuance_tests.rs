//! The certificates and the directory together: which changes of the
//! directory make the job look for certificates again.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_acme::{
    Challenge, DEFAULT_DIRECTORY, DEFAULT_KEY_TYPE, Environment, Issuance, Settings,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_dns::LookupError;
use tabellarius_store::Store;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_tls::{Certificates, ClientTls, PolicyText, ServerTls};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::{Clock, ManualClock};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use crate::registry::{assemble, intents};

const AT: i64 = 1_796_515_200_000;

/// Long enough for the job to make a pass it was woken for.
const A_PASS: Duration = Duration::from_millis(200);

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn name(name: &str) -> DomainName {
    DomainName::parse(name).expect("a name")
}

fn address(address: &str) -> Address {
    Address::parse_typed(address).expect("an address")
}

/// The job reads the settings once in each pass. Without a contact it has
/// nothing to wait for, and sleeps longer than the test lasts: each pass
/// after the first is one a change of the host set caused.
#[tokio::test]
async fn a_domain_wakes_the_issuance_and_an_account_does_not() {
    let scratch = std::env::temp_dir().join(format!("tabellarius-issuance-{}", std::process::id()));
    let scratch = Scratch(scratch);
    let data = scratch.0.join("data");
    std::fs::create_dir_all(&data).expect("created");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
    let store = Store::open_with_intents(
        &data,
        test_master_keys(&scratch.0.join("credentials")).expect("KEK"),
        Arc::new(assemble().expect("registry")),
        Arc::new(intents().expect("handlers")),
        Arc::clone(&clock),
    );
    let store = Arc::new(store.await.expect("opened"));
    let server = HostSet::new(name("mail.example.com")).expect("short enough");
    let directory = Directory::load(server, Vec::new(), &store).await;
    let directory = directory.expect("loaded");

    let certificates = Arc::new(Certificates::default());
    let passes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&passes);
    let environment = Environment {
        store: Arc::clone(&store),
        lookup: Arc::new(|_| Box::pin(async { Err(LookupError::Absent) })),
        server: Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::clone(&clock),
            Arc::clone(&certificates),
        )),
        client: ClientTls::new(Arc::new(PolicyText::default), Arc::clone(&clock)),
        certificates,
        clock,
        settings: Arc::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Settings {
                contact: String::new(),
                directory: DEFAULT_DIRECTORY.to_owned(),
                key_type: DEFAULT_KEY_TYPE.name().to_owned(),
                dns_names: String::new(),
            }
        }),
        challenges: vec![Challenge::Http01],
        trust_anchors: None,
        attempted: Box::new(|_| {}),
        published: Arc::new(|_, _| unreachable!("no name is certified through the DNS")),
        alerts: Arc::new(RecordingAlerts::default()),
        open_alerts: Box::new(|_| Vec::new()),
    };
    let settings_changes = watch::Sender::new(0);
    let issuance = Issuance::load(environment, directory.hosts(), settings_changes.subscribe());
    let issuance = issuance.await.expect("loaded");
    let read = || passes.load(Ordering::Relaxed);
    let at_the_load = read();
    let job = tokio::spawn(issuance.run());
    let more_than = async |before: usize| {
        let waiting = async {
            while read() <= before {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(Duration::from_secs(30), waiting)
            .await
            .expect("the job makes a pass");
        sleep(A_PASS).await;
        read()
    };

    let at_the_start = more_than(at_the_load).await;
    let actor = || Actor::new(Principal::System);
    let domain = name("example.org");
    directory
        .create_domain(&store, actor(), AT, domain, None)
        .await
        .expect("added");
    let with_a_domain = more_than(at_the_start).await;

    let (first, second) = (address("user01@example.org"), address("user02@example.org"));
    for address in [&first, &second] {
        let created = directory.create_account(&store, actor(), AT, address.clone(), |_, _| Ok(()));
        assert!(created.await.expect("created").store_ready);
    }
    for change in [
        AccountChange::GrantSendAs(address("sales@example.org")),
        AccountChange::Suspend,
        AccountChange::Delete,
    ] {
        directory
            .change_account(&store, actor(), AT, second.clone(), change)
            .await
            .expect("changed");
    }
    sleep(A_PASS).await;
    assert_eq!(read(), with_a_domain, "an account woke the issuance");

    let domain = name("example.net");
    directory
        .create_domain(&store, actor(), AT, domain, None)
        .await
        .expect("added");
    more_than(with_a_domain).await;

    job.abort();
    let _ = job.await;
    directory.finish().await;
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
}
