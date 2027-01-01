use tabellarius_alert::AlertFamily;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::{Alert, AlertSink, UnsignedEffect};
use tabellarius_types::host::DomainName;

use super::*;
use hosted::{Hosted, MADE_AT, families, intents};

#[expect(dead_code, reason = "the tests of `smtp` use the rest")]
#[path = "../../../smtp/tests/hosted/mod.rs"]
mod hosted;

/// Mail may never come again that would tell that the alert is over.
#[tokio::test]
async fn a_confirmation_or_a_removal_ends_the_alert_of_an_unsigned_domain() {
    let name = format!("tabellarius-dkim-job-{}", std::process::id());
    let root = std::env::temp_dir().join(name);
    std::fs::create_dir_all(root.join("data")).expect("created");
    let clock = Arc::new(tabellarius_types::ManualClock::new(MADE_AT));
    let registry = families().family::<AlertFamily>().build();
    let store = Store::open_with_intents(
        root.join("data"),
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry.expect("a registry")),
        Arc::new(intents()),
        Arc::clone(&clock) as _,
    );
    let store = Arc::new(store.await.expect("opened"));
    let alerts = Alerts::load(&store, Arc::clone(&clock) as _).await;
    let alerts = Arc::new(alerts.expect("loaded"));
    let hosted = Hosted::load(&store).await;
    let domains = ["confirmed.example", "removed.example", "left.example"];
    for domain in domains {
        hosted.host(domain).await;
        alerts.raise(Alert::DomainUnsigned {
            domain: DomainName::parse(domain).expect("a name"),
            effect: UnsignedEffect::Leaves,
            has_waiting: false,
        });
    }
    let open = || alerts.open(AlertKind::DomainUnsigned).len();
    let only = async |count: usize| {
        let waited = async {
            while open() != count {
                sleep(Duration::from_millis(2)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(30), waited).await;
        waited.unwrap_or_else(|_| panic!("{} are open, not {count}", open()));
    };
    let signer = Signer::new(Arc::clone(&hosted.keys), Arc::clone(&alerts) as _);
    // Long enough that a change alone has it look.
    let job = tokio::spawn(keep_dkim_keys(
        Arc::clone(&hosted.keys),
        Arc::new(signer),
        Arc::clone(&alerts),
        Arc::clone(&store),
        hosted.directory.hosts(),
        clock,
        Duration::from_secs(3_600),
    ));
    hosted.create(domains[0]).await;
    hosted.confirm(domains[0]).await;
    only(2).await;
    let (actor, removed) = (Actor::new(Principal::System), domains[1]);
    let removed = DomainName::parse(removed).expect("a name");
    let removed = hosted
        .directory
        .remove_domain(&store, actor, MADE_AT, removed);
    removed.await.expect("removed");
    only(1).await;
    let left = DomainName::parse(domains[2]).expect("a name");
    let left = tabellarius_types::alert::AlertKey::domain_unsigned(&left);
    assert_eq!(alerts.open(AlertKind::DomainUnsigned), [left]);
    job.abort();
    let _ = std::fs::remove_dir_all(&root);
}
