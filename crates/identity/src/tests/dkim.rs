//! The DKIM keys over a real store: what each change makes of them, what it is
//! refused for, what signs at every moment, and what a start finds.

use std::task::{Context, Waker};

use tabellarius_crypto::DkimKey;
use tabellarius_types::dkim::{DkimKeyType, Selector};
use tabellarius_types::limits::{
    DKIM_OPEN_DOMAINS_MAX, DKIM_RETIRED_KEYS_MAX, DKIM_RETIRED_RECORD_KEPT,
};
use tabellarius_types::utc::Utc;

use super::*;
use crate::{DkimKeyShown, DkimKeyState, DkimRefusal, DkimSigning, WaitingKeys};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const KEPT_MS: i64 = DKIM_RETIRED_RECORD_KEPT.as_millis() as i64;
const OTHER: &str = "example.net";

type Keys = Result<Vec<DkimKeyShown>, ChangeError>;

impl Server {
    async fn make(&self) -> Keys {
        self.dkim
            .create(&self.store, peer(), AT, domain(DOMAIN))
            .await
    }

    async fn rotate(&self, at: i64) -> Keys {
        self.dkim
            .rotate(&self.store, peer(), at, domain(DOMAIN))
            .await
    }

    async fn waiting(&self) -> Result<WaitingKeys, ChangeError> {
        self.dkim.waiting(&self.store, domain(DOMAIN)).await
    }

    async fn confirm(&self, at: i64) -> Keys {
        let waiting = self.waiting().await?;
        self.dkim
            .confirm(&self.store, peer(), at, waiting, true)
            .await
    }

    async fn discard(&self) -> Keys {
        self.dkim
            .discard(&self.store, peer(), AT, domain(DOMAIN))
            .await
    }

    async fn import(&self, name: &str, key: DkimKey) -> Result<Changed, ChangeError> {
        let store = &self.store;
        let name = selector(name);
        self.dkim
            .import(store, peer(), AT, domain(DOMAIN), name, key)
            .await
    }

    async fn forget(&self) {
        let forgotten = self.dkim.forget_removed(&self.store, AT).await;
        forgotten.expect("forgotten");
    }

    /// The keys of `name`, each as its selector and its state.
    async fn keys_of(&self, name: &str) -> Vec<(String, &'static str)> {
        let shown = self.shown(name).await;
        let shown = shown.into_iter();
        shown
            .map(|key| (key.selector.to_string(), key.state.name()))
            .collect()
    }

    async fn shown(&self, name: &str) -> Vec<DkimKeyShown> {
        let name = domain(name);
        let shown = self.dkim.shown(&self.store, vec![name.clone()]).await;
        shown.expect("read").remove(&name).expect("hosted")
    }

    async fn signing(&self, name: &str) -> DkimSigning {
        let signing = self.dkim.signing(&self.store, &domain(name)).await;
        signing.expect("read")
    }

    /// The selectors [`DOMAIN`] signs with, each of a key that is the one of
    /// its record.
    async fn sign_with(&self) -> Vec<String> {
        let signers = match self.signing(DOMAIN).await {
            DkimSigning::With(signers) | DkimSigning::Partly { signers, .. } => signers,
            DkimSigning::NotHosted | DkimSigning::NoKey { .. } | DkimSigning::NoneOpens { .. } => {
                return Vec::new();
            }
        };
        let shown = self.shown(DOMAIN).await;
        for signer in signers.iter() {
            let key = shown.iter().find(|key| key.selector == signer.selector);
            let record = key.expect("shown").record.value().to_owned();
            assert_eq!(signer.key.public_key().record_text(), record);
        }
        let signers = signers.iter();
        signers.map(|signer| signer.selector.to_string()).collect()
    }
}

fn selector(text: &str) -> Selector {
    Selector::parse(text).expect("a selector")
}

fn key(key_type: DkimKeyType) -> DkimKey {
    DkimKey::generate(key_type).expect("generated")
}

fn named_as(keys: &[DkimKeyShown]) -> Vec<&str> {
    keys.iter().map(|key| key.selector.as_str()).collect()
}

#[track_caller]
fn refused<T>(outcome: Result<T, ChangeError>) -> DkimRefusal {
    match outcome.map(drop) {
        Err(ChangeError::Refused(Refusal::Dkim(refusal))) => refusal,
        other => panic!("{other:?}"),
    }
}

const FIRST: [&str; 2] = ["tab20261206-ed25519", "tab20261206-rsa"];
const SECOND: [&str; 2] = ["tab20261206-2-ed25519", "tab20261206-2-rsa"];

#[tokio::test]
async fn new_keys_wait_with_their_records_and_sign_once_confirmed() {
    let site = Site::new("dkim-create");
    let server = site.first_start().await;
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoKey { has_waiting: false }
    ));
    let made = server.make().await.expect("made");
    assert_eq!(named_as(&made), FIRST);
    for key in &made {
        assert_eq!(key.state, DkimKeyState::Waiting);
        assert!(key.is_usable);
        let name = format!("{}._domainkey.{DOMAIN}", key.selector);
        assert_eq!(key.record.name(), name);
        let tag = format!("v=DKIM1; k={}; p=", key.key_type);
        assert!(key.record.value().starts_with(&tag));
    }
    assert_eq!(server.shown(DOMAIN).await, made);
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoKey { has_waiting: true }
    ));
    assert!(server.make().await.expect("nothing to do").is_empty());
    assert_eq!(server.shown(DOMAIN).await, made);
    server.stop().await;

    let server = site.start().await;
    let waiting = server.waiting().await.expect("they wait");
    let names: Vec<_> = waiting.probes().into_iter().map(|(name, _)| name).collect();
    let records = made.iter().map(|key| key.record.name());
    assert_eq!(names, records.collect::<Vec<_>>());
    let confirmed = server.confirm(AT).await.expect("confirmed");
    assert_eq!(named_as(&confirmed), FIRST);
    assert!(
        confirmed
            .iter()
            .all(|key| key.state == DkimKeyState::Signing)
    );
    assert_eq!(server.shown(DOMAIN).await, confirmed);
    assert_eq!(server.sign_with().await, FIRST);
    assert!(server.make().await.expect("nothing to do").is_empty());
    let none = DkimRefusal::NoneWaits {
        domain: domain(DOMAIN),
    };
    assert_eq!(refused(server.confirm(AT).await), none);
    assert_eq!(refused(server.discard().await), none);
    server.stop().await;
}

#[tokio::test]
async fn a_rotation_lets_the_old_keys_sign_until_it_is_confirmed() {
    let site = Site::new("dkim-rotate");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let new = server.rotate(AT).await.expect("rotated");
    assert_eq!(named_as(&new), SECOND);
    assert_eq!(server.sign_with().await, FIRST);
    let waits = DkimRefusal::Waits {
        domain: domain(DOMAIN),
    };
    for what in ["confirm", "discard"] {
        assert!(waits.to_string().contains(what));
    }
    assert_eq!(refused(server.rotate(AT).await), waits);

    let discarded = server.discard().await.expect("discarded");
    assert_eq!(named_as(&discarded), SECOND);
    assert_eq!(server.sign_with().await, FIRST);
    server.rotate(AT).await.expect("rotated");

    let changed = server.confirm(AT + DAY_MS).await.expect("confirmed");
    assert_eq!(named_as(&changed), [SECOND, FIRST].concat());
    let until = DkimKeyState::Retired {
        record_until_unix_ms: AT + DAY_MS + KEPT_MS,
    };
    for key in &changed {
        let is_old = FIRST.contains(&key.selector.as_str());
        let expected = if is_old { until } else { DkimKeyState::Signing };
        assert_eq!((key.state, key.is_usable), (expected, !is_old));
    }
    assert_eq!(server.sign_with().await, SECOND);
    let shown = server.shown(DOMAIN).await;
    assert_eq!(shown.len(), 4);
    assert!(changed.iter().all(|key| shown.contains(key)));
    // Their private keys are gone with the change that retired them.
    let sealed = "dkim_keys WHERE sealed_key IS NOT NULL OR key_generation IS NOT NULL";
    assert_eq!(server.count(sealed).await, 2);
    server.stop().await;
}

#[tokio::test]
async fn a_key_is_made_of_each_type_that_lacks() {
    let site = Site::new("dkim-beside");
    let server = site.first_start().await;
    let imported = server.import("Modoboa", key(DkimKeyType::Rsa)).await;
    assert_eq!(imported.expect("stored"), Changed::Made);
    assert_eq!(server.sign_with().await, ["Modoboa"]);
    let made = server.make().await.expect("made");
    assert_eq!(named_as(&made), FIRST[..1]);
    server.confirm(AT).await.expect("confirmed");
    assert_eq!(
        server.keys_of(DOMAIN).await,
        [
            (FIRST[0].to_owned(), "signing"),
            ("Modoboa".to_owned(), "signing")
        ]
    );
    server.stop().await;
}

/// The selectors of the keys made instead are those of the ones looked for.
#[tokio::test]
async fn only_the_keys_whose_records_were_looked_for_sign() {
    let site = Site::new("dkim-changed");
    let server = site.first_start().await;
    server.make().await.expect("made");
    let looked_for = server.waiting().await.expect("they wait");
    server.discard().await.expect("discarded");
    let others = server.make().await.expect("made");
    assert_eq!(named_as(&others), FIRST);
    let confirmed = server
        .dkim
        .confirm(&server.store, peer(), AT, looked_for, true)
        .await;
    let changed = DkimRefusal::Changed {
        domain: domain(DOMAIN),
    };
    assert_eq!(refused(confirmed), changed);
    assert_eq!(server.shown(DOMAIN).await, others);
    server.stop().await;
}

#[tokio::test]
async fn so_many_retired_keys_are_kept_until_their_records_may_go() {
    let site = Site::new("dkim-retired");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let types = DkimKeyType::ALL.len();
    let rotations = i64::try_from(DKIM_RETIRED_KEYS_MAX / types).expect("a few");
    for day in 1..=rotations {
        let at = AT + day * DAY_MS;
        server.rotate(at).await.expect("rotated");
        server.confirm(at).await.expect("confirmed");
    }
    let count = DKIM_RETIRED_KEYS_MAX + types;
    assert_eq!(server.shown(DOMAIN).await.len(), count);
    let first_may_go = AT + DAY_MS + KEPT_MS;
    let from_unix_ms = match refused(server.rotate(first_may_go).await) {
        DkimRefusal::TooManyRetired { from_unix_ms, .. } => from_unix_ms,
        other => panic!("{other:?}"),
    };
    let told = refused(server.rotate(first_may_go).await).to_string();
    assert!(told.contains(&Utc(from_unix_ms).to_string()), "{told}");
    assert!(from_unix_ms > first_may_go);
    assert_eq!(server.shown(DOMAIN).await.len(), count);

    let new = server.rotate(from_unix_ms).await.expect("rotated");
    let shown = server.shown(DOMAIN).await;
    assert_eq!(shown.len(), count, "two went and two came");
    assert!(new.iter().all(|key| shown.contains(key)));
    assert!(
        !shown
            .iter()
            .any(|key| FIRST.contains(&key.selector.as_str()))
    );
    server.stop().await;
}

/// A key that signs is retired one day, so it takes its room from the start.
#[tokio::test]
async fn an_import_leaves_room_for_the_key_once_it_is_retired() {
    let site = Site::new("dkim-import-room");
    let server = site.first_start().await;
    let insert = |number: usize| {
        format!(
            "INSERT INTO dkim_keys
                 (domain, selector, type, bits, public_key, state, created_at, retired_at)
             VALUES (1, 'old{number}', 'rsa', 2048, x'00', 'retired', {AT}, {AT});"
        )
    };
    let retired: String = (0..DKIM_RETIRED_KEYS_MAX).map(insert).collect();
    server.store.tamper(GLOBAL, retired).await.expect("written");
    let refused = refused(server.import("s1", key(DkimKeyType::Ed25519)).await);
    assert!(matches!(refused, DkimRefusal::TooManyRetired { .. }));
    server.stop().await;
}

#[tokio::test]
async fn a_record_the_dns_has_no_room_for_refuses_the_change() {
    let site = Site::new("dkim-long");
    let server = site.first_start().await;
    // The names of the certificates have room, those of the records have not.
    let long = [
        &"a".repeat(60),
        &"b".repeat(60),
        &"c".repeat(60),
        "de.example.org",
    ];
    let long = format!("{}{}", "d".repeat(30), long.join("."));
    let long = domain(&long[30..]);
    let room = DomainName::MAX_LEN - long.as_str().len();
    server.host(long.as_str()).await;
    let name = selector(&["x".repeat(20), "y".repeat(room - 20)].join("."));
    let imported = server
        .dkim
        .import(
            &server.store,
            peer(),
            AT,
            long.clone(),
            name,
            key(DkimKeyType::Ed25519),
        )
        .await;
    assert!(matches!(refused(imported), DkimRefusal::NameTooLong(_)));
    assert_eq!(server.keys_of(long.as_str()).await, []);
    server.stop().await;
}

#[tokio::test]
async fn an_import_keeps_its_selector_and_takes_the_place_of_nothing() {
    let site = Site::new("dkim-import");
    let server = site.first_start().await;
    let file = include_str!("../../../crypto/tests/fixtures/dkim-keys.txt");
    let (_, file) = file.split_once("== rsa-2048-pkcs1\n").expect("there");
    let (file, _) = file.split_once("== ").expect("another follows");
    let same = || DkimKey::from_pem(file.as_bytes()).expect("a key");
    assert_eq!(
        server.import("Modoboa", same()).await.expect("stored"),
        Changed::Made
    );
    assert_eq!(server.sign_with().await, ["Modoboa"]);
    let entries = server.count("audit_entries").await;
    assert_eq!(
        server.import("modoboa", same()).await.expect("there"),
        Changed::AsItWas
    );
    assert_eq!(server.count("audit_entries").await, entries);

    let taken = server.import("MODOBOA", key(DkimKeyType::Ed25519)).await;
    let taken = refused(taken);
    assert!(matches!(taken, DkimRefusal::SelectorTaken { .. }));
    assert!(taken.to_string().contains("MODOBOA"), "{taken}");
    let signs = refused(server.import("s2", key(DkimKeyType::Rsa)).await);
    assert!(
        matches!(&signs, DkimRefusal::Signs { selector, .. } if selector.as_str() == "Modoboa")
    );
    assert!(signs.to_string().contains("Modoboa"), "{signs}");

    // Retired, it is still that key.
    server.rotate(AT).await.expect("rotated");
    server.confirm(AT).await.expect("confirmed");
    let before = server.shown(DOMAIN).await;
    assert_eq!(
        server.import("Modoboa", same()).await.expect("there"),
        Changed::AsItWas
    );
    assert_eq!(server.shown(DOMAIN).await, before);
    server.stop().await;
}

#[tokio::test]
async fn a_domain_that_goes_takes_its_keys_and_comes_back_without_any() {
    let site = Site::new("dkim-removed");
    let server = site.first_start().await;
    server.host(OTHER).await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let made = server
        .dkim
        .create(&server.store, peer(), AT, domain(OTHER))
        .await;
    made.expect("made");
    assert_eq!(server.sign_with().await, FIRST);

    server
        .remove_domain(DOMAIN)
        .await
        .expect("nothing holds it");
    let gone = DkimRefusal::NotHosted {
        domain: domain(DOMAIN),
    };
    for refusal in [
        refused(server.make().await),
        refused(server.rotate(AT).await),
        refused(server.confirm(AT).await),
        refused(server.discard().await),
        refused(server.import("s1", key(DkimKeyType::Ed25519)).await),
    ] {
        assert_eq!(refusal, gone);
    }
    // Added again before its keys went, as when the server stopped in between.
    server.host(DOMAIN).await;
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoKey { has_waiting: false }
    ));
    assert_eq!(server.keys_of(DOMAIN).await, []);
    server.stop().await;

    let server = site.start().await;
    assert_eq!(server.count("dkim_keys").await, 4);
    server.forget().await;
    assert_eq!(server.count("dkim_keys").await, 2);
    assert_eq!(server.keys_of(OTHER).await.len(), 2);
    server.make().await.expect("made");
    server.stop().await;
}

/// The keys in memory go with the domain, before it can come back.
#[tokio::test]
async fn the_open_keys_of_a_removed_domain_sign_no_more() {
    let site = Site::new("dkim-removed-open");
    let server = site.first_start().await;
    server
        .import("s1", key(DkimKeyType::Ed25519))
        .await
        .expect("stored");
    assert_eq!(server.sign_with().await, ["s1"]);
    server.remove_domain(DOMAIN).await.expect("removed");
    server.forget().await;
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NotHosted
    ));
    server.stop().await;
}

/// Each order, forced: the writer holds the first while the second is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_a_domain_removal_and_a_change_of_its_keys_wins() {
    let site = Site::new("dkim-race");
    let server = site.first_start().await;
    let store = &server.store;
    server
        .import("s0", key(DkimKeyType::Rsa))
        .await
        .expect("stored");
    for (change_first, rotates) in [(true, true), (true, false), (false, true), (false, false)] {
        if !rotates && server.keys_of(DOMAIN).await.len() < 2 {
            server.make().await.expect("made");
        }
        store.arm_pause(POINT).expect("armed");
        let mut removal = std::pin::pin!(server.remove_domain(DOMAIN));
        let mut change = std::pin::pin!(async {
            if rotates {
                server.rotate(AT).await
            } else {
                server.confirm(AT).await
            }
        });
        if change_first {
            held(store, change.as_mut()).await;
        } else {
            held(store, removal.as_mut()).await;
        }
        let release = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            store.release_pause(POINT).expect("released");
        };
        let (removed, changed, ()) = tokio::join!(removal, change, release);
        removed.expect("no key holds it back");
        if change_first {
            changed.expect("the domain was there");
        } else {
            let refusal = refused(changed);
            assert!(
                matches!(
                    refusal,
                    DkimRefusal::Changed { .. } | DkimRefusal::NotHosted { .. }
                ),
                "{refusal:?}"
            );
        }
        server.forget().await;
        assert_eq!(server.count("dkim_keys").await, 0);
        server.host(DOMAIN).await;
    }
    server.stop().await;
}

/// A rotation and a confirmation of it, asked at once, come one after the
/// other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_changes_of_the_keys_of_a_domain_wait_for_each_other() {
    let site = Site::new("dkim-turns");
    let server = site.first_start().await;
    let (one, other) = tokio::join!(server.rotate(AT), server.rotate(AT));
    let (done, late) = if one.is_ok() {
        (one, other)
    } else {
        (other, one)
    };
    assert_eq!(named_as(&done.expect("one is first")), FIRST);
    assert!(matches!(refused(late), DkimRefusal::Waits { .. }));
    let (one, other) = tokio::join!(server.confirm(AT), server.confirm(AT));
    let late = if one.is_ok() { other } else { one };
    assert!(matches!(
        refused(late),
        DkimRefusal::Changed { .. } | DkimRefusal::NoneWaits { .. }
    ));
    assert_eq!(server.sign_with().await, FIRST);
    server.stop().await;
}

/// What opens while the writer holds the commit is not used after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_caller_left_is_made_and_no_old_key_stays_open() {
    let site = Site::new("dkim-caller-left");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    server.rotate(AT).await.expect("rotated");
    server.store.arm_pause(POINT).expect("armed");
    {
        let change = std::pin::pin!(server.confirm(AT));
        held(&server.store, change).await;
    }
    assert_eq!(server.sign_with().await, FIRST);
    server.store.release_pause(POINT).expect("released");
    server.dkim.finish().await;
    assert_eq!(server.sign_with().await, SECOND);
    server.stop().await;
}

/// Whoever asked for the keys of a domain, and is as far as it gets in so many
/// steps when they change, leaves none of the old ones in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_that_were_read_before_a_change_are_not_kept_after_it() {
    let site = Site::new("dkim-read-before");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let mut steps = 1;
    for round in 1.. {
        // Late enough for the keys retired before to go.
        let at = AT + round * (KEPT_MS + 1);
        server.rotate(at).await.expect("rotated");
        let name = domain(DOMAIN);
        let mut signing = std::pin::pin!(server.dkim.signing(&server.store, &name));
        let mut is_done = false;
        for _ in 0..steps {
            let mut context = Context::from_waker(Waker::noop());
            is_done = signing.as_mut().poll(&mut context).is_ready();
            if is_done {
                break;
            }
            // What it waits for is done by the next step.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server.confirm(at).await.expect("confirmed");
        if is_done && steps > 2 {
            break;
        }
        if is_done {
            // A read that ends before it is waited for takes no step.
            assert!(round < 50, "it read nothing before the change");
            continue;
        }
        signing.await.expect("read");
        let sign = server.keys_of(DOMAIN).await.into_iter();
        let sign = sign.filter(|(_, state)| *state == "signing");
        let sign: Vec<String> = sign.map(|(selector, _)| selector).collect();
        assert_eq!(server.sign_with().await, sign, "after {steps} steps");
        steps += 1;
    }
    server.stop().await;
}

/// The commit fails at its last sync, so the next start may find it or not.
#[tokio::test]
async fn whatever_a_lost_confirmation_came_to_the_domain_signs() {
    let site = Site::new("dkim-unknown");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    server.rotate(AT).await.expect("rotated");
    let waiting = server.waiting().await.expect("they wait");
    let failing = server.store.fail_wal_sync(GLOBAL, WalSync::File);
    failing.expect("open");
    let confirmed = server
        .dkim
        .confirm(&server.store, peer(), AT, waiting, true)
        .await;
    assert!(
        matches!(&confirmed, Err(ChangeError::Unknown(error))
            if matches!(**error, StoreError::CommitUnknown { .. })),
        "{confirmed:?}"
    );
    let is_whole = |signs: Vec<String>| signs == FIRST || signs == SECOND;
    assert!(is_whole(server.sign_with().await));
    server.dkim.finish().await;
    let Server { store, .. } = server;
    let store = Arc::into_inner(store).expect("the last holder");
    // Its writer stopped: it has nothing to close cleanly.
    let _ = store.close().await;
    let server = site.start().await;
    assert!(is_whole(server.sign_with().await));
    server.stop().await;
}

#[tokio::test]
async fn a_generation_retires_once_every_key_is_sealed_again() {
    let site = Site::new("dkim-dek");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let store = &server.store;
    server
        .dkim
        .seal_again(store, AT)
        .await
        .expect("nothing to do");
    let old = store.newest_server_dek_generation().expect("one");
    store.rotate_server_dek().await.expect("rotated");
    let held_back = store
        .retire_server_dek(old)
        .await
        .expect_err("keys name it");
    assert!(
        matches!(
            held_back,
            StoreError::ServerDekNamed {
                table: "dkim_keys",
                rows: 2,
                ..
            } | StoreError::ServerDekNamed {
                table: "audit_entries",
                ..
            }
        ),
        "{held_back:?}"
    );
    server
        .dkim
        .seal_again(store, AT)
        .await
        .expect("sealed again");
    let under_old = format!("dkim_keys WHERE key_generation = {}", old.get());
    assert_eq!(server.count(&under_old).await, 0);
    assert_eq!(
        server.count("dkim_keys WHERE sealed_key IS NOT NULL").await,
        2
    );
    assert_eq!(server.sign_with().await, FIRST);
    server.stop().await;
    let server = site.start().await;
    assert_eq!(server.sign_with().await, FIRST);
    server.stop().await;
}

#[tokio::test]
async fn a_key_that_does_not_open_is_shown_signs_nothing_and_goes_by_a_rotation() {
    let site = Site::new("dkim-unusable");
    let server = site.first_start().await;
    server.make().await.expect("made");
    let damage =
        "UPDATE dkim_keys SET sealed_key = zeroblob(64) WHERE type = 'rsa' AND state <> 'retired'";
    server.store.tamper(GLOBAL, damage).await.expect("written");
    let unusable = DkimRefusal::Unusable {
        domain: domain(DOMAIN),
        selector: selector(FIRST[1]),
    };
    assert_eq!(refused(server.confirm(AT).await), unusable);
    server.discard().await.expect("discarded");
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");

    server.store.tamper(GLOBAL, damage).await.expect("written");
    let usable = |keys: &[DkimKeyShown]| keys.iter().map(|key| key.is_usable).collect::<Vec<_>>();
    assert_eq!(usable(&server.shown(DOMAIN).await), [true, false]);
    // What opened it before is gone with a start.
    server.stop().await;
    let server = site.start().await;
    assert_eq!(server.sign_with().await, FIRST[..1]);
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::Partly {
            has_waiting: false,
            ..
        }
    ));
    let both = "UPDATE dkim_keys SET sealed_key = zeroblob(64)";
    server.store.tamper(GLOBAL, both).await.expect("written");
    server.stop().await;
    let server = site.start().await;
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoneOpens { has_waiting: false }
    ));

    // The keys after those that do not open are sealed again all the same.
    server.host("example.net").await;
    let other = key(DkimKeyType::Ed25519);
    let import = server.dkim.import(
        &server.store,
        peer(),
        AT,
        domain("example.net"),
        selector("s1"),
        other,
    );
    import.await.expect("stored");
    server.store.rotate_server_dek().await.expect("rotated");
    server
        .dkim
        .seal_again(&server.store, AT)
        .await
        .expect("done");
    let newest = server.store.newest_server_dek_generation().expect("one");
    let under_newest = format!("dkim_keys WHERE key_generation = {}", newest.get());
    assert_eq!(server.count(&under_newest).await, 1);
    assert_eq!(server.keys_of(DOMAIN).await.len(), 2, "none is deleted");
    server.rotate(AT).await.expect("rotated");
    server.confirm(AT).await.expect("confirmed");
    assert_eq!(server.sign_with().await, SECOND);
    server.stop().await;
}

/// The other key signs all the same.
#[tokio::test]
async fn a_row_this_build_refuses_is_a_key_that_does_not_open() {
    let site = Site::new("dkim-refused-row");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let refuse = |key_type: DkimKeyType| {
        format!("UPDATE dkim_keys SET selector = 'a_' || type WHERE type = '{key_type}'")
    };
    let damage = refuse(DkimKeyType::Rsa);
    server.store.tamper(GLOBAL, &damage).await.expect("written");
    let DkimSigning::Partly { signers, .. } = server.signing(DOMAIN).await else {
        panic!("one key is left");
    };
    assert_eq!(signers[0].key.key_type(), DkimKeyType::Ed25519);
    assert_eq!(signers.len(), 1);

    let damage = refuse(DkimKeyType::Ed25519);
    server.store.tamper(GLOBAL, &damage).await.expect("written");
    server.stop().await;
    let server = site.start().await;
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoneOpens { has_waiting: false }
    ));
    server.stop().await;
}

#[tokio::test]
async fn whoever_waits_is_told_of_what_has_a_domain_signed_otherwise() {
    let site = Site::new("dkim-changes");
    let server = site.first_start().await;
    let mut changes = server.dkim.changes();
    changes.borrow_and_update();
    server.signing(DOMAIN).await;
    assert!(!changes.has_changed().expect("open"), "nothing changed");
    server.make().await.expect("made");
    assert!(changes.has_changed().expect("open"));
    changes.borrow_and_update();
    server.confirm(AT).await.expect("confirmed");
    assert!(changes.has_changed().expect("open"));
    server.stop().await;
}

/// Two rows whose sealed keys somebody exchanged, or a public key that was
/// replaced, would sign what no record verifies.
#[tokio::test]
async fn a_private_key_that_is_not_the_one_of_its_record_does_not_sign() {
    let site = Site::new("dkim-exchanged");
    let server = site.first_start().await;
    server
        .import("s1", key(DkimKeyType::Ed25519))
        .await
        .expect("stored");
    let other = "UPDATE dkim_keys SET public_key = zeroblob(32)";
    server.store.tamper(GLOBAL, other).await.expect("written");
    assert!(matches!(
        server.signing(DOMAIN).await,
        DkimSigning::NoneOpens { has_waiting: false }
    ));
    server.stop().await;
}

#[tokio::test]
async fn so_many_domains_have_their_keys_open_those_that_sent_last() {
    let site = Site::new("dkim-open");
    let server = site.first_start().await;
    let names: Vec<String> = (0..=DKIM_OPEN_DOMAINS_MAX)
        .map(|number| format!("d{number}.example"))
        .collect();
    for name in &names {
        server.host(name).await;
        let (name, key) = (domain(name), key(DkimKeyType::Ed25519));
        let imported = server
            .dkim
            .import(&server.store, peer(), AT, name, selector("s1"), key)
            .await;
        imported.expect("stored");
    }
    let open = async |name: &str| match server.signing(name).await {
        DkimSigning::With(signers) => signers,
        _ => panic!("{name} has a key"),
    };
    let first = open(&names[0]).await;
    let second = open(&names[1]).await;
    for name in &names[2..DKIM_OPEN_DOMAINS_MAX] {
        open(name).await;
    }
    assert!(Arc::ptr_eq(&first, &open(&names[0]).await));
    // The job that runs all the time closes none when no domain went.
    server.forget().await;
    assert!(Arc::ptr_eq(&first, &open(&names[0]).await));
    // One more than there is room for: the one that waited longest goes.
    open(&names[DKIM_OPEN_DOMAINS_MAX]).await;
    assert!(Arc::ptr_eq(&first, &open(&names[0]).await));
    assert!(!Arc::ptr_eq(&second, &open(&names[1]).await));
    server.stop().await;
}

/// Both look while nothing is open.
#[tokio::test]
async fn the_keys_of_a_domain_are_opened_once_for_all_who_ask_at_once() {
    let site = Site::new("dkim-at-once");
    let server = site.first_start().await;
    server
        .import("s1", key(DkimKeyType::Ed25519))
        .await
        .expect("stored");
    let signing = tokio::join!(server.signing(DOMAIN), server.signing(DOMAIN));
    let (DkimSigning::With(first), DkimSigning::With(second)) = signing else {
        panic!("the domain has a key");
    };
    assert!(Arc::ptr_eq(&first, &second));
    server.stop().await;
}

#[tokio::test]
async fn a_row_this_build_refuses_does_not_keep_the_others_from_being_sealed_again() {
    let site = Site::new("dkim-dek-refused");
    let server = site.first_start().await;
    let imported = server.import("s1", key(DkimKeyType::Ed25519)).await;
    imported.expect("stored");
    let refused = "UPDATE dkim_keys SET selector = 'a_b'";
    server.store.tamper(GLOBAL, refused).await.expect("written");
    server.host(OTHER).await;
    let import = server.dkim.import(
        &server.store,
        peer(),
        AT,
        domain(OTHER),
        selector("s1"),
        key(DkimKeyType::Ed25519),
    );
    import.await.expect("stored");
    server.store.rotate_server_dek().await.expect("rotated");
    server
        .dkim
        .seal_again(&server.store, AT)
        .await
        .expect("the others");
    let newest = server.store.newest_server_dek_generation().expect("one");
    let under_newest = format!("dkim_keys WHERE key_generation = {}", newest.get());
    assert_eq!(server.count(&under_newest).await, 1);
    server.stop().await;
}

/// A server that goes back to an earlier release has such rows, and the command
/// the alert names has to repair that.
#[tokio::test]
async fn a_rotation_replaces_keys_that_cannot_be_read() {
    for (index, change) in [
        "retired_at = 5",
        "type = 'dsa'",
        "selector = 'a_b'",
        "selector = 'TAB20261206_x', type = 'dsa'",
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("dkim-unread-{index}"));
        let server = site.first_start().await;
        let imported = server.import("s1", key(DkimKeyType::Rsa)).await;
        imported.expect("stored");
        let change = format!("UPDATE dkim_keys SET {change}");
        let changed = server.store.tamper(GLOBAL, &*change).await;
        changed.expect("written");
        server.stop().await;
        let server = site.start().await;
        let signing = server.signing(DOMAIN).await;
        assert!(matches!(signing, DkimSigning::NoneOpens { .. }), "{change}");
        assert_eq!(server.shown(DOMAIN).await, [], "{change}");

        let made = server.rotate(AT).await.expect(&change);
        assert_eq!(named_as(&made), FIRST, "{change}");
        assert_eq!(server.count("dkim_keys").await, 3, "none is deleted");
        server.confirm(AT).await.expect(&change);
        let signing = server.signing(DOMAIN).await;
        assert!(matches!(signing, DkimSigning::With(_)), "{change}");
        // That of the same type is retired, as any is; of another nobody knows.
        let is_known = !change.contains("dsa");
        let kept = server.count("dkim_keys WHERE sealed_key IS NULL").await;
        assert_eq!(kept, i64::from(is_known), "{change}");
        server.stop().await;
    }
}

/// It can be had neither sign nor be passed over: the keys that wait sign
/// together. It is deleted when somebody asks for that.
#[tokio::test]
async fn a_key_that_waits_and_cannot_be_read_goes_by_discard_alone() {
    let site = Site::new("dkim-unread-waiting");
    let server = site.first_start().await;
    server.make().await.expect("made");
    let change = "UPDATE dkim_keys SET selector = 'a_b' WHERE type = 'rsa'";
    server.store.tamper(GLOBAL, change).await.expect("written");
    let unreadable = DkimRefusal::Unreadable {
        domain: domain(DOMAIN),
        selector: "a_b".to_owned(),
    };
    assert_eq!(refused(server.make().await), unreadable);
    assert_eq!(refused(server.rotate(AT).await), unreadable);
    assert_eq!(refused(server.confirm(AT).await), unreadable);
    assert_eq!(server.count("dkim_keys").await, 2);
    let discarded = server.discard().await.expect("deleted");
    assert_eq!(named_as(&discarded), FIRST[..1]);
    assert_eq!(server.count("dkim_keys").await, 0);
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");

    let change = "UPDATE dkim_keys SET selector = 'a_b' WHERE type = 'rsa'";
    server.store.tamper(GLOBAL, change).await.expect("written");
    for name in ["s1", "a-b"] {
        let imported = server.import(name, key(DkimKeyType::Rsa)).await;
        assert_eq!(refused(imported), unreadable, "{name}");
    }
    server.stop().await;
}

/// The others are shown, and a rotation takes away those whose time is over with
/// the rest.
#[tokio::test]
async fn a_key_that_cannot_be_read_hides_no_other() {
    let site = Site::new("dkim-unread-beside");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    server.rotate(AT).await.expect("rotated");
    server.confirm(AT).await.expect("confirmed");
    let change = "UPDATE dkim_keys SET selector = 'a_' || type WHERE state = 'retired'";
    server.store.tamper(GLOBAL, change).await.expect("written");
    let shown = server.shown(DOMAIN).await;
    assert_eq!(named_as(&shown), SECOND);
    server.rotate(AT + KEPT_MS + DAY_MS).await.expect("rotated");
    let left = server.count("dkim_keys WHERE state = 'retired'").await;
    assert_eq!(left, 0);
    server.stop().await;
}

/// Another key under its name would have two records in one place.
#[tokio::test]
async fn the_name_of_a_key_that_cannot_be_read_stays_taken() {
    let site = Site::new("dkim-unread-name");
    let server = site.first_start().await;
    server.make().await.expect("made");
    server.confirm(AT).await.expect("confirmed");
    let change = "UPDATE dkim_keys SET type = 'x' || type, selector = upper(selector)";
    server.store.tamper(GLOBAL, change).await.expect("written");
    let made = server.rotate(AT).await.expect("made");
    assert_eq!(named_as(&made), SECOND);
    server.stop().await;
}
