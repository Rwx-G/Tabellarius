//! The Aliases, the Catch-all and the plus-addresses: what an address leads
//! to, and what each change of an Alias or a Catch-all makes of it.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicUsize;

use tabellarius_store::LoggedOp;
use tabellarius_types::address::{InvalidAddress, split_tag};
use tabellarius_types::id::{AccountId, AliasId, AllocatedId};
use tabellarius_types::limits::ALIAS_TARGETS_MAX;
use tabellarius_types::{Clock, SystemClock};

use super::accounts::{
    account_number, actions, address, all, assert_outdated, change, create, created, entries,
    outdated, postmaster_of, refused, resolved, serve, with_domains,
};
use super::*;
use crate::aliases::{AliasTarget, Asked, CreateAlias, Logged, OfTarget};
use crate::ops::{Change, DirectoryOp, Rules};
use crate::snapshot::{Account, Contents, is_reserved};
use crate::{
    AccountChange, AccountState, Alias, AliasChange, Changed, Recipient, Recipients, Step,
};

const ORG: &str = "example.org";
const NET: &str = "example.net";
const ALICE: &str = "alice@example.org";
const BOB: &str = "bob@example.org";
const CAROL: &str = "carol@example.net";
const TEAM: &str = "team@example.org";

async fn create_alias(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
    targets: &[&str],
) -> Result<(), ChangeError> {
    let targets = targets.iter().map(|target| address(target)).collect();
    directory
        .create_alias(store, peer(), AT, address(text), targets)
        .await
        .map(drop)
}

async fn change_alias(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
    change: AliasChange,
) -> Result<(), ChangeError> {
    directory
        .change_alias(store, peer(), AT, address(text), change)
        .await
        .map(drop)
}

async fn add_target(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
    target: &str,
) -> Result<(), ChangeError> {
    change_alias(
        directory,
        store,
        text,
        AliasChange::AddTarget(address(target)),
    )
    .await
}

async fn remove_target(
    directory: &Directory,
    store: &Arc<Store>,
    text: &str,
    target: &str,
) -> Result<(), ChangeError> {
    let removal = AliasChange::RemoveTarget(address(target));
    change_alias(directory, store, text, removal).await
}

async fn catch_all(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    text: &str,
) -> Result<Changed, ChangeError> {
    directory
        .set_catch_all(store, peer(), AT, name(domain), address(text))
        .await
}

async fn no_catch_all(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
) -> Result<Changed, ChangeError> {
    directory
        .clear_catch_all(store, peer(), AT, name(domain))
        .await
}

fn found(step: Step, tag: Option<&str>, accounts: &[(AccountId, AccountState)]) -> Resolution {
    let accounts = accounts.iter();
    Resolution::Found(Recipients {
        step,
        tag: tag.map(str::to_owned),
        accounts: accounts
            .map(|&(id, state)| Recipient { id, state })
            .collect(),
    })
}

/// `Example.org` and `example.net`, [`ALICE`] and [`BOB`] in the first,
/// [`CAROL`] in the second, and an Alias [`TEAM`] of the first two.
async fn small(site: &Site) -> (Arc<Store>, Directory, [AccountId; 3]) {
    let (store, directory) = with_domains(site, &[ORG, NET]).await;
    let alice = created(&directory, &store, ALICE).await;
    let bob = created(&directory, &store, BOB).await;
    let carol = created(&directory, &store, CAROL).await;
    create_alias(&directory, &store, TEAM, &[ALICE, BOB])
        .await
        .expect("created");
    (store, directory, [alice, bob, carol])
}

/// The account that `step` leads to in a directory made by hand.
fn account_of(step: Step) -> AccountId {
    let index = Step::ORDER.iter().position(|&other| other == step);
    account_number(index.expect("a step") as u64 + 1)
}

/// Makes `step` know the address `local_part@example.org`, whether or not a
/// change could; none when no address of its kind has that form.
fn teach(contents: &mut Contents, step: Step, local_part: &str) -> Option<()> {
    let account = account_of(step);
    let mut insert = |text: &str| {
        let address = Address::parse_typed(text).ok()?;
        contents.accounts.insert(account, Account::new(address));
        Some(())
    };
    insert(&format!("account{}@{NET}", account.allocated()))?;
    let held = Address::new(local_part, name(ORG)).ok();
    match step {
        Step::Reserved => {
            is_reserved(local_part).then_some(())?;
            contents.postmasters.insert(name(ORG), account);
        }
        Step::Account => insert(&held?.to_string())?,
        Step::Alias => {
            let alias = Alias {
                address: held?,
                targets: BTreeSet::from([account]),
            };
            let id = AliasId::from_allocated(NonZeroU64::MIN);
            contents.aliases.insert(id, alias);
        }
        Step::PlusAddress => insert(&format!("{}@{ORG}", split_tag(local_part)?.0))?,
        Step::MaskedAlias => return None,
        Step::CatchAll => {
            contents.catch_alls.insert(name(ORG), account);
        }
    }
    Some(())
}

/// What `local_part@example.org` leads to where exactly `steps` were taught
/// it; none when one of them cannot be.
fn taught(steps: &[Step], local_part: &str) -> Option<Resolution> {
    let mut contents = Contents::default();
    for domain in [ORG, NET] {
        contents.domains.insert(name(domain), BTreeSet::new());
    }
    for &step in steps {
        teach(&mut contents, step, local_part)?;
    }
    let server = HostSet::new(name(MAIL_HOST)).expect("short enough");
    let snapshot = Snapshot::new(&server, contents).expect("short enough");
    Some(snapshot.resolve(local_part, ORG))
}

#[track_caller]
fn assert_leads_to(resolution: Option<Resolution>, step: Step) {
    let Some(Resolution::Found(found)) = &resolution else {
        panic!("{step:?}: {resolution:?}")
    };
    let ids: Vec<_> = found.accounts.iter().map(|found| found.id).collect();
    assert_eq!(ids, [account_of(step)], "{step:?}: {found:?}");
}

/// Every pair of steps, in a directory where both know one address: also
/// those that no change makes, such as an account at a reserved address.
#[test]
fn of_two_steps_that_know_an_address_the_first_decides() {
    let mut apart = Vec::new();
    for (index, &first) in Step::ORDER.iter().enumerate() {
        for &second in &Step::ORDER[index + 1..] {
            let known: Vec<&str> = [RESERVED_LOCAL_PARTS[0], "alice", "alice+tag"]
                .into_iter()
                // A reserved address is always known as one.
                .filter(|local_part| is_reserved(local_part) == (first == Step::Reserved))
                .filter(|local_part| taught(&[first, second], local_part).is_some())
                .collect();
            for local_part in &known {
                assert_leads_to(taught(&[first, second], local_part), first);
                for step in [first, second] {
                    let alone = taught(&[step], local_part);
                    if is_reserved(local_part) && step != Step::Reserved {
                        assert_eq!(alone, Some(Resolution::NoPostmaster));
                    } else {
                        assert_leads_to(alone, step);
                    }
                }
            }
            if known.is_empty() {
                apart.push((first, second));
            }
        }
    }
    // No account, Alias or reserved address has a `+` in it, and there is no
    // Masked alias yet.
    let never = |pair: &(Step, Step)| match *pair {
        (Step::MaskedAlias, _) | (_, Step::MaskedAlias) => true,
        (_, second) => second == Step::PlusAddress,
    };
    assert!(apart.iter().all(never), "{apart:?}");
    let tagged = Address::new("alice+tag", name(ORG));
    assert_eq!(tagged, Err(InvalidAddress::Tag));
}

/// Who wins, said here and not read from [`Step::ORDER`], which the test
/// above takes as it is.
#[test]
fn an_exact_holder_wins_over_a_tag_and_a_tag_over_the_catch_all() {
    for (winner, loser, local_part) in [
        (Step::Reserved, Step::Account, RESERVED_LOCAL_PARTS[0]),
        (Step::Reserved, Step::Alias, RESERVED_LOCAL_PARTS[0]),
        (Step::Reserved, Step::CatchAll, RESERVED_LOCAL_PARTS[0]),
        (Step::Account, Step::Alias, "alice"),
        (Step::Account, Step::CatchAll, "alice"),
        (Step::Alias, Step::CatchAll, "alice"),
        (Step::PlusAddress, Step::CatchAll, "alice+tag"),
    ] {
        assert_leads_to(taught(&[winner, loser], local_part), winner);
    }
}

#[tokio::test]
async fn an_address_leads_where_the_first_step_that_knows_it_says() {
    use AccountState::Active;
    let site = Site::new("alias-order");
    let (store, directory, [alice, bob, carol]) = small(&site).await;
    let postmaster = |tag| match tag {
        None => found(Step::Reserved, None, &[(alice, Active)]),
        tag => found(Step::Reserved, tag, &[(alice, Active)]),
    };
    let both = [(alice, Active), (bob, Active)];
    let known = [
        ("postmaster@example.org", postmaster(None)),
        ("ABUSE@example.org", postmaster(None)),
        ("postmaster+x@example.org", postmaster(Some("x"))),
        (ALICE, found(Step::Account, None, &both[..1])),
        (TEAM, found(Step::Alias, None, &both)),
        (
            "alice+shop@example.org",
            found(Step::Account, Some("shop"), &both[..1]),
        ),
        (
            "alice+a+B@example.org",
            found(Step::Account, Some("a+B"), &both[..1]),
        ),
        (
            "alice+@example.org",
            found(Step::Account, Some(""), &both[..1]),
        ),
        // Only the base has to be ASCII.
        (
            "alice+caf\u{e9}@example.org",
            found(Step::Account, Some("caf\u{e9}"), &both[..1]),
        ),
        (
            "team+\u{e9}@example.org",
            found(Step::Alias, Some("\u{e9}"), &both),
        ),
        ("abuse+\u{e9}@example.org", postmaster(Some("\u{e9}"))),
        ("team+x@example.org", found(Step::Alias, Some("x"), &both)),
        ("Team+X@example.org", found(Step::Alias, Some("X"), &both)),
    ];
    let others = [
        "+x@example.org",
        "nobody@example.org",
        "nobody+x@example.org",
        "carol@example.org",
        "@example.org",
        "\u{e9}@example.org",
        "alic\u{e9}@example.org",
        "alic\u{e9}+x@example.org",
        "\"a b\"@example.org",
        "\"a@b\"@example.org",
        "\"alice@example.org\"@example.org",
    ];
    for (caught, elsewhere) in [
        (Resolution::Unknown, Resolution::Unknown),
        (
            found(Step::CatchAll, None, &[(carol, Active)]),
            Resolution::Unknown,
        ),
    ] {
        if caught != Resolution::Unknown {
            let made = catch_all(&directory, &store, ORG, CAROL).await;
            assert_eq!(made.expect("chosen"), Changed::Made);
        }
        for (text, expected) in &known {
            let resolution = resolved(&directory, text);
            assert_eq!(resolution, *expected, "{text}");
            let reserved = text.to_ascii_lowercase();
            let reserved = reserved.starts_with("postmaster") || reserved.starts_with("abuse");
            assert_eq!(resolution.exempt_from_content_refusal(), reserved);
        }
        for text in others {
            let resolution = resolved(&directory, text);
            assert_eq!(resolution, caught, "{text}");
            assert!(!resolution.exempt_from_content_refusal());
        }
        assert_eq!(resolved(&directory, "nobody@example.net"), elsewhere);
        for text in ["alice@example.com", "alice@sub.example.org", "alice@"] {
            assert_eq!(resolved(&directory, text), Resolution::NotLocal, "{text}");
        }
    }
    stop(store, directory).await;
}

/// Neither a refusal for now nor a closed account falls to the Catch-all.
#[tokio::test]
async fn what_an_earlier_step_refuses_does_not_fall_to_the_catch_all() {
    use AccountState::Closed;
    let site = Site::new("alias-no-fall");
    let (store, directory, [alice, bob, _]) = small(&site).await;
    catch_all(&directory, &store, ORG, CAROL)
        .await
        .expect("chosen");
    for text in [BOB, ALICE] {
        change(&directory, &store, text, AccountChange::Delete)
            .await
            .expect("closed");
    }
    for text in ["postmaster@example.org", "postmaster+x@example.org"] {
        let resolution = resolved(&directory, text);
        assert_eq!(resolution, Resolution::NoPostmaster, "{text}");
        assert!(resolution.exempt_from_content_refusal());
    }
    let closed = [(alice, Closed), (bob, Closed)];
    for (text, expected) in [
        (ALICE, found(Step::Account, None, &closed[..1])),
        (
            "alice+x@example.org",
            found(Step::Account, Some("x"), &closed[..1]),
        ),
        (TEAM, found(Step::Alias, None, &closed)),
        ("team+x@example.org", found(Step::Alias, Some("x"), &closed)),
    ] {
        assert_eq!(resolved(&directory, text), expected, "{text}");
    }
    stop(store, directory).await;
}

/// What the SMTP parser lets through, as it lets it through.
#[tokio::test]
async fn every_form_of_an_address_names_the_same_mailbox() {
    let site = Site::new("alias-forms");
    let (store, directory) = with_domains(&site, &[ORG, "b\u{fc}cher.example"]).await;
    created(&directory, &store, ALICE).await;
    let ascii = "xn--bcher-kva.example";
    created(&directory, &store, &format!("alice@{ascii}")).await;
    let alice = resolved(&directory, ALICE);
    assert!(matches!(alice, Resolution::Found(_)));
    for text in [
        "\"alice\"@example.org",
        "ALICE@Example.ORG",
        "\"al\\ice\"@example.org",
        "\"\\A\\L\\I\\C\\E\"@example.org",
    ] {
        assert_eq!(resolved(&directory, text), alice, "{text}");
    }
    let tagged = resolved(&directory, "alice+x y@example.org");
    let quoted = resolved(&directory, "\"alice+x\\ y\"@example.org");
    assert_eq!(quoted, tagged);
    assert!(matches!(
        tagged,
        Resolution::Found(Recipients { tag: Some(tag), .. }) if tag == "x y"
    ));
    let other = resolved(&directory, &format!("alice@{ascii}"));
    assert!(matches!(other, Resolution::Found(_)));
    assert_ne!(other, alice);
    for domain in [
        "b\u{fc}cher.example",
        "B\u{dc}CHER.Example",
        "XN--bcher-kva.example",
    ] {
        assert_eq!(resolved(&directory, &format!("alice@{domain}")), other);
    }
    for text in ["\"a b\"@example.org", "\"\"@example.org", "\"@example.org"] {
        assert_eq!(resolved(&directory, text), Resolution::Unknown, "{text}");
    }
    for domain in [
        "[192.0.2.1]",
        "[IPv6:2001:db8::1]",
        "192.0.2.1",
        "",
        ".",
        "org",
        // An envelope has no domain with a final dot, written as it may be.
        "example.org.",
        "example.org\u{3002}",
        "example.org.\u{ad}",
        "b\u{fc}cher.example.",
        "xn--bcher-kva.example.",
    ] {
        let resolution = directory.snapshot().resolve("alice", domain);
        assert_eq!(resolution, Resolution::NotLocal, "{domain}");
    }
    stop(store, directory).await;
}

#[tokio::test]
async fn an_alias_leaves_closed_accounts_out_while_another_is_open() {
    use AccountChange::{Delete, Suspend, Undelete};
    use AccountState::{Active, Closed, Suspended};
    let site = Site::new("alias-states");
    let (store, directory, [alice, bob, _]) = small(&site).await;
    let mut states = [(alice, Active), (bob, Active)];
    for (text, asked, state) in [
        (BOB, Suspend, Suspended),
        (BOB, Delete, Closed),
        (BOB, Undelete, Suspended),
        (BOB, Delete, Closed),
        (ALICE, Suspend, Suspended),
        (ALICE, Delete, Closed),
        (BOB, Undelete, Suspended),
        (ALICE, Undelete, Suspended),
    ] {
        change(&directory, &store, text, asked)
            .await
            .expect("changed");
        states[usize::from(text == BOB)].1 = state;
        let open: Vec<_> = states
            .into_iter()
            .filter(|(_, state)| *state != Closed)
            .collect();
        let expected = if open.is_empty() { &states[..] } else { &open };
        let expected = found(Step::Alias, None, expected);
        assert_eq!(resolved(&directory, TEAM), expected, "{states:?}");
    }
    stop(store, directory).await;
}

#[tokio::test]
async fn a_domain_has_one_catch_all_or_none() {
    use AccountChange::{Delete, Undelete};
    use AccountState::Active;
    let site = Site::new("catch-all");
    let (store, directory, [alice, bob, carol]) = small(&site).await;
    let skipped = entries(&store).await.len();
    let caught = |id| found(Step::CatchAll, None, &[(id, Active)]);
    let lost = || resolved(&directory, "lost@example.org");
    let set = async |text: &str| catch_all(&directory, &store, ORG, text).await;
    assert_eq!(set(CAROL).await.expect("chosen"), Changed::Made);
    assert_eq!(lost(), caught(carol));
    assert_eq!(set(BOB).await.expect("chosen"), Changed::Made);
    assert_eq!(lost(), caught(bob));
    let before = log_length(&store).await;
    assert_eq!(set(BOB).await.expect("answered"), Changed::AsItWas);
    assert_eq!(log_length(&store).await, before);
    let cleared = no_catch_all(&directory, &store, ORG).await;
    assert_eq!(cleared.expect("cleared"), Changed::Made);
    assert_eq!(lost(), Resolution::Unknown);
    let before = log_length(&store).await;
    let again = no_catch_all(&directory, &store, ORG).await;
    assert_eq!(again.expect("answered"), Changed::AsItWas);
    assert_eq!(log_length(&store).await, before);

    let made = actions(&store, skipped).await;
    let kinds: Vec<_> = made
        .iter()
        .map(|(action, old, new)| (action.as_str(), old.is_some(), new.is_some()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("domain.catch_all.set", false, true),
            ("domain.catch_all.set", true, true),
            ("domain.catch_all.clear", true, false),
        ]
    );
    assert_eq!(made[0].2, made[1].1);
    assert_eq!(made[1].2, made[2].1);

    set(BOB).await.expect("chosen");
    change(&directory, &store, BOB, Delete)
        .await
        .expect("closed");
    assert_eq!(lost(), Resolution::Unknown);
    // It is the choice already, and still not one to make.
    let before = log_length(&store).await;
    let closed = refused(set(BOB).await).to_string();
    let named = "is closed, so it cannot be a Catch-all";
    assert!(closed.contains(named), "{closed}");
    assert_eq!(log_length(&store).await, before);
    change(&directory, &store, BOB, Undelete)
        .await
        .expect("undeleted");
    assert_eq!(lost(), caught(bob));

    // One that is closed is cleared or replaced like another, and is none
    // once it comes back.
    for replaced in [false, true] {
        set(BOB).await.expect("chosen");
        change(&directory, &store, BOB, Delete)
            .await
            .expect("closed");
        let skipped = entries(&store).await.len();
        let made = if replaced {
            set(ALICE).await
        } else {
            no_catch_all(&directory, &store, ORG).await
        };
        assert_eq!(made.expect("changed"), Changed::Made);
        let made = actions(&store, skipped).await;
        assert!(made[0].1.is_some() && made[0].2.is_some() == replaced);
        change(&directory, &store, BOB, Undelete)
            .await
            .expect("undeleted");
        let expected = if replaced {
            caught(alice)
        } else {
            Resolution::Unknown
        };
        assert_eq!(lost(), expected);
    }

    change(&directory, &store, CAROL, Delete)
        .await
        .expect("closed");
    let before = log_length(&store).await;
    for (domain, text, named) in [
        ("example.com", BOB, "is not a Hosted domain"),
        (ORG, "nobody@example.org", "no account has the address"),
        (ORG, "nobody@example.com", "no account has the address"),
        (ORG, TEAM, "is an Alias"),
        (ORG, CAROL, "is closed, so it cannot be a Catch-all"),
    ] {
        let refused = refused(catch_all(&directory, &store, domain, text).await).to_string();
        assert!(refused.contains(named), "{text}: {refused}");
    }
    let nowhere = refused(no_catch_all(&directory, &store, "example.com").await);
    assert!(matches!(nowhere, Refusal::NotHosted { .. }), "{nowhere}");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(lost(), caught(alice));
    stop(store, directory).await;
}

/// An address has one holder, whoever comes second.
#[tokio::test]
async fn an_address_is_of_an_account_or_of_an_alias() {
    let site = Site::new("alias-holder");
    let (store, directory, _) = small(&site).await;
    change(&directory, &store, BOB, AccountChange::Delete)
        .await
        .expect("closed");
    let before = log_length(&store).await;
    let snapshot = directory.snapshot();
    let mut cases = vec![
        (ALICE.to_owned(), "an account already, which is active"),
        (BOB.to_owned(), "an account already, which is closed"),
        (TEAM.to_owned(), "is the address of an Alias already"),
        ("info@example.com".to_owned(), "is not a Hosted domain"),
    ];
    for reserved in RESERVED_LOCAL_PARTS {
        cases.push((format!("{reserved}@{ORG}"), "is reserved"));
    }
    for (text, named) in cases {
        let refused = refused(create_alias(&directory, &store, &text, &[ALICE]).await);
        assert!(refused.to_string().contains(named), "{text}: {refused}");
    }
    let of_alias = Refusal::AddressOfAlias {
        address: address(TEAM),
    };
    let account = refused(create(&directory, &store, "Team@Example.org").await);
    assert_eq!(account, of_alias);
    let rename = AccountChange::Rename(address(TEAM));
    let renamed = refused(change(&directory, &store, ALICE, rename).await);
    assert_eq!(renamed, of_alias);
    assert_eq!(log_length(&store).await, before);
    assert!(Arc::ptr_eq(&snapshot, &directory.snapshot()));

    // Its address is free once it is deleted, and a closed account comes
    // back to the one it kept.
    change_alias(&directory, &store, TEAM, AliasChange::Delete)
        .await
        .expect("deleted");
    assert_eq!(resolved(&directory, TEAM), Resolution::Unknown);
    created(&directory, &store, TEAM).await;
    change(&directory, &store, BOB, AccountChange::Undelete)
        .await
        .expect("undeleted");
    let held = all(&directory);
    stop(store, directory).await;
    // A target left without its Alias would stop the start.
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), held);
    stop(store, directory).await;
}

/// A local part has a holder in each domain.
#[tokio::test]
async fn aliases_of_two_domains_share_a_local_part() {
    use AccountState::Active;
    let site = Site::new("alias-two-domains");
    let (store, directory, [alice, bob, carol]) = small(&site).await;
    let other = "team@example.net";
    create_alias(&directory, &store, other, &[CAROL])
        .await
        .expect("created");
    created(&directory, &store, "carol@example.org").await;
    add_target(&directory, &store, other, ALICE)
        .await
        .expect("added");
    remove_target(&directory, &store, TEAM, ALICE)
        .await
        .expect("removed");
    let of_other = [(alice, Active), (carol, Active)];
    assert_eq!(
        resolved(&directory, other),
        found(Step::Alias, None, &of_other)
    );
    assert_eq!(
        resolved(&directory, TEAM),
        found(Step::Alias, None, &[(bob, Active)])
    );
    stop(store, directory).await;
}

/// The entry of a creation names the Alias by the id read before the batch,
/// so no Alias is created under another.
#[tokio::test]
async fn an_alias_gets_the_id_read_before_or_none() {
    let site = Site::new("alias-id");
    let (store, directory, [alice, ..]) = small(&site).await;
    let rules = Arc::new(Rules {
        server: HostSet::new(name(MAIL_HOST)).expect("short enough"),
        usage: Vec::new(),
    });
    let submit = async |number: u64| {
        let change = Change::Alias(Asked::Create {
            alias: AliasId::from_allocated(NonZeroU64::new(number).expect("not zero")),
            address: address("info@example.org"),
            targets: vec![(alice, address(ALICE))],
        });
        let mut batch = Batch::new(peer(), Origin::Administrator, AT);
        batch.push::<DirectoryFamily>(DirectoryOp::new(change, Arc::clone(&rules)));
        store.submit(GLOBAL, batch).await.map(drop)
    };
    let before = log_length(&store).await;
    for number in [1, 3] {
        assert_outdated(&submit(number).await.expect_err("refused"));
    }
    assert_eq!(log_length(&store).await, before);
    submit(2).await.expect("the id of the next one");
    stop(store, directory).await;
}

/// What another command did since a snapshot was taken.
enum Meanwhile {
    Alias(AliasChange),
    Recreated,
    Account(&'static str, AccountChange),
    /// Another account has the address.
    Replaced(&'static str),
}

async fn do_meanwhile(directory: &Directory, store: &Arc<Store>, done: Meanwhile) {
    let moved = AccountChange::Rename(address("moved@example.net"));
    match done {
        Meanwhile::Alias(asked) => change_alias(directory, store, TEAM, asked).await,
        Meanwhile::Recreated => {
            let deleted = change_alias(directory, store, TEAM, AliasChange::Delete).await;
            deleted.expect("deleted");
            create_alias(directory, store, TEAM, &[ALICE, BOB]).await
        }
        Meanwhile::Account(text, asked) => change(directory, store, text, asked).await.map(drop),
        Meanwhile::Replaced(text) => {
            let renamed = change(directory, store, text, moved).await;
            renamed.expect("renamed");
            create(directory, store, text).await.map(drop)
        }
    }
    .expect("done");
}

#[tokio::test]
async fn an_alias_changes_as_the_tables_say_not_an_old_snapshot() {
    use AliasChange::{AddTarget, Delete, RemoveTarget};
    let add = || AddTarget(address(CAROL));
    let remove = || RemoveTarget(address(BOB));
    let rename = || AccountChange::Rename(address("moved@example.net"));
    for (index, (meanwhile, asked, named)) in [
        (Meanwhile::Alias(add()), add(), Some("already")),
        (Meanwhile::Alias(Delete), add(), Some("no Alias has")),
        (Meanwhile::Recreated, add(), None),
        (
            Meanwhile::Account(CAROL, AccountChange::Delete),
            add(),
            Some("is closed"),
        ),
        (
            Meanwhile::Account(CAROL, rename()),
            add(),
            Some("no account has"),
        ),
        (Meanwhile::Replaced(CAROL), add(), None),
        (
            Meanwhile::Alias(remove()),
            remove(),
            Some("is not a target"),
        ),
        (
            Meanwhile::Alias(RemoveTarget(address(ALICE))),
            remove(),
            Some("admin alias delete"),
        ),
        (Meanwhile::Alias(Delete), remove(), Some("no Alias has")),
        (Meanwhile::Recreated, remove(), None),
        (
            Meanwhile::Account(BOB, rename()),
            remove(),
            Some("no account has"),
        ),
        (Meanwhile::Replaced(BOB), remove(), None),
        (Meanwhile::Alias(Delete), Delete, Some("no Alias has")),
        (Meanwhile::Recreated, Delete, None),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("alias-behind-{index}"));
        let (store, directory, _) = small(&site).await;
        let behind = load(&store).await.expect("loaded");
        do_meanwhile(&directory, &store, meanwhile).await;
        let before = log_length(&store).await;
        let made = change_alias(&behind, &store, TEAM, asked).await;
        if let Some(named) = named {
            let refused = refused(made).to_string();
            assert!(refused.contains(named), "{index}: {named}: {refused}");
        } else {
            outdated(made);
        }
        assert_eq!(log_length(&store).await, before, "{index}");
        behind.finish().await;
        stop(store, directory).await;
    }
}

/// What comes of `first` and `second`, where the writer holds the commit of
/// `first` while `second` is made.
async fn in_this_order<A: std::fmt::Debug, B: std::fmt::Debug>(
    store: &Store,
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> (A, B) {
    const POINT: PausePoint = PausePoint::WriterCommit;
    store.arm_pause(POINT).expect("armed");
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
        let early = tokio::time::timeout(Duration::from_millis(1), first.as_mut()).await;
        assert!(early.is_err(), "answered before the commit: {early:?}");
    }
    let moment = tokio::time::sleep(Duration::from_millis(20));
    tokio::select! {
        outcome = &mut first => panic!("answered before the commit: {outcome:?}"),
        outcome = &mut second => panic!("answered before the commit: {outcome:?}"),
        () = moment => {}
    }
    store.release_pause(POINT).expect("released");
    tokio::join!(first, second)
}

/// Two directories over one store, which both looked before either
/// committed: the writer decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_an_account_and_an_alias_at_once_the_first_gets_the_address() {
    let site = Site::new("alias-against-account");
    let (store, one, _) = small(&site).await;
    let two = load(&store).await.expect("loaded");
    let (first, second) = ("first@example.org", "second@example.org");
    let (alias, account) = in_this_order(
        &store,
        create_alias(&one, &store, first, &[ALICE]),
        create(&two, &store, first),
    )
    .await;
    alias.expect("it came first");
    assert!(matches!(refused(account), Refusal::AddressOfAlias { .. }));
    let (account, alias) = in_this_order(
        &store,
        create(&two, &store, second),
        create_alias(&one, &store, second, &[ALICE]),
    )
    .await;
    account.expect("it came first");
    assert!(matches!(refused(alias), Refusal::AddressTaken { .. }));
    two.finish().await;
    stop(store, one).await;
}

/// The caller of the creation goes away while the writer holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alias_whose_caller_left_is_still_published() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("alias-caller-left");
    let (store, directory, [alice, ..]) = small(&site).await;
    let info = "info@example.org";
    store.arm_pause(POINT).expect("armed");
    {
        let mut creation = std::pin::pin!(create_alias(&directory, &store, info, &[ALICE]));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let early = tokio::time::timeout(Duration::from_millis(1), creation.as_mut()).await;
            assert!(early.is_err(), "answered before the commit");
        }
    }
    assert_eq!(resolved(&directory, info), Resolution::Unknown);
    store.release_pause(POINT).expect("released");
    directory.finish().await;
    let led = found(Step::Alias, None, &[(alice, AccountState::Active)]);
    assert_eq!(resolved(&directory, info), led);
    stop(store, directory).await;
}

/// The snapshot `change` gives when a Hosted domain is added after it and
/// before its caller hears of it.
async fn given<E: std::fmt::Debug>(
    directory: &Directory,
    store: &Arc<Store>,
    domain: &str,
    change: impl Future<Output = Result<Arc<Snapshot>, E>>,
) -> Arc<Snapshot> {
    let mut change = std::pin::pin!(change);
    // The first poll starts it.
    tokio::select! {
        biased;
        early = &mut change => panic!("answered at once: {early:?}"),
        () = std::future::ready(()) => {}
    }
    add(directory, store, domain).await.expect("added");
    let given = change.await.expect("made");
    assert!(directory.snapshot().domains().contains_key(&name(domain)));
    assert!(!given.domains().contains_key(&name(domain)), "{domain}");
    given
}

#[tokio::test]
async fn a_change_gives_the_snapshot_it_left_not_a_later_one() {
    let site = Site::new("alias-given-snapshot");
    let (store, directory, [alice, _, carol]) = small(&site).await;
    let info = "info@example.org";

    let creation = directory.create_alias(&store, peer(), AT, address(info), vec![address(ALICE)]);
    let after = given(&directory, &store, "one.example", creation).await;
    assert!(after.alias_at(&address(info)).is_some());

    let addition = AliasChange::AddTarget(address(CAROL));
    let addition = directory.change_alias(&store, peer(), AT, address(info), addition);
    let after = given(&directory, &store, "two.example", addition).await;
    let (_, alias) = after.alias_at(&address(info)).expect("an Alias");
    assert_eq!(alias.targets, BTreeSet::from([alice, carol]));

    let suspension = async {
        let suspend = AccountChange::Suspend;
        let suspended = directory.change_account(&store, peer(), AT, address(ALICE), suspend);
        suspended.await.map(|account| account.snapshot)
    };
    let after = given(&directory, &store, "three.example", suspension).await;
    let account = after.account(alice).expect("an account");
    assert_eq!(account.state(), AccountState::Suspended);
    stop(store, directory).await;
}

/// The changes of [`changing`].
const KINDS: usize = 10;

/// Makes the change number `kind`, which none of the others is in the way of.
async fn changing(directory: Arc<Directory>, store: Arc<Store>, kind: usize) {
    let (directory, store) = (&*directory, &store);
    match kind {
        0 => create_alias(directory, store, "one@example.org", &[ALICE]).await,
        1 => create_alias(directory, store, "two@example.net", &[CAROL]).await,
        2 => add(directory, store, "example.com").await,
        3 => add_host(directory, store, ORG, "imap.example.org").await,
        4 => create(directory, store, "dave@example.org").await.map(drop),
        5 => {
            let suspend = AccountChange::Suspend;
            change(directory, store, BOB, suspend).await.map(drop)
        }
        6 => add_target(directory, store, TEAM, CAROL).await,
        7 => catch_all(directory, store, ORG, CAROL).await.map(drop),
        8 => serve(directory, store, ORG, CAROL).await.map(drop),
        9 => {
            let enforce = MtaStsMode::Enforce;
            set_mode(directory, store, ORG, enforce).await.map(drop)
        }
        other => panic!("no change {other}"),
    }
    .unwrap_or_else(|error| panic!("change {kind}: {error}"));
}

/// Each change is held in the writer in its turn while all the others are
/// asked for: none is decided on what the held one replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_of_every_kind_at_once_are_all_made_and_published() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    for held in 0..KINDS {
        let site = Site::new(&format!("alias-at-once-{held}"));
        let (store, directory, _) = small(&site).await;
        let directory = Arc::new(directory);
        let mut changes = tokio::task::JoinSet::new();
        store.arm_pause(POINT).expect("armed");
        changes.spawn(changing(Arc::clone(&directory), Arc::clone(&store), held));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        for kind in (0..KINDS).filter(|&kind| kind != held) {
            changes.spawn(changing(Arc::clone(&directory), Arc::clone(&store), kind));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        store.release_pause(POINT).expect("released");
        while let Some(made) = changes.join_next().await {
            made.expect("made");
        }
        let stored = load(&store).await.expect("loaded");
        assert_eq!(all(&directory), all(&stored), "with {held} held");
        let snapshot = directory.snapshot();
        assert_eq!(snapshot.aliases().len(), 3);
        assert_eq!(snapshot.accounts().len(), 4);
        assert_eq!(*directory.hosts().borrow(), *stored.snapshot().hosts());
        stored.finish().await;
        let directory = Arc::into_inner(directory).expect("the last holder");
        stop(store, directory).await;
    }
}

/// A grant is about whoever has the address when it is made.
#[tokio::test]
async fn an_alias_gets_no_address_that_is_granted() {
    let site = Site::new("alias-granted");
    let (store, directory, _) = small(&site).await;
    let sales = "sales@example.org";
    let grant = AccountChange::GrantSendAs(address(sales));
    change(&directory, &store, BOB, grant)
        .await
        .expect("granted");
    let before = log_length(&store).await;
    let taken = refused(create_alias(&directory, &store, sales, &[ALICE]).await);
    assert!(matches!(taken, Refusal::AddressGranted { .. }), "{taken}");
    assert_eq!(log_length(&store).await, before);
    let revoke = AccountChange::RevokeSendAs(address(sales));
    change(&directory, &store, BOB, revoke)
        .await
        .expect("revoked");
    create_alias(&directory, &store, sales, &[ALICE])
        .await
        .expect("created");
    stop(store, directory).await;
}

#[tokio::test]
async fn an_alias_leads_to_open_accounts_of_this_server() {
    let site = Site::new("alias-targets");
    let (store, directory, _) = small(&site).await;
    change(&directory, &store, CAROL, AccountChange::Delete)
        .await
        .expect("closed");
    let before = log_length(&store).await;
    for (targets, named) in [
        (&["x@example.com"][..], "Forwarding and SRS"),
        (&[ALICE, "x@example.com"], "Forwarding and SRS"),
        (&["nobody@example.org"], "no account has the address"),
        (&["postmaster@example.org"], "no account has the address"),
        (&[TEAM], "is an Alias, and mail is led to accounts only"),
        (&[ALICE, CAROL], "is closed, so it cannot be a target"),
        (&[ALICE, BOB, "ALICE@example.org"], "is named twice"),
        (&[], "at least one target"),
    ] {
        let made = create_alias(&directory, &store, "info@example.org", targets).await;
        let refused = refused(made).to_string();
        assert!(refused.contains(named), "{targets:?}: {refused}");
    }
    for (target, named) in [
        ("x@example.com", "Forwarding and SRS"),
        ("nobody@example.org", "no account has the address"),
        (TEAM, "is an Alias"),
        (CAROL, "is closed, so it cannot be a target"),
        (BOB, "is a target of the Alias team@example.org already"),
    ] {
        let refused = refused(add_target(&directory, &store, TEAM, target).await).to_string();
        assert!(refused.contains(named), "{target}: {refused}");
    }
    for (text, target, named) in [
        ("info@example.org", ALICE, "no Alias has the address"),
        (ALICE, ALICE, "no Alias has the address"),
        (TEAM, CAROL, "is not a target of"),
        (TEAM, "nobody@example.org", "is not a target of"),
    ] {
        let refused = refused(remove_target(&directory, &store, text, target).await).to_string();
        assert!(refused.contains(named), "{target}: {refused}");
    }
    let nobody = change_alias(&directory, &store, ALICE, AliasChange::Delete).await;
    assert!(matches!(refused(nobody), Refusal::NoSuchAlias { .. }));
    assert_eq!(log_length(&store).await, before);
    stop(store, directory).await;
}

#[tokio::test]
async fn the_targets_of_an_alias_change_and_the_last_one_stays() {
    use AccountState::Active;
    let site = Site::new("alias-change");
    let (store, directory, [alice, bob, carol]) = small(&site).await;
    let team = |ids: &[AccountId]| {
        let accounts: Vec<_> = ids.iter().map(|&id| (id, Active)).collect();
        found(Step::Alias, None, &accounts)
    };
    add_target(&directory, &store, TEAM, CAROL)
        .await
        .expect("added");
    assert_eq!(resolved(&directory, TEAM), team(&[alice, bob, carol]));
    remove_target(&directory, &store, TEAM, ALICE)
        .await
        .expect("removed");
    assert_eq!(resolved(&directory, TEAM), team(&[bob, carol]));

    // The account is held by its id: a rename keeps the target, which is
    // then named by its new address. A closed one can go.
    let rename = AccountChange::Rename(address("robert@example.org"));
    change(&directory, &store, BOB, rename)
        .await
        .expect("renamed");
    assert_eq!(resolved(&directory, TEAM), team(&[bob, carol]));
    change(&directory, &store, CAROL, AccountChange::Delete)
        .await
        .expect("closed");
    remove_target(&directory, &store, TEAM, CAROL)
        .await
        .expect("removed");
    let before = log_length(&store).await;
    let last = refused(remove_target(&directory, &store, TEAM, "robert@example.org").await);
    assert!(matches!(last, Refusal::LastTarget { .. }), "{last}");
    assert!(last.to_string().contains("admin alias delete"), "{last}");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(resolved(&directory, TEAM), team(&[bob]));
    let held = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), held);
    stop(store, directory).await;
}

#[tokio::test]
async fn an_alias_has_so_many_targets_and_no_more() {
    let site = Site::new("alias-limit");
    let (store, directory) = with_domains(&site, &[ORG]).await;
    created(&directory, &store, ALICE).await;
    let more = ALIAS_TARGETS_MAX + 1;
    store
        .tamper(
            GLOBAL,
            format!(
                "WITH RECURSIVE more(n) AS (SELECT 2 UNION ALL SELECT n + 1 FROM more WHERE n < {more})
                 INSERT INTO accounts (id, domain, local_part, suspended)
                 SELECT n, 1, 'b' || n, 0 FROM more"
            ),
        )
        .await
        .expect("written");
    let filled = load(&store).await.expect("loaded");
    let texts: Vec<String> = (2..=more)
        .map(|number| format!("b{number}@example.org"))
        .collect();
    let mut targets: Vec<&str> = texts.iter().map(String::as_str).collect();
    targets.push(ALICE);
    let too_many = refused(create_alias(&filled, &store, TEAM, &targets).await);
    assert_eq!(too_many, Refusal::TooManyTargets);
    let limit = ALIAS_TARGETS_MAX.to_string();
    assert!(too_many.to_string().contains(&limit), "{too_many}");
    create_alias(&filled, &store, TEAM, &targets[1..])
        .await
        .expect("within the limit");
    let too_many = refused(add_target(&filled, &store, TEAM, targets[0]).await);
    assert_eq!(too_many, Refusal::TooManyTargets);
    remove_target(&filled, &store, TEAM, targets[1])
        .await
        .expect("removed");
    add_target(&filled, &store, TEAM, targets[0])
        .await
        .expect("there is room again");
    filled.finish().await;
    stop(store, directory).await;
}

/// What is published and audited is decided on the snapshot, so the writer
/// refuses what the tables do not agree with.
#[tokio::test]
async fn a_change_of_an_alias_decided_on_an_old_snapshot_is_not_stored() {
    let site = Site::new("alias-outdated");
    let (store, directory, _) = small(&site).await;
    catch_all(&directory, &store, ORG, CAROL)
        .await
        .expect("chosen");
    let behind = load(&store).await.expect("loaded");
    add_target(&directory, &store, TEAM, CAROL)
        .await
        .expect("added");
    catch_all(&directory, &store, ORG, BOB)
        .await
        .expect("chosen");
    let before = log_length(&store).await;
    // Its entry would name fewer accounts than it led to.
    outdated(change_alias(&behind, &store, TEAM, AliasChange::Delete).await);
    outdated(no_catch_all(&behind, &store, ORG).await);
    outdated(catch_all(&behind, &store, ORG, ALICE).await);
    assert_eq!(log_length(&store).await, before);

    // Another Alias has the address, or another account the one of a target.
    change_alias(&directory, &store, TEAM, AliasChange::Delete)
        .await
        .expect("deleted");
    create_alias(&directory, &store, TEAM, &[ALICE, BOB])
        .await
        .expect("created");
    let rename = AccountChange::Rename(address("moved@example.net"));
    change(&directory, &store, CAROL, rename)
        .await
        .expect("renamed");
    created(&directory, &store, CAROL).await;
    let before = log_length(&store).await;
    outdated(remove_target(&behind, &store, TEAM, BOB).await);
    let fresh = "info@example.org";
    outdated(create_alias(&behind, &store, fresh, &[CAROL]).await);
    outdated(catch_all(&behind, &store, NET, CAROL).await);
    assert_eq!(log_length(&store).await, before);
    behind.finish().await;
    stop(store, directory).await;
}

/// Each order, forced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_a_domain_removal_and_an_alias_creation_wins() {
    let site = Site::new("alias-against-removal");
    let (store, one) = with_domains(&site, &[ORG, NET]).await;
    created(&one, &store, CAROL).await;
    for removal_first in [true, false] {
        let two = load(&store).await.expect("loaded");
        let removal = remove(&one, &store, ORG);
        let creation = create_alias(&two, &store, TEAM, &[CAROL]);
        if removal_first {
            let (removed, made) = in_this_order(&store, removal, creation).await;
            removed.expect("nothing used it yet");
            assert!(matches!(refusal(made), Refusal::NotHosted { .. }));
            add(&one, &store, ORG).await.expect("added");
        } else {
            let (made, removed) = in_this_order(&store, creation, removal).await;
            made.expect("the domain was there");
            assert_eq!(
                refusal(removed).to_string(),
                "example.org is still used by the Alias team@example.org"
            );
        }
        two.finish().await;
        // Whichever won, no Alias is without its domain.
        let loaded = load(&store).await.expect("loaded");
        assert_eq!(loaded.snapshot().aliases().is_empty(), removal_first);
        loaded.finish().await;
    }
    stop(store, one).await;
}

/// More than are listed, of each kind this family finds.
#[tokio::test]
async fn the_uses_by_aliases_and_catch_alls_are_counted_and_a_few_listed() {
    let site = Site::new("alias-many-uses");
    let (store, directory, _) = small(&site).await;
    store
        .tamper(
            GLOBAL,
            "WITH RECURSIVE more(n) AS (SELECT 10 UNION ALL SELECT n + 1 FROM more WHERE n < 309)
             INSERT INTO aliases (id, domain, local_part) SELECT n, 1, 'a' || n FROM more;
             INSERT INTO alias_targets (alias, account) SELECT id, 3 FROM aliases WHERE id > 1;
             WITH RECURSIVE more(n) AS (SELECT 10 UNION ALL SELECT n + 1 FROM more WHERE n < 209)
             INSERT INTO domains (id, name) SELECT n, 'd' || n || '.example' FROM more;
             INSERT INTO domain_catch_alls (domain, account) SELECT id, 3 FROM domains WHERE id > 9",
        )
        .await
        .expect("written");
    let used = refusal(remove(&directory, &store, NET).await).to_string();
    let targets = used.matches("the target ").count();
    let catch_alls = used.matches("the Catch-all ").count();
    let of_targets = format!(" and {} more, the Catch-all ", 300 - targets);
    assert!(used.contains(&of_targets), "{of_targets}: {used}");
    let of_catch_alls = format!(" and {} more", 200 - catch_alls);
    assert!(used.ends_with(&of_catch_alls), "{of_catch_alls}: {used}");
    assert_eq!(1 + targets + catch_alls, DOMAIN_USES_LISTED_MAX);

    let used = refusal(remove(&directory, &store, ORG).await).to_string();
    let aliases = used.matches("the Alias ").count();
    assert_eq!(2 + aliases, DOMAIN_USES_LISTED_MAX, "two accounts: {used}");
    let of_aliases = format!(" and {} more", 301 - aliases);
    assert!(used.ends_with(&of_aliases), "{of_aliases}: {used}");
    stop(store, directory).await;
}

#[tokio::test]
async fn a_domain_with_an_alias_or_a_target_stays() {
    let site = Site::new("alias-uses");
    let (store, directory, [alice, ..]) = small(&site).await;
    add_target(&directory, &store, TEAM, CAROL)
        .await
        .expect("added");
    catch_all(&directory, &store, ORG, CAROL)
        .await
        .expect("chosen");
    // An account of the domain that is its Catch-all counts once.
    catch_all(&directory, &store, NET, CAROL)
        .await
        .expect("chosen");
    let before = log_length(&store).await;
    for (domain, uses) in [
        (
            ORG,
            "the account alice@example.org, the account bob@example.org, \
             the Alias team@example.org",
        ),
        (
            NET,
            "the account carol@example.net, \
             the target carol@example.net of the Alias team@example.org, \
             the Catch-all carol@example.net of example.org",
        ),
    ] {
        assert_eq!(
            refusal(remove(&directory, &store, domain).await).to_string(),
            format!("{domain} is still used by {uses}")
        );
    }
    assert_eq!(log_length(&store).await, before);

    // Its own Catch-all is no use, and goes with it, as does all else that
    // is chosen for it.
    add(&directory, &store, "example.com").await.expect("added");
    for asked in [
        catch_all(&directory, &store, "example.com", ALICE).await,
        serve(&directory, &store, "example.com", ALICE).await,
        set_mode(&directory, &store, "example.com", MtaStsMode::Enforce).await,
    ] {
        asked.expect("chosen");
    }
    remove(&directory, &store, "example.com")
        .await
        .expect("nothing uses it");
    for (table, of_the_others) in [
        ("domain_catch_alls", 2),
        ("domain_postmasters", 2),
        ("domain_mta_sts", 0),
    ] {
        let stored: i64 = store
            .read(GLOBAL, move |connection| {
                let count = format!("SELECT count(*) FROM {table}");
                connection.query_row(&count, [], |row| row.get(0))
            })
            .await
            .expect("read");
        assert_eq!(stored, of_the_others, "{table}");
    }
    add(&directory, &store, "example.com").await.expect("added");
    let nobody = resolved(&directory, "nobody@example.com");
    assert_eq!(nobody, Resolution::Unknown);
    assert_eq!(postmaster_of(&directory, "example.com"), None);
    let mode = directory.snapshot().mta_sts_mode(&name("example.com"));
    assert_eq!(mode, Some(MtaStsMode::Testing));
    assert_eq!(postmaster_of(&directory, ORG), Some(alice));
    let held = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    assert_eq!(all(&directory), held);
    stop(store, directory).await;
}

/// What follows the names of the server, such as the certificates, has
/// nothing to do for an Alias.
#[tokio::test]
async fn no_change_of_an_alias_or_a_catch_all_tells_of_new_names() {
    let site = Site::new("alias-names");
    let (store, directory, _) = small(&site).await;
    let hosts = directory.hosts();
    let info = "info@example.org";
    for made in [
        create_alias(&directory, &store, info, &[ALICE]).await,
        add_target(&directory, &store, info, BOB).await,
        remove_target(&directory, &store, info, ALICE).await,
        change_alias(&directory, &store, info, AliasChange::Delete).await,
        catch_all(&directory, &store, ORG, ALICE).await.map(drop),
        no_catch_all(&directory, &store, ORG).await.map(drop),
    ] {
        made.expect("made");
    }
    assert!(!hosts.has_changed().expect("open"), "no name came or went");
    add(&directory, &store, "example.com").await.expect("added");
    assert!(hosts.has_changed().expect("open"));
    stop(store, directory).await;
}

/// What the entries of an Alias show is what stands for it, until it is
/// deleted.
#[tokio::test]
async fn an_alias_is_audited_by_a_pseudonym_that_goes_with_it() {
    let site = Site::new("alias-audited");
    let (store, directory, accounts) = small(&site).await;
    let pseudonyms = async || -> Vec<String> {
        store
            .read(GLOBAL, |connection| {
                connection
                    .prepare("SELECT pseudonym FROM audit_alias_pseudonyms ORDER BY alias")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .await
            .expect("read")
    };
    let [team] = &pseudonyms().await[..] else {
        panic!("one Alias")
    };
    create_alias(&directory, &store, "info@example.org", &[ALICE])
        .await
        .expect("created");
    add_target(&directory, &store, TEAM, CAROL)
        .await
        .expect("added");
    remove_target(&directory, &store, TEAM, BOB)
        .await
        .expect("removed");
    change_alias(&directory, &store, TEAM, AliasChange::Delete)
        .await
        .expect("deleted");
    let named: Vec<(i64, String)> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT account, pseudonym FROM audit_pseudonyms")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .await
        .expect("read");
    let [alice, bob, carol] = accounts.map(|account| {
        let of_account = |row: &&(i64, String)| row.0.cast_unsigned() == account.allocated().get();
        named.iter().find(of_account).expect("named").1.as_str()
    });
    let entries = entries(&store).await;
    let about: Vec<_> = entries
        .iter()
        .filter(|entry| entry[1].as_deref() == Some("alias"))
        .map(|[action, _, target, old, new]| {
            let accounts = |value: &Option<String>| -> Vec<String> {
                let value = value.iter().flat_map(|value| value.split(", "));
                value.map(str::to_owned).collect()
            };
            let action = action.as_deref().expect("an action");
            let of_team = target.as_deref() == Some(team);
            (action, of_team, accounts(old), accounts(new))
        })
        .collect();
    let of = |names: &[&str]| {
        names
            .iter()
            .map(|&name| name.to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        about,
        [
            ("alias.create", true, of(&[]), of(&[alice, bob])),
            ("alias.create", false, of(&[]), of(&[alice])),
            ("alias.target.add", true, of(&[]), of(&[carol])),
            ("alias.target.remove", true, of(&[bob]), of(&[])),
            ("alias.delete", true, of(&[alice, carol]), of(&[])),
        ]
    );
    let shown = format!("{entries:?}");
    for part in ["team", "info", "alice", "bob", "carol"] {
        assert!(!shown.contains(part), "{part}: {shown}");
    }
    let [left] = &pseudonyms().await[..] else {
        panic!("the one of the other Alias")
    };
    assert_ne!(left, team);
    // The next Alias at that address is another one.
    create_alias(&directory, &store, TEAM, &[ALICE])
        .await
        .expect("created");
    let after = pseudonyms().await;
    assert_eq!(after.len(), 2);
    assert!(!after.contains(team));
    stop(store, directory).await;
}

#[tokio::test]
async fn a_restart_resolves_every_address_as_before() {
    let site = Site::new("alias-restart");
    let (store, directory, _) = small(&site).await;
    catch_all(&directory, &store, ORG, CAROL)
        .await
        .expect("chosen");
    change(&directory, &store, BOB, AccountChange::Suspend)
        .await
        .expect("suspended");
    let probes = [
        ALICE,
        BOB,
        CAROL,
        TEAM,
        "team+x@example.org",
        "postmaster+x@example.org",
        "nobody@example.org",
        "nobody@example.net",
    ];
    let before: Vec<_> = probes.map(|text| resolved(&directory, text)).into();
    let held = all(&directory);
    stop(store, directory).await;
    let (store, directory) = site.start().await;
    let after: Vec<_> = probes.map(|text| resolved(&directory, text)).into();
    assert_eq!(after, before);
    assert_eq!(all(&directory), held);
    stop(store, directory).await;
}

#[tokio::test]
async fn a_refused_alias_row_stops_the_start_and_shows_no_address() {
    let number = |number| AliasId::from_allocated(NonZeroU64::new(number).expect("not zero"));
    let ninth = format!("the stored Alias {}", number(9));
    let first_target = format!("the stored target of the Alias {}", number(1));
    let alias = |values: &str| {
        format!(
            "INSERT INTO aliases VALUES ({values}); \
             INSERT INTO alias_targets VALUES (9, 1, NULL)"
        )
    };
    for (index, (sql, what, expected)) in [
        (alias("9, 7, 'secret'"), &ninth, RowProblem::NoDomain),
        (alias("9, 1, 'Secret'"), &ninth, RowProblem::LocalPartForm),
        (
            alias("9, 1, 'secret+tag'"),
            &ninth,
            RowProblem::Address(InvalidAddress::Tag),
        ),
        (
            alias(&format!("9, 1, '{}'", RESERVED_LOCAL_PARTS[0])),
            &ninth,
            RowProblem::Reserved,
        ),
        (alias("9, 1, 'alice'"), &ninth, RowProblem::AddressOfAccount),
        (
            alias("-9, 1, 'secret'"),
            &"the stored Alias -9".to_owned(),
            RowProblem::AliasId,
        ),
        (
            "INSERT INTO aliases VALUES (9, 1, 'secret')".to_owned(),
            &ninth,
            RowProblem::NoTarget,
        ),
        (
            "INSERT INTO alias_targets VALUES (9, 1, NULL)".to_owned(),
            &format!("the stored target of the Alias {}", number(9)),
            RowProblem::NoAlias,
        ),
        (
            "INSERT INTO alias_targets VALUES (1, 9, NULL)".to_owned(),
            &first_target,
            RowProblem::NoAccount,
        ),
        (
            "INSERT INTO alias_targets VALUES (1, NULL, 'secret@example.com')".to_owned(),
            &first_target,
            RowProblem::ExternalTarget,
        ),
        (
            "INSERT INTO domain_catch_alls VALUES (1, 9)".to_owned(),
            &"the stored Catch-all of the Hosted domain `example.org`".to_owned(),
            RowProblem::NoAccount,
        ),
        (
            "INSERT INTO domain_catch_alls VALUES (7, 1)".to_owned(),
            &"the stored Catch-all of the Hosted domain `7`".to_owned(),
            RowProblem::NoDomain,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("refused-alias-{index}"));
        let (store, directory, _) = small(&site).await;
        for sql in sql.split("; ") {
            store.tamper(GLOBAL, sql).await.expect("written");
        }
        let refused = load(&store).await.err().expect("refused");
        let (LoadError::Row { problem, .. } | LoadError::AliasRow { problem, .. }) = &refused
        else {
            panic!("{refused:?}")
        };
        assert_eq!(*problem, expected);
        let text = refused.to_string();
        assert!(text.contains(what), "{what}: {text}");
        assert!(!text.to_lowercase().contains("secret"), "{text}");
        assert!(!text.contains("alice"), "{text}");
        stop(store, directory).await;
    }
}

/// One change moves two answers at once. While the writer holds it, both are
/// those of before; once it is answered, both are those of after. A thread
/// asks all along, and must meet each state in its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resolution_is_of_before_a_change_or_of_after_it() {
    use AccountState::Active;
    const POINT: PausePoint = PausePoint::WriterCommit;
    fn answers(snapshot: &Snapshot) -> (Resolution, Resolution) {
        let of = |local_part| snapshot.resolve(local_part, ORG);
        (of("team"), of("nobody"))
    }
    let site = Site::new("alias-whole");
    let (store, directory, [alice, bob, _]) = small(&site).await;
    catch_all(&directory, &store, ORG, BOB)
        .await
        .expect("chosen");
    let both = [(alice, Active), (bob, Active)];
    let states = [
        (
            found(Step::Alias, None, &both),
            found(Step::CatchAll, None, &both[1..]),
        ),
        (found(Step::Alias, None, &both[..1]), Resolution::Unknown),
    ];

    let directory = Arc::new(directory);
    let done = Arc::new(AtomicBool::new(false));
    let last_seen = Arc::new(AtomicUsize::new(usize::MAX));
    let reading = std::thread::spawn({
        let (directory, done) = (Arc::clone(&directory), Arc::clone(&done));
        let (states, last_seen) = (states.clone(), Arc::clone(&last_seen));
        move || {
            while !done.load(Ordering::Relaxed) {
                let found = answers(&directory.snapshot());
                let state = states.iter().position(|state| *state == found);
                let state = state.unwrap_or_else(|| panic!("a mix: {found:?}"));
                last_seen.store(state, Ordering::Relaxed);
            }
        }
    });
    for _ in 0..10 {
        for (after, asked) in [(1, AccountChange::Delete), (0, AccountChange::Undelete)] {
            let before = 1 - after;
            store.arm_pause(POINT).expect("armed");
            let mut changing = std::pin::pin!(change(&directory, &store, BOB, asked));
            while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
                let early = tokio::time::timeout(Duration::from_millis(1), changing.as_mut());
                assert!(early.await.is_err(), "answered before the commit");
            }
            let held = directory.snapshot();
            assert_eq!(answers(&held), states[before]);
            store.release_pause(POINT).expect("released");
            changing.await.expect("changed");
            assert_eq!(answers(&directory.snapshot()), states[after]);
            assert_eq!(answers(&held), states[before], "what is held stays");
            while last_seen.load(Ordering::Relaxed) != after {
                assert!(!reading.is_finished(), "it met a mix");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
    done.store(true, Ordering::Relaxed);
    reading.join().expect("each resolution was whole");
    let directory = Arc::into_inner(directory).expect("the last holder");
    stop(store, directory).await;
}

/// Nothing makes an external target yet: its ops are replayed here from a
/// log made by hand.
#[tokio::test]
async fn an_external_target_is_stored_and_removed_like_another() {
    let external = |name: &str| AliasTarget::External(format!("{name}@example.com"));
    let alias = AliasId::from_allocated(NonZeroU64::MIN);
    let of_target = |target| OfTarget { alias, target };
    let ops = [
        Logged::CreateAlias(CreateAlias {
            id: alias,
            domain: DomainId::from_allocated(NonZeroU64::MIN),
            local_part: "team".to_owned(),
            targets: vec![AliasTarget::Account(account_number(1)), external("a")],
        }),
        Logged::AddAliasTarget(of_target(external("b"))),
        Logged::AddAliasTarget(of_target(AliasTarget::Account(account_number(2)))),
        Logged::RemoveAliasTarget(of_target(external("a"))),
        Logged::RemoveAliasTarget(of_target(AliasTarget::Account(account_number(1)))),
    ];
    let site = Site::new("alias-external");
    let (store, directory) = with_domains(&site, &[ORG]).await;
    let mut recorded = Vec::new();
    for op in ops {
        let mut batch = Batch::new(peer(), Origin::Administrator, AT);
        batch.push::<Users>(ORG.to_owned());
        let committed = store.submit(GLOBAL, batch).await.expect("committed");
        let logged = LoggedOp {
            seq: committed.seq(0).expect("one op"),
            family: DirectoryFamily::ID.code(),
            variant: op.variant(),
            version: 1,
            origin: Origin::Administrator,
            actor: peer(),
            at_unix_ms: AT,
            payload: op.encode().expect("encoded"),
        };
        recorded.push(logged.to_envelope_bytes().expect("encoded"));
    }
    stop(store, directory).await;

    let site = Site::new("alias-external-replayed");
    let store = site.open().await;
    store.replay(GLOBAL, recorded).await.expect("replayed");
    let left: Vec<(i64, Option<i64>, Option<String>)> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT alias, account, external_address FROM alias_targets ORDER BY 2")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .await
        .expect("read");
    let expected = [
        (1, None, Some("b@example.com".to_owned())),
        (1, Some(2), None),
    ];
    assert_eq!(left, expected);
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
}

/// A directory of `size` accounts and as many Aliases, each of two accounts.
fn large(size: u64) -> Snapshot {
    let mut contents = Contents::default();
    contents.domains.insert(name(ORG), BTreeSet::new());
    for number in 1..=size {
        let account = Account::new(address(&format!("user{number}@{ORG}")));
        contents.accounts.insert(account_number(number), account);
        let next = number % size + 1;
        let alias = Alias {
            address: address(&format!("alias{number}@{ORG}")),
            targets: BTreeSet::from([account_number(number), account_number(next)]),
        };
        let id = AliasId::from_allocated(NonZeroU64::new(number).expect("not zero"));
        contents.aliases.insert(id, alias);
    }
    contents.catch_alls.insert(name(ORG), account_number(1));
    let server = HostSet::new(name(MAIL_HOST)).expect("short enough");
    Snapshot::new(&server, contents).expect("short enough")
}

/// What is resolved to time it: the kind of address, and what stands around
/// its number.
const TIMED: [(&str, &str, &str); 4] = [
    ("an account", "user", ""),
    ("an Alias of two accounts", "alias", ""),
    ("a plus-address of an Alias", "alias", "+tag"),
    ("the Catch-all", "nobody", "+tag"),
];

/// How long `rounds` resolutions in `snapshot` take, of `texts` in turn.
fn timed(snapshot: &Snapshot, texts: &[String], rounds: u32) -> Duration {
    let mut texts = texts.iter().cycle();
    let start = SystemClock.monotonic();
    for _ in 0..rounds {
        let text = texts.next().expect("endless");
        let resolution = snapshot.resolve(black_box(text), black_box(ORG));
        assert!(matches!(black_box(resolution), Resolution::Found(_)));
    }
    SystemClock.monotonic() - start
}

/// The bound is far above what the depth of the maps makes of it, and far
/// below the thousand times that going through the accounts would take. The
/// quickest of many short runs is what no other process slowed down.
#[test]
fn a_resolution_costs_the_same_whatever_the_number_of_accounts() {
    const SIZES: [u64; 2] = [10, 10_000];
    const BOUND: u32 = 20;
    let snapshots = SIZES.map(large);
    for (kind, prefix, suffix) in TIMED {
        let [small, large] = [0, 1].map(|index| {
            let step = usize::try_from(SIZES[index] / 10).expect("small");
            let texts: Vec<String> = (1..=SIZES[index])
                .step_by(step)
                .map(|number| format!("{prefix}{number}{suffix}"))
                .collect();
            let runs = (0..50).map(|_| timed(&snapshots[index], &texts, 50));
            runs.min().expect("some")
        });
        assert!(large < small * BOUND, "{kind}: {small:?}, then {large:?}");
    }
}

#[test]
#[ignore = "a measurement, on a release build: see docs/testing.md"]
fn how_long_a_resolution_takes() {
    const ROUNDS: u32 = 200_000;
    for size in [10, 10_000] {
        let snapshot = large(size);
        for (kind, prefix, suffix) in TIMED {
            let texts: Vec<String> = (1..=size)
                .map(|number| format!("{prefix}{number}{suffix}"))
                .collect();
            let taken = timed(&snapshot, &texts, ROUNDS);
            let each = taken.as_secs_f64() * 1e6 / f64::from(ROUNDS);
            println!("{size} accounts and Aliases, {kind}: {each:.2} microseconds");
        }
    }
}
