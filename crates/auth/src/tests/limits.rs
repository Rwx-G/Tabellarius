//! What limits the sign-ins of every protocol (FR-20), on a store.

use tabellarius_types::limits::{
    SIGN_IN_ACCOUNT_SUCCESSES_BURST, SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX,
    SIGN_IN_SUCCESS_ROWS_PER_HOUR, SIGN_IN_SUCCESSES_BURST, SIGN_IN_SUCCESSES_INTERVAL,
};
use tabellarius_types::peer::{OriginalClient, TrustedRelays};

use super::*;

const NOBODY: &str = "nobody@example.org";
const MINUTE: Duration = Duration::from_secs(60);

fn set(site: &Site, source: u32, account: u32) {
    let rate = |burst| Rate {
        burst,
        interval: MINUTE,
    };
    let mut limits = site.limits.lock().expect("sound");
    (limits.source, limits.account) = (rate(source), rate(account));
}

/// An address of a network of its own for each number.
fn network(number: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 18, number, 1))
}

/// What a sign-in is told, in words that can be compared.
fn told(outcome: &Result<Authenticated, SignInError>) -> String {
    match outcome {
        Ok(_) => "signed in".to_owned(),
        Err(error) => error.to_string(),
    }
}

fn wait_of(outcome: &Result<Authenticated, SignInError>) -> Option<Duration> {
    match outcome {
        Err(SignInError::Limited { wait }) => Some(*wait),
        _ => None,
    }
}

/// Sign-ins over IMAP from `peer`.
struct From<'a> {
    site: &'a Site,
    auth: &'a Auth,
    store: &'a Store,
    peer: IpAddr,
}

impl From<'_> {
    async fn try_in(&self, login: &str, password: &str) -> Result<Authenticated, SignInError> {
        let imap = Protocol::Imap;
        self.site
            .sign_in_from(self.auth, self.store, login, password, imap, self.peer)
            .await
    }

    /// Fails `times` times, each with a password of its own.
    async fn fail(&self, login: &str, times: u32) {
        for number in 0..times {
            let outcome = self.try_in(login, &format!("a wrong one {number}")).await;
            assert!(matches!(outcome, Err(SignInError::Refused)), "{outcome:?}");
        }
    }
}

fn from<'a>(site: &'a Site, auth: &'a Auth, store: &'a Store, number: u8) -> From<'a> {
    let peer = network(number);
    From {
        site,
        auth,
        store,
        peer,
    }
}

#[tokio::test]
async fn the_failures_of_every_protocol_limit_a_source_on_each() {
    let site = Site::new("limit-source").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let burst = u32::try_from(Protocol::ALL.len()).expect("few");
    set(&site, burst, 100);
    for protocol in Protocol::ALL {
        let guess = format!("a guess over {}", protocol.name());
        let failed = site.sign_in_from(&auth, &store, USER, &guess, protocol, network(1));
        failed.await.expect_err("refused");
    }
    let hashed = auth.hashing.probe.run();
    // Whatever the address, and from any host of the network.
    let neighbour = IpAddr::V4(Ipv4Addr::new(198, 18, 1, 200));
    for protocol in Protocol::ALL {
        for (login, password) in [(USER, OLD), (NOBODY, NEW), ("", "")] {
            let limited = site.sign_in_from(&auth, &store, login, password, protocol, neighbour);
            assert_eq!(wait_of(&limited.await), Some(MINUTE), "{protocol:?}");
        }
    }
    assert_eq!(auth.hashing.probe.run(), hashed, "no password is looked at");
    let limited = site.limited.lock().expect("sound").clone();
    assert_eq!(limited, vec![LimitedBy::Source; 3 * Protocol::ALL.len()]);

    // They are failures of the journal.
    let journal = site.journal(&auth, &store).await;
    assert!(journal.iter().all(|row| !row.succeeded));
    let failed: i64 = journal.iter().map(|row| row.count).sum();
    assert_eq!(failed, 4 * i64::from(burst));

    let other = from(&site, &auth, &store, 2);
    other.try_in(USER, OLD).await.expect("another network");
    site.clock.elapse(MINUTE);
    let again = from(&site, &auth, &store, 1);
    assert_eq!(told(&again.try_in(USER, OLD).await), "signed in");
}

#[tokio::test]
async fn a_limited_account_still_opens_to_its_devices() {
    let site = Site::new("limit-account").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let scopes = Scopes::of(Protocol::Imap);
    let app_password = auth
        .create_app_password(&store, id(1), "a phone", scopes, actor(), Origin::User)
        .await
        .expect("created");
    let secret = app_password.secret().to_string();
    let at_home = from(&site, &auth, &store, 1);
    at_home.try_in(USER, OLD).await.expect("signed in");
    set(&site, 5, 10);
    for guesser in [2, 3] {
        from(&site, &auth, &store, guesser).fail(USER, 5).await;
    }
    let hashed = auth.hashing.probe.run();
    let elsewhere = from(&site, &auth, &store, 4);
    // The right password is not told from a wrong one.
    for password in [OLD, NEW] {
        let limited = elsewhere.try_in(USER, password).await;
        assert_eq!(wait_of(&limited), Some(MINUTE));
    }
    assert_eq!(auth.hashing.probe.run(), hashed);
    let limited = site.limited.lock().expect("sound").clone();
    assert_eq!(limited, [LimitedBy::Account; 2]);
    at_home.try_in(USER, OLD).await.expect("a known source");
    elsewhere
        .try_in(USER, &secret)
        .await
        .expect("an App password");
    // Which makes its source known, and frees no attempt for another one.
    elsewhere.try_in(USER, OLD).await.expect("known now");
    let stranger = from(&site, &auth, &store, 5);
    assert_eq!(wait_of(&stranger.try_in(USER, OLD).await), Some(MINUTE));
    // Another account is not concerned.
    stranger.fail("user02@example.org", 1).await;
}

/// An App password signs in even from a source that is limited, and one that
/// is wrong is a wrong password.
#[tokio::test]
async fn an_app_password_is_looked_up_before_the_limits() {
    let site = Site::new("limit-app-password").await;
    let (store, auth) = (site.open().await, site.auth());
    let mut secrets = Vec::new();
    for account in [1, 1] {
        let scopes = Scopes::of(Protocol::Imap);
        let new = auth.create_app_password(&store, id(account), "x", scopes, actor(), Origin::User);
        secrets.push(new.await.expect("created"));
    }
    let [good, revoked] = &secrets[..] else {
        panic!("two")
    };
    auth.revoke_app_password(&store, id(1), revoked.id, actor(), Origin::User)
        .await
        .expect("revoked");
    set(&site, 5, 100);
    let device = from(&site, &auth, &store, 1);
    device.fail(USER, 4).await;
    let wrong = device.try_in(USER, &revoked.secret()).await;
    assert_eq!(told(&wrong), told(&Err(SignInError::Refused)));
    let wrong = device.try_in(USER, &revoked.secret()).await;
    assert!(wait_of(&wrong).is_some());
    for _ in 0..10 {
        let good = device.try_in(USER, &good.secret()).await;
        assert_eq!(told(&good), "signed in");
    }
}

/// The acceptance criterion: nothing tells which addresses have an account.
#[tokio::test]
async fn an_address_without_an_account_is_limited_at_the_same_moments() {
    let mut told_of = Vec::new();
    for login in [USER, NOBODY] {
        let site = Site::new(&format!("limit-oracle-{}", login == USER)).await;
        let (store, auth) = (site.open().await, site.auth());
        set_password(&auth, &store, id(1), OLD).await;
        set(&site, 4, 6);
        let mut answers = Vec::new();
        for step in 0..60u8 {
            // Some are repeated, over the same protocol or another.
            let password = format!("a guess {}", step / 5);
            let protocol = Protocol::ALL[usize::from(step / 2) % Protocol::ALL.len()];
            let peer = network(step % 3);
            let guess = site.sign_in_from(&auth, &store, login, &password, protocol, peer);
            answers.push(told(&guess.await));
            site.clock.elapse(Duration::from_millis(7_300));
        }
        told_of.push(answers);
    }
    assert_eq!(told_of[0], told_of[1]);
    let mut kinds: Vec<_> = told_of[0].clone();
    kinds.sort();
    kinds.dedup();
    assert!(
        kinds.len() > 5,
        "both answers, and several waits: {kinds:?}"
    );
}

/// An account may have other protocols than another, and an address without
/// any has none.
#[tokio::test]
async fn a_guess_over_two_protocols_is_charged_as_two_whatever_the_address() {
    let site = Site::new("limit-protocols").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    set(
        &site,
        100,
        u32::try_from(Protocol::ALL.len()).expect("few") + 1,
    );
    for login in [USER, NOBODY] {
        for protocol in Protocol::ALL {
            for _ in 0..2 {
                let guess = site.sign_in_from(&auth, &store, login, NEW, protocol, network(1));
                assert!(matches!(guess.await, Err(SignInError::Refused)), "{login}");
            }
        }
        let other = from(&site, &auth, &store, 2);
        other.fail(login, 1).await;
        assert_eq!(
            wait_of(&other.try_in(login, NEW).await),
            Some(MINUTE),
            "{login}"
        );
    }
}

#[tokio::test]
async fn a_wrong_password_that_is_repeated_is_charged_and_hashed_once() {
    let site = Site::new("limit-repeated").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    set(&site, 3, 100);
    let device = from(&site, &auth, &store, 1);
    let probe = &auth.hashing.probe;
    let before = probe.run();
    for _ in 0..20 {
        let outcome = device.try_in(USER, NEW).await;
        assert_eq!(told(&outcome), told(&Err(SignInError::Refused)));
    }
    assert_eq!(probe.run() - before, 1);
    // Two are left, and the second one is another address.
    device.fail(USER, 1).await;
    device.fail(NOBODY, 1).await;
    assert!(wait_of(&device.try_in(USER, NEW).await).is_some());

    // It is looked at again once it may be right.
    site.clock.elapse(MINUTE * 3);
    set_password(&auth, &store, id(1), NEW).await;
    device.try_in(USER, NEW).await.expect("the password now");
}

/// The matrix: one that is suspended is not refused for longer than that.
#[tokio::test]
async fn a_password_is_not_wrong_for_good_when_the_account_was_suspended() {
    let site = Site::new("limit-suspended").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    site.roster.set_state(USER, AccountState::Suspended);
    for _ in 0..2 {
        assert!(!site.imap(&auth, &store, OLD).await);
    }
    site.roster.set_state(USER, AccountState::Active);
    assert!(site.imap(&auth, &store, OLD).await);
}

/// Starts `count` sign-ins at once from one source, whose hashes are held.
fn start(
    site: &Arc<Site>,
    auth: &Arc<Auth>,
    store: &Arc<Store>,
    passwords: impl Iterator<Item = String>,
) -> Vec<tokio::task::JoinHandle<Result<Authenticated, SignInError>>> {
    passwords
        .map(|password| {
            let (site, auth, store) = (site.clone(), auth.clone(), store.clone());
            tokio::spawn(async move {
                let device = from(&site, &auth, &store, 1);
                device.try_in(USER, &password).await
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_more_than_the_burst_reach_a_hash_at_once() {
    const BURST: usize = 6;
    let site = Arc::new(Site::new("limit-parallel").await);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    set(&site, BURST as u32, 100);
    let probe = Arc::clone(&auth.hashing.probe);
    let count = async |passwords: Vec<String>| {
        let before = probe.run();
        let limited = || site.limited.lock().expect("sound").len();
        let limited_before = limited();
        let expected = passwords.len() - BURST;
        probe.hold();
        let started = start(&site, &auth, &store, passwords.into_iter());
        until("the others are limited", || {
            limited() - limited_before == expected
        })
        .await;
        probe.release();
        for sign_in in started {
            sign_in.await.expect("ran").expect_err("no right one");
        }
        probe.run() - before
    };
    let several = (0..30).map(|number| format!("a guess {number}")).collect();
    assert_eq!(count(several).await, BURST);
    let device = from(&site, &auth, &store, 1);
    assert_eq!(wait_of(&device.try_in(USER, OLD).await), Some(MINUTE));

    // Of one password tried at once, one attempt stays charged.
    site.clock.elapse(MINUTE * BURST as u32);
    assert!(count(vec![NEW.to_owned(); 30]).await <= BURST);
    device.fail(NOBODY, BURST as u32 - 1).await;
    assert_eq!(wait_of(&device.try_in(USER, OLD).await), Some(MINUTE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_leaves_during_the_hash_keeps_the_charge_and_who_signs_in_does_not() {
    let site = Arc::new(Site::new("limit-leaving").await);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    set(&site, 2, 100);
    let device = from(&site, &auth, &store, 1);
    for _ in 0..10 {
        device.try_in(USER, OLD).await.expect("given back");
    }
    let probe = Arc::clone(&auth.hashing.probe);
    probe.hold();
    // Even with the right password: nobody knows it was.
    let leaving = start(
        &site,
        &auth,
        &store,
        [OLD, OLD].map(str::to_owned).into_iter(),
    );
    until("they hash", || probe.running() == 2).await;
    for caller in leaving {
        caller.abort();
        assert!(caller.await.expect_err("left").is_cancelled());
    }
    probe.release();
    assert_eq!(wait_of(&device.try_in(USER, OLD).await), Some(MINUTE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_the_server_cannot_judge_is_not_charged() {
    let site = Arc::new(Site::new("limit-fault").await);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let broken = Site::new("limit-fault-broken").await;
    let without = broken.open_without_credentials().await;
    set(&site, 1, 1);
    for _ in 0..5 {
        let outcome = from(&site, &auth, &without, 1).try_in(USER, OLD).await;
        assert!(
            matches!(outcome, Err(SignInError::Unavailable(_))),
            "{outcome:?}"
        );
    }
    assert_eq!(site.failures.load(Ordering::Relaxed), 0);

    // Every place to hash is taken from elsewhere: refused, for no fault of
    // its own.
    let probe = Arc::clone(&auth.hashing.probe);
    let mut places = Vec::new();
    for _ in 0..CONCURRENT_PASSWORD_HASHES {
        places.push(auth.hashing.turn().await.expect("free"));
    }
    let waiting: Vec<_> = (0..PASSWORD_HASHES_WAITING_MAX)
        .map(|_| {
            let auth = Arc::clone(&auth);
            tokio::spawn(async move { auth.hashing.turn().await.map(drop) })
        })
        .collect();
    until("the queue is full", || auth.hashing.free_places() == 0).await;
    let hashed = probe.run();
    for _ in 0..5 {
        let outcome = from(&site, &auth, &store, 1).try_in(USER, OLD).await;
        assert!(matches!(outcome, Err(SignInError::Refused)), "{outcome:?}");
    }
    assert_eq!(probe.run(), hashed);
    drop(places);
    for waited in waiting {
        waited.await.expect("ran");
    }
    let outcome = from(&site, &auth, &store, 1).try_in(USER, OLD).await;
    assert_eq!(told(&outcome), "signed in");
}

#[tokio::test]
async fn a_restart_forgets_the_limits_and_keeps_the_known_sources() {
    let site = Site::new("limit-restart").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    from(&site, &auth, &store, 1)
        .try_in(USER, OLD)
        .await
        .expect("signed in");
    site.journal(&auth, &store).await;
    site.clock.elapse(DAY * 3);
    set(&site, 100, 2);
    from(&site, &auth, &store, 2).fail(USER, 2).await;
    let stranger = async |auth: &Auth, store: &Store| {
        let stranger = from(&site, auth, store, 3);
        stranger.try_in(USER, NEW).await
    };
    assert!(wait_of(&stranger(&auth, &store).await).is_some());
    drop(auth);
    close(store).await;

    let (store, auth) = (site.open().await, site.auth());
    auth.recall_known_sources(&store).await.expect("read");
    assert!(wait_of(&stranger(&auth, &store).await).is_none());
    from(&site, &auth, &store, 2).fail(USER, 1).await;
    assert!(wait_of(&stranger(&auth, &store).await).is_some());
    // The network is known, by another of its hosts, and as long as it was.
    let known = async || {
        let peer = IpAddr::V4(Ipv4Addr::new(198, 18, 1, 99));
        let guess = site.sign_in_from(&auth, &store, USER, NEW, Protocol::Imap, peer);
        wait_of(&guess.await).is_none()
    };
    assert!(known().await);
    let known_for = |days| site.limits.lock().expect("sound").known_source_for = DAY * days;
    known_for(3);
    assert!(!known().await);
    known_for(4);
    assert!(known().await);
}

/// The client is the one that is limited, and known, not its relay.
#[tokio::test]
async fn the_client_a_trusted_relay_names_is_the_source() {
    let site = Site::new("limit-relay").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    set(&site, 1, 100);
    let relays = TrustedRelays::parse("192.0.2.1").expect("read");
    let sign_in = async |client: Option<IpAddr>, password: &str| {
        let mut peer = relays.peer(peer(1));
        peer.speak_for(OriginalClient {
            address: client,
            helo: None,
        });
        let credential = Credential {
            login: USER,
            password: Password::new(password.to_owned()),
        };
        auth.authenticate(&store, credential, Protocol::Imap, &peer, &site.proof)
            .await
    };
    for client in [Some(network(1)), Some(network(2)), None] {
        sign_in(client, NEW).await.expect_err("refused");
        assert!(wait_of(&sign_in(client, OLD).await).is_some());
    }
    sign_in(Some(network(3)), OLD).await.expect("signed in");
    let journal = site.journal(&auth, &store).await;
    let from = |succeeded| -> BTreeSet<_> {
        let rows = journal.iter().filter(|row| row.succeeded == succeeded);
        rows.filter_map(|row| row.peer.clone()).collect()
    };
    let shown = |addresses: &[IpAddr]| addresses.iter().map(ToString::to_string).collect();
    assert_eq!(from(true), shown(&[network(3)]));
    assert_eq!(from(false), shown(&[network(1), network(2), peer(1)]));
}

/// A client that signs in again and again writes little, then waits.
#[tokio::test]
async fn sign_ins_without_end_share_a_row_and_wait() {
    let site = Site::new("limit-successes").await;
    let (store, auth) = (site.open().await, site.auth());
    let scopes = Scopes::of(Protocol::Imap);
    let new = auth.create_app_password(&store, id(1), "x", scopes, actor(), Origin::User);
    let secret = new.await.expect("created").secret().to_string();
    set(&site, 5, 5);
    let device = from(&site, &auth, &store, 1);
    for number in 0..SIGN_IN_SUCCESSES_BURST {
        let outcome = device.try_in(USER, &secret).await;
        assert_eq!(told(&outcome), "signed in", "{number}");
    }
    // A wrong one is told the same: neither is said to be right.
    for password in [&secret, NEW] {
        let limited = device.try_in(USER, password).await;
        assert_eq!(wait_of(&limited), Some(SIGN_IN_SUCCESSES_INTERVAL));
    }
    let limited = site.limited.lock().expect("sound").clone();
    assert_eq!(limited, [LimitedBy::Successes; 2]);
    let other = from(&site, &auth, &store, 2).try_in(USER, &secret).await;
    assert_eq!(told(&other), "signed in");
    let journal = site.journal(&auth, &store).await;
    let counts: Vec<_> = journal
        .iter()
        .filter(|row| row.succeeded)
        .map(|row| row.count)
        .collect();
    assert_eq!(counts, [i64::from(SIGN_IN_SUCCESSES_BURST), 1]);
}

/// One User with an App password and as many networks as they like.
#[tokio::test]
async fn sign_ins_from_everywhere_leave_the_others_their_networks() {
    const TRAVELLER: &str = "user03@example.org";
    let site = Site::new("limit-everywhere").await;
    let traveller = Principal {
        account: id(3),
        principal: PrincipalType::User,
        state: AccountState::Active,
    };
    let add = |login: &str| {
        let mut accounts = site.roster.accounts.lock().expect("sound");
        accounts.insert(login.to_owned(), traveller);
    };
    add(TRAVELLER);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let scopes = Scopes::of(Protocol::Imap);
    let new = auth.create_app_password(&store, id(3), "x", scopes, actor(), Origin::User);
    let secret = new.await.expect("created").secret().to_string();
    let at_home = from(&site, &auth, &store, 1);
    at_home.try_in(USER, OLD).await.expect("signed in");
    site.clock.elapse(Duration::from_millis(1));
    let everywhere = async |number: u32| {
        let [.., high, low] = number.to_be_bytes();
        let peer = IpAddr::V4(Ipv4Addr::new(10, high, low, 1));
        let imap = Protocol::Imap;
        site.sign_in_from(&auth, &store, TRAVELLER, &secret, imap, peer)
            .await
    };
    for number in 0..SIGN_IN_ACCOUNT_SUCCESSES_BURST {
        everywhere(number).await.expect("not too many");
    }
    let limited = everywhere(SIGN_IN_ACCOUNT_SUCCESSES_BURST).await;
    assert!(wait_of(&limited).is_some());

    let journal = site.journal(&auth, &store).await;
    let rows = journal
        .iter()
        .filter(|row| row.succeeded && row.account == Some(3));
    let counts: Vec<_> = rows.map(|row| row.count).collect();
    assert_eq!(counts.len(), SIGN_IN_SUCCESS_ROWS_PER_HOUR);
    let all: i64 = counts.iter().sum();
    assert_eq!(all, i64::from(SIGN_IN_ACCOUNT_SUCCESSES_BURST));

    let known = journal::known_sources(&store, store.wall_time_unix_ms().expect("a time"));
    let known = known.await.expect("read");
    assert!(known.iter().any(|&(account, ..)| account == id(1)));
    set(&site, 100, 1);
    let again = site.auth();
    again.recall_known_sources(&store).await.expect("read");
    for auth in [&auth, &again] {
        from(&site, auth, &store, 2).fail(USER, 1).await;
        let at_home = from(&site, auth, &store, 1);
        assert_eq!(told(&at_home.try_in(USER, OLD).await), "signed in");
    }
}

/// Over more hours than one, for an hour alone has fewer rows than that.
#[tokio::test]
async fn the_newest_networks_of_an_account_are_read_back() {
    let site = Site::new("journal-known").await;
    let store = site.open().await;
    let most = u8::try_from(SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX).expect("few");
    for number in 0..=most {
        let at = AT + HOUR_MS * i64::from(number);
        for account in [1, 2].into_iter().take(if number == 0 { 2 } else { 1 }) {
            let row = journal::success(id(account), Protocol::Imap, network(number), at);
            store.journal(GLOBAL, row).await.expect("handed over");
        }
    }
    site.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    store.commit_due_journals().await.expect("committed");
    let now = AT + HOUR_MS * i64::from(most);
    let known = journal::known_sources(&store, now).await.expect("read");
    let of = |of| -> BTreeSet<_> {
        let known = known.iter().filter(|(account, ..)| *account == id(of));
        known.map(|&(_, peer, _)| peer).collect()
    };
    assert_eq!(of(1), (1..=most).map(network).collect());
    assert_eq!(of(2), [network(0)].into());
}

#[tokio::test]
async fn the_successes_of_an_hour_share_a_row_for_each_account_protocol_and_network() {
    let site = Site::new("journal-hour").await;
    let (store, auth) = (site.open().await, site.auth());
    let (imap, dav) = (Protocol::Imap, Protocol::Dav);
    let [first, second, other] = ["2001:db8:1:2::1", "2001:db8:1:2:ffff::2", "2001:db8:1:3::1"]
        .map(|address| address.parse::<IpAddr>().expect("an address"));
    let last = AT + HOUR_MS - 1;
    for (account, protocol, peer, at) in [
        (1, imap, first, AT),
        (1, imap, other, AT),
        (1, imap, second, last),
        // Written late, and no other one.
        (1, imap, second, AT + 5),
        (1, dav, first, AT),
        (2, imap, first, AT),
        (1, imap, first, last + 1),
    ] {
        let row = journal::success(id(account), protocol, peer, at);
        store.journal(GLOBAL, row).await.expect("handed over");
    }
    let rows: Vec<_> = site
        .journal(&auth, &store)
        .await
        .into_iter()
        .map(|row| {
            let peer: IpAddr = row.peer.expect("kept").parse().expect("an address");
            (row.account.expect("known"), row.protocol, peer, row.count)
        })
        .collect();
    let named = |protocol: Protocol| Some(protocol.name().to_owned());
    assert_eq!(
        rows,
        [
            (1, named(imap), second, 3),
            (1, named(imap), other, 1),
            (1, named(dav), first, 1),
            (2, named(imap), first, 1),
            (1, named(imap), first, 1),
        ]
    );
    let at: i64 = store
        .read(GLOBAL, |connection| {
            let last = "SELECT at FROM auth_sign_ins WHERE count = 3";
            connection.query_row(last, [], |row| row.get(0))
        })
        .await
        .expect("read");
    assert_eq!(at, last, "the time of the last one");
}
