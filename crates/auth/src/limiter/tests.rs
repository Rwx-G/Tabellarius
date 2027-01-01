use std::net::Ipv4Addr;

use tabellarius_types::ManualClock;
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::limits::SENDING_RECIPIENTS_RATE_MAX;

use super::*;

const ADDRESS: &str = "user01@example.org";
const MINUTE: Duration = Duration::from_secs(60);

/// A limiter with limits a test can change, and its clock.
struct Bench {
    clock: Arc<ManualClock>,
    limits: Arc<Mutex<Limits>>,
    limiter: Limiter,
}

fn rate(burst: u32, interval: Duration) -> Rate {
    Rate { burst, interval }
}

fn bench(source: Rate, account: Rate) -> Bench {
    let clock = Arc::new(ManualClock::new(0));
    let limits = Arc::new(Mutex::new(Limits {
        source,
        account,
        ..Limits::default()
    }));
    let read = Arc::clone(&limits);
    let limiter = Limiter::new(
        clock.clone(),
        Box::new(move || *read.lock().expect("sound")),
    );
    Bench {
        clock,
        limits,
        limiter: limiter.expect("a key"),
    }
}

/// One of many networks.
fn network(number: usize) -> IpAddr {
    let bits = u32::try_from(number).expect("small") << 8;
    IpAddr::V4(Ipv4Addr::from_bits(0x0a00_0000 | bits))
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(number.try_into().expect("not 0"))
}

impl Bench {
    fn who(&self, of: usize) -> Who {
        self.limiter.who(network(of), Some(ADDRESS))
    }

    /// Charges an attempt at [`ADDRESS`], which is the one of account 1.
    fn charge(&self, of: usize) -> Result<Charge, Limited> {
        self.limiter.charge(self.who(of), Some(account(1)))
    }

    /// The attempts from `of` that are charged before one is limited, and
    /// what limits that one.
    fn charged_until_limited(&self, of: usize) -> (usize, Limited) {
        let mut charged = 0;
        loop {
            match self.charge(of) {
                Ok(_) => charged += 1,
                Err(limited) => return (charged, limited),
            }
        }
    }
}

/// A splitmix64 generator: the test needs reproducible draws, not
/// unpredictable ones.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound
    }
}

/// The rate told in another way: the moment each attempt is forgotten, one
/// interval after the one before it or after it came.
#[derive(Default)]
struct Model(Vec<u128>);

impl Model {
    fn settle(&mut self, now: u128) {
        self.0.retain(|&forgotten_at| forgotten_at > now);
    }

    fn charge(&mut self, rate: Rate, now: u128) -> Result<(), u128> {
        self.settle(now);
        if self.0.len() >= rate.burst as usize {
            return Err(self.0[0] - now);
        }
        let last = self.0.last().copied().unwrap_or(now);
        self.0.push(last + rate.interval.as_millis());
        Ok(())
    }

    fn give_back(&mut self, now: u128) {
        self.settle(now);
        self.0.pop();
    }
}

#[test]
fn the_rate_is_that_of_a_simple_model() {
    let mut limited = 0;
    for seed in 0..200 {
        let mut rng = Rng(seed);
        let interval = Duration::from_millis(1 + rng.below(1000));
        let source = rate(1 + rng.below(8) as u32, interval);
        let bench = bench(source, rate(u32::MAX, MINUTE));
        let mut models = [Model::default(), Model::default(), Model::default()];
        let mut under_way = Vec::new();
        for step in 0..500 {
            let now = bench.clock.monotonic().as_millis();
            let of = rng.below(models.len() as u64) as usize;
            match rng.below(4) {
                0 | 1 => {
                    let expected = models[of].charge(source, now);
                    let found = bench.charge(of);
                    let waits = found.as_ref().map(|_| ()).map_err(|limited| {
                        assert_eq!(limited.by, LimitedBy::Source);
                        limited.wait.as_millis()
                    });
                    assert_eq!(waits, expected, "seed {seed}, step {step}");
                    limited += usize::from(waits.is_err());
                    under_way.extend(found.ok().map(|charge| (of, charge)));
                }
                2 if !under_way.is_empty() => {
                    let at = rng.below(under_way.len() as u64) as usize;
                    let (of, charge) = under_way.swap_remove(at);
                    models[of].give_back(now);
                    bench.limiter.give_back(charge);
                }
                _ => {
                    let most = 2 * interval.as_millis() as u64;
                    bench.clock.elapse(Duration::from_millis(rng.below(most)));
                }
            }
        }
    }
    assert!(limited > 1000, "the limit was hardly met: {limited}");
}

#[test]
fn a_network_has_its_burst_then_one_more_each_interval() {
    let bench = bench(rate(3, MINUTE), rate(100, MINUTE));
    let (charged, limited) = bench.charged_until_limited(1);
    assert_eq!(charged, 3);
    let by = LimitedBy::Source;
    assert_eq!(limited, Limited { by, wait: MINUTE });

    // Whatever the address, and even where none is asked for.
    for address in [Some("user02@example.org"), None] {
        let who = bench.limiter.who(network(1), address);
        assert_eq!(bench.limiter.charge(who, None).err(), Some(limited));
    }
    assert!(bench.charge(2).is_ok(), "another network");

    // Trying meanwhile makes the wait no longer.
    let almost = MINUTE - Duration::from_millis(1);
    bench.clock.elapse(almost);
    let wait = Duration::from_millis(1);
    assert_eq!(bench.charge(1).err(), Some(Limited { by, wait }));
    bench.clock.elapse(wait);
    assert_eq!(bench.charged_until_limited(1).0, 1);
    bench.clock.elapse(MINUTE * 3);
    assert_eq!(bench.charged_until_limited(1).0, 3);
}

#[test]
fn an_address_has_its_burst_from_every_network_that_is_not_known() {
    let bench = bench(rate(3, MINUTE), rate(5, MINUTE));
    let known = 9;
    bench
        .limiter
        .succeed(bench.who(known), HolderId::Account(account(1)))
        .expect("few");
    assert_eq!(bench.charged_until_limited(1).0, 3);
    // A network that is limited adds nothing to the count of the address.
    for _ in 0..100 {
        assert!(bench.charge(1).is_err());
    }
    let (charged, limited) = bench.charged_until_limited(2);
    assert_eq!(charged, 2);
    let by = LimitedBy::Account;
    assert_eq!(limited, Limited { by, wait: MINUTE });
    assert_eq!(bench.charge(3).err(), Some(limited));

    // The known one still has the limit of any network, and its sign-ins that
    // succeed free no attempt for the others.
    for _ in 0..10 {
        bench.limiter.give_back(bench.charge(known).expect("known"));
        assert_eq!(bench.charge(3).err(), Some(limited));
    }
    let (charged, limited) = bench.charged_until_limited(known);
    assert_eq!((charged, limited.by), (3, LimitedBy::Source));

    // It is known for the account it signed in to alone.
    let who = bench.limiter.who(network(known + 1), Some(ADDRESS));
    assert!(bench.limiter.charge(who, Some(account(2))).is_err());
}

#[test]
fn a_network_is_known_as_long_as_the_limits_say() {
    let day = Duration::from_secs(24 * 60 * 60);
    let bench = bench(rate(100, MINUTE), rate(1, day * 1000));
    // One since a while before the clock began, one from now on.
    bench.limiter.recall(account(1), network(1), day * 2);
    bench
        .limiter
        .succeed(bench.who(2), HolderId::Account(account(1)))
        .expect("few");
    let _ = bench.charge(3).expect("the first");
    let is_known = |of| bench.charge(of).is_ok();
    assert!(is_known(1) && is_known(2) && !is_known(3));
    let set = |known_for| bench.limits.lock().expect("sound").known_source_for = known_for;
    set(day * 2);
    assert!(!is_known(1) && is_known(2));
    set(day * 3);
    assert!(is_known(1));
    bench.clock.elapse(day);
    assert!(!is_known(1) && is_known(2));
    // An older success does not make it older.
    bench.limiter.recall(account(1), network(2), day * 30);
    assert!(is_known(2));
    set(Duration::ZERO);
    assert!(!is_known(2));
}

#[test]
fn a_change_of_the_limits_holds_at_once() {
    let bench = bench(rate(3, MINUTE), rate(100, MINUTE));
    assert_eq!(bench.charged_until_limited(1).0, 3);
    let set = |source| bench.limits.lock().expect("sound").source = source;
    set(rate(5, MINUTE));
    assert_eq!(bench.charged_until_limited(1).0, 2);
    set(rate(5, MINUTE * 2));
    let limited = bench.charge(1).err().expect("limited");
    assert_eq!(limited.wait, MINUTE * 2);
    // Those over the new burst do not make the wait longer than one interval.
    set(rate(2, MINUTE));
    let limited = bench.charge(1).err().expect("limited");
    assert_eq!(limited.wait, MINUTE);
    bench.clock.elapse(MINUTE);
    assert_eq!(bench.charged_until_limited(1).0, 1);
}

/// Many new networks and addresses do not free those that are limited, and
/// the tables stay where they were allocated.
#[test]
fn a_full_table_keeps_what_is_limited() {
    let bench = bench(rate(3, MINUTE), rate(4, MINUTE));
    let many = 2 * SIGN_IN_SOURCES_MAX.max(SIGN_IN_ACCOUNTS_MAX);
    let parts = |bench: &Bench| {
        let tables = bench.limiter.lock();
        let of = |keys: &Vec<u64>| (keys.as_ptr() as usize, keys.capacity(), keys.len());
        [
            of(&tables.sources.keys),
            of(&tables.accounts.keys),
            of(&tables.successes.keys),
            of(&tables.account_successes.keys),
            of(&tables.wrong_passwords.keys),
            of(&tables.known_sources.keys),
        ]
    };
    let empty = parts(&bench);
    assert_eq!(bench.charged_until_limited(0).0, 3);
    assert_eq!(bench.charged_until_limited(1).0, 1);
    for number in 0..many {
        let (of, address) = (network(2 + number), format!("user{number}@example.org"));
        let who = bench.limiter.who(of, Some(&address));
        assert!(bench.limiter.charge(who, None).is_ok());
        let _ = bench
            .limiter
            .succeed(who, HolderId::Account(account(2 + number as u64)));
        let wrong = bench.limiter.wrong_password(who, &[]);
        assert!(!bench.limiter.remember(wrong));
    }
    let limited_by = |of| bench.charge(of).err().map(|limited| limited.by);
    assert_eq!(limited_by(0), Some(LimitedBy::Source));
    assert_eq!(limited_by(2 + many), Some(LimitedBy::Account));
    let maxima = [
        SIGN_IN_SOURCES_MAX,
        SIGN_IN_ACCOUNTS_MAX,
        SIGN_IN_SUCCESSES_MAX,
        SIGN_IN_ACCOUNT_SUCCESSES_MAX,
        SIGN_IN_WRONG_PASSWORDS_MAX,
        SIGN_IN_KNOWN_SOURCES_MAX,
    ];
    for ((empty, full), max) in empty.into_iter().zip(parts(&bench)).zip(maxima) {
        assert_eq!(full, (empty.0, empty.1, max.min(many)));
    }
}

#[test]
fn a_wrong_password_is_remembered_since_it_was_last_tried() {
    let bench = bench(rate(3, MINUTE), rate(100, MINUTE));
    let wrong = |of, parts: &[&[u8]]| bench.limiter.wrong_password(bench.who(of), parts);
    assert!(!bench.limiter.was_wrong(wrong(1, &[b"a", b"b"])));
    assert!(!bench.limiter.remember(wrong(1, &[b"a", b"b"])));
    assert!(bench.limiter.remember(wrong(1, &[b"a", b"b"])));
    for (of, parts) in [(2, [&b"a"[..], b"b"]), (1, [b"ab", b""]), (1, [b"", b"ab"])] {
        assert!(!bench.limiter.was_wrong(wrong(of, &parts)), "another one");
    }
    let almost = SIGN_IN_WRONG_PASSWORD_REMEMBERED_FOR - Duration::from_millis(1);
    for _ in 0..3 {
        bench.clock.elapse(almost);
        assert!(bench.limiter.was_wrong(wrong(1, &[b"a", b"b"])));
    }
    bench.clock.elapse(SIGN_IN_WRONG_PASSWORD_REMEMBERED_FOR);
    assert!(!bench.limiter.was_wrong(wrong(1, &[b"a", b"b"])));
    // To have asked is not to have tried.
    assert!(!bench.limiter.remember(wrong(1, &[b"a", b"b"])));
}

#[test]
fn sign_ins_without_end_wait_and_wrong_passwords_do_not_count_among_them() {
    let bench = bench(rate(1000, MINUTE), rate(1000, MINUTE));
    for _ in 0..SUCCESSES.burst {
        let _ = bench.charge(1).expect("few");
    }
    let succeed = |of| {
        bench
            .limiter
            .succeed(bench.who(of), HolderId::Account(account(1)))
    };
    for _ in 0..SUCCESSES.burst {
        succeed(1).expect("none before");
    }
    let limited = succeed(1).expect_err("too many");
    let (by, wait) = (LimitedBy::Successes, SUCCESSES.interval);
    assert_eq!(limited, Limited { by, wait });
    // A password is not looked at either: the answer would tell it is right.
    assert_eq!(bench.charge(1).err(), Some(limited));
    succeed(2).expect("another network");
    bench.clock.elapse(wait);
    succeed(1).expect("one more");
    succeed(1).expect_err("no other one");
}

/// One connection for each recipient of the largest limit, all from one host.
#[test]
fn a_sending_identity_signs_in_as_often_as_it_may_send() {
    let bench = bench(rate(1000, MINUTE), rate(1000, MINUTE));
    let identity = |number: u64| {
        let number = number.try_into().expect("not 0");
        HolderId::SendingIdentity(SendingIdentityId::from_allocated(number))
    };
    let succeed = |number| bench.limiter.succeed(bench.who(1), identity(number));
    for _ in 0..SENDING_RECIPIENTS_RATE_MAX {
        succeed(1).expect("as many as it may send");
    }
    let limited = succeed(1).expect_err("without end");
    let (by, wait) = (LimitedBy::Successes, IDENTITY_SUCCESSES.interval);
    assert_eq!(limited, Limited { by, wait });
    succeed(2).expect("another one");
    assert!(bench.charge(1).is_ok(), "it tells that the secret is right");
    bench.clock.elapse(Duration::from_secs(60 * 60));
    for _ in 0..SENDING_RECIPIENTS_RATE_MAX {
        succeed(1).expect("as many again in an hour");
    }
}

/// New networks do not start afresh, and nobody else is told.
#[test]
fn the_sign_ins_of_an_account_are_counted_from_everywhere() {
    let bench = bench(rate(1000, MINUTE), rate(1000, MINUTE));
    let succeed = |of, to| {
        bench
            .limiter
            .succeed(bench.who(of), HolderId::Account(account(to)))
    };
    let burst = ACCOUNT_SUCCESSES.burst as usize;
    for of in 0..burst {
        succeed(of, 1).expect("none from there before");
    }
    let limited = succeed(burst, 1).expect_err("too many");
    let (by, wait) = (LimitedBy::Successes, ACCOUNT_SUCCESSES.interval);
    assert_eq!(limited, Limited { by, wait });
    succeed(burst, 2).expect("another account");
    assert!(bench.charge(burst + 1).is_ok(), "it tells of the account");
    bench.clock.elapse(wait);
    succeed(burst, 1).expect("one more");
}

/// One account that signs in from everywhere does not make the networks of
/// the others unknown, but its own oldest one.
#[test]
fn an_account_has_so_many_known_networks() {
    let bench = bench(rate(1000, MINUTE), rate(1, MINUTE * 1_000_000));
    let is_known = |of, to| {
        let who = bench.who(of);
        bench.limiter.charge(who, Some(account(to))).is_ok()
    };
    let _ = bench.charge(0).expect("the first");
    let recall = |of, to, ago| bench.limiter.recall(account(to), network(of), ago);
    recall(1, 1, MINUTE * 40_000);
    for number in 0..=SIGN_IN_KNOWN_SOURCES_MAX {
        recall(2 + number, 2, MINUTE * (30_000 - number as u32));
    }
    assert!(is_known(1, 1) && !is_known(1, 2) && !is_known(3, 1));
    let known = (0..=SIGN_IN_KNOWN_SOURCES_MAX).filter(|number| is_known(2 + number, 2));
    let last = SIGN_IN_KNOWN_SOURCES_MAX + 1 - SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX;
    assert!(known.eq(last..=SIGN_IN_KNOWN_SOURCES_MAX));
}

#[test]
fn the_names_of_the_limits_differ() {
    let names: std::collections::BTreeSet<_> = LimitedBy::ALL.map(LimitedBy::name).into();
    assert_eq!(names.len(), LimitedBy::ALL.len());
}
