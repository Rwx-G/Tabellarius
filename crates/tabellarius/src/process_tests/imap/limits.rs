//! The limiter of the sign-ins on a release build: a flood of guesses, and
//! what the time of an answer tells of an address.

use std::sync::atomic::AtomicU32;

use tabellarius_types::limits::{
    IDLE_ANON_MEMORY_CEILING_BYTES, IMAP_FAILED_SIGN_INS_MAX, SIGN_IN_BURST_MAX,
    SIGN_IN_INTERVAL_DEFAULT, SIGN_IN_SOURCE_BURST_DEFAULT,
};

use super::super::inbound::{anonymous_memory, connect_from, with_peak_memory};
use super::super::submission::{self, Desk};
use super::*;

/// The flood of NFR-3.
const GUESSES_PER_SECOND: u32 = 1_000;
const FLOOD_SECONDS: u32 = 60;
/// Each connection has as many guesses as the server takes on one.
const GUESSES: u32 = IMAP_FAILED_SIGN_INS_MAX as u32;
/// The networks the guesses come from: their bursts fill the queue of the
/// hashes at first, and are over long before the flood is.
const GUESSER_NETWORKS: u32 = 32;
/// By when they are, on any runner that keeps up with the flood.
const LIMITED_AFTER: Duration = Duration::from_secs(40);
/// Those that sign in from then on, one each second. They are connected before
/// the flood is there, since it takes the places of those that did not sign in,
/// which the limiter does not give out.
const SIGN_INS_AFTERWARDS: u32 = 19;
/// What an open session, and then a sign-in, may take.
const ANSWERED_WITHIN: Duration = Duration::from_secs(1);

/// What the clients of a test share.
struct Dialer {
    tls: ClientTls,
    anchors: TrustAnchors,
    to: SocketAddr,
}

impl Dialer {
    async fn of(stage: &Stage) -> Self {
        let anchors = TrustAnchors::read(&stage.authority.anchors).await;
        Self {
            tls: ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock)),
            anchors: anchors.expect("anchors"),
            to: stage.imaps,
        }
    }

    /// A client from `from`, once it was greeted; none when the server has no
    /// room for it.
    async fn dial(&self, from: Ipv4Addr) -> Option<Client> {
        let stream = connect_from(from, self.to).ok()?;
        let connected = self.tls.connect(&self.anchors, MAIL_HOST, stream);
        let stream = connected.await.ok()?;
        let mut client = Client(tokio::io::BufReader::new(stream));
        read_line(&mut client).await?;
        Some(client)
    }

    /// How long `password` takes to be answered at `address`, and whether it
    /// signs in.
    async fn sign_in(
        &self,
        from: Ipv4Addr,
        address: &str,
        password: &str,
    ) -> Option<(Duration, String)> {
        sign_in(self.dial(from).await?, address, password).await
    }
}

/// See [`Dialer::sign_in`].
async fn sign_in(mut client: Client, address: &str, password: &str) -> Option<(Duration, String)> {
    let begun = now();
    client
        .send(&format!("s LOGIN {address} \"{password}\"\r\n"))
        .await;
    let answer = read_line(&mut client).await?;
    Some((now() - begun, answer))
}

/// The next line; none once the connection is over.
async fn read_line(client: &mut Client) -> Option<String> {
    let mut line = String::new();
    let read = client.0.read_line(&mut line).await.ok()?;
    (read > 0).then_some(line)
}

/// A host of network `number` of those that begin with `first`.
fn host(first: u8, number: u32, host: u32) -> Ipv4Addr {
    let [.., high, low] = number.to_be_bytes();
    let host = u8::try_from(1 + host % 250).expect("small");
    Ipv4Addr::from([127, first ^ high, low, host])
}

/// What became of the guesses.
#[derive(Default)]
struct Guessed {
    refused: AtomicU32,
    limited: AtomicU32,
}

/// Makes the guesses of one connection, as far as the server lets it.
async fn guess(dialer: Arc<Dialer>, number: u32, guessed: Arc<Guessed>) {
    let from = host(200, number % GUESSER_NETWORKS, number / GUESSER_NETWORKS);
    let Some(mut client) = dialer.dial(from).await else {
        return;
    };
    let guesses: String = (0..GUESSES)
        .map(|guess| {
            let address = number * GUESSES + guess;
            format!("a LOGIN guessed{address}@{DOMAIN} \"a guess {address}\"\r\n")
        })
        .collect();
    let stream = client.0.get_mut();
    if stream.write_all(guesses.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    while let Some(line) = read_line(&mut client).await {
        let counted = if line.contains(" NO [LIMIT] ") {
            &guessed.limited
        } else if line.contains(" NO [AUTHENTICATIONFAILED] ") {
            &guessed.refused
        } else {
            return;
        };
        counted.fetch_add(1, Ordering::Relaxed);
    }
}

/// Has a session that signed in ask for something ten times a second until
/// `is_over`, and gives how long the slowest answer took.
async fn slowest_answer(mut session: Client, is_over: Arc<AtomicBool>) -> Duration {
    let mut slowest = Duration::ZERO;
    while !is_over.load(Ordering::Relaxed) {
        let begun = now();
        session.assert_goes_on().await;
        slowest = slowest.max(now() - begun);
        sleep(Duration::from_millis(100)).await;
    }
    slowest
}

/// How long a sign-in took; none for one that did not sign in.
type Took = Option<Duration>;

/// Signs in once a second, from a network of its own each time: until
/// [`LIMITED_AFTER`] with a new connection, and then with each of `connected`.
async fn sign_ins_beside(dialer: Arc<Dialer>, connected: Vec<Client>) -> (Vec<Took>, Vec<Took>) {
    let mut ticks = tokio::time::interval(Duration::from_secs(1));
    let signed_in = |answered: Option<Option<(Duration, String)>>| {
        let (took, answer) = answered.flatten()?;
        answer.starts_with("s OK ").then_some(took)
    };
    let (mut before, mut afterwards) = (Vec::new(), Vec::new());
    let begun = now();
    for number in 0.. {
        ticks.tick().await;
        if now() - begun >= LIMITED_AFTER {
            break;
        }
        let sign_in = dialer.sign_in(host(50, number, 0), USER, PASSWORD);
        before.push(signed_in(timeout(harness::PATIENCE, sign_in).await.ok()));
    }
    for client in connected {
        let sign_in = sign_in(client, USER, PASSWORD);
        afterwards.push(signed_in(timeout(harness::PATIENCE, sign_in).await.ok()));
        ticks.tick().await;
    }
    (before, afterwards)
}

#[test]
#[ignore = "takes a minute, on a release build: sh scripts/check.sh sign-ins"]
fn a_flood_of_guesses_leaves_the_server_to_the_others() {
    let (stage, server) = Stage::new();
    server.stop();
    stage.site.take_back();
    let desk = Desk::beside(&stage.site, &stage.listeners(), &stage.authority);
    stage.site.hand_over();
    let mut server = stage.site.serve();
    server.wait_ready();
    let secret = submission::add_the_shop(&stage.site);
    let pid = server.pid();
    let before = anonymous_memory(pid).expect("it runs");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let guessed = Arc::new(Guessed::default());
    let is_submitted = AtomicBool::new(false);
    let flood = async {
        let dialer = Arc::new(Dialer::of(&stage).await);
        let mut session = stage.client().await;
        assert!(session.sign_in(PASSWORD).await.starts_with("s OK "));
        let mut connected = Vec::new();
        for number in 0..SIGN_INS_AFTERWARDS {
            connected.push(dialer.dial(host(60, number, 0)).await.expect("a place"));
        }
        let is_over = Arc::new(AtomicBool::new(false));
        let answers = tokio::spawn(slowest_answer(session, Arc::clone(&is_over)));
        let beside = tokio::spawn(sign_ins_beside(Arc::clone(&dialer), connected));
        let mut ticks =
            tokio::time::interval(Duration::from_secs(1) * GUESSES / GUESSES_PER_SECOND);
        // A tick that comes late does not move the next ones.
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
        let mut guesses = JoinSet::new();
        let begun = now();
        for number in 0..GUESSES_PER_SECOND * FLOOD_SECONDS / GUESSES {
            ticks.tick().await;
            guesses.spawn(guess(Arc::clone(&dialer), number, Arc::clone(&guessed)));
            while guesses.try_join_next().is_some() {}
        }
        let offered_in = now() - begun;
        let beside = beside.await.expect("they ended");
        is_over.store(true, Ordering::Relaxed);
        let answers = answers.await.expect("they came");
        let ended = timeout(harness::PATIENCE, async {
            while guesses.join_next().await.is_some() {}
        });
        ended.await.expect("every guess is answered or refused");
        is_submitted.store(true, Ordering::Relaxed);
        (offered_in, now() - begun, answers, beside)
    };
    let beside = desk.submit_until(&secret, USER, &is_submitted);
    let both = async { tokio::join!(flood, beside) };
    let (((offered_in, lasted, slowest, (during, afterwards)), beside), peak) =
        with_peak_memory(pid, || runtime.block_on(both));
    let (beside, is_in_time) = submission::judged(&beside);
    let after = anonymous_memory(pid).expect("it runs");
    let [refused, limited] =
        [&guessed.refused, &guessed.limited].map(|count| count.load(Ordering::Relaxed));
    let describe = |sign_ins: &[Took]| {
        let slowest = sign_ins.iter().flatten().max();
        let failed = sign_ins.iter().filter(|took| took.is_none()).count();
        format!(
            "{} of which {failed} failed, the slowest in {slowest:?}",
            sign_ins.len()
        )
    };
    println!(
        "flood: {} guesses offered in {offered_in:?}, {refused} refused and {limited} limited; \
         the slowest answer to an open session took {slowest:?}; sign-ins from other networks: \
         {} before the networks of the flood are limited, {} afterwards; {beside}; anonymous memory {before} \
         bytes before, {peak} at most, {after} after, for a bound of {IDLE_ANON_MEMORY_CEILING_BYTES}",
        GUESSES_PER_SECOND * FLOOD_SECONDS,
        describe(&during),
        describe(&afterwards),
    );
    server.stop();
    // What is above, up to the ceiling of NFR-2, is for the mail that comes
    // meanwhile: the hashes and the limiter are in the budget of an idle
    // server.
    assert!(peak < IDLE_ANON_MEMORY_CEILING_BYTES, "{peak} bytes");
    assert!(slowest < ANSWERED_WITHIN, "{slowest:?}");
    // Or this was no flood.
    assert!(offered_in < 2 * Duration::from_secs(u64::from(FLOOD_SECONDS)));
    // What the limiter promises: each network has its burst, then one more
    // guess each interval, however many it makes and however slow the runner.
    let more = lasted.as_secs() / SIGN_IN_INTERVAL_DEFAULT.as_secs() + 1;
    let looked_at = u64::from(GUESSER_NETWORKS) * (u64::from(SIGN_IN_SOURCE_BURST_DEFAULT) + more);
    assert!(u64::from(refused) <= looked_at, "{refused} of {looked_at}");
    assert!(limited > refused, "{limited}");
    assert!(is_in_time, "{beside}");
    // So the others are answered soon. Most of them, since a runner stops now
    // and then for reasons of its own.
    let in_time = |took: &&Took| took.is_some_and(|took| took < ANSWERED_WITHIN);
    assert!(
        2 * afterwards.iter().filter(in_time).count() > afterwards.len(),
        "{afterwards:?}"
    );
}

/// The pairs of attempts one comparison times.
const PAIRS: u32 = 500;
/// How far apart two samples of one distribution are by chance, in standard
/// deviations, once in a thousand times.
const UNLIKELY: f64 = 3.29;

/// How many standard deviations the ranks of `first` among both samples are
/// from those of chance (Mann-Whitney): below 0 when `first` is the shorter.
fn rank_difference(first: &[Duration], second: &[Duration]) -> f64 {
    let mut both: Vec<_> = first
        .iter()
        .map(|time| (time, true))
        .chain(second.iter().map(|time| (time, false)))
        .collect();
    both.sort_unstable();
    let ranks = both.iter().zip(1u32..);
    let of_first: f64 = ranks
        .filter(|((_, is_first), _)| *is_first)
        .map(|(_, rank)| f64::from(rank))
        .sum();
    let [n, m] = [first.len(), second.len()].map(|len| len as f64);
    let expected = n * (n + m + 1.0) / 2.0;
    (of_first - expected) / (n * m * (n + m + 1.0) / 12.0).sqrt()
}

#[test]
fn a_difference_is_told_from_chance() {
    let sample = |offset: u64| -> Vec<_> {
        // The same spread, in another order for each.
        (0..500u64)
            .map(|number| Duration::from_micros(20_000 + number * (7 + offset) % 997 + offset))
            .collect()
    };
    assert!(rank_difference(&sample(0), &sample(2)).abs() < UNLIKELY);
    assert!(rank_difference(&sample(0), &sample(150)) < -UNLIKELY);
    assert!(rank_difference(&sample(150), &sample(0)) > UNLIKELY);
}

/// FR-20: the time of a refusal does not tell which addresses have an account.
#[test]
#[ignore = "takes a minute, on a release build: sh scripts/check.sh sign-ins"]
fn an_unknown_address_is_refused_in_the_time_of_a_wrong_password() {
    let (stage, server) = Stage::new();
    // The limit of the address is not what is timed.
    let burst = SIGN_IN_BURST_MAX.to_string();
    let set = ["config", "set", "auth.limits.account_burst", &burst];
    stage.site.administer(&set);
    let nobody = format!("nobody@{DOMAIN}");
    let mut differences = Vec::new();
    current_thread().block_on(async {
        let dialer = Dialer::of(&stage).await;
        for comparison in 0..2 {
            let mut times = [Vec::new(), Vec::new()];
            for pair in 0..PAIRS {
                // Neither is always the first.
                for turn in [pair % 2, 1 - pair % 2] {
                    let number = 2 * (comparison * PAIRS + pair) + turn;
                    let address = [USER, &nobody][turn as usize];
                    let password = format!("a guess {number}");
                    let from = host(20, number, 0);
                    let answered = dialer.sign_in(from, address, &password).await;
                    let (took, answer) = answered.expect("answered");
                    assert!(answer.contains("[AUTHENTICATIONFAILED]"), "{answer}");
                    times[turn as usize].push(took);
                }
            }
            let difference = rank_difference(&times[0], &times[1]);
            let [known, unknown] = times.map(|mut times| {
                times.sort_unstable();
                times[times.len() / 2]
            });
            println!(
                "timing: a wrong password takes {known:?} and an unknown address {unknown:?} \
                 (medians of {PAIRS}), {difference:.2} standard deviations apart, for a limit of \
                 {UNLIKELY}"
            );
            differences.push(difference);
            if difference.abs() < UNLIKELY {
                break;
            }
            // Chance does that once in a thousand times, and not twice in a row.
        }
    });
    server.stop();
    assert!(
        differences
            .iter()
            .any(|difference| difference.abs() < UNLIKELY),
        "the time tells which addresses have an account: {differences:?}"
    );
}
