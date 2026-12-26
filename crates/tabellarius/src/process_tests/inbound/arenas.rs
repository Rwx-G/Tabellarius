//! The cap on the arenas the shipped binary allocates from: whether glibc
//! follows it, and what it costs and saves under load.
//!
//! The comparisons start a new server for each run and alternate the
//! variants, so that all meet the same state of a machine that does other
//! work. They say what they measured and judge nothing.

use tabellarius_types::limits::GLIBC_MALLOC_ARENAS;

use super::super::harness::ARENAS_VARIABLE;
use super::*;

#[path = "../../../../delivery/tests/support/mix.rs"]
mod mix;

use mix::{REQUIRED_PER_SECOND, SIZES};

/// The largest heap of an arena other than the main one, and what each is
/// aligned to (`HEAP_MAX_SIZE` in glibc, on 64 bits).
const HEAP_BYTES: u64 = 64 << 20;

/// The arenas glibc allows itself for each processor, on 64 bits
/// (`NARENAS_FROM_NCORES`).
const DEFAULT_ARENAS_PER_PROCESSOR: u64 = 8;

/// The peers of the flat out run, each with one message at a time.
const FLAT_OUT_AT_ONCE: usize = 16;
/// Long enough for every account to be open and for what is made once.
const WARM_UP: Duration = Duration::from_secs(2);
const FLAT_OUT_FOR: Duration = Duration::from_secs(5);
const OFFERED_FOR_SECONDS: usize = 15;
/// No round of a comparison begins later: a loss that this many rounds do not
/// show is below the noise of the machine.
const COMPARED_FOR: Duration = Duration::from_secs(20 * 60);
/// The processors of a burst: those of NFR-4, then more than the runtime has
/// workers for.
const PROCESSORS: [u64; 2] = [2, 8];
const BURST_ROUNDS: usize = 3;

#[derive(Clone, Copy, Debug)]
enum Arenas {
    Default,
    Capped,
    /// Twice the cap: what a looser one costs and saves.
    Doubled,
}

use Arenas::{Capped, Default, Doubled};

const ORDERS: [[Arenas; 3]; 6] = [
    [Default, Capped, Doubled],
    [Doubled, Capped, Default],
    [Capped, Doubled, Default],
    [Default, Doubled, Capped],
    [Doubled, Default, Capped],
    [Capped, Default, Doubled],
];

impl Arenas {
    /// How many a host of as many processors has. The default is told like
    /// the others: glibc counts the processors of the machine, also in a
    /// process that may run on two of them only.
    fn on(self, processors: u64) -> u64 {
        match self {
            Default => DEFAULT_ARENAS_PER_PROCESSOR * processors,
            Capped => GLIBC_MALLOC_ARENAS,
            Doubled => 2 * GLIBC_MALLOC_ARENAS,
        }
    }
}

/// The server of `site`, as on a host of as many processors.
fn serve_on(site: &Site, processors: u64, arenas: Arenas) -> Command {
    let mut command = site.command("taskset", SERVICE_UID);
    command
        .args(["-c", &format!("0-{}", processors - 1)])
        .arg(harness::server_binary())
        .args(["serve", "--config"])
        .arg(site.config())
        .env(ARENAS_VARIABLE, arenas.on(processors).to_string());
    command
}

/// The heaps of the arenas of the server `pid` of `site` beside the main
/// arena, which has none: an arena has one more for each [`HEAP_BYTES`] it
/// holds. Its own user reads the map; root of a container may not.
fn arena_heaps(site: &Site, pid: u32) -> usize {
    let mut reading = site.command("cat", SERVICE_UID);
    let read = reading.arg(format!("/proc/{pid}/maps")).output();
    let read = read.expect("cat runs");
    assert!(read.status.success(), "{read:?}");
    heaps_in(&String::from_utf8(read.stdout).expect("text"))
}

/// The heaps in the map of a process: each starts at a multiple of
/// [`HEAP_BYTES`], and what it does not use yet of them is reserved after it.
/// The start alone tells nothing: the kernel gives the memory of a password
/// hash a round address too, one in 32 of which is such a multiple.
fn heaps_in(maps: &str) -> usize {
    struct Mapping<'a> {
        start: u64,
        end: u64,
        mode: &'a str,
        is_anonymous: bool,
    }
    let mapping = |line| {
        let fields: Vec<&str> = str::split_whitespace(line).collect();
        let [range, mode, _, _, _, names @ ..] = &fields[..] else {
            panic!("{line}")
        };
        let (start, end) = range.split_once('-').expect("a range");
        let address = |text| u64::from_str_radix(text, 16).expect("an address");
        Mapping {
            start: address(start),
            end: address(end),
            mode,
            is_anonymous: names.is_empty(),
        }
    };
    let mappings: Vec<Mapping<'_>> = maps.lines().map(mapping).collect();
    let is_heap = |[used, after]: &&[Mapping<'_>; 2]| {
        used.start.is_multiple_of(HEAP_BYTES)
            && used.is_anonymous
            && used.mode == "rw-p"
            && after.mode == "---p"
            && after.start == used.end
            && after.end >= used.start + HEAP_BYTES
    };
    mappings.array_windows().filter(is_heap).count()
}

#[test]
fn the_memory_of_a_hash_is_no_heap_wherever_it_is() {
    let maps = "7f0000000000-7f0001300000 rw-p 00000000 00:00 0\n\
                7f0001300000-7f0001301000 ---p 00000000 00:00 0\n\
                7f0004000000-7f0004021000 rw-p 00000000 00:00 0\n\
                7f0004021000-7f0008000000 ---p 00000000 00:00 0\n\
                7f0008000000-7f0008001000 rw-p 00000000 08:01 7 /lib/x.so\n\
                7ffc00000000-7ffc00021000 rw-p 00000000 00:00 0 [stack]\n";
    assert_eq!(heaps_in(maps), 1);
}

/// The harness tells every server as the unit does. The variable is one of
/// glibc, which says nothing about one it does not know.
#[test]
fn the_shipped_binary_allocates_from_no_more_arenas_than_it_is_told() {
    let heaps = |is_capped: bool| {
        let site = Site::new();
        let mut command = site.serve_command();
        if !is_capped {
            command.env_remove(ARENAS_VARIABLE);
        }
        let mut server = site.start(command);
        server.wait_ready();
        site.administer(&["domain", "add", DOMAIN]);
        site.administer(&["account", "create", USER]);
        let heaps = arena_heaps(&site, server.pid());
        server.stop();
        heaps
    };
    // The main arena is one of them.
    let most = usize::try_from(GLIBC_MALLOC_ARENAS - 1).expect("a few");
    assert_eq!(heaps(true), most);
    assert!(heaps(false) > most, "nothing to cap");
}

/// The value below which `part` of `sorted` lies.
fn percentile(sorted: &[Duration], part: f64) -> f64 {
    let index = (sorted.len() as f64 * part).ceil() as usize;
    sorted[index.saturating_sub(1)].as_secs_f64() * 1_000.0
}

/// Brings `texts` for `lasting`, each to an account of its own turn, by as
/// many peers at once as [`FLAT_OUT_AT_ONCE`]. The messages taken in a second.
async fn flat_out(
    texts: &Arc<Vec<String>>,
    to: SocketAddr,
    addresses: &Arc<Vec<String>>,
    lasting: Duration,
) -> f64 {
    let next = Arc::new(AtomicU64::new(0));
    let begun = now();
    let mut peers = JoinSet::new();
    for _ in 0..FLAT_OUT_AT_ONCE {
        let (texts, addresses) = (Arc::clone(texts), Arc::clone(addresses));
        let next = Arc::clone(&next);
        peers.spawn(async move {
            while now() - begun < lasting {
                let number = next.fetch_add(1, Ordering::Relaxed) as usize;
                let address = &addresses[number % addresses.len()];
                bring(&texts[number % texts.len()], to, address)
                    .await
                    .expect("taken at once");
            }
        });
    }
    while let Some(peer) = peers.join_next().await {
        peer.expect("a peer");
    }
    next.load(Ordering::Relaxed) as f64 / (now() - begun).as_secs_f64()
}

/// How long each message took, from its connection to the answer to its
/// text, when they come at the rate of NFR-4. Sorted.
async fn latencies(
    texts: &Arc<Vec<String>>,
    to: SocketAddr,
    addresses: &Arc<Vec<String>>,
) -> Vec<Duration> {
    let mut ticks = tokio::time::interval(Duration::from_secs(1) / REQUIRED_PER_SECOND);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut messages = JoinSet::new();
    for number in 0..OFFERED_FOR_SECONDS * REQUIRED_PER_SECOND as usize {
        ticks.tick().await;
        let (texts, addresses) = (Arc::clone(texts), Arc::clone(addresses));
        messages.spawn(async move {
            let begun = now();
            let address = &addresses[number % addresses.len()];
            bring(&texts[number % texts.len()], to, address)
                .await
                .expect("taken at once");
            now() - begun
        });
    }
    let mut took = messages.join_all().await;
    took.sort();
    took
}

/// To run on a release build, with the processors of the servers left to
/// them: docs/testing.md.
#[test]
#[ignore = "a comparison made by hand, twenty minutes: docs/testing.md"]
fn what_the_cap_of_the_arenas_costs_on_two_processors() {
    compare_under_load(2);
}

/// More than the runtime has workers for, where more of them allocate at once.
#[test]
#[ignore = "a comparison made by hand, twenty minutes: docs/testing.md"]
fn what_the_cap_of_the_arenas_costs_on_eight_processors() {
    compare_under_load(8);
}

fn compare_under_load(processors: u64) {
    // One of each size, so that their making is no part of what is measured.
    let texts: Vec<String> = SIZES
        .into_iter()
        .enumerate()
        .map(|(number, size)| text_of(number as u64, size as u64))
        .collect();
    let texts = Arc::new(texts);
    let begun = now();
    println!("load: processors arenas round messages/s p50_ms p99_ms peak_bytes heaps");
    for (round, order) in ORDERS.into_iter().cycle().enumerate() {
        if now() - begun >= COMPARED_FOR {
            break;
        }
        for arenas in order {
            let site = Site::new();
            let at = free_address();
            site.configure(&listener("smtp", at));
            let mut server = site.start(serve_on(&site, processors, arenas));
            server.wait_ready();
            let addresses = Arc::new(add_the_reference_accounts(&site));
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let ((rate, took), peak) = with_peak_memory(server.pid(), || {
                runtime.block_on(async {
                    flat_out(&texts, at, &addresses, WARM_UP).await;
                    let rate = flat_out(&texts, at, &addresses, FLAT_OUT_FOR).await;
                    println!("flat out: {processors} {arenas:?} {round}");
                    (rate, latencies(&texts, at, &addresses).await)
                })
            });
            println!(
                "{processors} {arenas:?} {round} {rate:.1} {:.2} {:.2} {peak} {}",
                percentile(&took, 0.5),
                percentile(&took, 0.99),
                arena_heaps(&site, server.pid()),
            );
            server.stop();
        }
    }
}

/// The same, for the memory, which is what the cap is for.
#[test]
#[ignore = "a comparison made by hand, twenty minutes: docs/testing.md"]
fn what_the_cap_of_the_arenas_saves_under_a_burst() {
    println!("burst: processors arenas round before peak after");
    for (round, order) in ORDERS.into_iter().enumerate().take(BURST_ROUNDS) {
        for processors in PROCESSORS {
            for arenas in order {
                let site = Site::new();
                let command = serve_on(&site, processors, arenas);
                let memory = bring_the_burst(&site, command, Clients::Peers);
                memory.assert_carried();
                let BurstMemory {
                    before,
                    peak,
                    after,
                    ..
                } = memory;
                println!("{processors} {arenas:?} {round} {before} {peak} {after}");
            }
        }
    }
}
