//! Looks for the page that costs the reading of the filter the most among those in which
//! two features meet. Ignored: `docs/testing.md` says how to run it and what it gave.

#![forbid(unsafe_code)]

#[path = "support/crossed.rs"]
mod crossed;
#[path = "../../mime/tests/support/memory.rs"]
mod memory;

use std::env;
use std::process::Command;
use std::time::{Duration, Instant};

use crossed::{Crossed, cost_of, cost_to_show};
use memory::peak_of;
use tabellarius_types::limits::spam_text_memory_bytes;

/// The most a page may take, whatever it is: as in `content_cost.rs`.
const TIME: Duration = Duration::from_secs(1);
const STRETCH: Duration = Duration::from_millis(50);

/// What the measure of the memory adds to it.
const SLACK: usize = 256 * 1024;

/// The size of the pages. A product of two sizes shows on a small one, of which many
/// more are tried.
const SIZE: usize = 128 << 10;

/// How long each of the costs is looked for, unless [`SECONDS`] says otherwise.
const LOOKED_FOR: Duration = Duration::from_secs(60);
const SECONDS: &str = "TABELLARIUS_CROSSED_SECONDS";

/// The pages the next ones are made of.
const KEPT: usize = 40;

/// Numbers that are the same each time (xorshift64).
struct Numbers(u64);

impl Numbers {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }

    fn below(&mut self, most: usize) -> usize {
        usize::from(u16::from_le_bytes([self.byte(), self.byte()])) % most
    }
}

/// One page more: of its own, or one of the most costly with a change.
fn next(numbers: &mut Numbers, kept: &[(f64, Vec<u8>)]) -> Vec<u8> {
    if kept.len() < KEPT || numbers.below(3) == 0 {
        let runs = 1 + numbers.below(8);
        return (0..=2 * runs).map(|_| numbers.byte()).collect();
    }
    let mut bytes = kept[numbers.below(kept.len())].1.clone();
    let at = numbers.below(bytes.len());
    match numbers.below(4) {
        0 if bytes.len() > 3 => {
            // One run less.
            let run = 1 + (at / 2).min(bytes.len() / 2 - 1) * 2;
            bytes.drain(run..run + 2);
        }
        1 => {
            // One more.
            let run = 1 + at / 2 * 2;
            let more = [numbers.byte(), numbers.byte()];
            bytes.splice(run..run, more);
        }
        _ => bytes[at] = numbers.byte(),
    }
    bytes
}

#[expect(clippy::disallowed_methods, reason = "the search ends by the time")]
fn search() {
    let seconds = env::var(SECONDS).ok();
    let looked_for = seconds.map_or(LOOKED_FOR, |it| {
        Duration::from_secs(it.parse().expect("a number of seconds"))
    });
    type Measure = fn(&[u8]) -> f64;
    let milliseconds = |time: Duration| time.as_secs_f64() * 1e3;
    let most_of_memory = spam_text_memory_bytes(SIZE) + SLACK;
    let measures: [(&str, Measure, f64); 4] = [
        (
            "ms in all",
            |mail| cost_of(mail).all.as_secs_f64() * 1e3,
            milliseconds(TIME),
        ),
        (
            "ms without a look",
            |mail| cost_of(mail).stretch.as_secs_f64() * 1e3,
            milliseconds(STRETCH),
        ),
        (
            "ms without a look, to show it",
            |mail| {
                let page = std::str::from_utf8(mail).expect("text");
                let (_, page) = page.split_once("\r\n\r\n").expect("a header");
                cost_to_show(page).stretch.as_secs_f64() * 1e3
            },
            milliseconds(STRETCH),
        ),
        (
            "bytes of memory",
            |mail| peak_of(|| cost_of(mail)).1 as f64,
            most_of_memory as f64,
        ),
    ];
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for (name, measure, most) in measures {
        let mut kept: Vec<(f64, Vec<u8>)> = Vec::new();
        let mut tried = 0;
        let start = Instant::now();
        while start.elapsed() < looked_for {
            tried += 1;
            let bytes = next(&mut numbers, &kept);
            let mail = Crossed::of(&bytes).mail(SIZE);
            let mut cost = measure(&mail);
            if kept.len() == KEPT && kept.last().is_none_or(|(least, _)| cost <= *least) {
                continue;
            }
            // What else the machine does only adds to it.
            for _ in 0..3 {
                cost = cost.min(measure(&mail));
            }
            assert!(cost <= most, "{cost} {name}: {}", Crossed::of(&bytes));
            kept.push((cost, bytes));
            kept.sort_by(|(one, _), (other, _)| other.total_cmp(one));
            kept.dedup_by(|(_, one), (_, other)| one == other);
            kept.truncate(KEPT);
        }
        println!("\n{tried} pages of {} KiB:", SIZE >> 10);
        for (cost, bytes) in kept.iter().take(3) {
            println!("{cost:.1} {name}: {}", Crossed::of(bytes));
        }
    }
}

/// Set in the process that looks, whose allocator gives back what is freed.
const LOOKS: &str = "TABELLARIUS_CROSSED_LOOKS";

#[test]
#[ignore = "measures a release build, on a machine that does nothing else"]
fn no_two_features_cost_too_much_together() {
    if env::var_os(LOOKS).is_some() {
        return search();
    }
    let status = Command::new(env::current_exe().expect("this test"))
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("no_two_features_cost_too_much_together")
        .env(LOOKS, "")
        .envs(memory::GIVE_BACK)
        .status()
        .expect("the test starts again");
    assert!(status.success());
}
