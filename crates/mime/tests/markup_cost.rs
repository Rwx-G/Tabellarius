//! What the HTML of a message costs, in time and in memory: to read it, to
//! clean it and to find the style of its texts. Ignored: `docs/testing.md`
//! says how to run it and what it gave. Each page has a process of its own.

#![forbid(unsafe_code)]

#[path = "support/memory.rs"]
mod memory;
#[path = "support/pages.rs"]
mod pages;
#[path = "support/processor.rs"]
mod processor;

use std::env;
use std::process::Command;
use std::time::Duration;

use memory::peak_of;
use pages::{SHAPES, Shape};
use processor::processor_time;
use tabellarius_mime::{Html, MessageUrl, RewriteUrl};
use tabellarius_types::limits::{
    HTML_MEMORY_MAX_BYTES, HTML_SOURCE_MAX_BYTES, html_memory_max_bytes,
};

/// The most each of the three steps may take of a processor on the machine
/// `docs/testing.md` names, and how many times longer on a hosted runner.
const TIME: Duration = Duration::from_secs(1);
const MACHINE_ROOM: u32 = 2;

/// How much more time a byte may take to be read and cleaned in the largest
/// page than in one of a quarter of its size. The styles have no such bound:
/// each rule may be for each element, and `CSS_MATCH_STEPS_MAX` ends that.
const GROWTH: f64 = 2.0;

/// The time under which the growth is only noise.
const TOO_SHORT: Duration = Duration::from_millis(20);

/// How many times each page is measured. The shortest time counts: what else
/// the machine does only adds to it, to the time of a processor too, since the
/// caches and the cores are shared.
const RUNS: usize = 3;

/// Answers with a signed address of the host of the images, as the image proxy
/// does: longer than most of those it is for.
struct Signed;

impl RewriteUrl for Signed {
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String> {
        let signature = "s".repeat(130);
        Some(format!("https://content.example/{signature}?{}", url.url))
    }
}

struct Cost {
    /// To read the page, to clean it, to find its styles.
    times: [Duration; 3],
    memory: usize,
    is_cut: bool,
    written: usize,
}

fn cost_of(page: &str) -> Cost {
    let mut best = cost_once(page);
    for _ in 1..RUNS {
        let cost = cost_once(page);
        for (best, time) in best.times.iter_mut().zip(cost.times) {
            *best = time.min(*best);
        }
        best.memory = cost.memory.max(best.memory);
    }
    best
}

fn cost_once(page: &str) -> Cost {
    let (mut cost, memory) = peak_of(|| {
        let start = processor_time();
        let html = Html::read(page);
        let read = processor_time();
        let clean = html.clean(&mut Signed);
        let cleaned = processor_time();
        let texts = html.texts();
        let styled = processor_time();
        Cost {
            times: [read - start, cleaned - read, styled - cleaned],
            memory: 0,
            is_cut: clean.is_cut || texts.is_cut,
            written: clean.html.len(),
        }
    });
    cost.memory = memory;
    cost
}

/// Reads one page, prints its line of the table and checks its cost.
fn measure((name, shape): &Shape) {
    // Shorter ones are given less memory.
    for halvings in 1..=13 {
        let page = shape(HTML_SOURCE_MAX_BYTES >> halvings);
        let (size, memory) = (page.len(), cost_once(&page).memory);
        let most = html_memory_max_bytes(size);
        assert!(memory <= most, "{name}: {memory} bytes for {size}");
    }
    let quarter = cost_of(&shape(HTML_SOURCE_MAX_BYTES / 4));
    let cost = cost_of(&shape(HTML_SOURCE_MAX_BYTES));
    let milliseconds = |time: Duration| time.as_secs_f64() * 1e3;
    let growths = [0, 1].map(|step| {
        let (whole, part) = (cost.times[step], quarter.times[step]);
        (part >= TOO_SHORT).then(|| whole.as_secs_f64() / part.as_secs_f64() / 4.0)
    });
    let growth = growths.into_iter().flatten().fold(0.0, f64::max);
    println!(
        "\n| {name} | {:.1} | {:.1} | {:.1} | {growth:.1} | {:.1} | {:.1} | {} |",
        milliseconds(cost.times[0]),
        milliseconds(cost.times[1]),
        milliseconds(cost.times[2]),
        cost.memory as f64 / 1e6,
        cost.written as f64 / 1e6,
        if cost.is_cut { "yes" } else { "no" },
    );
    assert!(
        cost.times.iter().all(|time| *time <= TIME * MACHINE_ROOM),
        "{:?}",
        cost.times
    );
    assert!(growth <= GROWTH, "{growth} times as much per byte");
    assert!(
        cost.memory <= HTML_MEMORY_MAX_BYTES,
        "{} bytes",
        cost.memory
    );
}

/// Names the page a process started by the test reads.
const SHAPE: &str = "TABELLARIUS_MARKUP_COST_SHAPE";

#[test]
#[ignore = "measures a release build, on a machine that does nothing else"]
fn cleaning_costs_the_size_of_the_page() {
    if let Ok(wanted) = env::var(SHAPE) {
        let shape = SHAPES.iter().find(|(name, _)| *name == wanted);
        return measure(shape.expect("a page of this name"));
    }
    println!(
        "| page | read, ms | cleaned, ms | styles, ms | per byte, against a quarter of the size | memory, MB | written, MB | cut |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | --- |");
    let mut failures = Vec::new();
    for (name, _) in SHAPES {
        let output = Command::new(env::current_exe().expect("this test"))
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("cleaning_costs_the_size_of_the_page")
            .env(SHAPE, name)
            .envs(memory::GIVE_BACK)
            .output()
            .expect("the test starts again");
        let printed = String::from_utf8_lossy(&output.stdout);
        printed
            .lines()
            .filter(|line| line.starts_with('|'))
            .for_each(|line| println!("{line}"));
        if !output.status.success() {
            failures.push((name, String::from_utf8_lossy(&output.stderr).into_owned()));
        }
    }
    assert!(failures.is_empty(), "too much for: {failures:#?}");
}
