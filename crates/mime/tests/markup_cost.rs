//! What the HTML of a message costs, in time and in memory: to read it, to
//! clean it and to find the style of its texts. Ignored: `docs/testing.md`
//! says how to run it and what it gave. Each page has a process of its own.

#![forbid(unsafe_code)]

#[path = "support/memory.rs"]
mod memory;

use std::env;
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use memory::peak_of;
use tabellarius_mime::{Html, MessageUrl, RewriteUrl};
use tabellarius_types::limits::{
    CSS_RULES_MAX, CSS_SHEETS_MAX_BYTES, HTML_MEMORY_MAX_BYTES, HTML_OPEN_MAX,
    HTML_SOURCE_MAX_BYTES, HTML_TAG_ATTRIBUTES_MAX, html_memory_max_bytes,
};

/// The most each of the three steps may take, on a machine that does nothing
/// else.
const TIME: Duration = Duration::from_secs(1);

/// How much more time a byte may take to be read and cleaned in the largest
/// page than in one of a quarter of its size. The styles have no such bound:
/// each rule may be for each element, and `CSS_MATCH_STEPS_MAX` ends that.
const GROWTH: f64 = 2.0;

/// The time under which the growth is only noise.
const TOO_SHORT: Duration = Duration::from_millis(20);

/// How many times each page is measured. The shortest time counts: what else
/// the machine does only adds to it.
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

/// `start` followed by `piece` as often as it fits in `size` bytes.
fn filled(start: &str, piece: &str, size: usize) -> String {
    start.to_owned() + &piece.repeat(size.saturating_sub(start.len()) / piece.len())
}

/// `start` followed by pieces that all differ.
fn numbered(start: &str, size: usize, piece: impl Fn(usize) -> String) -> String {
    let mut page = start.to_owned();
    for at in 0.. {
        let piece = piece(at);
        if page.len() + piece.len() > size {
            break;
        }
        page.push_str(&piece);
    }
    page
}

/// A sheet of its share of `size`, then `page` in the rest.
fn styled(size: usize, sheet: impl Fn(usize) -> String, page: &str) -> String {
    let share = CSS_SHEETS_MAX_BYTES / (HTML_SOURCE_MAX_BYTES / size);
    let start = format!("<style>{}</style>", sheet(share));
    filled(&start, page, size)
}

/// Elements as deep as they are kept, each with this tag.
fn deep(tag: impl Fn(usize) -> String) -> String {
    (0..HTML_OPEN_MAX / 2 - 40).map(tag).collect()
}

fn attributes(count: usize) -> String {
    (0..count).map(|at| format!(" a{at}=b")).collect()
}

type Shape = (&'static str, fn(usize) -> String);

/// Pages of about the size asked for: ordinary ones, then what costs the
/// parser, the filter and the cascade the most for its size.
const SHAPES: &[Shape] = &[
    ("newsletters, one after the other", |size| {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/markup/mail/newsletter.html"
        );
        let page = fs::read_to_string(path).expect("the newsletter");
        filled("", &page, size)
    }),
    ("a text", |size| {
        filled("", "an ordinary line of text\n", size)
    }),
    ("an image in the page", |size| {
        filled("<img src=\"data:image/png;base64,", "iVBORw0K", size - 2) + "\">"
    }),
    ("elements never closed", |size| filled("", "<div>", size)),
    ("elements closed", |size| filled("", "<p>a</p>", size)),
    ("the shortest elements", |size| filled("", "<p>", size)),
    ("elements as deep as they are kept", |size| {
        filled(&deep(|_| "<div>".to_owned()), "<p>a", size)
    }),
    ("bold in bold", |size| filled("", "<b>", size)),
    ("bold that differs", |size| {
        numbered("", size, |at| format!("<b class={at}>"))
    }),
    ("bold opened again in each paragraph", |size| {
        filled(&deep(|at| format!("<b class={at}>")), "<p>a", size)
    }),
    ("much bold opened again in many paragraphs", |size| {
        // The most elements a short page can have.
        let bold = numbered("", size.min(8_000) / 2, |at| format!("<b {at:x}>"));
        filled(&bold, "<p>", size)
    }),
    (
        "much bold with a title opened again in many paragraphs",
        |size| {
            let title = "x".repeat(size.min(16_000) / 4);
            let bold = numbered("", size.min(8_000) / 4, |at| format!("<b {at:x}>"));
            filled(&format!("<p><b title={title}>{bold}"), "<p>", size)
        },
    ),
    ("a long title opened again in each paragraph", |size| {
        let title = "x".repeat(size / 2);
        filled(&format!("<p><b title={title}>"), "<p>a", size)
    }),
    ("a long style opened again in each paragraph", |size| {
        let style = "color:red;".repeat(size / 20);
        filled(&format!("<p><b style={style}>"), "<p>a", size)
    }),
    (
        "a style and classes opened again in each paragraph",
        |size| {
            let classes: String = (0..50).map(|at| format!(" a{at}")).collect();
            let start = deep(|at| format!("<b class='{at}{classes}' style='color:red;margin:0'>"));
            filled(&start, "<p>a", size)
        },
    ),
    ("bold closed under what is open", |size| {
        filled(&deep(|at| format!("<b class={at}>")), "<b></b>", size)
    }),
    ("bold closed around a block", |size| {
        filled(&deep(|_| "<div>".to_owned()), "<b><p></b>", size)
    }),
    ("links in links", |size| {
        filled("", "<a href=//h.example/>a<div>", size)
    }),
    ("fonts with every attribute", |size| {
        numbered(&deep(|_| "<div>".to_owned()), size, |at| {
            format!("<p><font color=red face={at} size=1 title={at}>")
        })
    }),
    ("text moved out of a table", |size| {
        filled("<table>", "a<b>", size)
    }),
    ("elements moved out of deep tables", |size| {
        filled(&"<table><tr><td>".repeat(90), "<table>a<br>", size)
    }),
    ("end tags of nothing", |size| {
        filled(&deep(|_| "<div>".to_owned()), "</x>", size)
    }),
    ("end tags of paragraphs", |size| {
        filled(&deep(|_| "<div>".to_owned()), "</p>", size)
    }),
    ("tables", |size| filled("", "<table><td>", size)),
    ("options", |size| filled("<select>", "<option>", size)),
    ("elements of SVG", |size| filled("<svg>", "<a>", size)),
    ("a tag of as many attributes as are read", |size| {
        filled(
            "",
            &format!("<p{}>", attributes(HTML_TAG_ATTRIBUTES_MAX)),
            size,
        )
    }),
    ("one tag of attributes", |size| {
        numbered("<p", size, |at| format!(" a{at}"))
    }),
    ("the start of a tag, over and over", |size| {
        filled("", "<a ", size)
    }),
    ("a comment", |size| filled("<!--", "<a b=\"'", size)),
    ("comments", |size| filled("", "<!---->", size)),
    ("characters by name", |size| filled("", "&amp;", size)),
    ("a name that is none", |size| filled("", "&", size)),
    ("a text that is escaped", |size| filled("", "\"", size)),
    ("a value that is escaped", |size| {
        filled("<p title='", "\"", size - 2) + "'>"
    }),
    ("a page that is written twice", |size| {
        // The button goes away, and a paragraph is in another one.
        filled("<p><button><p>", "&", size * 2 / 5)
    }),
    ("a page too large to be written twice", |size| {
        filled("<p><button><p title='", "\"", size - 2) + "'>"
    }),
    ("spaces of a list of classes", |size| {
        filled("<p class='", " a", size - 2) + "'>"
    }),
    ("styles in attributes", |size| {
        filled("", "<p style='color:red;margin:0'>a", size)
    }),
    ("one long style in an attribute", |size| {
        filled("<p style='", "color:red;", size - 3) + "'>a"
    }),
    ("the shortest rules", |size| {
        styled(size, |size| filled("", "p{color:red}", size), "<p>a")
    }),
    (
        "as many rules as are read, each for every element",
        |size| {
            let count = CSS_RULES_MAX / (HTML_SOURCE_MAX_BYTES / size);
            styled(size, |_| "*{color:red}".repeat(count), "<p>a")
        },
    ),
    ("rules that look at every parent", |size| {
        let rules = "q p p p p p p p p{color:red}";
        let start = format!(
            "<style>{}</style>{}",
            rules.repeat(1_000),
            deep(|_| "<p><font>".into())
        );
        filled(&start, "<p>a", size)
    }),
    ("rules that try every way up", |size| {
        let rules = "q div div div div div div *{color:red}";
        let start = format!("<style>{rules}</style>{}", deep(|_| "<div>".into()));
        filled(&start, "<p>a", size)
    }),
    ("rules that look at every sibling", |size| {
        styled(size, |_| "q~p~p~p{color:red}".to_owned(), "<p>a")
    }),
    ("classes that a rule names", |size| {
        let sheet = |size| numbered("", size, |at| format!(".a{at}{{color:red}}"));
        let classes: String = (0..500).map(|at| format!(" a{at}")).collect();
        styled(size, sheet, &format!("<p class='{classes}'>a"))
    }),
    ("a sheet of brackets", |size| {
        styled(size, |size| "(".repeat(size), "<p>a")
    }),
    ("a sheet of blocks", |size| {
        styled(size, |size| "a{".repeat(size / 2), "<p>a")
    }),
    ("a sheet of conditions", |size| {
        styled(size, |size| filled("", "@media print{", size), "<p>a")
    }),
    ("a long condition around others", |size| {
        let sheet = |size: usize| {
            let long = "(width:1px),".repeat(size / 24);
            filled(
                &format!("@media {long}print{{"),
                "@media all{p{margin:0}",
                size,
            )
        };
        styled(size, sheet, "<p>a")
    }),
    ("a sheet never closed", |size| {
        styled(size, |size| filled("p{color:red;x:\"", "\\", size), "<p>a")
    }),
    ("addresses in a sheet", |size| {
        styled(
            size,
            |size| filled("", "p{background:url(//a/)}", size),
            "<p>a",
        )
    }),
    ("sheets", |size| {
        filled("", "<style>p{color:red}</style>", size)
    }),
    ("a long value of an attribute in a selector", |size| {
        // Its letters are compared whatever their case.
        let sheet = |size: usize| {
            format!(
                "[class='{}' i]{{color:red}}",
                "\u{c9}".repeat(size / 2 - 20)
            )
        };
        styled(size, sheet, "<p class=a>a")
    }),
    ("many attributes in a selector", |size| {
        styled(
            size,
            |size| filled("", "[class*='\u{c9}a' i][title$=b i]{color:red}", size),
            "<p class='\u{e9}b' title=c>a",
        )
    }),
    ("a rule of many declarations for every element", |size| {
        let sheet = |size| filled("*{", "font:0;", size - 1) + "}";
        styled(size, sheet, "<p>a")
    }),
    ("an animation of many steps for every element", |size| {
        let sheet = |size| {
            filled(
                "*{animation:a}@keyframes a{to{",
                "font:0 a;color:red;",
                size,
            )
        };
        styled(size, sheet, "<p>a")
    }),
    ("rules of many classes for every element", |size| {
        let rule = format!("{}.z{{color:red}}", ".g".repeat(15));
        styled(
            size,
            |size| filled("", &rule, size),
            "<p class='a b c d e f z g'>a",
        )
    }),
    ("rules in rules", |size| {
        styled(size, |size| filled("", "p{q &,&{color:red}", size), "<p>a")
    }),
    ("rules that count the elements before", |size| {
        styled(
            size,
            |size| filled("", "p:nth-last-of-type(2n+1):not(.a,q){color:red}", size),
            "<p>a",
        )
    }),
    ("commas in the condition of a sheet", |size| {
        filled("<style media='", ",", size - 40) + "'>p{color:red}</style>a"
    }),
    ("commas in a style", |size| {
        filled("<p style='color:", ",", size - 3) + "'>a"
    }),
    ("the shortest declarations in an attribute", |size| {
        filled("<p style='", "gap:0;", size - 3) + "'>a"
    }),
    ("a declaration of every property, over and over", |size| {
        filled("<p style='", "all:unset;", size - 3) + "'>a"
    }),
    ("addresses in one value", |size| {
        filled("<p style='background:", "url(//a),", size - 3) + "'>a"
    }),
    ("images", |size| filled("", "<img src=//a>", size)),
    ("cells with an image behind", |size| {
        filled("<table><tr>", "<td background=//a>", size)
    }),
    ("hosts to normalise", |size| {
        numbered("", size, |at| format!("<a href=//b\u{fc}{at}.example>"))
    }),
    ("a sheet in an address", |size| {
        filled(
            "<link rel=stylesheet href='data:text/css,",
            "%70%7b%7d",
            size - 2,
        ) + "'>a"
    }),
    ("a quoted title opened again in each paragraph", |size| {
        let title = "\"".repeat(size * 9 / 20);
        filled(
            &format!("<p><b title='{title}'>{}", "<p>a".repeat(3)),
            "\"",
            size,
        )
    }),
    (
        "a title that is escaped opened again in each paragraph",
        |size| {
            let title = "&".repeat(size * 9 / 20);
            filled(
                &format!("<p><b title='{title}'>{}", "<p>a".repeat(3)),
                "&",
                size,
            )
        },
    ),
    ("bodies", |size| filled("", "<body class=a>", size)),
    ("templates", |size| filled("", "<template>", size)),
    ("links in tables", |size| filled("", "<a><table><a>", size)),
    ("bold and italic closed in the wrong order", |size| {
        filled(&"<b><i>".repeat(180), "</b></i><b><i>", size)
    }),
    ("bold moved out of tables in tables", |size| {
        filled(&"<table>".repeat(300), "<b>a</b>", size)
    }),
    ("closed details in each other", |size| {
        filled("", "<details><summary>a", size)
    }),
];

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

#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn cost_once(page: &str) -> Cost {
    let (mut cost, memory) = peak_of(|| {
        let start = Instant::now();
        let html = Html::read(page);
        let read = start.elapsed();
        let start = Instant::now();
        let clean = html.clean(&mut Signed);
        let cleaned = start.elapsed();
        let start = Instant::now();
        let texts = html.texts();
        Cost {
            times: [read, cleaned, start.elapsed()],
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
        cost.times.iter().all(|time| *time <= TIME),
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
