//! What the filter gives to the mail of two folders, one of spam and one of honest
//! mail, as shares. It is for an owner who measures it on an export of their own mail,
//! which `scripts/score-mail.sh` does in a container without a network.
//!
//! By itself it measures the content layer alone. With `--learn` an account learns from
//! the first messages, and all the layers that need no network judge the later ones
//! ([`learning`]).
//!
//! Nothing of a message is written, nor its name or its place, whatever fails:
//! a failure is counted. A test here holds that on a planted mailbox.

#![forbid(unsafe_code)]

#[path = "score_mail/learning.rs"]
mod learning;
#[path = "score_mail/mailbox.rs"]
mod mailbox;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Write};
use std::panic::{self, UnwindSafe};
use std::path::Path;
use std::process::ExitCode;

use tabellarius_sandbox::{Role, run};
use tabellarius_spam::{AuthorProof, MessageContent, Score, ServerFindings};
use tabellarius_types::limits::{
    SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_REFUSAL_THRESHOLD_DEFAULT, SPAM_TOKEN_WINDOW,
};

use learning::{How, learn};
use mailbox::{Failures, Place, fails, places, read};

/// The points at which a new step begins, in hundredths.
const STEPS: [i32; 6] = [1, 200, 400, 600, 800, 1_000];

const _: () = assert!(STEPS[3] == Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths());

const USAGE: &str = "usage: score_mail [--learn [--window WORDS]] SPAM HONEST_MAIL";

/// What is asked for.
struct Asked {
    /// How to learn, if at all.
    learns: Option<How>,
    /// Where the spam and the honest mail are.
    roots: [OsString; 2],
}

fn asked(given: Vec<OsString>) -> Option<Asked> {
    let mut left = given.into_iter().peekable();
    let mut learns = None;
    if left.next_if(|it| it == "--learn").is_some() {
        let window = match left.next_if(|it| it == "--window") {
            None => SPAM_TOKEN_WINDOW,
            Some(_) => left.next()?.to_str()?.parse().ok()?,
        };
        if !(1..=10).contains(&window) {
            return None;
        }
        learns = Some(How {
            window,
            judging_time: learning::JUDGING_TIME_MAX,
            before: |_| {},
        });
    }
    let roots = [left.next()?, left.next()?];
    let is_all = left.next().is_none();
    is_all.then_some(Asked { learns, roots })
}

fn main() -> ExitCode {
    let given: Vec<OsString> = std::env::args_os().skip(1).collect();
    // Before there is another thread.
    if given.first().is_some_and(|first| first == learning::CHILD) {
        run(Role::Image);
    }
    // The text of a panic may quote what was being read.
    panic::set_hook(Box::new(|_| {}));
    let Some(Asked { learns, roots }) = asked(given) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let roots = roots.each_ref().map(Path::new);
    match learns {
        Some(how) => learn(roots, &learning::scratch(), how, &mut io::stdout()),
        None => measure(roots, judge, &mut io::stdout()),
    }
}

fn judge(bytes: &[u8]) -> ServerFindings {
    let message = tabellarius_mime::read(bytes);
    MessageContent::found_offline(&message, bytes, AuthorProof::Undetermined)
}

/// What was found in the mail of one directory.
#[derive(Default)]
struct Side {
    scores: Vec<Score>,
    signals: BTreeMap<String, usize>,
    failures: Failures,
}

/// Writes the shares of the mail in `directories`, spam and honest, by what
/// `judge` finds in it.
fn measure(
    directories: [&Path; 2],
    judge: impl Fn(&[u8]) -> ServerFindings + Copy + UnwindSafe,
    out: &mut impl Write,
) -> ExitCode {
    let sides = directories.map(|directory| {
        let mut side = Side::default();
        for place in places(directory, &mut side.failures) {
            side.add(&place, judge);
        }
        side
    });
    let has_mail = sides.iter().all(|side| !side.scores.is_empty());
    if write(&sides, out).is_err() {
        return ExitCode::FAILURE;
    }
    if has_mail {
        ExitCode::SUCCESS
    } else {
        eprintln!("one of the directories has no message that could be read");
        ExitCode::FAILURE
    }
}

impl Side {
    fn add(&mut self, place: &Place, judge: impl Fn(&[u8]) -> ServerFindings + UnwindSafe) {
        let bytes = match read(place) {
            Ok(bytes) => bytes,
            Err(why) => return fails(&mut self.failures, why),
        };
        let Ok(findings) = panic::catch_unwind(move || judge(&bytes)) else {
            return fails(&mut self.failures, "a message whose reading failed");
        };
        self.scores.push(findings.score());
        // What a cap takes away is no sign of the message.
        let signals = findings.signals().iter();
        for signal in signals.filter(|signal| signal.score >= Score::ZERO) {
            *self.signals.entry(signal.name.clone()).or_default() += 1;
        }
    }

    /// The share of the messages `is_so` holds for, in percent.
    fn share(&self, is_so: impl Fn(Score) -> bool) -> String {
        percent(
            self.scores.iter().filter(|score| is_so(**score)).count(),
            self.scores.len(),
        )
    }
}

fn percent(count: usize, all: usize) -> String {
    match (count * 1_000 + all / 2).checked_div(all) {
        Some(thousandths) => format!("{}.{} %", thousandths / 10, thousandths % 10),
        None => "-".to_owned(),
    }
}

fn write(sides: &[Side; 2], out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "The content layer alone: no service was asked about a link, nobody checked who\n\
         sent a message, and no word was learned. The server knows more, so its scores\n\
         of spam are higher.\n"
    )?;
    let mut row =
        |name: &str, [spam, ham]: [String; 2]| writeln!(out, "{name:<40}{spam:>10}{ham:>10}");
    row("", ["spam", "honest"].map(str::to_owned))?;
    row(
        "messages",
        sides.each_ref().map(|side| side.scores.len().to_string()),
    )?;
    let mut reasons: Vec<_> = sides.iter().flat_map(|side| side.failures.keys()).collect();
    reasons.sort_unstable();
    reasons.dedup();
    for why in reasons {
        let count = |side: &Side| side.failures.get(why).copied().unwrap_or_default();
        row(
            &format!("not judged: {why}"),
            sides.each_ref().map(|side| count(side).to_string()),
        )?;
    }
    let points = Score::hundredths;
    let shares = |is_so: &dyn Fn(Score) -> bool| sides.each_ref().map(|side| side.share(is_so));
    row("no point", shares(&|score| score < points(STEPS[0])))?;
    for step in STEPS.windows(2) {
        let (from, to) = (points(step[0]), points(step[1]));
        let is_there = |score| (from..to).contains(&score);
        row(&format!("from {from} to less than {to}"), shares(&is_there))?;
    }
    let last = points(STEPS[STEPS.len() - 1]);
    row(&format!("{last} or more"), shares(&|score| score >= last))?;
    let junk = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
    row(&format!("in Junk ({junk})"), shares(&|score| score >= junk))?;
    let refusal = Score::points(SPAM_REFUSAL_THRESHOLD_DEFAULT);
    row(
        &format!("refused ({refusal})"),
        shares(&|score| score >= refusal),
    )?;
    let mut names: Vec<_> = sides.iter().flat_map(|side| side.signals.keys()).collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        let share = |side: &Side| {
            let count = side.signals.get(name).copied().unwrap_or_default();
            percent(count, side.scores.len())
        };
        row(&format!("with {name}"), sides.each_ref().map(share))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use super::*;

    /// Where the child finds the planted mail.
    const CHILD: &str = "TABELLARIUS_SCORE_MAIL_CHILD";

    /// In every name, address, subject, text and file of the planted mail.
    const MARK: &str = "zqxmark";

    /// Judges as the program does, but for a message that has it fail.
    fn judge_or_fail(bytes: &[u8]) -> ServerFindings {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("fails-here"), "{text}");
        judge(bytes)
    }

    const HOW: How = How {
        window: SPAM_TOKEN_WINDOW,
        judging_time: learning::JUDGING_TIME_MAX,
        before: |bytes| {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("fails-here"), "{text}");
        },
    };

    /// Not a test of its own: the process whose output the test below reads.
    #[test]
    fn the_child_measures_the_planted_mail() {
        let Some(root) = std::env::var_os(CHILD) else {
            return;
        };
        let root = PathBuf::from(root);
        panic::set_hook(Box::new(|_| {}));
        let _ = measure(
            [&root.join("spam"), &root.join("ham")],
            judge_or_fail,
            &mut io::stdout(),
        );
        let _ = measure(
            [&root.join("nowhere"), &root.join("ham")],
            judge,
            &mut io::stdout(),
        );
        for folders in [
            ["spam", "ham"],
            ["nowhere", "ham"],
            ["learn/spam", "learn/ham.mbox"],
        ] {
            let roots = folders.map(|folder| root.join(folder));
            let roots = roots.each_ref().map(PathBuf::as_path);
            let _ = learn(roots, &root, HOW, &mut io::stdout());
        }
    }

    #[test]
    fn nothing_of_the_mail_is_written_whatever_fails() {
        let root = format!("tabellarius-score-{}-{MARK}", std::process::id());
        let root = std::env::temp_dir().join(root);
        let (spam, ham) = (root.join("spam"), root.join("ham"));
        for directory in [
            "cur",
            "new",
            "tmp",
            ".Junk zqxmark/cur",
            ".Junk zqxmark/new",
        ] {
            fs::create_dir_all(spam.join(directory)).expect("created");
        }
        fs::create_dir_all(&ham).expect("created");
        let mail = |more: &str| {
            format!(
                "From: {MARK} <{MARK}@{MARK}.example>\nSubject: {MARK}\n\
                 Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\n\n\
                 <p>{MARK} {more}</p><a href=https://{MARK}.example/{MARK}>https://bank.{MARK}.test</a>\n\
                 --b\nContent-Type: image/png; name={MARK}.png\n\n{MARK}\n--b--\n"
            )
        };
        let name = |name: &str| format!("{name}.{MARK}");
        let shows = "<a href=http://192.0.2.7/zqxmark>zqxmark</a>";
        fs::write(spam.join("cur").join(name("1")), mail(shows)).expect("written");
        fs::write(spam.join("new").join(name("2")), mail("fails-here")).expect("written");
        fs::write(spam.join("new").join(name("3")), "").expect("written");
        fs::write(spam.join("tmp").join(name("4")), mail("")).expect("written");
        fs::write(spam.join(name("uidlist")), MARK).expect("written");
        fs::write(spam.join(".Junk zqxmark/cur").join(name("5")), mail("")).expect("written");
        fs::write(ham.join(name("6")), mail("")).expect("written");
        fs::write(ham.join(name("7")), format!("From {MARK}\n{}", mail(""))).expect("written");
        fs::write(ham.join(name("8")), [0xff, 0x00, 0xfe]).expect("written");
        fs::write(ham.join(format!("{MARK}.msf")), MARK).expect("written");
        fs::write(ham.join(".DS_Store"), MARK).expect("written");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&spam, ham.join(name("9"))).expect("linked");

        // What an account learns from: a tree of spam, and an mbox of wanted mail.
        let texts = [
            "cheap watches today, and this is what you have been waiting for",
            "lunch at the station, and this is what we have to talk about",
        ];
        let [spam_text, ham_text] = texts;
        // With what the server of the owner wrote, and a claim of the sender below.
        let of_day = |number: usize, of: &str, text: &str| {
            let (day, minute) = (1 + number / 50, number % 50);
            format!(
                "Received: from {MARK}.example by {MARK}.test; {day} Nov 2026 10:{minute}:00 +0000\n\
                 Authentication-Results: mx.{MARK}.test; spf=softfail smtp.mailfrom={MARK}@{of}.example\n\
                 Authentication-Results: {MARK}.example; dmarc=pass header.from={of}.example\n\
                 Message-ID: <{number}{MARK}@{of}.example>\n\
                 From: {MARK} <{MARK}{number}@{of}{number}.example>\nSubject: {text}\n\n\
                 {MARK} {text} for you, {of} number {number}.\n"
            )
        };
        let learned = root.join("learn/spam");
        fs::create_dir_all(&learned).expect("created");
        for number in 0..160 {
            let mail = of_day(number, "spam", spam_text);
            fs::write(learned.join(name(&number.to_string())), mail).expect("written");
        }
        fs::write(learned.join(name("copy")), of_day(3, "spam", spam_text)).expect("written");
        let fails = of_day(159, "other", "fails-here");
        fs::write(learned.join(name("fails")), fails).expect("written");
        let mut mbox = String::new();
        for number in 0..160 {
            // Some of the wanted mail has what the spam says.
            let text = if number % 40 == 39 {
                spam_text
            } else {
                ham_text
            };
            let gone = if number == 7 { "0009" } else { "0001" };
            mbox += &format!(
                "From - {MARK} 2026\nX-Mozilla-Status: {gone}\n{}\n",
                of_day(number, "ham", text)
            );
        }
        fs::write(root.join("learn/ham.mbox"), mbox).expect("written");

        let program = std::env::current_exe().expect("this program");
        let child = Command::new(program)
            .args([
                "--exact",
                "tests::the_child_measures_the_planted_mail",
                "--nocapture",
            ])
            .env(CHILD, &root)
            .stdin(Stdio::null())
            .output()
            .expect("it ran");
        let _ = fs::remove_dir_all(&root);
        let written = [child.stdout, child.stderr].concat();
        let written = String::from_utf8(written).expect("a text");
        assert!(!written.contains(MARK), "{written}");
        let row = |name: &str, values: &[&str]| {
            let mut lines = written.lines().filter(|line| line.starts_with(name));
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("no {name}: {written}"));
            let found = line[name.len()..]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(found, values.join(" "), "{written}");
        };
        row("messages", &["2", "2"]);
        row("not judged: a message whose reading failed", &["1", "0"]);
        row("not judged: an empty file", &["1", "0"]);
        row("not judged: a file that is no message", &["0", "1"]);
        assert!(written.contains("with link-to-an-address"), "{written}");
        // The first run that learns has two messages of each kind at most.
        let written = &written[written.rfind("Reading 322").expect("the last run")..];
        let row = |name: &str| {
            let mut lines = written.lines().filter(|line| line.starts_with(name));
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("no {name}: {written}"));
            let cells = line[name.len()..].split_whitespace();
            cells.collect::<Vec<_>>().join(" ")
        };
        assert_eq!(row("messages"), "162 160");
        assert_eq!(row("left out: a copy of an earlier one"), "1 0");
        assert_eq!(row("left out: a message whose reading failed"), "1 0");
        assert_eq!(
            row("left out: deleted, and still in the file of Thunderbird"),
            "0 1"
        );
        assert_eq!(row("different messages with a date"), "160 159");
        assert_eq!(row("the later ones"), "60 59");
        assert_eq!(row("judged "), "60 59");
        assert!(written.contains("320 of 320 messages"), "{written}");
        assert!(
            written.contains("has no message that could be read"),
            "{written}"
        );
    }

    #[test]
    fn a_share_is_rounded_to_a_tenth() {
        let shares = [(0, 3), (1, 3), (2, 3), (3, 3), (0, 0)];
        let shares = shares.map(|(count, all)| percent(count, all));
        assert_eq!(shares, ["0.0 %", "33.3 %", "66.7 %", "100.0 %", "-"]);
    }
}
