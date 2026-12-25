//! What the content layer of the filter gives to the mail of two directories,
//! one of spam and one of honest mail, as shares. It is for an owner who
//! measures it on an export of their own mail, which `scripts/score-mail.sh`
//! does in a container without a network.
//!
//! Nothing of a message is written, nor its name or its place, whatever fails:
//! a failure is counted. A test here holds that on a planted mailbox.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::panic::{self, UnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tabellarius_spam::{AuthorProof, MessageContent, Score, ServerFindings};
use tabellarius_types::limits::{SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_REFUSAL_THRESHOLD_DEFAULT};

/// No message this server takes is larger by far.
const FILE_MAX_BYTES: u64 = 128 * 1024 * 1024;

/// The points at which a new step begins, in hundredths.
const STEPS: [i32; 6] = [1, 200, 400, 600, 800, 1_000];

const _: () = assert!(STEPS[3] == Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths());

fn main() -> ExitCode {
    // The text of a panic may quote what was being read.
    panic::set_hook(Box::new(|_| {}));
    let directories: Vec<OsString> = std::env::args_os().skip(1).collect();
    let [spam, ham] = &directories[..] else {
        eprintln!("two directories are needed: one of spam, one of honest mail");
        return ExitCode::from(2);
    };
    measure([spam.as_ref(), ham.as_ref()], judge, &mut io::stdout())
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
    /// The files no score comes from, by why.
    failures: BTreeMap<&'static str, usize>,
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
        for file in files(directory, &mut side) {
            side.add(&file, judge);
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

/// Whether `file` is one that a program keeps beside the mail: the index of
/// Thunderbird, or what the Finder of a Mac writes in each folder.
fn is_of_a_program(file: &Path) -> bool {
    file.extension().is_some_and(|it| it == "msf") || file.ends_with(".DS_Store")
}

/// The files of `directory` and those below it, but for those of programs. Of a
/// Maildir only the messages: the other files are those of its server.
fn files(directory: &Path, side: &mut Side) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut left = vec![directory.to_owned()];
    while let Some(directory) = left.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            side.fails("a directory that cannot be read");
            continue;
        };
        let is_maildir = ["cur", "new"]
            .iter()
            .all(|name| directory.join(name).is_dir());
        for entry in entries {
            let kind = entry.and_then(|entry| Ok((entry.file_type()?, entry.path())));
            match kind {
                Err(_) => side.fails("a file that cannot be read"),
                Ok((kind, path)) if kind.is_dir() => {
                    if !(is_maildir && path.ends_with("tmp")) {
                        left.push(path);
                    }
                }
                Ok((kind, path)) if kind.is_file() && !is_maildir => {
                    if !is_of_a_program(&path) {
                        found.push(path);
                    }
                }
                // A link may lead out of what the owner chose.
                Ok(_) => {}
            }
        }
    }
    found
}

/// The bytes of `file`, or why there are none.
fn read(file: &Path) -> Result<Vec<u8>, &'static str> {
    let unreadable = |_| "a file that cannot be read";
    let mut bytes = Vec::new();
    let file = fs::File::open(file).map_err(unreadable)?;
    let mut start = file.take(FILE_MAX_BYTES + 1);
    start.read_to_end(&mut bytes).map_err(unreadable)?;
    match bytes.len() as u64 {
        0 => Err("an empty file"),
        length if length > FILE_MAX_BYTES => Err("a file too long for a message"),
        // It would pass for one message.
        _ if bytes.starts_with(b"From ") => Err("a file of many messages (mbox)"),
        _ => Ok(bytes),
    }
}

impl Side {
    fn fails(&mut self, why: &'static str) {
        *self.failures.entry(why).or_default() += 1;
    }

    fn add(&mut self, file: &Path, judge: impl Fn(&[u8]) -> ServerFindings + UnwindSafe) {
        let bytes = match read(file) {
            Ok(bytes) => bytes,
            Err(why) => return self.fails(why),
        };
        let Ok(findings) = panic::catch_unwind(move || judge(&bytes)) else {
            return self.fails("a message whose reading failed");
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
        let row = |name: &str, values: [&str; 2]| {
            let mut lines = written.lines().filter(|line| line.starts_with(name));
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("no {name}: {written}"));
            let found: Vec<_> = line[name.len()..].split_whitespace().collect();
            assert_eq!(found, values, "{written}");
        };
        row("messages", ["2", "2"]);
        row("not judged: a message whose reading failed", ["1", "0"]);
        row("not judged: an empty file", ["1", "0"]);
        row("not judged: a file of many messages (mbox)", ["0", "1"]);
        assert!(written.contains("with link-to-an-address"), "{written}");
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
