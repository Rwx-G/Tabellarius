//! What the content layer of the filter gives to the mail of two directories,
//! one of spam and one of honest mail, as shares. It is for an owner who
//! measures it on an export of their own mail, which `scripts/score-mail.sh`
//! does in a container without a network. With `--learn` it measures the
//! statistics as well: they learn from the older two thirds of the mail and judge
//! the rest.
//!
//! Nothing of a message is written, nor its name or its place, whatever fails:
//! a failure is counted. A test here holds that on a planted mailbox.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::panic::{self, UnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{
    Counts, Judgement, Learned, Said, Supplement, Tokens, judge as compare,
};
use tabellarius_spam::{AuthorProof, MessageContent, Score, ServerFindings};
use tabellarius_types::limits::{
    SPAM_EXAMPLES_ENOUGH, SPAM_EXAMPLES_PER_LABEL_MAX, SPAM_JUNK_THRESHOLD_DEFAULT,
    SPAM_REFUSAL_THRESHOLD_DEFAULT, SPAM_TOKEN_WINDOW,
};

/// No message this server takes is larger by far.
const FILE_MAX_BYTES: u64 = 128 * 1024 * 1024;

/// The points at which a new step begins, in hundredths.
const STEPS: [i32; 6] = [1, 200, 400, 600, 800, 1_000];

const _: () = assert!(STEPS[3] == Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths());

fn main() -> ExitCode {
    // The text of a panic may quote what was being read.
    panic::set_hook(Box::new(|_| {}));
    let given: Vec<OsString> = std::env::args_os().skip(1).collect();
    let learns = given.first().is_some_and(|first| first == "--learn");
    let [spam, ham] = &given[usize::from(learns)..] else {
        eprintln!("two directories are needed: one of spam, one of honest mail");
        return ExitCode::from(2);
    };
    let directories = [spam.as_ref(), ham.as_ref()];
    if learns {
        return learn(directories, tokens, &mut io::stdout());
    }
    measure(directories, judge, &mut io::stdout())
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

/// The windows that are compared: the one in use, and a wider one.
const WINDOWS: [usize; 2] = [SPAM_TOKEN_WINDOW, 5];

/// How many examples of each label the statistics learn from.
const EXAMPLES: [usize; 5] = [
    25,
    50,
    100,
    SPAM_EXAMPLES_ENOUGH as usize,
    SPAM_EXAMPLES_PER_LABEL_MAX,
];

/// What a message is known by, with a window, and the points it has without.
type ReadTokens = fn(&[u8], usize, &RandomState) -> (Tokens, Score);

/// The key is of this run alone, and nothing made with it is written.
fn tokens(bytes: &[u8], window: usize, key: &RandomState) -> (Tokens, Score) {
    let message = tabellarius_mime::read(bytes);
    let proof = AuthorProof::Undetermined;
    let found = MessageContent::found_offline(&message, bytes, proof);
    let said = Said {
        message: &message,
        bytes,
        content: &Content::of(&message, bytes),
        facts: found.facts(),
        proof,
    };
    let sign = |data: &[u8]| {
        let mut signed = [0; 32];
        signed[..8].copy_from_slice(&key.hash_one(data).to_le_bytes());
        signed
    };
    let tokens = Tokens::within(&said, window, &sign, &mut || true);
    (tokens.unwrap_or_default(), found.score())
}

/// The mail of a directory, the oldest first by the date each message gives.
fn by_date(directory: &Path, side: &mut Side) -> Vec<PathBuf> {
    let mut dated = Vec::new();
    for file in files(directory, side) {
        let bytes = match read(&file) {
            Ok(bytes) => bytes,
            Err(why) => {
                side.fails(why);
                continue;
            }
        };
        let date = panic::catch_unwind(move || tabellarius_mime::read(&bytes).date);
        match date {
            Ok(date) => dated.push((date.map(|date| date.timestamp), file)),
            Err(_) => side.fails("a message whose reading failed"),
        }
    }
    dated.sort();
    dated.into_iter().map(|(_, file)| file).collect()
}

fn read_tokens(
    file: &Path,
    window: usize,
    key: &RandomState,
    how: ReadTokens,
) -> Option<(Tokens, Score)> {
    let bytes = read(file).ok()?;
    panic::catch_unwind(move || how(&bytes, window, key)).ok()
}

/// What the statistics know after so many examples.
#[derive(Default)]
struct Memory {
    examples: Counts,
    tokens: HashMap<u64, Counts>,
}

impl Memory {
    fn learned(&self, tokens: &Tokens) -> Learned {
        let counts = tokens
            .numbers()
            .map(|token| self.tokens.get(&token).copied());
        Learned {
            examples: self.examples,
            tokens: counts.map(Option::unwrap_or_default).collect(),
            pictures: Counts::default(),
        }
    }
}

fn add_one(counts: &mut Counts, is_spam: bool) {
    match is_spam {
        true => counts.spam += 1,
        false => counts.wanted += 1,
    }
}

/// What the statistics say of the later messages of one directory.
#[derive(Default)]
struct Told {
    messages: usize,
    /// Those with points for spam.
    points: usize,
    /// Those with the most there are.
    most: usize,
    /// Those in Junk without the statistics, and with them.
    junk: [usize; 2],
}

/// Writes the shares of the later third of the mail in `directories`, spam and
/// honest, that the statistics tell from the examples before it.
fn learn(directories: [&Path; 2], how: ReadTokens, out: &mut impl Write) -> ExitCode {
    let key = RandomState::new();
    let mail = directories.map(|directory| {
        let mut side = Side::default();
        let mail = by_date(directory, &mut side);
        (mail, side.failures.values().sum::<usize>())
    });
    if mail.iter().any(|(mail, _)| mail.len() < 3) {
        eprintln!("one of the directories has too few messages that could be read");
        return ExitCode::FAILURE;
    }
    let split = |mail: &[PathBuf]| mail.len() - mail.len() / 3;
    let mut write = || {
        writeln!(
            out,
            "Learned from the older two thirds of your mail, the latest of them first, and\n\
             judged the rest. Pictures are not compared, and nobody checked who sent a\n\
             message, so the statistics take no points away.\n"
        )?;
        for (name, (mail, failed)) in ["spam", "honest"].iter().zip(&mail) {
            let judged = mail.len() - split(mail);
            writeln!(
                out,
                "{name}: {judged} judged of {}, {failed} not read",
                mail.len()
            )?;
        }
        for window in WINDOWS {
            writeln!(out, "\nWords taken together within {window}:")?;
            writeln!(
                out,
                "{:<24}{:>10}{:>10}{:>16}{:>12}",
                "examples of each", "points", "the most", "Junk without", "Junk with"
            )?;
            let mut known: Vec<Memory> = EXAMPLES.iter().map(|_| Memory::default()).collect();
            for (place, (mail, _)) in mail.iter().enumerate() {
                let older = mail[..split(mail)].iter().rev();
                let learned = older.filter_map(|file| read_tokens(file, window, &key, how));
                let most = SPAM_EXAMPLES_PER_LABEL_MAX;
                for (count, (tokens, _)) in learned.take(most).enumerate() {
                    let having = EXAMPLES.iter().zip(&mut known);
                    for (_, memory) in having.filter(|(examples, _)| count < **examples) {
                        add_one(&mut memory.examples, place == 0);
                        for token in tokens.numbers() {
                            add_one(memory.tokens.entry(token).or_default(), place == 0);
                        }
                    }
                }
            }
            for (name, (mail, _)) in ["spam", "honest"].iter().zip(&mail) {
                let mut told: Vec<Told> = known.iter().map(|_| Told::default()).collect();
                let later = mail[split(mail)..].iter();
                for (tokens, score) in later.filter_map(|file| read_tokens(file, window, &key, how))
                {
                    for (memory, told) in known.iter().zip(&mut told) {
                        let learned = memory.learned(&tokens);
                        let points = compare(&tokens, &learned, &Supplement::default()).points;
                        let junk = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
                        told.messages += 1;
                        told.points += usize::from(points > Score::ZERO);
                        told.most += usize::from(points >= Judgement::MOST_POINTS);
                        told.junk[0] += usize::from(score >= junk);
                        told.junk[1] += usize::from(score + points >= junk);
                    }
                }
                for ((memory, told), wanted) in known.iter().zip(&told).zip(EXAMPLES) {
                    let least = memory.examples.spam.min(memory.examples.wanted);
                    // The same again, for want of older mail.
                    if (least as usize) < wanted {
                        writeln!(out, "{name}, {wanted}: not enough older mail")?;
                        continue;
                    }
                    let share = |count| percent(count, told.messages);
                    writeln!(
                        out,
                        "{:<24}{:>10}{:>10}{:>16}{:>12}",
                        format!("{name}, {wanted}"),
                        share(told.points),
                        share(told.most),
                        share(told.junk[0]),
                        share(told.junk[1])
                    )?;
                }
            }
        }
        io::Result::Ok(())
    };
    match write() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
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

    fn tokens_or_fail(bytes: &[u8], window: usize, key: &RandomState) -> (Tokens, Score) {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("fails-here"), "{text}");
        tokens(bytes, window, key)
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
        let _ = learn(
            [&root.join("spam"), &root.join("ham")],
            tokens,
            &mut io::stdout(),
        );
        let learned = [&root.join("learn/spam"), &root.join("learn/ham")];
        let _ = learn(
            learned.map(PathBuf::as_path),
            tokens_or_fail,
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

        // Three days of each kind, with the older ones to learn from.
        for (side, text) in [
            ("spam", "cheap watches today"),
            ("ham", "lunch at the station"),
        ] {
            let directory = root.join("learn").join(side);
            fs::create_dir_all(&directory).expect("created");
            for number in 0..90 {
                let day = 1 + number / 30;
                let mail = format!(
                    "From: {MARK} <{MARK}@{side}.example>\nSubject: {MARK} {text}\n\
                     Date: {day} Dec 2026 10:00:00 +0000\n\n{MARK} {text} and {text} for you\n"
                );
                fs::write(directory.join(name(&number.to_string())), mail).expect("written");
            }
            let mail = format!("Date: 3 Dec 2026 11:00:00 +0000\n\n{MARK} fails-here\n");
            fs::write(directory.join(name("last")), mail).expect("written");
        }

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
        row("not judged: a file of many messages (mbox)", &["0", "1"]);
        assert!(written.contains("with link-to-an-address"), "{written}");
        assert!(written.contains("too few messages"), "{written}");
        row("spam: ", &["30", "judged", "of", "91,", "0", "not", "read"]);
        row("spam, 50", &["100.0 %", "0.0 %", "0.0 %", "0.0 %"]);
        row("honest, 50", &["0.0 %", "0.0 %", "0.0 %", "0.0 %"]);
        assert!(
            written.contains("spam, 100: not enough older mail"),
            "{written}"
        );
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
