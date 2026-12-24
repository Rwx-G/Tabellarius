//! Searches put together at random, beside another client that adds, changes and
//! removes messages: each answer is what a client would work out itself from
//! the messages it was told of.

#![forbid(unsafe_code)]

mod client;
mod generator;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::collections::{BTreeMap, BTreeSet};

use client::{Client, Site};
use generator::Generator;

const SUBJECTS: [&str; 3] = ["Zebra", "Yellow", "Xylophone"];
const WORDS: [&str; 4] = ["kiwi", "lemon", "mango", "zebra"];
/// Flags, with the keys that find those that have it and those that do not.
const FLAGS: [[&str; 3]; 3] = [
    ["\\Seen", "SEEN", "UNSEEN"],
    ["\\Flagged", "FLAGGED", "UNFLAGGED"],
    ["Work", "KEYWORD work", "UNKEYWORD WORK"],
];

struct Message {
    subject: &'static str,
    word: &'static str,
    size: usize,
    flags: BTreeSet<&'static str>,
    /// That of its last change.
    modseq: u64,
}

/// A message the client knows, as a condition looks at it.
struct Shown<'a> {
    number: u32,
    uid: u32,
    is_saved: bool,
    message: &'a Message,
}

type Condition = Box<dyn Fn(&Shown<'_>) -> bool>;

struct Model {
    random: Generator,
    /// Whether the client asks for the MODSEQs, which changes what it is told.
    is_aware: bool,
    messages: BTreeMap<u32, Message>,
    /// The UIDs the client was told of, by number.
    known: Vec<u32>,
    saved: BTreeSet<u32>,
}

impl Model {
    /// A set as a client writes it, and whether a number is in it. `*` is
    /// `last`, and the numbers go a little past it.
    fn set(&mut self, last: u32) -> (String, impl Fn(u32, bool) -> bool + use<>) {
        let mut texts = Vec::new();
        let mut ranges = Vec::new();
        // It ends a set (RFC 9051, section 9).
        let has_saved = self.random.index(3) == 0;
        for _ in 0..self.random.index(3).max(usize::from(!has_saved)) {
            let mut end = || match self.random.index(5) {
                0 => ("*".to_owned(), last),
                _ => {
                    let number = 1 + self.random.index(last as usize + 3) as u32;
                    (number.to_string(), number)
                }
            };
            let ((from, first), (to, second)) = (end(), end());
            texts.push(format!("{from}:{to}"));
            ranges.push(first.min(second)..=first.max(second));
        }
        if has_saved {
            texts.push("$".to_owned());
        }
        let has = move |number, is_saved| {
            (has_saved && is_saved) || ranges.iter().any(|range| range.contains(&number))
        };
        (texts.join(","), has)
    }

    /// A key as a client writes it, and what it means.
    fn key(&mut self, depth: usize) -> (String, Condition) {
        if depth > 0 && self.random.index(2) == 0 {
            let (one, is_one) = self.key(depth - 1);
            if self.random.index(3) == 0 {
                return (format!("NOT {one}"), Box::new(move |shown| !is_one(shown)));
            }
            let (other, is_other) = self.key(depth - 1);
            return if self.random.index(2) == 0 {
                let either = move |shown: &Shown<'_>| is_one(shown) || is_other(shown);
                (format!("OR {one} {other}"), Box::new(either))
            } else {
                let both = move |shown: &Shown<'_>| is_one(shown) && is_other(shown);
                (format!("({one} {other})"), Box::new(both))
            };
        }
        match self.random.index(if self.is_aware { 10 } else { 8 }) {
            0 | 1 => {
                let (set, has) = self.set(self.known.len() as u32);
                (
                    set,
                    Box::new(move |shown| has(shown.number, shown.is_saved)),
                )
            }
            2 | 3 => {
                // The last of all, which the client may not know.
                let there = self.messages.keys().last();
                let last = there.max(self.known.last()).copied().unwrap_or(0);
                let (set, has) = self.set(last);
                let is_in = move |shown: &Shown<'_>| has(shown.uid, shown.is_saved);
                (format!("UID {set}"), Box::new(is_in))
            }
            4 => {
                let [flag, with, without] = *self.random.of(&FLAGS);
                let is_with = self.random.index(2) == 0;
                let key = if is_with { with } else { without };
                let has = move |shown: &Shown<'_>| shown.message.flags.contains(flag) == is_with;
                (key.to_owned(), Box::new(has))
            }
            5 => {
                let text = *self.random.of(&["zebra", "ELLO", "ylo"]);
                let sought = text.to_lowercase();
                let has =
                    move |shown: &Shown<'_>| shown.message.subject.to_lowercase().contains(&sought);
                (format!("SUBJECT {text}"), Box::new(has))
            }
            6 => {
                let text = *self.random.of(&["KIWI", "lem", "zebra"]);
                let sought = text.to_lowercase();
                let is_anywhere = self.random.index(2) == 0;
                let has = move |shown: &Shown<'_>| {
                    let subject = shown.message.subject.to_lowercase();
                    shown.message.word.starts_with(&sought)
                        || (is_anywhere && subject.starts_with(&sought))
                };
                let key = if is_anywhere { "TEXT" } else { "BODY" };
                (format!("{key} {text}"), Box::new(has))
            }
            8 | 9 => {
                let there = self.messages.values().map(|message| message.modseq);
                let last = there.max().unwrap_or(0) as usize;
                let since = (last + 2).saturating_sub(self.random.index(25)) as u64;
                let entry =
                    *self
                        .random
                        .of(&["", "\"/flags/\\\\Seen\" all ", "\"/flags/x\" priv "]);
                let has = move |shown: &Shown<'_>| shown.message.modseq >= since;
                (format!("MODSEQ {entry}{since}"), Box::new(has))
            }
            _ => {
                let size = 20 + self.random.index(20);
                let is_larger = move |shown: &Shown<'_>| shown.message.size > size;
                (format!("LARGER {size}"), Box::new(is_larger))
            }
        }
    }

    /// Takes what the client is told of the numbers it knows.
    fn learn(&mut self, told: &[String]) {
        for told in told {
            let mut words = told.split(' ').skip(1);
            let (first, second) = (words.next(), words.next());
            let number = || first.expect("a number").parse::<usize>().expect("a number");
            match second {
                Some("EXPUNGE") => {
                    let uid = self.known.remove(number() - 1);
                    assert!(!self.messages.contains_key(&uid), "{uid} is there");
                    self.saved.remove(&uid);
                }
                Some(gone) if first == Some("VANISHED") => {
                    for range in gone.split(',') {
                        let (first, last) = range.split_once(':').unwrap_or((range, range));
                        let uid = |uid: &str| uid.parse::<u32>().expect("a UID");
                        let gone = uid(first)..=uid(last);
                        assert!(!self.messages.keys().any(|uid| gone.contains(uid)));
                        self.known.retain(|uid| !gone.contains(uid));
                        self.saved.retain(|uid| !gone.contains(uid));
                    }
                }
                Some("EXISTS") => {
                    let known: BTreeSet<_> = self.known.iter().copied().collect();
                    let came = self.messages.keys().filter(|uid| !known.contains(uid));
                    self.known.extend(came);
                    assert_eq!(self.known.len(), number());
                }
                _ => {}
            }
        }
    }

    async fn add(&mut self, other: &mut Client) {
        let subject = *self.random.of(&SUBJECTS);
        let word = *self.random.of(&WORDS);
        let mail = format!("Subject: {subject}\r\n\r\n{word}\r\n");
        let (_, answer) = other.append("APPEND INBOX", mail.as_bytes()).await;
        let uid = answer.split([' ', ']']).nth(3).expect("APPENDUID");
        let message = Message {
            subject,
            word,
            size: mail.len(),
            flags: BTreeSet::new(),
            modseq: last_modseq(other).await,
        };
        self.messages.insert(uid.parse().expect("a UID"), message);
    }

    /// What another client does.
    async fn change(&mut self, other: &mut Client) {
        let uids: Vec<_> = self.messages.keys().copied().collect();
        let action = self.random.index(4);
        if uids.is_empty() || action == 0 {
            return self.add(other).await;
        }
        let uid = *self.random.of(&uids);
        if action == 1 {
            other
                .hear(&format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)"))
                .await;
            other.hear(&format!("UID EXPUNGE {uid}")).await;
            self.messages.remove(&uid);
            return;
        }
        let [flag, ..] = *self.random.of(&FLAGS);
        let flags = &mut self.messages.get_mut(&uid).expect("there").flags;
        let sign = if flags.remove(flag) { "-" } else { "+" };
        if sign == "+" {
            flags.insert(flag);
        }
        other
            .hear(&format!("UID STORE {uid} {sign}FLAGS.SILENT ({flag})"))
            .await;
        self.messages.get_mut(&uid).expect("there").modseq = last_modseq(other).await;
    }

    async fn search(&mut self, client: &mut Client) {
        let depth = self.random.index(5);
        let (key, is_found) = self.key(depth);
        let known = self.known.iter().zip(1..);
        let found: Vec<(u32, u32)> = known
            .filter(|&(uid, number)| {
                self.messages.get(uid).is_some_and(|message| {
                    is_found(&Shown {
                        number,
                        uid: *uid,
                        is_saved: self.saved.contains(uid),
                        message,
                    })
                })
            })
            .map(|(uid, number)| (*uid, number))
            .collect();
        let by_uid = self.random.index(2) == 0;
        let number = |&(uid, number): &(u32, u32)| if by_uid { uid } else { number };
        let returns =
            *self
                .random
                .of(&["", "(MIN MAX COUNT)", "(SAVE)", "(MAX SAVE)", "(MIN MAX)"]);
        let command = match returns {
            "" => format!("SEARCH {key}"),
            _ => format!("SEARCH RETURN {returns} {key}"),
        };
        let prefix = if by_uid { "UID " } else { "" };
        let (mut told, answer) = client.say(&format!("{prefix}{command}")).await;
        // Only the numbers have to stay as they are.
        let is_one_gone = self
            .known
            .iter()
            .any(|uid| !self.messages.contains_key(uid));
        let expected = if is_one_gone && !by_uid {
            "OK [EXPUNGEISSUED] Done, without the messages that have been deleted"
        } else {
            "OK Done"
        };
        assert_eq!(answer, expected, "{command}");
        let (first, last) = (found.first(), found.last());
        let item = |name: &str, found: Option<&(u32, u32)>| {
            found.map_or_else(String::new, |found| format!(" {name} {}", number(found)))
        };
        // RFC 4731, section 3.2.
        let of_these: Vec<_> = match returns {
            "(MAX SAVE)" => last.into_iter().collect(),
            "(MIN MAX)" => first.into_iter().chain(last).collect(),
            _ => found.iter().collect(),
        };
        let modseqs = of_these.iter().map(|(uid, _)| self.messages[uid].modseq);
        let modseq = modseqs.max().filter(|_| key.contains("MODSEQ"));
        let modseq = modseq.map(|modseq| format!("MODSEQ {modseq}"));
        let expected = match returns {
            "" => {
                let line = found.iter().fold("* SEARCH".to_owned(), |line, found| {
                    format!("{line} {}", number(found))
                });
                line + &modseq.map_or_else(String::new, |modseq| format!(" ({modseq})"))
            }
            "(SAVE)" => String::new(),
            _ => {
                let uid = if by_uid { " UID" } else { "" };
                let max = item("MAX", last);
                let others = match returns {
                    "(MAX SAVE)" => max,
                    "(MIN MAX)" => item("MIN", first) + &max,
                    _ => format!("{}{max} COUNT {}", item("MIN", first), found.len()),
                };
                let modseq = modseq.map_or_else(String::new, |modseq| format!(" {modseq}"));
                format!("* ESEARCH (TAG \"t\"){uid}{others}{modseq}")
            }
        };
        if !expected.is_empty() {
            assert_eq!(told.remove(0), expected, "{command}, of {:?}", self.known);
        }
        match returns {
            "(SAVE)" => self.saved = found.iter().map(|(uid, _)| *uid).collect(),
            "(MAX SAVE)" => self.saved = last.iter().map(|(uid, _)| *uid).collect(),
            _ => {}
        }
        // RFC 3501, section 7.4.1: the numbers of the client stay as they are.
        assert!(by_uid || !told.iter().any(|told| told.ends_with("EXPUNGE")));
        assert!(by_uid || !told.iter().any(|told| told.starts_with("* VANISHED")));
        self.learn(&told);
    }
}

/// The MODSEQ of INBOX, which is that of what `client` just changed.
async fn last_modseq(client: &mut Client) -> u64 {
    let told = client.hear("STATUS INBOX (HIGHESTMODSEQ)").await;
    let modseq = told[0].rsplit_once(' ').expect("told").1;
    let modseq = modseq.strip_suffix(')').expect("told");
    modseq.parse().expect("a MODSEQ")
}

/// The same searches, whatever the client wants to know of the MODSEQs.
#[tokio::test]
async fn a_search_finds_what_the_client_would_find_itself() {
    for enabled in ["", "CONDSTORE", "QRESYNC"] {
        play(enabled).await;
    }
}

async fn play(enabled: &str) {
    let site = Site::open().await;
    let mut other = site.client().await;
    let mut model = Model {
        random: Generator::seeded(),
        is_aware: !enabled.is_empty(),
        messages: BTreeMap::new(),
        known: Vec::new(),
        saved: BTreeSet::new(),
    };
    for _ in 0..6 {
        model.add(&mut other).await;
    }
    other.hear("SELECT INBOX").await;
    let mut client = site.client().await;
    if !enabled.is_empty() {
        client.hear(&format!("ENABLE {enabled}")).await;
    }
    client.hear("SELECT INBOX").await;
    model.known = model.messages.keys().copied().collect();
    for _ in 0..500 {
        match model.random.index(8) {
            0..3 => model.change(&mut other).await,
            3 => {
                let told = client.hear("NOOP").await;
                model.learn(&told);
            }
            _ => model.search(&mut client).await,
        }
    }
}
