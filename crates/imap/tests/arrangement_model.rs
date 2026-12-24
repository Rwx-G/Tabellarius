//! Orders asked for at random, beside another client that adds, answers and
//! removes messages: each answer is what a client would work out itself, by the
//! text of RFC 5256, from the messages it was told of.

#![forbid(unsafe_code)]

mod client;
mod generator;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use client::{Client, Site};
use generator::Generator;

const SUBJECTS: [&str; 3] = ["Zebra", "yellow", "Xylophone"];
const PEOPLE: [&str; 3] = ["alice", "Bob", "carol"];
const KEYS: [&str; 7] = ["ARRIVAL", "CC", "DATE", "FROM", "SIZE", "SUBJECT", "TO"];

struct Message {
    /// It went to Trash, where it still links those that answer it to the one it
    /// answers.
    is_gone: bool,
    received: usize,
    /// The UID of the first message of its Conversation, which may be gone.
    conversation: u32,
    /// That of the message it answers.
    answered: Option<u32>,
    subject: String,
    /// The minute it was sent in: several have the same.
    minute: usize,
    size: usize,
    /// Who it is from, and to, and copied to.
    people: [&'static str; 3],
}

impl Message {
    /// How it compares with `other` by the key `name`.
    fn compare(&self, other: &Self, name: &str) -> Ordering {
        let person = |at: usize| {
            let name = |message: &Self| message.people[at].to_lowercase();
            name(self).cmp(&name(other))
        };
        let subject = |message: &Self| message.subject.replace("Re: ", "").to_lowercase();
        match name {
            "ARRIVAL" => self.received.cmp(&other.received),
            "CC" => person(2),
            "DATE" => self.minute.cmp(&other.minute),
            "FROM" => person(0),
            "SIZE" => self.size.cmp(&other.size),
            "SUBJECT" => subject(self).cmp(&subject(other)),
            "TO" => person(1),
            _ => unreachable!("{name}"),
        }
    }
}

struct Model {
    random: Generator,
    messages: BTreeMap<u32, Message>,
    /// The UIDs the client was told of, by number.
    known: Vec<u32>,
}

impl Model {
    fn is_there(&self, uid: u32) -> bool {
        !self.messages[&uid].is_gone
    }

    /// The UIDs in the Mailbox above `last`.
    fn after(&self, last: u32) -> Vec<u32> {
        let above = self.messages.range(last + 1..).map(|(uid, _)| *uid);
        above.filter(|uid| self.is_there(*uid)).collect()
    }

    /// What another client does.
    async fn change(&mut self, other: &mut Client) {
        let uids = self.after(0);
        if uids.is_empty() || self.random.index(3) > 0 {
            let answered =
                (!uids.is_empty() && self.random.index(4) > 0).then(|| *self.random.of(&uids));
            return self.add(other, answered).await;
        }
        let uid = *self.random.of(&uids);
        let delete = format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)");
        other.hear(&delete).await;
        other.hear(&format!("UID EXPUNGE {uid}")).await;
        self.messages.get_mut(&uid).expect("there").is_gone = true;
    }

    async fn add(&mut self, other: &mut Client, answered: Option<u32>) {
        let parent = answered.map(|uid| &self.messages[&uid]);
        let subject = match parent {
            Some(parent) => format!("Re: {}", parent.subject),
            None => self.random.of(&SUBJECTS).to_string(),
        };
        let conversation = parent.map(|parent| parent.conversation);
        let mut person = || *self.random.of(&PEOPLE);
        let people = [person(), person(), person()];
        let (minute, received) = (self.random.index(20), self.random.index(20));
        let answers = answered.map_or_else(String::new, |uid| {
            format!("In-Reply-To: <{uid}@example.org>\r\n")
        });
        let padding = "x".repeat(self.random.index(8));
        let [from, to, cc] = people;
        // The UID it will have: nobody else adds any.
        let next = other.hear("STATUS INBOX (UIDNEXT)").await;
        let next = next[0].rsplit([' ', ')']).nth(1).expect("UIDNEXT");
        let uid: u32 = next.parse().expect("a UID");
        let mail = format!(
            "From: {from}@example.org\r\nTo: {to}@example.org\r\nCc: {cc}@example.org\r\n\
             Date: 1 Dec 2026 10:{minute:02}:00 +0000\r\nSubject: {subject}\r\n\
             Message-ID: <{uid}@example.org>\r\n{answers}\r\n{padding}\r\n"
        );
        let command = format!("APPEND INBOX \"01-Dec-2026 11:{received:02}:00 +0000\"");
        let (_, answer) = other.append(&command, mail.as_bytes()).await;
        assert_eq!(answer.split([' ', ']']).nth(3), Some(next));
        let message = Message {
            is_gone: false,
            received,
            conversation: conversation.unwrap_or(uid),
            answered,
            subject,
            minute,
            size: mail.len(),
            people,
        };
        self.messages.insert(uid, message);
    }

    /// Takes what the client is told of the numbers it knows.
    fn learn(&mut self, told: &[String]) {
        for told in told {
            let words: Vec<_> = told.split(' ').collect();
            let number = || words[1].parse::<usize>().expect("a number");
            match words.get(2) {
                Some(&"EXPUNGE") => {
                    let uid = self.known.remove(number() - 1);
                    assert!(!self.is_there(uid), "{uid} is there");
                }
                Some(&"EXISTS") => {
                    let last = self.known.last().copied().unwrap_or(0);
                    self.known.extend(self.after(last));
                    assert_eq!(self.known.len(), number());
                }
                _ => {}
            }
        }
    }

    /// Some keys to sort by, and the order they give `found`.
    fn sorted(&mut self, mut found: Vec<u32>) -> (String, Vec<u32>) {
        let mut keys = Vec::new();
        for _ in 0..1 + self.random.index(3) {
            keys.push((*self.random.of(&KEYS), self.random.one_in(2)));
        }
        found.sort_by(|one, other| {
            let (first, second) = (&self.messages[one], &self.messages[other]);
            let mut orders = keys.iter().map(|(name, is_reversed)| {
                let order = first.compare(second, name);
                if *is_reversed { order.reverse() } else { order }
            });
            let order = orders.find(|order| order.is_ne());
            order.unwrap_or_else(|| one.cmp(other))
        });
        let keys = keys.iter().map(|(name, is_reversed)| {
            let reverse = if *is_reversed { "REVERSE " } else { "" };
            format!("{reverse}{name}")
        });
        (keys.collect::<Vec<_>>().join(" "), found)
    }

    /// The closest message `uid` answers that was found, through those that
    /// were not.
    fn parent(&self, uid: u32, found: &[u32]) -> Option<u32> {
        let mut next = self.messages[&uid].answered;
        while let Some(answered) = next {
            if found.contains(&answered) {
                return Some(answered);
            }
            next = self.messages[&answered].answered;
        }
        None
    }

    /// `uid` and all that is below it.
    fn below(&self, uid: u32, found: &[u32], name: &impl Fn(u32) -> u32) -> String {
        let children: Vec<_> = found
            .iter()
            .copied()
            .filter(|other| self.parent(*other, found) == Some(uid))
            .collect();
        let shown = name(uid);
        match children[..] {
            [] => shown.to_string(),
            [one] => format!("{shown} {}", self.below(one, found, name)),
            _ => format!("{shown} {}", self.lists(&children, found, name)),
        }
    }

    fn lists(&self, of: &[u32], found: &[u32], name: &impl Fn(u32) -> u32) -> String {
        let list = |uid: &u32| format!("({})", self.below(*uid, found, name));
        of.iter().map(list).collect()
    }

    /// The Conversations of `found`, each message called by `name`.
    fn threads(&self, mut found: Vec<u32>, name: &impl Fn(u32) -> u32) -> String {
        found.sort_by_key(|uid| (self.messages[uid].minute, *uid));
        let mut conversations: Vec<(u32, Vec<u32>)> = Vec::new();
        for &uid in &found {
            if self.parent(uid, &found).is_some() {
                continue;
            }
            let key = self.messages[&uid].conversation;
            match conversations.iter_mut().find(|(other, _)| *other == key) {
                Some((_, tops)) => tops.push(uid),
                None => conversations.push((key, vec![uid])),
            }
        }
        let lists = conversations.iter().map(|(_, tops)| {
            let lists = self.lists(tops, &found, name);
            if tops.len() == 1 {
                lists
            } else {
                format!("({lists})")
            }
        });
        lists.collect()
    }

    async fn arrange(&mut self, client: &mut Client) {
        let is_one_gone = self.known.iter().any(|uid| !self.is_there(*uid));
        let size = 260 + self.random.index(60);
        let (key, is_found): (_, Box<dyn Fn(u32) -> bool>) = match self.random.index(3) {
            0 => ("ALL".to_owned(), Box::new(|_| true)),
            1 => {
                let messages = &self.messages;
                (
                    format!("LARGER {size}"),
                    Box::new(move |uid| messages[&uid].size > size),
                )
            }
            _ => {
                let uids = self.random.some_of(&self.known);
                let named = uids.iter().map(|uid| format!(",{uid}"));
                let set = named.collect::<String>();
                // A UID there is no message for finds nothing.
                (
                    format!("UID 4294967294{set}"),
                    Box::new(move |uid| uids.contains(&uid)),
                )
            }
        };
        let known = self.known.iter().copied();
        let found: Vec<_> = known
            .filter(|uid| self.is_there(*uid) && is_found(*uid))
            .collect();
        drop(is_found);
        let by_uid = self.random.one_in(2);
        let prefix = if by_uid { "UID " } else { "" };
        let known = self.known.clone();
        let name = |uid: u32| match known.binary_search(&uid) {
            Ok(place) if !by_uid => place as u32 + 1,
            _ => uid,
        };
        let (command, expected) = if self.random.one_in(2) {
            let (keys, sorted) = self.sorted(found);
            let expected = sorted.iter().fold("* SORT".to_owned(), |line, uid| {
                format!("{line} {}", name(*uid))
            });
            (format!("SORT ({keys})"), expected)
        } else {
            let threads = self.threads(found, &name);
            let expected = format!("* THREAD {threads}");
            (
                "THREAD REFERENCES".to_owned(),
                expected.trim_end().to_owned(),
            )
        };
        let command = format!("{prefix}{command} UTF-8 {key}");
        let (mut told, answer) = client.say(&command).await;
        assert_eq!(told.remove(0), expected, "{command}, of {:?}", self.known);
        // Only the numbers have to stay as they are.
        let expected = if is_one_gone && !by_uid {
            "OK [EXPUNGEISSUED] Done, without the messages that have been deleted"
        } else {
            "OK Done"
        };
        assert_eq!(answer, expected, "{command}");
        // RFC 3501, section 7.4.1.
        assert!(by_uid || !told.iter().any(|told| told.ends_with("EXPUNGE")));
        self.learn(&told);
    }
}

#[tokio::test]
async fn an_order_is_the_one_the_client_would_find_itself() {
    let site = Site::open().await;
    let mut other = site.client().await;
    let mut model = Model {
        random: Generator::seeded(),
        messages: BTreeMap::new(),
        known: Vec::new(),
    };
    other.hear("SELECT INBOX").await;
    for _ in 0..6 {
        model.change(&mut other).await;
    }
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    model.known = model.after(0);
    for _ in 0..600 {
        match model.random.index(8) {
            0..3 => model.change(&mut other).await,
            3 => {
                let told = client.hear("NOOP").await;
                model.learn(&told);
            }
            _ => model.arrange(&mut client).await,
        }
    }
}
