//! Random sequences of the ops of the Mailboxes, made to a store and to a
//! model of it in memory, written from AD-7 and not from the ops: after each
//! batch the reads tell what the model holds, UIDs and MODSEQs only grow, and
//! at the end the log replays to the same rows. The model knows which drafts
//! are versions of one, which the store does not, and holds each draft that is
//! destroyed to FR-54.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::env::VarError;
use std::hash::BuildHasher;

use tabellarius_types::actor::Origin;
use tabellarius_types::id::{MailboxId, MessageId};

use crate::mail_test_support::{AT, ReadMailbox, Site, keywords_of, metadata, named, refusal, run};
use crate::{FlagAction, FlagChange, MailboxFamily, MailboxOp, MailboxRole};

const CASES: u64 = 4;
const BATCHES: u64 = 150;
/// The variable naming the seed of a run to reproduce, as for the replay
/// property.
pub(crate) const SEED_VARIABLE: &str = "TABELLARIUS_REPLAY_SEED";

/// A small seeded generator (SplitMix64).
pub(crate) struct Generator(pub(crate) u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    pub(crate) fn one_of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len() as u64) as usize]
    }

    pub(crate) fn some_of<T: Copy>(&mut self, choices: &[T]) -> Vec<T> {
        let mut picked = choices.to_vec();
        picked.retain(|_| self.below(2) == 0);
        picked
    }
}

pub(crate) fn seed() -> u64 {
    match std::env::var(SEED_VARIABLE) {
        Ok(seed) => seed
            .parse()
            .unwrap_or_else(|error| panic!("{SEED_VARIABLE}={seed:?} is not a seed: {error}")),
        Err(VarError::NotPresent) => RandomState::new().hash_one(SEED_VARIABLE),
        Err(error) => panic!("{SEED_VARIABLE} is not a seed: {error}"),
    }
}

/// Prints the seed when the case it guards panics.
pub(crate) struct SeedReport(pub(crate) u64);

impl Drop for SeedReport {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let seed = self.0;
            eprintln!("the model failed for seed {seed}; rerun with {SEED_VARIABLE}={seed}");
        }
    }
}

const KEYWORDS: [&str; 4] = ["$draft", "$seen", "$flagged", "work"];
const NAMES: [&str; 12] = [
    "a",
    "a/x",
    "a/x/y",
    "a-b",
    "b",
    "b/x",
    "c/d/e",
    "Trash/a",
    "Trash/a/b",
    "Drafts/a",
    "Bin",
    "Inbox/a",
];

/// The drafts that are written: what each answers, and the subjects a User
/// gives it in turn. No two have both the same.
const WRITTEN: [(&str, [&str; 2]); 3] = [
    ("x", ["lunch", "dinner"]),
    ("x", ["", "breakfast"]),
    ("y", ["lunch", "dinner"]),
];

/// What a version of a draft says of itself.
#[derive(Clone, Debug)]
struct Version {
    /// Its place in [`WRITTEN`], which the store is not told.
    draft: usize,
    subject: &'static str,
    /// Whether the client gives all versions of a draft one Message-ID.
    keeps_id: bool,
}

impl Version {
    fn any(generator: &mut Generator) -> Self {
        let draft = generator.below(WRITTEN.len() as u64) as usize;
        Self {
            draft,
            subject: generator.one_of(&WRITTEN[draft].1),
            keeps_id: generator.below(3) == 0,
        }
    }

    fn answers(&self) -> &'static str {
        WRITTEN[self.draft].0
    }

    /// Whether the store can tell that both are versions of one draft.
    fn is_known_with(&self, other: &Self) -> bool {
        self.draft == other.draft
            && (self.keeps_id && other.keeps_id || self.subject == other.subject)
    }
}

/// A message, numbered in the order the model got them.
type Key = usize;

/// A version of a draft that a client saved in Drafts.
#[derive(Clone, Debug)]
struct Save {
    message: Key,
    draft: usize,
    saved_at: i64,
    /// The version before it that was destroyed.
    replaced: Option<Key>,
}

#[derive(Clone, Debug)]
struct Message {
    size: u64,
    version: Version,
    keywords: BTreeSet<&'static str>,
}

#[derive(Clone, Debug)]
struct Place {
    role: Option<MailboxRole>,
    subscribed: bool,
    uid_next: u32,
    members: BTreeMap<u32, (Key, bool)>,
    vanished: BTreeSet<u32>,
}

impl Place {
    fn new(role: Option<MailboxRole>) -> Self {
        Self {
            role,
            subscribed: true,
            uid_next: 1,
            members: BTreeMap::new(),
            vanished: BTreeSet::new(),
        }
    }

    fn uid_of(&self, message: Key) -> Option<u32> {
        let mut members = self.members.iter();
        members.find_map(|(&uid, &(key, _))| (key == message).then_some(uid))
    }

    fn add(&mut self, message: Key, deleted: bool) {
        self.members.insert(self.uid_next, (message, deleted));
        self.uid_next += 1;
    }

    fn take(&mut self, uid: u32) {
        self.members.remove(&uid);
        self.vanished.insert(uid);
    }
}

/// An op, whose Mailboxes are named by what they are called before it.
#[derive(Clone, Debug)]
enum Step {
    Append(String, (u64, u8), Version, BTreeSet<&'static str>, bool),
    Flags(String, Vec<u32>, FlagAction, BTreeSet<&'static str>, bool),
    Copy(String, String, Vec<u32>),
    Move(String, String, Vec<u32>),
    Remove(String, Vec<u32>, bool),
    Create(String),
    Rename(String, String),
    Delete(String),
    Subscribe(String, bool),
}

#[derive(Clone, Debug, Default)]
struct Model {
    boxes: BTreeMap<String, Place>,
    messages: BTreeMap<Key, Message>,
    appended: usize,
    /// The latest draft saved in Drafts, its UID and when, until a draft is
    /// removed there.
    draft: Option<(Key, u32, i64)>,
    /// Every version of the drafts, in the order they were saved.
    saves: Vec<Save>,
}

fn parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('/').map(|(at, _)| &name[..at])
}

fn is_below(name: &str, parent: &str) -> bool {
    parents(name).any(|above| above == parent)
}

impl Model {
    fn at(&mut self, name: &str) -> &mut Place {
        self.boxes.get_mut(name).expect("a Mailbox of the model")
    }

    fn of_role(&self, role: MailboxRole) -> String {
        let mut boxes = self.boxes.iter();
        let found = boxes.find(|(_, mailbox)| mailbox.role == Some(role));
        found.expect("it has every role").0.clone()
    }

    /// The members of `name` that `uids` names.
    fn named(&self, name: &str, uids: &[u32]) -> Vec<(u32, Key, bool)> {
        let uids: BTreeSet<u32> = uids.iter().copied().collect();
        let members = &self.boxes[name].members;
        let member = |uid| members.get(&uid).map(|&(key, deleted)| (uid, key, deleted));
        uids.into_iter().filter_map(member).collect()
    }

    fn create(&mut self, name: &str) {
        for name in parents(name).chain([name]) {
            let mailbox = || Place::new(None);
            self.boxes.entry(name.to_owned()).or_insert_with(mailbox);
        }
    }

    /// The draft that `leaving`, taken out of Drafts, leaves to be destroyed:
    /// the one draft among them, when the latest save came after it, less than
    /// a minute ago, and is known as a version of the same draft.
    fn replaced(&self, leaving: &[(u32, Key, bool)], at: i64) -> Option<Key> {
        let is_draft = |message: Key| self.messages[&message].keywords.contains("$draft");
        let mut drafts = leaving.iter().filter(|(_, message, _)| is_draft(*message));
        let (&(uid, message, _), None) = (drafts.next()?, drafts.next()) else {
            return None;
        };
        let (save, save_uid, saved_at) = self.draft?;
        let drafts = &self.boxes[&self.of_role(MailboxRole::Drafts)];
        let is_there = drafts.members.contains_key(&save_uid);
        let is_recent = (0..=60_000).contains(&(at - saved_at));
        let is_known = |save: Key| {
            let saved = &self.messages[&save].version;
            saved.is_known_with(&self.messages[&message].version)
        };
        let same = is_there && is_known(save);
        (same && is_recent && uid < save_uid).then_some(message)
    }

    /// FR-54: only a draft that a save of the same draft superseded is
    /// destroyed, and a save supersedes one version. The rest is in Trash.
    fn assert_superseded(&mut self, message: Key, at: i64) {
        let draft = self.messages[&message].version.draft;
        let came = |save: &Save| save.message == message;
        let first = self.saves.iter().position(came).map_or(0, |at| at + 1);
        let mut later = self.saves[first..].iter_mut();
        let next = later.find(|save| {
            save.draft == draft
                && save.message > message
                && save.replaced.is_none()
                && (0..=60_000).contains(&(at - save.saved_at))
        });
        let next = next.expect("a draft was destroyed that no save superseded");
        next.replaced = Some(message);
    }

    fn remove(&mut self, from: &str, uids: &[u32], origin: Origin, at: i64) {
        let trash = self.of_role(MailboxRole::Trash);
        let in_trash = from == trash || is_below(from, &trash);
        let leaving = self.named(from, uids);
        let is_import = origin == Origin::Import;
        let mut replaced = None;
        if self.boxes[from].role == Some(MailboxRole::Drafts) && !is_import {
            replaced = self.replaced(&leaving, at);
            let is_draft = |key: &Key| self.messages[key].keywords.contains("$draft");
            if leaving.iter().any(|(_, message, _)| is_draft(message)) {
                self.draft = None;
            }
        }
        for (uid, message, _) in leaving {
            self.at(from).take(uid);
            let holds = |mailbox: &Place| mailbox.uid_of(message).is_some();
            if self.boxes.values().any(holds) {
                continue;
            }
            if is_import || in_trash {
                self.messages.remove(&message);
            } else if replaced == Some(message) {
                self.assert_superseded(message, at);
                self.messages.remove(&message);
            } else {
                self.at(&trash).add(message, false);
            }
        }
    }

    /// Does `step`, or says how it is refused.
    fn act(&mut self, step: &Step, origin: Origin, at: i64) -> Result<(), &'static str> {
        match step {
            Step::Append(to, (size, _), version, keywords, deleted) => {
                let key = self.appended;
                self.appended += 1;
                let message = Message {
                    size: *size,
                    version: version.clone(),
                    keywords: keywords.clone(),
                };
                self.messages.insert(key, message);
                self.at(to).add(key, *deleted);
                let is_drafts = self.boxes[to].role == Some(MailboxRole::Drafts);
                if is_drafts && keywords.contains("$draft") && origin != Origin::Import {
                    self.draft = Some((key, self.boxes[to].uid_next - 1, at));
                    self.saves.push(Save {
                        message: key,
                        draft: version.draft,
                        saved_at: at,
                        replaced: None,
                    });
                }
            }
            Step::Flags(name, uids, action, keywords, deleted) => {
                for (uid, message, was_deleted) in self.named(name, uids) {
                    let own = &mut self.messages.get_mut(&message).expect("kept").keywords;
                    let mark = match action {
                        FlagAction::Add => {
                            own.extend(keywords);
                            was_deleted || *deleted
                        }
                        FlagAction::Remove => {
                            own.retain(|keyword| !keywords.contains(keyword));
                            was_deleted && !*deleted
                        }
                        FlagAction::Replace => {
                            own.clone_from(keywords);
                            *deleted
                        }
                    };
                    self.at(name).members.insert(uid, (message, mark));
                }
            }
            Step::Copy(from, to, uids) => {
                for (_, message, deleted) in self.named(from, uids) {
                    let target = self.at(to);
                    if let Some(uid) = target.uid_of(message) {
                        target.members.insert(uid, (message, false));
                    } else {
                        target.add(message, deleted);
                    }
                }
            }
            Step::Move(from, to, uids) => {
                for (uid, message, deleted) in self.named(from, uids) {
                    self.at(from).take(uid);
                    let target = self.at(to);
                    if let Some(uid) = target.uid_of(message) {
                        target.members.insert(uid, (message, false));
                    } else {
                        target.add(message, deleted);
                    }
                }
            }
            Step::Remove(from, uids, only_marked) => {
                let mut leaving = self.named(from, uids);
                leaving.retain(|(_, _, deleted)| *deleted || !only_marked);
                let leaving: Vec<u32> = leaving.into_iter().map(|(uid, ..)| uid).collect();
                self.remove(from, &leaving, origin, at);
            }
            Step::Create(name) => {
                if self.boxes.contains_key(name) {
                    return Err("MailboxExists");
                }
                self.create(name);
            }
            Step::Rename(from, to) => {
                if self.boxes[from].role == Some(MailboxRole::Inbox) {
                    return Err("InboxRenamed");
                }
                if is_below(to, from) {
                    return Err("RenamedBelowItself");
                }
                if self.boxes.contains_key(to) {
                    return Err("MailboxExists");
                }
                let mut moving = self.boxes.iter();
                if is_below(to, &self.of_role(MailboxRole::Trash))
                    && moving.any(|(name, mailbox)| {
                        mailbox.role.is_some() && (name == from || is_below(name, from))
                    })
                {
                    return Err("RoleBelowTrash");
                }
                let names: Vec<String> = self.boxes.keys().cloned().collect();
                for name in names {
                    if name == *from || is_below(&name, from) {
                        let mailbox = self.boxes.remove(&name).expect("there");
                        let renamed = format!("{to}{}", &name[from.len()..]);
                        self.boxes.insert(renamed, mailbox);
                    }
                }
                self.create(to);
            }
            Step::Delete(name) => {
                if self.boxes[name].role.is_some() {
                    return Err("MailboxHasRole");
                }
                if self.boxes.keys().any(|other| is_below(other, name)) {
                    return Err("MailboxHasChildren");
                }
                let all: Vec<u32> = self.boxes[name].members.keys().copied().collect();
                self.remove(name, &all, origin, at);
                self.boxes.remove(name);
            }
            Step::Subscribe(name, subscribed) => self.at(name).subscribed = *subscribed,
        }
        Ok(())
    }

    fn any_box(&self, generator: &mut Generator) -> String {
        let names: Vec<&String> = self.boxes.keys().collect();
        // Drafts, Trash and what is below it have rules of their own.
        let trash = self.of_role(MailboxRole::Trash);
        match generator.below(5) {
            0 => self.of_role(MailboxRole::Drafts),
            1 => trash,
            2 => {
                let mut below = names.iter().filter(|name| is_below(name, &trash));
                below.next().map_or(trash.clone(), |name| (*name).clone())
            }
            _ => generator.one_of(&names).clone(),
        }
    }

    /// Some UIDs of `name`, a few of which name nothing or come twice.
    fn some_uids(&self, generator: &mut Generator, name: &str) -> Vec<u32> {
        let mailbox = &self.boxes[name];
        let members: Vec<u32> = mailbox.members.keys().copied().collect();
        let mut uids = Vec::new();
        for _ in 0..=generator.below(4) {
            uids.push(if members.is_empty() || generator.below(5) == 0 {
                1 + generator.below(u64::from(mailbox.uid_next) + 2) as u32
            } else {
                generator.one_of(&members)
            });
        }
        uids
    }

    fn step(&self, generator: &mut Generator) -> Step {
        let one = self.any_box(generator);
        let other = self.any_box(generator);
        let uids = self.some_uids(generator, &one);
        let keywords = generator.some_of(&KEYWORDS).into_iter().collect();
        let flag = generator.below(2) == 0;
        let name = generator.one_of(&NAMES).to_owned();
        let version = Version::any(generator);
        let drafts = self.of_role(MailboxRole::Drafts);
        match generator.below(36) {
            0..=5 => {
                let size = 1 + generator.below(3);
                let content = (size, b'a' + generator.below(4) as u8);
                Step::Append(one, content, version, keywords, flag)
            }
            6..=8 => {
                let actions = [FlagAction::Add, FlagAction::Remove, FlagAction::Replace];
                Step::Flags(one, uids, generator.one_of(&actions), keywords, flag)
            }
            9 | 10 => Step::Copy(one, other, uids),
            11 => Step::Move(one, other, uids),
            12 => Step::Move(one.clone(), one, uids),
            13 | 14 => Step::Remove(one, uids, flag),
            15 => Step::Create(name),
            16 => match generator.below(2) {
                0 => Step::Rename(one, name),
                _ => Step::Delete(one),
            },
            17 => Step::Subscribe(one, flag),
            // A client saves a draft, then removes the version before.
            18..=24 => {
                let content = (1, b'a' + generator.below(4) as u8);
                Step::Append(drafts, content, version, ["$draft"].into(), false)
            }
            _ => {
                let members: Vec<u32> = self.boxes[&drafts].members.keys().copied().collect();
                let before_last = members.iter().rev().skip(1).take(3).copied();
                let mut uids: Vec<u32> = before_last.collect();
                if !uids.is_empty() && generator.below(4) > 0 {
                    uids = vec![generator.one_of(&uids)];
                }
                Step::Remove(drafts, uids, false)
            }
        }
    }
}

/// What the store gave: the ids of what the model numbers and names.
struct Given {
    messages: BTreeMap<Key, MessageId>,
    /// By the UIDVALIDITY, which no other Mailbox ever gets.
    validities: BTreeMap<u32, MailboxId>,
}

/// The op of `step`, whose message is the `number`th if it appends one.
async fn op_of(
    site: &Site,
    ids: &BTreeMap<String, MailboxId>,
    step: &Step,
    number: Key,
) -> MailboxOp {
    let names =
        |keywords: &BTreeSet<&'static str>| -> Vec<&str> { keywords.iter().copied().collect() };
    match step.clone() {
        Step::Append(to, (size, fill), version, keywords, deleted) => {
            let content = (size as usize, fill);
            let mut message = site
                .message(ids[&to], content, &names(&keywords), None)
                .await;
            let message_id = if version.keeps_id {
                format!("draft-{}", version.draft)
            } else {
                format!("message-{number}")
            };
            let answers = Some(version.answers());
            message.message.metadata = metadata(&message_id, version.subject, answers);
            message.deleted = deleted;
            MailboxOp::append_message(message)
        }
        Step::Flags(name, uids, action, keywords, deleted) => {
            let change = FlagChange {
                action,
                keywords: keywords_of(&names(&keywords)),
                deleted,
            };
            MailboxOp::change_flags(ids[&name], uids, change)
        }
        Step::Copy(from, to, uids) => MailboxOp::copy_messages(ids[&from], ids[&to], uids),
        Step::Move(from, to, uids) => MailboxOp::move_messages(ids[&from], ids[&to], uids),
        Step::Remove(from, uids, true) => MailboxOp::expunge(ids[&from], uids),
        Step::Remove(from, uids, false) => MailboxOp::remove_messages(ids[&from], uids),
        Step::Create(name) => MailboxOp::create_mailbox(named(&name)),
        Step::Rename(from, to) => MailboxOp::rename_mailbox(ids[&from], named(&to)),
        Step::Delete(name) => MailboxOp::delete_mailbox(ids[&name]),
        Step::Subscribe(name, subscribed) => MailboxOp::subscribe_mailbox(ids[&name], subscribed),
    }
}

/// The reads tell what `model` holds.
fn compare(model: &Model, mail: &BTreeMap<MailboxId, ReadMailbox>, given: &mut Given) {
    let names: BTreeSet<&str> = mail
        .values()
        .map(|read| read.mailbox.name.as_str())
        .collect();
    assert_eq!(names, model.boxes.keys().map(String::as_str).collect());
    for (&id, read) in mail {
        let name = read.mailbox.name.as_str();
        let expected = &model.boxes[name];
        let validity = read.mailbox.uid_validity;
        assert_eq!(*given.validities.entry(validity).or_insert(id), id);
        assert_eq!(read.mailbox.role, expected.role, "{name}");
        assert_eq!(read.mailbox.subscribed, expected.subscribed, "{name}");
        assert_eq!(read.mailbox.uid_next, expected.uid_next, "{name}");
        let vanished: BTreeSet<u32> = read.vanished.iter().map(|gone| gone.uid).collect();
        assert_eq!(vanished, expected.vanished, "{name}");
        // Every UID given is a member, or gone: none was given twice.
        assert_eq!(
            read.members.len() + read.vanished.len() + 1,
            expected.uid_next as usize
        );
        let members = read.members.iter().map(|member| {
            let keywords = member.keywords.iter().map(crate::Keyword::as_str).collect();
            (
                member.uid,
                member.message,
                member.deleted,
                member.size,
                keywords,
            )
        });
        let expected_members = expected.members.iter().map(|(&uid, (key, deleted))| {
            let message = &model.messages[key];
            let keywords: Vec<&str> = message.keywords.iter().copied().collect();
            (uid, given.messages[key], *deleted, message.size, keywords)
        });
        assert_eq!(
            members.collect::<Vec<_>>(),
            expected_members.collect::<Vec<_>>(),
            "{name}"
        );
        let with = |test: fn(&Message, bool) -> bool| {
            let all = expected.members.values();
            all.filter(|(key, deleted)| test(&model.messages[key], *deleted))
                .count() as u32
        };
        assert_eq!(read.counts.messages, with(|_, _| true));
        assert_eq!(
            read.counts.unseen,
            with(|m, _| !m.keywords.contains("$seen"))
        );
        assert_eq!(read.counts.deleted, with(|_, deleted| deleted));
    }
}

/// A client that knows the MODSEQs of `before` learns of all that changed.
/// After `is_one_op`, of nothing else.
fn compare_modseqs(
    before: &BTreeMap<MailboxId, ReadMailbox>,
    after: &BTreeMap<MailboxId, ReadMailbox>,
    is_one_op: bool,
) {
    for (id, now) in after {
        let highest = now.mailbox.highest_modseq;
        let members = now.members.iter().map(|member| member.modseq);
        let latest = members.chain(now.vanished.iter().map(|gone| gone.modseq));
        assert!(latest.max().is_none_or(|latest| latest <= highest));
        let Some(then) = before.get(id) else {
            continue;
        };
        let known = then.mailbox.highest_modseq;
        assert!(highest >= known);
        let mut changes = 0;
        for member in &now.members {
            let was = then.members.iter().find(|was| was.uid == member.uid);
            let mut same = member.clone();
            if let Some(was) = was {
                same.modseq = was.modseq;
            }
            if was == Some(&same) {
                assert!(member.modseq == same.modseq || !is_one_op, "{member:?}");
            } else {
                assert!(member.modseq > known, "{member:?}");
                changes += 1;
            }
        }
        for gone in &now.vanished {
            if !then.vanished.contains(gone) {
                assert!(gone.modseq > known, "{gone:?}");
                changes += 1;
            }
        }
        assert!(changes == 0 || highest > known);
        assert!(changes > 0 || highest == known || !is_one_op);
    }
}

async fn run_case(label: &str, generator: &mut Generator) {
    let site = Site::open(label).await;
    let mut mail = site.mail().await;
    let mut model = Model::default();
    for read in mail.values() {
        let name = read.mailbox.name.as_str().to_owned();
        model.boxes.insert(name, Place::new(read.mailbox.role));
    }
    let mut given = Given {
        messages: BTreeMap::new(),
        validities: BTreeMap::new(),
    };
    let mut at = AT;
    for _ in 0..BATCHES {
        // The clock of a server may go back.
        at += generator.below(40_000).cast_signed() - 5_000;
        let origin = generator.one_of(&[Origin::User, Origin::User, Origin::User, Origin::Import]);
        let ids: BTreeMap<String, MailboxId> = mail
            .iter()
            .map(|(&id, read)| (read.mailbox.name.as_str().to_owned(), id))
            .collect();
        let mut next = model.clone();
        let (mut ops, mut keys) = (Vec::new(), Vec::new());
        let mut refused = None;
        for _ in 0..=generator.below(3) {
            // What an earlier op of the batch renamed has another name now.
            let changes_names = |op: &MailboxOp| {
                matches!(
                    op,
                    MailboxOp::CreateMailbox(_)
                        | MailboxOp::RenameMailbox(_)
                        | MailboxOp::DeleteMailbox(_)
                )
            };
            if ops.last().is_some_and(changes_names) || refused.is_some() {
                break;
            }
            let step = next.step(generator);
            keys.push(matches!(step, Step::Append(..)).then_some(next.appended));
            ops.push(op_of(&site, &ids, &step, next.appended).await);
            refused = next.act(&step, origin, at).err();
        }
        let is_one_op = ops.len() == 1;
        match (site.submit(at, origin, ops).await, refused) {
            (Ok(committed), None) => {
                for (index, key) in keys.into_iter().enumerate() {
                    let op = committed.op::<MailboxFamily>(index).expect("an op");
                    if let (Some(key), MailboxOp::AppendMessage(op)) = (key, op) {
                        given.messages.insert(key, op.place().expect("prepared").id);
                    }
                }
                model = next;
            }
            (Err(error), Some(expected)) => {
                assert_eq!(format!("{:?}", refusal(error)), expected);
            }
            (Ok(_), Some(expected)) => panic!("not refused: {expected}"),
            (Err(error), None) => panic!("refused: {error}"),
        }
        let now = site.mail().await;
        compare(&model, &now, &mut given);
        compare_modseqs(&mail, &now, is_one_op);
        let bytes: u64 = model.messages.values().map(|message| message.size).sum();
        assert_eq!(site.usage().await, bytes);
        mail = now;
    }
    site.check().await;
    site.assert_replays(&format!("{label}-replayed")).await;
}

#[test]
fn random_ops_do_to_the_store_what_they_do_to_a_model() {
    let seed = seed();
    println!("{SEED_VARIABLE}={seed}");
    let _report = SeedReport(seed);
    run(async {
        for case in 0..CASES {
            let mut generator = Generator(seed.wrapping_add(case));
            run_case(&format!("model-{case}"), &mut generator).await;
        }
    });
}
