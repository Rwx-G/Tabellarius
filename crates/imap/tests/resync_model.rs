//! Clients that keep a copy of a Mailbox and trust what CONDSTORE and QRESYNC
//! promise: whatever they and others do, in any order, and wherever their
//! connections are cut, their copies end as the store is (RFC 7162).

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use client::{Client, Site, USER, user};
use grammar::end_of_response;
use imap_codec::ResponseCodec;
use imap_codec::decode::Decoder;
use imap_types::fetch::MessageDataItem;
use imap_types::flag::{Flag, FlagFetch};
use imap_types::response::{Code, Data, Response, Status};
use tabellarius_store::{FlagAction, MailboxOp};
use tokio::io::AsyncReadExt;
use tokio::task::JoinHandle;

/// The variable that names the seed of a run to do again.
const SEED: &str = "TABELLARIUS_REPLAY_SEED";
const CASES: u64 = 8;
const STEPS: u64 = 60;
/// Long after every record of these tests, for the prune.
const LATER_UNIX_MS: i64 = 4_102_444_800_000;

/// SplitMix64.
struct Generator(u64);

impl Generator {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % end
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.below(all.len() as u64) as usize]
    }
}

/// What a client goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goes {
    /// It knows nothing of MODSEQs, and asks for everything each time.
    Plainly,
    /// It never enables QRESYNC, and asks which messages are left.
    ByCondStore,
    ByQResync,
}

/// A change the client made without an answer that says what became of it.
#[derive(Clone, Debug)]
struct Own {
    action: FlagAction,
    flags: BTreeSet<String>,
}

/// A client, and all it knows of INBOX.
struct Copy {
    name: String,
    goes: Goes,
    /// Whether it takes a HIGHESTMODSEQ for its own as soon as it reads it, and
    /// not once the command ended.
    is_eager: bool,
    client: Option<Client>,
    /// The sessions it left, which may still end a command.
    left: Vec<JoinHandle<()>>,
    /// By their numbers; none for one it has not asked about yet.
    uids: Vec<Option<u32>>,
    flags: BTreeMap<u32, BTreeSet<String>>,
    /// What it keeps for the next connection.
    modseq: u64,
    /// The same, for what it hears since it is behind.
    heard: u64,
    uid_validity: u32,
    /// The code since the last command ended, and the highest MODSEQ seen.
    code: Option<u64>,
    seen: u64,
    /// It does not have what it missed yet: what it hears does not count.
    is_behind: bool,
    /// While a SELECT is answered: how many messages there are.
    selecting: Option<usize>,
    /// The numbers told of messages meanwhile.
    placed: Vec<(usize, u32)>,
    own: Option<Own>,
}

fn stored(flag: &Flag<'_>) -> String {
    match flag {
        Flag::Answered => "$answered".to_owned(),
        Flag::Deleted => "\\deleted".to_owned(),
        Flag::Draft => "$draft".to_owned(),
        Flag::Flagged => "$flagged".to_owned(),
        Flag::Seen => "$seen".to_owned(),
        other => other.to_string().to_lowercase(),
    }
}

/// `uids` as a set, each one alone.
fn set(uids: &[u32]) -> String {
    let uids: Vec<_> = uids.iter().map(u32::to_string).collect();
    uids.join(",")
}

impl Copy {
    fn new(name: String, goes: Goes, is_eager: bool) -> Self {
        Self {
            name,
            goes,
            is_eager,
            client: None,
            left: Vec::new(),
            uids: Vec::new(),
            flags: BTreeMap::new(),
            modseq: 0,
            heard: 0,
            uid_validity: 0,
            code: None,
            seen: 0,
            is_behind: false,
            selecting: None,
            placed: Vec::new(),
            own: None,
        }
    }

    fn known(&self) -> Vec<u32> {
        self.uids.iter().flatten().copied().collect()
    }

    fn keep(&mut self, modseq: u64) {
        self.heard = modseq;
        if !self.is_behind {
            self.modseq = modseq;
        }
    }

    /// Takes a response in, and says how the command ended if it did.
    fn hear(&mut self, response: &str) -> Option<String> {
        let line = format!("{response}\r\n");
        let read = ResponseCodec::new().decode(line.as_bytes());
        let (_, read) = read.expect("checked by the client");
        match read {
            Response::Data(Data::Exists(count)) => {
                let count = count as usize;
                if self.selecting.is_some() {
                    self.selecting = Some(count);
                } else {
                    assert!(count >= self.uids.len(), "{}: {response}", self.name);
                    self.uids.resize(count, None);
                }
            }
            Response::Data(Data::Expunge(number)) => {
                assert_ne!(self.goes, Goes::ByQResync, "{response}");
                let gone = self.uids.remove(number.get() as usize - 1);
                gone.map(|uid| self.flags.remove(&uid));
            }
            Response::Data(Data::Vanished { earlier, .. }) => {
                assert_eq!(self.goes, Goes::ByQResync, "{response}");
                let (_, uids) = response.rsplit_once(' ').expect("UIDs");
                self.lose(uids, earlier);
            }
            Response::Data(Data::Fetch { seq, items }) => {
                let place = seq.get() as usize - 1;
                self.learn(response, place, items.as_ref());
            }
            Response::Status(Status::Untagged(body)) => match body.code {
                Some(Code::HighestModSeq(modseq)) => self.is_told(modseq.get()),
                Some(Code::UidValidity(uid_validity)) => {
                    let uid_validity = uid_validity.get();
                    assert!([0, uid_validity].contains(&self.uid_validity));
                    self.uid_validity = uid_validity;
                }
                _ => {}
            },
            Response::Status(Status::Tagged(tagged)) => {
                if let Some(Code::HighestModSeq(modseq)) = tagged.body.code {
                    self.is_told(modseq.get());
                }
                self.end();
                let (_, answer) = response.split_once(' ').expect("a tag");
                return Some(answer.to_owned());
            }
            _ => {}
        }
        None
    }

    fn is_told(&mut self, modseq: u64) {
        self.code = Some(modseq);
        if self.is_eager {
            self.keep(modseq);
        }
    }

    /// A command ended: the client knows how far it was told (RFC 7162,
    /// section 3.2).
    fn end(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        if let Some(modseq) = self.code.take() {
            self.keep(modseq);
        } else if seen > self.heard {
            self.keep(seen);
        }
        self.own = None;
    }

    fn lose(&mut self, uids: &str, earlier: bool) {
        for range in uids.split(',') {
            let (first, last) = range.split_once(':').unwrap_or((range, range));
            let first: u32 = first.parse().expect("a UID");
            let last: u32 = last.parse().expect("a UID");
            if earlier {
                // It may name any that is not there.
                let left = self.uids.iter().flatten();
                let is_there = |uid: &u32| (first..=last).contains(uid);
                assert!(self.selecting.is_some() || !left.copied().any(|uid| is_there(&uid)));
                self.uids
                    .retain(|uid| !uid.is_some_and(|uid| is_there(&uid)));
                self.flags.retain(|uid, _| !is_there(uid));
                continue;
            }
            if let Some(count) = &mut self.selecting {
                // It does not know all their numbers yet, and those it was
                // told of are others now.
                *count -= (first..=last).count();
                let is_there = |uid: &u32| !(first..=last).contains(uid);
                self.uids.retain(|uid| uid.as_ref().is_none_or(is_there));
                self.flags.retain(|uid, _| is_there(uid));
                self.placed.clear();
                continue;
            }
            for uid in first..=last {
                let next = self.uids.iter().position(|known| *known >= Some(uid));
                let next = next.unwrap_or(self.uids.len());
                let place = if self.uids.get(next) == Some(&Some(uid)) {
                    next
                } else {
                    // One of those it knows by their numbers alone.
                    let unknown = self.uids[..next].iter().rposition(Option::is_none);
                    unknown.unwrap_or_else(|| panic!("{}: nobody told of {uid}", self.name))
                };
                self.uids.remove(place);
                self.flags.remove(&uid);
            }
        }
    }

    fn learn(&mut self, response: &str, place: usize, items: &[MessageDataItem<'_>]) {
        let (mut uid, mut flags, mut modseq) = (None, None, None);
        for item in items {
            match item {
                MessageDataItem::Uid(found) => uid = Some(found.get()),
                MessageDataItem::Flags(found) => {
                    flags = Some(found.iter().map(|flag| match flag {
                        FlagFetch::Flag(flag) => stored(flag),
                        FlagFetch::Recent => panic!("{response}"),
                    }));
                }
                MessageDataItem::ModSeq(found) => modseq = Some(found.get()),
                // The bytes of a message, which others test.
                _ => {}
            }
        }
        let flags: Option<BTreeSet<String>> = flags.map(Iterator::collect);
        if self.goes == Goes::Plainly {
            assert_eq!(modseq, None, "{response}");
        } else {
            assert!(flags.is_none() || modseq.is_some(), "{response}");
        }
        if self.selecting.is_some() {
            self.placed.push((place, uid.expect("a UID")));
        } else {
            let known = &mut self.uids[place];
            assert!(
                uid.is_none() || known.is_none() || *known == uid,
                "{response}"
            );
            *known = known.or(uid);
            uid = *known;
        }
        if let Some(modseq) = modseq {
            self.seen = self.seen.max(modseq);
        }
        let Some(uid) = uid else {
            return;
        };
        match (flags, &self.own) {
            (Some(flags), _) => {
                self.flags.insert(uid, flags);
            }
            (None, Some(own)) if modseq.is_some() => {
                let flags = self.flags.entry(uid).or_default();
                match own.action {
                    FlagAction::Add => flags.extend(own.flags.iter().cloned()),
                    FlagAction::Remove => flags.retain(|flag| !own.flags.contains(flag)),
                    FlagAction::Replace => flags.clone_from(&own.flags),
                }
            }
            (None, _) => {}
        }
    }

    async fn say(&mut self, command: &str) -> String {
        let mut client = self.client.take().expect("connected");
        client.send(command).await;
        let answer = loop {
            if let Some(answer) = self.hear(&client.response().await) {
                break answer;
            }
        };
        self.client = Some(client);
        answer
    }

    /// Sends `command` and leaves after so many bytes of what is told.
    async fn say_and_leave(&mut self, command: &str, bytes: u64) {
        let mut client = self.client.take().expect("connected");
        client.send(command).await;
        for _ in 0..bytes {
            let read = client.stream.read_u8();
            let Ok(read) = tokio::time::timeout(Duration::from_millis(20), read).await else {
                break;
            };
            client.unread.push(read.expect("read"));
            if let Some(end) = end_of_response(&client.unread) {
                let response: Vec<u8> = client.unread.drain(..end).collect();
                let response = String::from_utf8(response).expect("text");
                self.hear(response.strip_suffix("\r\n").expect("whole"));
            }
        }
        self.client = Some(client);
        self.leave();
    }

    /// The connection is lost. What the client knows by numbers alone is worth
    /// nothing any more, nor what came after.
    fn leave(&mut self) {
        let session = self.client.take().map(|client| client.session);
        self.left.extend(session);
        self.code = None;
        self.seen = 0;
        self.own = None;
        self.selecting = None;
        self.placed.clear();
        self.is_behind = false;
        let whole = self.uids.iter().position(Option::is_none);
        self.uids.truncate(whole.unwrap_or(self.uids.len()));
        let known: BTreeSet<u32> = self.known().into_iter().collect();
        self.flags.retain(|uid, _| known.contains(uid));
    }

    async fn come_back(&mut self, site: &Site, random: &mut Generator) {
        let mut client = Client::connect(&site.stage, USER).await;
        if self.goes == Goes::ByQResync {
            client.hear("ENABLE QRESYNC").await;
        }
        self.client = Some(client);
        self.is_behind = true;
        self.heard = 0;
        let since = self.modseq;
        self.selecting = Some(0);
        match self.goes {
            Goes::Plainly => {
                let answer = self.say("SELECT INBOX").await;
                assert!(answer.starts_with("OK "), "{answer}");
                let count = self.selecting.take().expect("told");
                self.uids = vec![None; count];
                self.flags.clear();
            }
            Goes::ByQResync if since > 0 && random.one_in(2) => {
                self.say("SELECT INBOX").await;
                let command = format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {since} VANISHED)");
                self.say(&command).await;
                let count = self.selecting.take().expect("told");
                let known = &self.uids;
                assert!(count >= known.len(), "{}: {count} {known:?}", self.name);
                self.uids.resize(count, None);
            }
            Goes::ByQResync if since > 0 => {
                let known = self.known();
                let mut asked = format!("{} {since}", self.uid_validity);
                if let Some(last) = known.last() {
                    match random.below(3) {
                        0 => asked += &format!(" 1:{last}"),
                        1 => asked += &format!(" {}", set(&known)),
                        _ => {}
                    }
                    if random.one_in(2) {
                        let some: Vec<usize> =
                            (0..known.len()).filter(|_| random.one_in(2)).collect();
                        if !some.is_empty() {
                            let numbers: Vec<_> =
                                some.iter().map(|place| *place as u32 + 1).collect();
                            let uids: Vec<_> = some.iter().map(|place| known[*place]).collect();
                            asked += &format!(" ({} {})", set(&numbers), set(&uids));
                        }
                    }
                }
                let answer = self.say(&format!("SELECT INBOX (QRESYNC ({asked}))")).await;
                assert!(answer.starts_with("OK "), "{answer}");
                let count = self.selecting.take().expect("told");
                assert!(count >= self.uids.len(), "{}: {count}", self.name);
                self.uids.resize(count, None);
            }
            _ => {
                let answer = self.say("SELECT INBOX (CONDSTORE)").await;
                assert!(answer.starts_with("OK "), "{answer}");
                let count = self.selecting.take().expect("told");
                self.uids = vec![None; count];
                // Which are left.
                while let Some(first) = self.uids.iter().position(Option::is_none) {
                    let last = self.uids.len();
                    self.say(&format!("FETCH {}:{last} (UID)", first + 1)).await;
                    self.say("NOOP").await;
                }
                let known: BTreeSet<u32> = self.known().into_iter().collect();
                self.flags.retain(|uid, _| known.contains(uid));
                if since > 0 && !known.is_empty() {
                    let command = format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {since})");
                    let answer = self.say(&command).await;
                    assert_eq!(answer, "OK Done");
                }
            }
        }
        for (place, uid) in std::mem::take(&mut self.placed) {
            let known = *self.uids[place].get_or_insert(uid);
            assert_eq!(known, uid, "{}", self.name);
        }
        self.complete().await;
        self.is_behind = false;
        self.modseq = self.heard;
    }

    /// Asks about the messages it does not know, until there are none.
    async fn complete(&mut self) {
        loop {
            let unknown = self
                .uids
                .iter()
                .position(|uid| uid.is_none_or(|uid| !self.flags.contains_key(&uid)));
            let Some(first) = unknown else {
                return;
            };
            let last = self.uids.len();
            self.say(&format!("FETCH {}:{last} (UID FLAGS)", first + 1))
                .await;
            // Those that left are told only now.
            self.say("NOOP").await;
        }
    }

    /// Something a client does, and whether it goes on with the connection.
    fn command(&mut self, random: &mut Generator) -> String {
        let known = self.known();
        if known.is_empty() || known.len() < self.uids.len() {
            return "NOOP".to_owned();
        }
        let some: Vec<usize> = (0..known.len()).filter(|_| random.one_in(4)).collect();
        let first = random.below(known.len() as u64) as usize;
        let some = if some.is_empty() { vec![first] } else { some };
        let by_uid = random.one_in(2);
        let named: Vec<u32> = some
            .iter()
            .map(|place| {
                if by_uid {
                    known[*place]
                } else {
                    *place as u32 + 1
                }
            })
            .collect();
        let named = set(&named);
        let uid = if by_uid { "UID " } else { "" };
        match random.below(15) {
            0 => "NOOP".to_owned(),
            2 | 3 | 11 if self.goes == Goes::Plainly => "UID FETCH 1:* (FLAGS)".to_owned(),
            1 => format!("{uid}FETCH {named} (FLAGS)"),
            2 => format!("{uid}FETCH {named} (MODSEQ)"),
            3 => {
                let vanished = if by_uid && self.goes == Goes::ByQResync {
                    " VANISHED"
                } else {
                    ""
                };
                let since = self.modseq.max(1);
                format!("{uid}FETCH 1:* (FLAGS) (CHANGEDSINCE {since}{vanished})")
            }
            4..=7 => {
                let (action, sign) = random
                    .of(&[
                        (FlagAction::Add, "+"),
                        (FlagAction::Remove, "-"),
                        (FlagAction::Replace, ""),
                    ])
                    .to_owned();
                let (word, name) = *random.of(&[
                    ("\\Seen", "$seen"),
                    ("\\Flagged", "$flagged"),
                    ("\\Deleted", "\\deleted"),
                    ("work", "work"),
                ]);
                let silent = if random.one_in(2) { ".SILENT" } else { "" };
                let condition = match random.below(3) {
                    _ if self.goes == Goes::Plainly => String::new(),
                    0 => String::new(),
                    1 => format!(" (UNCHANGEDSINCE {})", self.modseq),
                    _ => format!(" (UNCHANGEDSINCE {})", self.modseq.saturating_sub(3)),
                };
                // Whoever hears of no MODSEQ learns what became of it from an
                // answer.
                let silent = if self.goes == Goes::Plainly {
                    ""
                } else {
                    silent
                };
                self.own = Some(Own {
                    action,
                    flags: [name.to_owned()].into(),
                });
                format!("{uid}STORE {named}{condition} {sign}FLAGS{silent} ({word})")
            }
            8 => "EXPUNGE".to_owned(),
            9 => format!("UID EXPUNGE {}", set(&known)),
            10 => format!("{uid}MOVE {named} Archive"),
            12 => format!("{uid}COPY {named} Archive"),
            // Both mark what they read.
            13 => format!("{uid}FETCH {named} (FLAGS BODY[HEADER])"),
            14 => format!("{uid}FETCH 1:* (BODY[TEXT])"),
            _ => "STATUS INBOX (MESSAGES HIGHESTMODSEQ)".to_owned(),
        }
    }

    async fn act(&mut self, site: &Site, random: &mut Generator) {
        if self.client.is_none() {
            return self.come_back(site, random).await;
        }
        let command = self.command(random);
        match random.below(8) {
            0 => {
                let bytes = random.below(200);
                self.say_and_leave(&command, bytes).await;
            }
            1 => self.leave(),
            2 => {
                let mut client = self.client.take().expect("connected");
                client.send("IDLE").await;
                loop {
                    let response = client.response().await;
                    if response == "+ Idling" {
                        break;
                    }
                    self.hear(&response);
                }
                let wait = Duration::from_millis(random.below(4));
                tokio::time::sleep(wait).await;
                use tokio::io::AsyncWriteExt;
                client.stream.write_all(b"DONE\r\n").await.expect("sent");
                while self.hear(&client.response().await).is_none() {}
                self.client = Some(client);
            }
            _ => {
                self.say(&command).await;
                if random.one_in(2) {
                    self.complete().await;
                }
            }
        }
    }

    /// Hears of everything, and has the copy of the store.
    async fn assert_whole(&mut self, site: &Site, random: &mut Generator) {
        for comes_back in [false, true] {
            if comes_back {
                self.leave();
            }
            if self.client.is_none() {
                self.come_back(site, random).await;
            }
            self.say("NOOP").await;
            self.complete().await;
            let inbox = site.mail.mailbox(user(), "INBOX").await;
            let flags = site.mail.flags(user(), inbox).await;
            let expected: Vec<_> = flags
                .into_iter()
                .map(|(uid, flags)| (uid, flags.into_iter().collect::<BTreeSet<_>>()))
                .collect();
            let copy: Vec<_> = self
                .known()
                .into_iter()
                .map(|uid| (uid, self.flags[&uid].clone()))
                .collect();
            assert_eq!(copy, expected, "{} back: {comes_back}", self.name);
        }
    }
}

/// What nobody who has INBOX open does.
async fn elsewhere(site: &Site, random: &mut Generator) {
    let (inbox, archive) = (
        site.mail.mailbox(user(), "INBOX").await,
        site.mail.mailbox(user(), "Archive").await,
    );
    let archived = site.mail.flags(user(), archive).await;
    match random.below(7) {
        0..=2 => {
            let count = 1 + random.below(3) as usize;
            let messages = vec![&[][..]; count];
            site.mail.append(user(), "INBOX", &messages).await;
        }
        _ if archived.is_empty() => {
            let inbox: Vec<_> = site.mail.flags(user(), inbox).await;
            if !inbox.is_empty() {
                let (uid, _) = random.of(&inbox);
                let from = site.mail.mailbox(user(), "INBOX").await;
                let copy = MailboxOp::copy_messages(from, archive, vec![*uid]);
                // Somebody may have expunged it.
                let _ = site.mail.try_to(user(), [copy]).await;
            }
        }
        3 => {
            let (uid, _) = random.of(&archived);
            let copy = MailboxOp::copy_messages(archive, inbox, vec![*uid]);
            let _ = site.mail.try_to(user(), [copy]).await;
        }
        // The message is in INBOX too, or was moved out of it.
        _ => {
            let (uid, _) = random.of(&archived);
            let action = *random.of(&[FlagAction::Add, FlagAction::Remove]);
            let change = (action, &["$answered"][..], false);
            site.mail.flag(user(), archive, &[*uid], change).await;
        }
    }
}

#[tokio::test]
async fn clients_that_trust_the_modseqs_end_with_the_state_of_the_store() {
    let seed = match std::env::var(SEED) {
        Ok(seed) => seed.parse().expect("a seed"),
        Err(_) => {
            use std::hash::BuildHasher;
            std::collections::hash_map::RandomState::new().hash_one(0)
        }
    };
    for case in 0..CASES {
        let seed = seed.wrapping_add(case);
        println!("{SEED}={seed}");
        let mut random = Generator(seed);
        let site = Arc::new(Site::open().await);
        site.mail.append(user(), "INBOX", &[&[][..]; 6]).await;
        let mut copies: Vec<_> = [Goes::Plainly, Goes::ByCondStore, Goes::ByQResync]
            .into_iter()
            .flat_map(|goes| [(goes, false), (goes, true)])
            .map(|(goes, is_eager)| Copy::new(format!("{goes:?} {is_eager}"), goes, is_eager))
            .collect();
        for step in 1..=STEPS {
            // All at once, each by its own choices.
            let mut seeds = [(); 6].map(|()| random.below(u64::MAX)).into_iter();
            let acting = copies.iter_mut().map(|copy| {
                let mut random = Generator(seeds.next().expect("one each"));
                let site = &site;
                async move { copy.act(site, &mut random).await }
            });
            let mut others = Generator(random.below(u64::MAX));
            let [first, second, third, fourth, fifth, sixth]: [_; 6] =
                acting.collect::<Vec<_>>().try_into().ok().expect("six");
            let others = elsewhere(&site, &mut others);
            tokio::join!(first, second, third, fourth, fifth, sixth, others);
            if random.one_in(10) {
                // What left goes unrecorded, told to the open sessions or not.
                let pruned = site.mail.store.prune_changes(user(), LATER_UNIX_MS);
                pruned.await.expect("pruned");
            }
            if step % 15 == 0 {
                for session in copies.iter_mut().flat_map(|copy| copy.left.drain(..)) {
                    session.await.expect("no panic");
                }
                for copy in &mut copies {
                    copy.assert_whole(&site, &mut random).await;
                }
            }
        }
    }
}
