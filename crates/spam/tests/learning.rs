//! What the filter learns of what Users do with their mail, on a real store.

#![forbid(unsafe_code)]

#[path = "support/learning.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use support::{CLIENT, DAY, Examples, Fault, Judged, PROVED, Rng, Site, account, id, one};
use tabellarius_spam::learning::{Counted, Forget, LearningError, SPAM_LEARNER, Votes};
use tabellarius_spam::statistics::{AccountStatistics, Label, Source};
use tabellarius_spam::{
    Account, AccountRound, AddSpamText, AuthorProof, Cause, Compute, Decision, Envelope, Filter,
    Layers, ListedBy, Mail, Refusals, RemoveSpamText, Score, ServerFindings, ServerLayer,
    ServerReport, ServerRound, SpamFamily, SpamOp, TextHash, Thresholds, listed_texts, prune_texts,
};
use tabellarius_store::{
    Batch, DatabaseName, FlagAction, FlagChange, Keyword, MailboxName, MailboxOp,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::{Alert, AlertKey, RecordingAlerts};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, MailboxId, MessageId};
use tabellarius_types::limits::{
    MAIL_OP_MESSAGES_MAX, SPAM_ALONE_EXAMPLES_MAX, SPAM_ALONE_EXAMPLES_PER_DAY,
    SPAM_FIRST_PASS_DAYS, SPAM_HELD_AFTER, SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_KEPT_AFTER_DAYS,
    SPAM_LEARNED_ANEW_PER_DAY_MAX, SPAM_LEARNER_BEHIND_ALERT, SPAM_LEARNER_PAGE_MESSAGES,
    SPAM_LEARNER_READ_TIME, SPAM_LEFT_AFTER_DAYS, SPAM_MOVED_EXAMPLES_PER_DAY,
    SPAM_READ_EXAMPLES_MAX, SPAM_SAME_AUTHOR_EXAMPLES_MAX, SPAM_SAME_DOMAIN_EXAMPLES_MAX,
    SPAM_SORTED_WITHIN, SPAM_TEXT_HASH_BYTES, SPAM_TEXT_RETENTION, SPAM_TEXT_VOTES_PER_ACCOUNT_MAX,
    SPAM_VOTERS_MIN_ORGANIZATION, SPAM_VOTES_PER_SENDER_MAX, SPAM_VOTES_RETENTION,
};

const USER: fn() -> AccountId = || account(1);

async fn label(site: &Site, message: MessageId) -> Option<String> {
    site.learn().await;
    site.check_counts(USER()).await;
    site.labels(USER()).await.remove(&id(message))
}

fn is(label: &str) -> Option<String> {
    Some(label.to_owned())
}

/// A text, far from the others.
fn text_of(number: usize) -> TextHash {
    let byte = [0x5a, 0xa5, 0x3c][number];
    TextHash::try_from(vec![byte; SPAM_TEXT_HASH_BYTES]).expect("a hash")
}

/// The texts the Users have on the list.
async fn of_the_users(site: &Site) -> BTreeSet<TextHash> {
    let listed = listed_texts(site.store()).await.expect("read");
    let of_the_users = listed.into_iter().filter(|text| text.by == ListedBy::Users);
    of_the_users.map(|text| text.hash).collect()
}

/// The rows of the matrix, whatever the client is called: its commands, one by one.
#[tokio::test]
async fn each_kind_of_client_says_what_the_table_says() {
    let site = Site::open("clients", 1).await;
    let user = USER();
    // Whether the turn of the account comes between two commands or after them all.
    for is_split in [false, true] {
        let turn = async || {
            if is_split {
                site.learn().await;
            }
        };

        // MOVE.
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.move_to(user, message, "inbox", "junk").await;
        assert_eq!(label(&site, message).await, is("spam"));
        site.move_to(user, message, "junk", "inbox").await;
        assert_eq!(label(&site, message).await, is("wanted"));

        // COPY, then the original goes in two steps.
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.copy_to(user, message, "inbox", "junk").await;
        turn().await;
        site.mark(user, message, "inbox", true).await;
        turn().await;
        site.expunge(user, message, "inbox").await;
        assert_eq!(label(&site, message).await, is("spam"));

        // The same out of Junk: the EXPUNGE of the copy there takes nothing back.
        site.copy_to(user, message, "junk", "Projects").await;
        turn().await;
        site.mark(user, message, "junk", true).await;
        turn().await;
        site.expunge(user, message, "junk").await;
        assert_eq!(label(&site, message).await, is("wanted"));

        // The original stays marked, and Junk is emptied: still spam.
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.copy_to(user, message, "inbox", "junk").await;
        site.mark(user, message, "inbox", true).await;
        turn().await;
        site.mark(user, message, "junk", true).await;
        site.expunge(user, message, "junk").await;
        assert_eq!(label(&site, message).await, is("spam"));
        // Until the User keeps the original after all, whatever became of the copy in Junk
        // and whatever takes the mark away.
        site.mark(user, message, "inbox", false).await;
        assert_eq!(label(&site, message).await, None);
        for by_copy in [false, true] {
            let message = one(&site, USER(), &Judged::inbox()).await;
            if by_copy {
                site.copy_to(user, message, "inbox", "archive").await;
                site.mark(user, message, "archive", true).await;
            }
            site.copy_to(user, message, "inbox", "junk").await;
            site.mark(user, message, "inbox", true).await;
            turn().await;
            site.move_to(user, message, "junk", "trash").await;
            assert_eq!(label(&site, message).await, is("spam"));
            match by_copy {
                true => site.move_to(user, message, "inbox", "archive").await,
                false => site.mark(user, message, "inbox", false).await,
            }
            assert_eq!(label(&site, message).await, None);
        }

        // The undo of Thunderbird.
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.copy_to(user, message, "inbox", "junk").await;
        site.mark(user, message, "inbox", true).await;
        turn().await;
        site.mark(user, message, "inbox", false).await;
        site.mark(user, message, "junk", true).await;
        assert_eq!(label(&site, message).await, None);

        // It is done again, and undone once more, whichever command comes first. Then the
        // same out of Junk.
        let ways = [("inbox", "junk", "spam"), ("junk", "Projects", "wanted")];
        for (from, to, said) in ways {
            for is_new_first in [false, true] {
                for judged in [Judged::inbox(), Judged::junk(7)] {
                    let message = one(&site, USER(), &judged).await;
                    let there = if judged.decision == Decision::Junk {
                        "junk"
                    } else {
                        "inbox"
                    };
                    if there != from {
                        site.move_to(user, message, there, from).await;
                    }
                    site.copy_to(user, message, from, to).await;
                    turn().await;
                    site.mark(user, message, from, true).await;
                    assert_eq!(label(&site, message).await, is(said));
                    // To take a word back says nothing of what was said before it. Done
                    // again, it says it to a filter that is against it.
                    let is_against = there == from;
                    let again = if is_against { is(said) } else { None };
                    let other = if said == "spam" { "wanted" } else { "spam" };
                    let last = if is_against { None } else { is(other) };
                    for (marked, end) in [(to, None), (from, again), (to, last)] {
                        let shown = if marked == to { from } else { to };
                        for of in match is_new_first {
                            true => [shown, marked],
                            false => [marked, shown],
                        } {
                            site.mark(user, message, of, of == marked).await;
                            turn().await;
                        }
                        let found = label(&site, message).await;
                        assert_eq!(found, end, "{from}, {marked} marked, {is_split}");
                    }
                }
            }
        }

        // Out of Trash again: what was spam is wanted, whoever had called it so.
        for (judged, expected) in [(Judged::inbox(), None), (Judged::junk(7), is("wanted"))] {
            let message = one(&site, USER(), &judged).await;
            let there = match expected {
                None => "inbox",
                Some(_) => "junk",
            };
            site.move_to(user, message, there, "trash").await;
            turn().await;
            site.move_to(user, message, "trash", "inbox").await;
            assert_eq!(label(&site, message).await, expected);
            site.move_to(user, message, "inbox", "junk").await;
            turn().await;
            site.move_to(user, message, "junk", "Trash/old").await;
            assert_eq!(label(&site, message).await, is("spam"));
            site.move_to(user, message, "Trash/old", "archive").await;
            assert_eq!(label(&site, message).await, is("wanted"));
            // A Mailbox for spam by its name is not one to keep mail in.
            site.move_to(user, message, "archive", "Spam").await;
            assert_eq!(label(&site, message).await, None);
            site.move_to(user, message, "Spam", "inbox").await;
            assert_eq!(label(&site, message).await, expected);
        }
        for (judged, expected) in [(Judged::inbox(), is("spam")), (Judged::junk(7), None)] {
            let message = one(&site, USER(), &judged).await;
            if judged.decision == Decision::Inbox {
                site.move_to(user, message, "inbox", "junk").await;
            }
            turn().await;
            site.move_to(user, message, "junk", "Spam").await;
            assert_eq!(label(&site, message).await, expected);
        }

        // In, out, in.
        let message = one(&site, USER(), &Judged::inbox()).await;
        for (from, to) in [("inbox", "junk"), ("junk", "inbox"), ("inbox", "junk")] {
            site.move_to(user, message, from, to).await;
            turn().await;
        }
        assert_eq!(label(&site, message).await, is("spam"));

        // From Junk to Trash or below it.
        for trash in ["trash", "Trash/old"] {
            let message = one(&site, USER(), &Judged::junk(7)).await;
            site.move_to(user, message, "junk", trash).await;
            assert_eq!(label(&site, message).await, None);
        }
        // Junk is emptied.
        let message = one(&site, USER(), &Judged::junk(7)).await;
        site.mark(user, message, "junk", true).await;
        site.expunge(user, message, "junk").await;
        assert_eq!(label(&site, message).await, None);
    }
}

/// What a Mailbox is called when the log is read is no matter, and one that is deleted
/// takes with it what kept the message.
#[tokio::test]
async fn a_move_says_what_it_said_when_it_was_made() {
    let site = Site::open("renamed", 1).await;
    let user = USER();
    let message = one(&site, USER(), &Judged::junk(7)).await;
    site.move_to(user, message, "junk", "Projects").await;
    let projects = site.mailbox(user, "Projects").await;
    let name = MailboxName::parse("Junk E-mail").expect("a name");
    site.act(user, MailboxOp::rename_mailbox(projects, name))
        .await;
    let other = one(&site, USER(), &Judged::junk(7)).await;
    let spam = site.mailbox(user, "Spam").await;
    let name = MailboxName::parse("Friends").expect("a name");
    site.move_to(user, other, "junk", "Spam").await;
    site.act(user, MailboxOp::rename_mailbox(spam, name)).await;
    assert_eq!(label(&site, message).await, is("wanted"));
    assert_eq!(label(&site, other).await, None);

    site.copy_to(user, message, "Junk E-mail", "junk").await;
    site.copy_to(user, message, "junk", "Friends").await;
    assert_eq!(label(&site, message).await, is("wanted"));
    for mailbox in [projects, spam] {
        site.act(user, MailboxOp::delete_mailbox(mailbox)).await;
    }
    assert_eq!(label(&site, message).await, None);
}

/// Given each origin but the User, then nothing is learned.
#[tokio::test]
async fn only_the_user_teaches() {
    let site = Site::open("origins", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    for origin in Origin::ALL {
        let message = one(&site, USER(), &Judged::inbox()).await;
        let uid = site.uid(user, inbox, message).await;
        site.act_as(
            user,
            origin,
            MailboxOp::move_messages(inbox, junk, vec![uid]),
        )
        .await;
        let expected = (origin == Origin::User).then(|| "spam".to_owned());
        assert_eq!(label(&site, message).await, expected, "{origin:?}");
        assert_eq!(site.votes().await.is_empty(), origin != Origin::User);
        let (learner, admin) = (site.learner(), Actor::new(Principal::System));
        let forgotten = learner.forget(user, Forget::Everything, &admin).await;
        assert_eq!(forgotten.expect("done"), u64::from(origin == Origin::User));
    }
}

/// Those who may give a command for the User.
const COMMANDS_BY: [Option<Principal>; 3] = [
    None,
    Some(Principal::System),
    Some(Principal::LocalPeer { uid: 0 }),
];

/// Given a move of the User, then it is a vote on the sender and on the text, whoever gives
/// the command for them, and so is what takes it back.
#[tokio::test]
async fn a_move_is_a_vote_whoever_gives_the_command() {
    for by in COMMANDS_BY {
        let site = Site::open("commands", 1).await;
        *site.commands_by.lock().expect("a principal") = by;
        let judged = Judged::inbox().text(text_of(0));
        let message = one(&site, USER(), &judged).await;
        site.move_to(USER(), message, "inbox", "junk").await;
        assert_eq!(label(&site, message).await, is("spam"), "{by:?}");
        let kinds = async || {
            let votes = site.votes().await.into_iter();
            votes.map(|vote| (vote.2, vote.3)).collect::<BTreeSet<_>>()
        };
        let of = |label: &str| {
            let kinds = ["address", "domain", "text"].into_iter();
            kinds
                .map(|kind| (kind.to_owned(), label.to_owned()))
                .collect()
        };
        assert_eq!(kinds().await, of("spam"), "{by:?}");
        site.move_to(USER(), message, "junk", "inbox").await;
        site.learn().await;
        assert_eq!(kinds().await, of("wanted"), "{by:?}");
        // A folder for spam of the client: it is no longer wanted.
        site.move_to(USER(), message, "inbox", "Spam").await;
        site.learn().await;
        assert!(site.votes().await.is_empty(), "{by:?}");
    }
}

#[tokio::test]
async fn a_keyword_is_counted_and_teaches_nothing() {
    let site = Site::open("keywords", 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.keywords(USER(), message, "inbox", &[Keyword::JUNK])
        .await;
    site.keywords(USER(), message, "inbox", &[Keyword::NOT_JUNK])
        .await;
    assert_eq!(label(&site, message).await, None);
    for label in Label::ALL {
        assert_eq!(site.count(Counted::Keyword(label)), 1);
    }
}

/// Where a message is to be seen: in Junk, and where mail is kept.
async fn seen(site: &Site, names: &BTreeMap<MailboxId, &str>, message: MessageId) -> (bool, bool) {
    let copy = site.store().judged_copy(USER(), message).await;
    let places = copy.expect("read").expect("there").places;
    let shown = places.iter().filter(|place| !place.is_deleted);
    let shown: Vec<_> = shown.map(|place| names[&place.mailbox]).collect();
    let is_kept = |name: &&str| !["junk", "trash", "Trash/old", "Spam"].contains(name);
    (shown.contains(&"junk"), shown.iter().any(is_kept))
}

/// A command a client gives.
#[derive(Clone, Copy, Debug)]
enum Command<'n> {
    Move(&'n str, &'n str),
    Copy(&'n str, &'n str),
    Mark(&'n str, bool),
    Expunge(&'n str),
}

impl Command<'_> {
    async fn run(self, site: &Site, message: MessageId) {
        let user = USER();
        match self {
            Self::Move(from, to) => site.move_to(user, message, from, to).await,
            Self::Copy(from, to) => site.copy_to(user, message, from, to).await,
            Self::Mark(of, deleted) => site.mark(user, message, of, deleted).await,
            Self::Expunge(from) => site.expunge(user, message, from).await,
        }
    }

    /// The label the message has after this whatever it had before, when the User said it
    /// by this, of a message that is `seen` so since.
    fn says(self, (in_junk, is_kept): (bool, bool)) -> Option<&'static str> {
        match self {
            Self::Move(from, "junk") | Self::Copy(from, "junk")
                if from != "junk" && (in_junk || !is_kept) =>
            {
                Some("spam")
            }
            Self::Move("junk", to) | Self::Copy("junk", to) if is_kept || !in_junk => {
                let is_for_mail = !["junk", "trash", "Trash/old", "Spam"].contains(&to);
                is_for_mail.then_some("wanted")
            }
            _ => None,
        }
    }

    /// Whether it may say what was not said before: it takes back that something went, or
    /// takes a message from where it was to go.
    fn may_undo(self) -> bool {
        match self {
            Self::Mark(_, deleted) => !deleted,
            Self::Move(from, _) | Self::Copy(from, _) => {
                ["trash", "Trash/old", "Spam"].contains(&from)
            }
            Self::Expunge(_) => false,
        }
    }
}

#[derive(Clone)]
struct Sent {
    id: MessageId,
    from: &'static str,
    is_proved: bool,
    has_text: bool,
}

/// Says which seed it was when a test fails.
struct Named(u64);

impl Drop for Named {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("seed {}", self.0);
        }
    }
}

/// Random commands of a client, on two servers. One learns after each of them, and what it
/// learned is held against where the message is to be seen and what the User just did.
/// The other learns anywhere between them, stopped or not, and starts again: in the end
/// both learned the same.
///
/// Each seed has a runtime of its own, some at a time. The kills tier runs as many as
/// `TABELLARIUS_LEARNER_SEEDS` says.
#[test]
fn what_is_learned_is_what_was_said_however_it_is_read() {
    const AT_ONCE: usize = 8;
    let seeds = std::env::var("TABELLARIUS_LEARNER_SEEDS");
    let seeds = seeds.map_or(40, |seeds| seeds.parse().expect("a number of seeds"));
    assert!(seeds > 0);
    let next = AtomicU64::new(1);
    let undone = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed > seeds {
                        break;
                    }
                    let runtime = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build();
                    let of_it = runtime.expect("a runtime").block_on(random_commands(seed));
                    undone.fetch_add(of_it, Ordering::Relaxed);
                }
            });
        }
    });
    assert!(undone.into_inner() > 0);
}

/// The commands of `seed`, and how many of them said by an undo what was not said before.
async fn random_commands(seed: u64) -> usize {
    const AUTHORS: [&str; 4] = [
        "alice@example.org",
        "bob@example.org",
        "carol@example.net",
        "dave@gmail.com",
    ];
    const PLACES: [&str; 7] = [
        "inbox",
        "junk",
        "trash",
        "archive",
        "Projects",
        "Trash/old",
        "Spam",
    ];
    let mut undone = 0;
    let _of = Named(seed);
    let mut rng = Rng(seed);
    let at_once = Site::open("model-at-once", 1).await;
    let mut site = Site::open("model", 1).await;
    let user = USER();
    let correspondents = [AUTHORS[0], AUTHORS[2]];
    let mut sent = Vec::new();
    for site in [&at_once, &site] {
        for author in correspondents {
            site.write_to(user, author).await;
        }
        for number in 0..12_usize {
            let from = AUTHORS[number % AUTHORS.len()];
            let is_proved = number % 5 != 0;
            let judged = match number % 3 {
                0 => Judged::junk(7),
                _ => Judged::inbox(),
            };
            let judged = judged.proof(match is_proved {
                true => PROVED,
                false => AuthorProof::NotAligned,
            });
            let has_text = number % 2 == 0;
            let judged = match has_text {
                true => judged.text(text_of(number % 4 / 2)),
                false => judged,
            };
            let words = format!("offer number{number} of the week");
            // One was not judged, as an import.
            let judged = (number != 7).then_some(&judged);
            let is_proved = is_proved && judged.is_some();
            let id = site.deliver(user, from, &words, judged).await;
            sent.push(Sent {
                id,
                from,
                is_proved,
                has_text,
            });
        }
    }
    // The same on both.
    let of_the_other = sent.split_off(sent.len() / 2);
    assert!(
        sent.iter()
            .zip(&of_the_other)
            .all(|(it, other)| it.id == other.id)
    );
    let mut names: BTreeMap<MailboxId, &str> = BTreeMap::new();
    for name in PLACES {
        names.insert(site.mailbox(user, name).await, name);
    }
    // When something was done with each message.
    let mut times: BTreeSet<(u64, i64)> = BTreeSet::new();
    let mut labels = BTreeMap::new();
    for _ in 0..120 {
        for site in [&at_once, &site] {
            site.clock.advance(1_000);
        }
        let message = &sent[usize::try_from(rng.below(sent.len() as u64)).expect("small")];
        let copy = site.store().judged_copy(user, message.id).await;
        let places = copy.expect("read").expect("there").places;
        let place = &places[usize::try_from(rng.below(places.len() as u64)).expect("small")];
        let from = names[&place.mailbox];
        let command = match rng.below(7) {
            0..=2 => {
                let to = rng.one_of(&PLACES);
                if to == from {
                    continue;
                }
                match rng.below(2) {
                    0 => Command::Move(from, to),
                    _ => Command::Copy(from, to),
                }
            }
            3 => Command::Mark(from, true),
            4 | 5 => Command::Mark(from, false),
            // One that is nowhere else would be gone.
            _ if place.is_deleted && places.len() > 1 => Command::Expunge(from),
            _ => continue,
        };
        let by = rng.one_of(&COMMANDS_BY);
        for site in [&at_once, &site] {
            *site.commands_by.lock().expect("a principal") = by;
        }
        command.run(&at_once, message.id).await;
        command.run(&site, message.id).await;
        times.insert((id(message.id), site.now()));

        at_once.learn().await;
        let before = std::mem::replace(&mut labels, at_once.labels(user).await);
        let number = id(message.id);
        let (was, now) = (before.get(&number), labels.get(&number));
        let shown = seen(&at_once, &names, message.id).await;
        let told = format!("{command:?} of {number}, {was:?} then {now:?}, {shown:?}");
        match shown {
            (true, false) => assert_ne!(now, Some(&"wanted".to_owned()), "{told}"),
            (false, true) => assert_ne!(now, Some(&"spam".to_owned()), "{told}"),
            _ => {}
        }
        match command.says(shown) {
            Some(said) => assert_eq!(now, Some(&said.to_owned()), "{told}"),
            None if command.may_undo() => undone += usize::from(now.is_some() && now != was),
            None => assert!(now.is_none() || now == was, "{told}"),
        }
        if let (Some(said), true) = (command.says(shown), message.is_proved)
            && correspondents.contains(&message.from)
        {
            let is_known = at_once.knows(user, message.from).await;
            assert_eq!(is_known, said == "wanted", "{told}");
        }
        // Nothing is said of the others.
        let others = |labels: &BTreeMap<u64, String>| {
            let mut labels = labels.clone();
            labels.remove(&number);
            labels
        };
        assert_eq!(others(&before), others(&labels), "{told}");

        match rng.below(8) {
            0 => {
                let learner = site.learner();
                learner.step(user, false).await.expect("learned");
            }
            1 | 2 => {
                // Stopped anywhere: what is with the writer commits all the same.
                let learner = site.learner();
                let within = Duration::from_micros(rng.below(6_000));
                let _ = tokio::time::timeout(within, learner.step(user, false)).await;
                drop(learner);
                site.start_again().await;
            }
            3 if rng.below(3) == 0 => site.start_again().await,
            _ => {}
        }
    }
    site.learn().await;
    assert_eq!(site.labels(user).await, labels);
    for (message, (_, source, at)) in site.examples(user).await {
        assert_eq!(source, "user");
        assert!(times.contains(&(message, at)));
    }
    let mut votes = BTreeSet::new();
    for (_, message, kind, label, at) in site.votes().await {
        assert!(times.contains(&(message, at)));
        votes.insert((message, kind, label));
    }
    let mut expected = BTreeSet::new();
    for message in &sent {
        let has_domain = !message.from.ends_with("@gmail.com");
        for (kind, is_there) in [
            ("address", message.is_proved),
            ("domain", message.is_proved && has_domain),
            ("text", message.has_text),
        ] {
            if is_there && let Some(label) = labels.get(&id(message.id)) {
                expected.insert((id(message.id), kind.to_owned(), label.clone()));
            }
        }
    }
    assert_eq!(votes, expected);
    let of_text = |text: usize| {
        let sent = sent.iter().enumerate();
        let near = sent.filter(move |(number, _)| number % 2 == 0 && number % 4 / 2 == text);
        near.filter_map(|(_, sent)| Some((sent.from, labels.get(&id(sent.id))?)))
    };
    // Two domains, and nobody wants it.
    let is_listed = |text: &usize| {
        let domains: BTreeSet<_> = of_text(*text)
            .map(|(from, _)| from.rsplit_once('@').expect("an address").1)
            .collect();
        domains.len() > 1 && of_text(*text).all(|(_, label)| label == "spam")
    };
    let texts: BTreeSet<_> = (0..2).filter(is_listed).map(text_of).collect();
    for site in [&at_once, &site] {
        assert_eq!(of_the_users(site).await, texts);
    }
    for author in AUTHORS {
        let is_known = at_once.knows(user, author).await;
        assert_eq!(site.knows(user, author).await, is_known, "{author}");
        assert!(!is_known || correspondents.contains(&author));
    }
    site.check_counts(user).await;
    assert!(!labels.is_empty());
    undone
}

/// Random moves of many messages, more than an account learns of in a day, beside mail that
/// is kept and spam that is left, through the days: each turn succeeds, and what is learned
/// and voted is what was said last, by a move or by none.
///
/// The kills tier has one for twenty of `TABELLARIUS_LEARNER_SEEDS`.
#[test]
fn moves_past_a_day_beside_what_nobody_moved_say_what_they_are() {
    const EACH: u64 = 20;
    let seeds = std::env::var("TABELLARIUS_LEARNER_SEEDS");
    let seeds: u64 = seeds.map_or(40, |seeds| seeds.parse().expect("a number of seeds"));
    let seen = std::sync::Mutex::new(Mixed::default());
    let next = AtomicU64::new(1);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed > seeds.div_ceil(EACH) {
                        break;
                    }
                    let runtime = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build();
                    let of_it = runtime.expect("a runtime").block_on(random_moves(seed));
                    let mut seen = seen.lock().expect("seen");
                    seen.over |= of_it.over;
                    seen.kept |= of_it.kept;
                    seen.obvious |= of_it.obvious;
                }
            });
        }
    });
    let seen = seen.into_inner().expect("seen");
    assert!(seen.over && seen.kept && seen.obvious, "{seen:?}");
}

/// What a run of [`random_moves`] came to.
#[derive(Debug, Default)]
struct Mixed {
    over: bool,
    kept: bool,
    obvious: bool,
}

async fn random_moves(seed: u64) -> Mixed {
    let _of = Named(seed);
    let mut rng = Rng(seed);
    let mut site = Site::open("model-many", 1).await;
    let user = USER();
    // One message in ten is never moved.
    let mut movable = BTreeSet::new();
    for number in 0..SPAM_MOVED_EXAMPLES_PER_DAY + 120 {
        let judged = match number % 3 {
            0 => Judged::junk(12),
            _ => Judged::inbox(),
        };
        let judged = judged.text(text_of(number % 2));
        let from = format!("a@host{number}.example");
        let message = site
            .deliver(user, &from, &format!("offer number{number}"), Some(&judged))
            .await;
        // Of those in the Inbox.
        if number % 6 == 1 {
            site.keywords(user, message, "inbox", &[Keyword::ANSWERED])
                .await;
        }
        if number % 10 != 0 {
            movable.insert(message);
        }
    }
    // What the last move of each message said.
    let mut said: BTreeMap<u64, &str> = BTreeMap::new();
    let mut seen = Mixed::default();
    // The User clears their Inbox on one of the first days.
    let clears = rng.below(3);
    for turn in 0..8 {
        let is_clearing = turn == clears;
        let moves = if is_clearing { 2 } else { rng.below(4) };
        for number in 0..moves {
            *site.commands_by.lock().expect("a principal") = rng.one_of(&COMMANDS_BY);
            let is_from_junk = match is_clearing {
                true => number == 0,
                false => rng.below(3) == 0,
            };
            let (from, to, says) = match is_from_junk {
                true => ("junk", "inbox", "wanted"),
                false => ("inbox", "junk", "spam"),
            };
            let (from, to) = (site.mailbox(user, from).await, site.mailbox(user, to).await);
            let (mut there, mut after) = (Vec::new(), 0);
            loop {
                let uids = after + 1..=u32::MAX;
                let page = site.store().memberships(user, from, uids).await;
                let page = page.expect("read");
                let Some(last) = page.last() else { break };
                after = last.uid;
                there.extend(page);
            }
            there.retain(|member| movable.contains(&member.message));
            if there.is_empty() {
                continue;
            }
            // All of them once in a while.
            let count = match rng.below(4) {
                _ if is_clearing => there.len(),
                0 => there.len(),
                _ => 1 + usize::try_from(rng.below(there.len() as u64)).expect("small"),
            };
            let moved = &there[there.len() - count..];
            said.extend(moved.iter().map(|member| (id(member.message), says)));
            let uids: Vec<_> = moved.iter().map(|member| member.uid).collect();
            for uids in uids.chunks(MAIL_OP_MESSAGES_MAX) {
                let op = MailboxOp::move_messages(from, to, uids.to_vec());
                site.act(user, op).await;
            }
            match rng.below(3) {
                _ if is_clearing => site.learn().await,
                0 => {
                    let learner = site.learner();
                    learner.step(user, false).await.expect("learned");
                }
                1 => {
                    let learner = site.learner();
                    let within = Duration::from_micros(rng.below(200_000));
                    let stopped = tokio::time::timeout(within, learner.step(user, false)).await;
                    if let Ok(learned) = stopped {
                        learned.expect("learned");
                    }
                    drop(learner);
                    site.start_again().await;
                }
                _ => {}
            }
        }
        site.learn_from(user, true).await.expect("learned");
        site.let_pass(1 + i64::try_from(rng.below(12)).expect("small"))
            .await;
        site.learn_from(user, true).await.expect("learned");

        let mut of_a_day: BTreeMap<(String, i64), usize> = BTreeMap::new();
        let examples = site.examples(user).await;
        for (message, (label, source, at)) in &examples {
            let told = format!("{message} is {label} by {source}");
            match said.get(message) {
                Some(said) if source == "user" => {
                    assert_eq!(label, said, "{told}");
                    *of_a_day
                        .entry((label.clone(), at.div_euclid(DAY)))
                        .or_default() += 1;
                }
                // Learned before it was moved, and past the day then.
                Some(said) => assert_eq!(label, said, "{told}"),
                None => {
                    let expected = if source == "obvious" {
                        "spam"
                    } else {
                        "wanted"
                    };
                    assert!(source != "user" && label == expected, "{told}");
                    seen.kept |= source == "kept";
                    seen.obvious |= source == "obvious";
                }
            }
        }
        let most = of_a_day.values().max().copied().unwrap_or(0);
        assert!(most <= SPAM_MOVED_EXAMPLES_PER_DAY, "{of_a_day:?}");
        for (message, kind, label, by_move) in votes_with_moves(&site).await {
            let told = format!("{kind} by {message}: {label}, by a move: {by_move}");
            match said.get(&message) {
                Some(said) => assert!(by_move && label == *said, "{told}"),
                None => assert!(!by_move && label == "wanted" && kind != "text", "{told}"),
            }
        }
        site.check_counts(user).await;
    }
    seen.over = site.count(Counted::OverTheBound) > 0;
    seen
}

/// The votes there are: message, kind, label and whether a move says it.
async fn votes_with_moves(site: &Site) -> Vec<(u64, String, String, bool)> {
    let read = site.store().read(DatabaseName::Global, |of| {
        let mut rows = of.prepare("SELECT message_id, kind, label, by_move FROM spam_votes")?;
        let rows = rows.query_map([], |row| {
            let message: i64 = row.get(0)?;
            Ok((
                message.cast_unsigned(),
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
            ))
        })?;
        rows.collect()
    });
    read.await.expect("read")
}

/// An undo of more than a day has room for takes back what was learned, and teaches
/// nothing of the rest: it is where the filter had put it.
#[tokio::test]
async fn an_undo_of_many_leaves_nothing() {
    for (judged, from, to) in [
        (Judged::inbox(), "inbox", "junk"),
        (Judged::junk(7), "junk", "inbox"),
    ] {
        let site = Site::open("mass-undo", 1).await;
        let user = USER();
        let (of, there) = (site.mailbox(user, from).await, site.mailbox(user, to).await);
        let count = SPAM_MOVED_EXAMPLES_PER_DAY + 40;
        for number in 0..count {
            let from = format!("a@host{number}.example");
            site.deliver(user, &from, "folder", Some(&judged)).await;
        }
        let uids: Vec<u32> = (1..=u32::try_from(count).expect("small")).collect();
        let mark = async |of, action| {
            for uids in uids.chunks(MAIL_OP_MESSAGES_MAX) {
                let deleted = FlagChange {
                    action,
                    keywords: BTreeSet::new(),
                    deleted: true,
                };
                let op = MailboxOp::change_flags(of, uids.to_vec(), deleted);
                site.act(user, op).await;
            }
        };
        site.act(user, MailboxOp::copy_messages(of, there, uids.clone()))
            .await;
        mark(of, FlagAction::Add).await;
        site.learn().await;
        let learned = site.examples(user).await;
        assert_eq!(learned.len(), SPAM_MOVED_EXAMPLES_PER_DAY);
        mark(of, FlagAction::Remove).await;
        mark(there, FlagAction::Add).await;
        site.learn().await;
        assert_eq!(site.examples(user).await, Examples::default(), "{from}");
        assert!(site.votes().await.is_empty());
        site.check_counts(user).await;
    }
}

/// Moves the messages `uids`, as many at a time as an op takes.
async fn move_all(
    site: &Site,
    from: MailboxId,
    to: MailboxId,
    uids: std::ops::RangeInclusive<u32>,
) {
    let uids: Vec<u32> = uids.collect();
    for uids in uids.chunks(MAIL_OP_MESSAGES_MAX) {
        let op = MailboxOp::move_messages(from, to, uids.to_vec());
        site.act(USER(), op).await;
    }
}

/// The latest of a day count, whether they are read in one turn or in several.
#[tokio::test]
async fn one_mistake_replaces_half_of_what_is_learned_at_most() {
    let site = Site::open("many", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    let more = 60;
    let mut sent = Vec::new();
    for number in 0..SPAM_MOVED_EXAMPLES_PER_DAY + more {
        let words = format!("folder number{number}");
        sent.push(site.deliver(user, "a@example.net", &words, None).await);
    }
    let old = u32::try_from(more).expect("small");
    move_all(&site, inbox, junk, 1..=old).await;
    site.learn().await;
    assert_eq!(site.examples(user).await.len(), more);
    site.clock.advance(60_000);
    let last = u32::try_from(sent.len()).expect("small");
    move_all(&site, inbox, junk, old + 1..=last).await;
    site.learn().await;
    let learned: Vec<u64> = site.examples(user).await.into_keys().collect();
    let expected: Vec<u64> = sent[more..].iter().map(|&message| id(message)).collect();
    assert_eq!(learned, expected);
    site.check_counts(user).await;

    // All at once back: as many are wanted, and none is spam any more.
    site.clock.advance(60_000);
    let last = 2 * last;
    move_all(&site, junk, inbox, 1..=last).await;
    site.learn().await;
    let labels = site.labels(user).await;
    assert_eq!(labels.len(), SPAM_MOVED_EXAMPLES_PER_DAY);
    assert!(labels.values().all(|label| label == "wanted"));
    assert_eq!(site.count(Counted::OverTheBound), more as u64);
    site.check_counts(user).await;

    // To say the same again the day after takes no room of that day: the others have it.
    site.elapse(DAY).await;
    move_all(&site, inbox, junk, 1..=last).await;
    move_all(&site, junk, inbox, 1..=last).await;
    site.learn().await;
    let labels = site.labels(user).await;
    assert_eq!(labels.len(), sent.len());
    assert!(labels.values().all(|label| label == "wanted"));
}

#[tokio::test]
async fn a_message_destroyed_before_its_turn_is_not_learned() {
    let site = Site::open("gone", 1).await;
    let user = USER();
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.move_to(user, message, "junk", "trash").await;
    site.mark(user, message, "trash", true).await;
    site.expunge(user, message, "trash").await;
    assert_eq!(label(&site, message).await, None);
    assert!(site.votes().await.is_empty());
    assert_eq!(site.count(Counted::GoneBefore), 1);

    // One that is spam, then wanted and gone, is no longer spam.
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    assert_eq!(label(&site, message).await, is("spam"));
    site.move_to(user, message, "junk", "inbox").await;
    site.move_to(user, message, "inbox", "trash").await;
    site.mark(user, message, "trash", true).await;
    site.expunge(user, message, "trash").await;
    assert_eq!(label(&site, message).await, None);
    assert!(site.votes().await.is_empty());
}

/// Given a stop between the commits to the two stores, then only the half that is
/// missing is done; and what is read again writes nothing twice.
#[tokio::test]
async fn only_the_half_that_is_missing_is_done_again() {
    const FORGOTTEN: &str = "DELETE FROM store_consumer_watermarks WHERE consumer = 'spam-learner'";
    let site = Site::open("halves", 1).await;
    let user = USER();
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    let learned = Counted::Learned(Label::Spam, Source::User);
    let (examples, votes) = (site.examples(user).await, site.votes().await);
    assert_eq!((site.count(learned), votes.len()), (1, 2));

    // As if the second commit had been lost.
    let lost = format!("DELETE FROM spam_votes; {FORGOTTEN}");
    let lost = site.store().tamper(DatabaseName::Global, &lost).await;
    lost.expect("run");
    site.learn().await;
    assert_eq!(
        (site.count(learned), site.votes().await),
        (1, votes.clone())
    );

    // A page read again, in both.
    for name in [DatabaseName::Global, DatabaseName::Account(user)] {
        let lost = site.store().tamper(name, FORGOTTEN).await;
        lost.expect("run");
    }
    site.learn().await;
    assert_eq!(site.count(learned), 1);
    assert_eq!(
        (site.examples(user).await, site.votes().await),
        (examples, votes)
    );
    site.check_counts(user).await;
}

/// Spam of `domain` with this text, which the User of `account` moves to Junk.
async fn junk_text(site: &Site, user: AccountId, domain: &str, text: usize) -> MessageId {
    // Nothing proves who wrote it: that is no matter for its text.
    let judged = Judged::inbox().proof(AuthorProof::NotAligned);
    let judged = judged.text(text_of(text));
    let from = format!("offers@{domain}");
    let message = site.deliver(user, &from, "an offer", Some(&judged)).await;
    site.move_to(user, message, "inbox", "junk").await;
    message
}

/// A text is on the list while enough accounts call it spam from several domains, and
/// leaves with what they take back, forget or keep.
#[tokio::test]
async fn a_text_is_listed_for_as_long_as_the_users_say() {
    let mut site = Site::open("texts", 3).await;
    let (user, other) = (USER(), account(2));
    let is_listed = async |site: &Site| {
        site.learn().await;
        of_the_users(site).await == BTreeSet::from([text_of(0)])
    };
    // The newsletter of one sender, from two of its names.
    junk_text(&site, user, "news.shop.example", 0).await;
    junk_text(&site, user, "shop.example", 0).await;
    assert!(!is_listed(&site).await);
    let second = junk_text(&site, user, "offers.example", 0).await;
    assert!(is_listed(&site).await);
    let votes = site.votes().await;
    assert!(
        votes.iter().all(|vote| vote.2 == "text"),
        "no vote on a sender"
    );

    // On an Organization one account has nothing listed.
    site.voters
        .store(SPAM_VOTERS_MIN_ORGANIZATION, Ordering::Relaxed);
    let of_the_other = junk_text(&site, other, "third.example", 1).await;
    assert!(of_the_users(&site).await.contains(&text_of(0)));
    assert!(!is_listed(&site).await && of_the_users(&site).await.is_empty());
    let of_the_other_too = junk_text(&site, other, "third.example", 0).await;
    assert!(is_listed(&site).await);

    // One who wants it ends it, and a start again changes nothing.
    site.move_to(other, of_the_other_too, "junk", "inbox").await;
    assert!(!is_listed(&site).await);
    site.move_to(other, of_the_other_too, "inbox", "junk").await;
    site.start_again().await;
    assert!(is_listed(&site).await);
    site.voters.store(1, Ordering::Relaxed);
    site.move_to(other, of_the_other, "junk", "inbox").await;
    assert!(is_listed(&site).await);

    // What an account forgets supports nothing: two messages of one sender are left.
    let admin = Actor::new(Principal::LocalPeer { uid: 0 });
    site.move_to(user, second, "junk", "trash").await;
    assert!(is_listed(&site).await, "to delete it says nothing");
    let learner = site.learner();
    learner
        .forget(user, Forget::Everything, &admin)
        .await
        .expect("done");
    assert!(of_the_users(&site).await.is_empty());
}

/// The Operator has the last word on the list, and the Users never touch what they put
/// there.
#[tokio::test]
async fn the_users_leave_the_texts_of_the_operator_as_they_are() {
    let site = Site::open("texts-operator", 1).await;
    let user = USER();
    let change = async |op: SpamOp| {
        let actor = Actor::new(Principal::LocalPeer { uid: 0 });
        let mut batch = Batch::new(actor, Origin::Administrator, site.now());
        batch.push::<SpamFamily>(op);
        let changed = site.store().submit(DatabaseName::Global, batch).await;
        changed.expect("changed");
    };
    let listed = async || {
        let texts = listed_texts(site.store()).await.expect("read").into_iter();
        texts
            .map(|text| (text.hash, text.by))
            .collect::<BTreeMap<_, _>>()
    };
    let (theirs, own) = (text_of(0), text_of(1));
    change(SpamOp::AddSpamText(AddSpamText::new(own, site.now()))).await;
    let mut messages = Vec::new();
    for text in [0, 1] {
        for domain in ["a.example", "b.example"] {
            messages.push(junk_text(&site, user, domain, text).await);
        }
    }
    site.learn().await;
    let expected = BTreeMap::from([(theirs, ListedBy::Users), (own, ListedBy::Operator)]);
    assert_eq!(listed().await, expected);
    // Moved back, that of the Operator stays.
    for message in &messages {
        site.move_to(user, *message, "junk", "inbox").await;
    }
    site.learn().await;
    assert_eq!(listed().await, BTreeMap::from([(own, ListedBy::Operator)]));

    // What the Operator takes off does not come back with the next move.
    for message in &messages {
        site.move_to(user, *message, "inbox", "junk").await;
    }
    site.learn().await;
    assert_eq!(listed().await, expected);
    change(SpamOp::RemoveSpamText(RemoveSpamText { hash: theirs })).await;
    junk_text(&site, user, "c.example", 0).await;
    site.learn().await;
    assert_eq!(listed().await, BTreeMap::from([(own, ListedBy::Operator)]));
    // Nor does one near it, and the Operator may list it still.
    let mut near = vec![0x5a; SPAM_TEXT_HASH_BYTES];
    near[SPAM_TEXT_HASH_BYTES - 1] ^= 1;
    let near = TextHash::try_from(near).expect("a hash");
    let judged = Judged::inbox().text(near);
    let message = site
        .deliver(user, "a@d.example", "an offer", Some(&judged))
        .await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    assert!(!listed().await.contains_key(&near));
    change(SpamOp::AddSpamText(AddSpamText::new(theirs, site.now()))).await;
    assert_eq!(listed().await[&theirs], ListedBy::Operator);
}

/// Given texts near each other on the list, when the Operator takes one off, then the
/// others are off at once, and one that is far stays.
#[tokio::test]
async fn the_texts_near_one_that_is_taken_off_go_with_it() {
    let site = Site::open("texts-near", 1).await;
    let near = |bit: u8| {
        let mut hash = vec![0x5a; SPAM_TEXT_HASH_BYTES];
        hash[SPAM_TEXT_HASH_BYTES - 1] ^= bit;
        TextHash::try_from(hash).expect("a hash")
    };
    for text in [near(0), near(1), near(2), text_of(1)] {
        for domain in ["a.example", "b.example"] {
            let judged = Judged::inbox().text(text);
            let from = format!("offers@{domain}");
            let message = site.deliver(USER(), &from, "an offer", Some(&judged)).await;
            site.move_to(USER(), message, "inbox", "junk").await;
        }
    }
    site.learn().await;
    assert_eq!(of_the_users(&site).await.len(), 4);
    let mut batch = Batch::new(
        Actor::new(Principal::LocalPeer { uid: 0 }),
        Origin::Administrator,
        site.now(),
    );
    batch.push::<SpamFamily>(SpamOp::RemoveSpamText(RemoveSpamText { hash: near(1) }));
    let removed = site.store().submit(DatabaseName::Global, batch).await;
    removed.expect("removed");
    assert_eq!(of_the_users(&site).await, BTreeSet::from([text_of(1)]));
    let judged = Judged::inbox().text(near(2));
    let again = site
        .deliver(USER(), "c@c.example", "an offer", Some(&judged))
        .await;
    site.move_to(USER(), again, "inbox", "junk").await;
    site.learn().await;
    assert_eq!(of_the_users(&site).await, BTreeSet::from([text_of(1)]));
}

/// Given somebody who answered a letter, when its sender has the same text junked from two
/// domains, then the text is listed as if nobody had it: the sender learns nothing.
#[tokio::test]
async fn mail_that_was_only_kept_says_nothing_of_its_text() {
    let site = Site::open("texts-kept", 2).await;
    let (prober, reader) = (USER(), account(2));
    let judged = Judged::inbox().text(text_of(0));
    let letter = site
        .deliver(reader, "prober@example.org", "a letter", Some(&judged))
        .await;
    site.keywords(reader, letter, "inbox", &[Keyword::ANSWERED])
        .await;
    site.let_pass(SPAM_KEPT_AFTER_DAYS + 2).await;
    site.learn_from(reader, true).await.expect("learned");
    assert_eq!(site.labels(reader).await[&id(letter)], "wanted");
    let votes = site.votes().await;
    assert!(votes.iter().any(|vote| vote.0 == 2), "{votes:?}");
    assert!(votes.iter().all(|vote| vote.2 != "text"), "{votes:?}");
    for domain in ["a.example", "b.example"] {
        junk_text(&site, prober, domain, 0).await;
    }
    site.learn().await;
    assert_eq!(of_the_users(&site).await, BTreeSet::from([text_of(0)]));
    // What they say by a move counts.
    site.move_to(reader, letter, "inbox", "junk").await;
    site.move_to(reader, letter, "junk", "inbox").await;
    site.learn().await;
    assert!(of_the_users(&site).await.is_empty());
}

/// A text leaves the list when nobody called it spam for a while, though the votes on
/// it are still there, and is not put back.
#[tokio::test]
async fn an_old_text_leaves_the_list() {
    let site = Site::open("texts-old", 1).await;
    for domain in ["a.example", "b.example"] {
        junk_text(&site, USER(), domain, 0).await;
    }
    site.learn().await;
    assert_eq!(of_the_users(&site).await.len(), 1);
    let retention = i64::try_from(SPAM_TEXT_RETENTION.as_millis()).expect("small");
    site.elapse(retention + 1).await;
    prune_texts(site.store(), site.now()).await.expect("pruned");
    assert!(of_the_users(&site).await.is_empty());
    site.learn().await;
    assert!(of_the_users(&site).await.is_empty());
    assert_eq!(site.votes().await.len(), 2);
    // The next one brings it back.
    junk_text(&site, USER(), "a.example", 0).await;
    site.learn().await;
    assert_eq!(of_the_users(&site).await.len(), 1);
}

/// A forged message says nothing of the one it names.
#[tokio::test]
async fn who_is_not_proved_loses_nothing() {
    let site = Site::open("forged", 1).await;
    let (user, bank) = (USER(), "bank@example.org");
    site.write_to(user, bank).await;
    for proof in [AuthorProof::NotAligned, AuthorProof::Undetermined] {
        let judged = Judged::inbox().proof(proof);
        let message = site
            .deliver(user, bank, "your account", Some(&judged))
            .await;
        site.move_to(user, message, "inbox", "junk").await;
        assert_eq!(label(&site, message).await, is("spam"));
    }
    assert!(site.knows(user, bank).await && site.votes().await.is_empty());

    let message = site
        .deliver(user, bank, "your account", Some(&Judged::inbox()))
        .await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    assert!(!site.knows(user, bank).await);
    assert_eq!(site.votes().await.len(), 2);
    site.move_to(user, message, "junk", "inbox").await;
    site.learn().await;
    assert!(site.knows(user, bank).await);
}

/// No table of the server names a client or a sender, and its log does not either.
#[tokio::test]
async fn global_db_names_nobody() {
    let site = Site::open("private", 1).await;
    let user = USER();
    let message = site
        .deliver(
            user,
            "sender@example.net",
            "hidden words",
            Some(&Judged::inbox()),
        )
        .await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    let read = site.store().read(DatabaseName::Global, |of| {
        let mut rows =
            of.prepare("SELECT principal, reason, client, payload FROM oplog WHERE family = ?1")?;
        let rows = rows.query_map([FamilyId::SPAM.code()], |row| {
            let texts: [Option<String>; 2] = [row.get(1)?, row.get(2)?];
            Ok((texts, row.get::<_, Vec<u8>>(3)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
    });
    let rows = read.await.expect("read");
    assert!(!rows.is_empty());
    for (texts, payload) in rows {
        assert_eq!(texts, [None, None]);
        for text in ["sender", "example", "hidden", "secret"] {
            let holds = payload.windows(text.len()).any(|it| it == text.as_bytes());
            assert!(!holds, "{text}");
        }
    }
    // The log of the account says which client taught it.
    let read = site.store().read(DatabaseName::Account(user), |of| {
        let of_the_learner = "SELECT client FROM oplog WHERE origin = ?1 AND client IS NOT NULL";
        of.query_row(of_the_learner, [Origin::System.code()], |row| {
            row.get::<_, String>(0)
        })
    });
    assert_eq!(read.await.expect("read"), CLIENT);
    let shown = format!("{:?}", site.learner());
    assert!(!shown.contains("example"));
}

/// Has the clock go on by so many days, and the daily pass after each.
async fn pass_days(site: &Site, days: i64) {
    for _ in 0..days {
        site.let_pass(1).await;
        site.learn_from(USER(), true).await.expect("passed");
    }
}

fn source_of(examples: &Examples, message: MessageId) -> Option<(&str, &str)> {
    let row = examples.get(&id(message))?;
    Some((&row.0, &row.1))
}

#[tokio::test]
async fn mail_the_user_kept_is_wanted_after_a_while() {
    let site = Site::open("kept", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let send = async |from: &str, judged: &Judged| {
        site.deliver(user, from, "about the project", Some(judged))
            .await
    };
    let answered = send("a@example.org", &Judged::inbox()).await;
    site.keywords(user, answered, "inbox", &[Keyword::ANSWERED])
        .await;
    let flagged = send("b@example.org", &Judged::inbox()).await;
    site.keywords(user, flagged, "inbox", &[Keyword::FLAGGED])
        .await;
    let filed = send("c@example.org", &Judged::inbox()).await;
    site.keywords(user, filed, "inbox", &[Keyword::SEEN]).await;
    site.move_to(user, filed, "inbox", "Projects").await;
    let read = send("d@example.org", &Judged::inbox()).await;
    site.keywords(user, read, "inbox", &[Keyword::SEEN]).await;

    // None of these.
    let unread = send("e@example.org", &Judged::inbox()).await;
    let in_spam = send("f@example.org", &Judged::inbox()).await;
    site.keywords(user, in_spam, "inbox", &[Keyword::SEEN])
        .await;
    site.move_to(user, in_spam, "inbox", "Spam").await;
    let from_junk = send("g@example.org", &Judged::junk(7)).await;
    site.keywords(user, from_junk, "junk", &[Keyword::ANSWERED])
        .await;
    let doubtful = Judged {
        points: 3,
        ..Judged::inbox()
    };
    let doubtful = send("h@example.org", &doubtful).await;
    site.keywords(user, doubtful, "inbox", &[Keyword::SEEN])
        .await;
    let not_judged = site.deliver(user, "i@example.org", "imported", None).await;
    site.keywords(user, not_judged, "inbox", &[Keyword::ANSWERED])
        .await;
    let sorted = send("j@example.org", &Judged::inbox()).await;
    site.move_to(user, sorted, "inbox", "junk").await;

    pass_days(&site, SPAM_KEPT_AFTER_DAYS).await;
    assert_eq!(site.labels(user).await.len(), 1, "too early");
    pass_days(&site, 1).await;
    let examples = site.examples(user).await;
    for message in [answered, flagged, filed] {
        assert_eq!(source_of(&examples, message), Some(("wanted", "kept")));
    }
    assert_eq!(examples.len(), 4);
    pass_days(&site, SPAM_LEFT_AFTER_DAYS - SPAM_KEPT_AFTER_DAYS).await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, read), Some(("wanted", "read")));
    assert_eq!(examples.len(), 5);
    for message in [unread, in_spam, from_junk, doubtful, not_judged] {
        assert_eq!(source_of(&examples, message), None);
    }
    // Kept mail is a vote for its sender.
    let votes = site.votes().await;
    let of = |message| votes.iter().filter(move |vote| vote.1 == id(message));
    assert!(of(read).all(|vote| vote.3 == "wanted") && of(read).count() == 2);
    site.check_counts(user).await;

    // The User has the last word at any time.
    site.move_to(user, answered, "inbox", "junk").await;
    site.learn().await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, answered), Some(("spam", "user")));
    let votes = site.votes().await;
    let mut of = votes.iter().filter(|vote| vote.1 == id(answered));
    assert!(of.all(|vote| vote.3 == "spam"));
}

/// Whoever never sorts, or no longer does, says nothing by reading.
#[tokio::test]
async fn reading_counts_for_who_sorts_their_mail() {
    let within = i64::try_from(SPAM_SORTED_WITHIN.as_millis() / 86_400_000).expect("small");
    for (sorted_days_ago, is_learned) in [(None, false), (Some(10), true), (Some(within), false)] {
        let site = Site::open("sorts", 1).await;
        let user = USER();
        if let Some(days) = sorted_days_ago {
            let message = one(&site, USER(), &Judged::inbox()).await;
            site.move_to(user, message, "inbox", "junk").await;
            site.learn().await;
            site.let_pass(days).await;
        }
        let read = one(&site, USER(), &Judged::inbox()).await;
        site.keywords(user, read, "inbox", &[Keyword::SEEN]).await;
        site.let_pass(SPAM_LEFT_AFTER_DAYS + 1).await;
        site.learn_from(user, true).await.expect("passed");
        let examples = site.examples(user).await;
        assert_eq!(
            source_of(&examples, read).is_some(),
            is_learned,
            "{sorted_days_ago:?}"
        );
    }
}

/// An author who writes often, or who floods an account, is not all that it learns.
#[tokio::test]
async fn a_day_and_an_author_teach_so_much_at_most() {
    let site = Site::open("bounds", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let mut from_one = Vec::new();
    for number in 0..SPAM_SAME_AUTHOR_EXAMPLES_MAX + 5 {
        let words = format!("newsletter number{number}");
        let message = site
            .deliver(user, "news@example.org", &words, Some(&Judged::inbox()))
            .await;
        site.keywords(user, message, "inbox", &[Keyword::ANSWERED])
            .await;
        from_one.push(message);
        site.clock.advance(1);
    }
    for number in 0..SPAM_ALONE_EXAMPLES_PER_DAY {
        let from = format!("friend@host{number}.example");
        let message = site
            .deliver(user, &from, "about lunch", Some(&Judged::inbox()))
            .await;
        site.keywords(user, message, "inbox", &[Keyword::FLAGGED])
            .await;
    }
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let examples = site.examples(user).await;
    assert_eq!(examples.len(), SPAM_ALONE_EXAMPLES_PER_DAY);
    let of_one = from_one
        .iter()
        .filter(|it| examples.contains_key(&id(**it)));
    let latest = from_one
        .iter()
        .rev()
        .take(SPAM_SAME_AUTHOR_EXAMPLES_MAX as usize);
    assert!(latest.clone().all(|it| examples.contains_key(&id(*it))));
    assert_eq!(of_one.count(), SPAM_SAME_AUTHOR_EXAMPLES_MAX as usize);
    site.check_counts(user).await;
}

#[tokio::test]
async fn obvious_spam_left_in_junk_is_learned_and_says_nothing_to_others() {
    let site = Site::open("obvious", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let send = async |from: &str, judged: &Judged| {
        site.deliver(user, from, "win a prize", Some(judged)).await
    };
    let sure = Judged::junk(12).text(text_of(0));
    let left = send("a@example.org", &sure).await;
    let forged = send(
        "b@example.org",
        &sure.clone().proof(AuthorProof::NotAligned),
    )
    .await;

    let less = send("c@example.org", &Judged::junk(9)).await;
    let flagged = send("d@example.org", &sure).await;
    site.keywords(user, flagged, "junk", &[Keyword::FLAGGED])
        .await;
    let copied = send("e@example.org", &sure).await;
    site.copy_to(user, copied, "junk", "trash").await;
    // The account knows this one since, and wants mail of the domain of that one.
    let known = send("f@example.com", &sure).await;
    site.write_to(user, "f@example.com").await;
    let wanted = send("g@example.net", &sure).await;
    let other = send("h@example.net", &Judged::junk(7)).await;
    site.move_to(user, other, "junk", "inbox").await;

    pass_days(&site, SPAM_LEFT_AFTER_DAYS).await;
    assert_eq!(site.labels(user).await.len(), 1);
    pass_days(&site, 1).await;
    let examples = site.examples(user).await;
    for message in [left, forged] {
        assert_eq!(source_of(&examples, message), Some(("spam", "obvious")));
    }
    for message in [less, flagged, copied, known, wanted] {
        assert_eq!(source_of(&examples, message), None);
    }
    site.learn().await;
    let votes = site.votes().await;
    assert!(votes.iter().all(|vote| vote.1 == id(other)));
    assert!(of_the_users(&site).await.is_empty());
    assert_eq!(
        site.count(Counted::Learned(Label::Spam, Source::Obvious)),
        2
    );

    // The User finds it later.
    site.move_to(user, left, "junk", "inbox").await;
    site.learn().await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, left), Some(("wanted", "user")));
    site.check_counts(user).await;
}

/// The days a stop lost are looked at, and the first pass goes so far back.
#[tokio::test]
async fn no_day_is_lost_and_none_is_looked_at_twice() {
    let mut site = Site::open("days", 1).await;
    let user = USER();
    let before = one(&site, USER(), &Judged::junk(12)).await;
    site.let_pass(2).await;
    let first = one(&site, USER(), &Judged::junk(12)).await;
    // The day of `before` is past what the first pass looks at.
    site.let_pass(SPAM_LEFT_AFTER_DAYS + SPAM_FIRST_PASS_DAYS)
        .await;
    let later = site
        .deliver(
            user,
            "b@example.org",
            "another prize",
            Some(&Judged::junk(12)),
        )
        .await;
    let received = site.now();
    site.learn_from(user, true).await.expect("passed");
    let examples = site.examples(user).await;
    assert_eq!(examples.keys().copied().collect::<Vec<_>>(), [id(first)]);
    assert!(!examples.contains_key(&id(before)));

    site.start_again().await;
    site.let_pass(SPAM_LEFT_AFTER_DAYS + 5).await;
    site.learn_from(user, true).await.expect("passed");
    let examples = site.examples(user).await;
    assert!(examples.contains_key(&id(later)));
    // As old as the message, whenever it was looked at.
    assert_eq!(examples[&id(later)].2, received);
}

#[tokio::test]
async fn an_account_forgets_for_good() {
    let site = Site::open("forgets", 2).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let obvious = one(&site, USER(), &Judged::junk(12)).await;
    let kept = one(&site, USER(), &Judged::inbox()).await;
    site.let_pass(SPAM_LEFT_AFTER_DAYS + 1).await;
    let moved = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, moved, "inbox", "junk").await;
    site.learn_from(user, true).await.expect("passed");
    let others = site
        .deliver(
            account(2),
            "sender@example.net",
            "watches",
            Some(&Judged::inbox()),
        )
        .await;
    site.move_to(account(2), others, "inbox", "junk").await;
    site.learn().await;
    let labels = site.labels(user).await;
    assert!(labels.contains_key(&id(obvious)) && labels.contains_key(&id(moved)));

    let admin = Actor::new(Principal::LocalPeer { uid: 0 });
    let learner = site.learner();
    let forgotten = learner.forget(user, Forget::Obvious, &admin).await;
    assert_eq!(forgotten.expect("done"), 1);
    assert_eq!(
        site.labels(user).await,
        BTreeMap::from([(id(moved), "spam".to_owned())])
    );

    // Said, and not learned yet.
    let unread = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, unread, "inbox", "junk").await;
    site.keywords(user, kept, "inbox", &[Keyword::ANSWERED])
        .await;
    let forgotten = learner.forget(user, Forget::Everything, &admin).await;
    assert_eq!(forgotten.expect("done"), 1);
    site.let_pass(SPAM_LEFT_AFTER_DAYS + 1).await;
    site.learn_from(user, true).await.expect("passed");
    assert!(site.labels(user).await.is_empty());
    let votes = site.votes().await;
    assert!(!votes.is_empty() && votes.iter().all(|vote| vote.0 == 2));

    // What is said from now on counts, of old mail too.
    site.move_to(user, unread, "junk", "inbox").await;
    assert_eq!(label(&site, unread).await, is("wanted"));
}

const NEWS: &str = "news@shop.example";

/// Says what authentication does of a proved author.
struct Proves;

impl ServerLayer for Proves {
    const NAME: &'static str = "authentication";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        Ok(ServerReport::new().author_proof(PROVED))
    }
}

/// The points of a message of [`NEWS`] with these words for `who`, by what they learned
/// and what is said of its author.
async fn points(site: &Site, who: AccountId, words: &str) -> Score {
    let store = site.store();
    let layers = Layers::none()
        .then_server(ServerRound::new().with(Proves))
        .then_account(AccountRound::new().with(AccountStatistics::new(store, || false)))
        .then_account(AccountRound::new().with(Votes::new(store, || 1)));
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let filter = filter.borrowing_from(Arc::new(site.memory.clone()));
    let text = format!("From: <{NEWS}>\r\nSubject: {words}\r\n\r\n{words}\r\n").into_bytes();
    let message = Arc::new(tabellarius_mime::read(&text));
    let mail = Arc::new(Mail::new(text, message, Arc::new(Envelope::default())));
    let pool = store.blocking();
    let judged = filter
        .judge_message(&pool, &mail, &[], Refusals::Made)
        .await;
    let who = Account { id: who, tag: None };
    let judged = filter
        .judge_account(&pool, &mail, &judged.findings, &who)
        .await;
    assert_eq!(judged.failures, []);
    judged.record.score
}

/// Four issues are read and left in the Inbox, then two are moved to Junk. Those that
/// were kept are looked at later, and take nothing back: not from the User, and not from
/// what the others are told.
#[tokio::test]
async fn what_was_kept_before_a_move_never_outranks_it() {
    let site = Site::open("outranked", 2).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let issue = async |number: usize| {
        let words = format!("weekly issue number{number}");
        site.deliver(user, NEWS, &words, Some(&Judged::inbox()))
            .await
    };
    let mut kept = Vec::new();
    for number in 0..4 {
        let message = issue(number).await;
        site.keywords(user, message, "inbox", &[Keyword::SEEN])
            .await;
        kept.push(message);
        pass_days(&site, 7).await;
    }
    for number in 4..6 {
        let message = issue(number).await;
        site.move_to(user, message, "inbox", "junk").await;
    }
    site.learn().await;
    let junk = Score::points(6);
    for day in 0..45 {
        assert!(
            points(&site, user, "weekly issue number9").await >= junk,
            "{day}"
        );
        let of_the_other = points(&site, account(2), "weekly issue number9").await;
        assert!(of_the_other > Score::ZERO, "{day}");
        pass_days(&site, 1).await;
    }
    let examples = site.examples(user).await;
    assert!(
        kept.iter()
            .all(|message| !examples.contains_key(&id(*message)))
    );

    // What comes after the move and is kept is learned, and takes back no move.
    let later = issue(6).await;
    site.keywords(user, later, "inbox", &[Keyword::ANSWERED])
        .await;
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, later), Some(("wanted", "kept")));
    assert!(points(&site, user, "weekly issue number9").await >= junk);
    // The User does.
    let last = issue(7).await;
    site.move_to(user, last, "inbox", "junk").await;
    site.move_to(user, last, "junk", "inbox").await;
    site.learn().await;
    assert!(points(&site, user, "weekly issue number9").await < junk);
}

/// Two moves are enough for an account that learned much, whose words say all they can
/// in favour of the author.
#[tokio::test]
async fn two_moves_are_enough_whatever_the_words_say() {
    let site = Site::open("two", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    for number in 0..110 {
        let words = format!("watches casino lottery prize{number} winner click");
        let from = format!("p{number}@h{number}.example");
        let message = site
            .deliver(user, &from, &words, Some(&Judged::inbox()))
            .await;
        site.move_to(user, message, "inbox", "junk").await;
        let words = format!("project meeting report{number} agenda team notes");
        let from = format!("q{number}@w{number}.example");
        let message = site
            .deliver(user, &from, &words, Some(&Judged::junk(7)))
            .await;
        site.move_to(user, message, "junk", "inbox").await;
    }
    let words = |number: usize| format!("weekly garden issue number{number} seeds plants tools");
    let issue = async |number: usize| {
        site.deliver(user, NEWS, &words(number), Some(&Judged::inbox()))
            .await
    };
    for number in 0..10 {
        let message = issue(number).await;
        site.keywords(user, message, "inbox", &[Keyword::ANSWERED])
            .await;
    }
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let before = points(&site, user, &words(30)).await;
    assert!(before < Score::ZERO, "{before}");
    // One may be a mistake, and takes nothing from the words.
    let one = Score::points(3) + before;
    let two = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
    for (moves, expected) in [(1, one), (2, two), (3, two)] {
        let message = issue(20 + moves).await;
        site.move_to(user, message, "inbox", "junk").await;
        site.learn().await;
        let points = points(&site, user, &words(30)).await;
        assert!(points >= expected, "{points} after {moves}");
        assert!(moves > 1 || points < two, "{points} after one");
    }
}

/// A clock that was years ahead for a while costs no day, and dates nothing after it.
#[tokio::test]
async fn a_clock_that_was_ahead_stops_nothing() {
    let site = Site::open("ahead", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    let right = site.now();
    site.clock.set(right + 3_650 * DAY);
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn_from(user, true).await.expect("passed");
    site.clock.set(right);
    let dated = right..=right + DAY;
    assert!(
        site.examples(user)
            .await
            .values()
            .all(|row| dated.contains(&row.2))
    );
    let votes = site.votes().await;
    assert!(votes.len() == 2 && votes.iter().all(|vote| dated.contains(&vote.4)));

    let kept = site
        .deliver(user, "b@example.org", "dinner", Some(&Judged::inbox()))
        .await;
    site.keywords(user, kept, "inbox", &[Keyword::ANSWERED])
        .await;
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, kept), Some(("wanted", "kept")));

    // Nor when a day it was wrong on is written down.
    let ahead = right.div_euclid(DAY) + 3_650;
    let wrong = format!("UPDATE spam_learning SET day = {ahead}");
    let wrong = site
        .store()
        .tamper(DatabaseName::Account(user), &wrong)
        .await;
    wrong.expect("run");
    let kept = site
        .deliver(user, "a@example.org", "lunch", Some(&Judged::inbox()))
        .await;
    site.keywords(user, kept, "inbox", &[Keyword::ANSWERED])
        .await;
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let examples = site.examples(user).await;
    assert_eq!(source_of(&examples, kept), Some(("wanted", "kept")));
}

/// A clock that is behind loses nothing the User says, and what they said last counts
/// when they said it. When it is right again, no turn goes through the years between.
#[tokio::test]
async fn a_clock_that_is_behind_loses_no_move() {
    for years in [0, 1, 56] {
        let site = Site::open("clock-behind", 2).await;
        let user = USER();
        site.learn_from(user, true).await.expect("passed");
        let of_the_other = site
            .deliver(account(2), NEWS, "x", Some(&Judged::inbox()))
            .await;
        site.move_to(account(2), of_the_other, "inbox", "junk")
            .await;
        for _ in 0..SPAM_VOTES_PER_SENDER_MAX {
            let message = site
                .deliver(user, NEWS, "weekly issue", Some(&Judged::inbox()))
                .await;
            site.move_to(user, message, "inbox", "junk").await;
            site.elapse(60_000).await;
        }
        site.learn().await;
        let right = site.now();
        let behind = match years {
            0 => 3 * DAY,
            years => years * 365 * DAY,
        };
        site.clock.set(right - behind);
        let wanted = site
            .deliver(user, NEWS, "weekly issue", Some(&Judged::junk(7)))
            .await;
        site.move_to(user, wanted, "junk", "inbox").await;
        let other = site
            .deliver(user, "b@example.org", "lottery", Some(&Judged::inbox()))
            .await;
        site.move_to(user, other, "inbox", "junk").await;
        site.learn_from(user, true).await.expect("learned");
        let check = async || {
            let examples = site.examples(user).await;
            for (message, label) in [(wanted, "wanted"), (other, "spam")] {
                let row = &examples[&id(message)];
                assert_eq!(row.0, label);
                assert!((right - DAY..=right + DAY).contains(&row.2), "{row:?}");
                let votes = site.votes().await;
                let mut votes = votes.iter().filter(|vote| vote.1 == id(message));
                assert!(votes.any(|vote| vote.3 == label && vote.4 >= right - DAY));
            }
            let points = points(&site, user, "weekly issue").await;
            assert!(points < Score::points(3), "{points}");
        };
        check().await;

        site.clock.set(right);
        site.elapse(1_000).await;
        let learner = site.learner();
        // A round, which has the votes go of an account that is gone.
        let round = async {
            tokio::time::pause();
            until(async || !site.votes().await.iter().any(|vote| vote.0 == 2)).await;
            tokio::time::resume();
        };
        tokio::select! {
            () = learner.run(|| vec![(user, true)]) => unreachable!("the store is open"),
            () = round => {}
        }
        check().await;
    }
}

/// Given a move of more messages than a turn reads, then the latest are learned as if it
/// were read at once: nothing is written for messages that leave with the next turn, and the
/// day has room for what the User moves then. Those they deleted since take no place.
#[tokio::test]
async fn a_mass_of_moves_is_learned_once() {
    let site = Site::open("mass", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    let (all, deleted) = (2 * SPAM_LEARNER_PAGE_MESSAGES + 300, 200);
    let mut sent = Vec::new();
    for number in 0..all {
        let (from, words) = (format!("a@host{number}.example"), format!("offer {number}"));
        let judged = Judged::inbox();
        sent.push(site.deliver(user, &from, &words, Some(&judged)).await);
    }
    move_all(&site, inbox, junk, 1..=u32::try_from(all).expect("small")).await;
    let there = all - deleted;
    let gone = there + 1..=all;
    let gone: Vec<_> = gone.map(|uid| u32::try_from(uid).expect("small")).collect();
    let mark = FlagChange {
        action: FlagAction::Add,
        keywords: [].into_iter().collect(),
        deleted: true,
    };
    let trash = site.mailbox(user, "trash").await;
    site.act(user, MailboxOp::move_messages(junk, trash, gone))
        .await;
    let gone: Vec<_> = (1..=u32::try_from(deleted).expect("small")).collect();
    site.act(user, MailboxOp::change_flags(trash, gone.clone(), mark))
        .await;
    site.act(user, MailboxOp::expunge(trash, gone)).await;
    site.learn().await;

    let learned: Vec<u64> = site.examples(user).await.into_keys().collect();
    let latest = &sent[there - SPAM_MOVED_EXAMPLES_PER_DAY..there];
    let latest: Vec<u64> = latest.iter().map(|&message| id(message)).collect();
    assert_eq!(learned, latest);
    let written = site.count(Counted::Learned(Label::Spam, Source::User));
    assert_eq!(written, SPAM_MOVED_EXAMPLES_PER_DAY as u64);
    let over = site.count(Counted::OverTheBound);
    assert_eq!(over, (there - SPAM_MOVED_EXAMPLES_PER_DAY) as u64);
    site.move_to(user, sent[0], "junk", "inbox").await;
    assert_eq!(label(&site, sent[0]).await, is("wanted"));
}

/// Whoever moves thousands of messages leaves a turn to the others in between, and a
/// client that moves few at a time as well.
#[tokio::test]
async fn a_turn_takes_so_many_messages_at_most() {
    let site = Site::open("turns", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    // The third one reaches the bound, and one message is left.
    let per_op = SPAM_LEARNER_PAGE_MESSAGES / 3 + 1;
    let last = u32::try_from(3 * per_op + 1).expect("small");
    for number in 0..last {
        let words = format!("folder number{number}");
        let judged = Judged::inbox();
        site.deliver(user, "a@example.net", &words, Some(&judged))
            .await;
    }
    site.learn().await;
    let uids: Vec<u32> = (1..=last).collect();
    for uids in uids.chunks(per_op) {
        site.act(user, MailboxOp::move_messages(inbox, junk, uids.to_vec()))
            .await;
    }
    let learner = site.learner();
    let mut turns = Vec::new();
    loop {
        let before = site.count(Counted::OverTheBound);
        let more = learner.step(user, false).await.expect("learned");
        turns.push(site.count(Counted::OverTheBound) - before);
        if !more {
            break;
        }
    }
    assert_eq!(turns.len(), 2, "{turns:?}");
    let most = (SPAM_LEARNER_PAGE_MESSAGES + per_op) as u64;
    assert!(turns.iter().all(|messages| *messages <= most), "{turns:?}");
    assert_eq!(site.examples(user).await.len(), SPAM_MOVED_EXAMPLES_PER_DAY);
}

/// Has `time` pass at once for what is under way.
async fn skip(time: Duration) {
    // It has begun to wait.
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

/// Lets the time of a message end once so many do not, then has the next one wait until
/// that one is lost.
async fn let_one_be_lost(site: &Site, endless: usize) {
    until(async || site.memory.endless.load(Ordering::Relaxed) == endless).await;
    skip(SPAM_LEARNER_READ_TIME).await;
    until(async || site.memory.turns.load(Ordering::Relaxed) > endless).await;
    skip(SPAM_HELD_AFTER).await;
}

/// Given a message whose reading panics or never ends, then it teaches nothing, all the
/// others do, and it is not read again.
#[tokio::test]
async fn a_message_that_cannot_be_read_costs_itself_alone() {
    for fault in [Fault::Panics, Fault::NeverEnds] {
        let site = Site::open("fault", 2).await;
        let (user, other) = (USER(), account(2));
        for user in [user, user, user, other] {
            let message = site
                .deliver(user, "a@example.org", "an offer", Some(&Judged::inbox()))
                .await;
            site.move_to(user, message, "inbox", "junk").await;
        }
        site.memory.faults.lock().expect("faults").push_back(fault);
        let learner = site.learner();
        let learned = async {
            assert!(!learner.step(user, false).await.expect("learned"));
        };
        let time = async {
            if fault == Fault::NeverEnds {
                let_one_be_lost(&site, 1).await;
                // The learner rests as long as a page took.
                until(async || site.labels(user).await.len() == 2).await;
                skip(SPAM_LEARNER_READ_TIME + SPAM_HELD_AFTER).await;
            }
        };
        tokio::join!(learned, time);
        assert_eq!(site.count(Counted::Unreadable), 1, "{fault:?}");
        assert_eq!(site.labels(user).await.len(), 2, "{fault:?}");
        site.check_counts(user).await;
        // Its sender has the vote all the same.
        let of_user = site.votes().await.into_iter();
        assert_eq!(
            of_user
                .filter(|vote| (vote.0, &*vote.2) == (1, "address"))
                .count(),
            3
        );
        let threads = learner.health();
        assert_eq!(threads.are_lost, fault == Fault::NeverEnds);
        assert_eq!(threads.panics, u64::from(fault == Fault::Panics));
        assert!(!threads.are_held);
        assert!(!learner.step(user, false).await.expect("read"));
        assert_eq!(site.count(Counted::Unreadable), 1, "it was read again");
        learner.step(other, false).await.expect("learned");
        assert_eq!(site.labels(other).await.len(), 1);
        site.memory.ends.store(true, Ordering::Relaxed);
        until(async || !learner.health().are_lost).await;
    }
}

/// Given messages that take every thread there is, then what comes with them is given up,
/// so that no start reads them again, and the other accounts wait and lose nothing.
#[tokio::test]
async fn without_a_thread_the_other_accounts_wait() {
    let site = Site::open("held", 2).await;
    let (user, other) = (USER(), account(2));
    for user in [user, user, user, other] {
        let message = site
            .deliver(user, "a@example.org", "an offer", Some(&Judged::inbox()))
            .await;
        site.move_to(user, message, "inbox", "junk").await;
    }
    let faults = [Fault::NeverEnds; 2];
    site.memory.faults.lock().expect("faults").extend(faults);
    let learner = site.learner();
    let learned = async {
        assert!(!learner.step(user, false).await.expect("learned"));
    };
    let time = async {
        let_one_be_lost(&site, 1).await;
        let_one_be_lost(&site, 2).await;
        // The third is given up, and the learner rests as long as the page took.
        until(async || site.memory.turns.load(Ordering::Relaxed) == 2).await;
        skip(2 * (SPAM_LEARNER_READ_TIME + SPAM_HELD_AFTER)).await;
    };
    tokio::join!(learned, time);
    assert_eq!(site.count(Counted::Unreadable), 3);
    assert!(learner.health().are_held);
    let waits = learner.step(other, false).await;
    assert!(matches!(waits, Err(LearningError::NoThread)), "{waits:?}");
    site.memory.ends.store(true, Ordering::Relaxed);
    until(async || !learner.health().are_held).await;
    assert!(!learner.step(other, false).await.expect("learned"));
    assert_eq!(site.labels(other).await.len(), 1);
    // Those of the first are behind it.
    assert!(!learner.step(user, false).await.expect("read"));
    assert!(site.labels(user).await.is_empty());
}

/// Given a message that never ends, when the learner leaves its page for another account
/// that is to forget, then it does not read that one again, and learns the others.
#[tokio::test]
async fn what_cannot_be_read_is_not_read_again_when_its_page_is() {
    let site = Site::open("page-again", 2).await;
    let (user, other) = (USER(), account(2));
    for user in [user, user, user, other] {
        let message = site
            .deliver(user, "a@example.org", "an offer", Some(&Judged::inbox()))
            .await;
        site.move_to(user, message, "inbox", "junk").await;
    }
    let faults = &site.memory.faults;
    faults.lock().expect("faults").push_back(Fault::NeverEnds);
    let learner = site.learner();
    let actor = Actor::new(Principal::System);
    let is_endless = async || site.memory.endless.load(Ordering::Relaxed) == 1;
    let forgets = async {
        until(is_endless).await;
        let forgot = learner.forget(other, Forget::Everything, &actor).await;
        forgot.expect("forgot");
    };
    let time = async {
        until(is_endless).await;
        skip(SPAM_LEARNER_READ_TIME).await;
    };
    let (left, (), ()) = tokio::join!(learner.step(user, false), forgets, time);
    assert!(matches!(left, Err(LearningError::GivesWay)), "{left:?}");
    skip(SPAM_HELD_AFTER).await;
    assert!(!learner.step(user, false).await.expect("learned"));
    assert_eq!(site.labels(user).await.len(), 2);
    assert_eq!(site.count(Counted::Unreadable), 1);
    // Its thread keeps the place of its message, so there are no more of them at work
    // than there are places.
    assert_eq!(site.memory.turns.load(Ordering::Relaxed), 1);
    site.memory.ends.store(true, Ordering::Relaxed);
    until(async || site.memory.turns.load(Ordering::Relaxed) == 0).await;
}

/// Given the last thread taken by one message of an account, then the others of its page
/// wait for the next start, which reads them for the price of one thread.
#[tokio::test]
async fn what_came_with_the_last_message_waits_for_the_next_start() {
    let mut site = Site::open("last-thread", 2).await;
    let (first, user) = (USER(), account(2));
    for user in [first, user, user, user] {
        let message = site
            .deliver(user, "a@example.org", "an offer", Some(&Judged::inbox()))
            .await;
        site.move_to(user, message, "inbox", "junk").await;
    }
    let faults = [Fault::NeverEnds; 2];
    site.memory.faults.lock().expect("faults").extend(faults);
    {
        let learner = site.learner();
        let time = async {
            until(async || site.memory.endless.load(Ordering::Relaxed) == 1).await;
            skip(SPAM_LEARNER_READ_TIME).await;
            // The learner rests as long as it took.
            until(async || site.count(Counted::Unreadable) == 1).await;
            skip(SPAM_LEARNER_READ_TIME).await;
        };
        let (learned, ()) = tokio::join!(learner.step(first, false), time);
        assert!(!learned.expect("read"));
        skip(SPAM_HELD_AFTER).await;
        let time = async {
            until(async || site.memory.endless.load(Ordering::Relaxed) == 2).await;
            skip(SPAM_LEARNER_READ_TIME).await;
            until(async || site.memory.turns.load(Ordering::Relaxed) > 2).await;
            skip(SPAM_HELD_AFTER).await;
        };
        let (left, ()) = tokio::join!(learner.step(user, false), time);
        assert!(matches!(left, Err(LearningError::NoThread)), "{left:?}");
        assert!(site.labels(user).await.is_empty());
        let still = learner.step(user, false).await;
        assert!(matches!(still, Err(LearningError::NoThread)), "{still:?}");
        site.memory.ends.store(true, Ordering::Relaxed);
        until(async || !learner.health().are_lost).await;
    }
    site.start_again().await;
    site.memory.ends.store(false, Ordering::Relaxed);
    site.memory
        .faults
        .lock()
        .expect("faults")
        .push_back(Fault::NeverEnds);
    let learner = site.learner();
    let learned = async {
        assert!(!learner.step(user, false).await.expect("learned"));
    };
    tokio::join!(learned, async {
        let_one_be_lost(&site, 1).await;
        until(async || site.labels(user).await.len() == 2).await;
        skip(SPAM_LEARNER_READ_TIME + SPAM_HELD_AFTER).await;
    });
    assert_eq!(site.labels(user).await.len(), 2);
    site.memory.ends.store(true, Ordering::Relaxed);
}

/// Whoever moves more, one mass after the other, than is written in a day keeps the examples
/// of a day.
#[tokio::test]
async fn moves_that_are_not_learned_push_nothing_out() {
    let site = Site::open("mass", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    let count = 5 * SPAM_LEARNER_PAGE_MESSAGES;
    for number in 0..count {
        let words = format!("offer number{number}");
        site.deliver(user, "a@example.net", &words, Some(&Judged::inbox()))
            .await;
    }
    let all: Vec<_> = (1..=u32::try_from(count).expect("small")).collect();
    let learner = site.learner();
    for ids in all.chunks(MAIL_OP_MESSAGES_MAX.min(SPAM_LEARNER_PAGE_MESSAGES)) {
        site.act(user, MailboxOp::move_messages(inbox, junk, ids.to_vec()))
            .await;
        while learner.step(user, false).await.expect("learned") {}
    }
    assert_eq!(site.labels(user).await.len(), SPAM_MOVED_EXAMPLES_PER_DAY);
    let learned = site.count(Counted::Learned(Label::Spam, Source::User));
    assert_eq!(learned, SPAM_LEARNED_ANEW_PER_DAY_MAX as u64);
}

/// Whoever takes messages back and moves them again all day has so many written in a day.
#[tokio::test]
async fn what_is_written_for_an_account_in_a_day_is_bounded() {
    let site = Site::open("anew", 1).await;
    let user = USER();
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    for number in 0..SPAM_MOVED_EXAMPLES_PER_DAY {
        let words = format!("offer number{number}");
        let judged = Judged::inbox();
        site.deliver(user, "a@example.net", &words, Some(&judged))
            .await;
    }
    let all: Vec<u32> = (1..=u32::try_from(SPAM_MOVED_EXAMPLES_PER_DAY).expect("small")).collect();
    let marks = async |of, action| {
        let change = FlagChange {
            action,
            keywords: [].into_iter().collect(),
            deleted: true,
        };
        site.act(user, MailboxOp::change_flags(of, all.clone(), change))
            .await;
    };
    site.act(user, MailboxOp::copy_messages(inbox, junk, all.clone()))
        .await;
    marks(inbox, FlagAction::Add).await;
    let learner = site.learner();
    let learn = async || {
        while learner.step(user, false).await.expect("learned") {}
        site.labels(user).await.len()
    };
    let learned = || site.count(Counted::Learned(Label::Spam, Source::User));
    let mut cycles = 0;
    while learn().await > 0 {
        cycles += 1;
        assert!(cycles < 10, "it has no end");
        marks(inbox, FlagAction::Remove).await;
        marks(junk, FlagAction::Add).await;
        assert_eq!(learn().await, 0);
        marks(junk, FlagAction::Remove).await;
        marks(inbox, FlagAction::Add).await;
    }
    assert_eq!(learned(), SPAM_LEARNED_ANEW_PER_DAY_MAX as u64);
    assert_eq!(
        site.count(Counted::OverTheBound),
        SPAM_MOVED_EXAMPLES_PER_DAY as u64
    );
    // The next day has its own.
    site.let_pass(1).await;
    marks(inbox, FlagAction::Remove).await;
    marks(junk, FlagAction::Add).await;
    learn().await;
    marks(junk, FlagAction::Remove).await;
    marks(inbox, FlagAction::Add).await;
    assert_eq!(learn().await, SPAM_MOVED_EXAMPLES_PER_DAY);
}

/// What was said longer ago than votes are kept is learned, and is no vote.
#[tokio::test]
async fn a_word_that_is_read_late_is_no_vote() {
    let site = Site::open("late", 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(USER(), message, "inbox", "junk").await;
    let retention = i64::try_from(SPAM_VOTES_RETENTION.as_millis()).expect("small");
    site.elapse(retention + 1).await;
    assert_eq!(label(&site, message).await, is("spam"));
    assert!(site.votes().await.is_empty());
}

/// Of two messages of an author the one that was moved last counts, not the one that
/// came last.
#[tokio::test]
async fn the_last_move_says_whether_an_author_is_known() {
    let site = Site::open("order", 1).await;
    let (user, author) = (USER(), "friend@example.org");
    site.write_to(user, author).await;
    let mut sent = Vec::new();
    for words in ["first", "second"] {
        sent.push(
            site.deliver(user, author, words, Some(&Judged::inbox()))
                .await,
        );
    }
    for (first, last) in [(1, 0), (0, 1)] {
        site.move_to(user, sent[first], "inbox", "junk").await;
        site.move_to(user, sent[first], "junk", "inbox").await;
        site.move_to(user, sent[last], "inbox", "junk").await;
        site.learn().await;
        assert!(!site.knows(user, author).await);
        site.move_to(user, sent[last], "junk", "inbox").await;
        site.learn().await;
        assert!(site.knows(user, author).await);
    }
}

/// One learner, which counts for what changed alone: a word that is taken back, and one on
/// a text that is only near.
#[tokio::test]
async fn a_text_leaves_the_list_when_one_near_it_changes() {
    let site = Site::open("near", 2).await;
    let (user, other) = (USER(), account(2));
    let learner = site.learner();
    let learn = async || {
        for account in [user, other] {
            while learner.step(account, false).await.expect("learned") {}
        }
        learner.list_voted_texts().await.expect("listed");
        of_the_users(&site).await
    };
    learn().await;
    let first = junk_text(&site, user, "a.example", 0).await;
    let judged = Judged::inbox().text(text_of(0));
    let second = site
        .deliver(user, "b@b.example", "an offer", Some(&judged))
        .await;
    site.copy_to(user, second, "inbox", "junk").await;
    site.mark(user, second, "inbox", true).await;
    assert_eq!(learn().await, BTreeSet::from([text_of(0)]));
    // The User undoes one of the two.
    site.mark(user, second, "inbox", false).await;
    site.mark(user, second, "junk", true).await;
    assert!(learn().await.is_empty());
    site.move_to(user, second, "inbox", "junk").await;
    assert_eq!(learn().await, BTreeSet::from([text_of(0)]));

    let mut near = vec![0x5a; SPAM_TEXT_HASH_BYTES];
    near[SPAM_TEXT_HASH_BYTES - 1] ^= 1;
    let near = Judged::junk(7).text(TextHash::try_from(near).expect("a hash"));
    let wanted = site
        .deliver(other, "c@c.example", "an offer", Some(&near))
        .await;
    site.move_to(other, wanted, "junk", "inbox").await;
    assert!(learn().await.is_empty());
    assert_eq!(site.labels(user).await.len(), 2);
    assert!(site.labels(user).await.contains_key(&id(first)));
}

/// What came before an account was told to forget is not learned, though it is due only
/// later.
#[tokio::test]
async fn what_came_before_an_account_forgot_is_not_learned() {
    let site = Site::open("over", 1).await;
    let user = USER();
    let admin = Actor::new(Principal::LocalPeer { uid: 0 });
    let mut kept = Vec::new();
    for is_forgotten in [true, false] {
        if !is_forgotten {
            site.elapse(1).await;
            let learner = site.learner();
            let forgotten = learner.forget(user, Forget::Everything, &admin).await;
            forgotten.expect("done");
            site.elapse(1).await;
        }
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.keywords(user, message, "inbox", &[Keyword::ANSWERED])
            .await;
        kept.push(id(message));
    }
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let labels = site.labels(user).await;
    assert_eq!(labels.into_keys().collect::<Vec<_>>(), kept[1..]);
}

/// What nobody said is so much of what an account learns at most: of a domain, by reading,
/// in all, and of one sender of spam. The oldest leaves.
#[tokio::test]
async fn what_nobody_said_has_its_bounds() {
    let site = Site::open("alone", 1).await;
    let user = USER();
    site.learn_from(user, true).await.expect("passed");
    // Whoever sorts nothing learns nothing by reading.
    let sorted = site
        .deliver(user, "a@sorted.example", "an offer", Some(&Judged::inbox()))
        .await;
    site.move_to(user, sorted, "inbox", "junk").await;
    site.learn().await;
    let inbox = site.mailbox(user, "inbox").await;
    let mut uid = 1;
    let mut keep = async |from: String, keyword: Keyword| {
        let message = site
            .deliver(user, &from, "about lunch", Some(&Judged::inbox()))
            .await;
        uid += 1;
        let change = FlagChange {
            action: FlagAction::Add,
            keywords: BTreeSet::from([keyword]),
            deleted: false,
        };
        let change = MailboxOp::change_flags(inbox, vec![uid], change);
        site.act(user, change).await;
        message
    };
    let per_day = SPAM_ALONE_EXAMPLES_PER_DAY;
    let of_source = async |source: &str| {
        let examples = site.examples(user).await;
        let of = examples.into_iter().filter(|(_, row)| row.1 == source);
        of.map(|(message, _)| message).collect::<Vec<_>>()
    };

    // Of one domain, in more than one day of it.
    let of_one_domain = SPAM_SAME_DOMAIN_EXAMPLES_MAX as usize;
    for number in 0..of_one_domain + 5 {
        keep(format!("p{number}@one.example"), Keyword::ANSWERED).await;
        if number % per_day == per_day - 1 {
            site.let_pass(1).await;
        }
    }
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    assert_eq!(of_source("kept").await.len(), of_one_domain);

    let mut spam = Vec::new();
    for _ in 0..SPAM_SAME_AUTHOR_EXAMPLES_MAX + 2 {
        spam.push(one(&site, USER(), &Judged::junk(12)).await);
    }
    let mut read = Vec::new();
    for day in 0..SPAM_READ_EXAMPLES_MAX / per_day + 1 {
        for number in 0..per_day {
            let from = format!("r@d{day}n{number}.example");
            read.push(id(keep(from, Keyword::SEEN).await));
        }
        site.let_pass(1).await;
    }
    pass_days(&site, SPAM_LEFT_AFTER_DAYS + 1).await;
    let obvious = of_source("obvious").await;
    assert_eq!(obvious.len(), SPAM_SAME_AUTHOR_EXAMPLES_MAX as usize);
    let left = of_source("read").await;
    assert_eq!(left, read[read.len() - SPAM_READ_EXAMPLES_MAX..]);

    let room = SPAM_ALONE_EXAMPLES_MAX - SPAM_READ_EXAMPLES_MAX - of_one_domain;
    for day in 0..room / per_day + 1 {
        for number in 0..per_day {
            keep(format!("k@d{day}n{number}.example"), Keyword::ANSWERED).await;
        }
        site.let_pass(1).await;
    }
    pass_days(&site, SPAM_KEPT_AFTER_DAYS + 1).await;
    let there = of_source("kept").await.len() + of_source("read").await.len();
    assert_eq!(there, SPAM_ALONE_EXAMPLES_MAX);
    site.check_counts(user).await;
}

/// Has the clock go fast while `doing` goes on, but while a message is read: a paused
/// clock knows nothing of the threads of the store, and would end the time of each.
async fn in_haste<T>(site: &Site, doing: impl Future<Output = T>) -> T {
    tokio::time::pause();
    // While a task blocks, the clock does not go on by itself.
    let (ends, ended) = std::sync::mpsc::channel::<()>();
    let blocks = tokio::task::spawn_blocking(move || ended.recv().is_err());
    let hurries = async {
        loop {
            std::thread::sleep(Duration::from_millis(1));
            match site.memory.turns.load(Ordering::Relaxed) {
                0 => tokio::time::advance(Duration::from_secs(1)).await,
                _ => tokio::task::yield_now().await,
            }
        }
    };
    let done = tokio::select! {
        done = doing => done,
        () = hurries => unreachable!("it never ends"),
    };
    drop(ends);
    assert!(blocks.await.expect("it only waits"));
    tokio::time::resume();
    done
}

/// The deliveries have the memory first: the account waits, and loses nothing.
#[tokio::test]
async fn without_memory_the_account_waits() {
    let site = Site::open("memory", 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(USER(), message, "inbox", "junk").await;
    site.memory.is_short.store(true, Ordering::Relaxed);
    let refused = in_haste(&site, site.learn_from(USER(), false)).await;
    assert!(
        matches!(refused, Err(LearningError::NoMemory)),
        "{refused:?}"
    );
    site.memory.is_short.store(false, Ordering::Relaxed);
    assert_eq!(label(&site, message).await, is("spam"));
}

/// A learner that is behind in either of its stores is an alert, until it is not.
#[tokio::test]
async fn a_learner_that_is_behind_raises_an_alert() {
    const PAST: u64 = 20;
    let site = Site::open("behind", 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.learn().await;
    for _ in 0..PAST {
        site.move_to(USER(), message, "inbox", "junk").await;
        site.move_to(USER(), message, "junk", "inbox").await;
    }
    site.store().alert_past(PAST).expect("open");

    let source = DatabaseName::Account(USER()).to_string();
    let global = DatabaseName::Global.to_string();
    let targets = BTreeSet::from([source.clone(), global]);
    let alerts = RecordingAlerts::default();
    site.store().maintain(&alerts).await.expect("maintained");
    let behind: BTreeSet<String> = alerts
        .raised()
        .into_iter()
        .filter_map(|alert| match alert {
            Alert::ConsumerLagging {
                consumer,
                source: of,
                target,
                ..
            } if consumer == SPAM_LEARNER.id && of == source => Some(target),
            _ => None,
        })
        .collect();
    assert_eq!(behind, targets);

    site.learn().await;
    let alerts = RecordingAlerts::default();
    site.store().maintain(&alerts).await.expect("maintained");
    let cleared = alerts.cleared();
    for target in &targets {
        let key = AlertKey::consumer_lag(SPAM_LEARNER.id, &source, target);
        assert!(cleared.contains(&key), "{target}");
    }
}

async fn until(is_so: impl AsyncFn() -> bool) {
    while !is_so().await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The learner on its own: a move is learned in a moment, every account has its day,
/// the votes that are old or of nobody go, and those of a closed account wait.
#[tokio::test]
async fn the_learner_takes_each_account_in_its_turn() {
    let site = Site::open("run", 4).await;
    let retention = i64::try_from(SPAM_VOTES_RETENTION.as_millis()).expect("small");
    for number in 2..=4 {
        let user = account(number);
        let message = site
            .deliver(
                user,
                &format!("sender@example{number}.net"),
                "watches",
                Some(&Judged::inbox().text(text_of(0))),
            )
            .await;
        site.move_to(user, message, "inbox", "junk").await;
    }
    site.learn().await;
    assert_eq!(site.votes().await.len(), 9);
    assert_eq!(of_the_users(&site).await.len(), 1);
    let old = site.now();
    site.elapse(retention / 2).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    let learner = site.learner();
    // The fourth is gone.
    let third_is_open = AtomicBool::new(false);
    let accounts = || {
        let third = third_is_open.load(Ordering::Relaxed);
        vec![(account(1), true), (account(2), true), (account(3), third)]
    };
    let followed = async {
        site.move_to(USER(), message, "inbox", "junk").await;
        until(async || !site.labels(USER()).await.is_empty()).await;
        // Then the first round, which the clock of the test is soon at.
        tokio::time::pause();
        until(async || !site.votes().await.iter().any(|vote| vote.0 == 4)).await;
        // Those of the closed account count no more, and wait for it.
        until(async || of_the_users(&site).await.is_empty()).await;
        for number in [2, 3] {
            assert!(site.votes().await.iter().any(|vote| vote.0 == number));
        }
        third_is_open.store(true, Ordering::Relaxed);
        until(async || !of_the_users(&site).await.is_empty()).await;
        site.elapse(retention / 2 + 1).await;
        until(async || !site.votes().await.iter().any(|vote| vote.4 == old)).await;
        assert!(site.votes().await.iter().all(|vote| vote.0 == 1));
    };
    tokio::select! {
        () = learner.run(accounts) => unreachable!("the store is open"),
        () = followed => {}
    }
}

/// Given an account that is closed or suspended, then its votes count for nobody else at
/// once, and not after the next round.
#[tokio::test]
async fn an_account_that_stops_is_silent_at_once() {
    let site = Site::open("stops", 2).await;
    for domain in ["a.example", "b.example"] {
        junk_text(&site, account(2), domain, 0).await;
    }
    site.learn().await;
    assert_eq!(of_the_users(&site).await.len(), 1);
    let learner = site.learner();
    let is_open = AtomicBool::new(true);
    let accounts = || {
        vec![
            (USER(), true),
            (account(2), is_open.load(Ordering::Relaxed)),
        ]
    };
    let followed = async {
        for open in [false, true] {
            is_open.store(open, Ordering::Relaxed);
            learner.an_account_stopped();
            until(async || of_the_users(&site).await.is_empty() != open).await;
        }
        assert_eq!(site.votes().await.len(), 2);
    };
    let followed = tokio::time::timeout(Duration::from_secs(60), followed);
    tokio::select! {
        () = learner.run(accounts) => unreachable!("the store is open"),
        done = followed => done.expect("before the first round"),
    }
}

/// Given a store that fails when an account stops, then that account is silent a moment
/// later, and not a day.
#[tokio::test]
async fn an_account_that_could_not_be_silenced_is_soon() {
    stops_with_a_store_that_fails("stops-late", false).await;
}

/// Given an account that stopped while the server did not run, and a first round that
/// fails, then that account is silent a moment later as well.
#[tokio::test]
async fn an_account_the_first_round_could_not_silence_is_soon() {
    stops_with_a_store_that_fails("stops-before", true).await;
}

async fn stops_with_a_store_that_fails(name: &str, is_before_the_start: bool) {
    let site = Site::open(name, 2).await;
    for domain in ["a.example", "b.example"] {
        junk_text(&site, account(2), domain, 0).await;
    }
    site.learn().await;
    let learner = site.learner();
    let is_open = AtomicBool::new(!is_before_the_start);
    let accounts = || {
        vec![
            (USER(), true),
            (account(2), is_open.load(Ordering::Relaxed)),
        ]
    };
    let alter = async |change| {
        let changed = site.store().tamper(DatabaseName::Global, change).await;
        changed.expect("changed");
    };
    const AWAY: &str = "ALTER TABLE spam_silent_voters RENAME TO away";
    if is_before_the_start {
        alter(AWAY).await;
    }
    let followed = async {
        // The next round is in a day.
        until(async || learner.not_learning().is_some()).await;
        if !is_before_the_start {
            alter(AWAY).await;
            is_open.store(false, Ordering::Relaxed);
            learner.an_account_stopped();
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(of_the_users(&site).await.len(), 1);
        alter("ALTER TABLE away RENAME TO spam_silent_voters").await;
        let gone = until(async || of_the_users(&site).await.is_empty());
        let gone = tokio::time::timeout(Duration::from_secs(12 * 60 * 60), gone).await;
        gone.expect("before the next round");
    };
    let learned = async {
        tokio::select! {
            () = learner.run(accounts) => unreachable!("the store is open"),
            () = followed => {}
        }
    };
    in_haste(&site, learned).await;
}

/// Given a text on the list by the oldest votes of an account, when later ones push those
/// out, then it leaves the list at the next count.
#[tokio::test]
async fn a_text_whose_votes_are_pushed_out_leaves_the_list() {
    let site = Site::open("texts-cut", 1).await;
    let text = |number: usize| {
        let mut rng = Rng(number as u64);
        let hash = (0..SPAM_TEXT_HASH_BYTES).map(|_| rng.below(256) as u8);
        TextHash::try_from(hash.collect::<Vec<_>>()).expect("a hash")
    };
    let junk = async |from: &str, text| {
        let judged = Judged::inbox().text(text);
        let message = site.deliver(USER(), from, "an offer", Some(&judged)).await;
        site.move_to(USER(), message, "inbox", "junk").await;
    };
    for domain in ["a.example", "b.example"] {
        junk(&format!("offers@{domain}"), text_of(0)).await;
    }
    let learner = site.learner();
    let learn = async || {
        while learner.step(USER(), false).await.expect("learned") {}
        learner.list_voted_texts().await.expect("listed");
        of_the_users(&site).await
    };
    assert_eq!(learn().await, BTreeSet::from([text_of(0)]));
    for number in 0..SPAM_TEXT_VOTES_PER_ACCOUNT_MAX {
        junk(&format!("a@host{number}.example"), text(number + 1)).await;
    }
    assert_eq!(learn().await, BTreeSet::new());
}

/// Given an account that cannot be read, then that is told once something waits for a day
/// there, however little it is, and no more once it is read.
#[tokio::test]
async fn an_account_that_learns_nothing_is_told_of_by_age() {
    let site = Site::open("not-learning", 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.learn().await;
    let moved_at = site.now();
    site.move_to(USER(), message, "inbox", "junk").await;
    site.memory.is_short.store(true, Ordering::Relaxed);
    let learner = site.learner();
    let followed = async {
        until(async || learner.not_learning().is_some()).await;
        assert_eq!(learner.not_learning().expect("known").accounts, 0);
        let age = i64::try_from(SPAM_LEARNER_BEHIND_ALERT.as_millis()).expect("small");
        site.elapse(age + 1_000).await;
        until(async || {
            learner
                .not_learning()
                .is_some_and(|told| told.accounts == 1)
        })
        .await;
        assert_eq!(
            learner.not_learning().expect("known").since_unix_ms,
            moved_at
        );
        site.memory.is_short.store(false, Ordering::Relaxed);
        until(async || {
            learner
                .not_learning()
                .is_some_and(|told| told.accounts == 0)
        })
        .await;
    };
    let learned = async {
        tokio::select! {
            () = learner.run(|| vec![(USER(), true)]) => unreachable!("the store is open"),
            () = followed => {}
        }
    };
    in_haste(&site, learned).await;
    assert_eq!(site.labels(USER()).await.len(), 1);
}
