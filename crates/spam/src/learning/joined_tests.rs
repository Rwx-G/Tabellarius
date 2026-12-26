//! What the accounts said of a message beside all that honest mail has, through all the
//! layers that give points.

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::Arc;

use tabellarius_mime::header_texts;
use tabellarius_pim::AddressKey;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_TEXT_HASH_BYTES, SPAM_VOTERS_MIN_PERSONAL, SPAM_VOTES_PER_OP,
};

use super::Votes;
use super::voted::ListVotedTexts;
use super::votes::tests::{commit, record};
use super::votes::{Sender, Vote};
use crate::AlignedBy;
use crate::content::Content;
use crate::content::joined_tests::{
    corpus, filter_beside, filter_with, honest_clients, mail, ordinary_files, with_files,
};
use crate::family::SpamOp;
use crate::findings::AccountReport;
use crate::ordinary;
use crate::statistics::{AccountStatistics, Judgement, Label, sign_with};
use crate::test_support::{AT, Site};
use crate::{
    Account, AccountFindings, AccountLayer, AccountRound, AddSpamText, AuthorProof, Cause, Compute,
    Mail, Refusals, Relationship, Score, SenderAuthentication, ServerFindings, ServerRound,
    TextHash, Texts, author,
};

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// The points of mail somebody forwards and changes: SPF fails, and DMARC under a policy
/// that asks for nothing.
const FORWARDED: Score = SenderAuthentication::MOST_POINTS;

/// The words of an account, with so many points and whether they may decide.
struct Words(Score, bool);

/// All the points they may have when they do not decide.
const ALL_THE_WORDS: Words = Words(Judgement::MOST_POINTS, false);

impl AccountLayer for Words {
    const NAME: &'static str = AccountStatistics::NAME;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let judgement = Judgement {
            points: self.0,
            may_decide: self.1,
            ..Judgement::default()
        };
        let left = ordinary::left(of_the_server, earlier);
        Ok(AccountStatistics::report_of(&judgement, left))
    }
}

/// An author who looks like somebody the account knows, with all the points of doubts.
struct Doubts;

impl AccountLayer for Doubts {
    const NAME: &'static str = Relationship::NAME;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        Ok(Relationship::doubts(ordinary::left(of_the_server, earlier)))
    }
}

/// Who junked everything, and who said nothing.
const VOTER: usize = 1;
const OTHER: usize = 2;

fn number(number: usize) -> NonZeroU64 {
    NonZeroU64::new(number as u64).expect("not zero")
}

/// The points of all layers for the copy of an account, and those of the votes.
async fn judged(site: &Site, filter: &crate::Filter, mail: &Arc<Mail>, of: usize) -> [Score; 2] {
    let pool = site.store().blocking();
    let verdict = filter.judge_message(&pool, mail, &[], Refusals::Made).await;
    assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
    let account = Account {
        id: AccountId::from_allocated(number(of)),
        tag: None,
    };
    let findings = Arc::new(verdict.findings);
    let judged = filter.judge_account(&pool, mail, &findings, &account).await;
    assert_eq!(judged.failures, []);
    let signals = judged.record.signals.iter();
    let of_the_votes = signals.filter(|signal| signal.layer == Votes::NAME);
    [
        judged.record.score,
        of_the_votes.map(|signal| signal.score).sum(),
    ]
}

/// Has the voter junk one message of each author of `mail`, in this `turn`.
async fn junk_one_of_each(site: &Site, mail: impl Iterator<Item = &Vec<u8>>, turn: usize) {
    let mut authors = BTreeSet::new();
    let mut votes = Vec::new();
    for bytes in mail {
        let message = tabellarius_mime::read(bytes);
        let author = author(&message);
        let of = author.and_then(|author| Some((AddressKey::of(author.address)?, author.domain)));
        let Some((address, domain)) = of else {
            continue;
        };
        let sign = sign_with(site.store());
        let sender = Sender::of(&address, domain.as_str(), &sign);
        if authors.insert(address) {
            let message = 1_000 * turn + authors.len();
            votes.push(Vote {
                message: MessageId::from_allocated(number(message)),
                label: Label::Spam,
                at_unix_ms: AT,
                sender: Some(sender),
                text: None,
                by_move: true,
                seq: message as u64,
            });
        }
    }
    assert!(!votes.is_empty());
    for votes in votes.chunks(SPAM_VOTES_PER_OP) {
        record(site, VOTER, votes.to_vec()).await;
    }
}

/// One move against an author sends none of their next messages to Junk, whatever honest
/// mail has beside: it may be a mistake. That is so when the words are those of wanted
/// mail, when they say nothing, and when they have all the points of words that do not
/// decide. Two moves send them all there.
#[tokio::test]
async fn one_move_against_an_author_is_not_enough() {
    let honest = corpus("ham");
    let site = Site::open("joined-one-move").await;
    let locked = ordinary_files().swap_remove(2).1;
    for turn in [0, 1] {
        junk_one_of_each(&site, honest.values(), turn).await;
        let (mut all, mut in_junk) = (0, 0);
        for (_, stage, check) in honest_clients().await {
            let filters = [
                Words(Score::points(-3), true),
                Words(Score::ZERO, false),
                ALL_THE_WORDS,
            ]
            .map(|words| {
                let votes = Votes::new(site.store(), || SPAM_VOTERS_MIN_PERSONAL);
                filter_beside(
                    ServerRound::new(),
                    &stage.reputation,
                    (AuthorProof::Aligned(AlignedBy::Dkim), Score::ZERO),
                    [
                        AccountRound::new().with(words),
                        AccountRound::new().with(votes),
                    ],
                )
            });
            for bytes in honest.values() {
                for bytes in [bytes.clone(), with_files(bytes, &locked)] {
                    let mail = mail(&bytes, &check, 1);
                    for filter in &filters {
                        let [score, _] = judged(&site, filter, &mail, VOTER).await;
                        all += 1;
                        in_junk += usize::from(score >= JUNK);
                    }
                }
            }
        }
        println!("{} moves: {in_junk} of {all} are in Junk", turn + 1);
        assert_eq!(in_junk, turn * all);
    }
}

/// Another User junked every honest message of the corpus, twice, and all their texts
/// are on the list: no copy of anybody else is in Junk for it, whatever is wrong with
/// the client and whatever is attached, with a missing proof of the author or without,
/// when the author looks like somebody else and the words like spam, and when not. The
/// votes have what the other signs left, and all of theirs when there is no other.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_what_the_others_junked() {
    let honest = corpus("ham");
    let site = Site::open("joined-votes").await;
    let mut texts = BTreeSet::new();
    for bytes in honest.values() {
        let content = Content::of(&tabellarius_mime::read(bytes), bytes);
        texts.extend(TextHash::of(&content.text));
    }
    for turn in [0, 1] {
        junk_one_of_each(&site, honest.values(), turn).await;
    }
    assert!(!texts.is_empty());
    let listed = ListVotedTexts::listing(texts.into_iter().map(|text| (text, AT)).collect());
    commit(&site, SpamOp::ListVotedTexts(listed)).await;

    // What there is beside all the ordinary signs of the server layers.
    let doubt = SenderAuthentication::IN_DOUBT;
    let beside_the_most = ordinary::beside(ordinary::MOST, doubt);
    let mut in_junk = Vec::new();
    let (mut most_of_votes, mut bounded, mut in_junk_of_the_voter) = (Score::ZERO, 0, 0);
    let mut most_of_all = Score::ZERO;
    for (client, stage, check) in honest_clients().await {
        let all_files = ordinary_files().pop().expect("the files").1;
        for (proof, points) in [
            (AuthorProof::Aligned(AlignedBy::Dkim), Score::ZERO),
            (AuthorProof::NotAligned, doubt),
            (AuthorProof::NotAligned, FORWARDED),
        ] {
            let filter = |beside: Vec<AccountRound>| {
                let votes = Votes::new(site.store(), || SPAM_VOTERS_MIN_PERSONAL);
                let rounds = beside.into_iter().chain([AccountRound::new().with(votes)]);
                let first = ServerRound::new().with(Texts::new(site.store()));
                filter_beside(first, &stage.reputation, (proof, points), rounds)
            };
            let words = || AccountRound::new().with(ALL_THE_WORDS);
            let doubts = || AccountRound::new().with(Doubts);
            let besides = [vec![words()], vec![doubts()], vec![words(), doubts()]];
            let besides = besides.map(&filter);
            let filter = filter(Vec::new());
            for (name, bytes) in &honest {
                for files in [&[][..], &all_files] {
                    let text = match files.is_empty() {
                        true => bytes.clone(),
                        false => with_files(bytes, files),
                    };
                    let mail = mail(&text, &check, 30);
                    let [score, of_votes] = judged(&site, &filter, &mail, OTHER).await;
                    let mut most = score;
                    for filter in &besides {
                        let [score, _] = judged(&site, filter, &mail, OTHER).await;
                        most = most.max(score);
                    }
                    most_of_votes = most_of_votes.max(of_votes);
                    bounded += usize::from(of_votes <= beside_the_most);
                    most_of_all = most_of_all.max(most);
                    if most >= JUNK {
                        let what = header_texts(bytes, "Subject");
                        in_junk.push(format!("{most} {name}, {client}, {proof:?}, {what:?}"));
                    }
                    if proof.is_aligned() {
                        let [score, _] = judged(&site, &filter, &mail, VOTER).await;
                        in_junk_of_the_voter += usize::from(score >= JUNK);
                    }
                }
            }
        }
    }
    println!(
        "votes: {most_of_votes} at most, hardly any left {bounded} times, {in_junk_of_the_voter} \
         copies of the voter are in Junk; {most_of_all} of all at most"
    );
    assert!(in_junk.is_empty(), "{in_junk:#?}");
    assert_eq!(most_of_votes, Score::points(3));
    // The bound is reached, and one hundredth more is Junk.
    assert_eq!(most_of_all, Score::hundredths(JUNK.in_hundredths() - 1));
    assert!(bounded > 0 && in_junk_of_the_voter > honest.len());
}

/// What the bound of forwarded mail costs: the spam of the corpus with a failed proof that
/// no policy judges, from each client and beside all the words that do not decide, with
/// the bound as it is and with the one of mail that is only in doubt. All that it leaves
/// out of Junk has no more than honest mail may have.
#[tokio::test]
async fn forwarded_spam_is_in_junk_for_what_honest_mail_does_not_have() {
    let spam = corpus("spam");
    let site = Site::open("joined-forwarded").await;
    for has_words in [false, true] {
        let (mut all, mut found, mut before) = (0, 0, 0);
        for (_, stage, check) in honest_clients().await {
            let filter = |points| {
                let words = has_words.then(|| AccountRound::new().with(ALL_THE_WORDS));
                let proof = (AuthorProof::NotAligned, points);
                filter_beside(ServerRound::new(), &stage.reputation, proof, words)
            };
            let doubt = SenderAuthentication::IN_DOUBT;
            let (as_it_is, in_doubt) = (filter(FORWARDED), filter(doubt));
            for bytes in spam.values() {
                let mail = mail(bytes, &check, 1);
                let [score, _] = judged(&site, &as_it_is, &mail, OTHER).await;
                let [other, _] = judged(&site, &in_doubt, &mail, OTHER).await;
                let more = FORWARDED.in_hundredths() - doubt.in_hundredths();
                let without_bound = other + Score::hundredths(more);
                assert!(score <= without_bound);
                // What it keeps out of Junk is just below it.
                let is_lost = score < JUNK && without_bound >= JUNK;
                assert!(!is_lost || score.in_hundredths() == JUNK.in_hundredths() - 1);
                all += 1;
                found += usize::from(score >= JUNK);
                before += usize::from(without_bound >= JUNK);
            }
        }
        println!("forwarded spam, words {has_words}: {found} of {all} in Junk, {before} before");
        assert!(found > 0);
    }
}

/// A text near one that the Operator listed and one that the Users did has the points of
/// the first alone.
#[tokio::test]
async fn a_text_on_both_lists_counts_once() {
    let text = "The market of the week has lamps, tables and wooden toys for every garden. ";
    let text = format!(
        "From: News <news@shop.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        text.repeat(12)
    );
    let hash =
        TextHash::of(&Content::of(&tabellarius_mime::read(text.as_bytes()), text.as_bytes()).text);
    let hash = hash.expect("long enough");
    let mut near = hash.as_bytes().to_vec();
    near[SPAM_TEXT_HASH_BYTES - 1] ^= 1;
    let near = TextHash::try_from(near).expect("a hash");
    let site = Site::open("joined-both-lists").await;
    let (_, stage, check) = honest_clients().await.swap_remove(0);
    let votes = AccountRound::new().with(Votes::new(site.store(), || SPAM_VOTERS_MIN_PERSONAL));
    let first = ServerRound::new().with(Texts::new(site.store()));
    let proof = AuthorProof::Aligned(AlignedBy::Dkim);
    let filter = filter_with(first, &stage.reputation, proof, votes);
    let mail = mail(text.as_bytes(), &check, 1);
    let listed = SpamOp::ListVotedTexts(ListVotedTexts::listing(vec![(near, AT)]));
    commit(&site, listed).await;
    let [by_the_users, of_votes] = judged(&site, &filter, &mail, OTHER).await;
    assert_eq!(of_votes, Score::points(3));
    commit(&site, SpamOp::AddSpamText(AddSpamText::new(hash, AT))).await;
    let [by_both, of_votes] = judged(&site, &filter, &mail, OTHER).await;
    assert_eq!((by_both, of_votes), (by_the_users, Score::ZERO));
}

/// A newsletter whose author nothing proves, that one other User of a `personal` server
/// had listed by moving it to Junk, stays in the Inbox: when ordinary signs have their
/// four points, and when they have fewer. The votes take the rest.
#[tokio::test]
async fn a_newsletter_one_other_user_junked_stays_in_the_inbox() {
    let words = "The market of the week has lamps, tables and wooden toys for every garden. ";
    let text = words.repeat(12);
    let newsletter = format!(
        "From: News <news@shop.example>\r\nSubject: Our week\r\nPrecedence: bulk\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"
    );
    let site = Site::open("joined-newsletter").await;
    let hash = {
        let message = tabellarius_mime::read(newsletter.as_bytes());
        TextHash::of(&Content::of(&message, newsletter.as_bytes()).text)
    };
    let listed = ListVotedTexts::listing(vec![(hash.expect("long enough"), AT)]);
    commit(&site, SpamOp::ListVotedTexts(listed)).await;
    let (mut totals, mut has_votes) = (Vec::new(), false);
    for (client, stage, check) in honest_clients().await {
        let of_the_others =
            AccountRound::new().with(Votes::new(site.store(), || SPAM_VOTERS_MIN_PERSONAL));
        let first = ServerRound::new().with(Texts::new(site.store()));
        let proof = AuthorProof::NotAligned;
        let filter = filter_with(first, &stage.reputation, proof, of_the_others);
        let locked = ordinary_files().swap_remove(2).1;
        for files in [&[][..], &locked] {
            let bytes = match files.is_empty() {
                true => newsletter.clone().into_bytes(),
                false => with_files(newsletter.as_bytes(), files),
            };
            let [score, of_votes] = judged(&site, &filter, &mail(&bytes, &check, 1), OTHER).await;
            println!(
                "{client}, {} files: {score}, {of_votes} of the votes",
                files.len()
            );
            assert!(score < JUNK, "{score}, {client}");
            // A locked file alone has the four points, and hardly anything is left.
            let hardly_any = ordinary::beside(ordinary::MOST, SenderAuthentication::IN_DOUBT);
            assert!(files.is_empty() || of_votes == hardly_any, "{client}");
            has_votes |= of_votes > Score::ZERO;
            totals.push(score.in_hundredths() - of_votes.in_hundredths());
        }
    }
    let most = ordinary::MOST + SenderAuthentication::IN_DOUBT;
    assert_eq!(totals.into_iter().max(), Some(most.in_hundredths()));
    assert!(has_votes);
}
