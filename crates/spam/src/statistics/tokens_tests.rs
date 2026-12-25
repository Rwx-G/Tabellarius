use std::collections::BTreeSet;
use std::hash::Hasher;

use crate::AlignedBy;

use super::*;

/// No keyed hash to use, but a fast one for the tests.
pub(crate) fn sign(data: &[u8]) -> [u8; 32] {
    let mut signed = [0; 32];
    for (number, bytes) in signed.chunks_mut(8).enumerate() {
        #[expect(deprecated, reason = "the same in every run")]
        let mut hasher = std::hash::SipHasher::new_with_keys(number as u64, 7);
        hasher.write(data);
        bytes.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    signed
}

pub(crate) fn tokens_with(mail: &str, facts: &Facts, proof: AuthorProof) -> Tokens {
    tokens_signed(mail, facts, proof, &sign)
}

pub(crate) fn tokens_signed(
    mail: &str,
    facts: &Facts,
    proof: AuthorProof,
    sign: Sign<'_>,
) -> Tokens {
    let bytes = mail.as_bytes();
    let message = tabellarius_mime::read(bytes);
    let content = Content::of(&message, bytes);
    let said = Said {
        message: &message,
        bytes,
        content: &content,
        facts,
        proof,
    };
    Tokens::of(&said, sign, &mut || true).expect("nothing stopped it")
}

pub(crate) const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);

fn tokens_of(mail: &str) -> Tokens {
    tokens_with(mail, &Facts::new(), AuthorProof::Undetermined)
}

fn numbers(tokens: &Tokens) -> Vec<u64> {
    tokens.numbers().collect()
}

/// The words and the pairs, each once.
fn words(text: &str) -> BTreeSet<String> {
    let tokens = tokens_of(&format!(
        "Content-Type: text/plain; charset=utf-8\n\n{text}"
    ));
    let words = tokens.seen.iter().filter_map(|seen| seen.words.as_deref());
    words.map(str::to_owned).collect()
}

fn single(text: &str) -> Vec<String> {
    let words = words(text).into_iter();
    words.filter(|word| !word.contains(' ')).collect()
}

fn of_kind(tokens: &Tokens, kind: Kind) -> usize {
    tokens.seen.iter().filter(|seen| seen.kind == kind).count()
}

#[test]
fn a_word_is_compared_without_what_changes_in_each_message() {
    assert_eq!(single("FREE f\u{200b}ree Free"), ["free"]);
    assert_eq!(single("order 48213 and 99001, a b"), ["#5", "and", "order"]);
    assert_eq!(single("abc123def"), ["abc#3def"]);
    assert_eq!(single("\u{c9}T\u{c9} e\u{301}te\u{301}"), ["\u{e9}t\u{e9}"]);
    let longest = "x".repeat(SPAM_WORD_MAX_CHARACTERS);
    assert_eq!(single(&longest), [longest.as_str()]);
    assert_eq!(single(&format!("{longest}y")), ["~0"]);
    assert_eq!(single(&longest.repeat(4)), ["~2"]);
}

/// Another way to write what looks the same is no way past what was learned.
#[test]
fn what_looks_the_same_is_the_same() {
    let mail = |name: &str, text: &str| {
        let head = "Content-Type: text/plain; charset=utf-8";
        numbers(&tokens_of(&format!(
            "From: {name} <a@example.org>\n{head}\n\n{text}"
        )))
    };
    let plain = mail("caf\u{e9}", "buy viagra caf\u{e9}");
    for (name, text) in [
        ("cafe\u{301}", "buy viagra cafe\u{301}"),
        (
            "caf\u{e9}",
            "buy \u{ff56}\u{ff49}\u{ff41}\u{ff47}\u{ff52}\u{ff41} caf\u{e9}",
        ),
        ("\u{1d41c}af\u{e9}", "\u{1d41b}uy viagra caf\u{e9}"),
    ] {
        assert_eq!(mail(name, text), plain, "{text}");
    }
    // The kana of half its width are those of a whole one.
    assert_eq!(single("\u{ff76}\u{ff85}"), single("\u{30ab}\u{30ca}"));
}

/// A character that stands for many makes no more words than a text has room for, and
/// there is memory for them.
#[test]
fn the_words_that_are_read_are_bounded() {
    for text in [
        "\u{fdfa}",
        "\u{3300}",
        "ab ",
        "\u{4e00}\u{4e8c}",
        "\u{fdfa} \u{3300}",
    ] {
        let text = text.repeat(SPAM_SHOWN_TEXT_MAX_BYTES / text.len());
        let mut words = Words::default();
        words.read(&text, &mut || true).expect("nothing stopped it");
        assert!(
            words.places.len() <= SPAM_WORDS_READ_MAX + 1,
            "{}",
            words.places.len()
        );
        assert!(words.text.len() <= WORDS_MAX_BYTES + 4 * SPAM_WORD_MAX_CHARACTERS);
        let mail = format!("Content-Type: text/plain; charset=utf-8\n\n{text}");
        let message = tabellarius_mime::read(mail.as_bytes());
        let content = Content::of(&message, mail.as_bytes());
        let memory = Tokens::memory_to_make(&message, &content);
        let taken = words.text.capacity()
            + words.places.capacity() * size_of::<Range<usize>>()
            + words.places.len() * SPAM_TOKEN_WINDOW * (size_of::<Found>() + size_of::<u64>() + 1);
        assert!(memory > taken, "{memory}, {taken}");
        assert!(memory < 10_000_000, "{memory}");
    }
    let mut short = Words::default();
    short.read("a few words", &mut || true).expect("read");
    let message = tabellarius_mime::read(b"\na few words");
    let content = Content::of(&message, b"\na few words");
    assert!(Tokens::memory_to_make(&message, &content) < 200_000);
}

#[test]
fn a_word_goes_with_those_after_it_in_the_window() {
    let expected = [
        "buy",
        "buy pills",
        "buy cheap",
        "cheap",
        "cheap now",
        "cheap pills",
        "now",
        "pills",
        "pills now",
    ];
    assert_eq!(
        words("buy cheap pills now"),
        expected.map(str::to_owned).into()
    );
    // How far apart they are counts.
    let (near, far) = (tokens_of("\nbuy pills"), tokens_of("\nbuy cheap pills"));
    let pair = |tokens: &Tokens| {
        let mut pairs = tokens.seen.iter();
        let pair = pairs.find(|seen| seen.words.as_deref() == Some("buy pills"));
        pair.expect("the pair").token
    };
    assert_ne!(pair(&near), pair(&far));
}

#[test]
fn a_script_without_spaces_is_read_by_two_characters() {
    assert_eq!(
        single("\u{514d}\u{8d39}\u{8bfe}\u{7a0b} ok"),
        [
            "ok",
            "\u{514d}\u{8d39}",
            "\u{8bfe}\u{7a0b}",
            "\u{8d39}\u{8bfe}"
        ]
    );
}

#[test]
fn what_is_hidden_is_no_word() {
    let page = "Content-Type: text/html\n\n<p>shown<p style=display:none>lunch meeting";
    let tokens = tokens_of(page);
    let words: Vec<_> = tokens
        .seen
        .iter()
        .filter_map(|it| it.words.as_deref())
        .collect();
    assert_eq!(words, ["shown"]);
}

#[test]
fn a_forged_author_is_somebody_else() {
    let mail = "From: Friend <friend@example.org>\n\n";
    let of = |proof| numbers(&tokens_with(mail, &Facts::new(), proof));
    let (forged, aligned) = (of(AuthorProof::NotAligned), of(ALIGNED));
    assert_eq!(aligned.len(), 3);
    assert!(aligned.iter().all(|token| !forged.contains(token)));
    // Imported mail speaks for the mail that comes.
    assert_eq!(of(AuthorProof::Undetermined), aligned);
}

#[test]
fn only_the_headers_of_the_list_count() {
    let mail = |others: &str| {
        let from = "From: a@example.org\nX-Mailer: Writer 1.2\nList-Id: News <n.example.org>\n";
        numbers(&tokens_of(&format!("{others}{from}\ntext")))
    };
    let plain = mail("");
    let ignored = mail(
        "Received: from here\nTo: b@example.net\nDate: Fri, 25 Dec 2026 10:00:00 +0000\n\
         Message-ID: <1@example.org>\nX-Spam-Status: Yes, score=15\nReply-To: b@example.org\n",
    );
    assert_eq!(plain, ignored);
    assert_eq!(mail("Reply-To: b@example.net\n").len(), plain.len() + 1);
    // What changes with each letter, or with each version, is not in them.
    let later = "From: a@example.org\nX-Mailer: Writer 3.4\nList-Id: More <n.example.org>\n\ntext";
    assert_eq!(numbers(&tokens_of(later)), plain);
}

fn long_mail(count: usize) -> String {
    let word = |number: usize| {
        let letters = [number / 676, number / 26 % 26, number % 26];
        letters
            .map(|it| char::from(b'a' + u8::try_from(it).expect("a letter")))
            .iter()
            .collect()
    };
    let words: Vec<String> = (0..count).map(word).collect();
    format!("From: a@example.org\n\n{}", words.join(" "))
}

#[test]
fn a_long_message_keeps_a_place_for_all_but_its_words() {
    let mut facts = Facts::new().picture_hash(&[0; 3]);
    for number in 0..400 {
        facts = facts
            .link_domain(&format!("{number}.io"))
            .token(&format!("t{number}"));
    }
    let tokens = tokens_with(&long_mail(5_000), &facts, ALIGNED);
    assert_eq!(tokens.len(), SPAM_TOKENS_PER_MESSAGE_MAX);
    assert_eq!(of_kind(&tokens, Kind::AuthorDomain), 1);
    assert_eq!(of_kind(&tokens, Kind::Link), SPAM_TOKENS_OF_LINKS_MAX);
    assert_eq!(
        of_kind(&tokens, Kind::Structure),
        SPAM_TOKENS_OF_STRUCTURE_MAX
    );
    // One of another version than this build knows is none.
    assert!(tokens.pictures().is_empty());
    let numbers = numbers(&tokens);
    assert!(numbers.is_sorted_by(|one, other| one < other));
    assert!(numbers.iter().all(|&token| token < 1 << (8 * TOKEN_BYTES)));
}

/// The words of a long message are the first, and others that a change elsewhere
/// does not move.
#[test]
fn two_copies_of_a_long_message_keep_the_same_words() {
    let mail = long_mail(5_000);
    let kept = numbers(&tokens_of(&mail));
    assert_eq!(kept.len(), SPAM_TOKENS_PER_MESSAGE_MAX);
    assert_eq!(numbers(&tokens_of(&mail)), kept);
    let start = numbers(&tokens_of(&long_mail(150)));
    assert!(start.iter().all(|token| kept.contains(token)));
    let other = numbers(&tokens_of(&format!("{mail} one more thing")));
    let shared = other.iter().filter(|token| kept.contains(token)).count();
    assert!(shared + 10 > SPAM_TOKENS_PER_MESSAGE_MAX, "{shared}");
}

/// Of the words past the start those with the lowest hash stay: nobody without the key
/// can tell which.
#[test]
fn the_words_past_the_start_are_drawn_by_their_hash() {
    let mail = long_mail(5_000);
    let all = |mail: &str| {
        let words = mail.split("\n\n").nth(1).expect("a text").split(' ');
        let words: Vec<_> = words.map(str::to_owned).collect();
        // Each piece is short enough to keep all its words.
        let pieces = words
            .chunks(100)
            .map(|piece| format!("\n{}", piece.join(" ")));
        pieces
            .flat_map(|piece| numbers(&tokens_of(&piece)))
            .collect::<BTreeSet<_>>()
    };
    let kept: BTreeSet<_> = numbers(&tokens_of(&mail)).into_iter().collect();
    let start: Vec<&str> = mail.split(' ').take(300).collect();
    let start: BTreeSet<_> = numbers(&tokens_of(&start.join(" "))).into_iter().collect();
    let highest = kept.difference(&start).max().expect("some are drawn");
    let left_out = all(&mail).into_iter().filter(|it| !kept.contains(it));
    let left_out: Vec<_> = left_out.collect();
    assert!(left_out.len() > 5_000);
    assert!(left_out.iter().all(|it| it > highest), "{highest}");
}

#[test]
fn the_kinds_and_the_key_make_other_tokens() {
    let mut codes = BTreeSet::new();
    let kinds = [
        Kind::Word,
        Kind::Pair,
        Kind::AuthorAddress,
        Kind::AuthorDomain,
        Kind::AuthorName,
        Kind::ReplyTo,
        Kind::List,
        Kind::Program,
        Kind::Charset,
        Kind::Link,
        Kind::Structure,
    ];
    assert!(kinds.iter().all(|kind| codes.insert(kind.code()[0])));
    let facts = Facts::new().link_domain("example.org").token("example.org");
    assert_eq!(tokens_with("\n", &facts, ALIGNED).len(), 2);

    let mail = b"\nsome words";
    let message = tabellarius_mime::read(mail);
    let content = Content::of(&message, mail);
    let said = Said {
        message: &message,
        bytes: mail,
        content: &content,
        facts: &Facts::new(),
        proof: ALIGNED,
    };
    let other = |data: &[u8]| sign(&[data, b"other"].concat());
    let with = |sign: Sign<'_>| Tokens::of(&said, sign, &mut || true).map(|it| numbers(&it));
    let (one, two) = (with(&sign).expect("made"), with(&other).expect("made"));
    assert!(one.iter().all(|token| !two.contains(token)));
    // It stops where it is told.
    assert!(Tokens::of(&said, &sign, &mut || false).is_none());
}

#[test]
fn no_debug_form_shows_them() {
    let tokens = tokens_of("From: friend@example.org\nSubject: secret\n\nwords");
    assert_eq!(
        format!("{tokens:?}"),
        "Tokens { tokens: 5, pictures: 0, .. }"
    );
}
