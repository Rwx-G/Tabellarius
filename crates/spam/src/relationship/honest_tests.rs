//! Honest authors who look like somebody else, for accounts that know nobody, a few people
//! and very many. The rule: with all the points that honest mail may have for anything
//! else, learned words among them, and no proof of its author, none is in Junk.

use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

use super::*;
use crate::SenderAuthentication;
use crate::content::joined_tests::messages;

/// Those of an ordinary day, beside Ann Smith of `supplier.example`, the Hosted domain
/// `example.org` and [`people`].
pub(crate) const AUTHORS: &[(&str, &str)] = &[
    ("a stranger", "Bob Miller <bob@shop.example>"),
    ("no name", "bob@shop.example"),
    (
        "a colleague at a private address",
        "Paul Bernard <paulb75@gmail.com>",
    ),
    (
        "a colleague by a tracker",
        "\"Paul Bernard (Tickets)\" <tickets@tickets.example>",
    ),
    (
        "a contact at a new provider",
        "Ann Smith <ann.smith@orange.fr>",
    ),
    ("a namesake", "Ann Smith <ann@university.example>"),
    ("a list", "Ann Smith via Team <team@lists.example>"),
    (
        "a list with the address",
        "\"ann@supplier.example via Team\" <team@lists.example>",
    ),
    ("a helpdesk", "ACME Helpdesk <help@acme.example>"),
    ("nobody", "No Reply <noreply@acme.example>"),
    (
        "a shared file",
        "\"Paul Bernard (via Drive)\" <drive@share.example>",
    ),
    ("the reader elsewhere", "Marie Martin <mm1980@free.fr>"),
    ("another ending", "Sales <sales@example.com>"),
    ("another ending of a contact", "Ann Smith <ann@supplier.fr>"),
    ("a longer name", "Ann Smith <ann@supplier-group.example>"),
    ("a subdomain", "Ann Smith <ann@mail.supplier.example>"),
    ("a short name", "Li Wu <li@wu.example>"),
    ("one word", "Jo <jo@short.example>"),
    (
        "Arabic",
        "\u{645}\u{62d}\u{645}\u{62f} \u{639}\u{644}\u{64a} <m@arab.example>",
    ),
    (
        "Greek",
        "\u{39d}\u{3af}\u{3ba}\u{3bf}\u{3c2} \u{3a0}\u{3b1}\u{3c0}\u{3c0}\u{3ac}\u{3c2} <n@greek.example>",
    ),
    (
        "Cyrillic",
        "\u{418}\u{432}\u{430}\u{43d} \u{41f}\u{435}\u{442}\u{440}\u{43e}\u{432} <i@rus.example>",
    ),
    ("Chinese", "\u{738b}\u{5c0f}\u{660e} <w@cn.example>"),
    (
        "Hindi",
        "\u{930}\u{93e}\u{92e} \u{915}\u{941}\u{92e}\u{93e}\u{930} <r@in.example>",
    ),
    (
        "an accent in a domain",
        "Max Muster <max@b\u{fc}cher.example>",
    ),
    (
        "a domain in Cyrillic",
        "\u{418}\u{432}\u{430}\u{43d} <i@\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.example>",
    ),
    (
        "a domain in Japanese",
        "\u{5e97} <a@\u{65e5}\u{672c}abc.example>",
    ),
    (
        "the other spelling of a contact",
        "Zoe Blanc <zoe@\u{153}uvre.example>",
    ),
    (
        "the other spelling in Danish",
        "Lars Holm <lars@c\u{e6}sar.example>",
    ),
    ("the contact, forwarded", "Ann Smith <ann@supplier.example>"),
    ("a provider", "ACME <news@acme.com.mailer.example>"),
    (
        "a house that looks alike",
        "Bob Miller <bob@modem-office.example>",
    ),
    (
        "a first name of a contact",
        "Marie at Example <marie@news.example>",
    ),
    ("a part of a house", "Human Resources <hr@bank.example>"),
    (
        "another name in Hindi",
        "\u{930}\u{940}\u{92e}\u{93e} \u{915}\u{941}\u{92e}\u{93e}\u{930}\u{940} <r2@in.example>",
    ),
];

/// Those whose reader is told of a name, an address or a domain when nobody else is in the
/// books than Ann. A name nobody shares is told of nobody.
const WARNED: [&str; 10] = [
    "a colleague at a private address",
    "a colleague by a tracker",
    "a contact at a new provider",
    "a namesake",
    "a list with the address",
    "a shared file",
    "the reader elsewhere",
    "another ending of a contact",
    "a longer name",
    "a subdomain",
];

/// `count` people with names many have, and three more whose domains or names an honest
/// author has in another spelling, unless there is nobody.
pub(crate) fn people(count: usize) -> Vec<(String, String)> {
    const FIRST: [&str; 25] = [
        "Marie", "Jean", "Pierre", "Anna", "Paul", "Lucie", "Ahmed", "Fatima", "Wei", "Ivan",
        "Olga", "Sofia", "Luis", "Carlos", "Emma", "Hugo", "Lea", "Louis", "Alice", "Tom", "Nina",
        "Omar", "Sara", "Yuki", "Karim",
    ];
    const LAST: [&str; 40] = [
        "Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit", "Durand", "Leroy",
        "Moreau", "Simon", "Laurent", "Michel", "Garcia", "David", "Bertrand", "Roux", "Vincent",
        "Fournier", "Morel", "Girard", "Andre", "Lefebvre", "Mercier", "Dupont", "Lambert",
        "Bonnet", "Francois", "Martinez", "Smith", "Miller", "Brown", "Jones", "Meyer", "Weber",
        "Schulz", "Rossi", "Russo", "Novak", "Silva",
    ];
    const HOSTS: [&str; 8] = [
        "gmail.com",
        "orange.fr",
        "outlook.com",
        "free.fr",
        "acme-paris.example",
        "dupont-associes.example",
        "modern-office.example",
        "oeuvre.example",
    ];
    const MORE: [&str; 5] = ["Junior", "Senior", "Neveu", "Leblanc", "Lenoir"];
    let mut people: Vec<_> = (0..count)
        .map(|number| {
            let (first, last) = (FIRST[number % 25], LAST[number / 25 % 40]);
            let host = match number % 3 {
                0 => format!("firm{number}.example"),
                _ => HOSTS[number % 8].to_owned(),
            };
            let more = match number {
                0..1_000 => String::new(),
                _ => format!(" {}", MORE[number % 5]),
            };
            let address = format!("{first}.{last}{number}@{host}");
            (format!("{first} {last}{more}"), address)
        })
        .collect();
    if count > 0 {
        let others = [
            ("Zoe Blanc", "zoe@oeuvre.example"),
            ("Lars Holm", "lars@caesar.example"),
            (
                "\u{930}\u{93e}\u{92e} \u{915}\u{941}\u{92e}\u{93e}\u{930}",
                "x@hindi.example",
            ),
        ];
        people.extend(others.map(|(name, address)| (name.to_owned(), address.to_owned())));
    }
    people
}

/// The `From` of the honest mail of the corpora, each under the name of one of `people`
/// as well, when there are any.
fn authors_of_the_corpora(people: &[(String, String)]) -> Vec<String> {
    let texts = [
        messages("corpus/ham"),
        messages("relationship_corpus/honest"),
    ];
    let texts = texts.into_iter().flat_map(|side| side.into_values());
    let authors = texts.filter_map(|bytes| header_texts(&bytes, "From").pop());
    let authors: Vec<_> = authors.map(|from| from.trim().to_owned()).collect();
    assert!(authors.len() > 80);
    let mut all = authors.clone();
    for (at, from) in authors.iter().enumerate().take(people.len()) {
        let address = from
            .rsplit_once('<')
            .map_or(&**from, |(_, address)| address);
        let address = address.trim_end_matches('>');
        all.push(format!("{} <{address}>", people[at * 7 % people.len()].0));
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn no_honest_author_is_in_junk_however_many_the_account_knows() {
    let mut warned: Vec<&str> = Vec::new();
    for size in [0, 20, 500, 20_000] {
        let site = site(&format!("honest-{size}")).await;
        let people = people(size);
        writes_to(&site, &people, AT).await;
        let named = AUTHORS.iter().map(|&(what, from)| (what, from.to_owned()));
        let others = authors_of_the_corpora(&people);
        let others = others.into_iter().map(|from| ("the corpora", from));
        for (what, from) in named.chain(others) {
            for (proof, missing) in [
                (PROVED, Score::ZERO),
                (FORGED, SenderAuthentication::IN_DOUBT),
            ] {
                for (taken, learned) in [(0, 0), (100, 0), (250, 49), (400, 49), (0, 490)] {
                    let taken = Score::hundredths(taken);
                    let ordinary = ServerReport::new().signal("locked-file", taken, None);
                    let learned = Judgement {
                        points: Score::hundredths(learned),
                        ..Judgement::default()
                    };
                    let proof = ServerReport::new().author_proof(proof);
                    let mut findings = ServerFindings::default();
                    findings.add("files", Ok(ordinary));
                    findings.add("proof", Ok(proof.signal("missing", missing, None)));
                    let text = format!("From: {from}\r\n\r\nHello").into_bytes();
                    let mail = letter(text, LATER);
                    let record = judge_beside(&site, mail, findings, learned).await;
                    let score = record.score;
                    let junk = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
                    assert!(score < junk, "{what}, {from}, of {size}: {score}");
                    let is_first = |told: &Warning| {
                        [Warning::FirstFromTheAddress, Warning::FirstFromTheDomain].contains(told)
                    };
                    let is_warned = !record.facts.warnings().iter().all(is_first);
                    if size == 0 && is_warned && what != "the corpora" && !warned.contains(&what) {
                        warned.push(what);
                    }
                    // Nobody is told of a person for a part of a house, or for who only
                    // seems to have their name.
                    if ["a part of a house", "another name in Hindi"].contains(&what) {
                        assert!(!is_warned, "{what}, of {size}");
                    }
                }
            }
        }
    }
    assert_eq!(warned, WARNED);
}
