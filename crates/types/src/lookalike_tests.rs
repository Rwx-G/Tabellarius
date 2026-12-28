use super::*;

fn domain(name: &str) -> DomainName {
    DomainName::parse_typed(name).unwrap_or_else(|_| panic!("{name} is a name"))
}

fn matches(one: &str, other: &str) -> bool {
    let of = |name| NameKey::of(name).unwrap_or_else(|| panic!("{name} has a key"));
    of(one) == of(other)
}

#[test]
fn a_name_is_the_same_however_it_is_written() {
    for other in [
        "MARTIN, Marie",
        "M\u{e1}rie  Martin",
        "Marie A. Martin",
        "Marie Martin (Sales)",
        "Marie Martin <marie@example.net>",
        "Marie Martin marie@example.net",
        "\u{41c}\u{430}r\u{456}\u{435} \u{41c}\u{430}rtin",
        "MARlE MARTlN",
        "Mar\u{200b}ie Martin",
        "\u{1d40c}arie Martin",
        "\u{ff2d}arie Martin",
        "M\u{e1}rie\u{a0}Martin",
        "\"Marie Martin\"",
        "(Marie Martin)",
        "Marie [Martin]",
        "[Marie] Martin",
        "\u{202e}nitraM eiraM",
        "\u{2067}\u{202e}nitraM eiraM\u{202c}\u{2069}",
        "Marie \u{202e}nitraM",
        "Mar\u{fff9}ie Mar\u{fffb}tin",
        "Mar\u{1}ie Martin",
        "Mar\u{90}ie Martin",
        "Mar\u{e000}ie Martin",
        "Mar\u{200a}ie Martin",
        "Marie\u{200a}Martin",
        "Mar\u{2800}ie Martin",
        "Marie Martin\u{4e36}",
        "Marie Martin \u{4e00}",
        "Marie Martin\u{4e28}",
        "Mrs Marie Martin",
        "MARTIN, Dr. Marie",
        "Prof. Dr. Marie Martin",
    ] {
        assert!(matches("Marie Martin", other), "{other}");
    }
    assert!(matches("S\u{f8}ren Berg", "Soren Berg"));
    assert!(matches(
        "\u{738b}\u{5c0f}\u{660e}",
        "\u{738b}\u{5c0f}\u{660e}"
    ));
}

/// Who writes a language does not take these for each other.
#[test]
fn a_name_in_another_script_is_compared_by_its_letters() {
    for (one, other) in [
        // Rama Kumara, and Rima Kumari.
        (
            "\u{930}\u{93e}\u{92e} \u{915}\u{941}\u{92e}\u{93e}\u{930}",
            "\u{930}\u{940}\u{92e}\u{93e} \u{915}\u{941}\u{92e}\u{93e}\u{930}\u{940}",
        ),
        // Tamil, with its vowels and without them.
        (
            "\u{ba4}\u{bae}\u{bbf}\u{bb4}\u{bcd} \u{b95}\u{bc1}\u{bae}\u{bbe}\u{bb0}\u{bcd}",
            "\u{ba4}\u{bae}\u{bb4} \u{b95}\u{bae}\u{bb0}",
        ),
        // Hebrew: a final nun and a vav, each a line.
        (
            "\u{5e8}\u{5d5}\u{5df} \u{5db}\u{5d4}\u{5df}",
            "\u{5e8}\u{5d5}\u{5d5} \u{5db}\u{5d4}\u{5d5}",
        ),
        // Thai.
        (
            "\u{e01}\u{e32}\u{e19} \u{e14}\u{e35}",
            "\u{e01}\u{e34}\u{e19} \u{e14}\u{e39}",
        ),
        // Kana: a voiced sound and one that is not.
        ("\u{5c71}\u{304c}\u{5ddd}", "\u{5c71}\u{304b}\u{5ddd}"),
    ] {
        assert!(!matches(one, other), "{one} {other}");
        assert!(matches(one, one));
    }
    // Points that may be left out: Hebrew ones, and those of Arabic.
    for (one, other) in [
        (
            "\u{5d3}\u{5b8}\u{5bc}\u{5d5}\u{5b4}\u{5d3} \u{5dc}\u{5d5}\u{5d9}",
            "\u{5d3}\u{5d5}\u{5d3} \u{5dc}\u{5d5}\u{5d9}",
        ),
        (
            "\u{645}\u{64f}\u{62d}\u{645}\u{62f} \u{639}\u{644}\u{64a}",
            "\u{645}\u{62d}\u{645}\u{62f} \u{639}\u{644}\u{64a}",
        ),
    ] {
        assert!(matches(one, other), "{one} {other}");
    }
}

/// The table of the ASCII characters gives what the whole of the work does.
#[test]
fn a_word_in_ascii_has_the_key_the_others_have() {
    let all: String = (0..128_u8).map(char::from).collect();
    for word in ["marie", "MARIE", "Rnar1e", "0'I|l", &all] {
        assert_eq!(word_key(word), look(word), "{word:?}");
    }
}

/// What is past the longest name of a contact counts for nothing, on either side.
#[test]
fn a_long_name_is_read_to_a_bound() {
    let long = format!("Marie Martin{}", " ".repeat(PIM_NAME_MAX_BYTES));
    assert!(matches(&format!("{long} Dupont"), "Marie Martin"));
    let far = format!("{long}ann@example.org");
    assert_eq!(addresses_in(&far).count(), 0);
}

/// An accent is one character with the small letter alone, or with the capital alone.
#[test]
fn a_letter_with_an_accent_is_one_letter_in_each_case() {
    for letter in ["i\u{307}", "I\u{307}", "h\u{331}", "H\u{331}"] {
        assert!(matches(&format!("{letter} Marie Martin"), "Marie Martin"));
        assert_eq!(NameKey::of(&format!("Marie {letter}")), None, "{letter}");
    }
}

#[test]
fn another_name_is_another() {
    for other in [
        "M. Martin",
        "Marie Martin-Dupont",
        "Marie Martin via List",
        "Marie Marin",
        "Marion Martin",
        "Marie",
        "Team",
    ] {
        assert_ne!(NameKey::of("Marie Martin"), NameKey::of(other), "{other}");
    }
}

#[test]
fn a_name_too_many_share_has_no_key() {
    for name in [
        "",
        "Marie",
        "M. Martin",
        "J. R.",
        "Support",
        "Customer Service",
        "Info Example",
        "\u{c9}quipe Example",
        "SUPP0RT Example",
        "\u{738b}\u{4f1f}",
        "marie@example.org",
        // A surname alone, of one syllable, and one of two.
        "\u{ae40}",
        "\u{c774}\u{c218}",
        "Human Resources",
        "HR Department",
        "La Poste",
        "Les Mutuelles",
        "The Company",
        "Mr Smith",
        "Dr. Marie",
        "- -",
        // Radicals, which are symbols of the Chinese script, and accents alone.
        "\u{2eae}\u{2eae}j\u{2eae}j\u{2eae}",
        "\u{301}\u{301} \u{301}\u{301}",
        "Marie \u{301}\u{301}",
    ] {
        assert_eq!(NameKey::of(name), None, "{name}");
    }
    assert!(ROLES.is_sorted() && ARTICLES.is_sorted() && TITLES.is_sorted());
}

#[test]
fn an_address_spells_a_name_when_it_has_two_words() {
    fn of(address: &str) -> Option<NameKey> {
        NameKey::of_address(&AddressKey::of(address).expect("a key"))
    }
    let marie = NameKey::of("Marie Martin");
    for address in ["marie.martin", "Martin_Marie", "marie-martin"] {
        assert_eq!(of(&format!("{address}@example.org")), marie, "{address}");
    }
    for address in [
        "marie",
        "m.martin",
        "marie.martin2",
        "marie.anne.martin",
        "customer.service",
        "human.resources",
        "la.poste",
        "front.desk",
        "marie+martin",
        "marie..martin",
    ] {
        assert_eq!(of(&format!("{address}@example.org")), None, "{address}");
    }
}

#[test]
fn the_addresses_in_a_name_are_found() {
    let ann = &["ann@example.org"][..];
    for (name, wanted) in [
        ("ann@example.org", ann),
        ("Ann <Ann@Example.org>", ann),
        ("'ann@example.org' via List", ann),
        ("Ann @ home", &[]),
        ("ann@localhost, bob@example.net.", &["bob@example.net"]),
        (
            "x@y.example ann@example.org",
            &["x@y.example", "ann@example.org"],
        ),
        ("ann@example.org, ann@example.org", ann),
        ("ann\u{ff20}example.org", ann),
        ("ann\u{fe6b}example.org", ann),
        ("ann\u{200b}@example\u{200b}.org", ann),
        ("ann@example.org|x", ann),
        ("ann@example.org/x", ann),
        ("mailto:ann@example.org-", ann),
        ("\u{ab}ann@example.org\u{bb}", ann),
        ("\u{201c}ann@example.org\u{2026}\u{201d}", ann),
        ("=ann@example.org=", ann),
        ("ann.b+c@example.org!", &["ann.b+c@example.org"]),
        ("\u{202e}gro.elpmaxe@nna", ann),
        (
            "a@a.example b@a.example c@a.example d@a.example e@a.example",
            &["a@a.example", "b@a.example", "c@a.example", "d@a.example"],
        ),
    ] {
        let found: Vec<_> = addresses_in(name).collect();
        let found: Vec<_> = found.iter().map(AddressKey::as_str).collect();
        assert_eq!(found, wanted, "{name}");
    }
}

#[test]
fn a_domain_that_looks_like_another_has_its_key() {
    let key = |name| DomainKey::of(&domain(name));
    for name in [
        "ex\u{430}mple.org",
        "exarnple.org",
        "examp1e.org",
        "mail.examp1e.org",
        "\u{435}\u{445}\u{430}mple.org",
    ] {
        assert_eq!(key(name), key("example.org"), "{name}");
    }
    assert_eq!(key("g00gle.example"), key("google.example"));
    for name in [
        "ex\u{e1}mple.org",
        "exmaple.org",
        "example.com",
        "example-shop.org",
        "example.org.example",
        "b\u{fc}cher.example",
    ] {
        assert_ne!(key(name), key("example.org"), "{name}");
    }
}

/// Two spellings of one word are no deceit: they are close.
#[test]
fn a_ligature_is_another_spelling() {
    for (one, other) in [
        ("c\u{e6}sar.example", "caesar.example"),
        ("\u{153}uvre.example", "oeuvre.example"),
    ] {
        let (one, other) = (domain(one), domain(other));
        assert_ne!(DomainKey::of(&one), DomainKey::of(&other), "{one}");
        let (one, other) = (ShownDomain::of(&one), ShownDomain::of(&other));
        assert!(one.is_close_to(&other) && other.is_close_to(&one));
    }
    // A letter that looks like another beside it is one.
    let of = |name| DomainKey::of(&domain(name));
    assert_eq!(of("c\u{e6}sar1.example"), of("c\u{e6}sarl.example"));
}

#[test]
fn a_domain_is_close_by_one_edit_of_a_long_label() {
    let close = |one, other| {
        let (one, other) = (domain(one), domain(other));
        let (one, other) = (ShownDomain::of(&one), ShownDomain::of(&other));
        let is_close = one.is_close_to(&other);
        assert_eq!(is_close, other.is_close_to(&one), "{one:?}");
        is_close
    };
    for name in [
        "ex\u{e1}mple.org",
        "exmaple.org",
        "ex-ample.org",
        "examplee.org",
        "exampla.org",
        "eexample.org",
        "mail.exmaple.org",
    ] {
        assert!(close(name, "example.org"), "{name}");
    }
    for name in [
        "example.org",
        "mail.example.org",
        "example.com",
        "example-shop.org",
        "example2.org",
        "exmpale.net",
        "exam.org",
        "elpmaxe.org",
        "xeample2.org",
        "xeamplf.org",
        "example.co.uk",
    ] {
        assert!(!close(name, "example.org"), "{name}");
    }
    assert!(!close("example3.org", "example2.org"));
    assert!(
        !close("short.org", "shorl.org"),
        "a short name has many neighbors"
    );
}

#[test]
fn a_label_mixes_scripts_when_no_language_does() {
    for name in [
        "\u{43f}p\u{438}\u{43c}ep.example",
        "p\u{430}ypal.example",
        "mail.p\u{430}ypal.example",
        "\u{3b1}lpha.example",
    ] {
        assert!(mixes_scripts(&domain(name)), "{name}");
    }
    for name in [
        "example.org",
        "b\u{fc}cher.example",
        "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.example",
        "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}-24.example",
        "\u{65e5}\u{672c}abc.example",
        "\u{30c6}\u{30b9}\u{30c8}\u{65e5}\u{672c}.example",
        "\u{d55c}\u{ad6d}shop.example",
        // Each label is of its own script.
        "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{65e5}\u{672c}",
    ] {
        assert!(!mixes_scripts(&domain(name)), "{name}");
    }
}

#[test]
fn the_names_before_the_ending_of_a_domain_are_found() {
    let of = |name| {
        let names = names_before(&domain(name));
        names.map(|name| name.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(of("example.org"), Vec::<String>::new());
    assert_eq!(of("shop.co.uk"), Vec::<String>::new());
    let trusted = "example.org";
    for name in [
        "example.org.shop.example",
        "mail.example.org.shop.example",
        "example.org.github.io",
        "www.example.org.pages.dev",
        "example.org.com.co",
        // Six labels before it, and not nine.
        "a.b.c.d.e.f.example.org.shop.example",
    ] {
        assert!(of(name).iter().any(|name| name == trusted), "{name}");
    }
    let far = "a.b.c.d.e.f.g.h.example.org.shop.example";
    assert!(!of(far).iter().any(|name| name == trusted));
    assert_eq!(of("www.example.co.uk.shop.example")[0], "www.example");
    let long = format!("{}shop.example", "a.b.".repeat(40));
    assert!(of(&long).len() < LOOKALIKE_LABELS_READ_MAX);
}

/// The data file is the one the table is made of, so this holds that the search in the
/// table finds each row.
#[test]
fn the_table_has_what_the_data_file_says() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/data/confusables.txt");
    let text = std::fs::read_to_string(file).expect("the data file");
    let [major, minor, update] = UNICODE_VERSION;
    assert!(text.contains(&format!("\n# Version: {major}.{minor}.{update}\n")));
    let character = |code: &str| {
        let code = u32::from_str_radix(code, 16).expect("a number");
        char::from_u32(code).expect("a character")
    };
    let mut rows = 0;
    for row in text.lines().filter(|row| row.contains(";\tMA\t")) {
        let mut fields = row.trim_start_matches('\u{feff}').split(';');
        let source = character(fields.next().expect("a source").trim());
        let target = fields.next().expect("a prototype").split_whitespace();
        let target: String = target.map(character).collect();
        assert_eq!(prototype(source), Some(target.as_str()), "{source:?}");
        assert_ne!(
            CATEGORIES.get(source),
            GeneralCategory::Unassigned,
            "{source:?}"
        );
        rows += 1;
    }
    assert_eq!(rows, SOURCES.len());
    assert_eq!(prototype('a'), None);
}

/// A skeleton looks like itself.
#[test]
fn a_skeleton_is_its_own() {
    for &source in &SOURCES {
        let once = skeleton(&source.to_string());
        assert_eq!(skeleton(&once), once, "{source:?}");
    }
}

#[test]
fn no_debug_form_shows_a_name() {
    let shown = format!(
        "{:?} {:?}",
        NameKey::of("Marie Martin").expect("a name"),
        DomainKey::of(&domain("example.org"))
    );
    let shown = shown.to_lowercase();
    assert!(!shown.contains("mar") && !shown.contains("example"));
}
