use std::collections::BTreeSet;

use super::*;

/// The services that `install_type` asks when nothing was set.
fn on(install_type: InstallType, has_key: bool) -> Vec<&'static str> {
    let on =
        |service: &&Service| service.standing(install_type, Switch::Auto, has_key) == Standing::On;
    Service::CATALOG
        .iter()
        .filter(on)
        .map(Service::name)
        .collect()
}

#[test]
fn what_is_on_at_first_is_what_the_terms_make_free() {
    for install_type in InstallType::ALL {
        let free: Vec<&str> = Service::CATALOG
            .iter()
            .filter(|service| service.allowed(install_type) == Allowed::Free)
            .map(Service::name)
            .collect();
        assert_eq!(on(install_type, false), free, "{install_type}");
        assert!(!free.is_empty(), "{install_type}");
    }
    let (personal, organization) = (
        on(InstallType::Personal, false),
        on(InstallType::Organization, false),
    );
    assert!(organization.len() < personal.len());
    assert!(organization.iter().all(|name| personal.contains(name)));
}

const GUIDE: &str = include_str!("../../../../../docs/operations/reputation-services.md");

#[test]
fn a_key_opens_what_needs_one_but_not_what_a_free_one_does_not_cover() {
    for service in Service::CATALOG {
        for install_type in InstallType::ALL {
            let standing = |switch, has_key| service.standing(install_type, switch, has_key);
            let (without, with) = match service.allowed(install_type) {
                Allowed::Free => (Standing::On, Standing::On),
                Allowed::WithKey => (Standing::Off, Standing::On),
                Allowed::PaidKey | Allowed::No => (Standing::Off, Standing::Off),
            };
            let name = service.name();
            assert_eq!(standing(Switch::Auto, false), without, "{name}");
            assert_eq!(standing(Switch::Auto, true), with, "{name}");
            for has_key in [false, true] {
                assert_eq!(standing(Switch::Off, has_key), Standing::Off, "{name}");
            }
            assert_eq!(standing(Switch::On, true), Standing::On, "{name}");
            let is_public = service.public_zone.is_some();
            let expected = if is_public {
                Standing::On
            } else {
                Standing::WithoutKey
            };
            assert_eq!(standing(Switch::On, false), expected, "{name}");
            // What is on can be asked.
            assert_eq!(service.zone(None).is_some(), is_public, "{name}");
        }
    }
}

#[test]
fn each_entry_is_complete() {
    let mut names = BTreeSet::new();
    let mut settings = BTreeSet::new();
    for service in Service::CATALOG {
        let name = service.name();
        assert!(names.insert(name), "{name} is there twice");
        assert!(settings.insert(service.setting), "{name}");
        let words = name.replace('-', "_");
        assert_eq!(service.setting, format!("reputation.{words}"));
        assert_eq!(Service::named(name), Some(service));

        for url in [service.terms_url, service.removal] {
            assert!(url.starts_with("https://"), "{name}: {url}");
        }
        let date: Vec<&str> = service.read_on.split('-').collect();
        assert_eq!(
            date.iter().map(|part| part.len()).collect::<Vec<_>>(),
            [4, 2, 2]
        );
        assert!(date.concat().bytes().all(|byte| byte.is_ascii_digit()));
        for text in [service.terms, service.confidence] {
            assert!(!text.trim().is_empty(), "{name}");
        }

        assert!(!service.asked.is_empty(), "{name} is asked nothing");
        let kinds: BTreeSet<Asked> = service.asked.iter().map(|(asked, _)| *asked).collect();
        assert_eq!(kinds.len(), service.asked.len(), "{name}");
        for (asked, test) in service.asked {
            assert_eq!(service.self_test(*asked), Some(*test));
            assert_ne!(test.listed.text, test.clean.text, "{name} {asked}");
            // An entry of ours can only be one nobody lists.
            assert_ne!(test.listed.source, Source::Ours, "{name} {asked}");
        }
        let has_zone = service.public_zone.is_some() || service.keyed_zone.is_some();
        assert!(has_zone, "{name} has no zone");
        let is_keyed = service.keyed_zone.is_some();
        for install_type in InstallType::ALL {
            match service.allowed(install_type) {
                Allowed::Free => assert!(service.public_zone.is_some(), "{name}"),
                Allowed::WithKey | Allowed::PaidKey => assert!(is_keyed, "{name}"),
                Allowed::No => {}
            }
        }
    }
    for provider in Provider::ALL {
        let gives = |service: &Service| {
            service
                .keyed_zone
                .is_some_and(|zone| zone.provider == provider)
        };
        assert!(Service::CATALOG.iter().any(gives), "{provider}");
        assert_eq!(provider.secret(), format!("reputation.key.{provider}"));
    }
}

#[test]
fn each_code_is_read_as_the_catalog_says() {
    for service in Service::CATALOG {
        let (name, codes) = (service.name(), service.codes);
        let mut seen = BTreeSet::new();
        for code in codes.listings {
            assert!(
                code.address.is_loopback() && seen.insert(code.address),
                "{name}"
            );
            assert_eq!(codes.read(code.address), Reading::Listed(code.class));
            assert!(!code.meaning.is_empty(), "{name}");
        }
        for refusal in codes.refusals {
            assert!(refusal.address.is_loopback() && seen.insert(refusal.address));
            assert_eq!(
                codes.read(refusal.address),
                Reading::Refused(refusal.meaning)
            );
        }
        for bit in codes.bits {
            assert_eq!(bit.bit.count_ones(), 1, "{name}");
            let address = Ipv4Addr::new(127, 0, 0, bit.bit);
            assert!(seen.insert(address), "{name}");
            assert_eq!(codes.read(address), Reading::Listed(bit.class), "{name}");
        }
        assert!(codes.highest().is_some(), "{name} lists nothing");
        for undocumented in [[127, 0, 0, 0], [127, 0, 9, 9], [192, 0, 2, 1]] {
            assert_eq!(codes.read(undocumented.into()), Reading::Undocumented);
        }
    }
}

#[test]
fn bits_add_up_and_one_that_is_unknown_spoils_the_code() {
    let surbl = Service::named("surbl").expect("there");
    let read = |octet| surbl.codes.read(Ipv4Addr::new(127, 0, 0, octet));
    assert_eq!(read(4 + 32), Reading::Listed(Class::Note));
    assert_eq!(read(4 + 64), Reading::Listed(Class::Low));
    assert_eq!(read(64 + 2), Reading::Undocumented);
    // Outside the network of the bits, the last octet means nothing.
    assert_eq!(
        surbl.codes.read(Ipv4Addr::new(127, 0, 1, 64)),
        Reading::Undocumented
    );
    let none = Codes {
        listings: &[],
        bits: &[],
        refusals: &[],
    };
    assert_eq!(
        none.read(Ipv4Addr::new(127, 0, 0, 2)),
        Reading::Undocumented
    );
    assert_eq!(none.highest(), None);
}

/// A code of the class `High` may refuse mail by itself. So its operator
/// recommends that for the whole list, or analyzed the file it is about: a
/// code that says less has another class.
#[test]
fn a_code_is_high_for_one_of_two_reasons() {
    for service in Service::CATALOG {
        let name = service.name();
        let listings = service.codes.listings;
        let is_high = |class: Class| class == Class::High;
        let bits = service.codes.bits;
        assert!(!bits.iter().any(|one| is_high(one.class)), "{name}");
        if !listings.iter().any(|one| is_high(one.class)) {
            continue;
        }
        let is_about_files = matches!(service.asked, [(Asked::File(_), _)]);
        for code in listings {
            let is_expected = !is_about_files || code.meaning.contains("analyzed as malware");
            assert_eq!(is_high(code.class), is_expected, "{name} {}", code.address);
        }
        let reason = if is_about_files {
            "the operator analyzed the files"
        } else {
            "the operator recommends to refuse mail on each of its parts"
        };
        assert!(service.confidence.starts_with(reason), "{name}");
    }
}

/// Losing one would have a refusal read as a code nobody documents at best,
/// and as a listing at worst.
#[test]
fn a_provider_refuses_with_the_same_codes_in_each_of_its_lists() {
    let is_of = |service: &Service, provider| {
        let keyed = service.keyed_zone;
        keyed.is_some_and(|keyed: KeyedZone| keyed.provider == provider)
    };
    for provider in Provider::ALL {
        let services = || Service::CATALOG.iter().filter(|one| is_of(one, provider));
        // A code beside its listings is one list's own.
        let shared: BTreeSet<BTreeSet<Ipv4Addr>> = services()
            .map(|service| {
                let near = |address: Ipv4Addr| address.octets()[..3].to_vec();
                let own: Vec<_> = service
                    .codes
                    .listings
                    .iter()
                    .map(|one| near(one.address))
                    .collect();
                let refusals = service.codes.refusals.iter().map(|one| one.address);
                refusals.filter(|one| !own.contains(&near(*one))).collect()
            })
            .collect();
        assert_eq!(shared.len(), 1, "{provider}: {shared:?}");
    }
    for service in Service::CATALOG {
        let (name, codes) = (service.name(), service.codes);
        // The first bit is the refusal of the lists that add bits up.
        if !codes.bits.is_empty() {
            let refused = codes.read(Ipv4Addr::LOCALHOST);
            assert!(matches!(refused, Reading::Refused(_)), "{name}");
        }
        for (asked, test) in service.asked {
            let by_bits = matches!(test.expected, Expected::Bits(_));
            assert_eq!(by_bits, !codes.bits.is_empty(), "{name} {asked}");
            if let Expected::Exactly(expected) = test.expected {
                for code in expected {
                    let read = codes.read(*code);
                    assert!(matches!(read, Reading::Listed(_)), "{name} {code}");
                }
            }
        }
    }
}

#[test]
fn a_list_of_domains_is_never_of_high_confidence() {
    for service in Service::CATALOG {
        if service.self_test(Asked::Domain).is_some() {
            assert!(
                service.codes.highest() < Some(Class::High),
                "{}",
                service.name()
            );
        }
    }
}

#[test]
fn a_key_is_one_label_of_the_zone_and_takes_the_place_of_the_public_one() {
    for service in Service::CATALOG {
        let name = service.name();
        assert_eq!(service.zone(None).as_deref(), service.public_zone, "{name}");
        let with_key = service.zone(Some("k3y"));
        let Some(keyed) = service.keyed_zone else {
            assert_eq!(with_key.as_deref(), service.public_zone, "{name}");
            continue;
        };
        let with_key = with_key.expect("a zone");
        assert_eq!(with_key.split_once('.'), Some(("k3y", keyed.after_key)));
        assert_ne!(Some(keyed.after_key), service.public_zone, "{name}");
    }
    // A key goes to the nameservers of the one who gave it.
    for provider in Provider::ALL {
        let keyed = Service::CATALOG.iter().filter_map(|one| one.keyed_zone);
        let domains: BTreeSet<Vec<&str>> = keyed
            .filter(|keyed| keyed.provider == provider)
            .map(|keyed| keyed.after_key.rsplit('.').take(2).collect())
            .collect();
        assert_eq!(domains.len(), 1, "{provider}: {domains:?}");
    }
}

#[test]
fn a_key_is_letters_and_digits_long_enough_to_be_told_from_a_word() {
    let of = |length| "k3Y".chars().cycle().take(length).collect::<String>();
    let (shortest, longest) = (Provider::KEY_MIN_CHARS, LABEL_MAX_BYTES);
    for length in [shortest, longest] {
        assert!(Provider::allows_key(&of(length)), "{length}");
        let told = Provider::describe_key();
        assert!(told.contains(&length.to_string()), "{told}");
    }
    for length in [0, shortest - 1, longest + 1] {
        assert!(!Provider::allows_key(&of(length)), "{length}");
    }
    for other in [".", " ", "-", "\n", "\u{e9}"] {
        let key = format!("{}{other}{}", of(shortest), of(shortest));
        assert!(!Provider::allows_key(&key), "{key:?}");
    }
    let guide = format!(
        "letters and digits, at least {} of them",
        Provider::KEY_MIN_CHARS
    );
    assert!(GUIDE.contains(&guide), "the guide is to say: {guide}");
}

#[test]
fn each_name_is_read_back() {
    for install_type in InstallType::ALL {
        assert_eq!(install_type.as_str().parse(), Ok(install_type));
    }
    for switch in Switch::ALL {
        assert_eq!(switch.as_str().parse(), Ok(switch));
    }
    for provider in Provider::ALL {
        assert_eq!(provider.as_str().parse(), Ok(provider));
    }
    assert_eq!("AUTO".parse::<Switch>(), Err(UnknownName));
}

/// What the Operator reads is what the server does.
#[test]
fn the_guide_shows_the_catalog() {
    let allowed = |service: &Service, install_type| match service.allowed(install_type) {
        Allowed::Free => "free",
        Allowed::WithKey => "with a key",
        Allowed::PaidKey => "with a paid key",
        Allowed::No => "no",
    };
    let rows = |start: &str| -> Vec<&str> {
        let table = GUIDE.lines().skip_while(|line| !line.starts_with(start));
        let rows = table.skip(2).take_while(|line| line.starts_with('|'));
        rows.collect()
    };
    let mut terms = Vec::new();
    let mut classes = Vec::new();
    let mut zones = Vec::new();
    let mut codes = Vec::new();
    for service in Service::CATALOG {
        let name = service.name();
        let asked: Vec<String> = service
            .asked
            .iter()
            .map(|(asked, _)| asked.to_string())
            .collect();
        let class = service.codes.highest().expect("a class");
        terms.push(format!(
            "| `{name}` | {} | {} | {} | [{}]({}) | {} |",
            asked.join(", "),
            allowed(service, InstallType::Personal),
            allowed(service, InstallType::Organization),
            service.terms,
            service.terms_url,
            service.read_on,
        ));
        classes.push(format!(
            "| `{name}` | {class} | {} | <{}> |",
            service.confidence, service.removal
        ));
        let public = service.public_zone.map(|zone| format!("`{zone}`"));
        let keyed = service.keyed_zone.map(|keyed| {
            let (key, provider) = ("<key>", keyed.provider);
            format!("`{key}.{}`, key of `{provider}`", keyed.after_key)
        });
        let none = || "none".to_owned();
        for (asked, test) in service.asked {
            let entry = |entry: TestEntry<'_>| {
                let source = match entry.source {
                    Source::Operator => "the operator",
                    Source::Rfc5782 => "RFC 5782",
                    Source::Ours => "ours",
                };
                format!("`{}` ({source})", entry.text)
            };
            let expected = match test.expected {
                Expected::Exactly(codes) => {
                    let codes: Vec<String> = codes.iter().map(Ipv4Addr::to_string).collect();
                    codes.join(", ")
                }
                Expected::Bits(bits) => format!("the bits of 127.0.0.{bits} at least"),
                Expected::AnyListing => "any listing".to_owned(),
            };
            zones.push(format!(
                "| `{name}` | {asked} | {} | {} | {} | {expected} | {} |",
                public.clone().unwrap_or_else(none),
                keyed.clone().unwrap_or_else(none),
                entry(test.listed),
                entry(test.clean),
            ));
        }
        for code in service.codes.listings {
            let Code {
                address,
                class,
                meaning,
            } = code;
            codes.push(format!("| `{name}` | {address} | {class} | {meaning} |"));
        }
        for Bit {
            bit,
            class,
            meaning,
        } in service.codes.bits
        {
            codes.push(format!("| `{name}` | bit {bit} | {class} | {meaning} |"));
        }
        for Refusal { address, meaning } in service.codes.refusals {
            codes.push(format!("| `{name}` | {address} | refusal | {meaning} |"));
        }
    }
    let tables = [
        ("| Service | Asked about | Personal", terms),
        ("| Service | Class |", classes),
        ("| Service | Asked about | Zone", zones),
        ("| Service | Code |", codes),
    ];
    let is_shown = |(start, expected): &(&str, Vec<String>)| rows(start) == *expected;
    let expected = tables.each_ref().map(|(_, rows)| rows.join("\n"));
    assert!(
        tables.iter().all(is_shown),
        "the tables are to be:\n{}",
        expected.join("\n\n")
    );
}
