//! The entries of the catalog, in the order they are shown.

use std::net::Ipv4Addr;

use super::{
    Allowed, Asked, Bit, Class, Code, Codes, DigestForm, DomainForm, Expected, KeyedZone, Provider,
    Refusal, SelfTest, Service, Source, TestEntry,
};
use crate::egress::Egress;

const FOR_EACH_MESSAGE: &str = "for each message that comes in, and in its self-tests at the start and at intervals, while the service is on";
const FOR_EACH_FILE: &str = "for each file attached to a message that comes in, and in its self-tests at the start and at intervals, while the service is on";
const PEER: &str = "the address of the mail server that sends the message";
const DOMAINS: &str = "the domains found in the message";
const FILE_DIGEST: &str = "the SHA-256 digest of the file, never its name nor anything it holds";

const fn egress(
    name: &'static str,
    destination: &'static str,
    when: &'static str,
    discloses: &'static str,
) -> Egress {
    Egress {
        name,
        owner: "dns",
        destination,
        when,
        discloses,
    }
}

const fn code(address: [u8; 4], class: Class, meaning: &'static str) -> Code {
    let [a, b, c, d] = address;
    Code {
        address: Ipv4Addr::new(a, b, c, d),
        class,
        meaning,
    }
}

const fn bit(bit: u8, class: Class, meaning: &'static str) -> Bit {
    Bit {
        bit,
        class,
        meaning,
    }
}

const fn refusal(address: [u8; 4], meaning: &'static str) -> Refusal {
    let [a, b, c, d] = address;
    Refusal {
        address: Ipv4Addr::new(a, b, c, d),
        meaning,
    }
}

const fn entry(text: &'static str, source: Source) -> TestEntry<'static> {
    TestEntry { text, source }
}

/// The code of a listing where an operator has one alone (RFC 5782, section
/// 2.1).
const LISTED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// 127.0.0.2, 127.0.0.1 and the same mapped to IPv6, as lists hold them.
const LISTED_IPV4: &str = "2.0.0.127";
const CLEAN_IPV4: &str = "1.0.0.127";
const LISTED_IPV6: &str = "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0";
const CLEAN_IPV6: &str = "1.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0";

/// The one domain no list may hold (RFC 5782, section 5).
const CLEAN_DOMAIN: TestEntry<'static> = entry("invalid", Source::Rfc5782);

/// The entries section 5 of RFC 5782 asks an IPv4 list for.
const fn ipv4_test(
    [listed, clean]: [Source; 2],
    expected: Expected<'static>,
) -> (Asked, SelfTest<'static>) {
    let test = SelfTest {
        listed: entry(LISTED_IPV4, listed),
        expected,
        clean: entry(CLEAN_IPV4, clean),
    };
    (Asked::Ipv4, test)
}

/// The same for a list that also holds IPv6 addresses.
const fn ipv6_test(source: Source, expected: Expected<'static>) -> (Asked, SelfTest<'static>) {
    let test = SelfTest {
        listed: entry(LISTED_IPV6, source),
        expected,
        clean: entry(CLEAN_IPV6, Source::Rfc5782),
    };
    (Asked::Ipv6, test)
}

const fn domain_test(
    listed: TestEntry<'static>,
    expected: Expected<'static>,
    clean: TestEntry<'static>,
) -> (Asked, SelfTest<'static>) {
    let test = SelfTest {
        listed,
        expected,
        clean,
    };
    (Asked::Domain, test)
}

const SPAMHAUS_REFUSALS: &[Refusal] = &[
    refusal([127, 255, 255, 250], "the key is disabled"),
    refusal([127, 255, 255, 251], "the key is used against its terms"),
    refusal([127, 255, 255, 252], "the name of the zone is mistyped"),
    refusal(
        [127, 255, 255, 254],
        "the query came through a public or open resolver",
    ),
    refusal([127, 255, 255, 255], "too many queries"),
];

const SPAMHAUS_TERMS: &str = "Free for the non-commercial use of small and medium organizations, through a resolver of their own. Other use needs a key.";
const SPAMHAUS_TERMS_URL: &str = "https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/";
const SPAMHAUS_REMOVAL: &str = "https://check.spamhaus.org/";

const ABUSIX_TERMS: &str = "Needs a key, free for small businesses and non-profits up to 5,000 queries a day, to filter one's own mail alone.";
const ABUSIX_TERMS_URL: &str = "https://abusix.com/legal/product-terms/";
const ABUSIX_REMOVAL: &str = "https://lookup.abusix.com/";

const SEM_TERMS: &str = "Free. The operator asks for notice above 100,000 queries a day, and that the data only adds to a score.";
const SEM_TERMS_URL: &str = "https://spameatingmonkey.com/legal/disclaimer";
const SEM_REMOVAL: &str = "https://spameatingmonkey.com/lookup";
const SEM_CONFIDENCE: &str =
    "the terms ask that the data only adds to a score and refuses nothing by itself";

const ZEN: Service = Service {
    egress: egress(
        "spamhaus-zen",
        "the nameservers of Spamhaus, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        PEER,
    ),
    setting: "reputation.spamhaus_zen",
    asked: &[
        ipv4_test(
            [Source::Operator; 2],
            Expected::Exactly(&[
                Ipv4Addr::new(127, 0, 0, 2),
                Ipv4Addr::new(127, 0, 0, 4),
                Ipv4Addr::new(127, 0, 0, 10),
            ]),
        ),
        ipv6_test(Source::Rfc5782, Expected::AnyListing),
    ],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("zen.spamhaus.org"),
    keyed_zone: Some(KeyedZone {
        provider: Provider::Spamhaus,
        after_key: "zen.dq.spamhaus.net",
    }),
    personal: Allowed::Free,
    organization: Allowed::WithKey,
    terms: SPAMHAUS_TERMS,
    terms_url: SPAMHAUS_TERMS_URL,
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[
            code([127, 0, 0, 2], Class::High, "SBL: a source of spam"),
            code(
                [127, 0, 0, 3],
                Class::High,
                "CSS: a source of spam in small amounts",
            ),
            code([127, 0, 0, 4], Class::High, "XBL: a hijacked host"),
            code([127, 0, 0, 9], Class::High, "DROP: a hijacked network"),
            code(
                [127, 0, 0, 10],
                Class::High,
                "PBL: a network that sends no mail itself, says its provider",
            ),
            code(
                [127, 0, 0, 11],
                Class::High,
                "PBL: a network that sends no mail itself, says Spamhaus",
            ),
            code(
                [127, 0, 0, 30],
                Class::High,
                "BCL: a controller of a botnet",
            ),
        ],
        bits: &[],
        refusals: SPAMHAUS_REFUSALS,
    },
    confidence: "the operator recommends to refuse mail on each of its parts, with very few mistakes",
    removal: SPAMHAUS_REMOVAL,
};

const SPAMCOP: Service = Service {
    egress: egress(
        "spamcop",
        "the nameservers of SpamCop, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        PEER,
    ),
    setting: "reputation.spamcop",
    asked: &[ipv4_test(
        [Source::Rfc5782; 2],
        Expected::Exactly(&[LISTED]),
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("bl.spamcop.net"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::Free,
    terms: "Free, without a limit that was found on the site.",
    terms_url: "https://www.spamcop.net/fom-serve/cache/291.html",
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[code(
            [127, 0, 0, 2],
            Class::Low,
            "mail reported as spam comes from it",
        )],
        bits: &[],
        refusals: &[],
    },
    confidence: "the operator advises against refusing mail on it alone",
    removal: "https://www.spamcop.net/bl.shtml",
};

const PSBL: Service = Service {
    egress: egress(
        "psbl",
        "the nameservers of the Passive Spam Block List, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        PEER,
    ),
    setting: "reputation.psbl",
    asked: &[ipv4_test(
        [Source::Rfc5782; 2],
        Expected::Exactly(&[LISTED]),
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("psbl.surriel.com"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::Free,
    terms: "Free for anybody.",
    terms_url: "https://psbl.org/howto/",
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[code(
            [127, 0, 0, 2],
            Class::Low,
            "it sent mail to a spam trap",
        )],
        bits: &[],
        refusals: &[],
    },
    confidence: "one message to a spam trap lists an address, so mail servers of others are listed too",
    removal: "https://psbl.org/remove",
};

const SEM_BLACK: Service = Service {
    egress: egress(
        "sem-black",
        "the nameservers of Spam Eating Monkey, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        PEER,
    ),
    setting: "reputation.sem_black",
    asked: &[ipv4_test(
        [Source::Operator; 2],
        Expected::Exactly(&[LISTED]),
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("bl.spameatingmonkey.net"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::Free,
    terms: SEM_TERMS,
    terms_url: SEM_TERMS_URL,
    read_on: "2026-12-25",
    codes: Codes {
        listings: &[code(
            [127, 0, 0, 2],
            Class::Low,
            "it sent mail to a spam trap, or is listed by policy",
        )],
        bits: &[],
        refusals: &[],
    },
    confidence: SEM_CONFIDENCE,
    removal: SEM_REMOVAL,
};

const ABUSIX_COMBINED: Service = Service {
    egress: egress(
        "abusix-combined",
        "the nameservers of Abusix, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        PEER,
    ),
    setting: "reputation.abusix_combined",
    asked: &[
        ipv4_test([Source::Operator, Source::Rfc5782], Expected::AnyListing),
        ipv6_test(Source::Operator, Expected::AnyListing),
    ],
    domains: DomainForm::WithNamesBelow,
    public_zone: None,
    keyed_zone: Some(KeyedZone {
        provider: Provider::Abusix,
        after_key: "combined.mail.abusix.zone",
    }),
    personal: Allowed::WithKey,
    organization: Allowed::WithKey,
    terms: ABUSIX_TERMS,
    terms_url: ABUSIX_TERMS_URL,
    read_on: "2026-12-25",
    codes: Codes {
        listings: &[
            code([127, 0, 0, 2], Class::Low, "it sent mail to a spam trap"),
            code(
                [127, 0, 0, 3],
                Class::Low,
                "an address of very low reputation, or near one that sent mail to a spam trap",
            ),
            code(
                [127, 0, 0, 4],
                Class::Low,
                "a hijacked host, a proxy or a VPN",
            ),
            code(
                [127, 0, 0, 11],
                Class::Low,
                "its reverse DNS is a generic name",
            ),
            code([127, 0, 0, 12], Class::Low, "it has no reverse DNS"),
            code([127, 0, 0, 200], Class::Low, "listed by hand"),
        ],
        bits: &[],
        refusals: &[],
    },
    confidence: "it mixes sources of spam with addresses near them and generic names, which are no proof",
    removal: ABUSIX_REMOVAL,
};

const DBL: Service = Service {
    egress: egress(
        "spamhaus-dbl",
        "the nameservers of Spamhaus, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        DOMAINS,
    ),
    setting: "reputation.spamhaus_dbl",
    asked: &[domain_test(
        entry("dbltest.com", Source::Operator),
        Expected::Exactly(&[Ipv4Addr::new(127, 0, 1, 2)]),
        entry("example.com", Source::Operator),
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("dbl.spamhaus.org"),
    keyed_zone: Some(KeyedZone {
        provider: Provider::Spamhaus,
        after_key: "dbl.dq.spamhaus.net",
    }),
    personal: Allowed::Free,
    organization: Allowed::WithKey,
    terms: SPAMHAUS_TERMS,
    terms_url: SPAMHAUS_TERMS_URL,
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[
            code([127, 0, 1, 2], Class::Low, "a domain of spam"),
            code([127, 0, 1, 4], Class::Low, "a domain of phishing"),
            code([127, 0, 1, 5], Class::Low, "a domain of malware"),
            code(
                [127, 0, 1, 6],
                Class::Low,
                "a domain that controls a botnet",
            ),
            code(
                [127, 0, 1, 102],
                Class::Low,
                "an honest domain abused for spam",
            ),
            code([127, 0, 1, 103], Class::Low, "a redirector abused for spam"),
            code(
                [127, 0, 1, 104],
                Class::Low,
                "an honest domain abused for phishing",
            ),
            code(
                [127, 0, 1, 105],
                Class::Low,
                "an honest domain abused for malware",
            ),
            code(
                [127, 0, 1, 106],
                Class::Low,
                "an honest domain abused for a botnet",
            ),
        ],
        bits: &[],
        refusals: &[
            refusal([127, 0, 1, 255], "it was asked about an address"),
            SPAMHAUS_REFUSALS[0],
            SPAMHAUS_REFUSALS[1],
            SPAMHAUS_REFUSALS[2],
            SPAMHAUS_REFUSALS[3],
            SPAMHAUS_REFUSALS[4],
        ],
    },
    confidence: DOMAIN_CONFIDENCE,
    removal: SPAMHAUS_REMOVAL,
};

/// Why no list of domains is of high confidence.
const DOMAIN_CONFIDENCE: &str =
    "an honest message can name a listed domain, in a quote or in a warning about it";

const SURBL: Service = Service {
    egress: egress(
        "surbl",
        "the nameservers of SURBL, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        DOMAINS,
    ),
    setting: "reputation.surbl",
    asked: &[domain_test(
        entry("surbl-org-permanent-test-point.com", Source::Operator),
        // The FAQ documents 127.0.0.126, and 127.0.0.254 once a list has the
        // last bit, which CR now has: 254 is what came on 2026-12-24.
        Expected::Bits(126),
        CLEAN_DOMAIN,
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("multi.surbl.org"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::Free,
    terms: "Free below 1,000 users or 250,000 messages a day, and never as a part of a paid product.",
    terms_url: "https://www.surbl.org/usage-policy",
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[],
        bits: &[
            bit(4, Class::Note, "DM: a domain of disposable addresses"),
            bit(8, Class::Low, "PH: phishing"),
            bit(16, Class::Low, "MW: malware"),
            bit(32, Class::Note, "CT: a domain that counts clicks"),
            bit(64, Class::Low, "ABUSE: spam"),
            bit(128, Class::Low, "CR: a cracked site"),
        ],
        refusals: &[refusal(
            [127, 0, 0, 1],
            "the resolver of the host is blocked",
        )],
    },
    confidence: DOMAIN_CONFIDENCE,
    removal: "https://www.surbl.org/surbl-analysis",
};

const URIBL: Service = Service {
    egress: egress(
        "uribl",
        "the nameservers of URIBL, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        DOMAINS,
    ),
    setting: "reputation.uribl",
    // Its other test entry is an address, which it answers even to a
    // resolver it refuses to answer about domains.
    asked: &[domain_test(
        entry("test.uribl.com", Source::Operator),
        // What the page calls the value for now: the bits its lists have.
        Expected::Bits(14),
        CLEAN_DOMAIN,
    )],
    // The operator strips the names of hosts from what it adds, but for a few
    // domains that are abused a lot.
    domains: DomainForm::AsRegistered,
    public_zone: Some("multi.uribl.com"),
    keyed_zone: Some(KeyedZone {
        provider: Provider::Uribl,
        after_key: "df.uribl.com",
    }),
    personal: Allowed::Free,
    // Free for non-profits too, which an Organization may be or not: the
    // Install type does not say, and the switch does.
    organization: Allowed::WithKey,
    terms: "Free for non-commercial use in low volume, up to 100,000 queries a day, non-profits and schools included. Other use needs a paid key.",
    terms_url: "https://uribl.com/about.shtml",
    read_on: "2026-12-25",
    codes: Codes {
        listings: &[],
        bits: &[
            bit(2, Class::Low, "black: a domain of spammers"),
            bit(4, Class::Low, "grey: a domain found in bulk mail"),
            bit(
                8,
                Class::Note,
                "red: a young or unknown domain, listed by a program",
            ),
            bit(
                16,
                Class::Low,
                "gold: a domain of spammers not seen in mail yet",
            ),
            bit(
                32,
                Class::Low,
                "black_a: it leads to an address of spammers",
            ),
            bit(
                64,
                Class::Low,
                "black_ns: its nameserver is one of spammers",
            ),
            bit(
                128,
                Class::Low,
                "black_nsip: its nameserver has an address of spammers",
            ),
        ],
        refusals: &[refusal(
            [127, 0, 0, 1],
            "the resolver of the host is refused, for its volume or as a public one",
        )],
    },
    confidence: DOMAIN_CONFIDENCE,
    removal: "https://lookup.uribl.com/",
};

const SEM_URI: Service = Service {
    egress: egress(
        "sem-uri",
        "the nameservers of Spam Eating Monkey, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        DOMAINS,
    ),
    setting: "reputation.sem_uri",
    asked: &[domain_test(
        entry("_DNSBL_.test", Source::Operator),
        Expected::Exactly(&[LISTED]),
        entry("_DNSBLNEG_.test", Source::Operator),
    )],
    // The operator does not say: this form finds a domain under either.
    domains: DomainForm::AsRegistered,
    public_zone: Some("uribl.spameatingmonkey.net"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::Free,
    terms: SEM_TERMS,
    terms_url: SEM_TERMS_URL,
    read_on: "2026-12-25",
    codes: Codes {
        listings: &[code([127, 0, 0, 2], Class::Low, "a domain found in spam")],
        bits: &[],
        refusals: &[],
    },
    confidence: SEM_CONFIDENCE,
    removal: SEM_REMOVAL,
};

const ABUSIX_DOMAIN: Service = Service {
    egress: egress(
        "abusix-domain",
        "the nameservers of Abusix, through the resolvers of the host",
        FOR_EACH_MESSAGE,
        DOMAINS,
    ),
    setting: "reputation.abusix_domain",
    asked: &[domain_test(
        entry("reputation.test", Source::Operator),
        Expected::AnyListing,
        CLEAN_DOMAIN,
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: None,
    keyed_zone: Some(KeyedZone {
        provider: Provider::Abusix,
        after_key: "dblack.mail.abusix.zone",
    }),
    personal: Allowed::WithKey,
    organization: Allowed::WithKey,
    terms: ABUSIX_TERMS,
    terms_url: ABUSIX_TERMS_URL,
    read_on: "2026-12-25",
    codes: Codes {
        listings: &[
            code([127, 0, 1, 1], Class::Low, "a domain found in spam"),
            code(
                [127, 0, 1, 2],
                Class::Low,
                "a domain seen for the first time lately",
            ),
            code(
                [127, 0, 1, 3],
                Class::Low,
                "a domain a short link in spam leads to",
            ),
        ],
        bits: &[],
        refusals: &[],
    },
    confidence: DOMAIN_CONFIDENCE,
    removal: ABUSIX_REMOVAL,
};

const CYMRU_MHR: Service = Service {
    egress: egress(
        "cymru-mhr",
        "the nameservers of Team Cymru, through the resolvers of the host",
        FOR_EACH_FILE,
        FILE_DIGEST,
    ),
    setting: "reputation.cymru_mhr",
    asked: &[(
        Asked::File(DigestForm::HexInTwoLabels),
        SelfTest {
            listed: entry(
                "9b573bc2555d8d35e4a2e927cc14217e.b112f0725cb4ebff4878976a229fde45",
                Source::Operator,
            ),
            expected: Expected::Exactly(&[LISTED]),
            clean: entry(
                "00000000000000000000000000000000.00000000000000000000000000000000",
                Source::Ours,
            ),
        },
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: Some("hash.cymru.com"),
    keyed_zone: None,
    personal: Allowed::Free,
    organization: Allowed::No,
    terms: "Free for non-commercial use.",
    terms_url: "https://www.team-cymru.com/mhr",
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[code(
            [127, 0, 0, 2],
            Class::Low,
            "some antivirus products call the file malware",
        )],
        bits: &[],
        refusals: &[],
    },
    confidence: "it gathers the verdicts of antivirus products, and lists even the empty file",
    removal: "https://www.team-cymru.com/mhr",
};

const HBL: Service = Service {
    egress: egress(
        "spamhaus-hbl",
        "the nameservers of Spamhaus, through the resolvers of the host",
        FOR_EACH_FILE,
        FILE_DIGEST,
    ),
    setting: "reputation.spamhaus_hbl",
    asked: &[(
        Asked::File(DigestForm::Base32),
        SelfTest {
            // The digest of the EICAR test file.
            listed: entry(
                "E5NAEG57WZEJ4VGUOGEZ67NZ2FTD7RUV5QX6FIWEKOFKX5SR7UHQ._file",
                Source::Operator,
            ),
            expected: Expected::AnyListing,
            clean: entry(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA._file",
                Source::Ours,
            ),
        },
    )],
    domains: DomainForm::WithNamesBelow,
    public_zone: None,
    keyed_zone: Some(KeyedZone {
        provider: Provider::Spamhaus,
        after_key: "hbl.dq.spamhaus.net",
    }),
    personal: Allowed::PaidKey,
    organization: Allowed::PaidKey,
    terms: "Needs a paid key, which the free one of Spamhaus is not.",
    terms_url: "https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/030-datasets.html",
    read_on: "2026-12-24",
    codes: Codes {
        listings: &[
            code([127, 0, 3, 10], Class::High, "a file analyzed as malware"),
            code([127, 0, 3, 15], Class::Low, "a suspicious file"),
        ],
        bits: &[],
        refusals: &[
            refusal([127, 0, 3, 255], "it was asked about an address"),
            SPAMHAUS_REFUSALS[0],
            SPAMHAUS_REFUSALS[1],
            SPAMHAUS_REFUSALS[2],
            SPAMHAUS_REFUSALS[3],
            SPAMHAUS_REFUSALS[4],
        ],
    },
    confidence: "the operator analyzed the files it calls malware, and tells the suspicious ones apart",
    removal: SPAMHAUS_REMOVAL,
};

pub(super) const CATALOG: &[Service] = &[
    ZEN,
    SPAMCOP,
    PSBL,
    SEM_BLACK,
    ABUSIX_COMBINED,
    DBL,
    SURBL,
    URIBL,
    SEM_URI,
    ABUSIX_DOMAIN,
    CYMRU_MHR,
    HBL,
];
