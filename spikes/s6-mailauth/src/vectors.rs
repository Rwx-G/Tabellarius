//! RFC 9989 vectors: each one carries its DNS records, its message and the
//! outcome RFC 9989 gives for it. The authoritative zone is generated from
//! this table (`zone` subcommand), so a vector and its records cannot drift
//! apart.
//!
//! Every DMARC record carries `rua=mailto:<id>@...` unless the vector is
//! about a missing `rua`, so the record `mail-auth` applied is read back
//! from its first `rua` address.

/// One DNS resource record of a vector, relative to the `test.` zone.
pub struct Rr {
    pub name: &'static str,
    pub kind: RrKind,
    pub data: &'static str,
}

pub enum RrKind {
    /// One TXT character-string, quoted by the zone generator.
    Txt,
    /// TXT data written as in a zone file: several quoted
    /// character-strings in one record.
    TxtStrings,
    A,
    Mx,
    /// Not a record: the name becomes a zone of its own whose file does not
    /// exist, so Knot answers SERVFAIL for it and everything below it.
    ServFail,
}

/// The outcome RFC 9989 gives for a vector.
pub struct Expected {
    /// `pass`, `fail`, or `none` when DMARC does not apply.
    pub result: &'static str,
    /// The Domain Owner Assessment Policy selected (`p`, `sp` or `np` of the
    /// applied record, `t=y` applied); `None` when DMARC does not apply.
    pub policy: Option<&'static str>,
    /// The first `rua` address of the applied record.
    pub record: Option<&'static str>,
    /// Per mechanism: `pass` (aligned pass), `fail` (pass, not aligned),
    /// `none` (no pass).
    pub spf: &'static str,
    pub dkim: &'static str,
}

pub struct Vector {
    pub name: &'static str,
    /// The RFC 9989 rule the vector exercises.
    pub rule: &'static str,
    pub from: &'static str,
    pub mail_from: &'static str,
    /// The DKIM signing domain; its key record is generated.
    pub dkim: Option<&'static str>,
    pub zone: &'static [Rr],
    pub expected: Expected,
    /// The `_dmarc` names the author Tree Walk must query, in order, when
    /// the vector checks the walk itself. Compared for equality with the
    /// author walk the bridge saw: the DMARC-phase TXT lookups from the
    /// first one on, while each is `_dmarc.` over a suffix of the author
    /// domain with fewer labels than the one before. The walks for the
    /// SPF and DKIM domains, which follow, start over at more labels.
    pub walk: &'static [&'static str],
}

/// The MAIL FROM domain of every vector whose SPF identity is not meant to
/// align: SPF passes for it and it shares no Organizational Domain with
/// any author.
pub const UNALIGNED_SENDER: &str = "other.test";

/// The SMTP client address of every vector; every generated SPF record
/// authorizes it.
pub const CLIENT_IP: &str = "192.0.2.25";

pub const DKIM_SELECTOR: &str = "s6";

const fn txt(name: &'static str, data: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::Txt,
        data,
    }
}

const fn txt_strings(name: &'static str, data: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::TxtStrings,
        data,
    }
}

const fn servfail(name: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::ServFail,
        data: "",
    }
}

const fn a(name: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::A,
        data: "192.0.2.80",
    }
}

const fn mx(name: &'static str, data: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::Mx,
        data,
    }
}

const fn a_at(name: &'static str, data: &'static str) -> Rr {
    Rr {
        name,
        kind: RrKind::A,
        data,
    }
}

const fn fail(policy: &'static str, record: &'static str) -> Expected {
    Expected {
        result: "fail",
        policy: Some(policy),
        record: Some(record),
        spf: "fail",
        dkim: "none",
    }
}

/// RFC 9989 4.10.1 and 5.3.6: a DNS error during the walk means the
/// message neither passes nor fails, and no policy applies.
const DNS_ERROR: Expected = Expected {
    result: "temperror",
    policy: None,
    record: None,
    spf: "none",
    dkim: "none",
};

const NOT_APPLIED: Expected = Expected {
    result: "none",
    policy: None,
    record: None,
    spf: "none",
    dkim: "none",
};

const DEEP_AUTHOR: &str = "a.b.c.d.e.f.g.h.i.j.k.v02.test";

pub const VECTORS: &[Vector] = &[
    Vector {
        name: "v01-simple-org",
        rule: "B.4.1: Organizational Domain is the record with the fewest labels; author record is the policy",
        from: "v01.test",
        mail_from: "v01.test",
        dkim: Some("signing.v01.test"),
        zone: &[
            txt("_dmarc.v01", "v=DMARC1; p=reject; rua=mailto:rua@v01.test"),
            txt(
                "_dmarc.signing.v01",
                "v=DMARC1; p=none; rua=mailto:rua@signing.v01.test",
            ),
        ],
        expected: Expected {
            result: "pass",
            policy: Some("reject"),
            record: Some("rua@v01.test"),
            spf: "pass",
            dkim: "pass",
        },
        walk: &[],
    },
    Vector {
        name: "v02-deep-walk",
        rule: "4.10 and B.4.2: at most eight queries, a 13-label author jumps to 7 labels; policy domain is the Organizational Domain",
        from: DEEP_AUTHOR,
        mail_from: "v02.test",
        dkim: Some("signing.v02.test"),
        zone: &[
            a("a.b.c.d.e.f.g.h.i.j.k.v02"),
            txt(
                "_dmarc.v02",
                "v=DMARC1; p=reject; sp=quarantine; rua=mailto:rua@v02.test",
            ),
            txt(
                "_dmarc.signing.v02",
                "v=DMARC1; p=none; rua=mailto:rua@signing.v02.test",
            ),
        ],
        expected: Expected {
            result: "pass",
            policy: Some("quarantine"),
            record: Some("rua@v02.test"),
            spf: "pass",
            dkim: "pass",
        },
        walk: &[
            "_dmarc.a.b.c.d.e.f.g.h.i.j.k.v02.test.",
            "_dmarc.g.h.i.j.k.v02.test.",
            "_dmarc.h.i.j.k.v02.test.",
            "_dmarc.i.j.k.v02.test.",
            "_dmarc.j.k.v02.test.",
            "_dmarc.k.v02.test.",
            "_dmarc.v02.test.",
            "_dmarc.test.",
        ],
    },
    Vector {
        name: "v02f-deep-walk-fail",
        rule: "4.10.1: no author record, the Organizational Domain record applies with sp for an existing subdomain",
        from: DEEP_AUTHOR,
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[],
        expected: fail("quarantine", "rua@v02.test"),
        walk: &[],
    },
    Vector {
        name: "v03-psd-org",
        rule: "4.10.2 and B.4.3: psd=y makes the domain one label below the Organizational Domain",
        from: "giant.bank03.test",
        mail_from: "mail.giant.bank03.test",
        dkim: Some("mail.mega.bank03.test"),
        zone: &[
            txt(
                "_dmarc.bank03",
                "v=DMARC1; p=reject; psd=y; rua=mailto:rua@bank03.test",
            ),
            txt(
                "_dmarc.giant.bank03",
                "v=DMARC1; p=quarantine; rua=mailto:rua@giant.bank03.test",
            ),
        ],
        expected: Expected {
            result: "pass",
            policy: Some("quarantine"),
            record: Some("rua@giant.bank03.test"),
            spf: "pass",
            dkim: "fail",
        },
        walk: &["_dmarc.giant.bank03.test.", "_dmarc.bank03.test."],
    },
    Vector {
        name: "v04-psd-policy-sp",
        rule: "4.10.1: no author or Organizational Domain record, the PSD record applies; sp for an existing author",
        from: "shop.bank04.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("shop.bank04"),
            txt(
                "_dmarc.bank04",
                "v=DMARC1; p=reject; sp=quarantine; np=reject; psd=y; rua=mailto:rua@bank04.test",
            ),
        ],
        expected: fail("quarantine", "rua@bank04.test"),
        walk: &[],
    },
    Vector {
        name: "v05-psd-policy-np",
        rule: "4.10.1 and 3.2.13: the PSD record applies; np for an author that is NXDOMAIN",
        from: "ghost.bank05.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.bank05",
            "v=DMARC1; p=quarantine; sp=quarantine; np=reject; psd=y; rua=mailto:rua@bank05.test",
        )],
        expected: fail("reject", "rua@bank05.test"),
        walk: &[],
    },
    Vector {
        name: "v06-np-nonexistent",
        rule: "4.7 np: a non-existent subdomain takes np over sp",
        from: "ghost.v06.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v06",
            "v=DMARC1; p=none; sp=quarantine; np=reject; rua=mailto:rua@v06.test",
        )],
        expected: fail("reject", "rua@v06.test"),
        walk: &[],
    },
    Vector {
        name: "v07-sp-existing",
        rule: "4.7 sp: an existing subdomain takes sp, not np",
        from: "shop.v07.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("shop.v07"),
            txt(
                "_dmarc.v07",
                "v=DMARC1; p=none; sp=quarantine; np=reject; rua=mailto:rua@v07.test",
            ),
        ],
        expected: fail("quarantine", "rua@v07.test"),
        walk: &[],
    },
    Vector {
        name: "v08-np-absent",
        rule: "4.7 np: without np a non-existent subdomain takes sp",
        from: "ghost.v08.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v08",
            "v=DMARC1; p=reject; sp=quarantine; rua=mailto:rua@v08.test",
        )],
        expected: fail("quarantine", "rua@v08.test"),
        walk: &[],
    },
    Vector {
        name: "v09-exists-mx-only",
        rule: "A.4: any RR makes a domain exist; an author with only MX takes sp",
        from: "mxonly.v09.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            mx("mxonly.v09", "10 mx.other.test."),
            txt(
                "_dmarc.v09",
                "v=DMARC1; p=none; sp=quarantine; np=reject; rua=mailto:rua@v09.test",
            ),
        ],
        expected: fail("quarantine", "rua@v09.test"),
        walk: &[],
    },
    Vector {
        name: "v10-exists-empty-non-terminal",
        rule: "A.4 and RFC 8020: an empty non-terminal is NOERROR, so it exists and takes sp",
        from: "ent.v10.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("host.ent.v10"),
            txt(
                "_dmarc.v10",
                "v=DMARC1; p=none; sp=quarantine; np=reject; rua=mailto:rua@v10.test",
            ),
        ],
        expected: fail("quarantine", "rua@v10.test"),
        walk: &[],
    },
    Vector {
        name: "v11-pct-ignored",
        rule: "C.5.2: pct is removed and ignored; pct=0 no longer lowers reject",
        from: "v11.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v11",
            "v=DMARC1; p=reject; pct=0; rua=mailto:rua@v11.test",
        )],
        expected: fail("reject", "rua@v11.test"),
        walk: &[],
    },
    Vector {
        name: "v12-rf-ri-ignored",
        rule: "C.5.2 and 4.7: rf and ri are removed; unknown tags are ignored",
        from: "v12.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v12",
            "v=DMARC1; p=quarantine; rf=iodef; ri=3600; rua=mailto:rua@v12.test",
        )],
        expected: fail("quarantine", "rua@v12.test"),
        walk: &[],
    },
    Vector {
        name: "v13-t-testing",
        rule: "4.7 t=y: the policy applied is one level below (reject becomes quarantine)",
        from: "v13.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v13",
            "v=DMARC1; p=reject; t=y; rua=mailto:rua@v13.test",
        )],
        expected: fail("quarantine", "rua@v13.test"),
        walk: &[],
    },
    Vector {
        name: "v14-spf-strict",
        rule: "4.4 aspf=s: a subdomain MAIL FROM is not aligned",
        from: "v14.test",
        mail_from: "bounce.v14.test",
        dkim: None,
        zone: &[txt(
            "_dmarc.v14",
            "v=DMARC1; p=reject; aspf=s; rua=mailto:rua@v14.test",
        )],
        expected: fail("reject", "rua@v14.test"),
        walk: &[],
    },
    Vector {
        name: "v15-spf-relaxed",
        rule: "4.4 aspf=r: a subdomain MAIL FROM with the same Organizational Domain is aligned",
        from: "v15.test",
        mail_from: "bounce.v15.test",
        dkim: None,
        zone: &[txt(
            "_dmarc.v15",
            "v=DMARC1; p=reject; aspf=r; rua=mailto:rua@v15.test",
        )],
        expected: Expected {
            result: "pass",
            policy: Some("reject"),
            record: Some("rua@v15.test"),
            spf: "pass",
            dkim: "none",
        },
        walk: &[],
    },
    Vector {
        name: "v16-dkim-strict",
        rule: "4.4 adkim=s: a subdomain d= is not aligned",
        from: "v16.test",
        mail_from: UNALIGNED_SENDER,
        dkim: Some("mail.v16.test"),
        zone: &[txt(
            "_dmarc.v16",
            "v=DMARC1; p=reject; adkim=s; rua=mailto:rua@v16.test",
        )],
        expected: Expected {
            result: "fail",
            policy: Some("reject"),
            record: Some("rua@v16.test"),
            spf: "fail",
            dkim: "fail",
        },
        walk: &[],
    },
    Vector {
        name: "v17-dkim-relaxed",
        rule: "4.4 adkim=r: a subdomain d= with the same Organizational Domain is aligned",
        from: "v17.test",
        mail_from: UNALIGNED_SENDER,
        dkim: Some("mail.v17.test"),
        zone: &[txt(
            "_dmarc.v17",
            "v=DMARC1; p=reject; rua=mailto:rua@v17.test",
        )],
        expected: Expected {
            result: "pass",
            policy: Some("reject"),
            record: Some("rua@v17.test"),
            spf: "fail",
            dkim: "pass",
        },
        walk: &[],
    },
    Vector {
        name: "v18-tree-walk-not-psl",
        rule: "4.10.2: psd=n on a department splits the Organizational Domain where a PSL would not",
        from: "x.dept.v18.test",
        mail_from: UNALIGNED_SENDER,
        dkim: Some("sales.v18.test"),
        zone: &[
            a("x.dept.v18"),
            txt("_dmarc.v18", "v=DMARC1; p=none; rua=mailto:rua@v18.test"),
            txt(
                "_dmarc.dept.v18",
                "v=DMARC1; p=reject; psd=n; rua=mailto:rua@dept.v18.test",
            ),
        ],
        expected: Expected {
            result: "fail",
            policy: Some("reject"),
            record: Some("rua@dept.v18.test"),
            spf: "fail",
            dkim: "fail",
        },
        walk: &["_dmarc.x.dept.v18.test.", "_dmarc.dept.v18.test."],
    },
    Vector {
        name: "v19-multiple-records",
        rule: "4.10 step 2: several DMARC records at one name are all discarded",
        from: "v19.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            txt("_dmarc.v19", "v=DMARC1; p=none; rua=mailto:none@v19.test"),
            txt(
                "_dmarc.v19",
                "v=DMARC1; p=reject; rua=mailto:reject@v19.test",
            ),
        ],
        expected: NOT_APPLIED,
        walk: &[],
    },
    Vector {
        name: "v19b-multiple-records-reversed",
        rule: "4.10 step 2: as v19, with the p=reject record first in the zone file and the shorter one, so it also comes first in canonical RRset order",
        from: "v19b.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            txt("_dmarc.v19b", "v=DMARC1;p=reject;rua=mailto:r@v19b.test"),
            txt("_dmarc.v19b", "v=DMARC1; p=none; rua=mailto:none@v19b.test"),
        ],
        expected: NOT_APPLIED,
        walk: &[],
    },
    Vector {
        name: "v20-version-case",
        rule: "4.7 v: the value DMARC1 is case sensitive; v=dmarc1 is not a DMARC record",
        from: "v20.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v20",
            "v=dmarc1; p=reject; rua=mailto:rua@v20.test",
        )],
        expected: NOT_APPLIED,
        walk: &[],
    },
    Vector {
        name: "v21-invalid-p-with-rua",
        rule: "4.10.1: a record without a valid p but with a valid rua acts as p=none",
        from: "sub.v21.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("sub.v21"),
            txt(
                "_dmarc.sub.v21",
                "v=DMARC1; p=bogus; rua=mailto:rua@sub.v21.test",
            ),
            txt("_dmarc.v21", "v=DMARC1; p=reject; rua=mailto:rua@v21.test"),
        ],
        expected: fail("none", "rua@sub.v21.test"),
        walk: &[],
    },
    Vector {
        name: "v22-invalid-p-without-rua",
        rule: "4.10.1: a record without a valid p and without rua stops DMARC processing",
        from: "sub.v22.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("sub.v22"),
            txt("_dmarc.sub.v22", "v=DMARC1; p=bogus"),
            txt("_dmarc.v22", "v=DMARC1; p=reject; rua=mailto:rua@v22.test"),
        ],
        expected: NOT_APPLIED,
        walk: &[],
    },
    Vector {
        name: "v23-invalid-np-with-rua",
        rule: "4.10.1: an invalid np with a valid rua acts as p=none",
        from: "ghost.v23.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt(
            "_dmarc.v23",
            "v=DMARC1; p=reject; np=bogus; rua=mailto:rua@v23.test",
        )],
        expected: fail("none", "rua@v23.test"),
        walk: &[],
    },
    Vector {
        name: "v24-missing-p-with-rua",
        rule: "4.7 p and 4.10.1: no p tag with a valid rua acts as p=none",
        from: "v24.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt("_dmarc.v24", "v=DMARC1; rua=mailto:rua@v24.test")],
        expected: fail("none", "rua@v24.test"),
        walk: &[],
    },
    Vector {
        name: "v25-missing-p-without-rua",
        rule: "4.10.1: no p tag and no rua, no DMARC processing",
        from: "v25.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt("_dmarc.v25", "v=DMARC1; adkim=s")],
        expected: NOT_APPLIED,
        walk: &[],
    },
    Vector {
        name: "v26-psd-at-author",
        rule: "4.10.2 rule 2: psd=y at the walk's own start is skipped, so a child's Organizational Domain is the child",
        from: "v26.test",
        mail_from: UNALIGNED_SENDER,
        dkim: Some("mail.v26.test"),
        zone: &[txt(
            "_dmarc.v26",
            "v=DMARC1; p=reject; psd=y; rua=mailto:rua@v26.test",
        )],
        expected: Expected {
            result: "fail",
            policy: Some("reject"),
            record: Some("rua@v26.test"),
            spf: "fail",
            dkim: "fail",
        },
        walk: &["_dmarc.v26.test."],
    },
    Vector {
        name: "v27-intermediate-record-not-policy",
        rule: "4.10.1: a record between the author and the Organizational Domain is neither, so it is not the policy",
        from: "a.mid.v27.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("a.mid.v27"),
            txt(
                "_dmarc.mid.v27",
                "v=DMARC1; p=none; rua=mailto:rua@mid.v27.test",
            ),
            txt("_dmarc.v27", "v=DMARC1; p=reject; rua=mailto:rua@v27.test"),
        ],
        expected: fail("reject", "rua@v27.test"),
        walk: &[],
    },
    Vector {
        name: "v28-spf-mechanisms",
        rule: "RFC 7208 mx, a, exists and include, so MX, A and AAAA lookups go through the resolver too; SPF aligned relaxed",
        from: "v28.test",
        mail_from: "mech.v28.test",
        dkim: None,
        zone: &[
            txt(
                "mech.v28",
                "v=spf1 mx a:host.v28.test exists:%{i}.ex.v28.test include:inc.v28.test -all",
            ),
            mx("mech.v28", "10 mx1.v28.test."),
            a_at("mx1.v28", "192.0.2.81"),
            a_at("host.v28", "192.0.2.82"),
            txt("inc.v28", "v=spf1 ip4:192.0.2.25 -all"),
            txt("_dmarc.v28", "v=DMARC1; p=reject; rua=mailto:rua@v28.test"),
        ],
        expected: Expected {
            result: "pass",
            policy: Some("reject"),
            record: Some("rua@v28.test"),
            spf: "pass",
            dkim: "none",
        },
        walk: &[],
    },
    Vector {
        name: "v29-split-strings",
        rule: "4.5: a TXT record of several character-strings is evaluated as their concatenation (RFC 1035)",
        from: "v29.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[txt_strings(
            "_dmarc.v29",
            "\"v=DMARC1; p=rej\" \"ect; rua=mailto:rua@v29.test\"",
        )],
        expected: fail("reject", "rua@v29.test"),
        walk: &[],
    },
    Vector {
        name: "v30-other-txt-beside",
        rule: "4.10 step 2: a TXT record not starting with v=DMARC1 is discarded; the one DMARC record left applies",
        from: "v30.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            txt("_dmarc.v30", "site-verification=s6"),
            txt("_dmarc.v30", "v=DMARC1; p=reject; rua=mailto:rua@v30.test"),
        ],
        expected: fail("reject", "rua@v30.test"),
        walk: &[],
    },
    Vector {
        name: "v31-psd-u",
        rule: "4.7 psd=u: the default, the walk goes on and the Organizational Domain is the record with the fewest labels",
        from: "a.b.v31.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("a.b.v31"),
            txt(
                "_dmarc.b.v31",
                "v=DMARC1; p=quarantine; psd=u; rua=mailto:rua@b.v31.test",
            ),
            txt("_dmarc.v31", "v=DMARC1; p=reject; rua=mailto:rua@v31.test"),
        ],
        expected: fail("reject", "rua@v31.test"),
        walk: &[
            "_dmarc.a.b.v31.test.",
            "_dmarc.b.v31.test.",
            "_dmarc.v31.test.",
            "_dmarc.test.",
        ],
    },
    Vector {
        name: "v32-servfail-mid-walk",
        rule: "4.10.1 and 5.3.6: SERVFAIL on one name in the middle of the walk; the message neither passes nor fails",
        from: "a.mid.v32.test",
        mail_from: UNALIGNED_SENDER,
        dkim: None,
        zone: &[
            a("a.mid.v32"),
            servfail("_dmarc.mid.v32"),
            txt("_dmarc.v32", "v=DMARC1; p=reject; rua=mailto:rua@v32.test"),
        ],
        expected: DNS_ERROR,
        walk: &[],
    },
];
