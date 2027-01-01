//! What the connection to a server has to be.

use std::sync::Arc;

use tabellarius_fetch::{Decision, Found};
use tabellarius_queue::{OwnCause, PolicyMode, TlsFailure, TlsFailureKind, TlsRequirement};
use tabellarius_tls::{CertificateCheck, TrustAnchors, UsableRecords};
use tabellarius_types::host::DomainName;
use tabellarius_types::mta_sts::MtaStsMode;

/// What the connection to one server has to be, decided before it is made. One
/// made under another decision is not used in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    /// Whether the message may go in plaintext to a server that offers no TLS.
    pub allows_plaintext: bool,
    /// How its certificate is checked.
    pub certificate: CertificateCheck,
}

/// What the MTA-STS policy of a domain says of one of its servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// None is in force, or one that asks for nothing.
    Nothing,
    /// Whether one is in force cannot be told.
    Unknown,
    /// One is in force.
    Policy {
        /// Its mode.
        mode: PolicyMode,
        /// Whether it names the server.
        is_named: bool,
    },
}

impl Asked {
    /// What `found`, the policy of the domain, says of the server `mx`.
    pub fn of(found: &Found, mx: &DomainName) -> Self {
        let decision = found.decision(mx);
        let mode = found.policy.as_ref().map(|kept| kept.policy.mode());
        match (decision, mode) {
            (Decision::NoPolicy, _) => Self::Nothing,
            (Decision::Matches | Decision::Refused, Some(MtaStsMode::Enforce)) => Self::Policy {
                mode: PolicyMode::Enforce,
                is_named: decision == Decision::Matches,
            },
            (Decision::Matches | Decision::Reported, Some(MtaStsMode::Testing)) => Self::Policy {
                mode: PolicyMode::Testing,
                is_named: decision == Decision::Matches,
            },
            (Decision::Unknown | Decision::Matches | Decision::Refused | Decision::Reported, _) => {
                Self::Unknown
            }
        }
    }

    /// Whether the mail of the domain is bound by it: then the DNS alone, which
    /// whoever is on the way can forge, ends no message (RFC 8461, section 2).
    pub(super) fn is_binding(self) -> bool {
        match self {
            Self::Unknown => true,
            Self::Policy { mode, .. } => mode == PolicyMode::Enforce,
            Self::Nothing => false,
        }
    }

    /// Why no message goes to the server whatever else is known of it, unless
    /// DNSSEC proves that the domain has it.
    pub(super) fn rules_out(self) -> Option<Unmet> {
        match self {
            Self::Unknown => Some(Unmet::PolicyUnknown),
            Self::Policy {
                mode: PolicyMode::Enforce,
                is_named: false,
            } => Some(Unmet::NotNamed),
            Self::Policy { .. } | Self::Nothing => None,
        }
    }
}

/// What the TLSA records of one server ask (RFC 7672).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tlsa {
    /// DANE does not apply to it.
    None,
    /// Whether it does cannot be told. `is_bogus` when the signatures of an
    /// answer do not hold.
    Undecided {
        /// Whether they do not.
        is_bogus: bool,
    },
    /// There are some, and none can be used.
    Unusable,
    /// A certificate one of them vouches for.
    Usable {
        /// Those that can be used.
        records: Arc<UsableRecords>,
        /// The names it must carry one of, where a record vouches for an
        /// authority alone; empty otherwise.
        names: Arc<[String]>,
    },
}

/// What is not as a policy asks, known before the server is connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmet {
    /// The policy does not name the server.
    NotNamed,
    /// Whether there is a policy cannot be told.
    PolicyUnknown,
    /// There are no certification authorities to check a certificate by.
    NoAuthorities,
    /// Whether the server has TLSA records cannot be told.
    TlsaUndecided {
        /// Whether the signatures of an answer do not hold.
        is_bogus: bool,
    },
    /// The server has TLSA records, and none can be used.
    TlsaUnusable,
}

impl Unmet {
    /// What is recorded of it.
    pub(super) fn failure(self) -> TlsFailure {
        let (kind, reason) = match self {
            Self::NotNamed => (
                TlsFailureKind::ValidationFailure,
                "the policy does not name the server",
            ),
            Self::PolicyUnknown => (
                TlsFailureKind::Local,
                "the policy of the domain cannot be told",
            ),
            Self::NoAuthorities => (
                TlsFailureKind::Local,
                "the certification authorities of the system cannot be read",
            ),
            Self::TlsaUndecided { is_bogus: true } => (
                TlsFailureKind::DnssecInvalid,
                "the signatures of the DNS do not hold for the server or its TLSA records",
            ),
            Self::TlsaUndecided { is_bogus: false } => (
                TlsFailureKind::DnssecInvalid,
                "the DNS does not answer for the server or its TLSA records",
            ),
            Self::TlsaUnusable => (
                TlsFailureKind::TlsaInvalid,
                "none of the TLSA records can be used",
            ),
        };
        TlsFailure::new(kind, reason)
    }

    /// Why a message waits for it.
    pub(super) fn cause(self) -> OwnCause {
        match self {
            Self::NotNamed => OwnCause::MtaStsUnmet,
            Self::PolicyUnknown | Self::NoAuthorities => OwnCause::MtaStsUnknown,
            Self::TlsaUndecided { .. } => OwnCause::DaneUnknown,
            Self::TlsaUnusable => OwnCause::DaneUnmet,
        }
    }

    /// Whether it is of the TLSA records, and not of the policy of the domain.
    pub(super) fn is_of_records(self) -> bool {
        match self {
            Self::NotNamed | Self::PolicyUnknown | Self::NoAuthorities => false,
            Self::TlsaUndecided { .. } | Self::TlsaUnusable => true,
        }
    }
}

/// What is known when a server is chosen.
#[derive(Clone, Copy, Debug)]
pub struct Known<'a> {
    /// What the message asks for.
    pub requirement: TlsRequirement,
    /// Whether a handshake failed in the same attempt. Whoever can make one
    /// fail gains nothing by it: no other server gets the message in plaintext.
    pub has_failed: bool,
    /// Whether DNSSEC proves that the domain has this server.
    pub is_secure: bool,
    /// What the TLSA records of the server ask for.
    pub tlsa: &'a Tlsa,
    /// What the policy of the domain asks for, once it was asked for.
    pub asked: Option<Asked>,
    /// The certification authorities of the system, where they can be read.
    pub authorities: Option<&'a TrustAnchors>,
}

/// What has the connection be as it has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// Nothing but the message.
    Nothing,
    /// The TLSA records of the server.
    Dane,
    /// The MTA-STS policy of the domain, in this mode.
    MtaSts(PolicyMode),
}

impl Basis {
    /// Why a message waits whose connection is not so. None when that is not
    /// enforced.
    pub(super) fn unmet(self) -> Option<OwnCause> {
        match self {
            Self::Nothing | Self::MtaSts(PolicyMode::Testing) => None,
            Self::Dane => Some(OwnCause::DaneUnmet),
            Self::MtaSts(PolicyMode::Enforce) => Some(OwnCause::MtaStsUnmet),
        }
    }
}

/// How a message goes to a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Demands {
    /// What the connection has to be.
    pub transport: Transport,
    /// What asks for it.
    pub basis: Basis,
    /// What is known by now not to be as it asks, and keeps no mail back.
    pub unmet: Option<Unmet>,
}

/// What [`decide`] says of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The message may go there so.
    Go(Demands),
    /// The server is not connected to.
    Leave(Unmet),
    /// It depends on the policy of the domain, which was not asked for.
    Ask,
}

/// Whether a message may go to a server, and what the connection has to be. No
/// other place decides it.
///
/// TLSA records come before the policy of the domain (RFC 8461, section 2), but
/// for a server DNSSEC does not prove to be one of the domain: whoever forges
/// that brings records of their own, so a policy that is enforced has to name it.
pub fn decide(known: Known<'_>) -> Choice {
    let over_tls = |certificate| Transport {
        allows_plaintext: false,
        certificate,
    };
    let by_records = match known.tlsa {
        Tlsa::Undecided { is_bogus } => {
            return Choice::Leave(Unmet::TlsaUndecided {
                is_bogus: *is_bogus,
            });
        }
        Tlsa::Usable { records, names } => Some(Demands {
            transport: over_tls(CertificateCheck::Records {
                records: Arc::clone(records),
                names: Arc::clone(names),
            }),
            basis: Basis::Dane,
            unmet: None,
        }),
        Tlsa::None | Tlsa::Unusable => None,
    };
    if known.is_secure
        && let Some(demands) = by_records
    {
        return Choice::Go(demands);
    }
    let Some(asked) = known.asked else {
        return Choice::Ask;
    };
    if let Some(demands) = by_records {
        return asked.rules_out().map_or(Choice::Go(demands), Choice::Leave);
    }
    if *known.tlsa == Tlsa::Unusable && !asked.is_binding() {
        // Not the same as none (RFC 7672, section 2.2).
        return Choice::Go(Demands {
            transport: over_tls(CertificateCheck::Nothing),
            basis: Basis::Dane,
            unmet: Some(Unmet::TlsaUnusable),
        });
    }
    by_policy(known, asked)
}

/// The same for a server whose TLSA records say nothing.
fn by_policy(known: Known<'_>, asked: Asked) -> Choice {
    let opportunistic = |certificate| Transport {
        allows_plaintext: known.requirement == TlsRequirement::Opportunistic && !known.has_failed,
        certificate,
    };
    let (mode, is_named) = match asked {
        Asked::Nothing => {
            return Choice::Go(Demands {
                transport: opportunistic(CertificateCheck::Nothing),
                basis: Basis::Nothing,
                unmet: None,
            });
        }
        Asked::Unknown => return Choice::Leave(Unmet::PolicyUnknown),
        Asked::Policy { mode, is_named } => (mode, is_named),
    };
    let authorities = known.authorities.cloned();
    let unmet = match (is_named, &authorities) {
        (false, _) => Some(Unmet::NotNamed),
        (true, None) => Some(Unmet::NoAuthorities),
        (true, Some(_)) => None,
    };
    let transport = match (mode, unmet, authorities) {
        (PolicyMode::Testing, _, Some(authorities)) => {
            opportunistic(CertificateCheck::Reported(authorities))
        }
        (PolicyMode::Testing, _, None) => opportunistic(CertificateCheck::Nothing),
        (PolicyMode::Enforce, None, Some(authorities)) => Transport {
            allows_plaintext: false,
            certificate: CertificateCheck::Authorities(authorities),
        },
        (PolicyMode::Enforce, unmet, _) => {
            return Choice::Leave(unmet.unwrap_or(Unmet::NoAuthorities));
        }
    };
    Choice::Go(Demands {
        transport,
        basis: Basis::MtaSts(mode),
        unmet,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tabellarius_dns::TlsaRecords;
    use tabellarius_dns::rdata::TLSA;
    use tabellarius_fetch::{Failure, FailureKind, KeptPolicy, Policy, PolicyId};

    use super::*;
    use crate::support::certificate::issue;

    async fn authorities() -> TrustAnchors {
        let host = DomainName::parse("ca.example.org").expect("a name");
        let (_, pem) = issue(&host);
        // The tests of one process run at once.
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        let file = format!("tabellarius-smtp-transport-{process}-{number}.pem");
        let file = std::env::temp_dir().join(file);
        std::fs::write(&file, pem).expect("written");
        let read = TrustAnchors::read(&file).await;
        std::fs::remove_file(&file).expect("removed");
        read.expect("an authority")
    }

    fn every_ask() -> Vec<Asked> {
        let policies = PolicyMode::ALL.iter().flat_map(|&mode| {
            let of_mode = |is_named| Asked::Policy { mode, is_named };
            [true, false].map(of_mode)
        });
        [Asked::Nothing, Asked::Unknown]
            .into_iter()
            .chain(policies)
            .collect()
    }

    /// What the TLSA records of a server may ask.
    fn every_tlsa() -> Vec<Tlsa> {
        let records = TlsaRecords {
            base: "mx.example.net".to_owned(),
            records: vec![TLSA::new(3.into(), 1.into(), 1.into(), vec![1; 32])],
        };
        let usable = UsableRecords::of(&records).expect("usable");
        let mut every = vec![
            Tlsa::None,
            Tlsa::Unusable,
            Tlsa::Usable {
                records: Arc::new(usable),
                names: Arc::new([]),
            },
        ];
        every.extend([true, false].map(|is_bogus| Tlsa::Undecided { is_bogus }));
        every
    }

    /// Calls `check` with every combination of what is known.
    async fn with_all_there_is_to_know(mut check: impl FnMut(Known<'_>)) {
        let anchors = authorities().await;
        let every_ask = every_ask().into_iter().map(Some).chain([None]);
        let every_ask: Vec<_> = every_ask.collect();
        for tlsa in &every_tlsa() {
            for &requirement in TlsRequirement::ALL {
                for has_failed in [false, true] {
                    for is_secure in [false, true] {
                        for authorities in [None, Some(&anchors)] {
                            for &asked in &every_ask {
                                check(Known {
                                    requirement,
                                    has_failed,
                                    is_secure,
                                    tlsa,
                                    asked,
                                    authorities,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    const ENFORCED: Asked = Asked::Policy {
        mode: PolicyMode::Enforce,
        is_named: true,
    };

    /// The table of story 5.7b, line by line; the first that applies holds.
    #[tokio::test]
    async fn the_tlsa_records_of_a_server_come_before_the_policy_of_the_domain() {
        with_all_there_is_to_know(|known| {
            let choice = decide(known);
            let by_policy_alone = || {
                let tlsa = &Tlsa::None;
                decide(Known { tlsa, ..known })
            };
            let over_tls = |certificate, unmet| {
                Choice::Go(Demands {
                    transport: Transport {
                        allows_plaintext: false,
                        certificate,
                    },
                    basis: Basis::Dane,
                    unmet,
                })
            };
            let expected = match (known.tlsa, known.is_secure, known.asked) {
                (&Tlsa::Undecided { is_bogus }, _, _) => {
                    Choice::Leave(Unmet::TlsaUndecided { is_bogus })
                }
                (Tlsa::Usable { .. }, false, Some(asked))
                    if asked == Asked::Unknown
                        || asked
                            == Asked::Policy {
                                mode: PolicyMode::Enforce,
                                is_named: false,
                            } =>
                {
                    by_policy_alone()
                }
                (Tlsa::Usable { .. }, false, None) => Choice::Ask,
                (Tlsa::Usable { records, names }, _, _) => {
                    let (records, names) = (Arc::clone(records), Arc::clone(names));
                    over_tls(CertificateCheck::Records { records, names }, None)
                }
                (Tlsa::None | Tlsa::Unusable, _, None) => Choice::Ask,
                (Tlsa::Unusable, _, Some(asked)) if !asked.is_binding() => {
                    over_tls(CertificateCheck::Nothing, Some(Unmet::TlsaUnusable))
                }
                // The next test has what that is.
                (Tlsa::None | Tlsa::Unusable, _, Some(_)) => by_policy_alone(),
            };
            assert_eq!(choice, expected, "{known:?}");
        })
        .await;
    }

    /// What holds whatever the table says.
    #[tokio::test]
    async fn usable_records_or_a_lookup_that_failed_never_lead_to_less() {
        with_all_there_is_to_know(|known| {
            let Choice::Go(Demands { transport, .. }) = decide(known) else {
                return;
            };
            let is_checked = matches!(transport.certificate, CertificateCheck::Records { .. });
            match known.tlsa {
                Tlsa::Undecided { .. } => panic!("no connection: {known:?}"),
                Tlsa::Usable { .. } => {
                    assert!(is_checked && !transport.allows_plaintext, "{known:?}");
                }
                Tlsa::Unusable => assert!(!transport.allows_plaintext, "{known:?}"),
                Tlsa::None => assert!(!is_checked),
            }
            if known.asked == Some(ENFORCED) {
                let is_unchecked = matches!(
                    transport.certificate,
                    CertificateCheck::Nothing | CertificateCheck::Reported(_)
                );
                assert!(!is_unchecked && !transport.allows_plaintext, "{known:?}");
            }
        })
        .await;
    }

    /// Every combination of what is known of a server without TLSA records.
    #[tokio::test]
    async fn no_message_goes_in_plaintext_or_unchecked_where_a_policy_is_enforced() {
        with_all_there_is_to_know(|known| {
            let (Tlsa::None, Some(asked)) = (known.tlsa, known.asked) else {
                return;
            };
            // What a message has without a policy.
            let free = Transport {
                allows_plaintext: known.requirement == TlsRequirement::Opportunistic
                    && !known.has_failed,
                certificate: CertificateCheck::Nothing,
            };
            let authorities = known.authorities;
            let checked = authorities.cloned().map(CertificateCheck::Authorities);
            let reported = authorities.cloned().map(CertificateCheck::Reported);
            let expected = match asked {
                Asked::Nothing => Choice::Go(Demands {
                    transport: free,
                    basis: Basis::Nothing,
                    unmet: None,
                }),
                Asked::Unknown => Choice::Leave(Unmet::PolicyUnknown),
                Asked::Policy {
                    mode: PolicyMode::Enforce,
                    is_named,
                } => match (is_named, checked) {
                    (false, _) => Choice::Leave(Unmet::NotNamed),
                    (true, None) => Choice::Leave(Unmet::NoAuthorities),
                    (true, Some(certificate)) => Choice::Go(Demands {
                        transport: Transport {
                            allows_plaintext: false,
                            certificate,
                        },
                        basis: Basis::MtaSts(PolicyMode::Enforce),
                        unmet: None,
                    }),
                },
                // The mail goes as without one.
                Asked::Policy {
                    mode: PolicyMode::Testing,
                    is_named,
                } => Choice::Go(Demands {
                    transport: Transport {
                        certificate: reported.unwrap_or(CertificateCheck::Nothing),
                        ..free
                    },
                    basis: Basis::MtaSts(PolicyMode::Testing),
                    unmet: match (is_named, authorities) {
                        (false, _) => Some(Unmet::NotNamed),
                        (true, None) => Some(Unmet::NoAuthorities),
                        (true, Some(_)) => None,
                    },
                }),
            };
            assert_eq!(decide(known), expected, "{known:?}");
        })
        .await;
    }

    #[test]
    fn what_a_policy_asks_of_a_server_follows_from_its_mode_and_its_hosts() {
        let name = |text| DomainName::parse(text).expect("a name");
        let found = |mode: Option<MtaStsMode>, failure: Option<FailureKind>| Found {
            policy: mode.map(|mode| {
                let text = format!("version: STSv1\nmode: {mode}\nmx: mx.example.net\nmax_age: 60");
                KeptPolicy {
                    id: PolicyId::parse("1").expect("an id"),
                    policy: Policy::parse(text.as_bytes()).expect("a policy"),
                    fetched_at_unix_ms: 0,
                }
            }),
            failure: failure.map(|kind| Failure {
                kind,
                reason: String::new(),
            }),
            not_kept: None,
            unread: None,
        };
        let asked = |found: &Found| {
            let of = |host| Asked::of(found, &name(host));
            (of("mx.example.net"), of("mx.example.org"))
        };
        let of_mode = |mode| {
            let of = |is_named| Asked::Policy { mode, is_named };
            (of(true), of(false))
        };
        for mode in MtaStsMode::ALL {
            let expected = match mode {
                MtaStsMode::None => (Asked::Nothing, Asked::Nothing),
                MtaStsMode::Testing => of_mode(PolicyMode::Testing),
                MtaStsMode::Enforce => of_mode(PolicyMode::Enforce),
            };
            // One that is in force is, whatever failed since.
            for failure in [None, Some(FailureKind::Fetch), Some(FailureKind::Local)] {
                assert_eq!(asked(&found(Some(mode), failure)), expected, "{mode}");
            }
        }
        for (failure, expected) in [
            (None, Asked::Nothing),
            (Some(FailureKind::Fetch), Asked::Nothing),
            (Some(FailureKind::Local), Asked::Unknown),
        ] {
            assert_eq!(asked(&found(None, failure)), (expected, expected));
        }
    }
}
