//! The connections to one address of a server: what the first is made with, and
//! what the next after a handshake that failed.

use tabellarius_queue::{FallbackCause, TlsFallback, TlsWay};
use tabellarius_tls::Groups;

/// Why a handshake with a server failed. One that is refused for its certificate
/// is none: nothing another connection could offer would change that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The server knows no version of TLS it is offered, and said so.
    Version,
    /// It answers `STARTTLS` with a refusal.
    StartTlsRefused,
    /// The handshake was cut, or ended by an error or its time.
    Broken,
}

/// The groups a connection is offered that is made by `way`; none for one
/// without TLS.
pub(super) fn groups_of(way: TlsWay) -> Option<Groups> {
    match way {
        TlsWay::Offered => Some(Groups::AsSet),
        TlsWay::Classical(_) => Some(Groups::Classical),
        TlsWay::Plaintext(_) => None,
    }
}

/// What is left to try at one address. Each way comes once.
#[derive(Clone, Copy, Debug)]
pub(super) struct Order {
    /// Whether the message may go in plaintext, as was decided before the first
    /// connection.
    allows_plaintext: bool,
    /// Whether the classical groups are less than what is offered.
    has_post_quantum: bool,
    was_offered: bool,
    was_classical: bool,
    was_plaintext: bool,
    is_version_refused: bool,
    /// Whether the server is remembered as one that has no TLS.
    is_known_without_tls: bool,
}

impl Order {
    /// That for a server `remembered` by what reached it, with its first way. A
    /// message that may not go in plaintext has the whole order where that is
    /// what did.
    pub(super) fn begin(
        remembered: Option<TlsFallback>,
        allows_plaintext: bool,
        has_post_quantum: bool,
    ) -> (Self, TlsWay) {
        let first = match remembered {
            Some(TlsFallback::Classical) => TlsWay::Classical(FallbackCause::Memory),
            Some(TlsFallback::Plaintext) if allows_plaintext => {
                TlsWay::Plaintext(FallbackCause::Memory)
            }
            Some(TlsFallback::Plaintext) | None => TlsWay::Offered,
        };
        let order = Self {
            allows_plaintext,
            has_post_quantum,
            was_offered: matches!(first, TlsWay::Offered),
            was_classical: matches!(first, TlsWay::Classical(_)),
            was_plaintext: matches!(first, TlsWay::Plaintext(_)),
            is_version_refused: false,
            is_known_without_tls: remembered == Some(TlsFallback::Plaintext),
        };
        (order, first)
    }

    /// The way after one that failed by `fault`, if there is another. Classical
    /// groups cure what the length of the first message broke, and nothing else.
    /// Where they were tried first, for they worked before, all the groups get
    /// their turn before the message goes in plaintext.
    pub(super) fn after(&mut self, fault: Fault) -> Option<TlsWay> {
        self.is_version_refused |= fault == Fault::Version;
        if fault == Fault::Broken && self.has_post_quantum {
            if !self.was_classical {
                self.was_classical = true;
                return Some(TlsWay::Classical(FallbackCause::Failure));
            }
            if !self.was_offered {
                self.was_offered = true;
                return Some(TlsWay::Offered);
            }
        }
        if self.allows_plaintext && !self.was_plaintext {
            self.was_plaintext = true;
            return Some(TlsWay::Plaintext(FallbackCause::Failure));
        }
        None
    }

    /// Whether a handshake that works shows that what is remembered is wrong.
    pub(super) fn is_known_without_tls(&self) -> bool {
        self.is_known_without_tls
    }

    /// Whether the server itself said that it has no TLS for us. Anybody on the
    /// way can do the rest, and it is not remembered.
    pub(super) fn is_version_refused(&self) -> bool {
        self.is_version_refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAULTS: [Fault; 3] = [Fault::Version, Fault::StartTlsRefused, Fault::Broken];

    /// Every order there is, whatever fails: what each connection is made with.
    fn with_every_order(mut check: impl FnMut(Option<TlsFallback>, bool, bool, &[TlsWay])) {
        let remembered = TlsFallback::ALL.iter().copied().map(Some).chain([None]);
        for remembered in remembered {
            for allows_plaintext in [false, true] {
                for has_post_quantum in [false, true] {
                    for first in FAULTS {
                        for second in FAULTS {
                            for third in FAULTS {
                                let (mut order, way) =
                                    Order::begin(remembered, allows_plaintext, has_post_quantum);
                                let mut ways = vec![way];
                                for fault in [first, second, third] {
                                    let Some(next) = order.after(fault) else {
                                        break;
                                    };
                                    ways.push(next);
                                }
                                check(remembered, allows_plaintext, has_post_quantum, &ways);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_way_comes_twice_and_none_is_in_plaintext_where_that_is_not_allowed() {
        with_every_order(|remembered, allows_plaintext, has_post_quantum, ways| {
            let known = (remembered, allows_plaintext, has_post_quantum);
            let all: Vec<_> = ways.iter().map(|&way| groups_of(way)).collect();
            for (at, groups) in all.iter().enumerate() {
                assert!(!all[..at].contains(groups), "{known:?}: {ways:?}");
            }
            if !allows_plaintext {
                assert!(!all.contains(&None), "{known:?}: {ways:?}");
            }
            let is_by_memory = |way: &TlsWay| {
                matches!(
                    way,
                    TlsWay::Classical(FallbackCause::Memory)
                        | TlsWay::Plaintext(FallbackCause::Memory)
                )
            };
            assert!(!ways[1..].iter().any(is_by_memory), "{known:?}: {ways:?}");
            if remembered.is_none() {
                assert_eq!(ways[0], TlsWay::Offered);
            }
        });
    }

    #[test]
    fn each_fault_has_the_way_that_may_cure_it() {
        use FallbackCause::{Failure, Memory};
        use Fault::{Broken, StartTlsRefused, Version};
        use TlsWay::{Classical, Offered, Plaintext};

        let classical = Some(TlsFallback::Classical);
        let cases: [(_, _, &[Fault], &[TlsWay], bool); 9] = [
            (
                None,
                true,
                &[Broken, Broken],
                &[Offered, Classical(Failure), Plaintext(Failure)],
                false,
            ),
            (
                None,
                true,
                &[Broken, Version],
                &[Offered, Classical(Failure), Plaintext(Failure)],
                true,
            ),
            (None, true, &[Version], &[Offered, Plaintext(Failure)], true),
            (
                None,
                true,
                &[StartTlsRefused],
                &[Offered, Plaintext(Failure)],
                false,
            ),
            (
                None,
                false,
                &[Broken, Broken],
                &[Offered, Classical(Failure)],
                false,
            ),
            (None, false, &[Version], &[Offered], true),
            (
                classical,
                true,
                &[Broken, Broken],
                &[Classical(Memory), Offered, Plaintext(Failure)],
                false,
            ),
            (
                classical,
                true,
                &[Version],
                &[Classical(Memory), Plaintext(Failure)],
                true,
            ),
            (classical, false, &[Version], &[Classical(Memory)], true),
        ];
        for (remembered, allows_plaintext, faults, ways, is_version_refused) in cases {
            let (mut order, first) = Order::begin(remembered, allows_plaintext, true);
            let after = faults.iter().map_while(|&fault| order.after(fault));
            let found: Vec<_> = std::iter::once(first).chain(after).collect();
            assert_eq!(found, ways, "{remembered:?} {faults:?}");
            assert_eq!(order.is_version_refused(), is_version_refused);
        }
        // There is nothing to leave out.
        let (mut order, _) = Order::begin(None, true, false);
        assert_eq!(order.after(Broken), Some(Plaintext(Failure)));
    }
}
