//! Lookups in DNS blocklists (AD-29).
//!
//! A list answers with addresses that are codes, whose meaning its operator
//! documents. Another address means that the list is not answering the
//! question: some answer one to a resolver they refuse, and a list that
//! closed may answer one to everybody. Reading either as a listing would
//! refuse everyone's mail.

use std::fmt;
use std::net::Ipv4Addr;

use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::rr::{Name, RData, RecordType};
use tabellarius_types::alert::{Alert, AlertKey};
use tabellarius_types::egress::reputation::{Codes, Expected, Reading, SelfTest};
use tabellarius_types::limits::BLOCKLIST_CODE_QUIET;

use crate::service::{Serving, complete};
use crate::{Absence, Answer, Dns, Found};

/// A blocklist: its name, its zone and the codes its operator documents.
#[derive(Clone, Copy)]
pub struct Blocklist<'a> {
    /// What it is called in alerts, the same for the same list.
    pub name: &'a str,
    /// The zone, which may hold a key and is shown nowhere.
    pub zone: &'a str,
    /// Its codes.
    pub codes: Codes<'a>,
}

impl fmt::Debug for Blocklist<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Blocklist")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What a blocklist says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistAnswer {
    /// Listed, under these documented codes.
    Listed(Vec<Ipv4Addr>),
    /// Not listed.
    NotListed,
    /// The list said nothing usable.
    Unavailable(Unusable),
}

/// Why what a blocklist said is not usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// It answered with this code, which refuses to answer the host, for this
    /// reason.
    Refused(Ipv4Addr, &'static str),
    /// It answered with these codes, one of which at least its operator does
    /// not document.
    Undocumented(Vec<Ipv4Addr>),
    /// It gave no answer that can be read or believed.
    NoAnswer,
    /// It was not asked: the entry and the zone together make no name the
    /// DNS can hold, being too long for instance. This says nothing of the
    /// list.
    CannotBeAsked,
}

/// What the self-test of a list found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestResult {
    /// The list answers this host as its operator documents.
    Passed,
    /// It refuses to answer this host, with this code, for this reason.
    Refused(Ipv4Addr, &'static str),
    /// It does not list the entry it documents as listed. Some resolvers
    /// answer so in the place of a list that refuses them, and every
    /// sender would then look clean.
    TestEntryNotListed,
    /// It answered these codes about that entry, which are not the ones it
    /// documents.
    OtherCodes(Vec<Ipv4Addr>),
    /// It lists the entry no list may hold: it closed, and lists everything.
    ListsEverything,
    /// It answered these codes about the entry no list may hold, and does not
    /// document them all: something else may answer in its place.
    OtherCodesForClean(Vec<Ipv4Addr>),
    /// No answer.
    NoAnswer,
}

impl TestResult {
    /// What it says to an Operator, of a list asked with a key or without
    /// one: many answer a wrong key with silence, or as if they held nothing.
    pub fn told(&self, has_key: bool) -> String {
        let or_the_key = if has_key { ", or the key is wrong" } else { "" };
        let listed = |codes: &[Ipv4Addr]| {
            let codes: Vec<String> = codes.iter().map(Ipv4Addr::to_string).collect();
            codes.join(", ")
        };
        match self {
            TestResult::Passed => "it answers this host".to_owned(),
            TestResult::Refused(code, why) => {
                format!("it refuses the resolver of this host with {code}: {why}")
            }
            TestResult::TestEntryNotListed => format!(
                "it does not list its test entry, as when the resolver of this host is refused without a word{or_the_key}"
            ),
            TestResult::OtherCodes(codes) => format!(
                "it answers {} about its test entry, which is not what it documents",
                listed(codes)
            ),
            TestResult::ListsEverything => {
                "it lists what no list holds, so it lists everything".to_owned()
            }
            TestResult::OtherCodesForClean(codes) => format!(
                "it answers {} about what no list holds, which it does not document: something else may answer in its place",
                listed(codes)
            ),
            TestResult::NoAnswer => format!("it gives no answer{or_the_key}"),
        }
    }
}

/// [`TestResult::told`] of a list asked without a key.
impl fmt::Display for TestResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.told(false))
    }
}

/// Whether a list answers as `test` says, `ask` giving what it says about an
/// entry. The one judge of that: the server, its commands and the checks of a
/// host all call it. Both entries are asked about at the same time.
pub async fn self_test<F>(test: SelfTest<'_>, ask: impl Fn(String) -> F) -> TestResult
where
    F: Future<Output = BlocklistAnswer>,
{
    let (listed, clean) = tokio::join!(
        ask(test.listed.text.to_owned()),
        ask(test.clean.text.to_owned())
    );
    // A refusal explains whatever came about the other entry.
    for answer in [&listed, &clean] {
        if let BlocklistAnswer::Unavailable(Unusable::Refused(code, why)) = answer {
            return TestResult::Refused(*code, why);
        }
    }
    let (codes, is_listing) = match listed {
        BlocklistAnswer::Listed(codes) => (codes, true),
        BlocklistAnswer::NotListed => return TestResult::TestEntryNotListed,
        // A test entry may have a code no listing has.
        BlocklistAnswer::Unavailable(Unusable::Undocumented(codes)) => (codes, false),
        BlocklistAnswer::Unavailable(_) => return TestResult::NoAnswer,
    };
    let is_documented = match test.expected {
        Expected::Exactly(expected) => {
            expected.len() == codes.len() && expected.iter().all(|code| codes.contains(code))
        }
        Expected::Bits(bits) => match codes[..] {
            [code] => matches!(code.octets(), [127, 0, 0, octet] if octet & bits == bits),
            _ => false,
        },
        Expected::AnyListing => is_listing,
    };
    if !is_documented {
        return TestResult::OtherCodes(codes);
    }
    of_clean(clean)
}

/// What `answer`, the one of a list about the entry no list may hold, says of it.
fn of_clean(answer: BlocklistAnswer) -> TestResult {
    match answer {
        BlocklistAnswer::NotListed => TestResult::Passed,
        BlocklistAnswer::Listed(_) => TestResult::ListsEverything,
        BlocklistAnswer::Unavailable(Unusable::Undocumented(codes)) => {
            TestResult::OtherCodesForClean(codes)
        }
        BlocklistAnswer::Unavailable(Unusable::Refused(code, why)) => {
            TestResult::Refused(code, why)
        }
        BlocklistAnswer::Unavailable(Unusable::NoAnswer | Unusable::CannotBeAsked) => {
            TestResult::NoAnswer
        }
    }
}

impl Dns {
    /// Whether `list` lists `entry`: a domain, or an address in the reversed
    /// form the list documents. A code that is no listing raises an alert. That
    /// it is not listed is remembered for the time the zone gives, within
    /// [`DNS_ABSENT_FROM_LIST_REMEMBERED_MAX`](tabellarius_types::limits::DNS_ABSENT_FROM_LIST_REMEMBERED_MAX).
    pub async fn blocklist(&self, list: Blocklist<'_>, entry: &str) -> BlocklistAnswer {
        // One list is one alert, however its name is written.
        let name = list.name.trim_end_matches('.').to_ascii_lowercase();
        let Some(asked) = name_in(list, entry) else {
            return BlocklistAnswer::Unavailable(Unusable::CannotBeAsked);
        };
        if self.is_absent(&name, &asked) {
            // It says nothing new of the list, whose alert stays as it is.
            return BlocklistAnswer::NotListed;
        }
        let (answer, absent_for) = match self.for_lists(&asked) {
            Ok(serving) => self.ask_list(list, &asked, &serving).await,
            Err(_) => (NO_ANSWER, None),
        };
        if let (BlocklistAnswer::NotListed, Some(time)) = (&answer, absent_for) {
            self.remember_absent(&name, &asked, time);
        }
        match &answer {
            BlocklistAnswer::Unavailable(Unusable::Refused(code, why)) => {
                self.unusable_code(name, *code, Some(why));
            }
            BlocklistAnswer::Unavailable(Unusable::Undocumented(codes)) => {
                let is_undocumented =
                    |code: &&Ipv4Addr| list.codes.read(**code) == Reading::Undocumented;
                if let Some(code) = codes.iter().find(is_undocumented) {
                    self.unusable_code(name, *code, None);
                }
            }
            BlocklistAnswer::Unavailable(Unusable::NoAnswer | Unusable::CannotBeAsked) => {}
            BlocklistAnswer::Listed(_) | BlocklistAnswer::NotListed => {
                self.documented_answer(name);
            }
        }
        answer
    }

    /// Whether `list` answers this host as `test` says ([`self_test`]). What
    /// it finds is for the caller to raise: no alert comes from here.
    ///
    /// Nothing this server remembers answers in the place of the list. The
    /// nameservers of the host may, for the time of an answer.
    pub async fn self_test(&self, list: Blocklist<'_>, test: SelfTest<'_>) -> TestResult {
        let Ok(serving) = self.for_test() else {
            return TestResult::NoAnswer;
        };
        self_test(test, |entry| {
            let serving = Arc::clone(&serving);
            async move { self.ask_anew(list, &entry, &serving).await }
        })
        .await
    }

    /// The half of [`Dns::self_test`] that finds a list which lists everything: what
    /// it says about the entry of `test` no list may hold.
    pub async fn test_clean(&self, list: Blocklist<'_>, test: SelfTest<'_>) -> TestResult {
        let Ok(serving) = self.for_test() else {
            return TestResult::NoAnswer;
        };
        of_clean(self.ask_anew(list, test.clean.text, &serving).await)
    }

    /// What `list` says about `entry`, asked through `serving` alone.
    async fn ask_anew(
        &self,
        list: Blocklist<'_>,
        entry: &str,
        serving: &Arc<Serving>,
    ) -> BlocklistAnswer {
        match name_in(list, entry) {
            Some(asked) => self.ask_list(list, &asked, serving).await.0,
            None => BlocklistAnswer::Unavailable(Unusable::CannotBeAsked),
        }
    }

    /// The answer of `list` about the name `asked`, from `serving`, and how long
    /// an absence may be kept. The reason of one that failed is left out: it may
    /// repeat the name that was asked.
    async fn ask_list(
        &self,
        list: Blocklist<'_>,
        asked: &Name,
        serving: &Arc<Serving>,
    ) -> (BlocklistAnswer, Option<Duration>) {
        let (answer, absent_for) = self.ask_with_time(serving, asked, RecordType::A).await;
        (read(list, answer), absent_for)
    }

    fn unusable_code(&self, list: String, code: Ipv4Addr, refusal: Option<&'static str>) {
        // Held to the end, so an answer that came before this one cannot
        // clear the alert after it.
        let mut lists = self.quiet_lists();
        lists.insert(list.clone(), self.clock.monotonic());
        self.alerts.raise(Alert::UnusableBlocklistCode {
            list,
            code,
            refusal,
        });
    }

    /// Clears the alert about `list` once it went long enough without a code
    /// that is no listing. An alert left open by an earlier run counts from
    /// the first answer of this one.
    fn documented_answer(&self, list: String) {
        let mut lists = self.quiet_lists();
        let now = self.clock.monotonic();
        let key = AlertKey::blocklist_code(&list);
        let since = *lists.entry(list).or_insert(now);
        if now.saturating_sub(since) >= BLOCKLIST_CODE_QUIET {
            self.alerts.clear(&key);
        }
    }
}

const NO_ANSWER: BlocklistAnswer = BlocklistAnswer::Unavailable(Unusable::NoAnswer);

/// The name that asks `list` about `entry`; none when the DNS can hold no such
/// name.
fn name_in(list: Blocklist<'_>, entry: &str) -> Option<Name> {
    let (entry, zone) = (entry.trim_end_matches('.'), list.zone.trim_end_matches('.'));
    complete(&format!("{entry}.{zone}")).ok()
}

/// What `answer` says in the codes of `list`.
fn read(list: Blocklist<'_>, answer: Answer) -> BlocklistAnswer {
    match answer {
        Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
            let Some(codes) = plain_addresses(&records) else {
                return NO_ANSWER;
            };
            let mut is_documented = true;
            for &code in &codes {
                match list.codes.read(code) {
                    Reading::Listed(_) => {}
                    Reading::Refused(why) => {
                        return BlocklistAnswer::Unavailable(Unusable::Refused(code, why));
                    }
                    Reading::Undocumented => is_documented = false,
                }
            }
            if is_documented {
                BlocklistAnswer::Listed(codes)
            } else {
                BlocklistAnswer::Unavailable(Unusable::Undocumented(codes))
            }
        }
        Answer::Secure(Found::Absent(Absence::Name))
        | Answer::Insecure(Found::Absent(Absence::Name)) => BlocklistAnswer::NotListed,
        _ => NO_ANSWER,
    }
}

/// The addresses `records` hold; `None` when one of them holds none.
fn plain_addresses(records: &[RData]) -> Option<Vec<Ipv4Addr>> {
    records
        .iter()
        .map(|record| match record {
            RData::A(address) => Some(address.0),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::A;

    use super::*;

    #[test]
    fn a_record_without_an_address_leaves_no_code() {
        let code = Ipv4Addr::new(127, 0, 0, 2);
        let address = RData::A(A(code));
        assert_eq!(
            plain_addresses(std::slice::from_ref(&address)),
            Some(vec![code])
        );
        let empty = RData::Update0(RecordType::A);
        assert_eq!(plain_addresses(&[address, empty]), None);
    }
}
