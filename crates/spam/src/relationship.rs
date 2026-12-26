//! What a message says of its author beside those the account hears from: a first
//! contact, the name of somebody else, a domain that looks like another one.

mod served;
mod signs;

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use tabellarius_mime::Message;
use tabellarius_pim::{AddressKey, Likeness, Resemblance, is_known, resembling};
use tabellarius_search::{AuthorHistory, Wrote, author_history, kept_mail_of};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    SPAM_AUTHORS_COMPARED_MAX, SPAM_CORRESPONDENT_ESTABLISHED_AFTER,
    SPAM_LINK_DOMAINS_COMPARED_MAX, SPAM_LINK_NAMES_COMPARED_MAX,
};
use tabellarius_types::lookalike::{NameKey, addresses_in, mixes_scripts, names_before};
use tabellarius_types::registered::registered;

use crate::author::author;
use crate::compute::Compute;
use crate::content::is_mail_of_anybody;
use crate::decision::Decision;
use crate::facts::Facts;
use crate::findings::{AccountFindings, AccountReport, Cause, ServerFindings};
use crate::layer::{Account, AccountLayer};
use crate::mail::Mail;
use crate::ordinary;
use crate::record::VerdictRecord;
use crate::score::Score;
use crate::standing::Standing;

pub use served::ServedNames;
use signs::Found;

/// The layer that says who a message comes from beside those the account hears from.
///
/// It is silent for an author the account knows, for one of a Hosted domain, and for one
/// whose mail it keeps in a Mailbox that is neither Junk nor Trash, unless that one
/// imitates somebody. Whether somebody wrote before counts for an author that is proved
/// alone: anybody writes the address of another. Of a message with several authors, each
/// is looked at, and the worst counts.
///
/// What it warns of ([`Warning`](crate::Warning)) stays in the verdict, with the two
/// domains a reader may take for each other ([`Facts::looks_alike`]). No signal says whose
/// name or which known domain it is about: whoever looks after the server reads those.
///
/// What honest mail may have as well counts within the bound of all ordinary signs, of
/// which it has what the layers before it left ([`OrdinarySigns`](crate::OrdinarySigns)),
/// so it goes in a round after theirs. That is all it finds but for one: the name of
/// somebody the User knows for long, from a domain that looks like theirs and has no
/// history of its own before that.
///
/// It does not keep the store open.
pub struct Relationship {
    store: Weak<Store>,
    served: Arc<dyn Fn() -> Arc<ServedNames> + Send + Sync>,
}

impl Relationship {
    /// The layer over the accounts of `store`. `served` gives the names of the server as
    /// they are, asked on a thread where it may make them.
    pub fn new(
        store: &Arc<Store>,
        served: impl Fn() -> Arc<ServedNames> + Send + Sync + 'static,
    ) -> Self {
        Self {
            store: Arc::downgrade(store),
            served: Arc::new(served),
        }
    }

    /// The points `findings` have for doubts about the author, which count in the bound of
    /// ordinary signs.
    pub(crate) fn of_doubts(findings: &AccountFindings) -> Score {
        let signals = findings.found.signals.iter();
        signs::of_doubts(signals.filter(|signal| signal.layer == Self::NAME))
    }
}

fn unavailable(_: StoreError) -> Cause {
    Cause::Unavailable
}

/// One of the authors a message names.
struct Asked {
    /// None for one no address book could have.
    address: Option<AddressKey>,
    domain: DomainName,
    name: Option<NameKey>,
    /// The addresses its name holds, of other domains than its own.
    named: Vec<AddressKey>,
    /// The names that stand whole before the ending of its domain.
    before: Vec<DomainName>,
}

/// The name an address is of, as a reader sees it: a dot after it changes nothing, and a
/// label below it that is none hides nothing.
fn domain_of(address: &str) -> Option<DomainName> {
    let (_, domain) = address.rsplit_once('@')?;
    let mut name = domain.trim_end_matches('.');
    loop {
        match DomainName::parse_envelope(name) {
            Ok(domain) => return Some(domain),
            Err(_) => name = name.split_once('.')?.1,
        }
    }
}

impl Asked {
    fn of(address: &str, name: Option<&str>) -> Option<Self> {
        let domain = domain_of(address)?;
        let own = registered(domain.as_str());
        let named = name.into_iter().flat_map(addresses_in);
        Some(Self {
            address: AddressKey::of(address),
            name: name.and_then(NameKey::of),
            named: named
                .filter(|named| registered(named.domain()) != own)
                .collect(),
            before: names_before(&domain).collect(),
            domain,
        })
    }

    /// Those of `message`: the one [`author`], or all a doubtful `From` names. A reader
    /// shows any of them.
    fn all(message: &Message) -> Vec<Self> {
        if let Some(author) = author(message) {
            return Self::of(author.address, author.name).into_iter().collect();
        }
        let mailboxes = message.from.iter().flat_map(|group| &group.mailboxes);
        let mailboxes = mailboxes.take(SPAM_AUTHORS_COMPARED_MAX);
        let asked = mailboxes
            .filter_map(|mailbox| Self::of(mailbox.address.as_deref()?, mailbox.name.as_deref()));
        asked.collect()
    }

    /// The domains the books are asked about: its own, then those before it, then those
    /// of the addresses in its name.
    fn domains(&self) -> Vec<DomainName> {
        let named = self.named.iter();
        let named = named.filter_map(|named| DomainName::parse(named.domain()).ok());
        let own = [&self.domain].into_iter().chain(&self.before).cloned();
        own.chain(named).collect()
    }
}

/// Where the links of a message lead that is not to the domain of an author.
struct Links {
    /// Each domain, or a name that stands whole before the ending of one, with the place of
    /// that one. The domains come first.
    asked: Vec<(usize, DomainName)>,
    /// How many are domains.
    domains: usize,
}

impl Links {
    fn of(facts: &Facts, authors: &[Asked]) -> Self {
        let own = authors.iter().map(|asked| asked.domain.as_str());
        let mut seen: BTreeSet<String> = own.map(|own| registered(own).to_owned()).collect();
        let links = facts.link_domains().iter();
        let links = links.filter_map(|host| DomainName::parse(host).ok());
        let links = links.filter(|link| seen.insert(registered(link.as_str()).to_owned()));
        let links: Vec<_> = links
            .take(SPAM_LINK_DOMAINS_COMPARED_MAX)
            .enumerate()
            .collect();
        let before = links
            .iter()
            .flat_map(|(at, link)| names_before(link).map(|name| (*at, name)));
        let before: Vec<_> = before.take(SPAM_LINK_NAMES_COMPARED_MAX).collect();
        Self {
            domains: links.len(),
            asked: [links, before].concat(),
        }
    }

    fn domains(&self) -> Vec<DomainName> {
        self.asked
            .iter()
            .map(|(_, domain)| domain.clone())
            .collect()
    }

    /// Adds the sign of each that looks like a trusted one, or has the whole of one in it.
    /// `known` says what they are, in their order.
    fn signs(&self, known: &[Resemblance], found: &mut Found) {
        for ((of, _), resemblance) in self.asked.iter().zip(known).skip(self.domains) {
            let (link, own) = (&self.asked[*of].1, &known[*of]);
            if *own != Resemblance::Same && *resemblance != Resemblance::None {
                found.add(signs::LINK_LOOKS_LIKE_ANOTHER, Some(link.as_str()));
            }
        }
        let whole = self.asked.iter().zip(known).take(self.domains);
        for ((_, link), resemblance) in whole {
            if let Resemblance::Alike(alike) = resemblance {
                found.add(signs::LINK_LOOKS_LIKE_ANOTHER, Some(link.as_str()));
                found.takes_for(registered(link.as_str()), &alike.domain);
            }
        }
    }
}

/// What the names of the server say of an author.
struct Compared {
    is_name_of_the_reader: bool,
    is_name_of_a_user: bool,
    is_named_hosted: bool,
    /// The Hosted domain its own is one letter away from.
    close_to: Option<DomainName>,
    /// As [`Asked::domains`] has them.
    domains: Vec<Resemblance>,
}

impl Compared {
    fn of(asked: &Asked, served: &ServedNames, account: AccountId) -> Self {
        let name = asked.name.as_ref();
        let is_hosted = |named: &AddressKey| {
            DomainName::parse(named.domain()).is_ok_and(|named| served.is_hosted(&named))
        };
        let domains = asked.domains();
        let domains = domains.iter();
        Self {
            is_name_of_the_reader: name.is_some_and(|name| served.is_name_of(account, name)),
            is_name_of_a_user: name.is_some_and(|name| served.is_name_beside(account, name)),
            is_named_hosted: asked.named.iter().any(is_hosted),
            close_to: served.close_to(&asked.domain).cloned(),
            domains: domains
                .map(|domain| served.resemblance(domain, account, name))
                .collect(),
        }
    }
}

/// What a domain is beside those of the server and of the books together.
fn together(served: Resemblance, books: Resemblance) -> Resemblance {
    match (served, books) {
        (Resemblance::Same, _) | (_, Resemblance::Same) => Resemblance::Same,
        (Resemblance::Alike(one), Resemblance::Alike(other)) => {
            // The one of the person who is known for longer, if there is one.
            let since = |alike: &Likeness| alike.namesake_since.unwrap_or(i64::MAX);
            let is_other = since(&other) < since(&one);
            Resemblance::Alike(if is_other { other } else { one })
        }
        (Resemblance::None, other) | (other, Resemblance::None) => other,
    }
}

fn all_together(served: Vec<Resemblance>, books: Vec<Resemblance>) -> Vec<Resemblance> {
    let pairs = served.into_iter().zip(books);
    pairs
        .map(|(served, books)| together(served, books))
        .collect()
}

/// What the books and the messages of the account say of an author.
struct Known {
    is_name_of_one: bool,
    is_named_one: bool,
    /// What the domains are beside those of the server and of the books.
    domains: Vec<Resemblance>,
    is_imitation: bool,
    /// None when nothing proves the author.
    history: Option<AuthorHistory>,
}

/// Adds the signs of an author.
fn signs(asked: &Asked, compared: &Compared, known: &Known, found: &mut Found) {
    let shown = asked.domain.as_str();
    let of_domain = |hers: &DomainName, trusted: &Resemblance| match trusted {
        Resemblance::Alike(alike) => alike.domain.clone(),
        Resemblance::Same | Resemblance::None => registered(hers.as_str()).to_owned(),
    };
    let (own, others) = known
        .domains
        .split_first()
        .map_or((&Resemblance::None, &[][..]), |(own, others)| (own, others));
    let (before, named) = others.split_at(asked.before.len());

    let is_named_alike = || named.iter().any(|it| matches!(it, Resemblance::Alike(_)));
    if compared.is_name_of_the_reader {
        found.add(signs::NAME_OF_THE_READER, None);
    } else if compared.is_name_of_a_user || known.is_name_of_one {
        found.add(signs::NAME_OF_SOMEBODY_KNOWN, None);
    }
    if compared.is_named_hosted || known.is_named_one || is_named_alike() {
        found.add(signs::ADDRESS_IN_THE_NAME, None);
    }

    let wrote = known.history.map(|history| history.domain);
    let has_written = wrote == Some(Wrote::Kept);
    match own {
        Resemblance::Alike(alike) => {
            let sign = match has_written {
                true => signs::KNOWN_DOMAIN_LOOKS_LIKE_ANOTHER,
                false => signs::DOMAIN_LOOKS_LIKE_ANOTHER,
            };
            found.add(sign, Some(shown));
            if known.is_imitation {
                found.add(signs::IMITATION, None);
            }
            found.takes_for(registered(shown), &alike.domain);
        }
        Resemblance::None => {
            if let Some(hosted) = &compared.close_to {
                found.add(signs::DOMAIN_NEARLY_ANOTHER, Some(shown));
                found.takes_for(registered(shown), registered(hosted.as_str()));
            }
        }
        Resemblance::Same => {}
    }
    let mut before = asked.before.iter().zip(before);
    let trusted = before.find(|(_, resemblance)| **resemblance != Resemblance::None);
    if let Some((name, resemblance)) = trusted
        && *own != Resemblance::Same
    {
        let sign = match has_written {
            true => signs::KNOWN_DOMAIN_BEGINS_WITH_ANOTHER,
            false => signs::DOMAIN_BEGINS_WITH_ANOTHER,
        };
        found.add(sign, Some(shown));
        found.takes_for(shown, &of_domain(name, resemblance));
    }

    match known.history {
        None => found.add(signs::AUTHOR_NOT_PROVED, None),
        Some(history) => {
            if history.address == Wrote::Never {
                found.add(signs::FIRST_FROM_THE_ADDRESS, None);
            }
            // Where anybody gets an address, nobody answers for the others.
            let is_new = history.domain == Wrote::Never && *own != Resemblance::Same;
            if is_new && !is_mail_of_anybody(shown) {
                found.add(signs::FIRST_FROM_THE_DOMAIN, Some(shown));
            }
        }
    }
}

/// Whether `verdict`, the record of a message, filed it in Junk.
fn was_filed_in_junk(verdict: &[u8]) -> bool {
    VerdictRecord::from_bytes(verdict).is_ok_and(|verdict| verdict.decision == Decision::Junk)
}

/// The account a copy is for, as the layer reads it.
struct Reads<'s> {
    store: &'s Store,
    account: AccountId,
    /// When the message was received.
    at_unix_ms: i64,
}

impl Reads<'_> {
    /// Whether who bears the name of somebody imitates them from `domain`, which is what
    /// `own` says beside theirs.
    ///
    /// The domain alone does not tell: it may be the other one that imitates, and the
    /// User answered it. So the one it looks like has to be known for
    /// [`SPAM_CORRESPONDENT_ESTABLISHED_AFTER`], and to have been before the account had
    /// any mail of `domain` it kept. What came of it later changes nothing, as anybody can
    /// send a harmless message first; what the User took out of Junk does.
    async fn is_imitation(
        &self,
        domain: &DomainName,
        own: &Resemblance,
    ) -> Result<bool, StoreError> {
        let Resemblance::Alike(Likeness {
            namesake_since: Some(since),
            ..
        }) = own
        else {
            return Ok(false);
        };
        let after = milliseconds(SPAM_CORRESPONDENT_ESTABLISHED_AFTER);
        let established = since.saturating_add(after);
        if established > self.at_unix_ms {
            return Ok(false);
        }
        let kept = kept_mail_of(self.store, self.account, domain, was_filed_in_junk).await?;
        // Nobody knows while the authors are read.
        Ok(kept.is_some_and(|kept| {
            let is_older = |oldest: i64| oldest < established;
            !kept.was_in_junk && !kept.oldest_at_unix_ms.is_some_and(is_older)
        }))
    }

    async fn knows_one_of(&self, addresses: &[AddressKey]) -> Result<bool, StoreError> {
        for address in addresses {
            if is_known(self.store, self.account, address.clone()).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Adds the signs of `asked`. One whose mail the account keeps has none but those of an
    /// imitation.
    async fn signs(
        &self,
        asked: &Asked,
        mut compared: Compared,
        history: Option<AuthorHistory>,
        found: &mut Found,
    ) -> Result<(), StoreError> {
        let books =
            async |domains| resembling(self.store, self.account, asked.name.clone(), domains).await;
        let is_seen = history.is_some_and(|history| history.address == Wrote::Kept);
        if is_seen {
            let of_books = books(vec![asked.domain.clone()]).await?.domains;
            let own = all_together(vec![compared.domains[0].clone()], of_books);
            if !self.is_imitation(&asked.domain, &own[0]).await? {
                return Ok(());
            }
        }
        let resembling = books(asked.domains()).await?;
        let domains = all_together(std::mem::take(&mut compared.domains), resembling.domains);
        let known = Known {
            is_name_of_one: resembling.name,
            is_named_one: self.knows_one_of(&asked.named).await?,
            is_imitation: self.is_imitation(&asked.domain, &domains[0]).await?,
            domains,
            history,
        };
        signs(asked, &compared, &known, found);
        Ok(())
    }
}

/// What was read of a message, with the names of the server.
struct Read {
    authors: Vec<(Asked, Compared)>,
    links: Links,
    /// What the links are beside the domains of the server.
    of_links: Vec<Resemblance>,
    mixes_scripts: bool,
}

impl Read {
    /// What there is to say of `mail`; nothing when it names nobody but those of the server,
    /// whose mail is a matter of the authentication.
    fn of(mail: &Mail, facts: &Facts, served: &ServedNames, account: AccountId) -> Option<Self> {
        let mut authors = Asked::all(mail.message());
        let links = Links::of(facts, &authors);
        authors.retain(|asked| !served.is_hosted(&asked.domain));
        if authors.is_empty() {
            return None;
        }
        let domains = links.domains();
        let own = authors.iter().map(|asked| &asked.domain);
        let mixes_scripts = own.chain(&domains[..links.domains]).any(mixes_scripts);
        let domains = domains.iter();
        Some(Self {
            of_links: domains
                .map(|link| served.resemblance(link, account, None))
                .collect(),
            links,
            mixes_scripts,
            authors: authors
                .into_iter()
                .map(|asked| {
                    let compared = Compared::of(&asked, served, account);
                    (asked, compared)
                })
                .collect(),
        })
    }
}

impl AccountLayer for Relationship {
    const NAME: &'static str = "relationship";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        account: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        compute: &Compute,
    ) -> Result<AccountReport, Cause> {
        let is_one = match earlier.standing() {
            // One that is known and not proved is a matter of the authentication.
            Some(Standing::Known(_)) => return Ok(AccountReport::new()),
            Some(standing) => standing == Standing::NotKnown,
            None => return Err(Cause::Unavailable),
        };
        let account = account.id;
        let left = ordinary::left(of_the_server, earlier);
        let (work, facts) = (Arc::clone(mail), of_the_server.facts().clone());
        let served = Arc::clone(&self.served);
        let read = compute.run(move |budget| {
            let served = served();
            budget.step()?;
            Ok(Read::of(&work, &facts, &served, account))
        });
        let Some(read) = read.await? else {
            return Ok(AccountReport::new());
        };

        let store = self.store.upgrade().ok_or(Cause::Unavailable)?;
        let mut found = Found::default();
        let mut history = None;
        if let (true, [(asked, _)]) = (is_one, &read.authors[..])
            && let Some(address) = &asked.address
        {
            history = author_history(&store, account, address)
                .await
                .map_err(unavailable)?;
            if history.is_none() {
                found.add(signs::AUTHORS_NOT_READ, None);
                if read.mixes_scripts {
                    found.add(signs::MIXED_SCRIPTS, None);
                }
                return Ok(found.report(left));
            }
        }
        let is_proved = is_one && of_the_server.author_proof().is_aligned();
        let history = history.filter(|_| is_proved);
        let reads = Reads {
            store: &store,
            account,
            at_unix_ms: mail.envelope().received_at_unix_ms,
        };
        for (asked, compared) in read.authors {
            // The others of a message with several authors were not looked up yet.
            let address = asked.address.as_slice();
            if !is_one && reads.knows_one_of(address).await.map_err(unavailable)? {
                continue;
            }
            let added = reads.signs(&asked, compared, history, &mut found).await;
            added.map_err(unavailable)?;
        }
        if found.is_empty() {
            return Ok(AccountReport::new());
        }
        let books = resembling(&store, account, None, read.links.domains()).await;
        let books = books.map_err(unavailable)?.domains;
        read.links
            .signs(&all_together(read.of_links, books), &mut found);
        if read.mixes_scripts {
            found.add(signs::MIXED_SCRIPTS, None);
        }
        Ok(found.report(left))
    }
}

#[cfg(test)]
#[path = "relationship/tests.rs"]
pub(crate) mod tests;
