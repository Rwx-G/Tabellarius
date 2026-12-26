//! What is found in the content of one message, before any service is asked.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_mime::{Content as Holds, Limit, Message, text_parts};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::REPUTATION_ASKED_PER_MESSAGE_MAX;
use tabellarius_types::registered::address_of;

use super::headers::Sending;
use super::names::{are_related, is_near, shown_in};
use super::redirects::{Unwrapped, is_a_shortener};
use super::registered;
use super::signs::{self, Found, Sign};
use super::{Address, Content, Link, Picture, PictureFile, Place, Target};
use crate::author::{AuthorProof, author};
use crate::facts::Facts;
use crate::score::Score;

// First values, all of them: they are tuned on the corpora.

/// The letters and digits of a hidden text that is one by accident: a word for
/// a screen reader, the name of a picture.
const HIDDEN_BY_ACCIDENT: usize = 50;

/// Those of a long one.
const HIDDEN_MUCH: usize = 400;

/// Those a newsletter may hide at its start, for the lists of messages that show
/// them after the subject, the one it quotes included. No list shows more. An
/// invitation has no more for the programs that read it. Below a message that shows
/// next to no text and gives no way to leave its list, there is no newsletter.
const PREHEADER: usize = 200;

/// Those of a plain text that is not that of its page.
const APART: usize = 400;

/// The characters of a message that says something in letters.
const SOME_TEXT: usize = 200;

/// The characters of a message that says nothing in letters.
const NO_TEXT: usize = 10;

/// The place of pictures that are most of what their reader sees, in pixels, all
/// of them together. The banner below a signature has less.
const LARGE_PLACE: f32 = 150_000.0;

/// The place of the smallest picture that says something: an icon has less.
const SMALL_PLACE: f32 = 10_000.0;

/// The bytes of a file, as it is transferred, that is no logo.
const LARGE_FILE: usize = 20 * 1024;

/// So many pictures are one that was cut.
const MANY: usize = 3;

/// So many links lead to the click counter of a newsletter.
const COUNTED_LINKS: usize = 5;

/// What is found in one message.
pub(super) struct Weighed {
    pub(super) found: Found,
    /// The names to ask about, those that matter most first, each once.
    /// Of each host the domain somebody registered: what stands before it may be
    /// made for one reader.
    pub(super) names: Vec<DomainName>,
    pub(super) facts: Facts,
}

/// What the header of a message says that its links are read by.
pub(super) struct Said {
    /// The domain of its author, if it has one.
    pub(super) author: Option<DomainName>,
    pub(super) proof: AuthorProof,
    pub(super) sending: Sending,
}

/// A link to another host.
struct Remote<'c> {
    link: &'c Link,
    leads: Unwrapped,
    is_deceptive: bool,
}

/// Weighs `content`, that of `message`, `None` once `go_on` says to stop.
pub(super) fn weigh(
    content: &Content,
    message: &Message,
    said: &Said,
    go_on: &mut dyn FnMut() -> bool,
) -> Option<Weighed> {
    let mut found = Found::new();
    let counter = click_counter(content);
    let mut remote = Vec::new();
    // What a name that is shown is a sign of, the host its link goes to, and where it
    // leads.
    let mut shown: Vec<(&Sign, &str, String)> = Vec::new();
    for link in &content.links {
        if !go_on() {
            return None;
        }
        match &link.target {
            Target::Remote(address) => {
                let leads = address.unwrapped();
                look_at_the_host(address, &leads, said.author.as_ref(), &mut found);
                let sign = shown_by(link, address, &leads).map(|(name, end)| {
                    let is_counted = counter == Some(&*address.host);
                    let sign = said.sign_of(&name, is_counted, link.is_quoted);
                    shown.push((sign, &address.host, format!("{name} -> {end}")));
                    sign
                });
                remote.push(Remote {
                    link,
                    leads,
                    is_deceptive: sign.is_some_and(|sign| sign.points > Score::ZERO),
                });
            }
            Target::Data => found.add(signs::TO_DATA, Some("data".to_owned())),
            Target::Script { is_visual_basic } => {
                if *is_visual_basic {
                    found.add(signs::TO_DATA, Some("vbscript".to_owned()));
                } else {
                    found.add(signs::TO_A_SCRIPT, None);
                }
            }
            Target::Mail(_) | Target::Other => {}
        }
    }
    // The names a newsletter shows over the one host it leads to are one sign, that of
    // its own name.
    let is_of_the_author = |host: &str| {
        let mut all = shown.iter();
        all.any(|(sign, over, _)| *sign == signs::SHOWS_THE_AUTHOR && *over == host)
    };
    for (sign, host, detail) in &shown {
        if *sign != signs::SHOWS_ANOTHER || !is_of_the_author(host) {
            found.add(sign, Some(detail.clone()));
        }
    }
    let hosts = hosts(&remote, &content.pictures);
    let (names, are_left_out) = names(&hosts);
    if are_left_out || content.links_left_out > 0 {
        found.add(signs::LEFT_OUT, None);
    }
    look_at_the_hidden(content, said.sending, &mut found);
    look_at_the_shape(content, message, &mut found);
    look_at_the_sending(said.sending, &mut found);
    look_at_the_unread(content, message, &mut found);
    let facts = facts(content, message, &hosts, &found);
    let facts = if said.sending.has_unsubscribe {
        facts.token("has-unsubscribe")
    } else {
        facts
    };
    Some(Weighed {
        found,
        names,
        facts,
    })
}

impl Said {
    /// What the header of `message` says, whose bytes are `bytes`, once
    /// authentication gave this `proof`.
    pub(super) fn of(message: &Message, bytes: &[u8], proof: AuthorProof) -> Self {
        Self {
            author: author(message).map(|author| author.domain),
            proof,
            sending: Sending::of(message, bytes),
        }
    }

    /// What it is that a link shows the host `shown` and leads elsewhere, when
    /// `is_counted` through the host most links of the message go through.
    ///
    /// A newsletter shows the name of its shop, and links to the counter of the
    /// platform it is sent with, as a forged message does. What tells them apart
    /// is whose name it is, and whether anything denies it.
    ///
    /// In a message that `is_quoted`, the name is not the author's own.
    fn sign_of(&self, shown: &str, is_counted: bool, is_quoted: bool) -> &'static Sign {
        let is_denied = self.proof == AuthorProof::NotAligned;
        let author = self.author.as_ref();
        let is_the_author = author.is_some_and(|author| are_related(shown, author.as_str()));
        match (is_the_author, is_denied) {
            (true, true) => signs::SHOWS_THE_AUTHOR,
            (true, false) => signs::COUNTS_CLICKS,
            (false, false) if is_counted && self.sending.has_unsubscribe => signs::COUNTS_CLICKS,
            (false, _) if is_quoted => signs::SHOWS_ANOTHER_IN_A_QUOTE,
            (false, _) => signs::SHOWS_ANOTHER,
        }
    }
}

/// The host half of the links go through, if there are enough of them.
fn click_counter(content: &Content) -> Option<&str> {
    let mut hosts: BTreeMap<&str, usize> = BTreeMap::new();
    for link in content
        .links
        .iter()
        .filter(|link| link.place != Place::Text)
    {
        if let Target::Remote(address) = &link.target {
            *hosts.entry(&address.host).or_default() += link.times;
        }
    }
    let all: usize = hosts.values().sum();
    let most = hosts.into_iter().max_by_key(|&(_, times)| times);
    most.filter(|&(_, times)| times >= COUNTED_LINKS && times * 2 >= all)
        .map(|(host, _)| host)
}

/// The host the text of `link` shows, when it leads to another, and that other.
fn shown_by(link: &Link, address: &Address, leads: &Unwrapped) -> Option<(String, String)> {
    // The text of an address in a text is where it leads.
    if link.seen == 0 || link.place != Place::Page {
        return None;
    }
    let shown = shown_in(&link.text)?;
    let is_there = |host: &String| are_related(&shown.host, host);
    // Who shows the whole address of a redirector shows where it leads.
    if is_there(&address.host) && shown.has_a_place() {
        return None;
    }
    let mut ends = std::iter::once(&leads.end.host).chain(&leads.rivals);
    let other = ends.find(|host| !is_there(host))?.clone();
    Some((shown.host, other))
}

/// The signs of the address of one link.
fn look_at_the_host(
    address: &Address,
    leads: &Unwrapped,
    author: Option<&DomainName>,
    found: &mut Found,
) {
    let end = &leads.end;
    let host = || Some(end.host.clone());
    let number = address_of(&end.host);
    if number.is_some_and(|number| !is_near(number)) {
        found.add(signs::TO_AN_ADDRESS, host());
    }
    let is_own = author.is_some_and(|author| are_related(&end.host, author.as_str()));
    let mut with_a_user = [address, end].into_iter().filter(|it| it.has_user);
    if address.has_user || end.has_user {
        let is_a_mailbox = is_own && with_a_user.all(|it| it.is_user_a_word);
        found.add(
            if is_a_mailbox {
                signs::OWN_MAILBOX
            } else {
                signs::BEFORE_AN_AT_SIGN
            },
            host(),
        );
    }
    if address.is_disguised || end.is_disguised {
        found.add(signs::IN_DISGUISE, host());
    }
    if is_a_shortener(&end.host) {
        found.add(signs::SHORTENED, host());
    }
    if let Some(port) = end.port
        && !number.is_some_and(is_near)
    {
        found.add(signs::ODD_PORT, Some(port.to_string()));
    }
    if leads.is_unfinished {
        found.add(signs::TOO_DEEP, host());
    }
}

/// The names of the hosts of the links and the pictures, those that matter most
/// first, each once. Of each registered domain one name comes before the second of
/// any: a sender has as many names below one as they like.
///
/// Any order can be learned. In this one a decoy goes first only where the
/// reader sees it, for `content` has the links that are most seen first.
fn hosts(remote: &[Remote<'_>], pictures: &[Picture]) -> Vec<DomainName> {
    let seen = |link: &&Remote<'_>| link.link.seen > 0;
    let deceptive = remote.iter().filter(|link| link.is_deceptive);
    let shown = remote.iter().filter(seen);
    let unseen = remote.iter().filter(|link| !seen(link));
    let of_pictures = pictures.iter().filter_map(|picture| match &picture.file {
        PictureFile::Remote(host) => Some(host),
        _ => None,
    });
    let end = |link: &'_ Remote<'_>| link.leads.end.host.clone();
    let hosts = deceptive.map(end);
    let hosts = hosts.chain(shown.clone().map(end));
    let hosts = hosts.chain(shown.flat_map(|link| link.leads.named.iter().cloned()));
    let hosts = hosts.chain(of_pictures.cloned());
    let hosts = hosts.chain(unseen.clone().map(end));
    let hosts = hosts.chain(unseen.flat_map(|link| link.leads.named.iter().cloned()));
    let mut known = BTreeSet::new();
    let names = hosts.filter(|host| known.insert(host.clone()));
    let names = names.filter_map(|host| DomainName::parse(&host).ok());
    let mut registrations = BTreeSet::new();
    let (mut first, others): (Vec<_>, Vec<_>) =
        names.partition(|name| registrations.insert(registered(name.as_str()).to_owned()));
    first.extend(others);
    first
}

/// The names to ask about, by those of the `hosts`, and whether there are more
/// than are asked.
fn names(hosts: &[DomainName]) -> (Vec<DomainName>, bool) {
    let mut known = BTreeSet::new();
    let names = hosts.iter().map(|host| registered(host.as_str()));
    let names = names.filter(|name| known.insert(*name));
    let names: Vec<_> = names
        .filter_map(|name| DomainName::parse(name).ok())
        .collect();
    let are_left_out = names.len() > REPUTATION_ASKED_PER_MESSAGE_MAX;
    (names, are_left_out)
}

fn look_at_the_hidden(content: &Content, sending: Sending, found: &mut Found) {
    let hidden = content.hidden;
    let has_a_start = content.surely_shown >= HIDDEN_BY_ACCIDENT || sending.has_unsubscribe;
    let mut free = if has_a_start { PREHEADER } else { 0 };
    let mut beyond = |letters: usize| {
        let beyond = letters.saturating_sub(free);
        free = free.saturating_sub(letters);
        beyond
    };
    let of_starts = beyond(hidden.at_the_start) + beyond(hidden.quoted);
    let maybe_of_starts = beyond(hidden.maybe_at_the_start) + beyond(hidden.maybe_quoted);
    let details = if content.surely_shown >= NO_TEXT {
        hidden.for_programs.saturating_sub(PREHEADER)
    } else {
        hidden.for_programs
    };
    let surely = hidden.surely + of_starts + details;
    let perhaps = surely + hidden.maybe + hidden.doubtful + maybe_of_starts;
    // A deceit, so more than any part of a newsletter that has words of its own.
    let is_much = surely >= HIDDEN_MUCH || surely > PREHEADER && surely > content.surely_shown;
    let sign = match (surely, perhaps) {
        (HIDDEN_BY_ACCIDENT.., _) if is_much => Some((signs::HIDDEN_MUCH, surely)),
        (HIDDEN_BY_ACCIDENT.., _) => Some((signs::HIDDEN, surely)),
        (_, HIDDEN_MUCH..) => Some((signs::HIDDEN_MUCH_PERHAPS, perhaps)),
        (_, HIDDEN_BY_ACCIDENT..) => Some((signs::HIDDEN_PERHAPS, perhaps)),
        _ => None,
    };
    if let Some((sign, letters)) = sign {
        found.add(sign, Some(format!("{letters} letters")));
    }
    let unsaid = content.unsaid;
    if content.has_page && unsaid >= APART && unsaid * 2 >= content.characters {
        found.add(signs::PLAIN_TEXT_APART, Some(format!("{unsaid} letters")));
    }
}

/// The pictures that came with `message` and that its page does not show: many
/// readers show them below it. Each by the bytes of its file.
fn attached<'m>(content: &'m Content, message: &'m Message) -> impl Iterator<Item = usize> + 'm {
    let is_on_the_page = |part: usize| {
        let mut pictures = content.pictures.iter();
        pictures.any(|picture| picture.file == PictureFile::Part(part))
    };
    let parts = message.parts.iter().enumerate();
    let pictures =
        parts.filter(|(_, part)| part.content == Holds::Leaf && part.media_type == "image");
    pictures
        .filter(move |&(at, _)| !is_on_the_page(at))
        .map(|(_, part)| part.body.len())
}

/// The bytes of the file of `picture`, when it came with the message.
fn file_bytes(picture: &Picture, message: &Message) -> Option<usize> {
    match picture.file {
        PictureFile::Part(part) => message.parts.get(part).map(|part| part.body.len()),
        PictureFile::Page(bytes) => Some(bytes),
        PictureFile::Remote(_) | PictureFile::Unknown => None,
    }
}

/// Whether the message says all in its pictures.
fn look_at_the_shape(content: &Content, message: &Message, found: &mut Found) {
    // What was not read may be the text.
    if content.surely_shown >= SOME_TEXT || content.unread.for_want_of_memory {
        return;
    }
    let says_nothing = content.surely_shown < NO_TEXT;
    let place = |picture: &Picture| Some(picture.width? * picture.height?);
    let bytes = |picture: &Picture| file_bytes(picture, message);
    let is_a_logo = |picture: &&Picture| match (place(picture), bytes(picture)) {
        (Some(place), _) => place < SMALL_PLACE,
        (None, Some(bytes)) => bytes < LARGE_FILE,
        // The mark of a firm often has no size, and so has a whole advertisement.
        (None, None) => !says_nothing,
    };
    let shown = content.pictures.iter();
    let shown = shown.filter(|picture| picture.is_seen && !picture.is_background);
    let shown: Vec<_> = shown.filter(|picture| !is_a_logo(picture)).collect();
    let attached: Vec<_> = attached(content, message)
        .filter(|&bytes| bytes >= LARGE_FILE)
        .collect();
    let count = shown.len() + attached.len();
    if count == 0 {
        return;
    }
    let is_a_large_file = |picture: &&Picture| {
        place(picture).is_none() && bytes(picture).is_some_and(|bytes| bytes >= LARGE_FILE)
    };
    let places: f32 = shown.iter().filter_map(|picture| place(picture)).sum();
    if !attached.is_empty() || shown.iter().any(is_a_large_file) || places >= LARGE_PLACE {
        found.add(signs::LARGE_PICTURE, None);
    }
    if count >= MANY {
        found.add(signs::MANY_PICTURES, Some(count.to_string()));
    }
    let came = shown.iter().filter_map(|picture| bytes(picture));
    let came: usize = came.chain(attached).sum();
    if came >= LARGE_FILE {
        found.add(signs::PICTURE_BYTES, None);
    }
    if came == 0 {
        found.add(signs::REMOTE_PICTURES, None);
    }
    // A map has its links on parts of the picture.
    let is_a_map = |link: &Link| {
        link.place == Place::Area && link.seen > 0 && matches!(link.target, Target::Remote(_))
    };
    let is_linked =
        shown.iter().any(|picture| picture.is_linked) || content.links.iter().any(is_a_map);
    if !is_linked {
        found.has_no_linked_picture();
    }
}

fn look_at_the_sending(sending: Sending, found: &mut Found) {
    if sending.has_unsubscribe {
        return;
    }
    if sending.is_bulk && !sending.is_automatic {
        found.add(signs::NO_UNSUBSCRIBE, None);
    } else if sending.is_of_a_platform {
        found.add(signs::PLATFORM_ALONE, None);
    }
}

/// The limits past which nobody knows which texts there are.
const OF_TEXTS: [Limit; 6] = [
    Limit::Size,
    Limit::HeaderFields,
    Limit::Depth,
    Limit::Parts,
    Limit::EncodedNesting,
    Limit::DecodedBytes,
];

fn look_at_the_unread(content: &Content, message: &Message, found: &mut Found) {
    let has_stopped = |limit: &Limit| message.stopped_by.contains(limit);
    if content.unread.past_a_limit || OF_TEXTS.iter().any(has_stopped) {
        found.add(signs::NOT_READ, Some("limits".to_owned()));
    }
    // A sheet may hold the letters of a whole font: the texts beside it are there.
    let shown = if content.unread.is_sheet_cut {
        content.characters
    } else {
        content.surely_shown
    };
    let shows_little = shown < SOME_TEXT;
    if content.unread.past_a_limit && shows_little && !content.unread.is_of_pictures {
        found.add(signs::BEHIND_FILLER, None);
    }
    if content.unread.for_want_of_memory {
        found.add(signs::NO_MEMORY, None);
    }
}

/// The step `count` is in, whose words say no exact number: a filter that learns
/// has few of them.
fn step(count: usize) -> &'static str {
    match count {
        0 => "none",
        1 => "one",
        2..5 => "few",
        5..20 => "some",
        _ => "many",
    }
}

/// The same for the letters of a text or the kilobytes of a file.
fn size(count: usize) -> &'static str {
    match count {
        0 => "none",
        1..50 => "tiny",
        50..SOME_TEXT => "short",
        SOME_TEXT..2_000 => "medium",
        _ => "long",
    }
}

fn facts(content: &Content, message: &Message, hosts: &[DomainName], found: &Found) -> Facts {
    let facts = hosts
        .iter()
        .fold(Facts::new(), |facts, host| facts.link_domain(host.as_str()));
    let facts = found.names().fold(facts, |facts, name| facts.token(name));
    if content.unread.is_nothing_read {
        return facts;
    }
    let pictures = &content.pictures;
    let in_the_page = pictures.iter().filter_map(|picture| match picture.file {
        PictureFile::Page(bytes) => Some(bytes),
        _ => None,
    });
    let in_the_page: Vec<_> = in_the_page.collect();
    let hidden = content.hidden;
    let has_no_plain_text = content.has_page && text_parts(message).iter().all(|text| text.is_html);
    let counts = [
        Some(format!("text-{}", size(content.characters))),
        Some(format!("links-{}", step(content.links.len()))),
        Some(format!("pictures-{}", step(pictures.len()))),
        (!in_the_page.is_empty()).then(|| {
            let kilobytes = in_the_page.iter().sum::<usize>().div_ceil(1024);
            let count = step(in_the_page.len());
            format!("pictures-in-page-{count}-{}", size(kilobytes))
        }),
        (hidden.at_the_start > 0).then(|| format!("hidden-start-{}", size(hidden.at_the_start))),
        (hidden.maybe_at_the_start > 0)
            .then(|| format!("hidden-start-perhaps-{}", size(hidden.maybe_at_the_start))),
        (hidden.quoted > 0).then(|| format!("hidden-quoted-{}", size(hidden.quoted))),
        (hidden.maybe_quoted > 0)
            .then(|| format!("hidden-quoted-perhaps-{}", size(hidden.maybe_quoted))),
        (hidden.for_programs > 0)
            .then(|| format!("hidden-for-programs-{}", size(hidden.for_programs))),
        (hidden.surely > 0).then(|| format!("hidden-{}", size(hidden.surely))),
        (hidden.maybe > 0).then(|| format!("hidden-perhaps-{}", size(hidden.maybe))),
        (hidden.doubtful > 0).then(|| format!("hidden-in-doubt-{}", size(hidden.doubtful))),
        has_no_plain_text.then(|| "page-alone".to_owned()),
    ];
    let counts = counts.into_iter().flatten();
    counts.fold(facts, |facts, token| facts.token(&token))
}

#[cfg(test)]
#[path = "weigh_tests.rs"]
mod tests;
