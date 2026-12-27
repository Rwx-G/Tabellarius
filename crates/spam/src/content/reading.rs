//! Reads the texts of a message, those most readers see before the others.

use std::collections::{BTreeMap, HashSet};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;

use tabellarius_mime::{
    Bodies, Html, LinkKind, Message, Outline, PagePicture, PictureSource, StyledText, TextStyle,
    text_parts,
};
use tabellarius_types::limits::{
    SPAM_LINK_TEXT_MAX_BYTES, SPAM_SHOWN_TEXT_MAX_BYTES, SPAM_TEXT_PASSED_MAX_BYTES,
    SPAM_TEXT_SOURCE_MAX_BYTES,
};
use tabellarius_types::text::{on_one_line, searched};

use super::Content;
use super::links::{self, Link, Picture, PictureFile, Place, Target};
use super::sight::Sight;

/// Says whether to go on.
type GoOn<'g> = &'g mut dyn FnMut() -> bool;

/// The characters of the line that may stand before the hidden start of a
/// newsletter.
const SHORT_LINE: usize = 80;

/// The bytes of a line of the header of a forwarded message that are looked at.
const HEADER_LINE: usize = 300;

/// The characters of the name of such a line, in any language.
const HEADER_NAME: usize = 25;

/// So many such lines in a row are a header when one of them has an address.
const HEADER_LINES: usize = 3;

/// So many are one without an address: some mail programs write the names alone.
const HEADER_LINES_OF_NAMES: usize = 4;

/// The characters of the line that says that a message was forwarded.
const MARKER_LINE: usize = 100;

/// No header in letters smaller than this, in pixels, is one its reader sees.
const HEADER_SIZE: f32 = 8.0;

/// What the line before a quoted message ends with, but for a colon, or has near its
/// end: that its author wrote it, as the common mail programs say it in the languages
/// of their users. In small letters.
const WROTE: &[&str] = &[
    "a \u{e9}crit",
    "a scris",
    "escreveu",
    "escribi\u{f3}",
    "ezt \u{ed}rta",
    "ha escrit",
    "ha scritto",
    "kirjoitti",
    "napisa\u{142}",
    "napsal",
    "nap\u{ed}sal",
    "schreef",
    "schrieb",
    "skrev",
    "wrote",
    "yazd\u{131}",
    "\u{3ad}\u{3b3}\u{3c1}\u{3b1}\u{3c8}\u{3b5}",
    "\u{43d}\u{430}\u{43f}\u{438}\u{441}\u{430}",
    "\u{43f}\u{438}\u{448}\u{435}\u{442}",
    "\u{5db}\u{5ea}\u{5d1}",
    "\u{643}\u{62a}\u{628}",
    "\u{5199}\u{9053}",
    "\u{5beb}\u{9053}",
    "\u{66f8}\u{304d}\u{307e}\u{3057}\u{305f}",
    "\u{c791}\u{c131}",
];

/// What the line has that says that a message was forwarded, likewise.
const FORWARDED: &[&str] = &[
    "doorgestuurd bericht",
    "forwarded message",
    "mensagem encaminhada",
    "mensaje reenviado",
    "mensaje original",
    "mensagem original",
    "message d'origine",
    "message d\u{2019}origine",
    "message transf\u{e9}r\u{e9}",
    "messaggio inoltrato",
    "messaggio originale",
    "oorspronkelijk bericht",
    "original message",
    "przekazana wiadomo\u{15b}\u{107}",
    "urspr\u{fc}ngliche nachricht",
    "vidarebefordrat meddelande",
    "videresendt melding",
    "weitergeleitete nachricht",
    "\u{43f}\u{435}\u{440}\u{435}\u{441}\u{43b}\u{430}\u{43d}\u{43d}\u{43e}\u{435} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435}",
    "\u{43f}\u{435}\u{440}\u{435}\u{441}\u{44b}\u{43b}\u{430}\u{435}\u{43c}\u{43e}\u{435} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435}",
    "\u{8f6c}\u{53d1}\u{7684}\u{90ae}\u{4ef6}",
    "\u{8ee2}\u{9001}\u{3055}\u{308c}\u{305f}\u{30e1}\u{30c3}\u{30bb}\u{30fc}\u{30b8}",
    "\u{c804}\u{b2ec}\u{b41c} \u{ba54}\u{c77c}",
];

/// What `source` bytes of the texts of `message` say, `None` once `go_on` says to
/// stop.
pub(super) fn read(
    message: &Message,
    bytes: &[u8],
    source: usize,
    go_on: GoOn<'_>,
) -> Option<Content> {
    let mut parts = text_parts(message);
    parts.sort_by_key(|text| !text.is_shown);
    let length = |part: usize| message.parts[part].body.len();
    let whole: usize = parts.iter().map(|text| length(text.part)).sum();
    let mut reading = Reading::of(message);
    let mut bodies = Bodies::new(message, bytes);
    let (mut left, mut unpassed) = (source, SPAM_TEXT_PASSED_MAX_BYTES);
    let (mut is_cut, mut is_undecoded) = (false, false);
    for text in parts {
        if left == 0 {
            is_cut |= length(text.part) > 0;
        } else if text.is_html {
            let Ok(start) = bodies.start_of_page(text.part, left, unpassed, go_on) else {
                is_undecoded = true;
                continue;
            };
            let mut start = start?;
            left -= start.kept.min(left);
            unpassed -= start.passed.min(unpassed);
            is_cut |= start.is_cut;
            if start.is_cut {
                end_a_cut_picture(&mut start.text);
            }
            let html = Html::read_while(&start.text, go_on)?;
            let is_sheet_cut = start.is_sheet_cut;
            reading.content.unread.is_sheet_cut |= is_sheet_cut;
            drop(start);
            let page = Page {
                outline: html.outline(go_on)?,
                is_shown: text.is_shown,
                is_sheet_cut,
            };
            reading.page(page, go_on)?;
        } else {
            let read = bodies.start_of_text(text.part, left);
            let Ok((written, _)) = read else {
                is_undecoded = true;
                continue;
            };
            is_cut |= length(text.part) > left;
            left -= length(text.part).min(left);
            reading.plain(&written, text.is_shown, go_on)?;
        }
    }
    let unread = &mut reading.content.unread;
    unread.past_a_limit |= is_undecoded || is_cut && whole > SPAM_TEXT_SOURCE_MAX_BYTES;
    unread.for_want_of_memory = is_cut && source < whole.min(SPAM_TEXT_SOURCE_MAX_BYTES);
    unread.is_of_pictures = reading.picture_bytes >= source / 2;
    Some(reading.ended())
}

/// Ends the tag of a picture that `page` stops in the middle of, so that the parser
/// tells whether it shows: most of the bytes of such a page are its file.
fn end_a_cut_picture(page: &mut String) {
    const START: &str = "data:image/";
    let last = page.rsplit(['"', '\'', '=']).next().unwrap_or_default();
    let start = last.get(..START.len());
    if start.is_some_and(|start| start.eq_ignore_ascii_case(START)) {
        let before = page[..page.len() - last.len()].chars().next_back();
        page.extend(before.filter(|before| *before != '='));
        page.push('>');
    }
}

/// Whether `letter` is of a script that puts no space between its words.
fn is_unspaced(letter: char) -> bool {
    matches!(letter,
        // Thai and Lao, Myanmar, Khmer.
        '\u{0e00}'..='\u{0eff}' | '\u{1000}'..='\u{109f}' | '\u{1780}'..='\u{17ff}'
        // Kana, and the characters of Chinese.
        | '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'
        | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}')
}

/// The words a reader sees, whatever their case, by their hash.
#[derive(Default)]
struct Words {
    seen: HashSet<u64>,
    /// Of its own for each message, so nobody can choose words that share one.
    state: RandomState,
}

impl Words {
    fn hash(&self, word: &str) -> u64 {
        let mut hasher = self.state.build_hasher();
        for letter in word.chars().flat_map(char::to_lowercase) {
            hasher.write_u32(letter.into());
        }
        hasher.finish()
    }

    /// Calls `each` with the words of `text`, and the letters each stands for.
    /// Where nothing parts the words, each two letters one after the other are one.
    fn each<'t>(text: &'t str, mut each: impl FnMut(&'t str, usize)) {
        for run in text.split(|it: char| !it.is_alphanumeric()) {
            let mut rest = run;
            while let Some(first) = rest.chars().next() {
                let is_apart = is_unspaced(first);
                let end = rest.find(|it: char| is_unspaced(it) != is_apart);
                let (word, after) = rest.split_at(end.unwrap_or(rest.len()));
                rest = after;
                let mut ends = word.char_indices().map(|(at, it)| at + it.len_utf8());
                if !is_apart || ends.clone().nth(1).is_none() {
                    each(word, word.chars().count());
                    continue;
                }
                let starts = word.char_indices().map(|(at, _)| at);
                ends.next();
                for (start, end) in starts.zip(ends) {
                    each(&word[start..end], if start == 0 { 2 } else { 1 });
                }
            }
        }
    }

    fn add(&mut self, text: &str) {
        Self::each(text, |word, _| {
            let hash = self.hash(word);
            self.seen.insert(hash);
        });
    }

    /// The letters and digits of the words of `text` that are not among these.
    /// Addresses are left out.
    fn unseen(&self, text: &str) -> usize {
        let mut unseen = 0;
        for piece in text.split_whitespace() {
            if links::has_address(piece) {
                continue;
            }
            Self::each(piece, |word, letters| {
                if !self.seen.contains(&self.hash(word)) {
                    unseen += letters;
                }
            });
        }
        unseen
    }
}

/// The lines of a page that may be the header of a message that is answered or
/// forwarded. Those of a header are told by their shape, in whatever language the
/// mail program writes them: a name, a colon, and what it is. One line alone is told by
/// its words: [`WROTE`], or [`FORWARDED`] above the first line of a header.
#[derive(Default)]
struct Header {
    line: String,
    is_small: bool,
    /// Whether something of its own shows on the page before this line.
    is_below_a_text: bool,
    /// The same of the first of the lines that count.
    begins_below_a_text: bool,
    /// The lines of a header right before this one.
    count: usize,
    has_mailbox: bool,
    /// Whether the line that says it stands before them.
    is_marked: bool,
}

/// What a line may be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    /// A name whose value is in the next cell of a table.
    Name,
    /// One of a header.
    OfAHeader,
    /// The one that says that a message was forwarded.
    Marker,
    /// The one that says who wrote what follows.
    Attribution,
    Other,
}

const COLONS: [char; 2] = [':', '\u{ff1a}'];

impl Line {
    fn of(line: &str) -> Self {
        let small = line.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| small.contains(word));
        // Some say no more than the date and the address.
        let has_a_date = small.contains('@') && small.contains(|it: char| it.is_ascii_digit());
        let is_dated = has_a_date && small.trim_end_matches(COLONS).trim_end().ends_with('>');
        if line.ends_with(COLONS) && (has(WROTE) || is_dated) {
            return Self::Attribution;
        }
        if line.chars().count() <= MARKER_LINE && has(FORWARDED) {
            return Self::Marker;
        }
        match line.split_once(COLONS) {
            Some((name, value))
                if name.trim().chars().count() <= HEADER_NAME
                    && name.contains(char::is_alphabetic) =>
            {
                if value.is_empty() {
                    Self::Name
                } else {
                    Self::OfAHeader
                }
            }
            _ => Self::Other,
        }
    }
}

impl Header {
    fn add(&mut self, text: &StyledText<'_>, is_below_a_text: bool) {
        if self.line.is_empty() {
            self.is_below_a_text = is_below_a_text;
        }
        let size = text.style.font_size.value;
        self.is_small |= size.is_some_and(|size| size < HEADER_SIZE);
        let room = HEADER_LINE.saturating_sub(self.line.len());
        let text = text.text;
        self.line.push_str(&text[..text.floor_char_boundary(room)]);
    }

    /// Ends the line, and tells whether a header is whole with it, below something its
    /// sender wrote: a message that is all below one is nobody's quote.
    fn is_whole(&mut self) -> bool {
        let line = self.line.trim();
        if line.is_empty() {
            return false;
        }
        let kind = if self.is_small {
            Line::Other
        } else {
            Line::of(line)
        };
        if kind == Line::Name {
            return false;
        }
        if self.count == 0 && !self.is_marked {
            self.begins_below_a_text = self.is_below_a_text;
        }
        match kind {
            Line::OfAHeader => {
                self.count += 1;
                self.has_mailbox |= line.contains('@');
            }
            Line::Marker => {
                self.count = 0;
                self.is_marked = true;
                self.begins_below_a_text = self.is_below_a_text;
            }
            Line::Name | Line::Attribution | Line::Other => {
                self.count = 0;
                self.has_mailbox = false;
                self.is_marked = false;
            }
        }
        self.line.clear();
        self.is_small = false;
        let is_one = kind == Line::Attribution
            || self.is_marked && self.count > 0
            || self.has_mailbox && self.count >= HEADER_LINES
            || self.count >= HEADER_LINES_OF_NAMES;
        is_one && self.begins_below_a_text
    }
}

/// The parts of a page by its texts: the start of it, and what is forwarded.
struct Layout {
    /// The first text after the start: see [`Hidden::at_the_start`].
    ///
    /// [`Hidden::at_the_start`]: super::Hidden::at_the_start
    start: usize,
    /// The first text below the header of a forwarded message.
    forwarded: usize,
}

impl Layout {
    fn of(texts: &[StyledText<'_>], sights: &[Sight]) -> Self {
        let (mut start, mut forwarded) = (None, None);
        let (mut characters, mut is_new_line) = (0, false);
        // The place after the last text that shows.
        let mut after = 0;
        let mut is_below_a_text = false;
        let mut header = Header::default();
        for (at, (text, sight)) in texts.iter().zip(sights).enumerate() {
            is_new_line |= text.starts_line;
            if *sight != Sight::Shown || text.characters == 0 {
                continue;
            }
            let is_second = is_new_line && characters > 0;
            characters += text.characters;
            if is_second || characters > SHORT_LINE {
                start.get_or_insert(at);
            }
            if is_new_line && forwarded.is_none() && header.is_whole() {
                forwarded = Some(after);
            }
            if forwarded.is_some() && start.is_some() {
                break;
            }
            header.add(text, is_below_a_text);
            is_below_a_text |= text.text.contains(char::is_alphanumeric);
            is_new_line = false;
            after = at + 1;
        }
        let forwarded = forwarded.or_else(|| header.is_whole().then_some(after));
        Self {
            start: start.unwrap_or(texts.len()),
            forwarded: forwarded.unwrap_or(texts.len()),
        }
    }

    /// Whether the text at this place is one of a message that is answered or
    /// forwarded: below its header, and in the same quote if that one starts there. A
    /// quote without a header is nobody else's: whoever writes a message writes its
    /// elements as well.
    fn is_quoted(&self, texts: &[StyledText<'_>], at: usize) -> bool {
        let is_in_a_quote = |at: usize| texts.get(at).is_some_and(|text| text.is_quoted);
        at >= self.forwarded && (is_in_a_quote(at) || !is_in_a_quote(self.forwarded))
    }
}

/// What stands between two characters of a text.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Gap {
    #[default]
    None,
    Space,
    Line,
}

/// The start of a text a reader sees, as it is put together.
struct Start {
    text: String,
    most: usize,
    gap: Gap,
    is_cut: bool,
    /// The characters of all of it that show something.
    characters: usize,
}

impl Start {
    fn of_at_most(most: usize) -> Self {
        Self {
            text: String::new(),
            most,
            gap: Gap::None,
            is_cut: false,
            characters: 0,
        }
    }

    fn part(&mut self, gap: Gap) {
        self.gap = self.gap.max(gap);
    }

    /// Adds `text`, whose line breaks are only spaces.
    fn add(&mut self, text: &str) {
        for character in text.chars() {
            let Some(shown) = searched(character).and_then(on_one_line) else {
                continue;
            };
            if shown.is_whitespace() {
                self.part(Gap::Space);
                continue;
            }
            self.characters += 1;
            if self.is_cut {
                continue;
            }
            let gap = match std::mem::take(&mut self.gap) {
                Gap::Space if !self.text.is_empty() => " ",
                Gap::Line if !self.text.is_empty() => "\n",
                _ => "",
            };
            if self.text.len() + gap.len() + shown.len_utf8() > self.most {
                self.is_cut = true;
                continue;
            }
            self.text.push_str(gap);
            self.text.push(shown);
        }
    }

    fn ended(mut self) -> String {
        self.text.shrink_to_fit();
        self.text
    }
}

/// One page of a message.
struct Page<'p> {
    outline: Outline<'p>,
    /// Whether most readers see it, not another one.
    is_shown: bool,
    /// Whether the rules that hide its texts may be missing.
    is_sheet_cut: bool,
}

struct Reading<'m> {
    /// The parts that have a `Content-ID`, by it.
    by_id: BTreeMap<&'m str, usize>,
    words: Words,
    text: Start,
    links: Vec<Link>,
    pictures: Vec<Picture>,
    /// The bytes of the files of pictures in the pages.
    picture_bytes: usize,
    content: Content,
}

impl<'m> Reading<'m> {
    fn of(message: &'m Message) -> Self {
        let parts = message.parts.iter().enumerate();
        Self {
            by_id: parts
                .filter_map(|(place, part)| Some((part.content_id.as_deref()?, place)))
                .collect(),
            words: Words::default(),
            text: Start::of_at_most(SPAM_SHOWN_TEXT_MAX_BYTES),
            links: Vec::new(),
            pictures: Vec::new(),
            picture_bytes: 0,
            content: Content::default(),
        }
    }

    fn plain(&mut self, text: &str, is_shown: bool, go_on: GoOn<'_>) -> Option<()> {
        for line in text.lines() {
            if !go_on() {
                return None;
            }
            if is_shown {
                self.text.part(Gap::Line);
                let before = self.text.characters;
                self.text.add(line);
                self.content.surely_shown += self.text.characters - before;
                self.words.add(line);
            } else {
                self.content.unsaid += self.words.unseen(line);
            }
            self.addresses(line, is_shown, go_on)?;
        }
        Some(())
    }

    /// Adds the addresses in `text`, of which a reader makes links.
    fn addresses(&mut self, text: &str, is_seen: bool, go_on: GoOn<'_>) -> Option<()> {
        for (written, target) in links::addresses(text) {
            if !go_on() {
                return None;
            }
            let mut start = Start::of_at_most(SPAM_LINK_TEXT_MAX_BYTES);
            start.add(written);
            self.links.push(Link {
                target,
                place: Place::Text,
                seen: if is_seen { start.characters } else { 0 },
                text: start.ended(),
                times: 1,
                is_quoted: false,
            });
        }
        Some(())
    }

    fn page(&mut self, page: Page<'_>, go_on: GoOn<'_>) -> Option<()> {
        let is_shown = page.is_shown;
        let Outline {
            texts,
            links,
            pictures,
        } = page.outline;
        self.content.has_page = true;
        self.content.unread.past_a_limit |= texts.is_cut;
        let mut of_links: Vec<Start> = Vec::new();
        of_links.resize_with(links.len(), || Start::of_at_most(SPAM_LINK_TEXT_MAX_BYTES));
        let sights = sights(&texts.texts, page.is_sheet_cut);
        let layout = Layout::of(&texts.texts, &sights);
        // Of each link whether a text of it is in a quote.
        let mut are_quoted = vec![false; links.len()];
        self.text.part(Gap::Line);
        for (at, (text, sight)) in texts.texts.iter().zip(&sights).enumerate() {
            if !go_on() {
                return None;
            }
            if let Some(link) = text.link.and_then(|link| are_quoted.get_mut(link)) {
                *link |= layout.is_quoted(&texts.texts, at);
            }
            let gap = if text.starts_line {
                Gap::Line
            } else {
                Gap::None
            };
            if is_shown {
                self.text.part(gap);
            }
            if !sight.is_seen() {
                continue;
            }
            let before = self.text.characters;
            if is_shown {
                self.text.add(text.text);
            }
            if is_shown && *sight == Sight::Shown {
                self.words.add(text.text);
                self.content.surely_shown += self.text.characters - before;
            }
            match text.link.and_then(|link| of_links.get_mut(link)) {
                Some(link) => {
                    // On one line, whatever it is.
                    link.part(gap.min(Gap::Space));
                    link.add(text.text);
                }
                None => self.addresses(text.text, is_shown, go_on)?,
            }
        }
        for (at, (text, sight)) in texts.texts.iter().zip(&sights).enumerate() {
            if !go_on() {
                return None;
            }
            let hidden = &mut self.content.hidden;
            let count = match (is_shown, sight) {
                (true, Sight::Shown | Sight::Folded) => continue,
                (false, sight) if !sight.is_seen() => continue,
                (false, _) => &mut self.content.unsaid,
                _ if text.is_for_programs => &mut hidden.for_programs,
                (true, Sight::Hidden) if at < layout.start => &mut hidden.at_the_start,
                _ if at < layout.start => &mut hidden.maybe_at_the_start,
                (true, Sight::Hidden) if layout.is_quoted(&texts.texts, at) => &mut hidden.quoted,
                _ if layout.is_quoted(&texts.texts, at) => &mut hidden.maybe_quoted,
                (true, Sight::Doubtful) => &mut hidden.doubtful,
                (true, Sight::MaybeHidden) => &mut hidden.maybe,
                (true, Sight::Hidden) => &mut hidden.surely,
            };
            *count += self.words.unseen(text.text);
        }
        let targets: Vec<_> = links
            .into_iter()
            .zip(are_quoted)
            .map(|(link, is_quoted)| (Target::of(link.target), link.kind, is_quoted))
            .collect();
        let mut seen: Vec<usize> = of_links.iter().map(|text| text.characters).collect();
        for picture in pictures {
            let link = picture.link;
            let leads_to = link.and_then(|link| targets[link].0.as_ref());
            let is_linked = matches!(leads_to, Some(Target::Remote(_)));
            let picture = self.picture(picture, is_linked, is_shown);
            if let PictureFile::Page(bytes) = picture.file
                && picture.is_seen
            {
                self.picture_bytes += bytes;
            }
            if let Some(link) = link
                && picture.is_seen
                && !picture.is_background
            {
                seen[link] = seen[link].saturating_add(picture.letters());
            }
            self.pictures.push(picture);
        }
        for (((target, kind, is_quoted), text), seen) in targets.into_iter().zip(of_links).zip(seen)
        {
            let Some(target) = target else {
                continue;
            };
            let (place, seen) = match kind {
                LinkKind::Around => (Place::Page, seen),
                LinkKind::Area => (Place::Area, links::letters_of_an_area()),
                LinkKind::Form => (Place::Form, links::letters_of_an_area()),
            };
            self.links.push(Link {
                target,
                place,
                text: text.ended(),
                seen: if is_shown { seen } else { 0 },
                times: 1,
                is_quoted,
            });
        }
        Some(())
    }

    fn picture(&self, picture: PagePicture, is_linked: bool, is_shown: bool) -> Picture {
        Picture {
            file: match picture.source {
                PictureSource::Remote(url) => PictureFile::Remote(links::host_of(url)),
                PictureSource::Part(id) => {
                    let part = self.by_id.get(&*id);
                    part.map_or(PictureFile::Unknown, |&part| PictureFile::Part(part))
                }
                PictureSource::Page(bytes) => PictureFile::Page(bytes),
                PictureSource::Unknown => PictureFile::Unknown,
            },
            width: picture.width,
            height: picture.height,
            is_background: picture.is_background,
            is_linked,
            is_seen: is_shown && Sight::of_a_picture(&picture.style).is_seen(),
        }
    }

    fn ended(self) -> Content {
        let mut room = links::ROOM;
        let (links, links_left_out) = links::settled(self.links, &mut room);
        let (pictures, pictures_left_out) = links::largest(self.pictures, &mut room);
        Content {
            is_text_cut: self.text.is_cut,
            characters: self.text.characters,
            text: self.text.ended(),
            links,
            links_left_out,
            pictures,
            pictures_left_out,
            ..self.content
        }
    }
}

/// The sight of each of `texts` by its style, which those one after the other share.
/// None surely shows when a rule may be missing.
fn sights(texts: &[StyledText<'_>], is_sheet_cut: bool) -> Vec<Sight> {
    let mut last: Option<(&Arc<TextStyle>, Sight)> = None;
    // What stands before a text that is folded away says that it is there.
    let mut before = Sight::Doubtful;
    let of_each = texts.iter().map(|text| {
        let style = &text.style;
        let sight = match last {
            Some((known, sight)) if Arc::ptr_eq(known, style) => sight,
            _ => Sight::of_a_text(style),
        };
        last = Some((style, sight));
        let sight = match sight {
            Sight::Shown if is_sheet_cut => Sight::Doubtful,
            Sight::Folded if !matches!(before, Sight::Shown | Sight::Folded) => Sight::Doubtful,
            sight => sight,
        };
        if text.characters > 0 {
            before = sight;
        }
        sight
    });
    of_each.collect()
}
