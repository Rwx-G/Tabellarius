//! Reads the texts of a message, those most readers see before the others.

use std::collections::{BTreeMap, HashSet};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;

use tabellarius_mime::{
    Bodies, Html, Message, Outline, PagePicture, PictureSource, TextStyle, text_parts,
};
use tabellarius_types::limits::{
    SPAM_LINK_TEXT_MAX_BYTES, SPAM_SHOWN_TEXT_MAX_BYTES, SPAM_TEXT_SOURCE_MAX_BYTES,
};
use tabellarius_types::text::{on_one_line, searched};

use super::links::{self, Link, Picture, PictureFile, Place, Target};
use super::sight::Sight;
use super::{Content, Unread};

/// Says whether to go on.
type GoOn<'g> = &'g mut dyn FnMut() -> bool;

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
    reading.content.unread = Unread {
        past_a_limit: whole > SPAM_TEXT_SOURCE_MAX_BYTES,
        for_want_of_memory: source < whole.min(SPAM_TEXT_SOURCE_MAX_BYTES),
        is_nothing_read: false,
    };
    let mut bodies = Bodies::new(message, bytes);
    let mut left = source;
    for text in parts {
        if left == 0 {
            break;
        }
        let read = bodies.start_of_text(text.part, left);
        left -= length(text.part).min(left);
        let Ok((written, _)) = read else {
            reading.content.unread.past_a_limit = true;
            continue;
        };
        if text.is_html {
            let html = Html::read(&written);
            drop(written);
            reading.page(html.outline(go_on)?, text.is_shown, go_on)?;
        } else {
            reading.plain(&written, text.is_shown, go_on)?;
        }
    }
    Some(reading.ended())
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

    fn of(text: &str) -> impl Iterator<Item = &str> {
        let words = text.split(|it: char| !it.is_alphanumeric());
        words.filter(|word| !word.is_empty())
    }

    fn add(&mut self, text: &str) {
        for word in Self::of(text) {
            let hash = self.hash(word);
            self.seen.insert(hash);
        }
    }

    /// The letters and digits of the words of `text` that are not among these.
    /// Addresses are left out.
    fn unseen(&self, text: &str) -> usize {
        text.split_whitespace()
            .filter(|piece| !links::has_address(piece))
            .flat_map(Self::of)
            .filter(|word| !self.seen.contains(&self.hash(word)))
            .map(|word| word.chars().count())
            .sum()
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

struct Reading<'m> {
    /// The parts that have a `Content-ID`, by it.
    by_id: BTreeMap<&'m str, usize>,
    words: Words,
    text: Start,
    links: Vec<Link>,
    pictures: Vec<Picture>,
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
                self.text.add(line);
                self.words.add(line);
            } else {
                self.content.unsaid += self.words.unseen(line);
            }
            self.addresses(line, is_shown);
        }
        Some(())
    }

    /// Adds the addresses in `text`, of which a reader makes links.
    fn addresses(&mut self, text: &str, is_seen: bool) {
        for (written, target) in links::addresses(text) {
            let mut start = Start::of_at_most(SPAM_LINK_TEXT_MAX_BYTES);
            start.add(written);
            self.links.push(Link {
                target,
                place: Place::Text,
                seen: if is_seen { start.characters } else { 0 },
                text: start.ended(),
                times: 1,
            });
        }
    }

    fn page(&mut self, page: Outline<'_>, is_shown: bool, go_on: GoOn<'_>) -> Option<()> {
        let Outline {
            texts,
            links,
            pictures,
        } = page;
        self.content.has_page = true;
        self.content.unread.past_a_limit |= texts.is_cut;
        let mut of_links: Vec<Start> = Vec::new();
        of_links.resize_with(links.len(), || Start::of_at_most(SPAM_LINK_TEXT_MAX_BYTES));
        let sights = sights(texts.texts.iter().map(|text| &text.style));
        self.text.part(Gap::Line);
        for (text, sight) in texts.texts.iter().zip(&sights) {
            if !go_on() {
                return None;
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
            if is_shown {
                self.text.add(text.text);
            }
            if is_shown && *sight == Sight::Shown {
                self.words.add(text.text);
            }
            match text.link.and_then(|link| of_links.get_mut(link)) {
                Some(link) => {
                    // On one line, whatever it is.
                    link.part(gap.min(Gap::Space));
                    link.add(text.text);
                }
                None => self.addresses(text.text, is_shown),
            }
        }
        let first = sights.iter().position(|sight| sight.is_seen());
        for (at, (text, sight)) in texts.texts.iter().zip(&sights).enumerate() {
            if !go_on() {
                return None;
            }
            let hidden = &mut self.content.hidden;
            let count = match (is_shown, sight) {
                (true, Sight::Shown) => continue,
                (false, sight) if !sight.is_seen() => continue,
                (false, _) => &mut self.content.unsaid,
                (true, Sight::Doubtful) => &mut hidden.doubtful,
                _ if first.is_none_or(|first| at < first) => &mut hidden.at_the_start,
                (true, Sight::MaybeHidden) => &mut hidden.maybe,
                (true, Sight::Hidden) => &mut hidden.surely,
            };
            *count += self.words.unseen(text.text);
        }
        let targets: Vec<_> = links
            .into_iter()
            .map(|link| (Target::of(link.target), link.is_area))
            .collect();
        let mut seen: Vec<usize> = of_links.iter().map(|text| text.characters).collect();
        for picture in pictures {
            let link = picture.link;
            let leads_to = link.and_then(|link| targets[link].0.as_ref());
            let is_linked = matches!(leads_to, Some(Target::Remote(_)));
            let picture = self.picture(picture, is_linked, is_shown);
            if let Some(link) = link
                && picture.is_seen
                && !picture.is_background
            {
                seen[link] = seen[link].saturating_add(picture.letters());
            }
            self.pictures.push(picture);
        }
        for (((target, is_area), text), seen) in targets.into_iter().zip(of_links).zip(seen) {
            let Some(target) = target else {
                continue;
            };
            let (place, seen) = if is_area {
                (Place::Area, links::letters_of_an_area())
            } else {
                (Place::Page, seen)
            };
            self.links.push(Link {
                target,
                place,
                text: text.ended(),
                seen: if is_shown { seen } else { 0 },
                times: 1,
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

/// The sight of each text by its style, which those one after the other share.
fn sights<'s>(styles: impl Iterator<Item = &'s Arc<TextStyle>>) -> Vec<Sight> {
    let mut last: Option<(&Arc<TextStyle>, Sight)> = None;
    styles
        .map(|style| {
            let sight = match last {
                Some((known, sight)) if Arc::ptr_eq(known, style) => sight,
                _ => Sight::of_a_text(style),
            };
            last = Some((style, sight));
            sight
        })
        .collect()
}
