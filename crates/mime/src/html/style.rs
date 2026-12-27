//! How each text of a page shows: the cascade, for the properties that can
//! hide a text.

use std::collections::BTreeMap;
use std::sync::Arc;

use tabellarius_types::limits::{
    CSS_ANIMATION_VALUES_MAX, CSS_ANIMATIONS_MAX, CSS_MATCH_STEPS_MAX, CSS_MAYBES_MAX,
};
use tabellarius_types::text::shows_nothing;

use super::elements::{
    Fate, breaks_the_line, fate, is_a_quote, is_address, is_in_a_line, is_of_a_table,
};
use super::outline::{LinkKind, Outline, PagePicture, Places};
use super::tree::{Data, Id, Step, Tree};
use crate::css::colors::{self, Color, Read, legacy};
use crate::css::length::{Length, limited};
use crate::css::media::Holds;
use crate::css::says::{
    self, Layout, Position, Property, Says, Value, animations, font_element_size,
};
use crate::css::selectors::{Key, Selector};
use crate::css::sheet::{Declaration, Sheets, declarations};
use crate::steps::Steps;

/// The size of a text no style speaks of, in pixels.
const FONT_SIZE: f32 = 16.0;

/// The height of a line no style speaks of, times the size of its text.
const LINE_HEIGHT: f32 = 1.2;

/// The width a share of the page is taken of, in pixels: that of the narrowest
/// window. What is as many times as wide out of its place is out of any.
const NARROW_PAGE: f32 = 320.0;

/// No text is larger, in pixels.
const FONT_SIZE_MAX: f32 = 1e6;

/// What is known of a property of a text, before its reader does anything.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shown<T> {
    /// Its value on a screen, without the rules that depend on something else:
    /// the width of the window, a selector that is not read here. `None` when
    /// it is not worked out, such as a size that is a share of the window.
    pub value: Option<T>,
    /// Whether nothing the rules left out say could change it.
    pub is_certain: bool,
    /// What it may be by the rules left out: of all they say, what shows the
    /// text least. `None` when it is certain, and when what they say is not
    /// worked out.
    pub otherwise: Option<T>,
}

/// Which of two values shows a text least.
type Least<'l, T> = &'l dyn Fn(T, T) -> T;

impl<T: Copy + PartialEq> Shown<T> {
    const fn certain(value: T) -> Self {
        Self {
            value: Some(value),
            is_certain: true,
            otherwise: None,
        }
    }

    /// One that is not worked out.
    const UNKNOWN: Self = Self {
        value: None,
        is_certain: true,
        otherwise: None,
    };

    fn of(value: Option<T>) -> Self {
        Self {
            value,
            ..Self::UNKNOWN
        }
    }

    /// This one, or `other` by a rule that was left out.
    fn or_maybe(self, other: Self, least: Least<'_, T>) -> Self {
        if other.is_certain && other.value == self.value {
            return self;
        }
        let all = [self.otherwise, other.value, other.otherwise];
        Self {
            is_certain: false,
            otherwise: another(self.value, all, least),
            ..self
        }
    }

    /// What `both` makes of this one and `other`, for each value they may
    /// have.
    fn with<U: Copy + PartialEq, V: Copy + PartialEq>(
        self,
        other: Shown<U>,
        both: impl Fn(Option<T>, Option<U>) -> Option<V>,
        least: Least<'_, V>,
    ) -> Shown<V> {
        let value = both(self.value, other.value);
        if self.is_certain && other.is_certain {
            return Shown::of(value);
        }
        let mut others = [value; 3];
        if !other.is_certain {
            others[0] = both(self.value, other.otherwise);
        }
        if !self.is_certain {
            others[1] = both(self.otherwise, other.value);
            if !other.is_certain {
                others[2] = both(self.otherwise, other.otherwise);
            }
        }
        if value.is_some() && others == [value; 3] {
            // Such as nothing, which nothing multiplies.
            return Shown::of(value);
        }
        Shown {
            value,
            is_certain: false,
            otherwise: another(value, others, least),
        }
    }

    /// What `made` makes of it, for each value it may have.
    fn map<V: Copy + PartialEq>(self, made: impl Fn(T) -> V, least: Least<'_, V>) -> Shown<V> {
        self.with(Shown::certain(()), |value, _| value.map(&made), least)
    }

    fn uncertain(self) -> Self {
        Self {
            is_certain: false,
            ..self
        }
    }
}

/// Of the values that are known, the one that shows a text least, `value`
/// itself put aside.
fn another<T: Copy + PartialEq>(
    value: Option<T>,
    others: [Option<T>; 3],
    least: Least<'_, T>,
) -> Option<T> {
    let others = others.into_iter().filter(|other| *other != value);
    others.flatten().reduce(least)
}

/// Both of two conditions.
fn and(one: Option<bool>, other: Option<bool>) -> Option<bool> {
    match (one, other) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

/// One of them at least.
fn or(one: Option<bool>, other: Option<bool>) -> Option<bool> {
    and(one.map(|one| !one), other.map(|other| !other)).map(|neither| !neither)
}

const fn not_shown(one: bool, other: bool) -> bool {
    one && other
}

fn lesser(one: f32, other: f32) -> f32 {
    one.min(other)
}

fn greater(one: f32, other: f32) -> f32 {
    one.max(other)
}

/// A way to hide a text that is told and not worked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Hiding {
    /// `clip` cuts a part of an element out.
    Clip,
    /// `clip-path` does.
    ClipPath,
    /// `transform`, `translate` or `scale` moves it far or makes it much smaller,
    /// or turns it so that it may not show.
    Transform,
    /// `zoom` makes it half as large, or less.
    Zoom,
    /// A `letter-spacing` puts each letter over the one before.
    LetterSpacing,
    /// `-webkit-text-fill-color` paints it in another colour than its own.
    TextFill,
    /// `filter` may paint it so that nobody reads it.
    Filter,
    /// `content-visibility: hidden` skips it.
    ContentVisibility,
    /// It is in a `<details>` that is closed, outside of its summary.
    ClosedDetails,
    /// It is in a `<video>` or an `<audio>`, for a reader that has none of
    /// them.
    Media,
    /// A `mask` lets a part of an element show.
    Mask,
    /// It is in an element with `popover`, which shows once something opens it.
    Popover,
}

impl Hiding {
    /// All of them.
    pub const ALL: [Self; 12] = [
        Self::Clip,
        Self::ClipPath,
        Self::Transform,
        Self::Zoom,
        Self::LetterSpacing,
        Self::TextFill,
        Self::Filter,
        Self::ContentVisibility,
        Self::ClosedDetails,
        Self::Media,
        Self::Mask,
        Self::Popover,
    ];
}

/// The ways to hide a text that the elements around it have, or may have by a
/// rule that depends on something else.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Hidings(u16);

impl Hidings {
    /// Whether `hiding` is one of them.
    pub const fn has(self, hiding: Hiding) -> bool {
        self.0 & (1 << hiding as u8) != 0
    }

    /// Whether there is none.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn set(&mut self, hiding: Hiding, is_there: bool) {
        self.0 &= !(1 << hiding as u8);
        self.0 |= u16::from(is_there) << hiding as u8;
    }
}

impl std::fmt::Debug for Hidings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let there = Hiding::ALL.into_iter().filter(|&hiding| self.has(hiding));
        f.debug_set().entries(there).finish()
    }
}

/// How a text shows. It tells facts of the page: many honest messages hide
/// something, such as the text a list of messages shows after the subject.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextStyle {
    /// In pixels. An `ex` or a `ch` counts for half of the size around: the
    /// font alone knows it.
    pub font_size: Shown<f32>,
    /// The height of its lines, in pixels.
    pub line_height: Shown<f32>,
    /// That of the text.
    pub color: Shown<Color>,
    /// The colour behind the text: that of the nearest elements around which
    /// have one, white behind them all. A gradient of one colour is one. Images
    /// are not counted: a reader sees it while they are blocked.
    pub background: Shown<Color>,
    /// Whether an image is over that colour, behind the text.
    pub is_over_image: Shown<bool>,
    /// `false` when the element of the text, or one around, has
    /// `display: none`.
    pub is_displayed: Shown<bool>,
    /// `false` when its `visibility` is not `visible`.
    pub is_visible: Shown<bool>,
    /// From 0 to 1, those of the elements around counted in.
    pub opacity: Shown<f32>,
    /// The height or the width, in pixels, of the smallest element around that
    /// cuts what is too large for it (`overflow`). Infinite when none does, or
    /// when its size is a share of what is around.
    pub room: Shown<f32>,
    /// How far, in pixels, the text is moved out of the page: up or to the left,
    /// by a margin less than nothing, by `text-indent`, and by the sides of an
    /// element that is positioned; to the right where an element around cuts
    /// what goes past its side. Down the page and to the right a reader goes
    /// there. A share is taken of a narrow window. Those of the elements around
    /// are added.
    pub shift: Shown<f32>,
    /// `false` when `mso-hide` hides it in Outlook.
    pub is_shown_by_office: Shown<bool>,
    /// What else may hide it.
    pub hidings: Hidings,
}

impl TextStyle {
    /// How far the colour of the letters, as it shows, is from the one behind
    /// them: 0 for the same, 765 for black on white.
    pub fn contrast(&self) -> Shown<f32> {
        self.color.with(
            self.background,
            |color, behind| Some(distance(color?.over(behind?), behind)),
            &lesser,
        )
    }
}

/// What the elements in one take from it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Around {
    style: TextStyle,
    line: Shown<Line>,
    /// `text-indent`, which is part of the shift of the style.
    indent: Shown<f32>,
    /// The rest of that shift.
    shift: Shown<f32>,
    /// Whether an element cuts what goes past its right side.
    is_cut_aside: Shown<bool>,
    /// How many closed `<details>` hide what is here.
    closed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Line {
    /// Times the size of the text, whatever it is.
    Times(f32),
    Pixels(f32),
}

impl Line {
    fn pixels(self, font: f32) -> f32 {
        match self {
            Self::Times(times) => limited(times * font),
            Self::Pixels(pixels) => pixels,
        }
    }
}

impl Around {
    const PAGE: Self = Self {
        style: TextStyle {
            font_size: Shown::certain(FONT_SIZE),
            line_height: Shown::certain(FONT_SIZE * LINE_HEIGHT),
            color: Shown::certain(Color::BLACK),
            background: Shown::certain(Color::WHITE),
            is_over_image: Shown::certain(false),
            is_displayed: Shown::certain(true),
            is_visible: Shown::certain(true),
            opacity: Shown::certain(1.0),
            room: Shown::certain(f32::INFINITY),
            shift: Shown::certain(0.0),
            is_shown_by_office: Shown::certain(true),
            hidings: Hidings(0),
        },
        line: Shown::certain(Line::Times(LINE_HEIGHT)),
        indent: Shown::certain(0.0),
        shift: Shown::certain(0.0),
        is_cut_aside: Shown::certain(false),
        closed: 0,
    };
}

/// A text of a page, one for each run between two tags.
#[derive(Clone, PartialEq)]
pub struct StyledText<'x> {
    /// The text, its white space as written.
    pub text: &'x str,
    /// The characters of it that show something: neither white space nor one
    /// of those [`shows_nothing`] tells.
    pub characters: usize,
    /// The characters of the texts before it in the page, counted likewise,
    /// whether they show or not.
    pub before: usize,
    /// Whether it starts a line: something that is not in the line of a text
    /// stands between it and the text before. By the elements alone, not by
    /// their style.
    pub starts_line: bool,
    /// Whether it is in a message that is answered or forwarded: in a
    /// `<blockquote>`, or in an element a mail program puts one in.
    pub is_quoted: bool,
    /// Whether it is in an element with `itemscope`, which tells a program what
    /// the message is about (Schema.org).
    pub is_for_programs: bool,
    /// The link it is in, by its place among those of the page.
    pub link: Option<usize>,
    /// How it shows. Shared by the texts one after the other that show alike.
    pub style: Arc<TextStyle>,
}

impl std::fmt::Debug for StyledText<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the text: it is what the message says.
        f.debug_struct("StyledText")
            .field("characters", &self.characters)
            .field("before", &self.before)
            .field("starts_line", &self.starts_line)
            .field("is_quoted", &self.is_quoted)
            .field("is_for_programs", &self.is_for_programs)
            .field("link", &self.link)
            .field("style", &self.style)
            .finish_non_exhaustive()
    }
}

/// The texts of a page, in its order. One whose characters all show nothing
/// is left out.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StyledTexts<'x> {
    /// The texts.
    pub texts: Vec<StyledText<'x>>,
    /// The characters of all of them.
    pub characters: usize,
    /// How many style sheets the page has elsewhere (`<link>`, `@import`). They
    /// are not read, so no text is told as uncertain for them.
    pub other_sheets: usize,
    /// Whether a limit left some of the page or of its style out.
    pub is_cut: bool,
}

/// How strong a declaration is: the greatest wins (CSS Cascade Level 4,
/// section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    is_important: bool,
    /// Whether an animation sets it.
    is_animated: bool,
    is_in_attribute: bool,
    specificity: (u16, u16, u16),
    /// Its place among all, from 1 for those of the sheets.
    order: usize,
}

/// That of an attribute such as `bgcolor`: any rule is stronger.
const HINT: Rank = Rank {
    is_important: false,
    is_animated: false,
    is_in_attribute: false,
    specificity: (0, 0, 0),
    order: 0,
};

/// What one declaration says, once for each property.
#[derive(Clone, Copy, PartialEq)]
struct Saying {
    property: Property,
    value: Value,
    is_important: bool,
    is_animated: bool,
}

/// What the steps of an animation set, in any order: which one it is at is not known.
#[derive(Default)]
struct Animation {
    values: Vec<(Property, Value)>,
    /// Whether it sets more than are kept.
    is_cut: bool,
}

/// The animations of a page, by their names.
struct Animations<'s>(BTreeMap<&'s str, Animation>);

impl<'s> Animations<'s> {
    fn of(sheets: &'s Sheets<'_>, steps: &mut Steps<'_>) -> Self {
        let mut animations: BTreeMap<&str, Animation> = BTreeMap::new();
        for (name, declarations) in &sheets.animations {
            // The last of a name is the one a browser takes. Which one of the
            // vendors is not told here, so all count.
            let animation = animations.entry(name).or_default();
            for declaration in declarations {
                if animation.is_cut || !steps.goes_on() {
                    break;
                }
                for said in says::says(declaration) {
                    if animation.values.contains(&said) {
                        continue;
                    }
                    if animation.values.len() == CSS_ANIMATION_VALUES_MAX {
                        animation.is_cut = true;
                        break;
                    }
                    animation.values.push(said);
                }
            }
        }
        Self(animations)
    }
}

/// What the declarations of a rule, or those of a `style` attribute, say together.
struct Sayings<'a, 's> {
    animations: &'a Animations<'s>,
    said: Vec<Saying>,
    /// The place of each property in `said`, counted from 1, without `!important` and
    /// with it.
    places: [[u8; Property::COUNT]; 2],
    /// The animations named so far.
    named: Vec<&'a str>,
    /// Whether some of what they say is left out.
    is_cut: bool,
}

const _: () = assert!(2 * Property::COUNT < u8::MAX as usize);

impl<'a, 's> Sayings<'a, 's> {
    fn new(animations: &'a Animations<'s>) -> Self {
        Self {
            animations,
            said: Vec::new(),
            places: [[0; Property::COUNT]; 2],
            named: Vec::new(),
            is_cut: false,
        }
    }

    /// Adds what `declaration` says. What was said of the same property before, and as
    /// strongly, goes.
    fn add(&mut self, declaration: &Declaration<'_>) {
        let is_important = declaration.is_important;
        for (property, value) in says::says(declaration) {
            let place = &mut self.places[usize::from(is_important)][property as usize];
            if let Some(known) = place.checked_sub(1) {
                self.said[usize::from(known)].value = value;
                continue;
            }
            self.said.push(Saying {
                property,
                value,
                is_important,
                is_animated: false,
            });
            // The assertion above: it fits.
            *place = self.said.len() as u8;
        }
        self.name(declaration);
    }

    /// Notes the animations `declaration` starts.
    fn name(&mut self, declaration: &Declaration<'_>) {
        for name in animations(declaration) {
            if self.is_cut {
                return;
            }
            let Some((name, animation)) = self.animations.0.get_key_value(name) else {
                continue;
            };
            if self.named.contains(name) {
                continue;
            }
            self.is_cut |= animation.is_cut || self.named.len() == CSS_ANIMATIONS_MAX;
            self.named.push(name);
        }
    }

    /// All of it.
    fn all(mut self) -> Told {
        for name in self.named.iter().take(CSS_ANIMATIONS_MAX) {
            let animation = self.animations.0.get(name);
            let values = animation.into_iter().flat_map(|it| &it.values);
            self.said.extend(values.map(|&(property, value)| Saying {
                property,
                value,
                is_important: false,
                is_animated: true,
            }));
        }
        Told {
            says: self.said,
            is_cut: self.is_cut,
        }
    }
}

/// All that [`Sayings`] say.
struct Told {
    says: Vec<Saying>,
    /// Whether some was left out, which may be anything.
    is_cut: bool,
}

/// What the declarations for one element say.
struct Said {
    /// By property: the strongest that surely applies.
    surely: [Option<(Rank, Value)>; Property::COUNT],
    /// By property: those that may apply, each value once.
    maybe: [Vec<(Rank, Value)>; Property::COUNT],
    /// Whether more is said than is kept: what it says is not known.
    is_cut: bool,
}

impl Said {
    fn new() -> Self {
        Self {
            surely: [None; Property::COUNT],
            maybe: [const { Vec::new() }; Property::COUNT],
            is_cut: false,
        }
    }

    fn add(&mut self, property: Property, value: Value, rank: Rank, holds: Holds) {
        let place = property as usize;
        match holds {
            Holds::No => {}
            Holds::Maybe => {
                let maybe = &mut self.maybe[place];
                if let Some((known, _)) = maybe.iter_mut().find(|(_, other)| *other == value) {
                    // The strongest that says it matters alone.
                    *known = rank.max(*known);
                } else if maybe.len() < CSS_MAYBES_MAX {
                    maybe.push((rank, value));
                } else {
                    self.is_cut = true;
                }
            }
            Holds::Yes => {
                if self.surely[place].is_none_or(|(known, _)| known <= rank) {
                    self.surely[place] = Some((rank, value));
                }
            }
        }
    }

    /// Adds what a rule of this `rank`, or an attribute, says. It takes from `steps`
    /// what it costs.
    fn take(&mut self, told: &Told, rank: Rank, holds: Holds, steps: &mut Steps<'_>) {
        self.is_cut |= told.is_cut;
        for saying in &told.says {
            self.say(saying, rank, holds, steps);
        }
    }

    fn say(&mut self, saying: &Saying, rank: Rank, holds: Holds, steps: &mut Steps<'_>) {
        let rank = Rank {
            is_important: saying.is_important,
            is_animated: saying.is_animated,
            ..rank
        };
        // Which step an animation is at is not known.
        let holds = if saying.is_animated {
            holds.min(Holds::Maybe)
        } else {
            holds
        };
        steps.take(1 + self.maybe[saying.property as usize].len() / VALUES_OF_A_STEP);
        self.add(saying.property, saying.value, rank, holds);
    }

    /// What `property` is, by what `read` makes of what is said of it.
    fn settled<T: Copy + PartialEq>(
        &self,
        property: Property,
        read: impl Fn(Option<Value>) -> Shown<T>,
        least: Least<'_, T>,
    ) -> Shown<T> {
        let surely = self.surely[property as usize];
        let mut shown = read(surely.map(|(_, value)| value));
        for (rank, value) in &self.maybe[property as usize] {
            if surely.is_none_or(|(known, _)| known < *rank) {
                shown = shown.or_maybe(read(Some(*value)), least);
            }
        }
        shown
    }

    /// Whether a property that is not inherited does what it is read for.
    fn has(&self, property: Property) -> Shown<bool> {
        self.settled(
            property,
            |value| match value {
                // A gradient of one colour is no image: it is told with the colour.
                None | Some(Value::Initial | Value::Unset | Value::Is(Says::Color(_))) => {
                    Shown::certain(false)
                }
                Some(Value::Is(Says::Flag(flag))) => Shown::certain(flag),
                Some(_) => Shown::UNKNOWN,
            },
            &|one, other| one || other,
        )
    }

    /// Whether that property does, or may.
    fn may(&self, property: Property) -> bool {
        let shown = self.has(property);
        shown.value != Some(false) || (!shown.is_certain && shown.otherwise != Some(false))
    }
}

/// The values compared in the time of about one step.
const VALUES_OF_A_STEP: usize = 8;

/// A selector of a rule that says something of how a text shows.
struct Entry<'s> {
    selector: &'s Selector,
    holds: Holds,
    specificity: (u16, u16, u16),
    /// The place of its rule in [`Rules::says`].
    rule: usize,
}

struct Rules<'s, 'g> {
    entries: Vec<Entry<'s>>,
    /// What each rule says.
    says: Vec<Told>,
    animations: Animations<'s>,
    /// The entries by what their last element needs.
    by_key: BTreeMap<Key<'s>, Vec<usize>>,
    /// The parts of selectors looked at, and the values taken.
    steps: Steps<'g>,
    /// Whether a limit left something out of what is said.
    is_cut: bool,
}

impl<'s, 'g> Rules<'s, 'g> {
    /// Those of `sheets`. `go_on` is asked at each declaration of them, and from then
    /// on wherever the work goes on: see [`Rules::is_stopped`].
    fn of(sheets: &'s Sheets<'_>, go_on: &'g mut dyn FnMut() -> bool) -> Self {
        let mut steps = Steps::new(CSS_MATCH_STEPS_MAX, go_on);
        let mut rules = Self {
            entries: Vec::new(),
            says: Vec::new(),
            animations: Animations::of(sheets, &mut steps),
            by_key: BTreeMap::new(),
            steps,
            is_cut: false,
        };
        for rule in &sheets.rules {
            let holds = sheets.conditions[rule.condition].holds;
            let mut says = Sayings::new(&rules.animations);
            if holds != Holds::No {
                for declaration in &rule.declarations {
                    if !rules.steps.goes_on() {
                        return rules;
                    }
                    says.add(declaration);
                }
            }
            let told = says.all();
            if told.says.is_empty() && !told.is_cut {
                continue;
            }
            for selector in rule.selectors.iter() {
                let key = selector.key();
                rules
                    .by_key
                    .entry(key)
                    .or_default()
                    .push(rules.entries.len());
                rules.entries.push(Entry {
                    selector,
                    holds,
                    specificity: selector.specificity(),
                    rule: rules.says.len(),
                });
            }
            rules.says.push(told);
        }
        rules
    }

    fn is_spent(&self) -> bool {
        self.steps.is_over()
    }

    /// Whether nobody waits for what they say any more: it means nothing then.
    fn is_stopped(&self) -> bool {
        self.steps.is_stopped()
    }

    /// Adds what the rules say of `element`.
    fn add_to(&mut self, said: &mut Said, tree: &Tree, element: Id) {
        let classes = tree.attribute(element, "class").unwrap_or_default();
        self.steps.take(classes.len() / 8);
        let keys = classes
            .split_ascii_whitespace()
            .map(Key::Class)
            .chain(tree.attribute(element, "id").map(Key::Id))
            .chain(tree.name(element).map(Key::Type))
            .chain([Key::Any]);
        for key in keys {
            // To find it among them.
            self.steps.take(STEPS_OF_A_KEY);
            for &place in self.by_key.get(&key).into_iter().flatten() {
                if self.steps.is_over() || !self.steps.goes_on() {
                    return;
                }
                let entry = &self.entries[place];
                let holds = entry
                    .selector
                    .holds(tree, element, &mut self.steps)
                    .min(entry.holds);
                if holds == Holds::No {
                    continue;
                }
                let rank = Rank {
                    is_important: false,
                    is_animated: false,
                    is_in_attribute: false,
                    specificity: entry.specificity,
                    order: 1 + entry.rule,
                };
                said.take(&self.says[entry.rule], rank, holds, &mut self.steps);
            }
        }
    }

    /// What is said of `element`, whose colour is `link` when it is one.
    fn said_of(&mut self, tree: &Tree, element: Id, link: Color) -> Said {
        let mut said = Said::new();
        add_hints(&mut said, tree, element, link);
        self.add_to(&mut said, tree, element);
        let style = tree.attribute(element, "style").unwrap_or_default();
        let mut says = Sayings::new(&self.animations);
        let mut declarations = declarations(style);
        for declaration in declarations.by_ref() {
            if !self.steps.goes_on() {
                break;
            }
            says.add(&declaration);
        }
        let mut told = says.all();
        told.is_cut |= declarations.is_cut();
        let rank = Rank {
            is_in_attribute: true,
            ..HINT
        };
        said.take(&told, rank, Holds::Yes, &mut self.steps);
        self.is_cut |= said.is_cut;
        said
    }

    /// The style of `element`, of which this is `said` and which is in one of
    /// the style `around`. `root` is the size of the text of the page.
    fn style_by(
        &mut self,
        said: &Said,
        tree: &Tree,
        element: Id,
        around: &Around,
        root: Shown<f32>,
    ) -> Around {
        let mut found = computed(said, around, root);
        hide_by_element(&mut found, tree, element, &mut self.steps);
        if self.is_spent() || said.is_cut {
            // Any rule may say something else.
            found.style = uncertain(found.style);
        }
        found
    }
}

/// What it takes to look for one key among many, in steps.
const STEPS_OF_A_KEY: usize = 8;

/// Adds what the attributes of an old page say, and what a browser has for
/// the element by itself.
fn add_hints(said: &mut Said, tree: &Tree, element: Id, link: Color) {
    let mut add = |property, says| said.add(property, Value::Is(says), HINT, Holds::Yes);
    let attribute = |name: &str| tree.attribute(element, name);
    let name = tree.name(element).unwrap_or_default();
    let times = match name {
        "h1" => Some(2.0),
        "h2" => Some(1.5),
        "h3" => Some(1.17),
        "h5" => Some(0.83),
        "h6" => Some(0.67),
        "small" | "sub" | "sup" => Some(1.0 / 1.2),
        "big" => Some(1.2),
        _ => None,
    };
    if let Some(times) = times {
        add(Property::FontSize, Says::Length(Length::times_font(times)));
    }
    let mut colored = |color: Option<Color>| {
        if let Some(color) = color {
            add(Property::Color, Says::Color(Read::Color(color)));
        }
    };
    match name {
        "a" if attribute("href").is_some() => colored(Some(link)),
        "body" => colored(attribute("text").and_then(legacy)),
        "font" => {
            colored(attribute("color").and_then(legacy));
            if let Some(size) = attribute("size").and_then(font_element_size) {
                add(Property::FontSize, Says::Length(Length::pixels(size)));
            }
        }
        "mark" => {
            colored(Some(Color::BLACK));
            add(
                Property::Background,
                Says::Color(legacy("yellow").map_or(Read::Unknown, Read::Color)),
            );
        }
        _ => {}
    }
    if matches!(
        name,
        "body" | "table" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr"
    ) {
        if let Some(color) = attribute("bgcolor").and_then(legacy) {
            add(Property::Background, Says::Color(Read::Color(color)));
        }
        if attribute("background").is_some_and(|image| !image.trim().is_empty()) {
            add(Property::BackgroundImage, Says::Flag(true));
        }
    }
    let layout = if attribute("hidden").is_some() {
        Layout::None
    } else if is_of_a_table(name) {
        Layout::Table
    } else if is_in_a_line(name) {
        Layout::Inline
    } else {
        Layout::Block
    };
    add(Property::Display, Says::Layout(layout));
}

/// Tells what an element hides by itself, whatever its style.
fn hide_by_element(found: &mut Around, tree: &Tree, element: Id, steps: &mut Steps<'_>) {
    match tree.name(element).unwrap_or_default() {
        "details" if tree.attribute(element, "open").is_none() => found.closed += 1,
        "summary" => {
            let of_details = |holder| tree.name(holder) == Some("details");
            let is_open = |holder| tree.attribute(holder, "open").is_some();
            let mut other = tree.element_before(element, steps);
            while let Some(before) = other
                && tree.name(before) != Some("summary")
            {
                other = tree.element_before(before, steps);
            }
            if let Some(holder) = tree.holder(element)
                && of_details(holder)
                && !is_open(holder)
                && other.is_none()
            {
                found.closed -= 1;
            }
        }
        "audio" | "video" => found.style.hidings.set(Hiding::Media, true),
        _ => {}
    }
    if tree.attribute(element, "popover").is_some() {
        found.style.hidings.set(Hiding::Popover, true);
    }
    found
        .style
        .hidings
        .set(Hiding::ClosedDetails, found.closed > 0);
}

/// How far apart two colours are.
fn distance(one: Color, other: Option<Color>) -> f32 {
    other.map_or(0.0, |other| {
        let apart = |one: u8, other: u8| f32::from(one.abs_diff(other));
        apart(one.red, other.red) + apart(one.green, other.green) + apart(one.blue, other.blue)
    })
}

/// The style of an element that is in one of the style `around`, by what is
/// `said` of it. `root` is the size of the text of the page.
fn computed(said: &Said, around: &Around, root: Shown<f32>) -> Around {
    let page = Around::PAGE;
    let font_size = said.settled(
        Property::FontSize,
        |value| match value {
            Some(Value::Is(Says::Length(length))) => around.style.font_size.with(
                root,
                |font, root| {
                    let needs = |times: f32, size: Option<f32>| match size {
                        Some(size) => Some(size),
                        None => (times == 0.0).then_some(0.0),
                    };
                    let font = needs(length.font + length.share, font)?;
                    let size = length.resolved(font, needs(length.root, root)?, Some(font))?;
                    Some(size.clamp(0.0, FONT_SIZE_MAX))
                },
                &lesser,
            ),
            Some(Value::Initial) => page.style.font_size,
            Some(Value::Unknown | Value::Is(_)) => Shown::UNKNOWN,
            Some(Value::Inherited | Value::Unset) | None => around.style.font_size,
        },
        &lesser,
    );
    // A length of this element, in pixels.
    let pixels = |length: Length| {
        font_size.with(
            root,
            |font, root| {
                let needs = |times: f32, size: Option<f32>| match size {
                    Some(size) => Some(size),
                    None => (times == 0.0).then_some(0.0),
                };
                length.resolved(needs(length.font, font)?, needs(length.root, root)?, None)
            },
            &lesser,
        )
    };

    let least_line = |one: Line, other: Line| {
        if other.pixels(FONT_SIZE) < one.pixels(FONT_SIZE) {
            other
        } else {
            one
        }
    };
    let line = said.settled(
        Property::LineHeight,
        |value| match value {
            Some(Value::Is(Says::Number(times))) => Shown::certain(Line::Times(times)),
            Some(Value::Is(Says::Length(length))) => {
                // A percentage is one of the size of the text.
                let length = Length {
                    font: limited(length.font + length.share),
                    share: 0.0,
                    ..length
                };
                pixels(length).map(|pixels| Line::Pixels(pixels.max(0.0)), &least_line)
            }
            Some(Value::Initial) => page.line,
            Some(Value::Inherited | Value::Unset) | None => around.line,
            Some(_) => Shown::UNKNOWN,
        },
        &least_line,
    );
    let line_height = line.with(font_size, |line, font| Some(line?.pixels(font?)), &lesser);

    let behind = around.style.background;
    let nearest = |to: Option<Color>| {
        move |one: Color, other: Color| {
            if distance(other, to) < distance(one, to) {
                other
            } else {
                one
            }
        }
    };
    let color = said.settled(
        Property::Color,
        |value| match value {
            Some(Value::Is(Says::Color(Read::Color(color)))) => Shown::certain(color),
            Some(Value::Initial) => page.style.color,
            Some(Value::Is(Says::Color(Read::Current)) | Value::Inherited | Value::Unset)
            | None => around.style.color,
            Some(_) => Shown::UNKNOWN,
        },
        &nearest(behind.value),
    );
    let own = said.settled(
        Property::Background,
        |value| match value {
            Some(Value::Is(Says::Color(Read::Color(color)))) => Shown::certain(color),
            Some(Value::Is(Says::Color(Read::Current))) => color,
            Some(Value::Initial | Value::Unset) | None => Shown::certain(Color::TRANSPARENT),
            Some(_) => Shown::UNKNOWN,
        },
        &nearest(color.value),
    );
    let painted = said.settled(
        Property::BackgroundImage,
        |value| match value {
            Some(Value::Is(Says::Color(Read::Color(color)))) => Shown::certain(color),
            _ => Shown::certain(Color::TRANSPARENT),
        },
        &nearest(color.value),
    );
    let own = painted.with(
        own,
        |painted, own| match painted {
            Some(Color::TRANSPARENT) => own,
            painted => Some(painted?.over(own?)),
        },
        &nearest(color.value),
    );
    // What is behind an element that lets nothing through does not matter.
    let hides = |own: Option<Color>| own.map(|own| own.alpha >= 1.0);
    let background = own.with(
        behind,
        |own, behind| match hides(own) {
            Some(true) => own,
            _ => Some(own?.over(behind?)),
        },
        &nearest(color.value),
    );
    let either = |one: bool, other: bool| one || other;
    let is_over_other = own.with(
        around.style.is_over_image,
        |own, image| and(hides(own).map(|hides| !hides), image),
        &either,
    );
    let is_over_image = said
        .has(Property::BackgroundImage)
        .with(is_over_other, or, &either);

    let is_laid_out = said.settled(
        Property::Display,
        |value| match value {
            Some(Value::Is(Says::Layout(layout))) => Shown::certain(layout != Layout::None),
            Some(Value::Unknown) => Shown::UNKNOWN,
            // When the element around is not displayed, nothing in it is.
            _ => Shown::certain(true),
        },
        &not_shown,
    );
    let is_displayed = around.style.is_displayed.with(is_laid_out, and, &not_shown);
    let is_visible = said.settled(
        Property::Visibility,
        |value| match value {
            Some(Value::Is(Says::Flag(is_visible))) => Shown::certain(is_visible),
            Some(Value::Initial) => page.style.is_visible,
            Some(Value::Inherited | Value::Unset) | None => around.style.is_visible,
            Some(_) => Shown::UNKNOWN,
        },
        &not_shown,
    );
    let own_opacity = said.settled(
        Property::Opacity,
        |value| match value {
            Some(Value::Is(Says::Number(opacity))) => Shown::certain(opacity),
            None | Some(Value::Initial | Value::Unset) => Shown::certain(1.0),
            Some(_) => Shown::UNKNOWN,
        },
        &lesser,
    );
    let opacity = around.style.opacity.with(
        own_opacity,
        |around, own| match (around, own) {
            (Some(0.0), _) | (_, Some(0.0)) => Some(0.0),
            (around, own) => Some(around? * own?),
        },
        &lesser,
    );

    let layout = said.settled(
        Property::Display,
        |value| match value {
            Some(Value::Is(Says::Layout(layout))) => Shown::certain(layout),
            None | Some(Value::Initial | Value::Unset) => Shown::certain(Layout::Inline),
            Some(_) => Shown::UNKNOWN,
        },
        // The one that may cut a text.
        &|one, other| if other == Layout::Block { other } else { one },
    );
    let position = said.settled(
        Property::Position,
        |value| match value {
            Some(Value::Is(Says::Position(position))) => Shown::certain(position),
            None | Some(Value::Initial | Value::Unset) => Shown::certain(Position::InPlace),
            Some(_) => Shown::UNKNOWN,
        },
        // The one that may move it the farthest.
        &|one, other| {
            if other == Position::InPlace {
                one
            } else {
                other
            }
        },
    );
    let room = room(said, &pixels, layout, position);
    let cut = said.has(Property::OverflowX);
    let is_cut_aside = around.is_cut_aside.with(cut, or, &either);
    let shift = shift(said, &pixels, position, around.is_cut_aside);
    let shift = around
        .shift
        .with(shift, |one, other| Some(limited(one? + other?)), &greater);
    let indent = said.settled(
        Property::TextIndent,
        |value| match value {
            Some(Value::Is(Says::Length(length))) => pixels(length.of_a_whole(NARROW_PAGE)),
            Some(Value::Initial) => page.indent,
            Some(Value::Inherited | Value::Unset) | None => around.indent,
            Some(_) => Shown::UNKNOWN,
        },
        &|one: f32, other: f32| if other.abs() > one.abs() { other } else { one },
    );
    let is_shown_by_office = said.settled(
        Property::OfOffice,
        |value| match value {
            Some(Value::Is(Says::Flag(is_hidden))) => Shown::certain(!is_hidden),
            _ => around.style.is_shown_by_office,
        },
        &not_shown,
    );

    let mut hidings = around.style.hidings;
    for (property, hiding) in [
        (Property::Clip, Hiding::Clip),
        (Property::ClipPath, Hiding::ClipPath),
        (Property::Transform, Hiding::Transform),
        (Property::Translate, Hiding::Transform),
        (Property::Scale, Hiding::Transform),
        (Property::Zoom, Hiding::Zoom),
        (Property::Filter, Hiding::Filter),
        (Property::ContentVisibility, Hiding::ContentVisibility),
        (Property::Mask, Hiding::Mask),
    ] {
        if said.may(property) {
            hidings.set(hiding, true);
        }
    }
    // These two are inherited.
    let is_set = |property: Property, is_one: &dyn Fn(Value) -> bool, inherited: bool| {
        let surely = said.surely[property as usize];
        let maybe = said.maybe[property as usize].iter();
        let is_there = |value: Value| match value {
            Value::Inherited | Value::Unset => inherited,
            Value::Initial => false,
            Value::Unknown => true,
            value => is_one(value),
        };
        surely.map_or(inherited, |(_, value)| is_there(value))
            || maybe
                .filter(|(rank, _)| surely.is_none_or(|(known, _)| known < *rank))
                .any(|(_, value)| is_there(*value))
    };
    let is_painted = |value: Value| !matches!(value, Value::Is(Says::Color(Read::Current)));
    let is_filled = is_set(
        Property::TextFill,
        &is_painted,
        hidings.has(Hiding::TextFill),
    );
    hidings.set(Hiding::TextFill, is_filled);
    // A letter is about half as wide as its font is high.
    let is_over = |value: Value| match value {
        Value::Is(Says::Length(length)) => pixels(length).value.is_none_or(|spacing| {
            spacing < 0.0 && -2.0 * spacing >= font_size.value.unwrap_or(0.0)
        }),
        _ => true,
    };
    let is_pressed = is_set(
        Property::LetterSpacing,
        &is_over,
        hidings.has(Hiding::LetterSpacing),
    );
    hidings.set(Hiding::LetterSpacing, is_pressed);

    let indented = indent.with(is_cut_aside, out_of_the_page, &greater);
    let whole_shift = shift.with(
        indented,
        |shift, indented| Some(limited(shift? + indented?)),
        &greater,
    );
    let room = around
        .style
        .room
        .with(room, |around, own| Some(around?.min(own?)), &lesser);
    Around {
        style: TextStyle {
            font_size,
            line_height,
            color,
            background,
            is_over_image,
            is_displayed,
            is_visible,
            opacity,
            room,
            shift: whole_shift,
            is_shown_by_office,
            hidings,
        },
        line,
        indent,
        shift,
        is_cut_aside,
        closed: around.closed,
    }
}

type Pixels<'p> = &'p dyn Fn(Length) -> Shown<f32>;

/// The room an element leaves to what is in it. Infinite when it cuts
/// nothing.
fn room(
    said: &Said,
    pixels: Pixels<'_>,
    layout: Shown<Layout>,
    position: Shown<Position>,
) -> Shown<f32> {
    let size = |property: Property, none: f32| {
        said.settled(
            property,
            |value| match value {
                // A share of something that is not known, and seldom small.
                Some(Value::Is(Says::Length(length))) if length.share != 0.0 => {
                    Shown::certain(none)
                }
                Some(Value::Is(Says::Length(length))) => {
                    pixels(length).map(|pixels| pixels.max(0.0), &lesser)
                }
                None | Some(Value::Initial | Value::Unset) => Shown::certain(none),
                Some(_) => Shown::UNKNOWN,
            },
            &lesser,
        )
    };
    let least = |one: Option<f32>, other: Option<f32>| match (one, other) {
        (Some(0.0), _) | (_, Some(0.0)) => Some(0.0),
        (one, other) => Some(one?.min(other?)),
    };
    let side = |own: Property, most: Property, floor: Property| {
        size(own, f32::INFINITY)
            .with(size(most, f32::INFINITY), least, &lesser)
            .with(
                size(floor, 0.0),
                |size, floor| Some(size?.max(floor?)),
                &lesser,
            )
    };
    let height = side(Property::Height, Property::MaxHeight, Property::MinHeight);
    let width = side(Property::Width, Property::MaxWidth, Property::MinWidth);
    let either = |one: bool, other: bool| one || other;
    let cuts = said
        .has(Property::OverflowX)
        .with(said.has(Property::OverflowY), or, &either);
    // An element in a line has no size of its own, unless it is taken out of
    // it. One of a table grows.
    let is_apart = position.with(
        said.has(Property::Float),
        |position, floats| or(position.map(|it| it == Position::Apart), floats),
        &either,
    );
    let is_box = layout.with(
        is_apart,
        |layout, is_apart| match layout? {
            Layout::Block => Some(true),
            Layout::Inline => is_apart,
            Layout::None | Layout::Table => Some(false),
        },
        &either,
    );
    height.with(width, least, &lesser).with(
        cuts.with(is_box, and, &either),
        |room, cuts| {
            if cuts? { room } else { Some(f32::INFINITY) }
        },
        &lesser,
    )
}

/// How far a text is out of the page that is moved by so many pixels to the
/// right, by whether an element around cuts it there. To the left there is
/// nothing to scroll to.
fn out_of_the_page(right: Option<f32>, is_cut: Option<bool>) -> Option<f32> {
    let right = right?;
    if right <= 0.0 {
        Some(-right)
    } else if is_cut? {
        Some(right)
    } else {
        Some(0.0)
    }
}

/// How far the margins and the sides of an element move it out of the page, by
/// whether an element around cuts what goes past its right side.
fn shift(
    said: &Said,
    pixels: Pixels<'_>,
    position: Shown<Position>,
    is_cut_aside: Shown<bool>,
) -> Shown<f32> {
    // To the right, or down.
    let moved = |property: Property| {
        let sign = match property {
            Property::Right | Property::Bottom => -1.0,
            _ => 1.0,
        };
        said.settled(
            property,
            |value| match value {
                Some(Value::Is(Says::Length(length))) => {
                    pixels(length.of_a_whole(NARROW_PAGE)).map(|by| sign * by, &greater)
                }
                None | Some(Value::Initial | Value::Unset) => Shown::certain(0.0),
                Some(_) => Shown::UNKNOWN,
            },
            // The farthest out of the page.
            &|one: f32, other: f32| if other.abs() > one.abs() { other } else { one },
        )
    };
    let sum = |one: Option<f32>, other: Option<f32>| Some(limited(one? + other?));
    let up = |property: Property| moved(property).map(|down| (-down).max(0.0), &greater);
    let aside = |property: Property| moved(property).with(is_cut_aside, out_of_the_page, &greater);
    // A margin to the right leaves space, and seldom more than there is.
    let left = moved(Property::MarginLeft).map(|right| (-right).max(0.0), &greater);
    let margins = up(Property::MarginTop).with(left, sum, &greater);
    let sides = [
        up(Property::Top),
        up(Property::Bottom),
        aside(Property::Left),
        aside(Property::Right),
    ]
    .into_iter()
    .fold(Shown::certain(0.0), |all, side| {
        all.with(side, sum, &greater)
    });
    let sides = sides.with(
        position,
        |sides, position| {
            if position? == Position::InPlace {
                Some(0.0)
            } else {
                sides
            }
        },
        &greater,
    );
    margins.with(sides, sum, &greater)
}

/// The width and the height the page gives a picture, in pixels: those of its
/// style, before those of its attributes, before the most its style allows.
fn stated_size(
    said: &Said,
    tree: &Tree,
    element: Id,
    font: Option<f32>,
    root: Option<f32>,
) -> [Option<f32>; 2] {
    let styled = |property: Property| {
        let Some((_, Value::Is(Says::Length(length)))) = said.surely[property as usize] else {
            return None;
        };
        let size = length.resolved(font.unwrap_or(FONT_SIZE), root.unwrap_or(FONT_SIZE), None)?;
        Some(size.max(0.0))
    };
    let attribute = |name: &str| {
        let value = tree.attribute(element, name)?.trim();
        let digits = value.trim_end_matches(|it: char| it.is_ascii_alphabetic());
        let size: f32 = digits.trim_end().parse().ok()?;
        (size.is_finite() && size >= 0.0).then_some(size)
    };
    [
        (Property::Width, "width", Property::MaxWidth),
        (Property::Height, "height", Property::MaxHeight),
    ]
    .map(|(own, name, most)| {
        styled(own)
            .or_else(|| attribute(name))
            .or_else(|| styled(most))
    })
}

/// The size of the text of the page, in pixels, when a style surely sets it. It is
/// not known either once `go_on` says to stop.
pub(super) fn root_size(
    tree: &Tree,
    sheets: &Sheets<'_>,
    go_on: &mut dyn FnMut() -> bool,
) -> Option<f32> {
    let page = tree.elements().find(|&id| tree.name(id) == Some("html"))?;
    let mut rules = Rules::of(sheets, go_on);
    let around = Around::PAGE;
    let said = rules.said_of(tree, page, Color::LINK);
    let style = rules.style_by(&said, tree, page, &around, around.style.font_size);
    if rules.is_stopped() {
        return None;
    }
    let size = style.style.font_size.value?;
    (size != FONT_SIZE).then_some(size)
}

/// `style`, shared with the one before when it is the same.
fn shared(last: &mut Option<Arc<TextStyle>>, style: TextStyle) -> Arc<TextStyle> {
    match last {
        Some(known) if **known == style => Arc::clone(known),
        _ => Arc::clone(last.insert(Arc::new(style))),
    }
}

/// An element that is open.
struct Open {
    id: Id,
    around: Around,
    /// The link it is in, or is.
    link: Option<usize>,
    /// See [`StyledText`].
    is_quoted: bool,
    is_for_programs: bool,
}

/// The links in the element `id`, which is none of HTML: a reader follows those
/// of an SVG, whose texts are not told.
fn drawn_links(tree: &Tree, id: Id, places: &mut Places, steps: &mut Steps<'_>) -> Option<()> {
    for step in tree.walk(id) {
        if !steps.goes_on() {
            return None;
        }
        let Step::Enter(id) = step else {
            continue;
        };
        if matches!(tree.data(id), Data::Element { name, .. } if &**name == "a") {
            let address = |name: &str| tree.attribute(id, name);
            if let Some(address) = address("href").or_else(|| address("xlink:href")) {
                places.link(address, LinkKind::Area);
            }
        }
    }
    Some(())
}

/// What a page shows, `None` once `go_on` says to stop. It is asked at each
/// declaration of the sheets, at each node, at each rule for it and at each
/// declaration in it.
/// `found` says what is known of the page, and has no text yet.
pub(super) fn outline<'x>(
    tree: &'x Tree,
    sheets: &Sheets<'_>,
    mut found: StyledTexts<'x>,
    mut places: Places,
    go_on: &mut dyn FnMut() -> bool,
) -> Option<Outline<'x>> {
    let mut rules = Rules::of(sheets, go_on);
    let link = tree
        .elements()
        .find(|&id| tree.name(id) == Some("body"))
        .and_then(|body| tree.attribute(body, "link"))
        .and_then(colors::legacy)
        .unwrap_or(Color::LINK);
    let mut root = Around::PAGE.style.font_size;
    let mut last = None;
    let mut starts_line = true;
    let mut open: Vec<Open> = Vec::new();
    let mut walk = tree.walk(Tree::top());
    while let Some(step) = walk.next() {
        if !rules.steps.goes_on() {
            return None;
        }
        let around = open.last().map_or(&Around::PAGE, |open| &open.around);
        let in_link = open.last().and_then(|open| open.link);
        let in_quote = open.last().is_some_and(|open| open.is_quoted);
        let in_scope = open.last().is_some_and(|open| open.is_for_programs);
        match step {
            Step::Enter(id) => match tree.data(id) {
                Data::Text(text) => {
                    let characters = text
                        .chars()
                        .filter(|&character| {
                            !character.is_whitespace() && !shows_nothing(character)
                        })
                        .count();
                    if characters > 0 {
                        found.texts.push(StyledText {
                            text,
                            characters,
                            before: found.characters,
                            starts_line: std::mem::take(&mut starts_line),
                            is_quoted: in_quote,
                            is_for_programs: in_scope,
                            link: in_link,
                            style: shared(&mut last, around.style),
                        });
                        found.characters += characters;
                    }
                }
                Data::Element {
                    name,
                    is_html: true,
                    ..
                } if fate(name) != Fate::Removed => {
                    let said = rules.said_of(tree, id, link);
                    let style = rules.style_by(&said, tree, id, around, root);
                    let name = &**name;
                    if name == "html" {
                        root = style.style.font_size;
                    }
                    starts_line |= breaks_the_line(name);
                    let address = |attribute: &str| tree.attribute(id, attribute);
                    let is_quoted = in_quote || is_a_quote(name, address("class"), address("id"));
                    let mut leads_to = in_link;
                    let mut link =
                        |target: Option<&str>, kind| target.map(|target| places.link(target, kind));
                    match name {
                        "a" => {
                            leads_to = link(address("href"), LinkKind::Around).unwrap_or(in_link)
                        }
                        "area" => {
                            leads_to = link(address("href"), LinkKind::Area).unwrap_or(in_link);
                        }
                        "form" => {
                            link(address("action"), LinkKind::Form);
                        }
                        "button" | "input" => {
                            link(address("formaction"), LinkKind::Form);
                        }
                        _ => {}
                    }
                    let is_image = name == "img";
                    let behind = address("background")
                        .filter(|it| is_address(name, "background") && !it.trim().is_empty());
                    let is_over = |style: &TextStyle| style.is_over_image.value == Some(true);
                    let has_behind =
                        behind.is_some() || (is_over(&style.style) && !is_over(&around.style));
                    if is_image || has_behind {
                        let source = if is_image { address("src") } else { behind };
                        let [width, height] = if is_image {
                            let font = style.style.font_size.value;
                            stated_size(&said, tree, id, font, root.value)
                        } else {
                            [None; 2]
                        };
                        let source = places.source(source);
                        places.pictures.push(PagePicture {
                            source,
                            is_background: !is_image,
                            width,
                            height,
                            link: leads_to,
                            style: shared(&mut last, style.style),
                        });
                    }
                    open.push(Open {
                        id,
                        around: style,
                        link: leads_to,
                        is_quoted,
                        is_for_programs: in_scope || address("itemscope").is_some(),
                    });
                }
                Data::Element { is_html: false, .. } => {
                    drawn_links(tree, id, &mut places, &mut rules.steps)?;
                    walk.pass(id);
                }
                _ => walk.pass(id),
            },
            Step::Leave(id) => {
                if open.last().is_some_and(|open| open.id == id) {
                    open.pop();
                    starts_line |= tree.name(id).is_some_and(breaks_the_line);
                }
            }
        }
    }
    if rules.is_stopped() {
        return None;
    }
    found.is_cut |= rules.is_cut || rules.is_spent() || places.is_cut;
    Some(Outline {
        texts: found,
        links: places.links,
        pictures: places.pictures,
    })
}

fn uncertain(style: TextStyle) -> TextStyle {
    TextStyle {
        font_size: style.font_size.uncertain(),
        line_height: style.line_height.uncertain(),
        color: style.color.uncertain(),
        background: style.background.uncertain(),
        is_over_image: style.is_over_image.uncertain(),
        is_displayed: style.is_displayed.uncertain(),
        is_visible: style.is_visible.uncertain(),
        opacity: style.opacity.uncertain(),
        room: style.room.uncertain(),
        shift: style.shift.uncertain(),
        is_shown_by_office: style.is_shown_by_office.uncertain(),
        hidings: style.hidings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Html;

    /// The style of the last text of the page.
    fn last(page: &str) -> TextStyle {
        let html = Html::read(page);
        *html.texts().texts.last().expect("a text").style
    }

    fn color(text: &str) -> Option<Color> {
        legacy(text)
    }

    #[test]
    fn a_size_is_worked_out_through_the_elements_around() {
        for (page, wanted) in [
            ("a", 16.0),
            ("<div style=font-size:0><p><b>a", 0.0),
            ("<div style=font-size:10px><p style=font-size:2em>a", 20.0),
            ("<div style=font-size:0><p style=font-size:2em>a", 0.0),
            ("<div style=font-size:0><p style=font-size:12px>a", 12.0),
            (
                "<style>html{font-size:10px}</style><p style=font-size:2rem>a",
                20.0,
            ),
            ("<font size=1>a", 10.0),
            ("<font size=1 style=font-size:1px>a", 1.0),
            ("<h1>a", 32.0),
            ("<style>*{font-size:3px}</style><h1>a", 3.0),
            ("<div style=font-size:0><p style=font-size:initial>a", 16.0),
            (
                "<style>p{font-size:1px!important}</style><p style=font-size:9px>a",
                1.0,
            ),
            (
                "<style>.x{font-size:1px}p{font-size:2px}</style><p class=x>a",
                1.0,
            ),
            ("<style>p{font-size:1px}p{font-size:2px}</style><p>a", 2.0),
            (
                "<style>#y{font-size:1px}.x.x.x{font-size:2px}</style><p id=y class=x>a",
                1.0,
            ),
            ("<style media=print>p{font-size:0}</style><p>a", 16.0),
        ] {
            let size = last(page).font_size;
            assert_eq!(size, Shown::certain(wanted), "{page}");
        }
    }

    #[test]
    fn a_color_is_told_from_what_is_behind_it() {
        for (page, front, behind) in [
            ("a", "black", "white"),
            ("<td>a", "black", "white"),
            ("<table bgcolor=red><td><font color=red>a", "red", "red"),
            ("<body bgcolor=#000 text=#000>a", "black", "black"),
            (
                "<body style='background:#eee'><p style='color:#eee'>a",
                "eeeeee",
                "eeeeee",
            ),
            (
                "<div style='color:red;background-color:currentcolor'>a",
                "red",
                "red",
            ),
            ("<a href=x>a", "0000ee", "white"),
            ("<body link=white><a href=x>a", "white", "white"),
            ("<a>a", "black", "white"),
            (
                "<div style='background:red'><p style='background:transparent'>a",
                "black",
                "red",
            ),
            (
                "<div style='background:black'><p style='background:rgba(255,255,255,.5)'>a",
                "black",
                "808080",
            ),
            (
                "<div style='background:url(x) red'><p style='background:blue'>a",
                "black",
                "blue",
            ),
        ] {
            let style = last(page);
            assert_eq!(
                style.color,
                Shown::certain(color(front).expect("a color")),
                "{page}"
            );
            assert_eq!(
                style.background,
                Shown::certain(color(behind).expect("a color")),
                "{page}"
            );
        }
        for page in [
            "<div style='background:url(x) red'>a",
            "<table background=x bgcolor=red><td>a",
            "<div style='background:linear-gradient(red,blue),red'><p>a",
        ] {
            let style = last(page);
            assert_eq!(style.is_over_image, Shown::certain(true), "{page}");
            let red = color("red").expect("a color");
            assert_eq!(style.background, Shown::certain(red), "{page}");
        }
        // One of one colour is no image.
        for image in [
            "background:linear-gradient(red,red),url(x)",
            "background:linear-gradient(red,#fe0000 50%)",
            "background:blue;background-image:radial-gradient(circle,red,red)",
        ] {
            let style = last(&format!("<div style='{image}'><p>a"));
            assert_eq!(
                style.is_over_image,
                Shown::certain(image.contains("url")),
                "{image}"
            );
            if !image.contains("url") {
                let red = color("red").expect("a color");
                assert_eq!(style.background, Shown::certain(red), "{image}");
            }
        }
        let hidden = last("<div style='background:url(x)'><p style='background:red'>a");
        assert_eq!(hidden.is_over_image, Shown::certain(false));
        let unknown = last("<div style='background:highlight'>a");
        assert_eq!(unknown.background, Shown::UNKNOWN);
    }

    #[test]
    fn a_text_is_hidden_with_the_element_around() {
        for page in [
            "<div style=display:none><p style=display:block>a",
            "<div hidden>a",
            "<style>.x>p{display:none}</style><div class=x><p><b>a",
        ] {
            assert_eq!(last(page).is_displayed, Shown::certain(false), "{page}");
        }
        assert_eq!(
            last("<div hidden style=display:block>a").is_displayed,
            Shown::certain(true)
        );
        let page = "<div style=visibility:hidden>";
        assert_eq!(
            last(&format!("{page}<p>a")).is_visible,
            Shown::certain(false)
        );
        assert_eq!(
            last(&format!("{page}<p style=visibility:visible>a")).is_visible,
            Shown::certain(true)
        );
        assert_eq!(
            last("<div style=opacity:.5><p style=opacity:50%>a").opacity,
            Shown::certain(0.25)
        );
    }

    #[test]
    fn what_depends_on_something_else_is_not_certain() {
        for rule in [
            "@media (max-width:600px){.x{display:none}}",
            "@supports (color:red){.x{display:none}}",
            "@layer a{.x{display:none}}",
            "@container (width>1px){.x{display:none}}",
            "@scope (body){.x{display:none}}",
            "div:is(.x){display:none}",
            "@keyframes h{to{display:none}}.x{animation:h 0s forwards}",
        ] {
            let page = format!("<style>{rule}</style><div class=x><p>a");
            let displayed = last(&page).is_displayed;
            let maybe = Shown {
                value: Some(true),
                is_certain: false,
                otherwise: Some(false),
            };
            assert_eq!(displayed, maybe, "{rule}");
            assert!(last(&page).font_size.is_certain, "{rule}");
            // One that is stronger leaves no doubt.
            if rule.contains("animation") {
                continue;
            }
            let page = format!("<style>{rule}</style><div class=x style=display:block><p>a");
            assert_eq!(last(&page).is_displayed, Shown::certain(true), "{rule}");
        }
        let page = "<p style='color:var(--x);font-size:1vw'>a";
        assert_eq!(
            (last(page).color.value, last(page).font_size.value),
            (None, None)
        );
    }

    #[test]
    fn a_text_says_where_it_is_and_how_long() {
        let html = Html::read(
            "<title>no</title><div style=display:none>See&zwnj;&nbsp;it</div>&#847; <p>Hello <b>you</b><script>no</script>",
        );
        let texts = html.texts();
        let places: Vec<_> = texts
            .texts
            .iter()
            .map(|text| (text.before, text.characters, text.style.is_displayed.value))
            .collect();
        assert_eq!(
            places,
            [(0, 5, Some(false)), (5, 5, Some(true)), (10, 3, Some(true))]
        );
        assert_eq!(texts.characters, 13);
        assert!(!texts.is_cut);
    }

    #[test]
    fn past_the_steps_every_style_is_uncertain() {
        let rules: String = (0..2_000)
            .map(|at| format!("q div p.x{at},*{{color:#{at:03x}}}"))
            .collect();
        let page = format!("<style>{rules}</style>{}", "<p>a".repeat(40_000));
        let html = Html::read(&page);
        let texts = html.texts();
        assert!(texts.is_cut);
        assert!(texts.texts[0].style.color.is_certain);
        assert!(!texts.texts.last().expect("a text").style.color.is_certain);
    }

    /// What one element may be given has an end, past which its style is not known: it
    /// is not told as if what was left out did not matter.
    #[test]
    fn past_what_an_element_is_given_its_style_is_uncertain() {
        let values = |count: usize| -> String {
            let sides = ["left:", "top:", "text-indent:"].iter().cycle();
            sides
                .take(count)
                .enumerate()
                .map(|(at, side)| format!("{side}{at}px;"))
                .collect()
        };
        let moving = |count: usize| {
            let values = values(count);
            format!("<style>@keyframes a{{to{{{values}}}}}</style><p style=animation:a>a")
        };
        let named = |count: usize| {
            let names: Vec<_> = (0..count).map(|at| format!("a{at}")).collect();
            let frames = names.iter().map(|name| {
                // The same value, so that their number alone matters.
                format!("@keyframes {name}{{to{{left:1px}}}}")
            });
            let frames: String = frames.collect();
            let names = names.join(",");
            format!("<style>{frames}</style><p style=animation:{names}>a")
        };
        let maybes = |count: usize| {
            let rules = (0..count).map(|at| format!("@supports (a:b){{p{{left:{at}px}}}}"));
            format!("<style>{}</style><p>a", rules.collect::<String>())
        };
        for (page, is_cut) in [
            (moving(CSS_ANIMATION_VALUES_MAX), false),
            (moving(CSS_ANIMATION_VALUES_MAX + 1), true),
            (named(CSS_ANIMATIONS_MAX), false),
            (named(CSS_ANIMATIONS_MAX + 1), true),
            (maybes(CSS_MAYBES_MAX), false),
            (maybes(CSS_MAYBES_MAX + 1), true),
            // What is the same is there once.
            (
                moving(3).replace(":a>", &format!(":{}a>", "a,".repeat(100))),
                false,
            ),
            (
                moving(3).replace("to{", &format!("to{{{}", values(3).repeat(100))),
                false,
            ),
        ] {
            let html = Html::read(&page);
            let texts = html.texts();
            let color = &texts.texts[0].style.color;
            assert_eq!(
                (texts.is_cut, color.is_certain),
                (is_cut, !is_cut),
                "{page}"
            );
        }
    }

    const fn maybe<T>(value: T, otherwise: T) -> Shown<T> {
        Shown {
            value: Some(value),
            is_certain: false,
            otherwise: Some(otherwise),
        }
    }

    /// What a browser does not take changes nothing.
    #[test]
    fn a_declaration_a_browser_refuses_does_not_win() {
        let style = |style: &str| last(&format!("<p style=\"{style}\">a"));
        for text in ["display:none;display:foo", "display:none;display:block x"] {
            assert_eq!(style(text).is_displayed, Shown::certain(false), "{text}");
        }
        assert_eq!(
            style("display:none none").is_displayed,
            Shown::certain(true)
        );
        for text in [
            "font-size:0;font-size:16px x",
            "font-size:0;font:16px",
            "font-size:0;font-size:16zz",
        ] {
            assert_eq!(style(text).font_size, Shown::certain(0.0), "{text}");
        }
        assert_eq!(
            style("font-size:14px;font-size:0 0").font_size,
            Shown::certain(14.0)
        );
        for text in [
            "color:white;color:black foo",
            "color:white;color:rgb(0 0,0)",
            "color:white;color:zzz",
        ] {
            assert_eq!(style(text).color, Shown::certain(Color::WHITE), "{text}");
        }
        for text in [
            "background:black;background:white 5",
            "background:black;background-color:white x",
        ] {
            assert_eq!(
                style(text).background,
                Shown::certain(Color::BLACK),
                "{text}"
            );
        }
        assert_eq!(
            style("visibility:hidden;visibility:visible x").is_visible,
            Shown::certain(false)
        );
        assert_eq!(style("opacity:0;opacity:1 1").opacity, Shown::certain(0.0));
    }

    #[test]
    fn what_all_undoes_is_undone() {
        let style = last("<p style='display:none;color:white;opacity:0;all:unset'>a");
        assert_eq!(style, Around::PAGE.style);
        let style = last("<p style='all:unset;opacity:0'>a");
        assert_eq!(style.opacity, Shown::certain(0.0));
    }

    #[test]
    fn a_rule_in_another_counts() {
        for rule in [
            "div{p{display:none}}",
            "div{&{display:none}}",
            "p{.y &{display:none}}",
            "div{color:red;> p{display:none}}",
            ".y{@media screen{display:none}}",
        ] {
            let page = format!("<style>{rule}</style><div class=y><p>a");
            assert_eq!(last(&page).is_displayed, Shown::certain(false), "{rule}");
        }
        // The one that comes last, in the sheet.
        for (rule, is_displayed) in [
            ("p{display:none;&{display:block}}", true),
            ("p{&{display:none}display:block}", true),
            ("p{&{display:block}display:none}", false),
        ] {
            let page = format!("<style>{rule}</style><p>a");
            assert_eq!(
                last(&page).is_displayed,
                Shown::certain(is_displayed),
                "{rule}"
            );
        }
    }

    #[test]
    fn the_sheets_are_those_a_browser_takes() {
        let none = "p{display:none}";
        for (page, is_displayed) in [
            (format!("<svg><style>{none}</style></svg><p>a"), false),
            (
                "<svg><style>p{display:<g></g>none}</style></svg><p>a".to_owned(),
                false,
            ),
            (format!("<math><style>{none}</style></math><p>a"), true),
            (format!("<style type=''>{none}</style><p>a"), false),
            (format!("<style type=TEXT/css>{none}</style><p>a"), false),
            (format!("<style type=' text/css '>{none}</style><p>a"), true),
            (format!("<style type=text/less>{none}</style><p>a"), true),
            (
                format!("<template><style>{none}</style></template><p>a"),
                true,
            ),
            (
                format!("<link rel=stylesheet href='data:text/css,{none}'><p>a"),
                false,
            ),
            (
                format!("<style title=b>p{{color:red}}</style><style title=a>{none}</style><p>a"),
                true,
            ),
            (
                format!("<style title=b>p{{color:red}}</style><style title=b>{none}</style><p>a"),
                false,
            ),
            (
                format!("<link rel='alternate stylesheet' href='data:text/css,{none}'><p>a"),
                true,
            ),
            (
                format!("<link rel=icon href='data:text/css,{none}'><p>a"),
                true,
            ),
        ] {
            assert_eq!(
                last(&page).is_displayed,
                Shown::certain(is_displayed),
                "{page}"
            );
        }
        let html = Html::read(
            "<link rel=stylesheet href=//h.example/a><style>@import 'b';</style><link rel=icon href=c>a",
        );
        assert_eq!(html.texts().other_sheets, 2);
    }

    #[test]
    fn no_size_is_past_a_limit() {
        for (page, wanted) in [
            ("<div style=font-size:0><p style=font-size:1e99em>a", 0.0),
            ("<p style=font-size:1e99px><b style=font-size:0em>a", 0.0),
            ("<p style=font-size:1e99px>a", FONT_SIZE_MAX),
            ("<p style='font-size:calc(1px - 9px)'>a", 0.0),
        ] {
            assert_eq!(last(page).font_size, Shown::certain(wanted), "{page}");
        }
    }

    /// The rules that depend on something else are told beside.
    #[test]
    fn what_a_text_may_be_is_told() {
        let of = |rules: &str, style: &str| {
            last(&format!(
                "<style>{rules}</style><div class=y><p class=x style='{style}'>a"
            ))
        };
        assert_eq!(
            of("@media(min-width:1px){p{font-size:0}}", "").font_size,
            maybe(16.0, 0.0)
        );
        // Those that are surely so are no doubt.
        for rule in ["p:not(q)", "*|p", "p:nth-child(n)"] {
            let shown = of(&format!("{rule}{{display:none}}"), "").is_displayed;
            assert_eq!(shown, Shown::certain(false), "{rule}");
        }
        // Of several, the one that shows it least; one that says the same is
        // no doubt.
        let media = "@media(min-width:1px)";
        assert_eq!(
            of(
                &format!("{media}{{p{{font-size:2px}}}}{media}{{p{{font-size:9px}}}}"),
                ""
            )
            .font_size,
            maybe(16.0, 2.0)
        );
        assert_eq!(
            of(&format!("{media}{{p{{font-size:16px}}}}"), "").font_size,
            Shown::certain(16.0)
        );
        assert_eq!(
            of(
                &format!("p{{color:#eee}}{media}{{p{{color:red}}}}{media}{{p{{color:white}}}}"),
                ""
            )
            .color
            .otherwise,
            Some(Color::WHITE)
        );
        // It goes on to what is around.
        let doubt =
            format!("{media}{{.y{{font-size:0;display:none;opacity:0;visibility:hidden}}}}");
        let style = of(&doubt, "");
        assert_eq!(style.font_size, maybe(16.0, 0.0));
        assert_eq!(style.is_displayed, maybe(true, false));
        assert_eq!(style.is_visible, maybe(true, false));
        assert_eq!(style.opacity, maybe(1.0, 0.0));
        // An element that hides its own text leaves none.
        let style = of(
            &doubt,
            "font-size:0;display:none;opacity:0;visibility:hidden",
        );
        assert_eq!(style.font_size, Shown::certain(0.0));
        assert_eq!(style.is_displayed, Shown::certain(false));
        assert_eq!(style.opacity, Shown::certain(0.0));
        assert_eq!(style.is_visible, Shown::certain(false));
        let page = "<div style='display:inherit;opacity:inherit'><p style=opacity:0>a";
        assert_eq!(last(page).opacity, Shown::certain(0.0));
        assert_eq!(last(page).is_displayed, Shown::certain(true));
        // Hidden or not, by what is around, whatever the rest says.
        let around =
            format!(".y{{display:none}}{media}{{.y{{display:block}}}}{media}{{p{{display:none}}}}");
        assert_eq!(of(&around, "").is_displayed, maybe(false, true));
    }

    #[test]
    fn a_box_that_cuts_its_text_is_told() {
        for (style, wanted) in [
            ("max-height:0;overflow:hidden", 0.0),
            ("height:0;width:0;overflow:hidden", 0.0),
            ("height:1px;overflow-y:scroll", 1.0),
            ("width:0;overflow:hidden", 0.0),
            ("height:9px;max-height:0;overflow:hidden", 0.0),
            ("max-height:0;min-height:20px;overflow:hidden", 20.0),
            ("height:.5em;font-size:4px;overflow:hidden", 2.0),
            ("height:calc(1px - 9px);overflow:hidden", 0.0),
            ("height:0", f32::INFINITY),
            ("overflow:hidden", f32::INFINITY),
            ("max-height:50%;overflow:hidden", f32::INFINITY),
            ("display:table-cell;height:0;overflow:hidden", f32::INFINITY),
            ("display:inline;height:0;overflow:hidden", f32::INFINITY),
            ("display:inline;float:left;height:0;overflow:hidden", 0.0),
            (
                "display:inline;position:absolute;height:0;overflow:hidden",
                0.0,
            ),
        ] {
            let page = format!("<div style='{style}'><p style='height:99px;overflow:hidden'>a");
            let wanted = f32::min(wanted, 99.0);
            assert_eq!(last(&page).room, Shown::certain(wanted), "{style}");
        }
        let page =
            "<style>@media(min-width:1px){p{max-height:0}}</style><p style=overflow:hidden>a";
        assert_eq!(last(page).room, maybe(f32::INFINITY, 0.0));
        assert_eq!(
            last("<table><td style='height:0;overflow:hidden'>a").room,
            Shown::certain(f32::INFINITY)
        );
        assert_eq!(
            last("<span style='height:0;overflow:hidden'>a").room,
            Shown::certain(f32::INFINITY)
        );
    }

    #[test]
    fn a_text_out_of_its_place_is_told() {
        for (style, wanted) in [
            ("text-indent:-9999px", 9999.0),
            ("margin-left:-9999px", 9999.0),
            ("margin:-10px 0 0 -20px", 30.0),
            ("margin:50px 5%", 0.0),
            ("position:absolute;left:-9999px", 9999.0),
            // Down the page, and to its right, a reader goes there.
            ("position:absolute;top:9999px;left:80px", 0.0),
            ("position:absolute;bottom:-9999px;right:-9999px", 0.0),
            ("position:absolute;top:-10px;right:20px", 30.0),
            ("position:absolute;bottom:9999px", 9999.0),
            ("position:relative;inset:-1px", 2.0),
            ("text-indent:9999px", 0.0),
            ("text-indent:9999px;overflow:hidden", 9999.0),
            ("position:absolute;left:9999px;overflow:hidden", 0.0),
            ("margin-left:9999px", 0.0),
            // Shares, of a narrow window.
            ("position:absolute;left:-500%", 1600.0),
            ("text-indent:-500%", 1600.0),
            ("margin-left:-50%", 160.0),
            ("left:-9999px", 0.0),
            ("position:static;left:-9999px", 0.0),
        ] {
            let page = format!("<div style='{style}'><p style=margin-left:-1px>a");
            assert_eq!(last(&page).shift, Shown::certain(wanted + 1.0), "{style}");
        }
        // It is inherited, and set anew.
        assert_eq!(
            last("<div style=text-indent:-99px><p style=text-indent:0>a").shift,
            Shown::certain(0.0)
        );
        // To the right of what cuts it.
        for (style, wanted) in [
            ("position:absolute;left:9999px", 9999.0),
            ("top:9999px", 0.0),
        ] {
            let page =
                format!("<div style=overflow-x:hidden><p style='position:relative;{style}'>a");
            assert_eq!(last(&page).shift, Shown::certain(wanted), "{style}");
        }
        assert_eq!(last("<p style=margin-left:-9vw>a").shift, Shown::UNKNOWN);
        let page =
            "<style>@media(min-width:1px){p{position:absolute}}</style><p style=left:-99px>a";
        assert_eq!(last(page).shift, maybe(0.0, 99.0));
    }

    #[test]
    fn the_height_of_a_line_is_told() {
        for (page, wanted) in [
            ("a", 19.2),
            ("<div style=line-height:0><p style=font-size:9px>a", 0.0),
            ("<div style=line-height:2><p style=font-size:9px>a", 18.0),
            ("<div style=line-height:2em><p style=font-size:9px>a", 32.0),
            ("<div style=line-height:50%><p style=font-size:9px>a", 8.0),
            (
                "<div style=line-height:0><p style='font:10px/normal a'>a",
                12.0,
            ),
        ] {
            let height = last(page).line_height;
            assert!(height.is_certain, "{page}");
            let height = height.value.expect("a height");
            assert!((height - wanted).abs() < 0.01, "{page}: {height}");
        }
    }

    #[test]
    fn the_other_ways_to_hide_a_text_are_told() {
        for (hiding, style) in [
            (Hiding::Clip, "position:absolute;clip:rect(0,0,0,0)"),
            (Hiding::ClipPath, "clip-path:inset(100%)"),
            (Hiding::Transform, "transform:scale(0)"),
            (Hiding::Transform, "scale:0"),
            (Hiding::Transform, "translate:-9999px"),
            (Hiding::Zoom, "zoom:.01"),
            (Hiding::LetterSpacing, "letter-spacing:-1em"),
            (Hiding::TextFill, "-webkit-text-fill-color:transparent"),
            (Hiding::Filter, "filter:opacity(0)"),
            (Hiding::ContentVisibility, "content-visibility:hidden"),
            (
                Hiding::Mask,
                "mask-image:linear-gradient(transparent,transparent)",
            ),
            (Hiding::Mask, "-webkit-mask:url(x) no-repeat"),
        ] {
            let page = format!("<div style='{style}'><p>a");
            let hidings = last(&page).hidings;
            for one in Hiding::ALL {
                assert_eq!(hidings.has(one), one == hiding, "{style}: {one:?}");
            }
            assert_eq!(format!("{hidings:?}"), format!("{{{hiding:?}}}"));
            let page = format!("<style>@media(min-width:1px){{p{{{style}}}}}</style><p>a");
            assert!(last(&page).hidings.has(hiding), "{style}");
            let undone = "clip:auto;clip-path:none;transform:none;scale:none;translate:none;\
                          zoom:1;letter-spacing:normal;-webkit-text-fill-color:currentcolor;\
                          filter:none;content-visibility:visible;mask:none";
            let page = format!("<style>p{{{style}}}</style><p style='{undone}'>a");
            assert!(last(&page).hidings.is_empty(), "{style}");
        }
        assert!(last("<p style=letter-spacing:-.5px>a").hidings.is_empty());

        for (page, is_closed) in [
            ("<details><summary>b</summary>a", true),
            ("<details><summary>b</summary><p>a", true),
            ("<details open><summary>b</summary>a", false),
            ("<details><summary>a", false),
            ("<details><p>c</p><summary>a", false),
            ("<details><summary>b</summary><summary>a", true),
            ("<details>b<details open><summary>a", true),
            ("<details>b</details>a", false),
            ("<summary>a", false),
        ] {
            let hidings = last(page).hidings;
            assert_eq!(hidings.has(Hiding::ClosedDetails), is_closed, "{page}");
        }
        assert!(last("<video><p>a").hidings.has(Hiding::Media));
        assert!(last("<div popover><p>a").hidings.has(Hiding::Popover));
        assert_eq!(
            last("<div style=mso-hide:all><p>a").is_shown_by_office,
            Shown::certain(false)
        );
    }

    /// What each element is by itself, for a browser.
    #[test]
    fn an_element_has_the_style_a_browser_gives_it() {
        for (name, size) in [
            ("h1", 32.0),
            ("h2", 24.0),
            ("h3", 18.72),
            ("h4", 16.0),
            ("h5", 13.28),
            ("h6", 10.72),
            ("small", 13.33),
            ("big", 19.2),
        ] {
            let found = last(&format!("<{name}>a")).font_size.value.expect("a size");
            assert!((found - size).abs() < 0.01, "{name}: {found}");
        }
        let mark = last("<div style=color:red><mark>a");
        assert_eq!(
            mark.background,
            Shown::certain(color("yellow").expect("one"))
        );
        assert_eq!(mark.color, Shown::certain(Color::BLACK));
    }

    #[test]
    fn each_value_of_a_rule_takes_a_step() {
        let steps = |declarations: &str| {
            let html = Html::read(&format!("<style>p{{{declarations}}}</style><p>a"));
            let sheets = html.sheets(&mut || true).expect("nothing stops it");
            let mut go_on = || true;
            let mut rules = Rules::of(&sheets, &mut go_on);
            let paragraph = html.tree.elements().last().expect("the paragraph");
            let page = Around::PAGE;
            let said = rules.said_of(&html.tree, paragraph, Color::LINK);
            rules.style_by(&said, &html.tree, paragraph, &page, page.style.font_size);
            rules.steps.taken()
        };
        assert_eq!(steps("color:red;opacity:0;width:0") - steps("color:red"), 2);
    }

    /// A step has to cost about the same whatever it does: these took ten
    /// seconds and more. Here only the count is held; `markup_cost.rs` holds
    /// the time.
    #[test]
    fn a_long_name_and_a_long_rule_are_paid_for() {
        let elements = "<p class='a b c d e f z g'>a".repeat(2_000);
        let many = "font:0 a;color:red;".repeat(20_000);
        let long = "\u{c9}".repeat(100_000);
        for (sheet, is_cut) in [
            (format!("*{{{many}}}"), false),
            (format!("[class='{long}' i]{{color:red}}"), false),
            (
                format!("{}.z{{color:red}}", ".g".repeat(15)).repeat(1_000),
                true,
            ),
        ] {
            let html = Html::read(&format!("<style>{sheet}</style>{elements}"));
            let sheets = html.sheets(&mut || true).expect("nothing stops it");
            let mut go_on = || true;
            let rules = Rules::of(&sheets, &mut go_on);
            assert!(rules.says.iter().all(|told| told.says.len() <= 3));
            assert_eq!(html.texts().is_cut, is_cut);
        }
    }
}
