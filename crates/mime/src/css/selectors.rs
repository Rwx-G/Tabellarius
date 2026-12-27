//! Selectors: read, written again under the container of the page, and
//! matched with the elements of a tree.

use std::borrow::Cow;
use std::fmt::Write;
use std::sync::Arc;

use tabellarius_types::limits::CSS_SELECTOR_PARTS_MAX;

use super::media::Holds;
use super::tokens::{Token, parted, past, trimmed};
use super::written;
use crate::html::elements::{INNER, PLACE_PREFIX};
use crate::html::tree::{Id, Tree};
use crate::steps::Steps;

/// The pseudo-classes that are kept and take no argument.
const PSEUDO_CLASSES: &[(&str, PseudoClass)] = &[
    ("active", PseudoClass::ByTheReader),
    ("first-child", PseudoClass::Place(Place::FIRST)),
    ("first-of-type", PseudoClass::Place(Place::FIRST.of_type())),
    ("focus", PseudoClass::ByTheReader),
    ("hover", PseudoClass::ByTheReader),
    ("last-child", PseudoClass::Place(Place::LAST)),
    ("last-of-type", PseudoClass::Place(Place::LAST.of_type())),
    ("link", PseudoClass::Link),
    ("only-child", PseudoClass::Alone),
    ("root", PseudoClass::Root),
    ("visited", PseudoClass::ByTheReader),
];

/// Those that take a place such as `2n+1`, each with that of `n+0`.
const PLACES: &[(&str, Place)] = &[
    ("nth-child", Place::FIRST),
    ("nth-last-child", Place::LAST),
    ("nth-last-of-type", Place::LAST.of_type()),
    ("nth-of-type", Place::FIRST.of_type()),
];

/// How deep a rule may be in others and still be matched. That of a deeper
/// one is not worked out.
const NESTING_MAX: usize = 8;

/// Those that may be written with a single colon.
const PSEUDO_ELEMENTS: &[&str] = &["after", "before", "first-letter", "first-line"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PseudoClass {
    /// Depends on what the reader does. It matches nothing before that.
    ByTheReader,
    Link,
    Alone,
    Root,
    Place(Place),
}

/// The elements at `step * n + first` among their siblings, for any `n` that
/// is not negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    step: i32,
    first: i32,
    from_the_end: bool,
    /// Whether the siblings of another name do not count.
    is_of_type: bool,
}

impl Place {
    const FIRST: Self = Self {
        step: 0,
        first: 1,
        from_the_end: false,
        is_of_type: false,
    };

    const LAST: Self = Self {
        from_the_end: true,
        ..Self::FIRST
    };

    const fn of_type(self) -> Self {
        Self {
            is_of_type: true,
            ..self
        }
    }

    /// This place with the numbers `text` says.
    fn at(self, text: &str) -> Option<Self> {
        let (step, first) = match text {
            "even" => (2, 0),
            "odd" => (2, 1),
            _ => {
                let number = |text: &str| -> Option<i32> {
                    let is_whole = text.trim_start_matches(['+', '-']).bytes().next()?;
                    is_whole.is_ascii_digit().then(|| text.parse().ok())?
                };
                match text.split_once('n') {
                    None => (0, number(text)?),
                    Some((step, rest)) => {
                        let step = match step {
                            "" | "+" => 1,
                            "-" => -1,
                            _ => number(step)?,
                        };
                        let rest = rest.trim();
                        let first = match rest.split_at_checked(1) {
                            None => 0,
                            Some((sign @ ("+" | "-"), digits)) => {
                                let digits = digits.trim_start();
                                if !digits.starts_with(|digit: char| digit.is_ascii_digit()) {
                                    return None;
                                }
                                let first = number(digits)?;
                                if sign == "-" { -first } else { first }
                            }
                            Some(_) => return None,
                        };
                        (step, first)
                    }
                }
            }
        };
        Some(Self {
            step,
            first,
            ..self
        })
    }

    fn holds(self, tree: &Tree, element: Id, steps: &mut Steps<'_>) -> Holds {
        let name = tree.name(element);
        let mut place = 1_i64;
        let mut other = element;
        loop {
            // The first and the last need no count of all the others.
            if self.step == 0 && place > i64::from(self.first) {
                return Holds::No;
            }
            if steps.is_over() {
                return Holds::Maybe;
            }
            let next = if self.from_the_end {
                tree.element_after(other, steps)
            } else {
                tree.element_before(other, steps)
            };
            let Some(next) = next else {
                break;
            };
            other = next;
            if !self.is_of_type || tree.name(other) == name {
                place += 1;
            }
        }
        let past = place - i64::from(self.first);
        certain(match i64::from(self.step) {
            0 => past == 0,
            step => past % step == 0 && past / step >= 0,
        })
    }
}

const fn certain(holds: bool) -> Holds {
    if holds { Holds::Yes } else { Holds::No }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Test {
    Exists,
    Is,
    HasWord,
    IsOrStartsWithDash,
    Starts,
    Ends,
    Contains,
}

/// The attributes a selector may look at. One that looks at others could tell
/// what is in a signed URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Class,
    Id,
}

impl Named {
    const fn name(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Id => "id",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// In lower case.
    Type(String),
    Class(String),
    Id(String),
    Attribute {
        named: Named,
        test: Test,
        value: String,
        ignores_case: bool,
    },
    Pseudo(&'static str, PseudoClass),
    /// A pseudo-class with its place.
    At(&'static str, Place),
    /// `:not()`, and what an element must not be.
    Not(Vec<Compound>),
    /// `&`: what a rule around matches.
    Around(Arc<Selectors>),
    /// A part of an element, not an element.
    PseudoElement,
    /// Well written, and not known here.
    Unknown,
}

/// How an element stands to the one on its left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joined {
    Within,
    Child,
    Next,
    After,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Compound {
    joined: Joined,
    parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selector {
    compounds: Vec<Compound>,
}

/// The selectors of a rule, and what the rules in it ask of all of them: worked out
/// once, for such a rule may have as many in it as there are selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selectors {
    all: Vec<Selector>,
    /// The deepest of them.
    nesting: usize,
    /// That of the strongest.
    specificity: (u16, u16, u16),
}

impl std::ops::Deref for Selectors {
    type Target = [Selector];

    fn deref(&self) -> &[Selector] {
        &self.all
    }
}

/// What the element a selector matches has to have, to find the selectors
/// that may match one without trying them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Key<'s> {
    Id(&'s str),
    Class(&'s str),
    Type(&'s str),
    Any,
}

/// The selectors of a rule. `None` when one is not written as a selector is:
/// a browser leaves out the whole rule. `around` has those of the rule this
/// one is in. `is_cut` is set for one that is too long.
pub(crate) fn read(
    prelude: &[Token<'_>],
    around: Option<&Arc<Selectors>>,
    is_cut: &mut bool,
) -> Option<Selectors> {
    let nesting = around.map_or(0, |around| 1 + around.nesting);
    let around = around.map(|around| {
        if nesting > NESTING_MAX {
            Part::Unknown
        } else {
            Part::Around(Arc::clone(around))
        }
    });
    let all: Option<Vec<_>> = parted(prelude)
        .into_iter()
        .map(|tokens| one(tokens, around.as_ref(), is_cut))
        .collect();
    let all = all?;
    let specificity = all.iter().map(Selector::specificity).max();
    Some(Selectors {
        all,
        nesting: nesting.min(NESTING_MAX),
        specificity: specificity.unwrap_or_default(),
    })
}

fn one(tokens: &[Token<'_>], around: Option<&Part>, is_cut: &mut bool) -> Option<Selector> {
    let mut compounds: Vec<Compound> = Vec::new();
    if let Some(around) = around
        && (!tokens.contains(&Token::Delim('&'))
            || matches!(trimmed(tokens), [Token::Delim('+' | '>' | '~'), ..]))
    {
        compounds.push(Compound {
            joined: Joined::Within,
            parts: vec![around.clone()],
        });
    }
    let start = compounds.len();
    // Before the first compound nothing may join it to another.
    let mut joined = Some(Joined::Within);
    let mut is_explicit = false;
    let mut count = 0;
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        let combinator = match token {
            Token::Space => {
                if compounds.len() > start && joined.is_none() {
                    joined = Some(Joined::Within);
                }
                at += 1;
                continue;
            }
            Token::Delim('>') => Some(Joined::Child),
            Token::Delim('+') => Some(Joined::Next),
            Token::Delim('~') => Some(Joined::After),
            _ => None,
        };
        if combinator.is_some() {
            if compounds.is_empty() || is_explicit {
                return None;
            }
            joined = combinator;
            is_explicit = true;
            at += 1;
            continue;
        }
        let is_first = joined.is_some();
        let (part, next) = part(tokens, at, is_first, around)?;
        if let Some(joined) = joined.take() {
            compounds.push(Compound {
                joined,
                parts: Vec::new(),
            });
            is_explicit = false;
        }
        // `*` counts too: it is an element to look for.
        count += match &part {
            Some(Part::Not(others)) => others.iter().map(|it| 1 + it.parts.len()).sum(),
            _ => 1,
        };
        if let Some(compound) = compounds.last_mut() {
            compound.parts.extend(part);
        }
        if count > CSS_SELECTOR_PARTS_MAX {
            *is_cut = true;
            compounds = vec![Compound {
                joined: Joined::Within,
                parts: vec![Part::Unknown],
            }];
            break;
        }
        at = next;
    }
    (compounds.len() > start && !is_explicit).then_some(Selector { compounds })
}

/// The part at `at`, nothing for `*`, and the place after it. `is_first` says
/// whether it starts a compound.
fn part(
    tokens: &[Token<'_>],
    at: usize,
    is_first: bool,
    around: Option<&Part>,
) -> Option<(Option<Part>, usize)> {
    let known = |part| Some((Some(part), at + 1));
    match &tokens[at] {
        // Of any namespace.
        Token::Delim('*') if is_first && tokens.get(at + 1) == Some(&Token::Delim('|')) => {
            match tokens.get(at + 2)? {
                Token::Ident(name) => Some((Some(Part::Type(name.to_ascii_lowercase())), at + 3)),
                Token::Delim('*') => Some((None, at + 3)),
                _ => None,
            }
        }
        Token::Ident(name) if is_first => known(Part::Type(name.to_ascii_lowercase())),
        Token::Delim('*') if is_first => Some((None, at + 1)),
        // A namespace: the name after it is part of the same.
        Token::Delim('|') => {
            let is_named = matches!(
                tokens.get(at + 1),
                Some(Token::Ident(_) | Token::Delim('*'))
            );
            Some((Some(Part::Unknown), at + 1 + usize::from(is_named)))
        }
        // Outside of any rule, the page.
        Token::Delim('&') => known(
            around
                .cloned()
                .unwrap_or(Part::Pseudo("root", PseudoClass::Root)),
        ),
        Token::Hash(id, true) => known(Part::Id(id.clone().into_owned())),
        Token::Delim('.') => match tokens.get(at + 1)? {
            Token::Ident(class) => Some((Some(Part::Class(class.clone().into_owned())), at + 2)),
            _ => None,
        },
        Token::Open('[') => {
            let next = past(tokens, at);
            let end = next - usize::from(tokens[next - 1] == Token::Close(']'));
            let inner: Vec<_> = tokens[at + 1..end.max(at + 1)]
                .iter()
                .filter(|token| **token != Token::Space)
                .collect();
            Some((Some(attribute(&inner)?), next))
        }
        Token::Colon => match tokens.get(at + 1)? {
            Token::Colon => match tokens.get(at + 2)? {
                Token::Ident(_) => Some((Some(Part::PseudoElement), at + 3)),
                Token::Function(_) => Some((Some(Part::PseudoElement), past(tokens, at + 2))),
                _ => None,
            },
            Token::Function(name) => {
                let next = past(tokens, at + 1);
                let is_closed = tokens[next - 1] == Token::Close(')');
                let inner = &tokens[at + 2..(next - usize::from(is_closed)).max(at + 2)];
                Some((Some(function(name, trimmed(inner))?), next))
            }
            Token::Ident(name) => {
                let is_element = PSEUDO_ELEMENTS
                    .iter()
                    .any(|element| name.eq_ignore_ascii_case(element));
                let class = PSEUDO_CLASSES
                    .iter()
                    .find(|(class, _)| name.eq_ignore_ascii_case(class));
                let part = match class {
                    _ if is_element => Part::PseudoElement,
                    Some(&(name, class)) => Part::Pseudo(name, class),
                    None => Part::Unknown,
                };
                Some((Some(part), at + 2))
            }
            _ => None,
        },
        _ => None,
    }
}

/// The pseudo-class `name` with these arguments.
fn function(name: &str, arguments: &[Token<'_>]) -> Option<Part> {
    let place = PLACES
        .iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known));
    if let Some(&(name, place)) = place {
        if arguments.iter().any(|token| token.is_ident("of")) {
            return Some(Part::Unknown);
        }
        let mut text = String::new();
        for token in arguments {
            match token {
                Token::Space => text.push(' '),
                Token::Number(number) => text.push_str(number),
                Token::Dimension(number, unit) => {
                    text.push_str(number);
                    text.push_str(unit);
                }
                Token::Ident(word) => text.push_str(word),
                Token::Delim('+') => text.push('+'),
                Token::Delim('-') => text.push('-'),
                _ => return None,
            }
        }
        let place = place.at(&text.to_ascii_lowercase())?;
        return Some(Part::At(name, place));
    }
    // What is in it has no other: this calls itself once at most.
    let is_simple = !arguments
        .iter()
        .any(|token| matches!(token, Token::Function(_)));
    if !name.eq_ignore_ascii_case("not") || !is_simple {
        return Some(Part::Unknown);
    }
    let mut others = Vec::new();
    for mut selector in read(arguments, None, &mut false)?.all {
        match selector.compounds.pop() {
            Some(compound) if selector.compounds.is_empty() => others.push(compound),
            _ => return Some(Part::Unknown),
        }
    }
    Some(Part::Not(others))
}

fn attribute(tokens: &[&Token<'_>]) -> Option<Part> {
    let (Token::Ident(name), rest) = (*tokens.first()?, &tokens[1..]) else {
        // A namespace, or nothing that is an attribute.
        return tokens
            .contains(&&Token::Delim('|'))
            .then_some(Part::Unknown);
    };
    let (test, rest) = match rest {
        [] => (Test::Exists, rest),
        [Token::Delim('='), rest @ ..] => (Test::Is, rest),
        [Token::Delim(character), Token::Delim('='), rest @ ..] => {
            let test = match character {
                '~' => Test::HasWord,
                '|' => Test::IsOrStartsWithDash,
                '^' => Test::Starts,
                '$' => Test::Ends,
                '*' => Test::Contains,
                _ => return None,
            };
            (test, rest)
        }
        [Token::Delim('|'), ..] => return Some(Part::Unknown),
        _ => return None,
    };
    let (value, ignores_case) = match rest {
        [] if test == Test::Exists => (String::new(), false),
        [Token::Ident(value) | Token::Text(value)] => (value.clone().into_owned(), false),
        [Token::Ident(value) | Token::Text(value), flag]
            if flag.is_ident("i") || flag.is_ident("s") =>
        {
            if flag.is_ident("i") {
                // Once, and not again for each element.
                (value.to_ascii_lowercase(), true)
            } else {
                (value.clone().into_owned(), false)
            }
        }
        _ => return None,
    };
    let named = [Named::Class, Named::Id]
        .into_iter()
        .find(|named| name.eq_ignore_ascii_case(named.name()));
    Some(named.map_or(Part::Unknown, |named| Part::Attribute {
        named,
        test,
        value,
        ignores_case,
    }))
}

impl Part {
    fn write(&self, out: &mut String) {
        match self {
            Self::Type(name) => written::ident(name, out),
            Self::Class(name) => {
                out.push('.');
                written::ident(name, out);
            }
            Self::Id(name) => {
                out.push('#');
                written::ident(&prefixed(name), out);
            }
            Self::Attribute {
                named,
                test,
                value,
                ignores_case,
            } => {
                out.push('[');
                out.push_str(named.name());
                let sign = match test {
                    Test::Exists => {
                        out.push(']');
                        return;
                    }
                    Test::Is => "=",
                    Test::HasWord => "~=",
                    Test::IsOrStartsWithDash => "|=",
                    Test::Starts => "^=",
                    Test::Ends => "$=",
                    Test::Contains => "*=",
                };
                out.push_str(sign);
                let is_start = matches!(test, Test::Is | Test::IsOrStartsWithDash | Test::Starts);
                if *named == Named::Id && is_start && !value.is_empty() {
                    written::string(&prefixed(value), out);
                } else {
                    written::string(value, out);
                }
                out.push_str(if *ignores_case { " i]" } else { "]" });
            }
            Self::Pseudo(name, _) => {
                out.push(':');
                out.push_str(name);
            }
            Self::At(name, place) => {
                // Writing to a string does not fail.
                let _ = write!(out, ":{name}({}n{:+})", place.step, place.first);
            }
            Self::Not(others) => {
                out.push_str(":not(");
                for (at, compound) in others.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    compound.write(out);
                }
                out.push(')');
            }
            Self::Around(_) | Self::PseudoElement | Self::Unknown => {}
        }
    }

    /// Whether the part can be written, and means the same in the page the
    /// message is put in.
    fn is_kept(&self) -> bool {
        match self {
            Self::Unknown | Self::PseudoElement | Self::Around(_) => false,
            Self::Not(others) => others
                .iter()
                .flat_map(|it| &it.parts)
                .all(|part| part.is_kept() && !part.is_the_page()),
            // The start of an id is not that of the message.
            Self::Attribute {
                named: Named::Id,
                test: Test::HasWord,
                ..
            } => false,
            Self::Attribute {
                named: Named::Id,
                test: Test::Ends | Test::Contains,
                value,
                ..
            } => {
                !PLACE_PREFIX.contains(value.as_str())
                    && !(1..value.len()).any(|end| {
                        value.is_char_boundary(end) && PLACE_PREFIX.ends_with(&value[..end])
                    })
            }
            _ => true,
        }
    }

    fn is_type(&self, wanted: &str) -> bool {
        matches!(self, Self::Type(name) if name == wanted)
    }

    fn is_the_root(&self) -> bool {
        matches!(self, Self::Pseudo(_, PseudoClass::Root))
    }

    fn is_the_page(&self) -> bool {
        self.is_type("html") || self.is_type("body") || self.is_the_root()
    }

    /// Each part takes a step, and one more for some bytes it looks at.
    fn holds(&self, tree: &Tree, element: Id, steps: &mut Steps<'_>) -> Holds {
        let attribute = |name: &str| tree.attribute(element, name);
        steps.take(1);
        match self {
            Self::Type(name) => certain(tree.name(element) == Some(name)),
            Self::Class(name) => {
                let classes = attribute("class").unwrap_or_default();
                steps.take(classes.len() / BYTES_OF_A_STEP);
                certain(classes.split_ascii_whitespace().any(|class| class == name))
            }
            Self::Id(name) => {
                let id = attribute("id");
                steps.take(id.unwrap_or_default().len() / BYTES_OF_A_STEP);
                certain(id == Some(name))
            }
            Self::Attribute {
                named,
                test,
                value,
                ignores_case,
            } => {
                let Some(actual) = attribute(named.name()) else {
                    return Holds::No;
                };
                steps.take(actual.len() / BYTES_OF_A_STEP);
                if *ignores_case {
                    certain(test.holds(&actual.to_ascii_lowercase(), value))
                } else {
                    certain(test.holds(actual, value))
                }
            }
            Self::Pseudo(_, class) => match class {
                PseudoClass::ByTheReader => Holds::No,
                PseudoClass::Link => {
                    certain(tree.name(element) == Some("a") && attribute("href").is_some())
                }
                PseudoClass::Root => certain(tree.name(element) == Some("html")),
                PseudoClass::Place(place) => place.holds(tree, element, steps),
                PseudoClass::Alone => certain(
                    tree.element_before(element, steps).is_none()
                        && tree.element_after(element, steps).is_none(),
                ),
            },
            Self::At(_, place) => place.holds(tree, element, steps),
            Self::Not(others) => {
                let best = others
                    .iter()
                    .map(|compound| compound.holds(tree, element, steps))
                    .max();
                match best {
                    Some(Holds::Yes) => Holds::No,
                    Some(Holds::Maybe) => Holds::Maybe,
                    Some(Holds::No) | None => Holds::Yes,
                }
            }
            Self::Around(selectors) => {
                let mut best = Holds::No;
                for selector in selectors.iter() {
                    best = best.max(selector.holds(tree, element, steps));
                    if best == Holds::Yes || steps.is_over() {
                        break;
                    }
                }
                best
            }
            Self::PseudoElement => Holds::No,
            Self::Unknown => Holds::Maybe,
        }
    }

    /// Ids, then classes and the like, then types.
    fn specificity(&self) -> (u16, u16, u16) {
        match self {
            Self::Id(_) => (1, 0, 0),
            Self::Type(_) | Self::PseudoElement => (0, 0, 1),
            // That of the strongest in it.
            Self::Not(others) => {
                let all = others.iter().map(Compound::specificity);
                all.max().unwrap_or_default()
            }
            Self::Around(selectors) => selectors.specificity,
            _ => (0, 1, 0),
        }
    }
}

/// The bytes compared in the time of about one step.
const BYTES_OF_A_STEP: usize = 8;

/// The name of a place of the message in the page it is put in.
pub(crate) fn prefixed(name: &str) -> Cow<'_, str> {
    if name.starts_with(PLACE_PREFIX) {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(format!("{PLACE_PREFIX}{name}"))
    }
}

impl Test {
    fn holds(self, actual: &str, value: &str) -> bool {
        match self {
            Self::Exists => true,
            Self::Is => actual == value,
            Self::HasWord => actual.split_ascii_whitespace().any(|word| word == value),
            Self::IsOrStartsWithDash => actual
                .strip_prefix(value)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('-')),
            // An empty text is in none.
            Self::Starts => !value.is_empty() && actual.starts_with(value),
            Self::Ends => !value.is_empty() && actual.ends_with(value),
            Self::Contains => !value.is_empty() && actual.contains(value),
        }
    }
}

impl Compound {
    fn write(&self, out: &mut String) {
        if self.parts.is_empty() {
            out.push('*');
        }
        for part in &self.parts {
            part.write(out);
        }
    }

    fn holds(&self, tree: &Tree, element: Id, steps: &mut Steps<'_>) -> Holds {
        let mut here = Holds::Yes;
        for part in &self.parts {
            here = here.min(part.holds(tree, element, steps));
            if here == Holds::No {
                break;
            }
        }
        here
    }

    fn specificity(&self) -> (u16, u16, u16) {
        let mut sum = (0_u16, 0_u16, 0_u16);
        for part in &self.parts {
            let part = part.specificity();
            sum = (
                sum.0.saturating_add(part.0),
                sum.1.saturating_add(part.1),
                sum.2.saturating_add(part.2),
            );
        }
        sum
    }

    /// The parts beside the one that names the page, when this compound is
    /// `wanted` of it. `None` for another, or one with a part that would not
    /// say the same of the element that stands for it.
    fn of_the_page(&self, wanted: impl Fn(&Part) -> bool) -> Option<impl Iterator<Item = &Part>> {
        let [first, others @ ..] = self.parts.as_slice() else {
            return None;
        };
        let is_place = |part: &Part| {
            matches!(
                part,
                Part::At(..) | Part::Pseudo(_, PseudoClass::Place(_) | PseudoClass::Alone)
            )
        };
        let is_one = wanted(first) && !others.iter().any(|it| it.is_the_page() || is_place(it));
        is_one.then(|| others.iter())
    }
}

impl Selector {
    /// Writes the selector so that it matches only what is in the element of
    /// the class `container`. The one [`INNER`] in it stands for `html` and
    /// for `body`. `None` when something in the selector is not kept, or when
    /// it would match nothing.
    pub(crate) fn within(&self, container: &str) -> Option<String> {
        if !self
            .compounds
            .iter()
            .flat_map(|it| &it.parts)
            .all(Part::is_kept)
        {
            return None;
        }
        let mut out = String::from(".");
        written::ident(container, &mut out);
        let is_held =
            |compound: &Compound| matches!(compound.joined, Joined::Within | Joined::Child);
        let mut rest = self.compounds.as_slice();
        if let [first, others @ ..] = rest
            && first.parts.is_empty()
            && others.first().is_some_and(is_held)
        {
            // Any element is in `html`, which is `*` too and is not there.
            rest = others;
        }
        let mut is_page = false;
        let mut name = "";
        let mut of_the_page: Vec<&Part> = Vec::new();
        if let [first, others @ ..] = rest
            && let Some(parts) =
                first.of_the_page(|part| part.is_type("html") || part.is_the_root())
        {
            is_page = true;
            name = if first.parts[0].is_the_root() {
                // As strong as `:root`, and the only element there.
                ":first-child"
            } else {
                INNER
            };
            of_the_page.extend(parts);
            rest = others;
        }
        let is_html = is_page;
        if let [first, others @ ..] = rest
            && let Some(parts) = first.of_the_page(|part| part.is_type("body"))
            && is_held(first)
        {
            is_page = true;
            if name.is_empty() {
                name = INNER;
            }
            of_the_page.extend(parts);
            rest = others;
        } else if is_html
            && rest
                .first()
                .is_some_and(|first| first.joined == Joined::Child)
        {
            // Nothing but the head and the body is there.
            return None;
        }
        if is_page {
            out.push_str(" > ");
            out.push_str(name);
            of_the_page.iter().for_each(|part| part.write(&mut out));
        }
        for (at, compound) in rest.iter().enumerate() {
            if compound.parts.iter().any(Part::is_the_page) {
                return None;
            }
            match compound.joined {
                _ if at == 0 && !is_page => {
                    out.push(' ');
                    if compound.parts.iter().any(|part| part.is_type(INNER)) {
                        // One of the message, which is in the other.
                        out.push_str(INNER);
                        out.push(' ');
                    }
                }
                Joined::Within => out.push(' '),
                Joined::Child => out.push_str(" > "),
                // Beside the page there is nothing.
                Joined::Next | Joined::After if at == 0 => return None,
                Joined::Next => out.push_str(" + "),
                Joined::After => out.push_str(" ~ "),
            }
            compound.write(&mut out);
        }
        Some(out)
    }

    /// Whether it is for the element at the top of the page, and no other.
    pub(crate) fn is_for_the_root(&self) -> bool {
        self.compounds.last().is_some_and(|last| {
            let mut parts = last.parts.iter();
            parts.any(|part| part.is_type("html") || part.is_the_root())
        })
    }

    /// Ids, then classes and the like, then types.
    pub(crate) fn specificity(&self) -> (u16, u16, u16) {
        let mut sum = (0_u16, 0_u16, 0_u16);
        for compound in &self.compounds {
            let compound = compound.specificity();
            sum = (
                sum.0.saturating_add(compound.0),
                sum.1.saturating_add(compound.1),
                sum.2.saturating_add(compound.2),
            );
        }
        sum
    }

    pub(crate) fn key(&self) -> Key<'_> {
        let parts = self.compounds.last().map(|compound| &compound.parts);
        parts
            .into_iter()
            .flatten()
            .map(|part| match part {
                Part::Id(id) => Key::Id(id),
                Part::Class(class) => Key::Class(class),
                Part::Type(name) => Key::Type(name),
                _ => Key::Any,
            })
            .min()
            .unwrap_or(Key::Any)
    }

    /// Whether the selector matches `element`. Each comparison takes from `steps`;
    /// once those are over nothing is certain.
    pub(crate) fn holds(&self, tree: &Tree, element: Id, steps: &mut Steps<'_>) -> Holds {
        self.compounds
            .len()
            .checked_sub(1)
            .map_or(Holds::No, |last| {
                self.holds_up_to(last, tree, element, steps)
            })
    }

    /// The same for the start of the selector, up to the compound at `at`. It
    /// calls itself once for each compound on its left at most, and once more
    /// for each rule around.
    fn holds_up_to(&self, at: usize, tree: &Tree, element: Id, steps: &mut Steps<'_>) -> Holds {
        steps.take(1);
        let compound = &self.compounds[at];
        let here = compound.holds(tree, element, steps);
        if here == Holds::No {
            return here;
        }
        let Some(left) = at.checked_sub(1) else {
            return here;
        };
        let next = |id: Id, steps: &mut Steps<'_>| match compound.joined {
            Joined::Within | Joined::Child => tree.holder(id),
            Joined::Next | Joined::After => tree.element_before(id, steps),
        };
        let goes_on = matches!(compound.joined, Joined::Within | Joined::After);
        let mut best = Holds::No;
        let mut other = next(element, steps);
        while let Some(id) = other {
            best = best.max(self.holds_up_to(left, tree, id, steps));
            if best == Holds::Yes || !goes_on {
                break;
            }
            if steps.is_over() {
                best = Holds::Maybe;
                break;
            }
            other = next(id, steps);
        }
        here.min(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::tokens::Tokens;

    fn selectors(text: &str) -> Option<Selectors> {
        read(&Tokens::new(text).collect::<Vec<_>>(), None, &mut false)
    }

    /// Each selector of the list, written within `.m`.
    fn within(text: &str) -> Option<Vec<Option<String>>> {
        Some(selectors(text)?.iter().map(|it| it.within("m")).collect())
    }

    #[test]
    fn a_selector_is_put_within_the_container() {
        for (text, wanted) in [
            ("p", ".m p"),
            ("*", ".m *"),
            ("P.a#b > td", ".m p.a#tabellarius-b > td"),
            ("a:hover", ".m a:hover"),
            ("p+q~r", ".m p + q ~ r"),
            ("html", ".m > main"),
            ("body", ".m > main"),
            (":root", ".m > :first-child"),
            ("html body", ".m > main"),
            ("html.y>body.x p", ".m > main.y.x p"),
            ("html p", ".m > main p"),
            ("body > p", ".m > main > p"),
            ("body:hover", ".m > main:hover"),
            (".x p", ".m .x p"),
            ("main > p", ".m main main > p"),
            ("p main", ".m p main"),
            // `html` is an element as any other.
            ("* p", ".m p"),
            ("* > p", ".m p"),
            ("* * p", ".m * p"),
            ("* > body.x", ".m > main.x"),
            ("* + p", ".m * + p"),
            ("*[class~='x']", ".m [class~=\"x\"]"),
            ("*|P", ".m p"),
            ("#x", ".m #tabellarius-x"),
            ("#tabellarius-x", ".m #tabellarius-x"),
            ("[ID=x i]", ".m [id=\"tabellarius-x\" i]"),
            ("[ID=X i]", ".m [id=\"tabellarius-x\" i]"),
            ("[class='É' i]", ".m [class=\"É\" i]"),
            (
                "[id|=x][id^=y]",
                ".m [id|=\"tabellarius-x\"][id^=\"tabellarius-y\"]",
            ),
            ("[id$=x][id*=xy]", ".m [id$=\"x\"][id*=\"xy\"]"),
            ("p:nth-child( 2N + 1 )", ".m p:nth-child(2n+1)"),
            ("p:nth-last-child(-n+3)", ".m p:nth-last-child(-1n+3)"),
            ("p:nth-of-type(even)", ".m p:nth-of-type(2n+0)"),
            ("p:nth-child(3)", ".m p:nth-child(0n+3)"),
            (
                "p:not( .a , q.b#c:hover)",
                ".m p:not(.a,q.b#tabellarius-c:hover)",
            ),
            (".\\31 a", ".m .\\31 a"),
            (".</style>", "invalid"),
        ] {
            let written = within(text).map(|list| list[0].clone());
            if wanted == "invalid" {
                assert_eq!(written, None, "{text}");
            } else {
                assert_eq!(written, Some(Some(wanted.to_owned())), "{text}");
            }
        }
    }

    #[test]
    fn what_could_leave_the_container_is_left_out_alone() {
        for text in [
            ":is(html) p",
            ":not(body)",
            ":not(p:not(:root))",
            ":not(.a .b)",
            "html > p",
            ":root > *",
            "p html",
            "body:first-child",
            "body:nth-child(2)",
            "[id~=x]",
            "[id$='s-x']",
            "[id*=bell]",
            "[id*='-x']",
            ":where(body)",
            "p:has(q)",
            "body + p",
            "html ~ p",
            ":root + *",
            "p :root",
            "body:root",
            "p::before",
            "p:after",
            "::slotted(p)",
            "[href^='h']",
            "input[value]",
            "x|p",
            ":nth-child(1 of p)",
        ] {
            let mut list = String::from(text);
            list.push_str(", b");
            assert_eq!(
                within(&list),
                Some(vec![None, Some(".m b".to_owned())]),
                "{text}"
            );
        }
    }

    #[test]
    fn what_is_no_selector_takes_the_rule_with_it() {
        for text in [
            "+ p",
            "> p",
            "p >",
            "p > > q",
            "} p",
            "p,",
            ",p",
            "",
            "p q >",
            ".1a",
            "#1a",
            "p:",
            "[=x]",
            "[class=]",
            "[class!=x]",
            "a{b",
            "p%",
            "[class='x' j]",
            "p:nth-child()",
            "p:nth-child(x)",
            "p:nth-child(2 n)",
            "p:nth-child(2n 1)",
            "p:nth-child(2n+ +1)",
            "p:nth-child(n+-1)",
            "p:not()",
            "p:not(.a,)",
            "p:not(+ q)",
            "*|",
        ] {
            assert_eq!(within(text), None, "{text}");
        }
    }

    #[test]
    fn a_selector_that_is_too_long_is_left_out() {
        let read = |parts: usize| {
            let text = vec!["p"; parts].join(" ");
            let mut is_cut = false;
            let read = read(&Tokens::new(&text).collect::<Vec<_>>(), None, &mut is_cut);
            (read.expect("a list")[0].within("m").is_some(), is_cut)
        };
        assert_eq!(read(CSS_SELECTOR_PARTS_MAX), (true, false));
        assert_eq!(read(CSS_SELECTOR_PARTS_MAX + 1), (false, true));
    }

    /// The ids of the elements a selector surely matches, and those it may.
    fn matched(page: &str, selector: &str) -> (Vec<String>, Vec<String>) {
        let tree = Tree::read(page);
        let selector = &selectors(selector).expect("a selector")[0];
        let mut found = (Vec::new(), Vec::new());
        for element in tree.elements() {
            let id = tree.attribute(element, "id").unwrap_or("-").to_owned();
            match selector.holds(&tree, element, &mut Steps::new(usize::MAX, &mut || true)) {
                Holds::Yes => found.0.push(id),
                Holds::Maybe => found.1.push(id),
                Holds::No => {}
            }
        }
        found
    }

    #[test]
    fn a_selector_matches_what_it_matches_in_a_browser() {
        let page = "<div id=a class='x y'><p id=b>1<p id=c>2<span id=d><b id=e class=X>3</b></span></div><p id=f>";
        for (selector, sure) in [
            ("p", "b c f"),
            (".x p", "b c"),
            (".x > b", ""),
            (".x b", "e"),
            ("div > p > span b", "e"),
            ("p + p", "c"),
            ("div ~ p", "f"),
            ("#a ~ p#f", "f"),
            (".x", "a"),
            ("[class~=y]", "a"),
            ("[class=x i]", "e"),
            ("[class^='x ']", "a"),
            ("p:first-child", "b"),
            ("p:last-child", "c f"),
            ("b:only-child", "e"),
            ("body > p", "f"),
            (":root p#b", "b"),
            ("p:first-of-type", "b f"),
            ("p:last-of-type", "c f"),
            ("p:nth-child(2)", "c f"),
            ("p:nth-child(odd)", "b"),
            ("p:nth-child(n)", "b c f"),
            ("p:nth-last-child(-n+1)", "c f"),
            ("p:nth-child(-n)", ""),
            ("p:not(.z)", "b c f"),
            ("p:not(#b,:last-child)", ""),
            ("p:not(#b)", "c f"),
            ("*|b", "e"),
            // Nobody has the mouse on it yet.
            ("p:hover", ""),
        ] {
            let (yes, maybe) = matched(page, selector);
            assert_eq!(yes.join(" "), sure, "{selector}");
            assert!(maybe.is_empty(), "{selector}");
        }
        assert_eq!(matched(page, "#a p:is(.z)").1, ["b", "c"]);
        assert_eq!(matched(page, "p:not(:is(.z))").1, ["b", "c", "f"]);
        assert_eq!(matched(page, "p::before"), (vec![], vec![]));
    }

    /// A rule in another speaks of the elements that one matches.
    #[test]
    fn a_rule_in_another_is_matched_with_it() {
        let page = "<div id=a class=x><p id=b class=y>1</div><p id=c class=y>";
        let tree = Tree::read(page);
        for (outer, inner, wanted) in [
            ("div", "p", "b"),
            ("div,body", "> p", "b c"),
            ("p", ".x &", "b"),
            ("p", "&#c", "c"),
            ("div", "+ &", ""),
            ("div", "& + p", "c"),
        ] {
            let around = Arc::new(selectors(outer).expect("a selector"));
            let tokens: Vec<_> = Tokens::new(inner).collect();
            let read = read(&tokens, Some(&around), &mut false).expect("a selector");
            assert_eq!(read[0].within("m"), None, "{outer} {inner}");
            let found: Vec<_> = tree
                .elements()
                .filter(|&id| {
                    read[0].holds(&tree, id, &mut Steps::new(usize::MAX, &mut || true))
                        == Holds::Yes
                })
                .filter_map(|id| tree.attribute(id, "id"))
                .collect();
            assert_eq!(found.join(" "), wanted, "{outer} {inner}");
        }
        // As strong as the strongest around.
        let around = Arc::new(selectors("p,#a").expect("a selector"));
        let tokens: Vec<_> = Tokens::new("& .x").collect();
        let nested = read(&tokens, Some(&around), &mut false).expect("a selector");
        assert_eq!(nested[0].specificity(), (1, 1, 0));
    }

    /// It is that of the strongest around, worked out once for each rule: again for each
    /// selector in it, this never ends.
    #[test]
    fn the_strongest_around_counts_for_each_rule_in_others() {
        let mut around: Option<Arc<Selectors>> = None;
        for _ in 0..NESTING_MAX {
            let list = "p,".repeat(200) + ".x";
            let tokens: Vec<_> = Tokens::new(&list).collect();
            let read = read(&tokens, around.as_ref(), &mut false).expect("selectors");
            around = Some(Arc::new(read));
        }
        let deepest = around.expect("the last");
        let depth = NESTING_MAX as u16;
        assert_eq!(deepest[0].specificity(), (0, depth - 1, 1));
        assert_eq!(deepest[200].specificity(), (0, depth, 0));
    }

    /// The selectors hold each other, so their number has an end.
    #[test]
    fn a_rule_too_deep_in_others_is_not_worked_out() {
        let mut around = Arc::new(selectors("p").expect("a selector"));
        let tokens: Vec<_> = Tokens::new("&").collect();
        let tree = Tree::read("<p>");
        let paragraph = tree.elements().last().expect("the paragraph");
        for depth in 1..100_000 {
            let read = read(&tokens, Some(&around), &mut false).expect("a selector");
            let wanted = if depth <= NESTING_MAX {
                Holds::Yes
            } else {
                Holds::Maybe
            };
            let holds = read[0].holds(&tree, paragraph, &mut Steps::new(usize::MAX, &mut || true));
            assert_eq!(holds, wanted, "{depth}");
            around = Arc::new(read);
        }
    }

    #[test]
    fn how_strong_a_selector_is() {
        for (text, wanted) in [
            ("p", (0, 0, 1)),
            ("*", (0, 0, 0)),
            ("p.a#b:hover q", (1, 2, 2)),
            ("p:not(.a,#b)", (1, 0, 1)),
            ("p:nth-child(2)", (0, 1, 1)),
        ] {
            let read = selectors(text).expect("a selector");
            assert_eq!(read[0].specificity(), wanted, "{text}");
        }
    }

    /// Elements around, before and after the container, all like those in it.
    #[test]
    fn a_selector_in_the_container_matches_nothing_outside() {
        let inside = "<div class=m id=out><main class=x id=in><p class=x id=in>1</p><p id=in>2</p>\
                      <div id=in><main id=in></main></div></main></div>";
        let page = format!(
            "<div class=x id=out><p class=x id=out>1</p>{inside}<p class=x id=out>2</p>\
             <main class=x id=out><p id=out>3</p></main></div>"
        );
        let mut found = 0;
        for left in [
            "",
            "html ",
            "body>",
            ":root ",
            "* ",
            "*>",
            ".x ",
            "div ",
            "main>",
            "p+",
            "p~",
            "p:not(.y) ",
            "html.x ",
        ] {
            for right in [
                "*",
                "p",
                ".x",
                "div",
                "main",
                "p+p",
                "body",
                "html",
                ":root",
                "p:nth-child(n)",
                ":not(.y)",
            ] {
                let Some(written) =
                    selectors(&format!("{left}{right}")).and_then(|list| list[0].within("m"))
                else {
                    continue;
                };
                let (yes, maybe) = matched(&page, &written);
                assert!(yes.iter().chain(&maybe).all(|id| id == "in"), "{written}");
                found += yes.len();
            }
        }
        assert!(found > 100, "{found}");
    }

    /// What a selector of a message matches in it, it matches in the page it
    /// is put in, and nothing more.
    #[test]
    fn a_selector_matches_the_same_in_the_container() {
        let content = "<p class=x id=tabellarius-1>1</p><div class=y id=tabellarius-2>\
                       <p id=tabellarius-3>2</p><main id=tabellarius-4><p id=tabellarius-5>\
                       </p></main></div>";
        let message = format!("<body class=x id=tabellarius-0>{content}");
        let page = format!("<div class=m><main class=x id=tabellarius-0>{content}</main></div>");
        let ids = |(yes, maybe): (Vec<String>, Vec<String>)| -> Vec<String> {
            assert!(maybe.is_empty());
            yes.into_iter().filter(|id| id != "-").collect()
        };
        for text in [
            "*",
            "p",
            "div",
            "main",
            "body",
            ".x",
            ".x p",
            ".x > p",
            "body p",
            "body.x > p",
            "html p",
            "html body > div",
            "* p",
            "* > p",
            "* * p",
            "* > * > p",
            "* * * p",
            "* > * > * > p",
            "div p",
            "main p",
            "main > p",
            "div > main",
            "body main",
            "#x",
            "p:not(.x)",
            "p:not(div)",
            "p:first-child",
            "p:nth-child(1)",
            "div:last-child",
            "p + div",
            "p + *",
            ".x + .y main p",
        ] {
            let selector = selectors(text).expect("a selector");
            let written = selector[0].within("m").expect("one that is kept");
            assert_eq!(
                ids(matched(&page, &written)),
                ids(matched(&message, text)),
                "{text}: {written}"
            );
        }
    }

    /// What a part looks at is paid for, however few parts there are.
    #[test]
    fn a_long_value_takes_more_steps() {
        let long = "x".repeat(8_000);
        let steps = |text: &str, value: &str| {
            let tree = Tree::read(&format!("<p class={value} id={value}>"));
            let paragraph = tree.elements().last().expect("the paragraph");
            let mut go_on = || true;
            let mut steps = Steps::new(usize::MAX, &mut go_on);
            selectors(text).expect("a selector")[0].holds(&tree, paragraph, &mut steps);
            steps.taken()
        };
        for text in [".z", "#z", "[class=z]", "[id*=z i]"] {
            let more = steps(text, &long) - steps(text, "x");
            assert!(more >= long.len() / BYTES_OF_A_STEP, "{text}: {more}");
        }
    }

    #[test]
    fn past_the_steps_nothing_is_certain() {
        let page = "<div>".repeat(100) + "<p>";
        let tree = Tree::read(&page);
        let selector = &selectors("q div div div div div div div p").expect("a selector")[0];
        let paragraph = tree
            .elements()
            .find(|&id| tree.name(id) == Some("p"))
            .expect("the paragraph");
        let mut go_on = || true;
        let mut steps = Steps::new(10_000, &mut go_on);
        let holds = selector.holds(&tree, paragraph, &mut steps);
        assert_eq!(holds, Holds::Maybe);
        assert!(steps.taken() < 10_100, "{}", steps.taken());
    }
}
