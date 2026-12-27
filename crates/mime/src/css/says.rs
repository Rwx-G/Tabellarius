//! What a declaration says of how a text shows.
//!
//! A value a browser does not take has to say nothing: the declaration it
//! would replace stands. So each value is read whole, as its property has it.

use super::colors;
use super::length::{Amount, Length, amount, is_math};
use super::sheet::Declaration;
use super::tokens::{Token, parted, past, trimmed};

/// A property that can hide a text, or tell how it shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Property {
    FontSize,
    LineHeight,
    Color,
    Background,
    BackgroundImage,
    Display,
    Visibility,
    Opacity,
    OverflowX,
    OverflowY,
    Width,
    MinWidth,
    MaxWidth,
    Height,
    MinHeight,
    MaxHeight,
    TextIndent,
    MarginTop,
    MarginLeft,
    Position,
    Float,
    Top,
    Right,
    Bottom,
    Left,
    OfOffice,
    Clip,
    ClipPath,
    Transform,
    Translate,
    Scale,
    Zoom,
    LetterSpacing,
    TextFill,
    Filter,
    ContentVisibility,
    Mask,
}

impl Property {
    pub(crate) const COUNT: usize = Self::Mask as usize + 1;
}

/// How an element is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// Not at all.
    None,
    /// In the line of the text around. It has no height of its own.
    Inline,
    /// A part of a table, which grows with what is in it.
    Table,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    InPlace,
    /// Moved from its place, which stays.
    Moved,
    /// Out of the text around.
    Apart,
}

/// What a value says.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Says {
    Length(Length),
    Number(f32),
    Color(colors::Read),
    Layout(Layout),
    Position(Position),
    /// For the other properties, whether they do what they are read for: show
    /// (`visibility`), have an image, cut what is too large (`overflow`), or
    /// have a value that may hide a text. An image of one colour is that colour.
    Flag(bool),
}

/// The value of a property, or where it comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Value {
    Is(Says),
    /// That of the element around.
    Inherited,
    /// That of an element no style speaks of.
    Initial,
    /// One of the two above, by the property.
    Unset,
    /// One that is not worked out here.
    Unknown,
}

type Read = Vec<(Property, Value)>;

/// The properties that are read, each with those it sets here. The names of a
/// side are those of a text that goes from left to right and down.
const NAMES: &[(&str, &[Property])] = &[
    ("-webkit-clip-path", &[Property::ClipPath]),
    ("-webkit-filter", &[Property::Filter]),
    ("-webkit-mask", &[Property::Mask]),
    ("-webkit-mask-image", &[Property::Mask]),
    ("-webkit-text-fill-color", &[Property::TextFill]),
    ("-webkit-transform", &[Property::Transform]),
    // It takes no value but where the others come from. Outlook does not know
    // it.
    (
        "all",
        &[
            Property::FontSize,
            Property::LineHeight,
            Property::Color,
            Property::Background,
            Property::BackgroundImage,
            Property::Display,
            Property::Visibility,
            Property::Opacity,
            Property::OverflowX,
            Property::OverflowY,
            Property::Width,
            Property::MinWidth,
            Property::MaxWidth,
            Property::Height,
            Property::MinHeight,
            Property::MaxHeight,
            Property::TextIndent,
            Property::MarginTop,
            Property::MarginLeft,
            Property::Position,
            Property::Float,
            Property::Top,
            Property::Right,
            Property::Bottom,
            Property::Left,
            Property::Clip,
            Property::ClipPath,
            Property::Transform,
            Property::Translate,
            Property::Scale,
            Property::Zoom,
            Property::LetterSpacing,
            Property::TextFill,
            Property::Filter,
            Property::ContentVisibility,
            Property::Mask,
        ],
    ),
    (
        "background",
        &[Property::Background, Property::BackgroundImage],
    ),
    ("background-color", &[Property::Background]),
    ("background-image", &[Property::BackgroundImage]),
    ("block-size", &[Property::Height]),
    ("bottom", &[Property::Bottom]),
    ("clip", &[Property::Clip]),
    ("clip-path", &[Property::ClipPath]),
    ("color", &[Property::Color]),
    ("content-visibility", &[Property::ContentVisibility]),
    ("display", &[Property::Display]),
    ("filter", &[Property::Filter]),
    ("float", &[Property::Float]),
    ("font", &[Property::FontSize, Property::LineHeight]),
    ("font-size", &[Property::FontSize]),
    ("height", &[Property::Height]),
    ("inline-size", &[Property::Width]),
    (
        "inset",
        &[
            Property::Top,
            Property::Right,
            Property::Bottom,
            Property::Left,
        ],
    ),
    ("inset-block-end", &[Property::Bottom]),
    ("inset-block-start", &[Property::Top]),
    ("inset-inline-end", &[Property::Right]),
    ("inset-inline-start", &[Property::Left]),
    ("left", &[Property::Left]),
    ("letter-spacing", &[Property::LetterSpacing]),
    ("line-height", &[Property::LineHeight]),
    ("margin", &[Property::MarginTop, Property::MarginLeft]),
    ("margin-block", &[Property::MarginTop]),
    ("margin-block-start", &[Property::MarginTop]),
    ("margin-inline", &[Property::MarginLeft]),
    ("margin-inline-start", &[Property::MarginLeft]),
    ("margin-left", &[Property::MarginLeft]),
    ("margin-top", &[Property::MarginTop]),
    ("mask", &[Property::Mask]),
    ("mask-image", &[Property::Mask]),
    ("max-block-size", &[Property::MaxHeight]),
    ("max-height", &[Property::MaxHeight]),
    ("max-inline-size", &[Property::MaxWidth]),
    ("max-width", &[Property::MaxWidth]),
    ("min-block-size", &[Property::MinHeight]),
    ("min-height", &[Property::MinHeight]),
    ("min-inline-size", &[Property::MinWidth]),
    ("min-width", &[Property::MinWidth]),
    ("mso-hide", &[Property::OfOffice]),
    ("opacity", &[Property::Opacity]),
    ("overflow", &[Property::OverflowX, Property::OverflowY]),
    ("overflow-x", &[Property::OverflowX]),
    ("overflow-y", &[Property::OverflowY]),
    ("position", &[Property::Position]),
    ("right", &[Property::Right]),
    ("scale", &[Property::Scale]),
    ("text-indent", &[Property::TextIndent]),
    ("top", &[Property::Top]),
    ("transform", &[Property::Transform]),
    ("translate", &[Property::Translate]),
    ("visibility", &[Property::Visibility]),
    ("width", &[Property::Width]),
    ("zoom", &[Property::Zoom]),
];

/// The properties that start an animation. What it sets is in its
/// `@keyframes`.
const ANIMATIONS: &[&str] = &[
    "-webkit-animation",
    "-webkit-animation-name",
    "animation",
    "animation-name",
];

/// The property of this name, when it is one that is read here.
pub(crate) fn property(name: &str) -> Option<&'static str> {
    let names = NAMES.iter().map(|&(known, _)| known);
    names
        .chain(ANIMATIONS.iter().copied())
        .find(|known| known.eq_ignore_ascii_case(name))
}

/// The names in the value of a declaration that starts an animation. One of
/// them is that of its `@keyframes`.
pub(crate) fn animations<'d>(declaration: &'d Declaration<'_>) -> impl Iterator<Item = &'d str> {
    let is_one = ANIMATIONS.contains(&declaration.name);
    let tokens = declaration.value.iter().filter(move |_| is_one);
    tokens.filter_map(|token| match token {
        Token::Ident(name) | Token::Text(name) => Some(&**name),
        _ => None,
    })
}

/// What `declaration` says: the properties it sets and their values. Nothing
/// for a value a browser does not take.
pub(crate) fn says(declaration: &Declaration<'_>) -> Read {
    let Ok(place) = NAMES.binary_search_by_key(&declaration.name, |&(name, _)| name) else {
        return Read::new();
    };
    let properties = NAMES[place].1;
    let all = |value: Value| -> Read { properties.iter().map(|&it| (it, value)).collect() };
    let value = trimmed(&declaration.value);
    if let [Token::Ident(name)] = value {
        let value = match name.to_ascii_lowercase().as_str() {
            "inherit" => Some(Value::Inherited),
            "initial" => Some(Value::Initial),
            "unset" => Some(Value::Unset),
            "revert" | "revert-layer" => Some(Value::Unknown),
            _ => None,
        };
        if let Some(value) = value {
            return all(value);
        }
    }
    // What stands in its place is known to a browser alone, which takes the
    // declaration whatever it is.
    let is_open = value.iter().any(|token| {
        matches!(token, Token::Function(name)
            if ["attr", "env", "var"].iter().any(|it| name.eq_ignore_ascii_case(it)))
    });
    if is_open {
        return all(Value::Unknown);
    }
    if declaration.name == "all" {
        return Read::new();
    }
    read(declaration.name, properties, value).unwrap_or_default()
}

/// The words of a value that is nothing but words, in lower case.
fn words(value: &[Token<'_>]) -> Option<Vec<String>> {
    let mut words = Vec::new();
    for token in value {
        match token {
            Token::Space => {}
            Token::Ident(word) => words.push(word.to_ascii_lowercase()),
            _ => return None,
        }
    }
    (!words.is_empty()).then_some(words)
}

fn word(value: &[Token<'_>]) -> Option<String> {
    match value {
        [Token::Ident(word)] => Some(word.to_ascii_lowercase()),
        _ => None,
    }
}

/// The amount that is the whole of `value`.
fn whole(value: &[Token<'_>]) -> Option<Amount> {
    let (amount, taken) = amount(value)?;
    (taken == value.len()).then_some(amount)
}

/// The percentage `length` is, read from `value`. `None` when a unit is there.
fn share(length: Length, value: &[Token<'_>]) -> Option<f32> {
    let has_unit = value
        .iter()
        .any(|token| matches!(token, Token::Dimension(..)));
    (!has_unit).then_some(length.share)
}

/// A length, of which only zero needs no unit.
fn to_length(amount: Amount) -> Option<Value> {
    match amount {
        Amount::Length(length) => Some(Value::Is(Says::Length(length))),
        Amount::Number(0.0) => Some(Value::Is(Says::Length(Length::ZERO))),
        Amount::Number(_) => None,
        Amount::Unknown => Some(Value::Unknown),
    }
}

/// The length at the start of `tokens`, which was read as `amount`, where none
/// is less than nothing. A browser takes one that a function gives for zero.
fn to_size(amount: Amount, tokens: &[Token<'_>]) -> Option<Value> {
    let is_refused = |value: &Value| {
        matches!(value, Value::Is(Says::Length(length)) if length.is_negative())
            && !matches!(tokens, [Token::Function(_), ..])
    };
    to_length(amount).filter(|value| !is_refused(value))
}

/// The lengths of a value of one to `most` parts, `auto` as the initial one.
fn sides(value: &[Token<'_>], most: usize) -> Option<Vec<Value>> {
    let mut sides = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let taken = if rest[0].is_ident("auto") {
            sides.push(Value::Initial);
            1
        } else {
            let (amount, taken) = amount(rest)?;
            sides.push(to_length(amount)?);
            taken
        };
        rest = trimmed(&rest[taken..]);
    }
    (1..=most).contains(&sides.len()).then_some(sides)
}

/// The keywords of `font-size`, in pixels.
const SIZES: &[(&str, f32)] = &[
    ("xx-small", 9.0),
    ("x-small", 10.0),
    ("small", 13.0),
    ("medium", 16.0),
    ("large", 18.0),
    ("x-large", 24.0),
    ("xx-large", 32.0),
    ("xxx-large", 48.0),
];

/// The size of the text of `<font size>`, from 1 to 7.
pub(crate) fn font_element_size(text: &str) -> Option<f32> {
    let text = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let digits = text.trim_start_matches(['+', '-']);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let number: i32 = digits[..end].parse().ok()?;
    let size = match text.as_bytes().first()? {
        b'+' => number.saturating_add(3),
        b'-' => 3_i32.saturating_sub(number),
        _ => number,
    };
    let place = usize::try_from(size.clamp(1, 7)).ok()?;
    SIZES.get(place).map(|&(_, pixels)| pixels)
}

/// The size of a font at the start of `value`, and the tokens it takes.
fn font_size(value: &[Token<'_>]) -> Option<(Value, usize)> {
    if let Some(Token::Ident(name)) = value.first() {
        let is = |length| Some((Value::Is(Says::Length(length)), 1));
        if name.eq_ignore_ascii_case("smaller") {
            return is(Length::times_font(1.0 / 1.2));
        }
        if name.eq_ignore_ascii_case("larger") {
            return is(Length::times_font(1.2));
        }
        return SIZES
            .iter()
            .find(|(known, _)| name.eq_ignore_ascii_case(known))
            .and_then(|&(_, pixels)| is(Length::pixels(pixels)));
    }
    let (amount, taken) = amount(value)?;
    Some((to_size(amount, value)?, taken))
}

/// The height of a line at the start of `value`, and the tokens it takes.
fn line_height(value: &[Token<'_>]) -> Option<(Value, usize)> {
    if value.first()?.is_ident("normal") {
        return Some((Value::Initial, 1));
    }
    let (amount, taken) = amount(value)?;
    let height = match amount {
        Amount::Number(times) if times < 0.0 => return None,
        Amount::Number(times) => Value::Is(Says::Number(times)),
        other => to_size(other, value)?,
    };
    Some((height, taken))
}

/// What may come before the size in `font`, beside a weight.
const FONT_WORDS: &[&str] = &[
    "bold",
    "bolder",
    "condensed",
    "expanded",
    "extra-condensed",
    "extra-expanded",
    "italic",
    "lighter",
    "normal",
    "oblique",
    "semi-condensed",
    "semi-expanded",
    "small-caps",
    "ultra-condensed",
    "ultra-expanded",
];

/// The fonts of the system.
const FONTS_OF_THE_SYSTEM: &[&str] = &[
    "caption",
    "icon",
    "menu",
    "message-box",
    "small-caption",
    "status-bar",
];

fn font(value: &[Token<'_>]) -> Option<Read> {
    if let Some(name) = word(value) {
        return FONTS_OF_THE_SYSTEM.contains(&name.as_str()).then(|| {
            vec![
                (Property::FontSize, Value::Unknown),
                (Property::LineHeight, Value::Initial),
            ]
        });
    }
    let mut rest = value;
    let mut before = 0;
    let (size, taken) = loop {
        if let Some(size) = font_size(rest) {
            break size;
        }
        let is_before = match rest.first()? {
            Token::Ident(name) => FONT_WORDS.iter().any(|it| name.eq_ignore_ascii_case(it)),
            // A weight: never zero, which is a size.
            Token::Number(text) => {
                (1.0..=1000.0).contains(&text.parse::<f32>().unwrap_or_default())
            }
            _ => false,
        };
        before += 1;
        if !is_before || before > 4 {
            return None;
        }
        rest = trimmed(&rest[1..]);
    };
    rest = trimmed(&rest[taken..]);
    let mut line = Value::Initial;
    if rest.first() == Some(&Token::Delim('/')) {
        rest = trimmed(&rest[1..]);
        let (height, taken) = line_height(rest)?;
        line = height;
        rest = trimmed(&rest[taken..]);
    }
    let is_family = parted(rest).into_iter().all(|family| {
        let family = trimmed(family);
        matches!(family, [Token::Text(_)]) || words(family).is_some()
    });
    is_family.then(|| vec![(Property::FontSize, size), (Property::LineHeight, line)])
}

/// The functions that draw an image, whose arguments are not all read here.
const IMAGES: &[&str] = &[
    "-moz-element",
    "-moz-linear-gradient",
    "-moz-radial-gradient",
    "-o-linear-gradient",
    "-webkit-gradient",
    "-webkit-image-set",
    "-webkit-linear-gradient",
    "-webkit-radial-gradient",
    "-webkit-repeating-linear-gradient",
    "-webkit-repeating-radial-gradient",
    "conic-gradient",
    "cross-fade",
    "element",
    "image-set",
    "repeating-conic-gradient",
];

const GRADIENTS: &[&str] = &[
    "linear-gradient",
    "radial-gradient",
    "repeating-linear-gradient",
    "repeating-radial-gradient",
];

/// What a browser paints for an image.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Painting {
    Nothing,
    /// One colour everywhere: that of a gradient whose colours nobody tells
    /// apart.
    Plain(colors::Color),
    Image,
    /// Not worked out.
    Unknown,
}

impl Painting {
    /// What this one shows over `other`. A colour over an image is taken for an
    /// image: it may let some through.
    fn over(self, other: Self) -> Self {
        match (self, other) {
            (one, Self::Nothing) | (Self::Nothing, one) => one,
            (Self::Image, _) | (_, Self::Image) => Self::Image,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Plain(one), Self::Plain(other)) => Self::Plain(one.over(other)),
        }
    }

    fn value(self) -> Value {
        match self {
            Self::Nothing => Value::Is(Says::Flag(false)),
            Self::Plain(color) => Value::Is(Says::Color(colors::Read::Color(color))),
            Self::Image => Value::Is(Says::Flag(true)),
            Self::Unknown => Value::Unknown,
        }
    }
}

/// The gradient a browser draws of these arguments, `None` when it draws none.
fn gradient(arguments: &[Token<'_>]) -> Option<Painting> {
    let color_of = |stop: &[Token<'_>]| {
        let (color, taken) = colors::read(stop)?;
        let places = trimmed(&stop[taken..]);
        (places.is_empty() || sides(places, 2).is_some()).then_some(color)
    };
    let is_stop = |stop: &[Token<'_>]| color_of(stop).is_some();
    let parts: Vec<_> = parted(arguments).into_iter().map(trimmed).collect();
    let has_first = parts.first().is_some_and(|first| !is_stop(first));
    let stops = &parts[usize::from(has_first)..];
    // The first one may say where the gradient goes.
    let is_direction = !has_first
        || parts[0].iter().all(|token| match token {
            Token::Ident(_) | Token::Space | Token::Percentage(_) | Token::Number(_) => true,
            Token::Dimension(_, unit) => !unit.is_empty(),
            Token::Function(name) => is_math(name),
            _ => false,
        }) && !parts[0].is_empty();
    // A length alone, between two stops, is where they meet.
    let is_hint = |stop: &[Token<'_>]| whole(stop).and_then(to_length).is_some();
    let is_drawn = is_direction
        && stops.len() >= 2
        && is_stop(stops[0])
        && stops[1..].iter().all(|stop| is_stop(stop) || is_hint(stop));
    if !is_drawn {
        return None;
    }
    let mut colors = stops.iter().filter_map(|stop| color_of(stop));
    let first = match colors.next()? {
        colors::Read::Color(color) => color,
        _ => return Some(Painting::Image),
    };
    let is_same =
        |color: colors::Read| matches!(color, colors::Read::Color(it) if it.is_like(first));
    Some(if colors.all(is_same) {
        Painting::Plain(first)
    } else {
        Painting::Image
    })
}

/// The image at the start of `value`, and the tokens it takes.
fn image(value: &[Token<'_>]) -> Option<(Painting, usize)> {
    let end = past(value, 0);
    match value.first()? {
        Token::Url(_) => Some((Painting::Image, 1)),
        Token::Ident(name) if name.eq_ignore_ascii_case("none") => Some((Painting::Nothing, 1)),
        Token::Function(name) => {
            let is_closed = value[end - 1] == Token::Close(')');
            let arguments = trimmed(&value[1..end - usize::from(is_closed && end > 1)]);
            let is_in = |list: &[&str]| list.iter().any(|it| name.eq_ignore_ascii_case(it));
            let image = if is_in(&["src", "url"]) {
                matches!(arguments, [Token::Text(_)]).then_some(Painting::Image)
            } else if is_in(GRADIENTS) {
                gradient(arguments)
            } else {
                is_in(IMAGES).then_some(Painting::Unknown)
            };
            image.map(|image| (image, end))
        }
        _ => None,
    }
}

/// What a layer of a `background` says: its image, and the colour, which only
/// the last one may have.
#[derive(Default)]
struct Layer {
    image: Option<Painting>,
    color: Option<colors::Read>,
    /// What each word of its place is: across, down, the centre or a length.
    place: String,
    /// The words of a way to repeat and the like: how many.
    repeats: usize,
    attachments: usize,
    boxes: usize,
    has_size: bool,
}

fn layer(mut rest: &[Token<'_>]) -> Option<Layer> {
    let mut layer = Layer::default();
    // The words of a place follow each other, as those of a way to repeat.
    let mut before = "";
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let mut taken = 1;
        let mut kind = "";
        if let Some((image, length)) = image(rest) {
            taken = length;
            if layer.image.replace(image).is_some() {
                return None;
            }
        } else if let Some((color, length)) = colors::read(rest) {
            taken = length;
            if layer.color.replace(color).is_some() {
                return None;
            }
        } else if rest[0] == Token::Delim('/') {
            if before != "place" || layer.has_size {
                return None;
            }
            layer.has_size = true;
            taken = 1 + size_of_a_background(&rest[1..])?;
        } else if let Some((amount, length)) = amount(rest) {
            to_length(amount)?;
            kind = "place";
            layer.place.push('l');
            taken = length;
        } else if let Token::Ident(name) = &rest[0] {
            kind = match name.to_ascii_lowercase().as_str() {
                "left" | "right" | "top" | "bottom" | "center" => {
                    layer.place.push(match name.to_ascii_lowercase().as_str() {
                        "left" | "right" => 'a',
                        "center" => 'c',
                        _ => 'd',
                    });
                    "place"
                }
                "repeat-x" | "repeat-y" => "side",
                "repeat" | "no-repeat" | "round" | "space" => "repeat",
                "fixed" | "local" | "scroll" => "attachment",
                "border-box" | "content-box" | "padding-box" | "text" => "box",
                _ => return None,
            };
        } else {
            return None;
        }
        match kind {
            "place" => {
                if layer.place.len() > 1 && before != "place" {
                    return None;
                }
            }
            "side" => layer.repeats += 2,
            "repeat" => {
                if layer.repeats > 0 && before != "repeat" {
                    return None;
                }
                layer.repeats += 1;
            }
            "attachment" => layer.attachments += 1,
            "box" => layer.boxes += 1,
            _ => {}
        }
        before = kind;
        rest = trimmed(&rest[taken..]);
    }
    let is_place = match layer.place.len() {
        0 | 1 => true,
        2 => !["aa", "dd", "dl", "la"].contains(&layer.place.as_str()),
        _ => [
            "ald", "adl", "dla", "dal", "cdl", "cal", "alc", "dlc", "aldl", "dlal",
        ]
        .contains(&layer.place.as_str()),
    };
    let is_whole = is_place && layer.repeats <= 2 && layer.attachments <= 1 && layer.boxes <= 2;
    is_whole.then_some(layer)
}

/// How many tokens the size after the `/` of a `background` takes.
fn size_of_a_background(tokens: &[Token<'_>]) -> Option<usize> {
    let spaces = |at: usize| {
        tokens[at..]
            .iter()
            .take_while(|it| **it == Token::Space)
            .count()
    };
    let mut at = spaces(0);
    if let Some(token) = tokens.get(at)
        && (token.is_ident("contain") || token.is_ident("cover"))
    {
        return Some(at + 1);
    }
    let mut end = None;
    for _ in 0..2 {
        let taken = if tokens.get(at).is_some_and(|token| token.is_ident("auto")) {
            1
        } else if let Some((amount, taken)) = amount(tokens.get(at..)?) {
            to_size(amount, &tokens[at..])?;
            taken
        } else {
            break;
        };
        end = Some(at + taken);
        at += taken;
        at += spaces(at);
    }
    end
}

fn background(value: &[Token<'_>]) -> Option<Read> {
    let layers = parted(value);
    let last = layers.len() - 1;
    let mut images = Painting::Nothing;
    let mut color = colors::Read::Color(colors::Color::TRANSPARENT);
    for (at, tokens) in layers.into_iter().enumerate() {
        let layer = layer(trimmed(tokens))?;
        if layer.color.is_some() && at != last {
            return None;
        }
        color = layer.color.unwrap_or(color);
        let image = match layer.image {
            // A line below a text, and not what is behind it.
            Some(Painting::Plain(_)) if layer.has_size || layer.repeats > 0 => Painting::Image,
            image => image.unwrap_or(Painting::Nothing),
        };
        images = images.over(image);
    }
    Some(vec![
        (Property::Background, Value::Is(Says::Color(color))),
        (Property::BackgroundImage, images.value()),
    ])
}

/// The words of `display`, by what each says: where the element is, what is
/// in it, and those that stand alone.
fn layout(value: &[Token<'_>]) -> Option<Layout> {
    let words = words(value)?;
    if let [word] = words.as_slice() {
        let layout = match word.as_str() {
            "none" => Layout::None,
            "inline"
            | "contents"
            | "ruby"
            | "ruby-base"
            | "ruby-base-container"
            | "ruby-text"
            | "ruby-text-container"
            | "math" => Layout::Inline,
            "table" | "inline-table" | "table-caption" | "table-cell" | "table-column"
            | "table-column-group" | "table-footer-group" | "table-header-group" | "table-row"
            | "table-row-group" => Layout::Table,
            "-webkit-box"
            | "-webkit-flex"
            | "-webkit-inline-box"
            | "-webkit-inline-flex"
            | "block"
            | "flex"
            | "flow"
            | "flow-root"
            | "grid"
            | "inline-block"
            | "inline-flex"
            | "inline-grid"
            | "list-item" => Layout::Block,
            _ => return None,
        };
        return Some(layout);
    }
    let count = |wanted: &[&str]| {
        let found = words.iter().filter(|word| wanted.contains(&word.as_str()));
        found.count()
    };
    let outside = count(&["block", "inline"]);
    let inside = count(&["flex", "flow", "flow-root", "grid", "math", "ruby", "table"]);
    let list = count(&["list-item"]);
    let is_whole =
        outside <= 1 && inside <= 1 && list <= 1 && outside + inside + list == words.len();
    is_whole.then(|| {
        if count(&["table"]) == 1 {
            Layout::Table
        } else if count(&["inline"]) == 1 && inside == count(&["flow"]) {
            Layout::Inline
        } else {
            Layout::Block
        }
    })
}

/// Whether `value` is one or more functions of the list, with nothing beside.
fn is_functions(value: &[Token<'_>], list: &[&str]) -> bool {
    let mut rest = value;
    while let Some(first) = rest.first() {
        if !matches!(first, Token::Function(name) if list.iter().any(|it| name.eq_ignore_ascii_case(it)))
        {
            return false;
        }
        rest = trimmed(&rest[past(rest, 0)..]);
    }
    !value.is_empty()
}

/// What makes a text smaller than so many times its size may hide it.
const SMALL: f32 = 0.5;

/// What moves a text so many pixels may hide it.
const FAR: f32 = 500.0;

/// The same in times its own size, or that of its font.
const FAR_TIMES: f32 = 2.0;

/// Whether an `amount` a text is moved by may take it out of the page.
fn is_far(amount: Amount) -> bool {
    match amount {
        Amount::Number(_) => false,
        Amount::Length(length) => {
            let pixels = length.pixels + 16.0 * (length.font + length.root);
            length.is_open || pixels.abs() >= FAR || length.share.abs() >= FAR_TIMES
        }
        Amount::Unknown => true,
    }
}

/// Whether to make a text `amount` times as large may hide it.
fn is_shrinking(amount: Amount) -> bool {
    match amount {
        Amount::Number(times) => times.abs() < SMALL,
        Amount::Length(length) => length.is_open || length.share.abs() < SMALL,
        Amount::Unknown => true,
    }
}

/// Whether one of the functions of a `transform` or a `filter`, each of which a
/// browser takes, may hide a text.
fn may_hide(value: &[Token<'_>]) -> bool {
    let mut rest = value;
    while let Some(first) = rest.first() {
        let end = past(rest, 0);
        let Token::Function(name) = first else {
            return true;
        };
        let has = |test: fn(Amount) -> bool| {
            let is_closed = rest[end - 1] == Token::Close(')') && end > 1;
            let arguments = &rest[1..end - usize::from(is_closed)];
            parted(arguments)
                .into_iter()
                .any(|it| whole(trimmed(it)).is_none_or(test))
        };
        let hides = match name.to_ascii_lowercase().as_str() {
            "drop-shadow" | "grayscale" | "hue-rotate" | "perspective" | "rotate" | "rotatez"
            | "saturate" | "scalez" | "sepia" | "translatez" => false,
            "scale" | "scale3d" | "scalex" | "scaley" | "opacity" => has(is_shrinking),
            "translate" | "translate3d" | "translatex" | "translatey" => has(is_far),
            _ => true,
        };
        if hides {
            return true;
        }
        rest = trimmed(&rest[end..]);
    }
    false
}

const TRANSFORMS: &[&str] = &[
    "matrix",
    "matrix3d",
    "perspective",
    "rotate",
    "rotate3d",
    "rotatex",
    "rotatey",
    "rotatez",
    "scale",
    "scale3d",
    "scalex",
    "scaley",
    "scalez",
    "skew",
    "skewx",
    "skewy",
    "translate",
    "translate3d",
    "translatex",
    "translatey",
    "translatez",
];

const FILTERS: &[&str] = &[
    "blur",
    "brightness",
    "contrast",
    "drop-shadow",
    "grayscale",
    "hue-rotate",
    "invert",
    "opacity",
    "saturate",
    "sepia",
    "url",
];

const CLIP_PATHS: &[&str] = &[
    "circle", "ellipse", "inset", "path", "polygon", "rect", "shape", "url", "xywh",
];

/// What `value` says of the property `name`. `None` when a browser does not
/// take it.
fn read(name: &str, properties: &[Property], value: &[Token<'_>]) -> Option<Read> {
    let first = *properties.first()?;
    let one = |value: Value| Some(vec![(first, value)]);
    let is = |says: Says| one(Value::Is(says));
    let is_word = |wanted: &str| matches!(value, [token] if token.is_ident(wanted));
    match first {
        Property::FontSize if name == "font" => font(value),
        Property::FontSize => {
            let (size, taken) = font_size(value)?;
            (taken == value.len()).then(|| vec![(first, size)])
        }
        Property::LineHeight => {
            let (height, taken) = line_height(value)?;
            (taken == value.len()).then(|| vec![(first, height)])
        }
        Property::Color | Property::TextFill => {
            let (color, taken) = colors::read(value)?;
            (taken == value.len()).then(|| vec![(first, Value::Is(Says::Color(color)))])
        }
        Property::Background if name == "background" => background(value),
        Property::Background => {
            let (color, taken) = colors::read(value)?;
            (taken == value.len()).then(|| vec![(first, Value::Is(Says::Color(color)))])
        }
        Property::BackgroundImage => {
            let mut images = Painting::Nothing;
            for layer in parted(value) {
                let layer = trimmed(layer);
                let (image, taken) = image(layer)?;
                if taken != layer.len() {
                    return None;
                }
                images = images.over(image);
            }
            one(images.value())
        }
        Property::Mask if is_word("none") => is(Says::Flag(false)),
        Property::Mask => {
            // Of what stands in brackets a browser takes nothing.
            let has_image = |layer: &[Token<'_>]| {
                let places = std::iter::successors(Some(0), |&at| Some(past(layer, at)));
                let mut places = places.take_while(|&at| at < layer.len());
                places.any(|at| image(&layer[at..]).is_some())
            };
            parted(value)
                .into_iter()
                .any(has_image)
                .then(|| vec![(first, Value::Is(Says::Flag(true)))])
        }
        Property::Display => is(Says::Layout(layout(value)?)),
        Property::Visibility => match word(value)?.as_str() {
            "visible" => is(Says::Flag(true)),
            "collapse" | "hidden" => is(Says::Flag(false)),
            _ => None,
        },
        Property::Opacity => match whole(value)? {
            Amount::Number(number) => is(Says::Number(number.clamp(0.0, 1.0))),
            Amount::Length(length) => is(Says::Number(share(length, value)?.clamp(0.0, 1.0))),
            Amount::Unknown => one(Value::Unknown),
        },
        Property::OverflowX | Property::OverflowY => {
            let words = words(value)?;
            let cuts: Vec<bool> = words
                .iter()
                .map(|word| match word.as_str() {
                    "visible" => Some(false),
                    "auto" | "clip" | "hidden" | "overlay" | "scroll" => Some(true),
                    _ => None,
                })
                .collect::<Option<_>>()?;
            if cuts.len() > properties.len() {
                return None;
            }
            let of = |at: usize| Value::Is(Says::Flag(*cuts.get(at).unwrap_or(&cuts[0])));
            let all = properties.iter().enumerate();
            Some(all.map(|(at, &property)| (property, of(at))).collect())
        }
        Property::Width
        | Property::MinWidth
        | Property::MaxWidth
        | Property::Height
        | Property::MinHeight
        | Property::MaxHeight => {
            if let Some(word) = word(value) {
                // As large as what is in it, or as what is around.
                let is_known = matches!(
                    word.as_str(),
                    "-moz-available"
                        | "-moz-fit-content"
                        | "-moz-max-content"
                        | "-moz-min-content"
                        | "-webkit-fill-available"
                        | "auto"
                        | "fit-content"
                        | "max-content"
                        | "min-content"
                        | "none"
                        | "stretch"
                );
                let is_max = matches!(first, Property::MaxWidth | Property::MaxHeight);
                let is_refused = if is_max { "auto" } else { "none" };
                return (is_known && word != is_refused).then(|| vec![(first, Value::Initial)]);
            }
            if is_functions(value, &["fit-content"]) {
                return one(Value::Unknown);
            }
            one(to_size(whole(value)?, value)?)
        }
        Property::TextIndent => {
            let (amount, taken) = amount(value)?;
            let rest = trimmed(&value[taken..]);
            let is_whole = rest.is_empty()
                || words(rest)?
                    .iter()
                    .all(|word| matches!(word.as_str(), "each-line" | "hanging"));
            one(to_length(amount).filter(|_| is_whole)?)
        }
        Property::MarginTop | Property::MarginLeft => {
            let most = match name {
                "margin" => 4,
                "margin-block" | "margin-inline" => 2,
                _ => 1,
            };
            let sides = sides(value, most)?;
            if name != "margin" {
                return one(sides[0]);
            }
            // The top, the right, the bottom and the left.
            let left = sides.get(3).or(sides.get(1)).unwrap_or(&sides[0]);
            Some(vec![
                (Property::MarginTop, sides[0]),
                (Property::MarginLeft, *left),
            ])
        }
        Property::Top | Property::Right | Property::Bottom | Property::Left => {
            let sides = sides(value, properties.len())?;
            let of = |at: usize| match (at, sides.len()) {
                (3, 2 | 3) => sides[1],
                (at, count) if at < count => sides[at],
                _ => sides[0],
            };
            let all = properties.iter().enumerate();
            Some(all.map(|(at, &property)| (property, of(at))).collect())
        }
        Property::Position => is(Says::Position(match word(value)?.as_str() {
            "static" => Position::InPlace,
            "-webkit-sticky" | "relative" | "sticky" => Position::Moved,
            "absolute" | "fixed" => Position::Apart,
            _ => return None,
        })),
        Property::Float => match word(value)?.as_str() {
            "none" => is(Says::Flag(false)),
            "inline-end" | "inline-start" | "left" | "right" => is(Says::Flag(true)),
            _ => None,
        },
        Property::OfOffice => is(Says::Flag(is_word("all"))),
        Property::Clip if is_word("auto") => is(Says::Flag(false)),
        Property::Clip => {
            is_functions(value, &["rect"]).then(|| vec![(first, Value::Is(Says::Flag(true)))])
        }
        Property::ClipPath | Property::Transform | Property::Filter if is_word("none") => {
            is(Says::Flag(false))
        }
        Property::ClipPath => {
            is_functions(value, CLIP_PATHS).then(|| vec![(first, Value::Is(Says::Flag(true)))])
        }
        Property::Transform => is_functions(value, TRANSFORMS)
            .then(|| vec![(first, Value::Is(Says::Flag(may_hide(value))))]),
        Property::Filter => is_functions(value, FILTERS)
            .then(|| vec![(first, Value::Is(Says::Flag(may_hide(value))))]),
        Property::Translate | Property::Scale => {
            if is_word("none") {
                return is(Says::Flag(false));
            }
            let mut rest = value;
            let mut count = 0;
            let mut hides = false;
            while !rest.is_empty() {
                let (amount, taken) = amount(rest)?;
                hides |= if first == Property::Translate {
                    to_length(amount)?;
                    is_far(amount)
                } else {
                    is_shrinking(amount)
                };
                count += 1;
                rest = trimmed(&rest[taken..]);
            }
            (1..=3)
                .contains(&count)
                .then(|| vec![(first, Value::Is(Says::Flag(hides)))])
        }
        Property::Zoom => {
            if is_word("normal") || is_word("reset") {
                return is(Says::Flag(false));
            }
            match whole(value)? {
                Amount::Number(times) if times >= 0.0 => is(Says::Flag(times < SMALL)),
                Amount::Length(length) => is(Says::Flag(
                    share(length, value).filter(|it| *it >= 0.0)? < SMALL,
                )),
                Amount::Unknown => one(Value::Unknown),
                _ => None,
            }
        }
        Property::LetterSpacing if is_word("normal") => one(Value::Initial),
        Property::LetterSpacing => one(to_length(whole(value)?)?),
        Property::ContentVisibility => match word(value)?.as_str() {
            "auto" | "visible" => is(Says::Flag(false)),
            "hidden" => is(Says::Flag(true)),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::colors::Color;
    use crate::css::sheet::declarations;

    fn read(text: &str) -> Vec<(Property, Value)> {
        declarations(text).flat_map(|it| says(&it)).collect()
    }

    fn is_length(pixels: f32) -> Value {
        Value::Is(Says::Length(Length::pixels(pixels)))
    }

    const fn is_flag(flag: bool) -> Value {
        Value::Is(Says::Flag(flag))
    }

    #[test]
    fn the_names_are_in_order_and_each_is_read() {
        assert!(NAMES.is_sorted_by_key(|&(name, _)| name));
        for (name, properties) in NAMES {
            assert_eq!(property(name), Some(*name));
            assert_eq!(read(&format!("{name}:inherit")).len(), properties.len());
        }
    }

    /// What a browser does not take says nothing, so that what was said
    /// before stands. Firefox 146 refuses each of these.
    #[test]
    fn a_value_a_browser_refuses_says_nothing() {
        for text in [
            "display:foo",
            "display:none none",
            "display:block inline",
            "display:none block",
            "display:'none'",
            "visibility:foo",
            "visibility:visible x",
            "opacity:1 1",
            "opacity:x",
            "opacity:1px",
            "opacity:0px",
            "font-size:12",
            "font-size:-1px",
            "font-size:red",
            "font-size:16px x",
            "font-size:16zz",
            "font-size:0 0",
            "font-size:calc(1px + 1)",
            "font:16px",
            "font:12 a",
            "font:16px/ a",
            "font:16px/-1 a",
            "font:16px a,",
            "font:16px 'a' b",
            "font:x 16px a",
            "font:0 16px a",
            "font:bold italic small-caps condensed normal 16px a",
            "font:menu x",
            "line-height:-1",
            "line-height:1 1",
            "color:black foo",
            "color:zzz",
            "color:rgb(0 0,0)",
            "color:#ff",
            "background:white 5",
            "background:white black",
            "background:white,black",
            "background:url(a) url(b)",
            "background:none none",
            "background:left left",
            "background:1px 1px 1px",
            "background:1px left",
            "background:left red right",
            "background:/cover",
            "background:left/x",
            "background:left/1px/1px",
            "background:repeat-x repeat",
            "background:repeat red repeat",
            "background:fixed fixed",
            "background:border-box border-box border-box",
            "background:red,",
            "background:foo(1)",
            "background:linear-gradient(foo)",
            "background:linear-gradient(red)",
            "background:linear-gradient(red, 1px 1px, red)",
            "background:linear-gradient(,red,red)",
            "background-color:white x",
            "background-image:red",
            "background-image:none x",
            "background-image:url(a b)",
            "overflow:hidden hidden hidden",
            "overflow:x",
            "overflow-x:hidden hidden",
            "height:1",
            "height:-1px",
            "height:none",
            "max-height:auto",
            "width:1px 1px",
            "text-indent:x",
            "text-indent:1px x",
            "margin:1px 1px 1px 1px 1px",
            "margin:1",
            "margin-left:1px 1px",
            "left:x",
            "position:x",
            "float:x",
            "clip:rect(0,0,0,0) x",
            "clip:x",
            "clip-path:x",
            "transform:scale",
            "transform:x(1)",
            "translate:1",
            "translate:1px 1px 1px 1px",
            "scale:x",
            "zoom:-1",
            "zoom:1px",
            "letter-spacing:1",
            "filter:x",
            "mask:x",
            "content-visibility:x",
        ] {
            assert_eq!(read(text), [], "{text}");
        }
    }

    #[test]
    fn all_sets_each_property_a_browser_has() {
        let set: Vec<_> = read("all:unset").into_iter().map(|(it, _)| it).collect();
        for (name, properties) in NAMES {
            for property in *properties {
                let is_set = set.iter().filter(|it| *it == property).count();
                assert_eq!(is_set, usize::from(*name != "mso-hide"), "{name}");
            }
        }
        assert_eq!(read("all:none"), []);
        assert_eq!(read("all:0"), []);
    }

    #[test]
    fn a_size_is_found_wherever_it_is() {
        let size = |length| (Property::FontSize, Value::Is(Says::Length(length)));
        let root = Length {
            root: 2.0,
            ..Length::ZERO
        };
        for (text, wanted) in [
            ("font-size:0", Length::ZERO),
            ("font-size:0em", Length::ZERO),
            ("font-size:12pt", Length::pixels(16.0)),
            ("font-size:2rem", root),
            ("font-size:small", Length::pixels(13.0)),
            ("font-size:calc(1px - 1px)", Length::ZERO),
            ("font:0/0 a", Length::ZERO),
            ("font:italic 700 1px/2 a", Length::pixels(1.0)),
            ("font:bold\t1px / normal a b,'c'", Length::pixels(1.0)),
        ] {
            assert_eq!(read(text)[0], size(wanted), "{text}");
        }
        for text in ["font-size:var(--x)", "font:menu", "font-size:revert"] {
            assert_eq!(
                read(text)[0],
                (Property::FontSize, Value::Unknown),
                "{text}"
            );
        }
        assert_eq!(
            read("font:1px/0 a")[1],
            (Property::LineHeight, Value::Is(Says::Number(0.0)))
        );
        assert_eq!(
            read("font:1px a")[1],
            (Property::LineHeight, Value::Initial)
        );
    }

    #[test]
    fn a_background_says_its_color_and_its_image() {
        let white = colors::Read::Color(Color::WHITE);
        let clear = colors::Read::Color(Color::TRANSPARENT);
        for (text, color, image) in [
            ("white", white, Some(false)),
            ("url(a) white", white, Some(true)),
            ("none", clear, Some(false)),
            ("0 0", clear, Some(false)),
            (
                "white url('a') no-repeat fixed left 1px top/cover padding-box",
                white,
                Some(true),
            ),
            ("url(a) center/1px auto , white", white, Some(true)),
            ("right 1px bottom 2px / 10% repeat-x", clear, Some(false)),
            ("linear-gradient(white, black)", clear, Some(true)),
            ("linear-gradient(white,currentcolor)", clear, Some(true)),
            ("url(a), linear-gradient(red,red)", clear, Some(true)),
            (
                "linear-gradient(red,red) 0 100%/100% 2px no-repeat",
                clear,
                Some(true),
            ),
            (
                "linear-gradient(to right,rgba(0,0,0,.5) 0% 1%,20%,#fff 100%)",
                clear,
                Some(true),
            ),
            ("image-set('a' 1x) white", white, None),
        ] {
            let image = image.map_or(Value::Unknown, |image| Value::Is(Says::Flag(image)));
            assert_eq!(
                read(&format!("background:{text}")),
                [
                    (Property::Background, Value::Is(Says::Color(color))),
                    (Property::BackgroundImage, image),
                ],
                "{text}"
            );
        }
        for text in [
            "radial-gradient(circle at 1px,white,#fdfdfd 50%)",
            "none, linear-gradient(white, white)",
            "linear-gradient(white, white), linear-gradient(red, red)",
        ] {
            let plain = Value::Is(Says::Color(white));
            let read = read(&format!("background-image:{text}"));
            assert_eq!(read, [(Property::BackgroundImage, plain)], "{text}");
        }
    }

    #[test]
    fn each_property_says_what_it_does() {
        for (text, wanted) in [
            ("display:none", Value::Is(Says::Layout(Layout::None))),
            ("display:block flow", Value::Is(Says::Layout(Layout::Block))),
            (
                "display:inline flow",
                Value::Is(Says::Layout(Layout::Inline)),
            ),
            (
                "display:inline table",
                Value::Is(Says::Layout(Layout::Table)),
            ),
            ("visibility:collapse", is_flag(false)),
            ("opacity:50%", Value::Is(Says::Number(0.5))),
            ("opacity:-1", Value::Is(Says::Number(0.0))),
            ("line-height:0", Value::Is(Says::Number(0.0))),
            ("overflow-y:auto", is_flag(true)),
            ("max-height:none", Value::Initial),
            ("height:calc(0px)", is_length(0.0)),
            ("text-indent:-9px hanging", is_length(-9.0)),
            ("margin-inline:-9px 1px", is_length(-9.0)),
            ("inset-inline-start:-9px", is_length(-9.0)),
            ("position:fixed", Value::Is(Says::Position(Position::Apart))),
            ("mso-hide:all", is_flag(true)),
            ("mso-hide:none", is_flag(false)),
            ("clip:rect(0 0 0 0)", is_flag(true)),
            ("clip-path:inset(100%)", is_flag(true)),
            ("transform:rotate(1deg) scale(0)", is_flag(true)),
            ("transform:scaleX(.1)", is_flag(true)),
            ("transform:translate(-9999px, 0)", is_flag(true)),
            ("transform:translateX(-90vw)", is_flag(true)),
            ("transform:rotateX(90deg)", is_flag(true)),
            ("transform:matrix(0,0,0,0,0,0)", is_flag(true)),
            // What moves a text a little, or turns it, hides nothing.
            (
                "transform:translate(-50%,-50%) rotate(3deg)",
                is_flag(false),
            ),
            ("transform:scale(1.05)", is_flag(false)),
            ("translate:-9px 1px", is_flag(false)),
            ("translate:-900px 1px", is_flag(true)),
            ("scale:0", is_flag(true)),
            ("scale:1 .9", is_flag(false)),
            ("zoom:.01", is_flag(true)),
            ("zoom:.9", is_flag(false)),
            ("zoom:1", is_flag(false)),
            ("zoom:20%", is_flag(true)),
            ("filter:opacity(0)", is_flag(true)),
            ("filter:sepia(1) opacity(90%)", is_flag(false)),
            ("filter:brightness(0)", is_flag(true)),
            ("mask:url(a) no-repeat", is_flag(true)),
            ("mask-image:none", is_flag(false)),
            ("content-visibility:hidden", is_flag(true)),
        ] {
            let read = read(text);
            assert_eq!(read.len(), 1, "{text}");
            assert_eq!(read[0].1, wanted, "{text}");
        }
        let sides = |text: &str| read(text).into_iter().map(|(_, it)| it).collect::<Vec<_>>();
        let [one, two, three, four] = [1.0, 2.0, 3.0, 4.0].map(is_length);
        // The top and the left.
        assert_eq!(sides("margin:1px"), [one, one]);
        assert_eq!(sides("margin:1px 2px 3px"), [one, two]);
        assert_eq!(sides("margin:1px 2px 3px 4px"), [one, four]);
        assert_eq!(sides("inset:1px 2px"), [one, two, one, two]);
        assert_eq!(sides("inset:1px 2px 3px"), [one, two, three, two]);
        assert_eq!(
            sides("overflow:hidden visible"),
            [is_flag(true), is_flag(false)]
        );
        assert_eq!(sides("overflow:hidden"), [is_flag(true), is_flag(true)]);
    }

    #[test]
    fn the_size_of_an_old_element_is_one_of_seven() {
        for (text, wanted) in [
            ("1", Some(10.0)),
            ("3", Some(16.0)),
            ("+1", Some(18.0)),
            ("-9", Some(10.0)),
            ("99", Some(48.0)),
            ("x", None),
        ] {
            assert_eq!(font_element_size(text), wanted, "{text}");
        }
    }
}
