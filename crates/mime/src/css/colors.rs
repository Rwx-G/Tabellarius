//! Colours, as a style and as an old attribute of HTML give them.

use super::length::number;
use super::tokens::{Token, past};

/// A colour of the sRGB space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Color {
    /// Red, from 0 to 255.
    pub red: u8,
    /// Green, from 0 to 255.
    pub green: u8,
    /// Blue, from 0 to 255.
    pub blue: u8,
    /// From 0, which shows nothing, to 1.
    pub alpha: f32,
}

impl Color {
    pub(crate) const BLACK: Self = Self::of(0);
    pub(crate) const WHITE: Self = Self::of(0x00ff_ffff);
    /// The colour browsers give a link.
    pub(crate) const LINK: Self = Self::of(0x0000_00ee);
    pub(crate) const TRANSPARENT: Self = Self {
        alpha: 0.0,
        ..Self::BLACK
    };

    /// The colour `rgb`, as `#rrggbb` has it.
    #[expect(clippy::cast_possible_truncation, reason = "one byte is taken")]
    const fn of(rgb: u32) -> Self {
        Self {
            red: (rgb >> 16) as u8,
            green: (rgb >> 8) as u8,
            blue: rgb as u8,
            alpha: 1.0,
        }
    }

    /// This colour in front of `behind`.
    pub(crate) fn over(self, behind: Self) -> Self {
        if behind.alpha == 0.0 {
            return self;
        }
        let mix = |front: u8, back: u8| {
            byte(f32::from(front) * self.alpha + f32::from(back) * (1.0 - self.alpha))
        };
        Self {
            red: mix(self.red, behind.red),
            green: mix(self.green, behind.green),
            blue: mix(self.blue, behind.blue),
            alpha: self.alpha + behind.alpha * (1.0 - self.alpha),
        }
    }

    /// Whether nobody tells the two apart.
    pub(crate) fn is_like(self, other: Self) -> bool {
        let is_near = |one: u8, other: u8| one.abs_diff(other) <= 8;
        is_near(self.red, other.red)
            && is_near(self.green, other.green)
            && is_near(self.blue, other.blue)
            && (self.alpha - other.alpha).abs() <= 0.05
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is brought within a byte first"
)]
fn byte(value: f32) -> u8 {
    value.round().clamp(0.0, 255.0) as u8
}

/// The names of CSS Color Level 4, section 6.1.
const NAMES: &[(&str, u32)] = &[
    ("aliceblue", 0xf0f8ff),
    ("antiquewhite", 0xfaebd7),
    ("aqua", 0x00ffff),
    ("aquamarine", 0x7fffd4),
    ("azure", 0xf0ffff),
    ("beige", 0xf5f5dc),
    ("bisque", 0xffe4c4),
    ("black", 0x000000),
    ("blanchedalmond", 0xffebcd),
    ("blue", 0x0000ff),
    ("blueviolet", 0x8a2be2),
    ("brown", 0xa52a2a),
    ("burlywood", 0xdeb887),
    ("cadetblue", 0x5f9ea0),
    ("chartreuse", 0x7fff00),
    ("chocolate", 0xd2691e),
    ("coral", 0xff7f50),
    ("cornflowerblue", 0x6495ed),
    ("cornsilk", 0xfff8dc),
    ("crimson", 0xdc143c),
    ("cyan", 0x00ffff),
    ("darkblue", 0x00008b),
    ("darkcyan", 0x008b8b),
    ("darkgoldenrod", 0xb8860b),
    ("darkgray", 0xa9a9a9),
    ("darkgreen", 0x006400),
    ("darkgrey", 0xa9a9a9),
    ("darkkhaki", 0xbdb76b),
    ("darkmagenta", 0x8b008b),
    ("darkolivegreen", 0x556b2f),
    ("darkorange", 0xff8c00),
    ("darkorchid", 0x9932cc),
    ("darkred", 0x8b0000),
    ("darksalmon", 0xe9967a),
    ("darkseagreen", 0x8fbc8f),
    ("darkslateblue", 0x483d8b),
    ("darkslategray", 0x2f4f4f),
    ("darkslategrey", 0x2f4f4f),
    ("darkturquoise", 0x00ced1),
    ("darkviolet", 0x9400d3),
    ("deeppink", 0xff1493),
    ("deepskyblue", 0x00bfff),
    ("dimgray", 0x696969),
    ("dimgrey", 0x696969),
    ("dodgerblue", 0x1e90ff),
    ("firebrick", 0xb22222),
    ("floralwhite", 0xfffaf0),
    ("forestgreen", 0x228b22),
    ("fuchsia", 0xff00ff),
    ("gainsboro", 0xdcdcdc),
    ("ghostwhite", 0xf8f8ff),
    ("gold", 0xffd700),
    ("goldenrod", 0xdaa520),
    ("gray", 0x808080),
    ("green", 0x008000),
    ("greenyellow", 0xadff2f),
    ("grey", 0x808080),
    ("honeydew", 0xf0fff0),
    ("hotpink", 0xff69b4),
    ("indianred", 0xcd5c5c),
    ("indigo", 0x4b0082),
    ("ivory", 0xfffff0),
    ("khaki", 0xf0e68c),
    ("lavender", 0xe6e6fa),
    ("lavenderblush", 0xfff0f5),
    ("lawngreen", 0x7cfc00),
    ("lemonchiffon", 0xfffacd),
    ("lightblue", 0xadd8e6),
    ("lightcoral", 0xf08080),
    ("lightcyan", 0xe0ffff),
    ("lightgoldenrodyellow", 0xfafad2),
    ("lightgray", 0xd3d3d3),
    ("lightgreen", 0x90ee90),
    ("lightgrey", 0xd3d3d3),
    ("lightpink", 0xffb6c1),
    ("lightsalmon", 0xffa07a),
    ("lightseagreen", 0x20b2aa),
    ("lightskyblue", 0x87cefa),
    ("lightslategray", 0x778899),
    ("lightslategrey", 0x778899),
    ("lightsteelblue", 0xb0c4de),
    ("lightyellow", 0xffffe0),
    ("lime", 0x00ff00),
    ("limegreen", 0x32cd32),
    ("linen", 0xfaf0e6),
    ("magenta", 0xff00ff),
    ("maroon", 0x800000),
    ("mediumaquamarine", 0x66cdaa),
    ("mediumblue", 0x0000cd),
    ("mediumorchid", 0xba55d3),
    ("mediumpurple", 0x9370db),
    ("mediumseagreen", 0x3cb371),
    ("mediumslateblue", 0x7b68ee),
    ("mediumspringgreen", 0x00fa9a),
    ("mediumturquoise", 0x48d1cc),
    ("mediumvioletred", 0xc71585),
    ("midnightblue", 0x191970),
    ("mintcream", 0xf5fffa),
    ("mistyrose", 0xffe4e1),
    ("moccasin", 0xffe4b5),
    ("navajowhite", 0xffdead),
    ("navy", 0x000080),
    ("oldlace", 0xfdf5e6),
    ("olive", 0x808000),
    ("olivedrab", 0x6b8e23),
    ("orange", 0xffa500),
    ("orangered", 0xff4500),
    ("orchid", 0xda70d6),
    ("palegoldenrod", 0xeee8aa),
    ("palegreen", 0x98fb98),
    ("paleturquoise", 0xafeeee),
    ("palevioletred", 0xdb7093),
    ("papayawhip", 0xffefd5),
    ("peachpuff", 0xffdab9),
    ("peru", 0xcd853f),
    ("pink", 0xffc0cb),
    ("plum", 0xdda0dd),
    ("powderblue", 0xb0e0e6),
    ("purple", 0x800080),
    ("rebeccapurple", 0x663399),
    ("red", 0xff0000),
    ("rosybrown", 0xbc8f8f),
    ("royalblue", 0x4169e1),
    ("saddlebrown", 0x8b4513),
    ("salmon", 0xfa8072),
    ("sandybrown", 0xf4a460),
    ("seagreen", 0x2e8b57),
    ("seashell", 0xfff5ee),
    ("sienna", 0xa0522d),
    ("silver", 0xc0c0c0),
    ("skyblue", 0x87ceeb),
    ("slateblue", 0x6a5acd),
    ("slategray", 0x708090),
    ("slategrey", 0x708090),
    ("snow", 0xfffafa),
    ("springgreen", 0x00ff7f),
    ("steelblue", 0x4682b4),
    ("tan", 0xd2b48c),
    ("teal", 0x008080),
    ("thistle", 0xd8bfd8),
    ("tomato", 0xff6347),
    ("turquoise", 0x40e0d0),
    ("violet", 0xee82ee),
    ("wheat", 0xf5deb3),
    ("white", 0xffffff),
    ("whitesmoke", 0xf5f5f5),
    ("yellow", 0xffff00),
    ("yellowgreen", 0x9acd32),
];

fn named(name: &str) -> Option<Color> {
    if name.eq_ignore_ascii_case("transparent") {
        return Some(Color::TRANSPARENT);
    }
    NAMES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|&(_, rgb)| Color::of(rgb))
}

/// The colour whose digits these are, after the `#`.
fn hexadecimal(digits: &str) -> Option<Color> {
    let digits: Vec<u32> = digits
        .chars()
        .map(|digit| digit.to_digit(16))
        .collect::<Option<_>>()?;
    let pairs: Vec<u32> = match digits.len() {
        3 | 4 => digits.iter().map(|digit| digit * 17).collect(),
        6 | 8 => digits
            .chunks(2)
            .map(|pair| pair[0] * 16 + pair[1])
            .collect(),
        _ => return None,
    };
    let mut color = Color::of(pairs[0] << 16 | pairs[1] << 8 | pairs[2]);
    if let Some(&alpha) = pairs.get(3) {
        color.alpha = f32::from(u8::try_from(alpha).ok()?) / 255.0;
    }
    Some(color)
}

/// A part of a colour: its number, and what a hundredth of it is when it is a
/// percentage. `None` for the keyword `none`, which counts for zero.
type Part = Option<(f32, bool)>;

fn part(token: &Token<'_>) -> Option<Part> {
    match token {
        Token::Number(text) => Some(Some((number(text), false))),
        Token::Percentage(text) => Some(Some((number(text), true))),
        Token::Ident(name) if name.eq_ignore_ascii_case("none") => Some(None),
        _ => None,
    }
}

/// A hue, in degrees.
fn hue(token: &Token<'_>) -> Option<Part> {
    let Token::Dimension(text, unit) = token else {
        return part(token).filter(|part| part.is_none_or(|(_, is_share)| !is_share));
    };
    let turn = match unit.to_ascii_lowercase().as_str() {
        "deg" => 360.0,
        "grad" => 400.0,
        "rad" => std::f32::consts::TAU,
        "turn" => 1.0,
        _ => return None,
    };
    Some(Some((number(text) / turn * 360.0, false)))
}

/// The three parts of a colour and its alpha, in one of the two ways to write
/// them: with commas, or with spaces and a slash. `None` for any other.
fn parts(arguments: &[Token<'_>], is_hsl: bool) -> Option<([Part; 3], Part)> {
    let tokens: Vec<&Token<'_>> = arguments
        .iter()
        .filter(|token| **token != Token::Space)
        .collect();
    let has_commas = tokens.contains(&&Token::Comma);
    let first = if is_hsl { hue } else { part };
    let (read, alpha) = if has_commas {
        let (last, places) = match tokens.as_slice() {
            [one, Token::Comma, two, Token::Comma, three] => (None, [*one, *two, *three]),
            [
                one,
                Token::Comma,
                two,
                Token::Comma,
                three,
                Token::Comma,
                alpha,
            ] => (Some(*alpha), [*one, *two, *three]),
            _ => return None,
        };
        (places, last)
    } else {
        match tokens.as_slice() {
            [one, two, three] => ([*one, *two, *three], None),
            [one, two, three, Token::Delim('/'), alpha] => ([*one, *two, *three], Some(*alpha)),
            _ => return None,
        }
    };
    let alpha = alpha.map_or(Some(Some((1.0, false))), part)?;
    let read = [first(read[0])?, part(read[1])?, part(read[2])?];
    if has_commas {
        // All of one kind, and no keyword.
        let kinds: Vec<bool> = read
            .iter()
            .chain([&alpha])
            .map(|part| part.map(|(_, is_share)| is_share))
            .collect::<Option<_>>()?;
        let is_whole = if is_hsl {
            kinds[1] && kinds[2]
        } else {
            kinds[0] == kinds[1] && kinds[1] == kinds[2]
        };
        if !is_whole {
            return None;
        }
    }
    Some((read, alpha))
}

/// The colour a function gives for these arguments. `None` when a browser
/// does not take them.
fn function(name: &str, arguments: &[Token<'_>]) -> Option<Read> {
    let is_open = arguments.iter().any(|token| match token {
        Token::Function(_) => true,
        // A colour made of another one.
        Token::Ident(name) => name.eq_ignore_ascii_case("from"),
        _ => false,
    });
    if is_open
        || OTHER_FUNCTIONS
            .iter()
            .any(|it| name.eq_ignore_ascii_case(it))
    {
        return Some(Read::Unknown);
    }
    let is_hsl = name.eq_ignore_ascii_case("hsl") || name.eq_ignore_ascii_case("hsla");
    let ([first, second, third], alpha) = parts(arguments, is_hsl)?;
    let share_of = |part: Part, whole: f32| match part {
        Some((number, true)) => number / 100.0 * whole,
        Some((number, false)) => number,
        None => 0.0,
    };
    let alpha = share_of(alpha, 1.0).clamp(0.0, 1.0);
    if !is_hsl {
        return Some(Read::Color(Color {
            red: byte(share_of(first, 255.0)),
            green: byte(share_of(second, 255.0)),
            blue: byte(share_of(third, 255.0)),
            alpha,
        }));
    }
    // CSS Color Level 4, section 7.1.
    let hue = share_of(first, 0.0).rem_euclid(360.0);
    let saturation = (share_of(second, 100.0) / 100.0).clamp(0.0, 1.0);
    let lightness = (share_of(third, 100.0) / 100.0).clamp(0.0, 1.0);
    let part = |offset: f32| {
        let k = (offset + hue / 30.0) % 12.0;
        let reach = saturation * lightness.min(1.0 - lightness);
        byte(255.0 * (lightness - reach * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)))
    };
    Some(Read::Color(Color {
        red: part(0.0),
        green: part(8.0),
        blue: part(4.0),
        alpha,
    }))
}

/// What a value says of a colour.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Read {
    Color(Color),
    /// That of the text of the element.
    Current,
    /// One a browser knows, and that is not worked out here.
    Unknown,
}

/// The names of the functions that give a colour.
const FUNCTIONS: &[&str] = &["rgb", "rgba", "hsl", "hsla"];

/// Those that are not worked out here.
const OTHER_FUNCTIONS: &[&str] = &[
    "color",
    "color-mix",
    "hwb",
    "lab",
    "lch",
    "light-dark",
    "oklab",
    "oklch",
];

/// Those of the letters of the system of the reader, which are black on a screen in
/// light colours, or nearly: a mail program writes `windowtext` for its own.
const LETTERS_OF_THE_SYSTEM: &[&str] = &[
    "buttontext",
    "canvastext",
    "captiontext",
    "fieldtext",
    "infotext",
    "marktext",
    "menutext",
    "windowtext",
];

/// Those behind these letters, which are white there.
const GROUNDS_OF_THE_SYSTEM: &[&str] = &["canvas", "field", "window"];

/// The other colours of the system, those of old included.
const OF_THE_SYSTEM: &[&str] = &[
    "accentcolor",
    "accentcolortext",
    "activeborder",
    "activecaption",
    "activetext",
    "appworkspace",
    "background",
    "buttonborder",
    "buttonface",
    "buttonhighlight",
    "buttonshadow",
    "graytext",
    "highlight",
    "highlighttext",
    "inactiveborder",
    "inactivecaption",
    "inactivecaptiontext",
    "infobackground",
    "linktext",
    "mark",
    "menu",
    "scrollbar",
    "selecteditem",
    "selecteditemtext",
    "threeddarkshadow",
    "threedface",
    "threedhighlight",
    "threedlightshadow",
    "threedshadow",
    "visitedtext",
    "windowframe",
];

/// The colour at the start of `tokens` and how many tokens it takes. `None`
/// when none starts there, or one a browser does not take.
pub(crate) fn read(tokens: &[Token<'_>]) -> Option<(Read, usize)> {
    match tokens.first()? {
        Token::Ident(name) if name.eq_ignore_ascii_case("currentcolor") => Some((Read::Current, 1)),
        Token::Ident(name) => {
            let of_the_system = || {
                let is_in = |names: &[&str]| names.iter().any(|it| name.eq_ignore_ascii_case(it));
                if is_in(LETTERS_OF_THE_SYSTEM) {
                    Some(Read::Color(Color::BLACK))
                } else if is_in(GROUNDS_OF_THE_SYSTEM) {
                    Some(Read::Color(Color::of(0xff_ffff)))
                } else {
                    is_in(OF_THE_SYSTEM).then_some(Read::Unknown)
                }
            };
            let read = named(name).map(Read::Color).or_else(of_the_system)?;
            Some((read, 1))
        }
        Token::Hash(digits, _) => Some((Read::Color(hexadecimal(digits)?), 1)),
        Token::Function(name)
            if FUNCTIONS
                .iter()
                .chain(OTHER_FUNCTIONS)
                .any(|it| name.eq_ignore_ascii_case(it)) =>
        {
            let end = past(tokens, 0);
            let is_closed = end > 1 && tokens[end - 1] == Token::Close(')');
            let arguments = &tokens[1..end - usize::from(is_closed)];
            Some((function(name, arguments)?, end))
        }
        _ => None,
    }
}

/// The colour of an attribute such as `bgcolor`, by the rules for legacy
/// colour values of the HTML standard: nearly any text gives one.
pub(crate) fn legacy(text: &str) -> Option<Color> {
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    if text.is_empty() || text.eq_ignore_ascii_case("transparent") {
        return None;
    }
    if let Some(color) = named(text) {
        return Some(color);
    }
    if text.len() == 4
        && let Some(color) = text.strip_prefix('#').and_then(hexadecimal)
    {
        return Some(color);
    }
    let text = text.strip_prefix('#').unwrap_or(text);
    let mut digits: Vec<u32> = text
        .chars()
        .take(128)
        .flat_map(|character| {
            // A character out of the first plane counts for two.
            let count = character.len_utf16();
            std::iter::repeat_n(character.to_digit(16).unwrap_or(0), count)
        })
        .take(128)
        .collect();
    while digits.is_empty() || !digits.len().is_multiple_of(3) {
        digits.push(0);
    }
    let length = digits.len() / 3;
    let mut parts: Vec<&[u32]> = digits.chunks(length).collect();
    for part in &mut parts {
        *part = &part[part.len().saturating_sub(8)..];
    }
    while parts.iter().all(|part| part.len() > 2 && part[0] == 0) {
        for part in &mut parts {
            *part = &part[1..];
        }
    }
    let value = |part: &[u32]| part.iter().take(2).fold(0, |sum, digit| sum * 16 + digit);
    Some(Color::of(
        value(parts[0]) << 16 | value(parts[1]) << 8 | value(parts[2]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::tokens::Tokens;

    fn color(text: &str) -> Option<Read> {
        let tokens: Vec<_> = Tokens::new(text).collect();
        read(&tokens).and_then(|(read, taken)| (taken == tokens.len()).then_some(read))
    }

    #[test]
    fn a_color_is_read_however_it_is_written() {
        let red = Some(Read::Color(Color::of(0xff0000)));
        for text in [
            "red",
            "RED",
            "#f00",
            "#ff0000",
            "#ff0000ff",
            "rgb(255,0,0)",
            "rgb(100% 0% 0%)",
            "RGBA(300, -1, 0, 1)",
            "rgb(255 0 0 / 100%)",
            "hsl(0, 100%, 50%)",
            "hsla(360deg 100% 50% / 1)",
            "hsl(1turn 100% 50%)",
            "hsl(400grad 100 50)",
            "hsl(none 100% 50%)",
            "rgb(255 none 0%/1)",
            "rgb(255,0,0",
        ] {
            assert_eq!(color(text), red, "{text}");
        }
        let half = Color {
            alpha: 0.5,
            ..Color::of(0x008000)
        };
        assert_eq!(color("hsl(120 100% 25.1% / 50%)"), Some(Read::Color(half)));
        assert_eq!(color("transparent"), Some(Read::Color(Color::TRANSPARENT)));
        for text in [
            "rgb(calc(1) 0 0)",
            "rgb(from red r g b)",
            "lab(100% 0 0)",
            "color-mix(in srgb, red, blue)",
            "ButtonFace",
        ] {
            assert_eq!(color(text), Some(Read::Unknown), "{text}");
        }
        assert_eq!(color("WindowText"), Some(Read::Color(Color::BLACK)));
        assert_eq!(color("Canvas"), color("white"));
    }

    #[test]
    fn a_color_a_browser_does_not_take_is_none() {
        for text in [
            "#ff",
            "#ggg",
            "bold",
            "zzz",
            "red red",
            "rgb()",
            "rgb(0 0,0)",
            "rgb(0,0)",
            "rgb(0,0,0,0,0)",
            "rgb(0,0%,0)",
            "rgb(none,0,0)",
            "rgb(0 0 0 1)",
            "rgb(0 0 0 / 1 1)",
            "rgb(0deg 0 0)",
            "hsl(0,0,0)",
            "hsl(1px 0% 0%)",
            "hsl(10% 0% 0%)",
        ] {
            assert_eq!(color(text), None, "{text}");
        }
    }

    #[test]
    fn an_old_attribute_gives_the_color_a_browser_shows() {
        for (text, wanted) in [
            ("#FFFFFF", Some(0xffffff)),
            ("ffffff", Some(0xffffff)),
            ("#fff", Some(0xffffff)),
            ("white", Some(0xffffff)),
            // The example everybody gives of these rules.
            ("chucknorris", Some(0xc00000)),
            ("#12", Some(0x010200)),
            ("", None),
            ("transparent", None),
        ] {
            assert_eq!(legacy(text), wanted.map(Color::of), "{text}");
        }
    }

    #[test]
    fn a_color_is_mixed_with_the_one_behind_it() {
        let shade = Color {
            alpha: 0.5,
            ..Color::BLACK
        };
        assert_eq!(shade.over(Color::WHITE), Color::of(0x808080));
        assert_eq!(Color::TRANSPARENT.over(Color::LINK), Color::LINK);
    }
}
