//! The types a setting can have, their text forms and their bounds.

use std::fmt;
use std::time::Duration;

use tabellarius_types::limits::SETTING_TEXT_MAX_BYTES;
use tabellarius_types::text::is_one_line;

/// The type of a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `true` or `false`.
    Boolean,
    /// A signed 64-bit integer, in decimal.
    Integer,
    /// A whole number of milliseconds: digits, then a unit.
    Duration,
    /// One line of text.
    Text,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 4] = [Kind::Boolean, Kind::Integer, Kind::Duration, Kind::Text];

    /// The code stored beside a value, never changed or reused.
    pub const fn code(self) -> u8 {
        match self {
            Kind::Boolean => 1,
            Kind::Integer => 2,
            Kind::Duration => 3,
            Kind::Text => 4,
        }
    }

    /// The kind stored as `code`.
    pub fn from_code(code: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.code() == code)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Kind::Boolean => "boolean",
            Kind::Integer => "integer",
            Kind::Duration => "duration",
            Kind::Text => "text",
        })
    }
}

/// The units of a duration and their milliseconds, the longest first.
const UNITS: [(&str, u64); 5] = [
    ("d", 86_400_000),
    ("h", 3_600_000),
    ("m", 60_000),
    ("s", 1000),
    ("ms", 1),
];

/// A value of one of the [`Kind`]s. Its `Display` is its text form, the one
/// stored and shown, which [`Value::parse`] reads back.
///
/// ```
/// use std::time::Duration;
/// use tabellarius_config::{Kind, Value};
///
/// let value = Value::parse(Kind::Duration, "90s").expect("a duration");
/// assert_eq!(value, Value::Duration(Duration::from_secs(90)));
/// assert_eq!(Value::Duration(Duration::from_secs(120)).to_string(), "2m");
/// assert!(Value::parse(Kind::Duration, "soon").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Of [`Kind::Boolean`].
    Boolean(bool),
    /// Of [`Kind::Integer`].
    Integer(i64),
    /// Of [`Kind::Duration`]; what is below the millisecond is not kept.
    Duration(Duration),
    /// Of [`Kind::Text`].
    Text(String),
}

impl Value {
    /// The value of `kind` that `text` writes.
    pub fn parse(kind: Kind, text: &str) -> Result<Value, Refusal> {
        let value = match kind {
            Kind::Boolean => text.parse().ok().map(Value::Boolean),
            Kind::Integer => text.parse().ok().map(Value::Integer),
            Kind::Duration => parse_duration(text).map(Value::Duration),
            // It reaches the terminal of whoever lists the settings.
            Kind::Text => is_one_line(text).then(|| Value::Text(text.to_owned())),
        };
        value.ok_or_else(|| Refusal::NotOfKind {
            text: Some(shown(text)),
            kind,
        })
    }

    /// The kind of the value.
    pub const fn kind(&self) -> Kind {
        match self {
            Value::Boolean(_) => Kind::Boolean,
            Value::Integer(_) => Kind::Integer,
            Value::Duration(_) => Kind::Duration,
            Value::Text(_) => Kind::Text,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Boolean(value) => value.fmt(formatter),
            Value::Integer(value) => value.fmt(formatter),
            Value::Duration(value) => {
                let milliseconds = value.as_millis();
                if milliseconds == 0 {
                    return formatter.write_str("0s");
                }
                // The last unit divides everything.
                let (unit, length) = UNITS
                    .into_iter()
                    .find(|(_, length)| milliseconds.is_multiple_of(u128::from(*length)))
                    .unwrap_or(("ms", 1));
                write!(formatter, "{}{unit}", milliseconds / u128::from(length))
            }
            Value::Text(value) => formatter.write_str(value),
        }
    }
}

fn parse_duration(text: &str) -> Option<Duration> {
    let digits = text.trim_end_matches(|character: char| character.is_ascii_lowercase());
    let unit = &text[digits.len()..];
    let (_, length) = UNITS.into_iter().find(|(name, _)| *name == unit)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let count: u64 = digits.parse().ok()?;
    count.checked_mul(length).map(Duration::from_millis)
}

/// The most characters of a refused value a message repeats.
const SHOWN_CHARACTERS: usize = 64;

/// `text` as a message repeats it: cut, and escaped to one line.
fn shown(text: &str) -> String {
    let mut shown: String = text
        .chars()
        .take(SHOWN_CHARACTERS)
        .flat_map(char::escape_debug)
        .collect();
    if text.chars().nth(SHOWN_CHARACTERS).is_some() {
        shown.push_str("...");
    }
    shown
}

/// Why a value is refused for a setting.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The text does not write a value of the setting's type.
    #[error("{} is not {}", named(text), expected(*kind))]
    NotOfKind {
        /// The text, cut when it is long; none when it is about a person.
        text: Option<String>,
        /// The type of the setting.
        kind: Kind,
    },
    /// The value is out of the setting's bounds.
    #[error("{} is out of bounds: {bounds}", named(text))]
    OutOfBounds {
        /// The value, cut when it is long; none when it is about a person.
        text: Option<String>,
        /// What the bounds allow.
        bounds: String,
    },
    /// The stored value has another type than this build gives the
    /// setting.
    #[error("the stored value is of type {}, not {kind}", stored.map_or("unknown".to_owned(), |kind| kind.to_string()))]
    StoredKind {
        /// The type it was stored with, when this build has it.
        stored: Option<Kind>,
        /// The type of the setting.
        kind: Kind,
    },
    /// The stored value is no text at all.
    #[error("the stored value is not UTF-8")]
    NotUtf8,
}

impl Refusal {
    /// The same refusal, which no longer says what was refused.
    pub(crate) fn without_the_value(self) -> Self {
        match self {
            Refusal::NotOfKind { text: _, kind } => Refusal::NotOfKind { text: None, kind },
            Refusal::OutOfBounds { text: _, bounds } => Refusal::OutOfBounds { text: None, bounds },
            Refusal::StoredKind { .. } | Refusal::NotUtf8 => self,
        }
    }
}

fn named(text: &Option<String>) -> String {
    match text {
        Some(text) => format!("`{text}`"),
        None => "the value".to_owned(),
    }
}

/// What a value of `kind` looks like, for the person who wrote another one.
fn expected(kind: Kind) -> &'static str {
    match kind {
        Kind::Boolean => "a boolean: true or false",
        Kind::Integer => "an integer",
        Kind::Duration => "a duration, such as 1500ms, 30s, 5m, 12h or 90d",
        Kind::Text => "one line of text, without control or text direction characters",
    }
}

/// The least and the greatest value of a setting, both allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range<T> {
    /// The least.
    pub min: T,
    /// The greatest.
    pub max: T,
}

/// The values of a text setting.
#[derive(Clone, Copy, Debug)]
pub struct TextBounds {
    /// The longest one, in UTF-8 bytes, at most [`SETTING_TEXT_MAX_BYTES`].
    pub max_bytes: usize,
    /// What else a value must be.
    pub rule: Option<TextRule>,
}

/// What the text of a setting must be, by the crate it configures.
#[derive(Clone, Copy, Debug)]
pub struct TextRule {
    /// Whether it allows a text.
    pub allows: fn(&str) -> bool,
    /// The texts it allows, in words.
    pub describe: fn() -> String,
}

impl TextBounds {
    /// Any text of at most `max_bytes`.
    pub const fn max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            rule: None,
        }
    }

    /// The texts `allows` accepts, which `describe` says in words, as long
    /// as a setting can be.
    pub const fn rule(allows: fn(&str) -> bool, describe: fn() -> String) -> Self {
        Self {
            max_bytes: SETTING_TEXT_MAX_BYTES,
            rule: Some(TextRule { allows, describe }),
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for i64 {}
    impl Sealed for std::time::Duration {}
    impl Sealed for String {}
}

/// A Rust type a setting can have, one per [`Kind`].
pub trait SettingType: sealed::Sealed + Clone + Send + Sync + 'static {
    /// How a registration writes the default, in a constant.
    type Default: Copy + Send + Sync + 'static;
    /// How a registration bounds the values.
    type Bounds: Copy + Send + Sync + 'static;
    /// The kind of its values.
    const KIND: Kind;

    /// The value `default` writes.
    fn from_default(default: Self::Default) -> Self;
    /// The value as a [`Value`].
    fn to_value(&self) -> Value;
    /// The value `value` holds, when it is of this type.
    fn from_value(value: &Value) -> Option<Self>;
    /// Whether `bounds` allow the value.
    fn is_within(&self, bounds: &Self::Bounds) -> bool;
    /// What `bounds` allow, in words.
    fn describe(bounds: &Self::Bounds) -> String;
    /// Whether `bounds` make sense: a value and the text form of its bounds
    /// can exist.
    fn is_sound(bounds: &Self::Bounds) -> bool;
}

impl SettingType for bool {
    type Default = bool;
    type Bounds = ();
    const KIND: Kind = Kind::Boolean;

    fn from_default(default: bool) -> Self {
        default
    }

    fn to_value(&self) -> Value {
        Value::Boolean(*self)
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Boolean(value) => Some(*value),
            _ => None,
        }
    }

    fn is_within(&self, (): &()) -> bool {
        true
    }

    fn describe((): &()) -> String {
        "true or false".to_owned()
    }

    fn is_sound((): &()) -> bool {
        true
    }
}

impl SettingType for i64 {
    type Default = i64;
    type Bounds = Range<i64>;
    const KIND: Kind = Kind::Integer;

    fn from_default(default: i64) -> Self {
        default
    }

    fn to_value(&self) -> Value {
        Value::Integer(*self)
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Integer(value) => Some(*value),
            _ => None,
        }
    }

    fn is_within(&self, bounds: &Range<i64>) -> bool {
        (bounds.min..=bounds.max).contains(self)
    }

    fn describe(bounds: &Range<i64>) -> String {
        format!("from {} to {}", bounds.min, bounds.max)
    }

    fn is_sound(bounds: &Range<i64>) -> bool {
        bounds.min <= bounds.max
    }
}

impl SettingType for Duration {
    type Default = Duration;
    type Bounds = Range<Duration>;
    const KIND: Kind = Kind::Duration;

    fn from_default(default: Duration) -> Self {
        default
    }

    fn to_value(&self) -> Value {
        Value::Duration(*self)
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Duration(value) => Some(*value),
            _ => None,
        }
    }

    fn is_within(&self, bounds: &Range<Duration>) -> bool {
        (bounds.min..=bounds.max).contains(self) && is_whole_milliseconds(*self)
    }

    fn describe(bounds: &Range<Duration>) -> String {
        format!(
            "from {} to {}",
            Value::Duration(bounds.min),
            Value::Duration(bounds.max)
        )
    }

    fn is_sound(bounds: &Range<Duration>) -> bool {
        bounds.min <= bounds.max
            && is_whole_milliseconds(bounds.min)
            && is_whole_milliseconds(bounds.max)
    }
}

/// Whether the text form of `duration` writes all of it.
fn is_whole_milliseconds(duration: Duration) -> bool {
    u64::try_from(duration.as_millis()).is_ok_and(|ms| Duration::from_millis(ms) == duration)
}

impl SettingType for String {
    type Default = &'static str;
    type Bounds = TextBounds;
    const KIND: Kind = Kind::Text;

    fn from_default(default: &'static str) -> Self {
        default.to_owned()
    }

    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Text(value) => Some(value.clone()),
            _ => None,
        }
    }

    fn is_within(&self, bounds: &TextBounds) -> bool {
        self.len() <= bounds.max_bytes && bounds.rule.is_none_or(|rule| (rule.allows)(self))
    }

    fn describe(bounds: &TextBounds) -> String {
        let length = format!("at most {} bytes", bounds.max_bytes);
        match bounds.rule {
            Some(rule) => format!("{}; {length}", (rule.describe)()),
            None => length,
        }
    }

    fn is_sound(bounds: &TextBounds) -> bool {
        bounds.max_bytes <= SETTING_TEXT_MAX_BYTES
    }
}

/// `value` when it is of type `T` and `bounds` allow it.
pub(crate) fn accept<T: SettingType>(value: &Value, bounds: &T::Bounds) -> Result<T, Refusal> {
    let typed = T::from_value(value).ok_or(Refusal::StoredKind {
        stored: Some(value.kind()),
        kind: T::KIND,
    })?;
    if typed.is_within(bounds) {
        Ok(typed)
    } else {
        Err(Refusal::OutOfBounds {
            text: Some(shown(&value.to_string())),
            bounds: T::describe(bounds),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_keep_their_codes() {
        // Stored: a code here never changes.
        assert_eq!(
            Kind::ALL.map(|kind| (kind, kind.code())),
            [
                (Kind::Boolean, 1),
                (Kind::Integer, 2),
                (Kind::Duration, 3),
                (Kind::Text, 4),
            ]
        );
        for kind in Kind::ALL {
            assert_eq!(Kind::from_code(kind.code()), Some(kind));
        }
        assert_eq!(Kind::from_code(0), None);
    }

    #[test]
    fn a_text_form_is_read_and_written_back_in_its_shortest_unit() {
        for (kind, text, canonical) in [
            (Kind::Boolean, "true", "true"),
            (Kind::Integer, "-12", "-12"),
            (Kind::Integer, "007", "7"),
            (Kind::Duration, "1500ms", "1500ms"),
            (Kind::Duration, "3000ms", "3s"),
            (Kind::Duration, "30s", "30s"),
            (Kind::Duration, "12h", "12h"),
            (Kind::Duration, "24h", "1d"),
            (Kind::Duration, "25h", "25h"),
            (Kind::Duration, "90d", "90d"),
            (Kind::Duration, "60m", "1h"),
            (Kind::Duration, "0ms", "0s"),
            (Kind::Text, "", ""),
            (Kind::Text, "two words", "two words"),
        ] {
            let value = Value::parse(kind, text).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(value.kind(), kind);
            assert_eq!(value.to_string(), canonical);
            assert_eq!(Value::parse(kind, canonical), Ok(value));
        }
    }

    #[test]
    fn a_value_equal_to_a_bound_is_accepted_and_the_next_one_is_not() {
        let range = Range { min: -2, max: 9 };
        for (value, accepted) in [(-3, false), (-2, true), (9, true), (10, false)] {
            assert_eq!(
                accept::<i64>(&Value::Integer(value), &range).is_ok(),
                accepted
            );
        }
        let range = Range {
            min: Duration::from_secs(1),
            max: Duration::from_secs(30),
        };
        for (milliseconds, accepted) in
            [(999, false), (1000, true), (30_000, true), (30_001, false)]
        {
            let value = Value::Duration(Duration::from_millis(milliseconds));
            assert_eq!(accept::<Duration>(&value, &range).is_ok(), accepted);
        }
        // Bytes, not characters.
        for (text, accepted) in [("abcd", true), ("ab\u{e9}", true), ("abc\u{e9}", false)] {
            let value = Value::Text(text.to_owned());
            let bounds = TextBounds::max_bytes(4);
            assert_eq!(accept::<String>(&value, &bounds).is_ok(), accepted);
        }
    }

    #[test]
    fn a_text_rule_narrows_the_values_and_says_so() {
        let bounds = TextBounds {
            max_bytes: 4,
            ..TextBounds::rule(|text| text.starts_with('a'), || "an a first".to_owned())
        };
        for (text, accepted) in [("a", true), ("abcd", true), ("b", false), ("abcde", false)] {
            let value = Value::Text(text.to_owned());
            assert_eq!(
                accept::<String>(&value, &bounds).is_ok(),
                accepted,
                "{text}"
            );
        }
        let described = String::describe(&bounds);
        for part in ["an a first", "4 bytes"] {
            assert!(described.contains(part), "{described}");
        }
    }

    #[test]
    fn what_is_not_of_the_kind_is_refused_and_shown_on_one_line() {
        for (kind, text) in [
            (Kind::Boolean, "yes"),
            (Kind::Integer, "1.5"),
            (Kind::Integer, "9223372036854775808"),
            (Kind::Duration, "soon"),
            (Kind::Duration, "30"),
            (Kind::Duration, "s"),
            (Kind::Duration, "+3s"),
            (Kind::Duration, "1 s"),
            (Kind::Duration, "1w"),
            (Kind::Duration, "1D"),
            (Kind::Duration, "18446744073709551615h"),
            (Kind::Duration, "\u{661}s"),
            (Kind::Text, "\u{1b}[31mred"),
            (Kind::Text, "two\u{2029}lines"),
            (Kind::Text, "\u{202e}desrever"),
        ] {
            let refusal = Value::parse(kind, text).expect_err(text).to_string();
            assert!(is_one_line(&refusal), "{refusal}");
            assert!(refusal.contains(expected(kind)), "{refusal}");
        }
        let long = "x".repeat(10_000);
        let refusal = Value::parse(Kind::Integer, &long).expect_err("refused");
        assert!(refusal.to_string().len() < 200, "{refusal}");
    }
}
