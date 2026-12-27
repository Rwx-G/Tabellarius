//! Rules and declarations, cut out of the tokens as CSS Syntax Level 3 cuts
//! them (section 5). Nothing calls itself here: what is open is a list.

use std::iter::Peekable;
use std::sync::Arc;

use tabellarius_types::limits::{CSS_RULES_MAX, CSS_SELECTORS_MAX, CSS_TOKENS_MAX};

use super::media::{Condition, media};
use super::selectors::{self, Selectors};
use super::tokens::{Token, Tokens, trimmed};
use super::values;

/// The at-rules that hold rules under a condition. All others are left out
/// with what they hold.
const GROUPS: &[&str] = &[
    "-moz-document",
    "container",
    "document",
    "layer",
    "media",
    "scope",
    "supports",
];

/// Those that hold the steps of an animation.
const KEYFRAMES: &[&str] = &["-moz-keyframes", "-webkit-keyframes", "keyframes"];

fn is_in(list: &[&str], name: &str) -> bool {
    list.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// A property that may be kept or that says how a text shows, and its value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Declaration<'x> {
    pub(crate) name: &'static str,
    pub(crate) value: Vec<Token<'x>>,
    pub(crate) is_important: bool,
}

pub(crate) struct Rule<'x> {
    /// The place of its condition in [`Sheets::conditions`].
    pub(crate) condition: usize,
    /// Shared with the rules cut out of the same one.
    pub(crate) selectors: Arc<Selectors>,
    pub(crate) declarations: Vec<Declaration<'x>>,
}

/// The style sheets of a page, in their order.
#[derive(Default)]
pub(crate) struct Sheets<'x> {
    pub(crate) conditions: Vec<Condition>,
    pub(crate) rules: Vec<Rule<'x>>,
    /// The animations: the name of each, and what its steps set.
    pub(crate) animations: Vec<(String, Vec<Declaration<'x>>)>,
    selectors: usize,
    /// How many `@import` name another sheet.
    pub(crate) imports: usize,
    /// Whether a limit left some of it out.
    pub(crate) is_cut: bool,
}

struct Reader<'x> {
    tokens: Peekable<Tokens<'x>>,
    /// Whether something was too long to be read.
    is_cut: bool,
}

/// What ends the part of a sheet that is read.
#[derive(Clone, Copy)]
struct Ends {
    at_block: bool,
    at_semicolon: bool,
    at_close: bool,
}

/// What is next in a block.
enum Item<'x> {
    Declaration(Declaration<'x>),
    /// What is before a `{`, which was read.
    Rule(Vec<Token<'x>>),
    AtRule(String),
    /// Nothing a browser takes.
    Nothing,
    End,
}

impl<'x> Reader<'x> {
    fn new(text: &'x str) -> Self {
        Self {
            tokens: Tokens::new(text).peekable(),
            is_cut: false,
        }
    }

    /// Reads up to what `ends` says, which is left to read, and gives each
    /// token to `keep`. What is in brackets ends nothing.
    fn until(&mut self, ends: Ends, mut keep: impl FnMut(Token<'x>)) {
        let mut open = Vec::new();
        while let Some(token) = self.tokens.peek() {
            let is_end = match token {
                Token::Open('{') => ends.at_block,
                Token::Semicolon => ends.at_semicolon,
                Token::Close('}') => ends.at_close,
                _ => false,
            };
            if is_end && open.is_empty() {
                return;
            }
            if let Some(closer) = token.closer() {
                open.push(closer);
            } else if matches!(token, Token::Close(closer) if open.last() == Some(closer)) {
                open.pop();
            }
            if let Some(token) = self.tokens.next() {
                keep(token);
            }
        }
    }

    /// The tokens up to what `ends` says, `None` when there are more than
    /// [`CSS_TOKENS_MAX`].
    fn part(&mut self, ends: Ends) -> Option<Vec<Token<'x>>> {
        let mut part = Vec::new();
        let mut is_cut = false;
        self.until(ends, |token| {
            if part.len() < CSS_TOKENS_MAX {
                part.push(token);
            } else {
                is_cut = true;
            }
        });
        self.is_cut |= is_cut;
        (!is_cut).then_some(part)
    }

    fn takes(&mut self, token: &Token<'_>) -> bool {
        self.tokens.next_if(|next| next == token).is_some()
    }

    /// Goes past the block whose `{` was read.
    fn skip_block(&mut self) {
        let ends = Ends {
            at_block: false,
            at_semicolon: false,
            at_close: true,
        };
        self.until(ends, |_| {});
        self.tokens.next();
    }

    /// The next item of a block, or of a `style` attribute when it is not
    /// `in_block`: that one ends with the text.
    fn item(&mut self, in_block: bool) -> Item<'x> {
        loop {
            match self.tokens.peek() {
                None => return Item::End,
                Some(Token::Space | Token::Semicolon) => {
                    self.tokens.next();
                }
                Some(Token::Close('}')) if in_block => {
                    self.tokens.next();
                    return Item::End;
                }
                Some(Token::AtKeyword(name)) => {
                    let name = name.to_ascii_lowercase();
                    self.tokens.next();
                    return Item::AtRule(name);
                }
                Some(_) => break,
            }
        }
        let part = self.part(Ends {
            at_block: true,
            at_semicolon: true,
            at_close: in_block,
        });
        if self.takes(&Token::Open('{')) {
            return Item::Rule(part.unwrap_or_default());
        }
        part.and_then(declaration)
            .map_or(Item::Nothing, Item::Declaration)
    }

    /// What is before the block of an at-rule, whose `{` is read. `None` for
    /// one without a block.
    fn prelude(&mut self, is_nested: bool) -> Option<Option<Vec<Token<'x>>>> {
        let part = self.part(Ends {
            at_block: true,
            at_semicolon: true,
            at_close: is_nested,
        });
        if self.takes(&Token::Open('{')) {
            return Some(part);
        }
        self.takes(&Token::Semicolon);
        None
    }
}

/// The declaration these tokens are.
fn declaration(tokens: Vec<Token<'_>>) -> Option<Declaration<'_>> {
    let mut tokens = tokens.into_iter().peekable();
    let Some(Token::Ident(name)) = tokens.next() else {
        return None;
    };
    while tokens.next_if(|token| *token == Token::Space).is_some() {}
    tokens.next_if(|token| *token == Token::Colon)?;
    let name = values::property(&name)?;
    let mut value: Vec<_> = tokens.skip_while(|token| *token == Token::Space).collect();
    let trim = |value: &mut Vec<Token<'_>>| {
        while value.last() == Some(&Token::Space) {
            value.pop();
        }
    };
    trim(&mut value);
    let mut is_important = false;
    if value
        .last()
        .is_some_and(|token| token.is_ident("important"))
    {
        let mark = value.iter().rposition(|token| *token == Token::Delim('!'));
        if let Some(mark) = mark
            && value[mark + 1..value.len() - 1]
                .iter()
                .all(|token| *token == Token::Space)
        {
            is_important = true;
            value.truncate(mark);
            trim(&mut value);
        }
    }
    Some(Declaration {
        name,
        value,
        is_important,
    })
}

/// The declarations of a `style` attribute, one after the other.
pub(crate) struct Declarations<'x>(Reader<'x>);

impl Declarations<'_> {
    /// Whether a limit left one out so far.
    pub(crate) fn is_cut(&self) -> bool {
        self.0.is_cut
    }
}

impl<'x> Iterator for Declarations<'x> {
    type Item = Declaration<'x>;

    fn next(&mut self) -> Option<Declaration<'x>> {
        loop {
            match self.0.item(false) {
                Item::Declaration(declaration) => return Some(declaration),
                Item::Rule(_) => self.0.skip_block(),
                Item::AtRule(_) => {
                    if self.0.prelude(false).is_some() {
                        self.0.skip_block();
                    }
                }
                Item::Nothing => {}
                Item::End => return None,
            }
        }
    }
}

pub(crate) fn declarations(text: &str) -> Declarations<'_> {
    Declarations(Reader::new(text))
}

/// A block that is open.
struct Block<'x> {
    condition: usize,
    /// Those of the rule the block is of, or is in.
    selectors: Option<Arc<Selectors>>,
    /// Its declarations since the last block in it.
    declarations: Vec<Declaration<'x>>,
    /// Whether a rule was made of it before: a block in it cut it in pieces.
    is_in_pieces: bool,
}

impl<'x> Sheets<'x> {
    /// Adds the sheet `text`, whose `media` attribute is this one. `None` once `go_on`
    /// says to stop, which is asked at each rule and at each declaration.
    pub(crate) fn add_while(
        &mut self,
        text: &'x str,
        media_attribute: Option<&str>,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Option<()> {
        let sheet = match media_attribute {
            Some(attribute) => {
                let tokens: Vec<_> = Tokens::new(attribute).take(CSS_TOKENS_MAX + 1).collect();
                if tokens.len() > CSS_TOKENS_MAX {
                    self.is_cut = true;
                    Condition::UNKNOWN
                } else {
                    media(&tokens)
                }
            }
            None => Condition::always(),
        };
        self.conditions.push(sheet);
        let mut open = vec![Block {
            condition: self.conditions.len() - 1,
            selectors: None,
            declarations: Vec::new(),
            is_in_pieces: false,
        }];
        let mut reader = Reader::new(text);
        while !self.is_full() {
            if !go_on() {
                return None;
            }
            let is_nested = open.len() > 1;
            let Some(block) = open.last_mut() else {
                break;
            };
            let item = if block.selectors.is_some() {
                reader.item(true)
            } else {
                top_item(&mut reader, is_nested)
            };
            match item {
                Item::Nothing => {}
                Item::Declaration(declaration) => block.declarations.push(declaration),
                Item::End => {
                    self.close(block);
                    open.pop();
                }
                Item::AtRule(name) => {
                    let condition = block.condition;
                    let selectors = block.selectors.clone();
                    self.close(block);
                    let condition =
                        self.at_rule(&mut reader, &name, condition, is_nested, go_on)?;
                    if let Some(condition) = condition {
                        open.push(Block {
                            condition,
                            selectors,
                            declarations: Vec::new(),
                            is_in_pieces: false,
                        });
                    }
                }
                Item::Rule(prelude) => {
                    let around = block.selectors.clone();
                    let condition = block.condition;
                    self.close(block);
                    let read = selectors::read(&prelude, around.as_ref(), &mut self.is_cut);
                    let Some(selectors) = read else {
                        reader.skip_block();
                        continue;
                    };
                    self.selectors += selectors.len();
                    open.push(Block {
                        condition,
                        selectors: Some(Arc::new(selectors)),
                        declarations: Vec::new(),
                        is_in_pieces: false,
                    });
                }
            }
        }
        self.is_cut |= reader.is_cut;
        Some(())
    }

    #[cfg(test)]
    pub(crate) fn add(&mut self, text: &'x str, media_attribute: Option<&str>) {
        self.add_while(text, media_attribute, &mut || true)
            .expect("nothing stops it");
    }

    /// Whether there is no room for one more rule or for its selectors.
    fn is_full(&mut self) -> bool {
        let is_full = self.rules.len() > CSS_RULES_MAX || self.selectors > CSS_SELECTORS_MAX;
        if is_full {
            self.is_cut = true;
            self.rules.truncate(CSS_RULES_MAX);
        }
        is_full
    }

    /// Makes a rule of the declarations of `block` so far.
    fn close(&mut self, block: &mut Block<'x>) {
        if let Some(selectors) = &block.selectors
            && !block.declarations.is_empty()
        {
            self.rules.push(Rule {
                condition: block.condition,
                selectors: Arc::clone(selectors),
                declarations: std::mem::take(&mut block.declarations),
            });
            if std::mem::replace(&mut block.is_in_pieces, true) {
                self.selectors += selectors.len();
            }
        }
    }

    /// Reads the at-rule `name` in a block of the condition `outer`. Gives the
    /// condition of its own block when what is in that one is to be read, and nothing at
    /// all once `go_on` said to stop.
    fn at_rule(
        &mut self,
        reader: &mut Reader<'x>,
        name: &str,
        outer: usize,
        is_nested: bool,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Option<Option<usize>> {
        self.imports += usize::from(name == "import");
        let Some(prelude) = reader.prelude(is_nested) else {
            return Some(None);
        };
        if is_in(KEYFRAMES, name) {
            let name = match prelude.as_deref().map(trimmed) {
                Some([Token::Ident(name) | Token::Text(name)]) => name.clone().into_owned(),
                _ => String::new(),
            };
            let steps = steps_of(reader, go_on)?;
            self.animations.push((name, steps));
            return Some(None);
        }
        if !is_in(GROUPS, name) {
            reader.skip_block();
            return Some(None);
        }
        let own = match prelude {
            Some(prelude) if name == "media" => media(&prelude),
            _ => Condition::UNKNOWN,
        };
        let within = own.within(&self.conditions[outer]);
        self.conditions.push(within);
        Some(Some(self.conditions.len() - 1))
    }
}

/// The declarations of all the steps of an animation, `None` once `go_on` says to stop.
fn steps_of<'x>(
    reader: &mut Reader<'x>,
    go_on: &mut dyn FnMut() -> bool,
) -> Option<Vec<Declaration<'x>>> {
    let mut steps = Vec::new();
    loop {
        if !go_on() {
            return None;
        }
        match top_item(reader, true) {
            Item::Rule(_) => loop {
                if !go_on() {
                    return None;
                }
                match reader.item(true) {
                    Item::Declaration(declaration) => steps.push(declaration),
                    Item::Rule(_) => reader.skip_block(),
                    Item::AtRule(_) => {
                        if reader.prelude(true).is_some() {
                            reader.skip_block();
                        }
                    }
                    Item::Nothing => {}
                    Item::End => break,
                }
            },
            Item::AtRule(_) => {
                if reader.prelude(true).is_some() {
                    reader.skip_block();
                }
            }
            Item::End => return Some(steps),
            Item::Declaration(_) | Item::Nothing => {}
        }
    }
}

/// The next item where no declaration may be: at the top of a sheet, or in a
/// block of rules when it `is_nested`.
fn top_item<'x>(reader: &mut Reader<'x>, is_nested: bool) -> Item<'x> {
    loop {
        match reader.tokens.peek() {
            None => return Item::End,
            Some(Token::Space) => {}
            Some(Token::Cdo | Token::Cdc) if !is_nested => {}
            Some(Token::Semicolon) if is_nested => {}
            Some(Token::Close('}')) if is_nested => {
                reader.tokens.next();
                return Item::End;
            }
            Some(Token::AtKeyword(name)) => {
                let name = name.to_ascii_lowercase();
                reader.tokens.next();
                return Item::AtRule(name);
            }
            Some(_) => break,
        }
        reader.tokens.next();
    }
    let part = reader.part(Ends {
        at_block: true,
        at_semicolon: is_nested,
        at_close: is_nested,
    });
    if reader.takes(&Token::Open('{')) {
        return Item::Rule(part.unwrap_or_default());
    }
    Item::Nothing
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names of the declarations of each rule, with its condition.
    fn rules(text: &str) -> Vec<(Option<String>, Vec<&'static str>)> {
        let mut sheets = Sheets::default();
        sheets.add(text, None);
        sheets
            .rules
            .iter()
            .map(|rule| {
                let names = rule.declarations.iter().map(|it| it.name).collect();
                let written = sheets.conditions[rule.condition].written.as_deref();
                (written.map(str::to_owned), names)
            })
            .collect()
    }

    fn always(names: &[&'static str]) -> (Option<String>, Vec<&'static str>) {
        (Some(String::new()), names.to_vec())
    }

    #[test]
    fn what_is_not_closed_is_closed_at_the_end() {
        assert_eq!(
            rules("@media print{p{color:red"),
            [(Some("print".to_owned()), vec!["color"])]
        );
        assert_eq!(rules("p{color:rgb(1;width:1px}q{width:1px}").len(), 1);
        assert!(rules("p{color:'red;}\nq{width:1px}").is_empty());
    }

    #[test]
    fn a_broken_rule_takes_nothing_else_with_it() {
        assert_eq!(rules("} p{color:red}q{width:1px}"), [always(&["width"])]);
        assert_eq!(
            rules("p{color red;width:1px;{x}height:1px;(;})a:b;opacity:1}"),
            [always(&["width"]), always(&["height", "opacity"])]
        );
        assert_eq!(rules("@import 'x';p{width:1px}"), [always(&["width"])]);
        assert_eq!(rules("@font-face{width:1px}p{width:2px}").len(), 1);
        assert_eq!(
            rules("@media print{p{width:1px}}}q{width:1px}r{width:1px}"),
            [
                (Some("print".to_owned()), vec!["width"]),
                always(&["width"])
            ]
        );
    }

    /// A block in a rule cuts it in two, as a browser has it.
    #[test]
    fn rules_in_a_rule_are_read_in_their_order() {
        let print = |names: &[&'static str]| (Some("print".to_owned()), names.to_vec());
        assert_eq!(
            rules(
                "p{width:1px;&:hover{color:red}q:hover{opacity:0}height:1px;@media print{color:red;b{width:1px}}opacity:1;@page{width:1px}}"
            ),
            [
                always(&["width"]),
                always(&["color"]),
                always(&["opacity"]),
                always(&["height"]),
                print(&["color"]),
                print(&["width"]),
                always(&["opacity"]),
            ]
        );
        // One that is not written as a rule takes what is in it.
        assert_eq!(
            rules("p{{color:red}1a{color:red;q{color:red}}width:1px}"),
            [always(&["width"])]
        );
    }

    #[test]
    fn a_group_is_read_and_any_other_rule_is_left_out() {
        for name in GROUPS {
            assert_eq!(
                rules(&format!("@{name} x{{p{{width:1px}}}}")).len(),
                1,
                "{name}"
            );
        }
        for name in [
            "font-face",
            "page",
            "property",
            "counter-style",
            "starting-style",
            "font-feature-values",
            "keyframes",
            "import",
            "x",
        ] {
            let sheet = format!("@{name} x{{p{{width:1px}}}}@{name} x;q{{height:1px}}");
            assert_eq!(rules(&sheet), [always(&["height"])], "{name}");
        }
    }

    #[test]
    fn the_steps_of_an_animation_are_kept_by_its_name() {
        let mut sheets = Sheets::default();
        sheets.add(
            "@import 'x';@Import url(y);@keyframes a{from{width:1px;b{color:red}}to{opacity:0}}\
             @-webkit-keyframes 'b c'{@media x{}0%{height:1px",
            None,
        );
        let found: Vec<(&str, Vec<_>)> = sheets
            .animations
            .iter()
            .map(|(name, steps)| (name.as_str(), steps.iter().map(|it| it.name).collect()))
            .collect();
        assert_eq!(
            found,
            [("a", vec!["width", "opacity"]), ("b c", vec!["height"])]
        );
        assert!(sheets.rules.is_empty());
        assert_eq!(sheets.imports, 2);
    }

    #[test]
    fn past_the_tokens_a_part_is_left_out_alone() {
        let commas = |count: usize| ",".repeat(count);
        let read = |sheet: &str, media: Option<&str>| {
            let mut sheets = Sheets::default();
            sheets.add(sheet, media);
            let written = sheets.conditions[0].written.is_some();
            (sheets.rules.len(), written, sheets.is_cut)
        };
        for (count, is_cut) in [(CSS_TOKENS_MAX - 3, false), (CSS_TOKENS_MAX + 1, true)] {
            let value = format!("p{{color:{};width:1px}}", commas(count));
            assert_eq!(read(&value, None), (1, true, is_cut));
            let mut declarations = declarations(&value[2..]);
            assert_eq!(declarations.by_ref().count(), if is_cut { 1 } else { 2 });
            assert_eq!(declarations.is_cut(), is_cut);
            let selector = format!("p{}{{width:1px}}q{{width:1px}}", commas(count));
            assert_eq!(read(&selector, None), (1, true, is_cut));
            let media = format!("print{}", commas(count));
            assert_eq!(read("p{width:1px}", Some(&media)), (1, !is_cut, is_cut));
        }
    }

    #[test]
    fn comments_of_html_around_a_sheet_are_nothing() {
        assert_eq!(rules("<!-- p{width:1px} -->"), [always(&["width"])]);
    }

    #[test]
    fn important_is_read_with_its_spaces_and_comments() {
        for text in ["color:red!important", "color : red ! /**/ IMPORTANT ;"] {
            let read: Vec<_> = declarations(text).collect();
            assert!(read[0].is_important, "{text}");
            assert_eq!(read[0].value, [Token::Ident("red".into())], "{text}");
        }
        assert!(!declarations("color:red important").any(|it| it.is_important));
    }

    #[test]
    fn the_limits_cut_a_sheet() {
        let count = |text: &str| {
            let mut sheets = Sheets::default();
            sheets.add(text, None);
            (sheets.rules.len(), sheets.is_cut)
        };
        let rule = "p{width:1px}";
        assert_eq!(count(&rule.repeat(CSS_RULES_MAX)), (CSS_RULES_MAX, false));
        assert_eq!(
            count(&rule.repeat(CSS_RULES_MAX + 1)),
            (CSS_RULES_MAX, true)
        );
        let many = format!("{}p{{width:1px}}", "p,".repeat(CSS_SELECTORS_MAX));
        assert_eq!(count(&many), (0, true));
        // Each piece of a rule has all its selectors.
        let list = "p,".repeat(CSS_SELECTORS_MAX / 10 - 1);
        let in_pieces = |count| format!("{list}p{{{}}}", "top:0;@media print{}".repeat(count));
        assert_eq!(count(&in_pieces(10)), (10, false));
        assert!(count(&in_pieces(1_000)).0 <= 12);
        assert!(count(&in_pieces(12)).1);
    }
}
