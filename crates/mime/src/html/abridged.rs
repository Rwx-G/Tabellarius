//! A page without what no reader sees and no style needs: its comments, those of
//! its style sheets, and what its sheets and its scripts have beyond their share.
//! Whoever reads the start of a page alone has more of its text so.
//!
//! The bytes are followed as the tokenizer of the HTML standard follows them
//! (section 13.2.5). What becomes of a tag inside of an SVG or of a `<select>` is
//! known to the parser alone, so from the first of these on nothing is left out.
//! A comment is one whatever the parser makes of the tags around it. The content of
//! a script or a sheet may be a text to a parser that has ignored its tag, so
//! whatever is left out of it is told, never dropped in silence.
//! The check of `tests/support/markup.rs` holds that the page is read the same.

/// What stands in the place of the comments: they part what is around them, such
/// as two letters of `&amp;`, or the start of the page and a byte order mark. It is
/// a comment too.
const COMMENT: &[u8] = b"<!>";

/// The same for those of a style sheet, which part its words.
const COMMENT_OF_A_SHEET: &[u8] = b"/**/";

/// The bytes all scripts together may have.
const SCRIPT_BYTES: usize = 16 * 1024;

/// The elements whose content the tokenizer reads as a text, whatever is around
/// them, but for those of [`UNTOLD`].
const RAW: &[&[u8]] = &[
    b"iframe",
    b"noembed",
    b"noframes",
    b"script",
    b"style",
    b"textarea",
    b"title",
    b"xmp",
];

/// The elements from which on nothing is left out.
const UNTOLD: &[&[u8]] = &[
    b"frameset",
    b"math",
    b"plaintext",
    b"select",
    b"svg",
    b"template",
];

/// What follows `<!` in the one declaration that is no comment. It stays, for the
/// parser goes by it: it says whether a table ends the paragraph before it.
const DOCTYPE: &[u8] = b"doctype";

/// The longest of these names.
const NAME_MAX_BYTES: usize = 9;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Text,
    /// After `<`.
    Open,
    /// After `</`.
    OpenEnd,
    /// After `<!`.
    Declaration,
    /// After `<!-`.
    DeclarationDash,
    /// After `<!` and so many bytes of [`DOCTYPE`]; after all of them, up to the
    /// next `>`.
    Doctype(usize),
    TagName,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    Quoted(u8),
    Unquoted,
    AfterValue,
    /// In a comment, after so many `-` in a row.
    Comment {
        dashes: usize,
        /// Nothing but these is in it so far.
        is_new: bool,
    },
    /// In a comment, after `--!`.
    CommentBang,
    /// In `<?`, `<!` or `</` before anything else: up to the next `>`.
    Bogus,
    /// In the content of an element of [`RAW`].
    Raw,
    /// There after `<`, and so many bytes that may be the end tag, or `<!--`.
    RawOpen(usize),
    /// Nothing is left out any more.
    Whole,
}

/// Where in a style sheet the bytes are, by its comments.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sheet {
    Rules,
    /// After a `/`, which is not kept yet.
    Slash,
    Comment,
    /// In one, after `*`.
    Star,
    /// In a string or an address `/*` is no comment, and nobody tells here where
    /// one ends: from the first on all is kept.
    Whole,
}

/// The start of a page, as it is put together.
pub(crate) struct Abridged {
    /// The bytes that are kept.
    pub(crate) kept: Vec<u8>,
    /// Whether a style sheet had more than was kept of it.
    pub(crate) is_sheet_cut: bool,
    /// The same for a script.
    pub(crate) is_script_cut: bool,
    state: State,
    sheet: Sheet,
    /// The bytes the sheets may still have.
    sheets: usize,
    /// And the scripts.
    scripts: usize,
    /// The start of the name of the tag, in lower case.
    name: Vec<u8>,
    is_end: bool,
    /// Where in `kept` what may be left out starts.
    mark: usize,
    /// Where the last [`COMMENT`] ends.
    parted: usize,
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

impl Abridged {
    /// Nothing yet, with room for `sheets` bytes of style sheets.
    pub(crate) fn new(sheets: usize) -> Self {
        Self {
            kept: Vec::new(),
            is_sheet_cut: false,
            is_script_cut: false,
            state: State::Text,
            sheet: Sheet::Rules,
            sheets,
            scripts: SCRIPT_BYTES,
            name: Vec::with_capacity(NAME_MAX_BYTES),
            is_end: false,
            mark: 0,
            parted: 0,
        }
    }

    /// Adds the next bytes of the page.
    pub(crate) fn add(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some((&byte, after)) = rest.split_first() {
            if self.state == State::Whole {
                self.kept.extend_from_slice(rest);
                return;
            }
            // Most of a page, and all of what fills one, goes by here at once.
            let stops: &[u8] = match self.state {
                State::Text | State::Raw => b"<",
                State::Comment {
                    dashes: 0,
                    is_new: false,
                } => b"-",
                State::Bogus => b">",
                State::Doctype(count) if count == DOCTYPE.len() => b">",
                _ => &[],
            };
            if let &[stop] = stops
                && byte != stop
            {
                let end = rest.iter().position(|it| *it == stop);
                let (run, after) = rest.split_at(end.unwrap_or(rest.len()));
                self.pass(run);
                rest = after;
                continue;
            }
            self.step(byte);
            rest = after;
        }
    }

    /// Goes past `run`, which changes nothing of the state.
    fn pass(&mut self, run: &[u8]) {
        match self.state {
            State::Text | State::Doctype(_) => self.kept.extend_from_slice(run),
            State::Raw => self.keep_raw(run),
            _ => {}
        }
    }

    /// Keeps the content of an element, as far as anybody reads it.
    fn keep_raw(&mut self, content: &[u8]) {
        match &*self.name {
            b"script" => {
                let kept = content.len().min(self.scripts);
                self.scripts -= kept;
                self.is_script_cut |= kept < content.len();
                self.kept.extend_from_slice(&content[..kept]);
            }
            b"style" => content.iter().for_each(|&byte| self.step_in_a_sheet(byte)),
            _ => self.kept.extend_from_slice(content),
        }
    }

    /// Keeps `rules` if there is still room for them.
    fn keep_rules(&mut self, rules: &[u8]) {
        if rules.len() > self.sheets {
            self.sheets = 0;
            self.is_sheet_cut = true;
            return;
        }
        self.sheets -= rules.len();
        self.kept.extend_from_slice(rules);
    }

    fn step_in_a_sheet(&mut self, byte: u8) {
        self.sheet = match (self.sheet, byte) {
            (Sheet::Slash, b'*') => Sheet::Comment,
            (Sheet::Comment | Sheet::Star, b'*') => Sheet::Star,
            (Sheet::Star, b'/') => {
                if !self.kept.ends_with(COMMENT_OF_A_SHEET) {
                    self.keep_rules(COMMENT_OF_A_SHEET);
                }
                Sheet::Rules
            }
            (Sheet::Comment | Sheet::Star, _) => Sheet::Comment,
            (Sheet::Whole, _) => {
                self.keep_rules(&[byte]);
                Sheet::Whole
            }
            (Sheet::Rules | Sheet::Slash, _) => {
                self.end_a_slash();
                if byte == b'/' {
                    Sheet::Slash
                } else {
                    let before = &self.kept[self.kept.len().saturating_sub(3)..];
                    let is_an_address = byte == b'(' && before.eq_ignore_ascii_case(b"url");
                    self.keep_rules(&[byte]);
                    if is_an_address || matches!(byte, b'"' | b'\'' | b'\\') {
                        Sheet::Whole
                    } else {
                        Sheet::Rules
                    }
                }
            }
        };
    }

    /// Keeps the `/` that started no comment.
    fn end_a_slash(&mut self) {
        if self.sheet == Sheet::Slash {
            self.keep_rules(b"/");
            self.sheet = Sheet::Rules;
        }
    }

    /// Leaves out what started at the mark, which is a comment. Of those with
    /// nothing between them one stays.
    fn leave_out(&mut self) {
        self.kept.truncate(self.mark);
        if self.mark == 0 || self.parted != self.mark {
            self.kept.extend_from_slice(COMMENT);
            self.parted = self.kept.len();
        }
    }

    fn start_tag(&mut self, byte: u8, is_end: bool) {
        self.name.clear();
        self.name.push(byte.to_ascii_lowercase());
        self.is_end = is_end;
        self.state = State::TagName;
    }

    fn end_tag(&mut self) {
        self.state = if self.is_end {
            State::Text
        } else if UNTOLD.contains(&&*self.name) {
            State::Whole
        } else if RAW.contains(&&*self.name) {
            self.sheet = Sheet::Rules;
            State::Raw
        } else {
            State::Text
        };
    }

    /// Takes one byte that may change the state.
    fn step(&mut self, byte: u8) {
        match self.state {
            State::Text => {
                self.mark = self.kept.len();
                self.state = State::Open;
            }
            State::Open => match byte {
                b'!' => self.state = State::Declaration,
                b'/' => self.state = State::OpenEnd,
                b'?' => return self.start_bogus(),
                b'<' => self.mark = self.kept.len(),
                _ if byte.is_ascii_alphabetic() => self.start_tag(byte, false),
                _ => self.state = State::Text,
            },
            State::OpenEnd => match byte {
                b'>' => self.state = State::Text,
                _ if byte.is_ascii_alphabetic() => self.start_tag(byte, true),
                _ => return self.start_bogus(),
            },
            State::Declaration => match byte {
                b'-' => self.state = State::DeclarationDash,
                b'>' => {
                    self.state = State::Text;
                    return self.leave_out();
                }
                _ => return self.step_in_a_doctype(byte, 0),
            },
            State::Doctype(count) => return self.step_in_a_doctype(byte, count),
            State::DeclarationDash => match byte {
                b'-' => {
                    self.leave_out();
                    self.state = State::Comment {
                        dashes: 0,
                        is_new: true,
                    };
                    return;
                }
                b'>' => {
                    self.state = State::Text;
                    return self.leave_out();
                }
                _ => return self.start_bogus(),
            },
            State::Bogus => {
                self.state = State::Text;
                return;
            }
            State::Comment { .. } | State::CommentBang => return self.step_in_a_comment(byte),
            State::Raw => {
                self.end_a_slash();
                self.mark = self.kept.len();
                self.state = State::RawOpen(0);
            }
            State::RawOpen(count) => return self.step_in_a_raw_text(byte, count),
            State::Whole => {}
            _ => self.step_in_a_tag(byte),
        }
        self.kept.push(byte);
    }

    fn start_bogus(&mut self) {
        self.leave_out();
        self.state = State::Bogus;
    }

    /// After `<!` and `count` bytes of [`DOCTYPE`].
    fn step_in_a_doctype(&mut self, byte: u8, count: usize) {
        self.state = match DOCTYPE.get(count) {
            Some(wanted) if *wanted == byte.to_ascii_lowercase() => State::Doctype(count + 1),
            Some(_) => {
                self.start_bogus();
                if byte == b'>' {
                    self.state = State::Text;
                }
                return;
            }
            None => State::Text,
        };
        self.kept.push(byte);
    }

    fn step_in_a_comment(&mut self, byte: u8) {
        self.state = match (self.state, byte) {
            (State::Comment { dashes, is_new }, b'>') if is_new || dashes >= 2 => State::Text,
            (State::CommentBang, b'>') => State::Text,
            (State::Comment { dashes, .. }, b'!') if dashes >= 2 => State::CommentBang,
            (State::Comment { dashes, is_new }, b'-') => State::Comment {
                dashes: dashes + 1,
                is_new,
            },
            (_, b'-') => State::Comment {
                dashes: 1,
                is_new: false,
            },
            _ => State::Comment {
                dashes: 0,
                is_new: false,
            },
        };
    }

    /// After `<` and `count` bytes in the content of an element.
    fn step_in_a_raw_text(&mut self, byte: u8, count: usize) {
        const NO_END: &[u8] = b"!--";
        let start = &self.kept[self.mark + 1..];
        if &*self.name == b"script"
            && NO_END.get(..count) == Some(start)
            && NO_END.get(count) == Some(&byte)
        {
            self.kept.push(byte);
            // The end of a script in a comment in it is not told here.
            self.state = if count + 1 == NO_END.len() {
                State::Whole
            } else {
                State::RawOpen(count + 1)
            };
            return;
        }
        let is_named = count == self.name.len() + 1;
        let goes_on = match count {
            0 => byte == b'/',
            _ if is_named => is_space(byte) || matches!(byte, b'/' | b'>'),
            _ => start[0] == b'/' && self.name[count - 1] == byte.to_ascii_lowercase(),
        };
        if goes_on {
            self.kept.push(byte);
            if !is_named {
                self.state = State::RawOpen(count + 1);
            } else if byte == b'>' {
                self.state = State::Text;
            } else {
                self.is_end = true;
                self.state = State::BeforeName;
            }
            return;
        }
        let content = self.kept.split_off(self.mark);
        self.keep_raw(&content);
        self.state = State::Raw;
        self.add(&[byte]);
    }

    fn step_in_a_tag(&mut self, byte: u8) {
        let next = match (self.state, byte) {
            (State::Quoted(quote), _) if byte == quote => State::AfterValue,
            (State::Quoted(_), _) => return,
            (_, b'>') => return self.end_tag(),
            (State::BeforeValue, b'"' | b'\'') => State::Quoted(byte),
            (State::BeforeValue, _) if is_space(byte) => return,
            (State::BeforeValue, _) => State::Unquoted,
            (State::Unquoted, _) if !is_space(byte) => return,
            (_, _) if is_space(byte) => match self.state {
                State::Name | State::AfterName => State::AfterName,
                _ => State::BeforeName,
            },
            (_, b'/') => State::BeforeName,
            (State::TagName, _) => {
                if self.name.len() <= NAME_MAX_BYTES {
                    self.name.push(byte.to_ascii_lowercase());
                }
                return;
            }
            (State::Name | State::AfterName, b'=') => State::BeforeValue,
            _ => State::Name,
        };
        self.state = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is kept of `page`, whatever pieces it comes in.
    fn abridged(page: &str, sheets: usize) -> (String, bool) {
        let of = |piece: usize| {
            let mut abridged = Abridged::new(sheets);
            for piece in page.as_bytes().chunks(piece) {
                abridged.add(piece);
            }
            let kept = String::from_utf8(abridged.kept).expect("the same characters");
            (kept, abridged.is_sheet_cut)
        };
        let whole = of(page.len().max(1));
        for piece in 1..8 {
            assert_eq!(of(piece), whole, "{page:?} by {piece}");
        }
        whole
    }

    #[test]
    fn comments_and_scripts_are_left_out() {
        for (page, wanted) in [
            ("a<!-- b -->c", "a<!>c"),
            ("<p><!-- b --><!--c--> <!---->d", "<p><!> <!>d"),
            ("&am<!-- b -->p;<<!-->b>", "&am<!>p;<<!>b>"),
            // Each way a comment ends, and those that do not end it.
            ("<!-->a<!--->b", "<!>a<!>b"),
            ("<!--!>a-->b", "<!>b"),
            ("<!---!>a-->b", "<!>b"),
            ("<!----!>a", "<!>a"),
            ("<!--a--!-->b", "<!>b"),
            ("<!--a--!b-->c", "<!>c"),
            ("<!--a- -> --->b", "<!>b"),
            ("<!-- <!-- a -->b-->", "<!>b-->"),
            ("<!--a", "<!>"),
            // It parts a line that ends before it and one after it.
            ("\r<!--a-->\n<!--a-->\u{feff}", "\r<!>\n<!>\u{feff}"),
            // Those a browser takes for one.
            (
                "<p><?a -->b</ c>d<!doctype x>e<![endif]>f<!>g<!->h",
                "<p><!>b<!>d<!doctype x>e<!>f<!>g<!>h",
            ),
            (
                "<!DocType html '>'><p><!doc>a<!doctyp e>b",
                "<!DocType html '>'><p><!>a<!>b",
            ),
            ("a</>b< c<", "a</>b< c<"),
            // No comment is in a tag, nor in a text.
            (
                "<a b='<!--'c=\"-->\" d=<!-- e>f<!---->",
                "<a b='<!--'c=\"-->\" d=<!-- e>f<!>",
            ),
            ("<a =' <!--a-->'>", "<a =' <!--a-->'>"),
            (
                "<title><!--a--></title><!--b-->c",
                "<title><!--a--></title><!>c",
            ),
            (
                "<TextArea x></textare><!--</TEXTAREA\n><!--a-->",
                "<TextArea x></textare><!--</TEXTAREA\n><!>",
            ),
            (
                "<script a>if (a</b>c) {}</script><!--a-->d",
                "<script a>if (a</b>c) {}</script><!>d",
            ),
            (
                "<script>a<!--<script></script>--></script><!--",
                "<script>a<!--<script></script>--></script><!--",
            ),
            ("<script><!-</script><!--a-->b", "<script><!-</script><!>b"),
            // What these make of it is not told here.
            (
                "<!--a--><svg><!--b--><style><!--",
                "<!><svg><!--b--><style><!--",
            ),
            ("<select/><!--b-->", "<select/><!--b-->"),
            ("<selected><!--b-->", "<selected><!>"),
            ("</svg><!--b-->", "</svg><!>"),
            (
                "<template><!--b--></template>",
                "<template><!--b--></template>",
            ),
            (
                "<template><col><script></template><!--b-->",
                "<template><col><script></template><!--b-->",
            ),
        ] {
            let kept = abridged(page, 1_000);
            assert_eq!((&*kept.0, kept.1), (wanted, false), "{page}");
        }
    }

    #[test]
    fn a_sheet_has_its_share() {
        let page = "<style>p{a:b}</style>d<style>q</b</style>e";
        assert_eq!(
            abridged(page, 10),
            (
                "<style>p{a:b}</style>d<style>q</b</style>e".to_owned(),
                false
            )
        );
        for (share, sheets) in [(9, ["p{a:b}", "q</"]), (3, ["p{a", ""]), (0, ["", ""])] {
            let [one, other] = sheets;
            let wanted = format!("<style>{one}</style>d<style>{other}</style>e");
            assert_eq!(abridged(page, share), (wanted, true), "{share}");
        }
    }

    #[test]
    fn a_sheet_has_no_comments() {
        for (sheet, wanted) in [
            ("a/* b */c", "a/**/c"),
            ("/*a*//***//* */b/**/ /**/c", "/**/b/**/ /**/c"),
            ("a//*b*/c/d/", "a//**/c/d/"),
            ("a/*/b*/c", "a/**/c"),
            ("a/*b</i>c", "a"),
            // No comment is in these.
            ("a/*b*/'/*c*/'/*d*/", "a/**/'/*c*/'/*d*/"),
            ("URL(//a/*b*/)/*c*/", "URL(//a/*b*/)/*c*/"),
            ("\\/*a*/", "\\/*a*/"),
        ] {
            let page = |sheet: &str| format!("<style>{sheet}</style><style>/*x*/</style>");
            let (kept, is_cut) = abridged(&page(sheet), 1_000);
            let wanted = format!("<style>{wanted}</style><style>/**/</style>");
            assert_eq!((kept, is_cut), (wanted, false), "{sheet}");
        }
    }

    #[test]
    fn a_script_has_its_share_and_the_rest_is_told() {
        let long = "a".repeat(SCRIPT_BYTES);
        for (script, is_cut) in [(long.clone(), false), (long.clone() + "b", true)] {
            let mut page = Abridged::new(0);
            page.add(format!("<script>{script}</script>c").as_bytes());
            let wanted = format!("<script>{long}</script>c");
            assert_eq!(page.kept, wanted.as_bytes());
            assert_eq!(page.is_script_cut, is_cut);
        }
    }

    #[test]
    fn each_name_is_told_whole() {
        for name in RAW.iter().chain(UNTOLD) {
            assert!(name.len() <= NAME_MAX_BYTES);
            let name = std::str::from_utf8(name).expect("ASCII");
            let page = format!("<{name}>a</{name}><!--b-->");
            let is_raw = abridged(&page, 1_000).0.ends_with("<!>");
            assert_eq!(is_raw, RAW.contains(&name.as_bytes()), "{name}");
        }
    }
}
