//! Pages in which two features meet, each written many times. What costs too much is
//! often the product of two sizes, each of which is right alone: the names of an
//! animation by what it sets, the selectors of a rule by the pieces it is in. Bytes at
//! random write neither twice.

use std::time::Duration;

use looks::Looks;
use tabellarius_mime::{BlockRemote, Html};
use tabellarius_spam::content::Content;
use tabellarius_types::limits::CONTENT_PAGE_CLEANED_IN;

#[path = "../../../mime/tests/support/looks.rs"]
mod looks;
#[path = "../../../mime/tests/support/processor.rs"]
mod processor;

/// What a sheet is written of. `N` is a number that is never the same.
const SHEET: &[&str] = &[
    "p{color:red}",
    "p{color:#N}",
    "*{color:red}",
    "q p p p p{color:red}",
    "p~p~p{color:red}",
    "p:nth-last-of-type(2n+1){color:red}",
    ":not(.a,q){color:red}",
    "p{animation:a}",
    "*{animation:a,b,a}",
    "@keyframes a{",
    "@keyframes aN{",
    "to{",
    "animation:a;",
    "animation:",
    "aN,",
    "a,",
    "color:red;",
    "color:#N;",
    "font-size:Npx;",
    "all:unset;",
    "font:0 a;",
    "mask:",
    "background:",
    "url(//a),",
    "url(//a/N),",
    "-webkit-gradient(",
    "linear-gradient(",
    "calc(1px + ",
    "min(1px,",
    "rgb(1,2,3)",
    "var(--a)",
    "--a:b;",
    "red ",
    "1px ",
    "}",
    "{",
    "(",
    ")",
    "[",
    "]",
    ",",
    ";",
    ":",
    "a{",
    "p{",
    "p,",
    "p ",
    "& ",
    "&,",
    "&:hover{color:red}",
    ":is(p,",
    ":not(",
    "[title*='a' i]",
    ".g",
    ".aN",
    "#aN",
    "@media print{",
    "@media print{}",
    "@media (width:Npx){",
    "@media (width:1px),",
    "@supports (a:b){",
    "@layer a{",
    "@import 'a';",
    "/*",
    "*/",
    "\\",
    "\"",
];

/// What a page is written of, likewise.
const PAGE: &[&str] = &[
    "<p>a",
    "<p>",
    "a ",
    "a: b\n",
    "<b>",
    "</b>",
    "<b id=aN>",
    "<div>",
    "</div>",
    "<table><tr><td>",
    "</table>",
    "<a href=//aN.example>a</a>",
    "<a href=N>",
    "<a><table><a>",
    "<img src=//a width=N>",
    "<td background=//a>",
    "<svg>",
    "</svg>",
    "<svg><a href=//b/>",
    "<math>",
    "<select>",
    "<option>",
    "<template>",
    "<style>",
    "</style>",
    "<style media='print,",
    "<script>",
    "</script>",
    "<title>",
    "<textarea>",
    "<noscript>",
    "<details><summary>",
    "<form action=//a>",
    "<input formaction=//a>",
    "<base href=//hN/a/>",
    "<body class=aN>",
    "<html class=a>",
    "<font size=N color=#N>",
    "<p class='a g aN'>",
    "<p style='",
    "<p title='",
    "<p class='",
    "<a href='//a/",
    "a aN ",
    "animation:a;",
    "animation:",
    "a,",
    "aN,",
    "color:red;",
    "color:#N;",
    "all:unset;",
    "mask:",
    "background:",
    "url(//a),",
    "-webkit-gradient(",
    "(",
    "'>",
    "'",
    "\"",
    "<",
    ">",
    "=",
    "&amp;",
    "&#N;",
    "&",
    "<!--",
    "-->",
    "http://aN.example/ ",
    "www.a.N ",
    "../",
    "%41",
    "\u{4e00}\u{4e01}",
    "\u{c9}",
    "\u{200b}",
    "\u{202e}",
    "\0",
];

/// How many features the longer half has: each has a number below it.
pub const FEATURES: usize = if SHEET.len() > PAGE.len() {
    SHEET.len()
} else {
    PAGE.len()
};
const _: () = assert!(FEATURES <= 256, "a byte names each");

/// The shares of a page its sheet may have: so many out of the last.
const SHARES: usize = 8;

/// One feature, written so many times in a row: a power of two.
type Run = (usize, u32);

/// How often a feature is written in a row at most, as that power.
const TIMES: u32 = 15;

/// How a page is written: the runs of each of its two halves, over and over until it has
/// its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crossed {
    sheet: Vec<Run>,
    share: usize,
    page: Vec<Run>,
}

impl Crossed {
    /// The one `bytes` stand for, whatever they are.
    pub fn of(bytes: &[u8]) -> Self {
        let (share, runs) = bytes.split_first().unwrap_or((&0, &[]));
        let run = |atoms: &[&str], pair: &[u8]| {
            let times = u32::from(pair[1]) % (TIMES + 1);
            (usize::from(pair[0]) % atoms.len(), times)
        };
        let (pairs, _) = runs.as_chunks::<2>();
        // The first bit of the second byte says which half it is of.
        let of_half = |half: bool, atoms: &'static [&str]| {
            let own = pairs.iter().filter(|pair| (pair[1] & 0x80 != 0) == half);
            own.take(6).map(|pair| run(atoms, pair)).collect()
        };
        Self {
            sheet: of_half(true, SHEET),
            share: usize::from(*share) % SHARES,
            page: of_half(false, PAGE),
        }
    }

    /// The page of about `size` bytes.
    pub fn page(&self, size: usize) -> String {
        let mut number = 0;
        let mut write = |out: &mut String, atoms: &[&str], runs: &[Run], most: usize| {
            while out.len() < most && !runs.is_empty() {
                for &(atom, times) in runs {
                    for _ in 0..1_u32 << times {
                        if out.len() >= most {
                            return;
                        }
                        number += 1;
                        out.push_str(&atoms[atom].replace('N', &format!("{number:06}")));
                    }
                }
            }
        };
        let mut page = "<style>".to_owned();
        write(&mut page, SHEET, &self.sheet, size * self.share / SHARES);
        // What it left open is closed, or the sheet ends there.
        page.push_str("</style>");
        write(&mut page, PAGE, &self.page, size);
        page
    }

    /// Its message of a page of `size` bytes.
    pub fn mail(&self, size: usize) -> Vec<u8> {
        let page = self.page(size);
        format!("Content-Type: text/html; charset=utf-8\r\n\r\n{page}").into_bytes()
    }
}

impl std::fmt::Display for Crossed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named = |atoms: &[&'static str], runs: &[Run]| -> Vec<_> {
            let runs = runs.iter();
            runs.map(|&(atom, times)| (atoms[atom], 1_u32 << times))
                .collect()
        };
        let (sheet, page) = (named(SHEET, &self.sheet), named(PAGE, &self.page));
        write!(f, "{sheet:?} in {}/{SHARES}, {page:?}", self.share)
    }
}

/// What work on a page took of a processor in all, and the longest it went on without
/// asking whether to stop.
#[derive(Debug, Clone, Copy)]
pub struct Cost {
    pub all: Duration,
    pub stretch: Duration,
}

/// What reading the texts of `mail` costs.
pub fn cost_of(mail: &[u8]) -> Cost {
    let message = tabellarius_mime::read(mail);
    let looks = Looks::new();
    let start = processor::processor_time();
    let read = Content::of_while(&message, mail, &mut || looks.go_on());
    let all = processor::processor_time() - start;
    assert!(read.is_some(), "nothing stops it");
    Cost {
        all,
        stretch: looks.longest(),
    }
}

/// What making `page` safe to show costs. As in the server, the time for it ends.
pub fn cost_to_show(page: &str) -> Cost {
    let looks = Looks::new();
    let start = processor::processor_time();
    let html = Html::read_while(page, &mut || looks.go_on()).expect("nothing stops it");
    let _shown = html.clean_while(&mut BlockRemote, &mut || {
        looks.go_on_for(CONTENT_PAGE_CLEANED_IN)
    });
    let all = processor::processor_time() - start;
    Cost {
        all,
        stretch: looks.longest(),
    }
}
