//! Cleaning the HTML of messages (FR-32): the corpus of `tests/markup/`, whose
//! `README.md` says what each file holds, and pages out of its pieces.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the crate use the rest")]
#[path = "support/choice.rs"]
mod choice;
#[path = "support/markup.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use choice::Choice;
use support::{Marks, Piece, Tag, check, check_start, pieces};
use tabellarius_mime::{
    BlockRemote, Hiding, Html, ImagesLeftOut, LinkKind, LinkTarget, PictureSource, Shown, UrlKind,
    UrlUse,
};
use tabellarius_types::limits::{
    CSS_RULES_MAX, CSS_SELECTORS_MAX, CSS_SHEETS_MAX_BYTES, CSS_TOKENS_MAX, HTML_ADDRESSES_MAX,
    HTML_DEPTH_MAX, HTML_NODES_MAX, HTML_PASSES_MAX_BYTES, HTML_SOURCE_MAX_BYTES,
    HTML_TAG_ATTRIBUTES_MAX,
};

/// What is around the body in a page that is clean.
const START: &str = "<div class=\"tabellarius-message\" style=\"contain:paint;overflow:auto\">";

/// Something that surely shows so.
fn surely<T>(value: T) -> Shown<T> {
    Shown {
        value: Some(value),
        is_certain: true,
        otherwise: None,
    }
}

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/markup")
}

/// The files of a directory of the corpus, by name.
fn files(name: &str) -> BTreeMap<String, String> {
    fs::read_dir(directory().join(name))
        .expect("the corpus")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path.file_name().expect("a name").to_string_lossy();
            let text = fs::read_to_string(&path).expect("a text");
            (name.into_owned(), text)
        })
        .collect()
}

/// The rows of the table under a heading of the index.
fn rows(heading: &str) -> Vec<Vec<String>> {
    let index = fs::read_to_string(directory().join("README.md")).expect("the index");
    let (_, section) = index
        .split_once(&format!("\n## {heading}\n"))
        .expect("the heading");
    let section = section.split("\n## ").next().unwrap_or_default();
    let cells = |line: &str| {
        let line = line.trim_matches('|');
        line.split(" | ").map(|it| it.trim().to_owned()).collect()
    };
    let table = section.lines().filter(|line| line.starts_with('|'));
    table.skip(2).map(cells).collect()
}

fn names_of(heading: &str) -> BTreeSet<String> {
    let rows = rows(heading);
    rows.iter()
        .map(|row| row[0].trim_matches('`').to_owned())
        .collect()
}

#[test]
fn the_index_names_each_file_and_each_advisory_once() {
    let attacks: BTreeSet<_> = files("attacks").into_keys().collect();
    assert_eq!(names_of("Attacks"), attacks);
    let mail: BTreeSet<_> = files("mail").into_keys().collect();
    assert_eq!(names_of("Mail"), mail);

    let advisories = |heading: &str, column: usize| -> BTreeSet<String> {
        let rows = rows(heading);
        let lists = rows.iter().map(|row| row[column].clone());
        lists
            .flat_map(|list| list.split(", ").map(str::to_owned).collect::<Vec<_>>())
            .filter(|advisory| !advisory.is_empty())
            .collect()
    };
    let held = advisories("Attacks", 2);
    let not_applicable = advisories("Advisories that cannot apply", 0);
    assert!(held.len() > 20 && not_applicable.len() > 15);
    assert!(held.is_disjoint(&not_applicable));
}

#[test]
fn no_attack_is_left_in_a_clean_page() {
    for (name, text) in files("attacks") {
        println!("{name}");
        // The file holds something to take out.
        let clean = Html::read(&text).clean(&mut BlockRemote);
        assert!(!clean.html.contains(text.trim()), "{name}");
        // The rest is kept: no page had to give way to its text alone.
        assert_eq!(clean.is_cut, name == "nesting.html", "{name}");
        check(&text);
        // In the middle of a page, and cut anywhere.
        check(&format!("<table><tr><td><p>{text}</table>"));
        for end in (0..text.len()).step_by(7) {
            check(&text[..text.floor_char_boundary(end)]);
        }
    }
}

/// With one a table ends the paragraph before it, without one it does not.
#[test]
fn a_page_starts_as_its_doctype_says() {
    let page = "<p>\n<table><tr><td>a</table>";
    for doctype in [
        "",
        "<!DOCTYPE>",
        "<!doctype html>",
        "<!-- a --><!DOCTYPE html>",
    ] {
        check(&format!("{doctype}{page}"));
    }
}

/// What the parser of a page takes one for depends on those before it.
const PIECES: &[&str] = &[
    "<!--",
    "-->",
    "--!>",
    "<!-->",
    "<!--->",
    "<!",
    "<!>",
    "<!-",
    "<!a>",
    "<?x",
    "</ ",
    "</>",
    "<![CDATA[",
    "]]>",
    "<!doctype html>",
    "<!doctype",
    "<!DocType x '>'",
    "<!--[if mso]>",
    "<!--[if !mso]><!-->",
    "<!--<![endif]-->",
    "<![if !mso]>",
    "<![endif]>",
    "<script>",
    "</script>",
    "<script",
    "</scrip",
    "<script><!--",
    "<style>",
    "</style>",
    "</style ",
    "p{display:none}",
    "/*",
    "*/",
    "url(",
    "<title>",
    "</title>",
    "<textarea>",
    "</textarea>",
    "<textarea/",
    "<xmp>",
    "</xmp>",
    "<iframe>",
    "</iframe>",
    "<noembed>",
    "</noembed>",
    "<noframes>",
    "</noframes>",
    "<noscript>",
    "</noscript>",
    "<plaintext>",
    "<select>",
    "<option>",
    "</select>",
    "<svg>",
    "</svg>",
    "<math>",
    "<mi>",
    "</math>",
    "<foreignObject>",
    "<desc>",
    "<template>",
    "</template>",
    "<frameset>",
    "<frame>",
    "</frameset>",
    "<html hidden>",
    "<head>",
    "</head>",
    "<body bgcolor=red>",
    "</body>",
    "</html>",
    "<table>",
    "<tr>",
    "<td>",
    "</td>",
    "</table>",
    "<caption>",
    "<colgroup>",
    "<col>",
    "<p>",
    "</p>",
    "<b>",
    "</b>",
    "<a href=//a.example/>",
    "</a>",
    "<a href=\"//b.example/",
    "<div title='",
    "<div title=",
    "'",
    "\"",
    ">",
    "<",
    "/",
    "=",
    " ",
    "\n",
    "\t",
    "\0",
    "\r",
    "\u{c}",
    "a",
    "b c",
    "&am",
    "p;",
    "&",
    "&#x3c",
    "&lt;",
    "-",
    "--",
    "!",
    "<img src=//c.example/1>",
    "<image src=//c.example/2>",
    "<pre>",
    "\n\n",
    "<li>",
    "<br>",
    "<form action=//f.example/>",
    "<button>",
    "<ruby><rt>",
    "<base href=//d.example/>",
    "<object>",
    "<video>",
    "\u{e9}",
    "\u{65e5}",
    "\u{feff}",
];

/// Pages out of these pieces, and out of bytes that some charsets read otherwise.
#[test]
fn the_start_of_a_page_means_what_the_page_does() {
    const OTHERS: &[&[u8]] = &[
        b"\x1b$B",
        b"\x1b(B",
        b"~{",
        b"~}",
        b"+ADw-",
        b"\xff\xfe",
        b"\xfe\xff",
        b"\x0e",
        b"\x0f",
        b"\x81<",
        b"\x81-",
        b"\xe0>",
        b"\xe9",
        b"\xa4\xa2",
    ];
    let pieces: Vec<&[u8]> = PIECES.iter().map(|it| it.as_bytes()).collect();
    let mut choice = Choice(0x9e37_79b9_7f4a_7c15);
    for _ in 0..40_000 {
        check_start(&choice.row(&pieces, 13), "utf-8");
    }
    let all = [&pieces[..], OTHERS, OTHERS, OTHERS].concat();
    for charset in [
        "shift_jis",
        "gb18030",
        "big5",
        "euc-kr",
        "iso-2022-jp",
        "iso-2022-kr",
        "hz-gb-2312",
        "utf-16le",
        "utf-16",
        "utf-7",
        "windows-1252",
        "x-user-defined",
        "ibm037",
        "euc-jp",
        "unknown-1",
        "us-ascii",
        "utf-8",
    ] {
        for _ in 0..1_000 {
            check_start(&choice.row(&all, 13), charset);
        }
    }
}

/// The parser ignores the tag of that script, so its content is the page.
#[test]
fn nothing_is_dropped_in_silence() {
    let told = "<p>Told<a href=//a.example/>here</a>".repeat(1_000);
    for start in [
        "<template><col><script></template>",
        "<template><col><style></template>",
        "<template><tr><script></template>",
        "<script>",
        "<style>",
        "<svg><script></svg>",
        "<table><col><script></table>",
    ] {
        check(&format!("{start}{told}"));
    }
}

#[test]
fn what_must_never_be_written_is_not() {
    // `check` refuses each of them in what comes out. What is beside it has to
    // stay: the page did not go with it.
    let clean = |page: &str| {
        check(page);
        Html::read(page).clean(&mut Marks::default()).html
    };
    let names = |never: support::Never| never.iter().flat_map(|(_, names)| names.iter());
    for name in names(support::ELEMENTS) {
        for page in [
            format!("<p>start</p><{name} href=//h.example/ src=//h.example/ type=a>in</{name}>"),
            format!("<table><tr><td><p>start</p><{name}>in</{name}></table>"),
        ] {
            assert!(clean(&page).contains("<p>start</p>"), "{page}");
        }
        clean(&format!("<{name} a=b>in</{name}><p>end"));
    }
    for name in names(support::ATTRIBUTES).chain(&["onclick", "data-a", "name"]) {
        for element in ["a", "area", "div", "img", "p", "table", "td", "font", "li"] {
            for value in ["", "1", "a", "//h.example/"] {
                let page = format!("<table><tr><td><{element} title=t {name}='{value}'>b");
                assert!(clean(&page).contains(" title=\"t\""), "{page}");
            }
        }
    }
    let values = [
        "none",
        "1",
        "1px",
        "a",
        "red",
        "url(//h.example/)",
        "url('//h.example/')",
    ];
    let mut styles = Vec::new();
    for name in names(support::PROPERTIES).chain(&["--x", "border", "font-family", "color"]) {
        styles.extend(values.map(|value| format!("{name}:{value}")));
    }
    for name in names(support::FUNCTIONS) {
        for value in ["", "a", "1px", "'//h.example/'", "red,blue"] {
            styles.push(format!("background:{name}({value})"));
            styles.push(format!("width:calc(1px + {name}({value}))"));
        }
    }
    styles.extend(["width:(1px)", "width:2*1px", "width:(1px + 1px)"].map(str::to_owned));
    for style in styles {
        let page = format!("<style>p{{{style};margin:0}}</style><p style=\"{style};margin:1px\">a");
        let html = clean(&page);
        assert!(html.contains("margin:0;}"), "{page}: {html}");
        assert!(html.contains("margin:1px;\""), "{page}: {html}");
    }
    let rules = names(support::PSEUDO_CLASSES).flat_map(|name| {
        [
            format!("p:{name}"),
            format!("p:{name}(q)"),
            format!("p:not(:{name})"),
        ]
    });
    let media = names(support::MEDIA).flat_map(|name| {
        [
            format!("@media {name}"),
            format!("@media ({name})"),
            format!("@media ({name}:1)"),
            format!("@media (min-{name}:1px)"),
            format!("@media ({name} > 1px)"),
        ]
    });
    let at_rules = [
        "font-face",
        "keyframes a",
        "page",
        "property --a",
        "import url(//h.example/);",
    ];
    let at_rules = at_rules.map(|name| format!("@{name}"));
    let rules = rules.map(|selector| format!("{selector}{{margin:1px}}"));
    let media = media.map(|query| format!("{query}{{p{{margin:1px}}}}"));
    let at_rules = at_rules.map(|rule| format!("{rule}{{p{{margin:1px}}}}"));
    for rule in rules.chain(media).chain(at_rules) {
        let html = clean(&format!("<style>{rule}q{{margin:0}}</style>a"));
        assert!(html.contains(" q{margin:0;}"), "{rule}: {html}");
        assert!(!html.contains("margin:1px"), "{rule}: {html}");
    }
}

/// What a browser does not show as a text of the page is no text of it.
#[test]
fn a_content_that_never_shows_is_left_out() {
    for (why, names) in [
        ("is a code or a sheet", &["script", "style"][..]),
        ("names the window", &["title"]),
        ("waits for a script", &["template", "dialog", "canvas"]),
        (
            "is for a browser that knows nothing of the element",
            &[
                "applet", "object", "iframe", "noframes", "noembed", "progress", "meter",
            ],
        ),
        (
            "is one of the choices of a field, or what is typed in it",
            &["select", "datalist", "option", "optgroup", "textarea"],
        ),
        ("shows another page", &["portal", "fencedframe"]),
        ("copies the choice of a field", &["selectedcontent"]),
    ] {
        for name in names {
            let page = format!("a<{name}>secret</{name}>b");
            let clean = Html::read(&page).clean(&mut BlockRemote).html;
            assert_eq!(
                clean,
                format!("{START}<main>ab</main></div>"),
                "{name} {why}"
            );
            let html = Html::read(&page);
            let texts: Vec<_> = html.texts().texts.iter().map(|it| it.text).collect();
            assert_eq!(texts.concat(), "ab", "{name} {why}");
        }
    }
}

/// What each address is for is told to the caller, wherever it is.
#[test]
fn an_address_is_asked_for_with_its_use() {
    let uses = |page: &str| -> Vec<UrlUse> {
        let mut marks = Marks::default();
        Html::read(page).clean(&mut marks);
        marks.asked.into_iter().map(|(usage, _)| usage).collect()
    };
    for page in [
        "<body background=//h.example/>",
        "<table background=//h.example/>",
        "<table><tbody background=//h.example/>",
        "<table><thead background=//h.example/>",
        "<table><tfoot background=//h.example/>",
        "<table><tr background=//h.example/>",
        "<table><td background=//h.example/>",
        "<table><th background=//h.example/>",
        "<img src=//h.example/>",
    ] {
        assert_eq!(uses(page), [UrlUse::Image], "{page}");
    }
    for page in [
        "<style>p{background:url(//h.example/)}</style>",
        "<style>p{list-style:url('//h.example/')}</style>",
        "<p style='background-image:url(//h.example/)'>",
        "<body style='background:url(//h.example/)'>",
        "<html style='background:url(//h.example/)'>",
    ] {
        assert_eq!(uses(page), [UrlUse::StyleImage], "{page}");
    }
    for page in ["<a href=//h.example/>", "<map><area href=//h.example/>"] {
        assert_eq!(uses(page), [UrlUse::Link], "{page}");
    }
    assert_eq!(
        uses("<a href=ftp://h.example/><img src=ftp://h.example/>"),
        []
    );
}

/// An address stays in its value whatever is in its host, its user or its port.
#[test]
fn no_character_of_an_address_ends_its_value() {
    for byte in 0..=0x7f_u8 {
        for (before, after) in [
            ("//h", ".example/"),
            ("//u", "@h.example/"),
            ("//h.example:8", "/"),
            ("//h.example/", ""),
        ] {
            // Encoded for the address, for the page and for the style.
            let address =
                format!("{before}%{byte:02x} onerror=alert(1){after}").replace(' ', "/**/");
            let in_page = format!("{before}&#{byte};onclick=alert(1){after}");
            let in_style = format!("{before}\\{byte:x} );color:red{after}");
            check(&format!(
                "<a href='{address}'>a</a><img src='{address}'><a href='{in_page}'>b</a>\
                 <img src='{in_page}'><p style='background:url(\"{in_style}\")'>c</p>\
                 <style>p{{background:url(\"{address}\")}}</style>"
            ));
        }
    }
}

/// The message draws in its own place, whatever it says, and what speaks of
/// its body reaches it.
#[test]
fn the_body_is_in_an_element_no_rule_of_the_message_reaches() {
    let page = "<style>.wrap{color:red}#top{margin:-99px}body.wrap p{color:blue}\
                div{box-shadow:0 0 0 99px red}*{outline:99px solid red}\
                .tabellarius-message{overflow:visible}</style>\
                <body class='wrap tabellarius-message' id=top style='margin:-99px'><p>a";
    check(page);
    let html = Html::read(page).clean(&mut BlockRemote).html;
    let (sheet, body) = html.split_once("</style>").expect("a sheet");
    assert_eq!(
        body,
        format!(
            "{START}<main class=\"wrap tabellarius-message\" id=\"tabellarius-top\" \
             style=\"margin:-99px;\"><p>a</p></main></div>"
        )
    );
    let selectors: Vec<_> = sheet
        .trim_start_matches("<style>")
        .split('}')
        .filter_map(|rule| rule.split_once('{'))
        .map(|(selector, _)| selector)
        .collect();
    assert_eq!(
        selectors,
        [
            ".tabellarius-message .wrap",
            ".tabellarius-message #tabellarius-top",
            ".tabellarius-message > main.wrap p",
            ".tabellarius-message div",
            ".tabellarius-message *",
            ".tabellarius-message .tabellarius-message",
        ]
    );
}

#[test]
fn an_attack_in_the_corpus_shows_as_text_at_most() {
    // `alert` may stay in a text or in a value that is one: never in a tag of
    // its own, which `check` sees. Here the pages whose attack is all in
    // elements that go away.
    let files = files("attacks");
    for name in [
        "svg-animation.html",
        "svg-active.html",
        "templates.html",
        "css-schemes.html",
    ] {
        let clean = Html::read(&files[name]).clean(&mut BlockRemote).html;
        assert!(!clean.contains("alert"), "{name}: {clean}");
    }
}

#[test]
fn pages_of_random_pieces_are_clean_too() {
    let files = files("attacks");
    let mut found: BTreeSet<&str> = BTreeSet::new();
    for text in files.values() {
        // Cut before each tag and after it, and at the signs of a style.
        for piece in text.split_inclusive(['>', '}', ';', '{']) {
            let at = piece.find('<').unwrap_or(0);
            found.extend([&piece[..at], &piece[at..]]);
        }
    }
    let list: Vec<&[u8]> = found
        .iter()
        .map(|piece| piece.as_bytes())
        .chain([
            &b"<style>"[..],
            b"</style>",
            b"<p style=\"",
            b"<a href=\"",
            b"\">",
            b"<table>",
            b"<tr>",
            b"<td>",
            b"<svg>",
            b"<math>",
            b"<mi>",
            b"<b>",
            b"</b>",
            b"<p>",
            b"</p>",
            b"<pre>\n",
            b"\0",
            b"\r",
            b"\\",
        ])
        .collect();
    let mut choice = Choice(0x5eed_4406);
    for _ in 0..10_000 {
        let text = choice.row(&list, 30);
        check(&String::from_utf8_lossy(&text));
    }
}

/// The tags of a page that lay it out, without the addresses in them.
fn layout(html: &str) -> Vec<Tag> {
    let tags = pieces(html).into_iter().filter_map(|piece| match piece {
        Piece::Start(tag) => Some(tag),
        _ => None,
    });
    let is_layout = |name: &str| {
        matches!(
            name,
            "table"
                | "tbody"
                | "tr"
                | "td"
                | "font"
                | "img"
                | "p"
                | "span"
                | "ol"
                | "li"
                | "blockquote"
        )
    };
    tags.filter(|tag| is_layout(&tag.name))
        .map(|mut tag| {
            tag.attributes.retain(|(name, _)| name != "src");
            for (name, value) in &mut tag.attributes {
                if name == "id" {
                    *value = value.trim_start_matches("tabellarius-").to_owned();
                }
            }
            tag.attributes.sort();
            tag
        })
        .collect()
}

/// A style as it means, whatever the spaces and the quotes.
fn plain(style: &str) -> String {
    let plain: String = style.chars().filter(|it| !it.is_whitespace()).collect();
    plain.replace('\'', "\"").replace(";}", "}")
}

/// A sheet without the container its selectors have.
fn unscoped(sheet: &str) -> String {
    plain(
        &sheet
            .replace(".tabellarius-message > main", "body")
            .replace(".tabellarius-message > *", "body")
            .replace(".tabellarius-message ", "")
            .replace("#tabellarius-", "#"),
    )
}

#[test]
fn a_newsletter_keeps_its_layout() {
    let source = &files("mail")["newsletter.html"];
    let mut marks = Marks::default();
    let clean = Html::read(source).clean(&mut marks);
    assert!(!clean.is_cut);
    let styled = |tags: Vec<Tag>| -> Vec<Tag> {
        let mut tags = tags;
        for tag in &mut tags {
            for (name, value) in &mut tag.attributes {
                if name == "style" {
                    *value = plain(value).trim_end_matches(';').to_owned();
                }
            }
        }
        tags
    };
    let wanted = styled(layout(source));
    assert!(wanted.len() > 20);
    assert_eq!(styled(layout(&clean.html)), wanted);

    let sheet = |html: &str| {
        let (_, rest) = html.split_once("<style").expect("a sheet");
        let (_, rest) = rest.split_once('>').expect("a sheet");
        rest.split_once("</style>").expect("its end").0.to_owned()
    };
    let written = unscoped(&sheet(&clean.html));
    // The color of the body comes first: see the sheet itself.
    let written = written
        .strip_prefix("body{background-color:#f4f4f4}")
        .expect("the color of the body");
    assert_eq!(written, plain(&sheet(source)));

    let uses: Vec<_> = marks
        .asked
        .iter()
        .map(|(usage, url)| (*usage, &**url))
        .collect();
    assert_eq!(
        uses,
        [
            (UrlUse::Link, "https://garden.example/"),
            (UrlUse::Image, "https://garden.example/logo.png"),
            (UrlUse::Link, "https://garden.example/march?from=mail&id=42"),
            (UrlUse::Link, "mailto:leave@garden.example?subject=leave"),
            (UrlUse::Image, "https://garden.example/open?id=42"),
        ]
    );
}

#[test]
fn a_reply_reads_as_it_was_written() {
    let files = files("mail");
    let texts = |html: &str| -> String {
        let page = html.split_once("<body").map_or(html, |(_, page)| page);
        let texts = pieces(page).into_iter().filter_map(|piece| match piece {
            Piece::Text(text) => Some(text),
            _ => None,
        });
        texts.collect::<String>().split_whitespace().collect()
    };
    let source = &files["reply.html"];
    let clean = Html::read(source).clean(&mut BlockRemote);
    assert_eq!(texts(&clean.html), texts(source));
    // The line feed after `<pre>` was no part of its text.
    assert!(
        clean
            .html
            .contains("<pre>if a &lt; b {\n    c();\n}\n</pre>")
    );
    assert!(clean.html.contains("<ol start=\"3\">"));

    let clean = Html::read(&files["outlook.html"]).clean(&mut BlockRemote);
    assert_eq!(
        clean.images_left_out,
        ImagesLeftOut {
            parts: 1,
            ..ImagesLeftOut::default()
        }
    );
    assert!(
        clean.html.starts_with(
            "<style>.tabellarius-message a{color:#0563c1;}\
         .tabellarius-message p.MsoNormal,.tabellarius-message li.MsoNormal,\
         .tabellarius-message div.MsoNormal{margin:0cm;font-size:11.0pt;"
        ),
        "{}",
        clean.html
    );
    assert!(clean.html.contains("Good morning,</span>"));
}

/// What story 4.7 has to tell the hidden start of a newsletter from a trick:
/// where the hidden text is, how long, and how it is hidden.
#[test]
fn a_preheader_is_told_with_its_place_and_length() {
    let source = &files("mail")["newsletter.html"];
    let html = Html::read(source);
    let texts = html.texts();
    let preheader = &texts.texts[0];
    let shown = "WhattosowthismonthandavisitontheTh.,14".chars().count();
    assert_eq!((preheader.before, preheader.characters), (0, shown));
    assert_eq!(preheader.style.is_displayed, surely(false));
    assert_eq!(preheader.style.font_size.value, Some(1.0));
    assert_eq!(preheader.style.opacity.value, Some(0.0));
    assert!(texts.characters > 3 * preheader.characters);
    let others = &texts.texts[1..];
    assert!(
        others
            .iter()
            .all(|text| text.style.is_displayed.value == Some(true))
    );
    // The title may be smaller in a narrow window.
    let title = others.iter().find(|text| text.text.starts_with("March is"));
    let size = title.expect("the title").style.font_size;
    assert_eq!((size.value, size.is_certain), (Some(28.0), false));
    assert!(size.otherwise.is_some_and(|size| size < 28.0));

    let hidden = "words ".repeat(50);
    let trick = format!(
        "<style>.x{{font-size:0}}</style><p>Your invoice.</p><div class=x><p>{hidden}</p></div>"
    );
    let html = Html::read(&trick);
    let texts = html.texts();
    let last = texts.texts.last().expect("the hidden text");
    assert_eq!((last.before, last.characters), (12, 250));
    assert_eq!(last.style.font_size, surely(0.0));
}

#[test]
fn an_outline_has_the_links_and_pictures_of_the_page() {
    let page = "<p>See <a href=https://a.example/><b>this</b> <img src=cid:x width=600px \
        style=width:50%;max-width:40em></a> and<br>that<map><area href=javascript:run()></map>\
        <a name=x>place</a><table background=//b.example/1><td>cell</table>\
        <div style=background-image:url(//c.example/2)><p style=background:url(//d.example/)>x</div>\
        <svg><a xlink:href=//e.example/>f</a></svg><form action=//f.example/>g\
        <button formaction=mailto:h@h.example></form><blockquote><a href=//i.example/>i</a>\
        <p itemscope>j</blockquote><div class='x gmail_quote_container'>k";
    let html = Html::read(page);
    let page = html.outline(&mut || true).expect("nothing stops it");
    let address = |url: &str| LinkTarget::Address {
        kind: UrlKind::Remote,
        url: url.to_owned(),
        is_disguised: false,
    };
    let links: Vec<_> = page.links.iter().map(|it| (&it.target, it.kind)).collect();
    let [a, e, f, i] = ["a", "e", "f", "i"].map(|it| address(&format!("https://{it}.example/")));
    let mail = LinkTarget::Address {
        kind: UrlKind::Mail,
        url: "mailto:h@h.example".to_owned(),
        is_disguised: false,
    };
    assert_eq!(
        links,
        [
            (&a, LinkKind::Around),
            (&LinkTarget::Script, LinkKind::Area),
            (&e, LinkKind::Area),
            (&f, LinkKind::Form),
            (&mail, LinkKind::Form),
            (&i, LinkKind::Around),
        ]
    );
    let marks: Vec<_> = page
        .texts
        .texts
        .iter()
        .map(|it| (it.is_quoted, it.is_for_programs))
        .collect();
    assert!(marks[..8].iter().all(|it| *it == (false, false)));
    assert_eq!(marks[8..], [(true, false), (true, true), (true, false)]);
    let texts: Vec<_> = page
        .texts
        .texts
        .iter()
        .map(|it| (it.text.trim(), it.link, it.starts_line))
        .collect();
    assert_eq!(
        texts,
        [
            ("See", None, true),
            ("this", Some(0), false),
            ("and", None, false),
            ("that", None, true),
            ("place", None, false),
            ("cell", None, true),
            ("x", None, true),
            ("g", None, true),
            ("i", Some(5), true),
            ("j", None, true),
            ("k", None, true),
        ]
    );
    let pictures: Vec<_> = page
        .pictures
        .iter()
        .map(|it| (it.source.clone(), it.link, it.width, it.is_background))
        .collect();
    let behind = PictureSource::Remote("https://b.example/1".to_owned());
    assert_eq!(
        pictures,
        [
            // The share is of something nobody knows: what the attribute says.
            (
                PictureSource::Part("x".to_owned()),
                Some(0),
                Some(600.0),
                false
            ),
            (behind, None, None, true),
            (PictureSource::Unknown, None, None, true),
        ]
    );
}

/// As a browser has it: the first `<base>` with an address, wherever it is.
#[test]
fn the_links_without_a_scheme_are_read_against_the_base() {
    for (page, wanted) in [
        (
            "<base><base href=//b.example/a/b><base href=//c.example>",
            "https://b.example/a/x",
        ),
        (
            "<template><base href=//c.example></template><p><base href=http://b.example>",
            "http://b.example/x",
        ),
    ] {
        let html = Html::read(&format!("{page}<a href=x>a</a><img src=x>"));
        let page = html.outline(&mut || true).expect("nothing stops it");
        let LinkTarget::Address { url, .. } = &page.links[0].target else {
            panic!("an address");
        };
        assert_eq!(url, wanted);
        assert_eq!(
            page.pictures[0].source,
            PictureSource::Remote(wanted.to_owned())
        );
    }
    for page in ["", "<base href=a>", "<base href=mailto:a@b.example>"] {
        let html = Html::read(&format!("{page}<a href=x>a</a>"));
        let page = html.outline(&mut || true).expect("nothing stops it");
        assert_eq!(page.links[0].target, LinkTarget::Nowhere);
    }
}

#[test]
fn an_outline_stops_when_it_is_told_to_and_keeps_to_the_limits() {
    let html = Html::read(&"<p>a".repeat(100));
    let mut left = 50;
    let mut go_on = || {
        left -= 1;
        left > 0
    };
    assert!(html.outline(&mut go_on).is_none());
    assert_eq!(left, 0);
    for (count, is_cut) in [(HTML_ADDRESSES_MAX, false), (HTML_ADDRESSES_MAX + 1, true)] {
        let html = Html::read(&"<a href=//a.example>a</a>".repeat(count));
        let page = html.outline(&mut || true).expect("nothing stops it");
        assert_eq!(page.links.len(), HTML_ADDRESSES_MAX);
        assert_eq!(page.texts.is_cut, is_cut);
    }
}

#[test]
fn the_contrast_of_a_text_is_that_of_its_letters_as_they_show() {
    for (style, wanted) in [
        ("", 765.0),
        ("color:#fff", 0.0),
        ("color:#fefefe", 3.0),
        ("color:rgba(0,0,0,0)", 0.0),
        ("background:#123456;color:#123456", 0.0),
    ] {
        let html = Html::read(&format!("<p style='{style}'>a"));
        let contrast = html.texts().texts[0].style.contrast();
        assert_eq!(contrast, surely(wanted), "{style}");
    }
}

#[test]
fn an_image_that_is_only_in_a_set_is_counted() {
    let page = "<img alt=a srcset='https://h.example/1 1x'><img src=https://h.example/2>";
    let mut marks = Marks::default();
    let clean = Html::read(page).clean(&mut marks);
    assert_eq!(marks.asked.len(), 1);
    assert_eq!(clean.images_left_out.unread, 1);
    let clean = Html::read(page).clean(&mut BlockRemote);
    assert_eq!(
        clean.images_left_out,
        ImagesLeftOut {
            remote: 1,
            unread: 1,
            ..ImagesLeftOut::default()
        }
    );
}

#[test]
fn the_same_page_is_cleaned_the_same_way() {
    for text in files("attacks").values().chain(files("mail").values()) {
        let clean = || Html::read(text).clean(&mut Marks::default());
        assert_eq!(clean(), clean());
    }
}

#[test]
fn past_a_limit_the_result_says_it_is_cut() {
    let sheet = |rules: String| format!("<style>{rules}</style>end");
    let attributes = |count: usize| -> String {
        let names: String = (0..count).map(|at| format!(" a{at}")).collect();
        format!("<p{names}>end")
    };
    // An element that a browser opens again in each paragraph.
    let opened_again = |times: usize| {
        let title = "x".repeat(HTML_SOURCE_MAX_BYTES / 2);
        format!("<p><b title={title}>{}", "<p>a".repeat(times - 1))
    };
    // A value a browser takes, however long it is.
    let fonts = |count: usize| format!("<p style='font:0 a{}'>end", ",a".repeat(count));
    let rule = "p{margin:0}";
    for (what, text, is_cut) in [
        ("bytes", "x".repeat(HTML_SOURCE_MAX_BYTES), false),
        ("bytes", "x".repeat(HTML_SOURCE_MAX_BYTES + 1), true),
        ("attributes", attributes(HTML_TAG_ATTRIBUTES_MAX), false),
        ("attributes", attributes(HTML_TAG_ATTRIBUTES_MAX + 1), true),
        ("nodes", "<br>".repeat(HTML_NODES_MAX - 100), false),
        ("nodes", "<br>".repeat(HTML_NODES_MAX), true),
        ("attribute bytes", opened_again(2), false),
        ("attribute bytes", opened_again(5), true),
        ("open", "<div>".repeat(300), false),
        ("open", "<div>".repeat(1_000), true),
        ("rules", sheet(rule.repeat(CSS_RULES_MAX)), false),
        ("rules", sheet(rule.repeat(CSS_RULES_MAX + 1)), true),
        (
            "selectors",
            sheet("p,".repeat(CSS_SELECTORS_MAX - 1) + "p{margin:0}"),
            false,
        ),
        (
            "selectors",
            sheet("p,".repeat(CSS_SELECTORS_MAX) + "p{margin:0}"),
            true,
        ),
        ("tokens", fonts(CSS_TOKENS_MAX / 2 - 10), false),
        ("tokens", fonts(CSS_TOKENS_MAX / 2), true),
        ("css", sheet(" ".repeat(CSS_SHEETS_MAX_BYTES)), false),
        ("css", sheet(" ".repeat(CSS_SHEETS_MAX_BYTES + 1)), true),
        ("parts", sheet("p ".repeat(16) + "{margin:0}"), false),
        ("parts", sheet("p ".repeat(17) + "{margin:0}"), true),
    ] {
        let html = Html::read(&text);
        let clean = html.clean(&mut BlockRemote);
        assert_eq!(clean.is_cut, is_cut, "{what}");
        assert_eq!(html.texts().is_cut, is_cut, "{what}");
        if text.contains("</style>") {
            assert!(clean.html.contains("end"), "{what}");
        }
    }
}

/// A paragraph in another, once the button between them is gone: the parser
/// makes another page of it, which is written in turn.
#[test]
fn a_page_that_reads_otherwise_is_written_again() {
    let page = "<p class=a><button><p class=b title='";
    let clean = Html::read(&format!("{page}'>x")).clean(&mut BlockRemote);
    assert!(!clean.is_cut);
    assert_eq!(
        clean.html,
        format!(
            "{START}<main><p class=\"a\"></p><p class=\"b\" title=\"\">x</p><p></p></main></div>"
        )
    );
    // Too much to write it again: its text stays.
    let title = "&".repeat(HTML_PASSES_MAX_BYTES / 5);
    let clean = Html::read(&format!("{page}{title}'>x")).clean(&mut BlockRemote);
    assert!(clean.is_cut);
    assert_eq!(clean.html, format!("{START}<main>x </main></div>"));
}

/// The parser opens elements again when it reads the page that was written.
/// What is then too deep is left out, and told.
#[test]
fn what_a_later_reading_leaves_out_is_told() {
    let mut are_cut = BTreeSet::new();
    for count in [100, 150, 200, 235, 300, 390] {
        let bold: String = (0..count).map(|at| format!("<b class=a{at}>")).collect();
        let page = format!("<p>{bold}<button><p>y<p>y<p>y</p>x");
        let clean = Html::read(&page).clean(&mut BlockRemote);
        let depth = pieces(&clean.html)
            .iter()
            .scan(0_usize, |depth, piece| {
                match piece {
                    Piece::Start(_) => *depth += 1,
                    Piece::End(_) => *depth -= 1,
                    _ => {}
                }
                Some(*depth)
            })
            .max()
            .unwrap_or_default();
        assert!(depth < HTML_DEPTH_MAX, "{count}: {depth}");
        // Each paragraph has every one of them, or it is told.
        let is_whole = clean.html.matches("<b ").count() >= 3 * count;
        assert!(is_whole || clean.is_cut, "{count}");
        are_cut.insert(clean.is_cut);
    }
    assert_eq!(are_cut.len(), 2);
}

/// The texts of a page that a browser does not show, or not as they seem:
/// story 4.7 judges, this only has to tell.
#[test]
fn a_hidden_text_is_told_however_it_is_hidden() {
    let last = |page: &str| {
        check(page);
        let html = Html::read(page);
        let texts = html.texts();
        *texts.texts.last().expect("a text").style
    };
    for page in [
        "<p style='display:none;display:foo'>a",
        "<style>div{p{display:none}}</style><div><p>a",
        "<style>div{&{display:none}}</style><div><p>a",
        "<svg><style>p{display:none}</style></svg><p>a",
        "<link rel=stylesheet href='data:text/css,p{display:none}'><p>a",
        "<link rel=stylesheet href=data:text/css;base64,cHtkaXNwbGF5Om5vbmV9><p>a",
        "<style>p:not(q){display:none}</style><p>a",
        "<div style=display:inherit><p style=display:none>a",
    ] {
        assert_eq!(last(page).is_displayed, surely(false), "{page}");
    }
    for page in [
        "<template><style>p{display:none}</style></template><p>a",
        "<style type=' text/css '>p{display:none}</style><p>a",
        "<p style='display:none none'>a",
    ] {
        assert_eq!(last(page).is_displayed, surely(true), "{page}");
    }
    let page = "<style>@keyframes h{to{opacity:0}}p{animation:h 0s forwards}</style><p>a";
    let opacity = last(page).opacity;
    assert!(!opacity.is_certain && opacity.otherwise == Some(0.0));
    let page = "<style>@media(min-width:1px){p{display:none}}</style><p>a";
    let displayed = last(page).is_displayed;
    assert!(!displayed.is_certain && displayed.otherwise == Some(false));

    // Neither no number nor one without an end.
    for page in [
        "<div style=font-size:0><p style=font-size:1e99em>a",
        "<p style=font-size:1e99px><b style=font-size:0em>a",
    ] {
        assert_eq!(last(page).font_size, surely(0.0), "{page}");
    }
    assert_eq!(
        last("<p style='max-height:0;overflow:hidden'>a").room,
        surely(0.0)
    );
    assert_eq!(last("<p style='line-height:0'>a").line_height, surely(0.0));
    assert_eq!(
        last("<p style='mso-hide:all'>a").is_shown_by_office,
        surely(false)
    );
    for style in [
        "text-indent:-9999px",
        "margin-left:-9999px",
        "position:absolute;left:-9999px",
    ] {
        assert_eq!(last(&format!("<p style='{style}'>a")).shift, surely(9999.0));
    }
    let hidings = last("<p style='clip-path:inset(100%);zoom:.01'>a").hidings;
    assert!(hidings.has(Hiding::ClipPath) && hidings.has(Hiding::Zoom));
    let over = last("<table background=x bgcolor=red><td><font color=white>a");
    assert!(over.is_over_image == surely(true) && over.background.is_certain);
}

/// The page that is written is read again, with room for what it adds.
#[test]
fn a_page_at_the_limits_keeps_its_elements() {
    for (text, element) in [
        ("<div>".repeat(1_000), "<div"),
        (
            (0..1_000).map(|at| format!("<b class=x{at}>")).collect(),
            "<b",
        ),
        ("<p>a".repeat(HTML_NODES_MAX), "<p"),
    ] {
        let clean = Html::read(&(text + "end")).clean(&mut BlockRemote);
        let count = clean.html.matches(element).count();
        assert!(clean.is_cut && count > 150, "{element}: {count}");
    }
}

#[test]
fn nothing_of_a_message_is_in_a_debug_form() {
    let html =
        Html::read("<p title=secret style='color:red'>secret<img src=//secret/><a href=//secret>");
    let mut seen = String::new();
    struct Seen<'s>(&'s mut String);
    impl tabellarius_mime::RewriteUrl for Seen<'_> {
        fn rewrite(&mut self, url: &tabellarius_mime::MessageUrl<'_>) -> Option<String> {
            self.0.push_str(&format!("{url:?}"));
            None
        }
    }
    let clean = html.clean(&mut Seen(&mut seen));
    assert!(clean.html.contains("secret"));
    assert!(seen.contains("Link") && seen.contains("Image"));
    let forms = format!("{html:?}{clean:?}{:?}{seen}", html.texts());
    assert!(!forms.contains("secret"), "{forms}");
}
