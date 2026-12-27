//! The pages the cost of reading HTML is measured on, here and in the spam
//! filter.

use tabellarius_types::limits::{
    CSS_RULES_MAX, CSS_SELECTORS_MAX, CSS_SHEETS_MAX_BYTES, HTML_OPEN_MAX, HTML_SOURCE_MAX_BYTES,
    HTML_TAG_ATTRIBUTES_MAX,
};

/// `start` followed by `piece` as often as it fits in `size` bytes.
pub fn filled(start: &str, piece: &str, size: usize) -> String {
    start.to_owned() + &piece.repeat(size.saturating_sub(start.len()) / piece.len())
}

/// `start` followed by pieces that all differ.
pub fn numbered(start: &str, size: usize, piece: impl Fn(usize) -> String) -> String {
    let mut page = start.to_owned();
    for at in 0.. {
        let piece = piece(at);
        if page.len() + piece.len() > size {
            break;
        }
        page.push_str(&piece);
    }
    page
}

/// A sheet of its share of `size`, then `page` in the rest.
fn styled(size: usize, sheet: impl Fn(usize) -> String, page: &str) -> String {
    let share = CSS_SHEETS_MAX_BYTES / (HTML_SOURCE_MAX_BYTES / size);
    let start = format!("<style>{}</style>", sheet(share));
    filled(&start, page, size)
}

/// Elements as deep as they are kept, each with this tag.
fn deep(tag: impl Fn(usize) -> String) -> String {
    (0..HTML_OPEN_MAX / 2 - 40).map(tag).collect()
}

/// Bold in a quarter of `size` at most, each with an attribute the filter reads:
/// no two are the same, so the parser opens every one again.
fn kept_bold(size: usize) -> String {
    let most = HTML_OPEN_MAX / 2 - 40;
    let bold = |at| format!("<b id={at:x}>");
    let mut all = String::new();
    for tag in (0..most).map(bold) {
        if all.len() + tag.len() > size / 4 {
            break;
        }
        all.push_str(&tag);
    }
    all
}

/// Such bold under a sheet of `rule`, half of the page.
fn bold_under(rule: &str, size: usize) -> String {
    let sheet = filled("", rule, CSS_SHEETS_MAX_BYTES.min(size / 2));
    let start = format!("<style>{sheet}</style><p>{}", kept_bold(size));
    filled(&start, "<p>a", size)
}

fn color(at: usize) -> String {
    format!("color:#{at:06x};")
}

fn attributes(count: usize) -> String {
    (0..count).map(|at| format!(" a{at}=b")).collect()
}

/// A page by its name, and how to make one of a size.
pub type Shape = (&'static str, fn(usize) -> String);

/// Pages of about the size asked for: ordinary ones, then what costs the
/// parser, the filter and the cascade the most for its size.
pub const SHAPES: &[Shape] = &[
    ("newsletters, one after the other", |size| {
        filled("", include_str!("../markup/mail/newsletter.html"), size)
    }),
    ("a text", |size| {
        filled("", "an ordinary line of text\n", size)
    }),
    ("an image in the page", |size| {
        filled("<img src=\"data:image/png;base64,", "iVBORw0K", size - 2) + "\">"
    }),
    ("elements never closed", |size| filled("", "<div>", size)),
    ("elements closed", |size| filled("", "<p>a</p>", size)),
    ("the shortest elements", |size| filled("", "<p>", size)),
    ("elements as deep as they are kept", |size| {
        filled(&deep(|_| "<div>".to_owned()), "<p>a", size)
    }),
    ("bold in bold", |size| filled("", "<b>", size)),
    ("bold that differs", |size| {
        numbered("", size, |at| format!("<b class={at}>"))
    }),
    ("bold opened again in each paragraph", |size| {
        filled(&deep(|at| format!("<b class={at}>")), "<p>a", size)
    }),
    ("much bold opened again in many paragraphs", |size| {
        // The most elements a short page can have.
        let bold = numbered("", size.min(8_000) / 2, |at| format!("<b {at:x}>"));
        filled(&bold, "<p>", size)
    }),
    (
        "much bold with a title opened again in many paragraphs",
        |size| {
            let title = "x".repeat(size.min(16_000) / 4);
            let bold = numbered("", size.min(8_000) / 4, |at| format!("<b {at:x}>"));
            filled(&format!("<p><b title={title}>{bold}"), "<p>", size)
        },
    ),
    (
        "as much bold as is kept opened again in each paragraph",
        |size| filled(&format!("<p>{}", kept_bold(size)), "<p>a", size),
    ),
    ("bold opened again under rules in rules", |size| {
        bold_under("p{q &,&{color:red}", size)
    }),
    ("bold opened again under the shortest rules", |size| {
        bold_under("p{color:red}", size)
    }),
    ("bold opened again under a sheet of blocks", |size| {
        bold_under("a{", size)
    }),
    ("bold opened again under addresses in a sheet", |size| {
        bold_under("p{background:url(//a/)}", size)
    }),
    ("a long title opened again in each paragraph", |size| {
        let title = "x".repeat(size / 2);
        filled(&format!("<p><b title={title}>"), "<p>a", size)
    }),
    ("a long style opened again in each paragraph", |size| {
        let style = "color:red;".repeat(size / 20);
        filled(&format!("<p><b style={style}>"), "<p>a", size)
    }),
    (
        "a style and classes opened again in each paragraph",
        |size| {
            let classes: String = (0..50).map(|at| format!(" a{at}")).collect();
            let start = deep(|at| format!("<b class='{at}{classes}' style='color:red;margin:0'>"));
            filled(&start, "<p>a", size)
        },
    ),
    ("bold closed under what is open", |size| {
        filled(&deep(|at| format!("<b class={at}>")), "<b></b>", size)
    }),
    ("bold closed around a block", |size| {
        filled(&deep(|_| "<div>".to_owned()), "<b><p></b>", size)
    }),
    ("links in links", |size| {
        filled("", "<a href=//h.example/>a<div>", size)
    }),
    ("fonts with every attribute", |size| {
        numbered(&deep(|_| "<div>".to_owned()), size, |at| {
            format!("<p><font color=red face={at} size=1 title={at}>")
        })
    }),
    ("text moved out of a table", |size| {
        filled("<table>", "a<b>", size)
    }),
    ("elements moved out of deep tables", |size| {
        filled(&"<table><tr><td>".repeat(90), "<table>a<br>", size)
    }),
    ("end tags of nothing", |size| {
        filled(&deep(|_| "<div>".to_owned()), "</x>", size)
    }),
    ("end tags of paragraphs", |size| {
        filled(&deep(|_| "<div>".to_owned()), "</p>", size)
    }),
    ("tables", |size| filled("", "<table><td>", size)),
    ("options", |size| filled("<select>", "<option>", size)),
    ("elements of SVG", |size| filled("<svg>", "<a>", size)),
    ("a tag of as many attributes as are read", |size| {
        filled(
            "",
            &format!("<p{}>", attributes(HTML_TAG_ATTRIBUTES_MAX)),
            size,
        )
    }),
    ("one tag of attributes", |size| {
        numbered("<p", size, |at| format!(" a{at}"))
    }),
    ("the start of a tag, over and over", |size| {
        filled("", "<a ", size)
    }),
    ("a comment", |size| filled("<!--", "<a b=\"'", size)),
    ("comments", |size| filled("", "<!---->", size)),
    ("characters by name", |size| filled("", "&amp;", size)),
    ("a name that is none", |size| filled("", "&", size)),
    ("a text that is escaped", |size| filled("", "\"", size)),
    ("a value that is escaped", |size| {
        filled("<p title='", "\"", size - 2) + "'>"
    }),
    ("a page that is written twice", |size| {
        // The button goes away, and a paragraph is in another one.
        filled("<p><button><p>", "&", size * 2 / 5)
    }),
    ("a page too large to be written twice", |size| {
        filled("<p><button><p title='", "\"", size - 2) + "'>"
    }),
    ("spaces of a list of classes", |size| {
        filled("<p class='", " a", size - 2) + "'>"
    }),
    ("styles in attributes", |size| {
        filled("", "<p style='color:red;margin:0'>a", size)
    }),
    ("one long style in an attribute", |size| {
        filled("<p style='", "color:red;", size - 3) + "'>a"
    }),
    ("the shortest rules", |size| {
        styled(size, |size| filled("", "p{color:red}", size), "<p>a")
    }),
    (
        "as many rules as are read, each for every element",
        |size| {
            let count = CSS_RULES_MAX / (HTML_SOURCE_MAX_BYTES / size);
            styled(size, |_| "*{color:red}".repeat(count), "<p>a")
        },
    ),
    ("rules that look at every parent", |size| {
        let rules = "q p p p p p p p p{color:red}";
        let start = format!(
            "<style>{}</style>{}",
            rules.repeat(1_000),
            deep(|_| "<p><font>".into())
        );
        filled(&start, "<p>a", size)
    }),
    ("rules that try every way up", |size| {
        let rules = "q div div div div div div *{color:red}";
        let start = format!("<style>{rules}</style>{}", deep(|_| "<div>".into()));
        filled(&start, "<p>a", size)
    }),
    ("rules that look at every sibling", |size| {
        styled(size, |_| "q~p~p~p{color:red}".to_owned(), "<p>a")
    }),
    ("classes that a rule names", |size| {
        let sheet = |size| numbered("", size, |at| format!(".a{at}{{color:red}}"));
        let classes: String = (0..500).map(|at| format!(" a{at}")).collect();
        styled(size, sheet, &format!("<p class='{classes}'>a"))
    }),
    ("a sheet of brackets", |size| {
        styled(size, |size| "(".repeat(size), "<p>a")
    }),
    ("a sheet of blocks", |size| {
        styled(size, |size| "a{".repeat(size / 2), "<p>a")
    }),
    ("a sheet of conditions", |size| {
        styled(size, |size| filled("", "@media print{", size), "<p>a")
    }),
    ("a long condition around others", |size| {
        let sheet = |size: usize| {
            let long = "(width:1px),".repeat(size / 24);
            filled(
                &format!("@media {long}print{{"),
                "@media all{p{margin:0}",
                size,
            )
        };
        styled(size, sheet, "<p>a")
    }),
    ("a sheet never closed", |size| {
        styled(size, |size| filled("p{color:red;x:\"", "\\", size), "<p>a")
    }),
    ("addresses in a sheet", |size| {
        styled(
            size,
            |size| filled("", "p{background:url(//a/)}", size),
            "<p>a",
        )
    }),
    ("sheets", |size| {
        filled("", "<style>p{color:red}</style>", size)
    }),
    ("a long value of an attribute in a selector", |size| {
        // Its letters are compared whatever their case.
        let sheet = |size: usize| {
            format!(
                "[class='{}' i]{{color:red}}",
                "\u{c9}".repeat(size / 2 - 20)
            )
        };
        styled(size, sheet, "<p class=a>a")
    }),
    ("many attributes in a selector", |size| {
        styled(
            size,
            |size| filled("", "[class*='\u{c9}a' i][title$=b i]{color:red}", size),
            "<p class='\u{e9}b' title=c>a",
        )
    }),
    ("a rule of many declarations for every element", |size| {
        let sheet = |size| filled("*{", "font:0;", size - 1) + "}";
        styled(size, sheet, "<p>a")
    }),
    ("an animation of many steps for every element", |size| {
        let sheet = |size| {
            filled(
                "*{animation:a}@keyframes a{to{",
                "font:0 a;color:red;",
                size,
            )
        };
        styled(size, sheet, "<p>a")
    }),
    ("an animation of values that differ", |size| {
        let sheet = |size: usize| {
            let values = numbered("*{animation:a}@keyframes a{to{", size, color);
            values + "}}"
        };
        styled(size, sheet, "<p>a")
    }),
    ("an animation named over and over in one element", |size| {
        let values = numbered("<style>@keyframes a{to{", size / 2, color);
        let start = format!("{values}}}}}</style><p style='animation:");
        filled(&start, "a,", size - 3) + "'>a"
    }),
    ("an animation named over and over in many rules", |size| {
        let sheet = |size: usize| {
            let values = numbered("@keyframes a{to{", size / 2, color);
            let rule = format!("p{{animation:{}}}", "a,".repeat(50));
            filled(&format!("{values}}}}}"), &rule, size)
        };
        styled(size, sheet, "<p>a")
    }),
    (
        "animations that differ, all named by each element",
        |size| {
            let animations = numbered("<style>", size / 4, |at| {
                format!("@keyframes a{at}{{to{{color:#{at:06x}}}}}")
            });
            let named = numbered("", size / 4, |at| format!("a{at},"));
            let start = format!("{animations}</style>");
            filled(&start, &format!("<p style='animation:{named}'>a"), size)
        },
    ),
    ("as many selectors as are read, with an animation", |size| {
        let sheet = |size: usize| {
            let values = numbered("@keyframes a{to{", size / 2, color);
            let list = filled(
                "",
                "p,",
                (2 * CSS_SELECTORS_MAX - 4).min((size / 2).saturating_sub(40)),
            );
            format!("{values}}}}}{list}p{{animation:a}}")
        };
        styled(size, sheet, "<p>a")
    }),
    ("lists of selectors in each other", |size| {
        // Their number in all is within what is read, and each is for all around it.
        let list = vec!["p"; 100.min(size / 64)].join(",") + "{";
        let open = format!(
            "<style>{}color:red{}</style>",
            list.repeat(8),
            "}".repeat(8)
        );
        filled(&open, "<p>a", size)
    }),
    ("half of the selectors in the other half", |size| {
        let sheet = |size: usize| {
            let list = "p,".repeat((CSS_SELECTORS_MAX / 2 - 1).min(size / 5));
            format!("{list}p{{{list}p{{color:red}}}}")
        };
        styled(size, sheet, "<p>a")
    }),
    ("a list of selectors cut in many rules", |size| {
        let sheet = |size: usize| {
            let list = "p,".repeat((CSS_SELECTORS_MAX - 2).min(size / 4));
            filled(&format!("{list}p{{"), "color:red;@media print{}", size)
        };
        styled(size, sheet, "<p>a")
    }),
    ("a long selector cut in many rules", |size| {
        let sheet = |size: usize| {
            let long = format!("[title={}]{{", "a".repeat(size / 2));
            filled(&long, "color:red;@media print{}", size)
        };
        styled(size, sheet, "<p title=a>a")
    }),
    ("brackets where an image may be", |size| {
        filled("<p style='mask:", "(", size - 3) + "'>a"
    }),
    ("gradients in each other where an image may be", |size| {
        filled("<p style='mask:", "-webkit-gradient(", size - 3) + "'>a"
    }),
    ("rules of many classes for every element", |size| {
        let rule = format!("{}.z{{color:red}}", ".g".repeat(15));
        styled(
            size,
            |size| filled("", &rule, size),
            "<p class='a b c d e f z g'>a",
        )
    }),
    ("rules in rules", |size| {
        styled(size, |size| filled("", "p{q &,&{color:red}", size), "<p>a")
    }),
    ("rules that count the elements before", |size| {
        styled(
            size,
            |size| filled("", "p:nth-last-of-type(2n+1):not(.a,q){color:red}", size),
            "<p>a",
        )
    }),
    ("commas in the condition of a sheet", |size| {
        filled("<style media='", ",", size - 40) + "'>p{color:red}</style>a"
    }),
    ("commas in a style", |size| {
        filled("<p style='color:", ",", size - 3) + "'>a"
    }),
    ("the shortest declarations in an attribute", |size| {
        filled("<p style='", "gap:0;", size - 3) + "'>a"
    }),
    ("a declaration of every property, over and over", |size| {
        filled("<p style='", "all:unset;", size - 3) + "'>a"
    }),
    ("addresses in one value", |size| {
        filled("<p style='background:", "url(//a),", size - 3) + "'>a"
    }),
    ("images", |size| filled("", "<img src=//a>", size)),
    ("cells with an image behind", |size| {
        filled("<table><tr>", "<td background=//a>", size)
    }),
    ("hosts to normalise", |size| {
        numbered("", size, |at| format!("<a href=//b\u{fc}{at}.example>"))
    }),
    ("a sheet in an address", |size| {
        filled(
            "<link rel=stylesheet href='data:text/css,",
            "%70%7b%7d",
            size - 2,
        ) + "'>a"
    }),
    ("a quoted title opened again in each paragraph", |size| {
        let title = "\"".repeat(size * 9 / 20);
        filled(
            &format!("<p><b title='{title}'>{}", "<p>a".repeat(3)),
            "\"",
            size,
        )
    }),
    (
        "a title that is escaped opened again in each paragraph",
        |size| {
            let title = "&".repeat(size * 9 / 20);
            filled(
                &format!("<p><b title='{title}'>{}", "<p>a".repeat(3)),
                "&",
                size,
            )
        },
    ),
    ("bodies", |size| filled("", "<body class=a>", size)),
    ("templates", |size| filled("", "<template>", size)),
    ("links in tables", |size| filled("", "<a><table><a>", size)),
    ("bold and italic closed in the wrong order", |size| {
        filled(&"<b><i>".repeat(180), "</b></i><b><i>", size)
    }),
    ("bold moved out of tables in tables", |size| {
        filled(&"<table>".repeat(300), "<b>a</b>", size)
    }),
    ("closed details in each other", |size| {
        filled("", "<details><summary>a", size)
    }),
];
