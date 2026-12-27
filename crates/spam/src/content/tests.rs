use std::time::Duration;

use tabellarius_types::limits::{
    SPAM_LINK_ADDRESS_MAX_BYTES, SPAM_LINK_TEXT_MAX_BYTES, SPAM_LINKS_MAX,
    SPAM_SHOWN_TEXT_MAX_BYTES, SPAM_TEXT_PASSED_MAX_BYTES,
};

use looks::Looks;

use super::*;

#[path = "../../../mime/tests/support/looks.rs"]
mod looks;
#[path = "../../../mime/tests/support/pages.rs"]
mod pages;

fn of(mail: &str) -> Content {
    let bytes = mail.replace('\n', "\r\n").into_bytes();
    Content::of(&tabellarius_mime::read(&bytes), &bytes)
}

fn page(page: &str) -> Content {
    of(&format!("Content-Type: text/html; charset=utf-8\n\n{page}"))
}

fn plain(text: &str) -> Content {
    of(&format!(
        "Content-Type: text/plain; charset=utf-8\n\n{text}"
    ))
}

/// A `multipart/alternative` of a plain text and a page.
fn both(plain: &str, page: &str) -> Content {
    of(&format!(
        "Content-Type: multipart/alternative; boundary=b\n\n\
         --b\n\n{plain}\n--b\nContent-Type: text/html\n\n{page}\n--b--\n"
    ))
}

fn hosts(content: &Content) -> Vec<&str> {
    let hosts = content.links.iter().filter_map(|link| match &link.target {
        Target::Remote(address) => Some(&*address.host),
        _ => None,
    });
    hosts.collect()
}

fn address(content: &Content) -> &Address {
    match &content.links[0].target {
        Target::Remote(address) => address,
        other => panic!("{other:?}"),
    }
}

const LOREM: &str = "Fifty letters and more that nobody but a filter would ever read in here";

/// A text none of whose words another text of these tests has.
const ALONE: &str = "beaucoup mots perdus dont personne sauf les filtres saurait parler ensuite";

/// More than the line that may stand before the start of a newsletter.
const SEEN: &str = "<p>Seen</p><p>Twice</p>";

fn letters(text: &str) -> usize {
    text.chars().filter(|it| it.is_alphanumeric()).count()
}

#[test]
fn the_text_is_what_a_reader_sees() {
    for (source, wanted) in [
        (
            "<title>no</title><p>One</p><p>two  \n three",
            "One\ntwo three",
        ),
        ("sp<b>li</b>t w<i>or</i>ds", "split words"),
        ("<table><tr><td>a<td>b</table>c<br>d", "a\nb\nc\nd"),
        ("a<img src=x>b", "ab"),
        ("in\u{200b}vi\u{ad}sible", "invisible"),
        ("<p>a<p style=display:none>b<p>c", "a\nc"),
        ("<p>a<p style='clip-path:circle(0)'>b", "a\nb"),
    ] {
        assert_eq!(page(source).text, wanted, "{source}");
    }
    let content = plain("One  line\nand  another\n");
    assert_eq!(content.text, "One line\nand another");
    assert_eq!((content.characters, content.has_page), (17, false));
}

#[test]
fn of_an_alternative_the_page_is_read_and_the_rest_compared() {
    let same = both("Hello you\nhttps://a.example/", "<p>Hello <b>YOU</b>");
    assert_eq!(same.text, "Hello YOU");
    assert_eq!(same.unsaid, 0);
    // The link of the text is told, and nobody sees it.
    assert_eq!((hosts(&same), same.links[0].seen), (vec!["a.example"], 0));
    let other = both(LOREM, "<p>Hello");
    assert_eq!((&*other.text, other.unsaid), ("Hello", letters(LOREM)));
}

#[test]
fn the_messages_and_files_it_holds_are_not_its_text() {
    let content = of("Content-Type: multipart/mixed; boundary=b\n\n--b\n\nOwn\n\
         --b\nContent-Type: message/rfc822\n\nContent-Type: text/plain\n\nOf another\n\
         --b\nContent-Type: text/plain\nContent-Disposition: attachment\n\nA file\n--b--\n");
    assert_eq!(content.text, "Own");
}

#[test]
fn each_way_to_hide_a_text_is_found() {
    for style in [
        "display:none",
        "visibility:hidden",
        "font-size:0",
        "font-size:1px",
        "opacity:0",
        "opacity:.1",
        "font-size:3px",
        "color:#fff",
        "color:#fdfdfd",
        "color:transparent",
        "background:#000;color:#010101",
        "height:0;overflow:hidden",
        "height:3px;overflow:hidden",
        "background:linear-gradient(#fff,#fff);color:#fff",
        "position:absolute;left:-500%",
        "position:absolute;left:-9999px",
        "text-indent:-5000px",
    ] {
        let content = page(&format!("{SEEN}<div style='{style}'>{LOREM}</div>"));
        let wanted = Hidden {
            surely: letters(LOREM),
            ..Hidden::default()
        };
        assert_eq!(content.hidden, wanted, "{style}");
        assert_eq!(content.text, "Seen\nTwice", "{style}");
    }
}

/// Of these nobody works out whether the text shows, so it counts for neither.
#[test]
fn what_may_be_hidden_is_told_and_no_letters_are_counted_for_it() {
    let styles = [
        "clip-path:circle(0)",
        "position:absolute;clip:rect(0,0,0,0)",
        "transform:scale(0)",
        "zoom:.01",
        "filter:opacity(0)",
        "-webkit-text-fill-color:transparent",
        "content-visibility:hidden",
        "mask-image:linear-gradient(transparent,transparent)",
        "position:absolute;left:-600px",
        "line-height:0",
        "color:#eee",
        // One nobody works out here.
        "color:oklch(1 0 0)",
        "color:color-mix(in srgb,#fff,#fff)",
        "color:light-dark(#fff,#fff)",
        "color:#fff;background:var(--a)",
        "display:var(--a)",
        "visibility:var(--a,hidden)",
        "opacity:var(--a)",
    ];
    let elements = styles.map(|style| format!("<div style='{style}'>{LOREM}</div>"));
    let others = [
        format!("<div popover>{LOREM}</div>"),
        format!("<details style=zoom:.01>{LOREM}</details>"),
    ];
    for element in elements.iter().chain(&others) {
        let content = page(&format!("{SEEN}{element}"));
        let wanted = Hidden {
            doubtful: letters(LOREM),
            ..Hidden::default()
        };
        assert_eq!(content.hidden, wanted, "{element}");
        assert!(content.text.contains(LOREM), "{element}");
        assert_eq!(content.surely_shown, letters("SeenTwice"), "{element}");
    }
}

#[test]
fn what_shows_is_not_hidden() {
    for style in [
        "",
        "color:#888",
        "font-size:9px",
        "line-height:3px",
        "color:#ddd",
        // What a mail program writes for its own colours.
        "color:windowtext",
        "position:absolute;top:5000px",
        "position:absolute;left:5000px",
        "transform:rotate(1deg)",
        "background:#000;color:#fff",
        "background:url(//h.example/dark.png);color:#fff",
        "background:url(//h.example/dark.png);color:oklch(1 0 0)",
    ] {
        let content = page(&format!("<p>Seen</p><div style='{style}'>{LOREM}</div>"));
        assert_eq!(content.hidden, Hidden::default(), "{style}");
    }
    // Cells without a height of their own, as a newsletter has them.
    let content = page("<td style=font-size:0>\u{a0}<span style=font-size:14px>Text</span>");
    assert_eq!(
        (content.hidden, &*content.text),
        (Hidden::default(), "Text")
    );
}

/// Its reader sees that there is more, and opens it.
#[test]
fn what_is_folded_away_is_not_hidden() {
    let hours = format!("<details><summary>Hours</summary><p>{LOREM}</p><p>{ALONE}</p></details>");
    let content = page(&format!("{SEEN}{hours}"));
    assert_eq!(content.hidden, Hidden::default());
    assert!(content.text.contains(ALONE));
    // It is no text that surely shows.
    assert_eq!(content.surely_shown, letters("SeenTwiceHours"));
    let unseen = hours.replace("<summary>", "<summary style=font-size:0>");
    let content = page(&format!("{SEEN}{unseen}"));
    assert_eq!(content.hidden.doubtful, letters(LOREM) + letters(ALONE));
}

/// The rule that hides a text may be in what was cut.
#[test]
fn nothing_surely_shows_when_a_sheet_was_cut() {
    let rules = "p{color:red}".repeat(SPAM_TEXT_SOURCE_MAX_BYTES / 12);
    for (sheet, are_sure) in [(&*rules, false), ("p{color:red}", true)] {
        let content = page(&format!("<style>{sheet}</style>{SEEN}<div>{LOREM}</div>"));
        assert_eq!(content.surely_shown > 0, are_sure);
        assert_eq!(content.unread.is_sheet_cut, !are_sure);
        let of_the_start = content.hidden.maybe_at_the_start;
        assert_eq!(of_the_start > 0, !are_sure);
        assert!(content.text.contains(LOREM));
    }
}

#[test]
fn a_hidden_text_counts_for_what_the_page_does_not_say() {
    let start = page(&format!("<div style=display:none>{LOREM}</div><p>Hello"));
    let wanted = Hidden {
        at_the_start: letters(LOREM),
        ..Hidden::default()
    };
    assert_eq!(start.hidden, wanted);
    let start = page(&format!("<details>{LOREM}</details><p>Hello"));
    let wanted = Hidden {
        maybe_at_the_start: letters(LOREM),
        ..Hidden::default()
    };
    assert_eq!(start.hidden, wanted);
    // The version for phones.
    let twice = page(&format!(
        "<p>{LOREM}<div style=display:none><p>{LOREM}</div>"
    ));
    assert_eq!(twice.hidden, Hidden::default());
    let by_width = page(&format!(
        "<style>@media (max-width:600px){{.m{{display:block}}}}</style>\
         {SEEN}<div class=m style='display:none'>{LOREM}</div>"
    ));
    assert_eq!(
        by_width.hidden.surely,
        letters(LOREM),
        "the attribute is stronger"
    );
    let by_width = page(&format!(
        "<style>.m{{display:none}}@media (max-width:600px){{.m{{display:block}}}}</style>\
         {SEEN}<div class=m>{LOREM}</div>"
    ));
    let hidden = by_width.hidden;
    assert_eq!((hidden.surely, hidden.maybe), (0, letters(LOREM)));
}

/// A page links to itself for who sees it badly, before anything else.
#[test]
fn the_start_goes_on_after_one_short_line() {
    let hidden = format!("<div style=display:none>{ALONE}</div>");
    let short = "View it in your browser";
    let long = "This line says more than that the message has a page of its own, and so it is one of the message, not the one that offers another place to read it";
    for (before, is_the_start) in [
        (String::new(), true),
        (format!("<a href=//a.example>{short}</a>"), true),
        (format!("<p>{short}</p>\n<p>&nbsp;</p>"), true),
        (format!("<p>{short}</p><p>Hello</p>"), false),
        (format!("<p>{short}<br>Hello</p>"), false),
        (format!("<p>{long}</p>"), false),
    ] {
        let found = page(&format!("{before}{hidden}<p>Hello</p>")).hidden;
        let counts = (found.at_the_start, found.surely);
        let count = letters(ALONE);
        let wanted = if is_the_start { (count, 0) } else { (0, count) };
        assert_eq!(counts, wanted, "{before}");
    }
}

#[test]
fn what_is_forwarded_is_told_by_the_shape_of_its_header() {
    let hidden = format!("<div style=display:none>{ALONE}</div>");
    let shown = "<a href=//a.example>www.b.example</a>";
    for (header, is_one) in [
        (
            "<div>From: A &lt;a@b.example><br>Date: today<br>Subject: Shoes<br></div>",
            true,
        ),
        (
            "<p><b>De :</b> A<br><b>Envoy\u{e9} :</b> lundi 12:30<br><b>\u{c0} :</b> c@d.example</p>",
            true,
        ),
        (
            "<p>\u{5dee}\u{51fa}\u{4eba}\u{ff1a}a@b.example<br>\u{65e5}\u{6642}\u{ff1a}1<br>\u{4ef6}\u{540d}\u{ff1a}2</p>",
            true,
        ),
        (
            "<table><tr><td>From:<td>A<tr><td>To:<td>a@b.example<tr><td>Date:<td>today</table>",
            true,
        ),
        // Names alone.
        (
            "<p><b>From:</b> Winter Shop<br><b>Sent:</b> Monday<br><b>To:</b> Eve<br><b>Subject:</b> Shoes</p>",
            true,
        ),
        ("<p>On Monday, Shop wrote:</p>", true),
        (
            "<p>Le lun. 5 janv. 2026 \u{e0} 10:00, Shop a \u{e9}crit\u{a0}:</p>",
            true,
        ),
        (
            "<p>2026\u{5e74}1\u{6708}5\u{65e5} 10:00 Shop &lt;a@b.example&gt;:</p>",
            true,
        ),
        (
            "<p>---------- Forwarded message ---------<br>From: Shop</p>",
            true,
        ),
        (
            "<p>-------- Message transf\u{e9}r\u{e9} --------<br>Sujet : Lampes</p>",
            true,
        ),
        ("<p>Forwarded message</p>", false),
        ("<p>Forwarded message<br>Hello<br>From: Shop</p>", false),
        ("<p>I like what he wrote</p>", false),
        ("<p>See:</p>", false),
        ("<blockquote>See:</blockquote>", false),
        // Nobody reads it.
        (
            "<p style=font-size:7px>From: a@b.example<br>Date: today<br>Subject: Shoes</p>",
            false,
        ),
        ("<p>From: A<br>Date: today<br>Subject: Shoes</p>", false),
        ("<p>From: a@b.example<br>Date: today</p>", false),
        (
            "<p>From: a@b.example<br>Date: today<br>Hello<br>Subject: Shoes</p>",
            false,
        ),
        (
            "<p>From: A<br>Hello<br>Date: today<br>To: a@b.example</p>",
            false,
        ),
        (
            "<p>From: a@b.example<br>Date: today<br>This is no name of a line of a header: no</p>",
            false,
        ),
    ] {
        let content = page(&format!("{SEEN}{header}{hidden}<p>Hello</p>{shown}"));
        let counts = (content.hidden.quoted, content.hidden.surely);
        let count = letters(ALONE);
        let wanted = if is_one { (count, 0) } else { (0, count) };
        assert_eq!(counts, wanted, "{header}");
        assert_eq!(content.links[0].is_quoted, is_one, "{header}");
    }
    let wrote = "<p>On Monday, Shop wrote:</p>";
    let count = letters(ALONE);
    let maybe = format!("<div style=zoom:.01>{ALONE}</div>");
    for (body, quoted, is_quoted) in [
        // An element alone is no quote, and nor is a header with nothing above it.
        (
            format!("{SEEN}<blockquote>{hidden}{shown}</blockquote>"),
            (0, 0),
            false,
        ),
        (
            format!("{SEEN}<div class=gmail_quote>{hidden}{shown}</div>"),
            (0, 0),
            false,
        ),
        (
            format!("{wrote}<p>One</p><p>Two</p>{hidden}{shown}"),
            (0, 0),
            false,
        ),
        (
            format!("{SEEN}{wrote}<blockquote>{hidden}{maybe}{shown}</blockquote>"),
            (count, count),
            true,
        ),
        // What is below the quote is the answer.
        (
            format!("{SEEN}{wrote}<blockquote>Hello</blockquote>{hidden}{shown}"),
            (0, 0),
            false,
        ),
        // One that stands outside as well is the author's own.
        (
            format!("{shown}{SEEN}{wrote}<blockquote>{hidden}{shown}</blockquote>"),
            (count, 0),
            false,
        ),
    ] {
        let content = page(&body);
        let hidden = content.hidden;
        assert_eq!((hidden.quoted, hidden.maybe_quoted), quoted, "{body}");
        assert_eq!(content.links[0].is_quoted, is_quoted, "{body}");
    }
}

#[test]
fn the_details_for_a_program_are_told_apart() {
    let details =
        format!("<div itemscope style=display:none><span itemprop=name>{ALONE}</span></div>");
    let content = page(&format!("{SEEN}{details}"));
    let wanted = Hidden {
        for_programs: letters(ALONE),
        ..Hidden::default()
    };
    assert_eq!(content.hidden, wanted);
}

/// These put no space between their words, and a plain text breaks its lines
/// anywhere.
#[test]
fn words_that_nothing_parts_are_compared() {
    for (text, other) in [
        (
            "\u{51ac}\u{306e}\u{65b0}\u{4f5c}\u{304c}\u{5c4a}\u{304d}\u{307e}\u{3057}\u{305f}",
            "\u{590f}\u{7269}\u{306f}\u{5b89}\u{3044}",
        ),
        (
            "\u{51ac}\u{5b63}\u{65b0}\u{54c1}\u{5df2}\u{7ecf}\u{5230}\u{8d27}",
            "\u{590f}\u{88c5}\u{4fbf}\u{5b9c}",
        ),
        (
            "\u{e02}\u{e2d}\u{e07}\u{e43}\u{e2b}\u{e21}\u{e21}\u{e32}",
            "\u{e25}\u{e14}\u{e23}\u{e32}\u{e04}\u{e32}",
        ),
    ] {
        let half = text.floor_char_boundary(text.len() / 2);
        let (start, end) = text.split_at(half);
        // The pair the break parts is not lost: the page has both letters in it.
        let same = both(&format!("{start}\n{end}"), &format!("<p>{text}"));
        assert_eq!(same.unsaid, 0, "{text}");
        let phone = page(&format!(
            "<p>{text} ok<p>b<p style=display:none>{start}<p style=display:none>{end}"
        ));
        assert_eq!(phone.hidden, Hidden::default(), "{text}");
        assert_eq!(
            both(other, &format!("<p>{text}")).unsaid,
            letters(other),
            "{text}"
        );
        // Beside Latin letters.
        assert_eq!(
            both(&format!("ab{text}cd"), &format!("<p>{text}")).unsaid,
            4,
            "{text}"
        );
    }
}

#[test]
fn a_form_and_a_base_lead_somewhere() {
    let content = page(
        "<base href=https://evil.example/a/><form action=in><button>Go</button></form>\
         <svg><a href=//svg.example/><text>x</text></a></svg><a href=b.html>See</a>",
    );
    let mut places: Vec<_> = content
        .links
        .iter()
        .map(|link| link.place)
        .zip(hosts(&content))
        .collect();
    places.sort_unstable();
    let wanted = [
        (Place::Page, "evil.example"),
        (Place::Area, "svg.example"),
        (Place::Form, "evil.example"),
    ];
    assert_eq!(places, wanted);
}

#[test]
fn a_link_is_told_with_what_its_reader_sees_of_it() {
    let content = page(
        "<a href=https://small.example/>a</a>\
         <a href=//big.example/x?y=z><b>Come</b> and<br>see<i style=display:none>no</i></a>\
         <a href=https://unseen.example/ style=display:none>hidden text</a>\
         <a href=https://picture.example/><img src=//img.example/1 width=600 height=400></a>",
    );
    let wanted = [
        "picture.example",
        "big.example",
        "small.example",
        "unseen.example",
    ];
    assert_eq!(hosts(&content), wanted);
    let texts: Vec<_> = content.links.iter().map(|link| &*link.text).collect();
    assert_eq!(texts, ["", "Come and see", "a", ""]);
    assert_eq!((content.links[1].seen, content.links[3].seen), (10, 0));
    assert_eq!(content.links[0].seen, 600 * 400 / 128);
    let picture = &content.pictures[0];
    assert!(picture.is_linked && picture.is_seen && !picture.is_background);
    assert_eq!(picture.file, PictureFile::Remote("img.example".to_owned()));
}

#[test]
fn an_address_is_taken_apart() {
    let content = page("<a href='http://bank.example@%65vil.example:8080/a?b'>x");
    let address = address(&content);
    assert_eq!(address.url, "http://bank.example@evil.example:8080/a?b");
    assert_eq!((&*address.host, address.port), ("evil.example", Some(8080)));
    assert!(address.has_user && address.is_disguised && !address.is_cut);
    let content = page("<a href='https://[2001:db8::1]/'>x");
    assert_eq!(hosts(&content), ["[2001:db8::1]"]);
    let long = "a".repeat(2 * SPAM_LINK_ADDRESS_MAX_BYTES);
    let content = page(&format!("<a href='https://{long}@h.example/'>x"));
    let Target::Remote(address) = &content.links[0].target else {
        panic!("an address");
    };
    assert!(address.is_cut && address.url.len() == SPAM_LINK_ADDRESS_MAX_BYTES);
    assert_eq!(
        address.host, "h.example",
        "what is before does not push it out"
    );
}

#[test]
fn a_link_that_is_no_address_is_told_by_its_kind() {
    let script = |is_visual_basic| Target::Script { is_visual_basic };
    for (href, wanted) in [
        ("javascript:run()", Some(script(false))),
        ("vbscript:run", Some(script(true))),
        ("data:text/html,a", Some(Target::Data)),
        ("file:///a", Some(Target::Other)),
        (
            "mailto:a@b.example",
            Some(Target::Mail("mailto:a@b.example".to_owned())),
        ),
        ("javascript:void(0)", None),
        ("#top", None),
        ("tel:1", None),
        ("a.html", None),
    ] {
        let content = page(&format!("<a href='{href}'>x</a>"));
        let target = content.links.into_iter().next().map(|link| link.target);
        assert_eq!(target, wanted, "{href}");
    }
}

#[test]
fn the_same_link_is_told_once() {
    let content = page(
        "<a href=//h.example>one</a> <a href=//h.example>one</a> <a href=//h.example>other</a>",
    );
    let seen: Vec<_> = content
        .links
        .iter()
        .map(|it| (&*it.text, it.times, it.seen))
        .collect();
    assert_eq!(seen, [("one", 2, 6), ("other", 1, 5)]);
}

#[test]
fn the_addresses_in_a_text_are_links() {
    for (text, wanted) in [
        ("see https://a.example/x.", Some("https://a.example/x")),
        ("(HTTP://a.example/)", Some("http://a.example/")),
        ("<https://a.example/(b)>", Some("https://a.example/(b)")),
        ("www.a.example, and", Some("http://www.a.example")),
        (
            "at:https://a.example/?q=1!?",
            Some("https://a.example/?q=1"),
        ),
        ("awww.a.example", None),
        ("https://", None),
        ("a.example", None),
    ] {
        let content = plain(text);
        let url = content.links.first().map(|link| match &link.target {
            Target::Remote(address) => &*address.url,
            other => panic!("{other:?}"),
        });
        assert_eq!(url, wanted, "{text}");
    }
    let content = page("<p>Go to www.a.example <a href=//b.example>or www.c.example</a>");
    assert_eq!(hosts(&content), ["b.example", "www.a.example"]);
    assert_eq!(content.links[1].place, Place::Text);
}

#[test]
fn a_picture_is_told_with_its_part_and_its_size() {
    let content = of(
        "Content-Type: multipart/related; boundary=b\n\n--b\nContent-Type: text/html\n\n\
         <img src=cid:one%40a width=10><img src=cid:none><img src='data:image/png;base64,AAAA'\
          style='width:500px;height:20em'><table background=//h.example/b.png><td>a</table>\
         <img src=//h.example/p.gif width=1 height=1><img srcset='//h.example/s 2x'>\n\
         --b\nContent-Type: image/png\nContent-ID: <one@a>\n\nx\n--b--\n",
    );
    let told: Vec<_> = content
        .pictures
        .iter()
        .map(|it| (it.file.clone(), it.width, it.height, it.is_background))
        .collect();
    let of_a_host = PictureFile::Remote("h.example".to_owned());
    let page = PictureFile::Page("data:image/png;base64,AAAA".len());
    assert_eq!(
        told,
        [
            (page, Some(500.0), Some(320.0), false),
            (PictureFile::Unknown, None, None, false),
            (of_a_host.clone(), None, None, true),
            (PictureFile::Unknown, None, None, false),
            (PictureFile::Part(2), Some(10.0), None, false),
            (of_a_host, Some(1.0), Some(1.0), false),
        ]
    );
}

#[test]
fn what_is_kept_is_bounded_and_the_rest_counted() {
    let words = "word ".repeat(SPAM_SHOWN_TEXT_MAX_BYTES);
    let content = plain(&words);
    assert!(content.is_text_cut && content.text.len() <= SPAM_SHOWN_TEXT_MAX_BYTES);
    assert_eq!(content.characters, 4 * SPAM_SHOWN_TEXT_MAX_BYTES);
    assert_eq!(content.unread, Unread::default());

    let links: String = (0..2 * SPAM_LINKS_MAX)
        .map(|at| {
            format!(
                "<a href=//h{at}.example>{}</a> <img src=//i{at}.example>",
                "x".repeat(at)
            )
        })
        .collect();
    let content = page(&links);
    let counts = (content.links.len(), content.links_left_out);
    assert_eq!(counts, (SPAM_LINKS_MAX, SPAM_LINKS_MAX));
    let last = format!("h{}.example", 2 * SPAM_LINKS_MAX - 1);
    assert_eq!(hosts(&content)[0], last, "the most seen are kept");
    assert_eq!(content.links[0].text.len(), SPAM_LINK_TEXT_MAX_BYTES);
    let counts = (content.pictures.len(), content.pictures_left_out);
    assert_eq!(counts, (SPAM_LINKS_MAX, SPAM_LINKS_MAX));

    let long = "a".repeat(SPAM_LINK_ADDRESS_MAX_BYTES);
    let links: String = (0..SPAM_LINKS_MAX)
        .map(|at| format!("<a href=//h{at}.example/{long}>x</a>"))
        .collect();
    let content = page(&links);
    assert!(content.links_left_out > 0);
    assert!(content.memory() <= SPAM_CONTENT_MAX_BYTES);
}

#[test]
fn what_goes_past_a_limit_is_told() {
    let long = "<p>word</p>".repeat(SPAM_TEXT_SOURCE_MAX_BYTES / 11 + 1);
    let content = page(&format!("{long}<a href=//last.example>x</a>"));
    assert!(content.unread.past_a_limit && !content.unread.for_want_of_memory);
    assert!(content.links.is_empty() && content.characters > 0);
    // Of a file of a picture in the page the reading says so.
    let picture = format!(
        "<img src='data:image/png;base64,{}",
        "A".repeat(SPAM_TEXT_SOURCE_MAX_BYTES)
    );
    let hidden = picture.replace("<img", "<img style=display:none");
    let bare = picture.replace('\'', "");
    for (picture, is_seen) in [(&picture, true), (&bare, true), (&hidden, false)] {
        for end in ["'>Hello", ""] {
            let content = page(&format!("{picture}{end}"));
            assert_eq!(content.pictures.len(), 1);
            assert!(content.unread.past_a_limit);
            assert_eq!(content.unread.is_of_pictures, is_seen, "{end}");
        }
    }
    assert!(!page(&long).unread.is_of_pictures);
    // What most readers see is read first, whatever comes before it.
    let content = both(&"word\n".repeat(SPAM_TEXT_SOURCE_MAX_BYTES / 5), "<p>Seen");
    assert_eq!(content.text, "Seen");
    assert!(content.unread.past_a_limit);
}

/// Whoever wants the text unread has to write more than comments before it.
#[test]
fn what_shows_nothing_takes_no_room_from_the_text() {
    let most = SPAM_TEXT_SOURCE_MAX_BYTES;
    let words = "a ".repeat(most);
    for filler in [
        format!("<!--{words}-->"),
        "<!-- a -->".repeat(most / 10),
        format!("<style>/*{words}*/</style>"),
    ] {
        let content = page(&format!("{filler}<p>Seen"));
        assert_eq!(
            (&*content.text, content.unread),
            ("Seen", Unread::default())
        );
    }
    let past = Unread {
        past_a_limit: true,
        ..Unread::default()
    };
    // Half of the room is for the text, and what of the others is left out is known.
    for name in ["style", "script"] {
        let content = page(&format!("<{name}>{words}</{name}><p>Seen"));
        let past = Unread {
            is_sheet_cut: name == "style",
            ..past
        };
        assert_eq!((&*content.text, content.unread), ("Seen", past));
    }
    let comment = format!("<!--{}-->", "a".repeat(SPAM_TEXT_PASSED_MAX_BYTES));
    let content = page(&format!("{comment}<p>Seen"));
    assert_eq!((&*content.text, content.unread), ("", past));
}

#[test]
fn less_is_read_when_there_is_less_memory() {
    let mail = format!(
        "Content-Type: text/html\r\n\r\n{}",
        "<p>word".repeat(10_000)
    )
    .into_bytes();
    let message = tabellarius_mime::read(&mail);
    let content = reading::read(&message, &mail, 7_000, &mut || true).expect("read");
    assert_eq!(content.characters, 4_000);
    let unread = Unread {
        for_want_of_memory: true,
        ..Unread::default()
    };
    assert_eq!(content.unread, unread);
}

#[test]
fn the_reading_ends_when_nobody_waits_for_it() {
    for kind in ["html", "plain"] {
        let text = "<p>word</p>\r\n".repeat(1_000);
        let mail = format!("Content-Type: text/{kind}\r\n\r\n{text}").into_bytes();
        let message = tabellarius_mime::read(&mail);
        let mut left = 100;
        let mut go_on = || {
            left -= 1;
            left > 0
        };
        assert!(reading::read(&message, &mail, mail.len(), &mut go_on).is_none());
        assert_eq!(left, 0, "it is asked no more");
    }
}

/// Whatever a page is made of, and wherever that costs the most: in its tags, its
/// sheets, the rules for each element, or its texts.
#[test]
fn no_page_is_read_for_long_without_asking() {
    /// Of a build that is not optimized, on a slow machine: `tests/content_cost.rs`
    /// has the limit of the one that is.
    const STRETCH: Duration = Duration::from_millis(500);
    for (name, shape) in pages::SHAPES {
        let page = shape(32 << 10);
        let mail = format!("Content-Type: text/html\r\n\r\n{page}").into_bytes();
        let message = tabellarius_mime::read(&mail);
        let (count, stretch) = Looks::stretch_of(STRETCH, |looks| {
            let mut count = 0;
            let mut go_on = || {
                count += 1;
                looks.go_on()
            };
            assert!(Content::of_while(&message, &mail, &mut go_on).is_some());
            count
        });
        assert!(stretch <= STRETCH, "{name}: {stretch:?}");
        for last in [0, 1, count / 2, count - 1] {
            let mut asked = 0;
            let mut go_on = || {
                asked += 1;
                asked <= last
            };
            assert!(Content::of_while(&message, &mail, &mut go_on).is_none());
            assert_eq!(asked, last + 1, "{name}: it went on");
        }
    }
}

/// Each element, rule and declaration is a look, in whatever it is: a drawing, whose
/// links are looked for apart, is no longer stretch than the page.
#[test]
fn every_walk_within_a_page_asks() {
    const COUNT: usize = 500;
    let looks = |page: &str| {
        let mail = format!("Content-Type: text/html\r\n\r\n{page}").into_bytes();
        let message = tabellarius_mime::read(&mail);
        let mut count = 0;
        let mut go_on = || {
            count += 1;
            true
        };
        assert!(Content::of_while(&message, &mail, &mut go_on).is_some());
        count
    };
    for (start, piece, end) in [
        ("", "<p>a", ""),
        ("<table>", "<tr><td>a", "</table>"),
        ("<svg>", "<a href=//a.example/>", "</svg>"),
        ("<svg><g>", "<g></g>", "</g></svg>"),
        ("<math>", "<mi>a</mi>", "</math>"),
        ("<style>", "p{color:red}", "</style>a"),
        ("<style>", "p{color:red}", "</style><p>a"),
        ("<style>@media all{", "p{color:red}", "}</style>a"),
        ("<p style='", "color:red;", "'>a"),
    ] {
        let page = |count| format!("{start}{}{end}", piece.repeat(count));
        let more = looks(&page(COUNT)) - looks(&page(0));
        assert!(more >= COUNT, "{more} looks at {COUNT} of {start}{piece}");
    }
}

#[test]
fn sizes_are_tried_down_to_the_least_that_says_something() {
    let least = SPAM_TEXT_SOURCE_MIN_BYTES;
    assert_eq!(
        extents(4 * least).collect::<Vec<_>>(),
        [4 * least, 2 * least, least]
    );
    assert_eq!(extents(5).collect::<Vec<_>>(), [5]);
}

#[test]
fn nothing_the_message_says_is_in_a_debug_form() {
    let content = page(
        "<p>SECRETword <a href=https://SECRETu@secret.example/SECRETpath>SECRETtext</a>\
         <img src=//secret.example/SECRET><a href=mailto:SECRET@secret.example>x</a>",
    );
    let forms = format!("{content:?} {:?} {:?}", content.links, content.pictures);
    assert!(!forms.to_lowercase().contains("secret"), "{forms}");
}
