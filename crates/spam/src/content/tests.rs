use tabellarius_types::limits::{
    SPAM_LINK_ADDRESS_MAX_BYTES, SPAM_LINK_TEXT_MAX_BYTES, SPAM_LINKS_MAX,
    SPAM_SHOWN_TEXT_MAX_BYTES,
};

use super::*;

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
        "color:#fff",
        "color:#fdfdfd",
        "color:transparent",
        "background:#000;color:#010101",
        "height:0;overflow:hidden",
        "position:absolute;left:-9999px",
        "text-indent:-5000px",
    ] {
        let content = page(&format!("<p>Seen</p><div style='{style}'>{LOREM}</div>"));
        assert_eq!(content.hidden.surely, letters(LOREM), "{style}");
        assert_eq!(
            (&*content.text, content.hidden.maybe),
            ("Seen", 0),
            "{style}"
        );
    }
}

#[test]
fn what_shows_is_not_hidden() {
    for style in [
        "",
        "color:#888",
        "font-size:9px",
        "line-height:0",
        "background:#000;color:#fff",
        "background:url(//h.example/dark.png);color:#fff",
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

#[test]
fn a_hidden_text_counts_for_what_the_page_does_not_say() {
    let start = page(&format!("<div style=display:none>{LOREM}</div><p>Hello"));
    let wanted = Hidden {
        at_the_start: letters(LOREM),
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
         <p>Hello<div class=m style='display:none'>{LOREM}</div>"
    ));
    assert_eq!(
        by_width.hidden.surely,
        letters(LOREM),
        "the attribute is stronger"
    );
    let by_width = page(&format!(
        "<style>.m{{display:none}}@media (max-width:600px){{.m{{display:block}}}}</style>\
         <p>Hello<div class=m>{LOREM}</div>"
    ));
    let hidden = by_width.hidden;
    assert_eq!((hidden.surely, hidden.maybe), (0, letters(LOREM)));
    let cut = page(&format!("<p>Hello<p style=clip-path:circle(0)>{LOREM}"));
    assert_eq!(cut.hidden.doubtful, letters(LOREM));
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
    // What most readers see is read first, whatever comes before it.
    let content = both(&"word\n".repeat(SPAM_TEXT_SOURCE_MAX_BYTES / 5), "<p>Seen");
    assert_eq!(content.text, "Seen");
    assert!(content.unread.past_a_limit);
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
