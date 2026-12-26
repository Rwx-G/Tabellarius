use tabellarius_types::limits::{
    SPAM_LINKS_MAX, SPAM_TEXT_PASSED_MAX_BYTES, SPAM_TEXT_SOURCE_MAX_BYTES,
};

use super::*;
use crate::author::AlignedBy;

const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);

const WORDS: &str = "Fifty letters and more that nobody but a filter would ever read in here. ";

/// A text of a message that says something, in words of their own.
fn told() -> String {
    format!(
        "<p>{}</p>",
        "Our shop has new shoes for you this week. ".repeat(8)
    )
}

/// A message of this `body`, from `shop.example`.
struct Mail {
    header: &'static str,
    body: String,
    proof: AuthorProof,
}

fn page(body: impl Into<String>) -> Mail {
    Mail {
        header: "Content-Type: text/html",
        body: body.into(),
        proof: ALIGNED,
    }
}

impl Mail {
    fn header(self, header: &'static str) -> Self {
        Self { header, ..self }
    }

    fn proof(self, proof: AuthorProof) -> Self {
        Self { proof, ..self }
    }

    fn weighed(&self) -> Weighed {
        let mail = format!(
            "From: Shop <news@shop.example>\n{}\n\n{}",
            self.header, self.body
        );
        let bytes = mail.replace('\n', "\r\n").into_bytes();
        let message = tabellarius_mime::read(&bytes);
        let content = Content::of(&message, &bytes);
        let said = Said::of(&message, &bytes, self.proof);
        weigh(&content, &message, &said, &mut || true).expect("nothing stops it")
    }

    /// The signs of the message, and its points in hundredths.
    fn found(&self) -> (Vec<&'static str>, i32) {
        let found = self.weighed().found;
        let names = found.names().collect();
        let findings = crate::ServerFindings::of_one_layer("content", found.report());
        (names, findings.score().in_hundredths())
    }

    fn names(&self) -> Vec<String> {
        let names = self.weighed().names;
        names.iter().map(DomainName::to_string).collect()
    }
}

fn link(to: &str, text: &str) -> String {
    format!("<p><a href=\"{to}\">{text}</a></p>")
}

fn found(names: &[&'static str], hundredths: i32) -> (Vec<&'static str>, i32) {
    (names.to_vec(), hundredths)
}

#[test]
fn a_name_that_is_shown_is_that_of_the_target_or_of_a_proved_author() {
    let forged = AuthorProof::NotAligned;
    let unknown = AuthorProof::Undetermined;
    let tracked = |shown| page(told() + &link("https://click.platform.example/a1", shown));
    for (mail, wanted) in [
        (
            tracked("www.shop.example"),
            found(&["link-counts-clicks"], 0),
        ),
        (
            tracked("www.shop.example").proof(unknown),
            found(&["link-counts-clicks"], 0),
        ),
        (
            tracked("www.shop.example").proof(forged),
            found(&["link-shows-the-author"], 300),
        ),
        (
            tracked("https://bank.example/login"),
            found(&["link-shows-another"], 250),
        ),
        (tracked("See our shoes").proof(forged), found(&[], 0)),
        (tracked("news@bank.example").proof(forged), found(&[], 0)),
    ] {
        assert_eq!(mail.found(), wanted, "{}", mail.body);
    }
    for (to, shown) in [
        ("https://login.bank.example/", "bank.example"),
        ("https://bank.example/", "www.bank.example"),
        (
            "https://www.google.com/url?q=https%3A%2F%2Fbank.example",
            "bank.example",
        ),
        ("https://xn--bcher-kva.example/", "www.b&uuml;cher.example"),
    ] {
        let mail = page(told() + &link(to, shown)).proof(forged);
        assert_eq!(mail.found(), found(&[], 0), "{to}");
    }
}

/// A receiver that knows no policy of the bank knows that nothing aligns: the
/// forger has the points. Without them is who sends while the DNS does not say
/// whether the bank signed: an outage, which an honest newsletter meets as
/// well, and which no sender can bring about for a domain that is not theirs.
#[test]
fn the_counter_of_a_newsletter_is_free_only_with_all_of_its_marks() {
    let links = |count: usize| -> String {
        let hosts =
            (0..count).map(|at| link(&format!("https://click.platform.example/{at}"), "Shoes"));
        hosts.collect()
    };
    let shows = link("https://click.platform.example/b", "www.partner.example");
    let left = "Content-Type: text/html\nList-Unsubscribe: <https://shop.example/leave>";
    let news = page(told() + &links(4) + &shows).header(left);
    assert_eq!(news.found(), found(&["link-counts-clicks"], 0));
    assert_eq!(
        news.proof(AuthorProof::NotAligned).found(),
        found(&["link-shows-another"], 250)
    );
    let few = page(told() + &links(3) + &shows).header(left);
    assert_eq!(few.found(), found(&["link-shows-another"], 250));
    let no_way_out = page(told() + &links(4) + &shows);
    assert_eq!(no_way_out.found(), found(&["link-shows-another"], 250));
    // The others go elsewhere.
    let others: String = (0..6)
        .map(|at| link(&format!("https://n{at}.example/"), "Boots"))
        .collect();
    let less_than_half = page(told() + &links(4) + &shows + &others).header(left);
    assert_eq!(less_than_half.found(), found(&["link-shows-another"], 250));
    let elsewhere = link("https://evil.example/b", "www.partner.example");
    let other_host = page(told() + &links(6) + &elsewhere).header(left);
    assert_eq!(other_host.found(), found(&["link-shows-another"], 250));
}

#[test]
fn an_address_that_deceives_has_its_sign() {
    for (to, wanted) in [
        ("http://192.0.2.7/a", found(&["link-to-an-address"], 300)),
        ("http://192.168.1.7:8080/a", found(&[], 0)),
        (
            "https://bank.example@evil.example/",
            found(&["link-with-a-user"], 300),
        ),
        ("https://bit.ly/a", found(&["link-shortened"], 100)),
        ("https://evil.example:8443/", found(&["link-odd-port"], 50)),
        ("data:text/html,<b>a", found(&["link-to-data"], 300)),
        ("vbscript:a", found(&["link-to-data"], 300)),
        ("javascript:alert(1)", found(&["link-to-a-script"], 100)),
        ("javascript:void(0)", found(&[], 0)),
        ("mailto:a@evil.example", found(&[], 0)),
        (
            "https://www.google.com/url?q=http://192.0.2.7/",
            found(&["link-to-an-address"], 300),
        ),
    ] {
        assert_eq!(page(told() + &link(to, "See")).found(), wanted, "{to}");
    }
    // The mailbox of the author where their site should be, and what looks like it.
    for (to, wanted) in [
        (
            "http://news@shop.example/",
            "link-with-a-user-of-the-author",
        ),
        (
            "http://news@www.shop.example/",
            "link-with-a-user-of-the-author",
        ),
        ("http://bank.example@shop.example/", "link-with-a-user"),
        ("http://bank%2Eexample@shop.example/", "link-with-a-user"),
        ("http://bank:login@shop.example/", "link-with-a-user"),
        ("http://bank@evil.example/", "link-with-a-user"),
        (
            "http://bank@www.google.com/url?q=https://shop.example/",
            "link-with-a-user-of-the-author",
        ),
    ] {
        let mail = page(told() + &link(to, "See"));
        assert_eq!(mail.found(), found(&[wanted], 300), "{to}");
    }
    let all = ["http://a@192.0.2.7:81/", "data:,a", "javascript:a()"].map(|to| link(to, "a"));
    let (names, points) = page(told() + &all.concat()).found();
    assert_eq!((names.len(), points), (5, 500));
}

#[test]
fn a_host_in_disguise_is_told() {
    let mail = page(told() + &link("https://%65vil.example/", "See"));
    assert_eq!(mail.found(), found(&["link-in-disguise"], 250));
}

#[test]
fn a_text_nobody_sees_has_points_by_its_length() {
    let hidden = |style: &str| format!("{}<p style=\"{style}\">{WORDS}</p>", told());
    // Words that differ, so that they are counted each time they are there.
    let many: String = (0..120).map(|at| format!("word{at} ")).collect();
    // White on white, but where a reader wants dark colours.
    let by_scheme = |words: &str| {
        let style = "<style>.n { color: #fff; background: #fff }
            @media (prefers-color-scheme: dark) { .n { color: #000 } }</style>";
        format!("{style}{}<p class=n>{words}</p>", told())
    };
    for (body, wanted) in [
        (hidden("display:none"), found(&["hidden-text"], 350)),
        (
            hidden("color:#fff;background:#fff"),
            found(&["hidden-text"], 350),
        ),
        (
            told() + "<p style=display:none>Close the menu</p>",
            found(&[], 0),
        ),
        // A version for phones says the same twice.
        (
            format!("{0}<div style=display:none>{0}</div>", told()),
            found(&[], 0),
        ),
        // The start of a newsletter, for the lists of messages.
        (
            format!(
                "<div style=display:none>{WORDS}{}</div>{}",
                "&zwnj;&nbsp;".repeat(90),
                told()
            ),
            found(&[], 0),
        ),
        (
            format!(
                "<table style=font-size:0><tr><td style=font-size:16px>{}</table>",
                told()
            ),
            found(&[], 0),
        ),
        (by_scheme(WORDS), found(&["hidden-text-perhaps"], 175)),
        (by_scheme(&many), found(&["hidden-text-much-perhaps"], 250)),
        // A way to hide that nobody works out.
        (
            hidden("clip-path:circle(0)"),
            found(&["hidden-text-perhaps"], 175),
        ),
        (
            format!("{}<p style=zoom:.01>{many}</p>", told()),
            found(&["hidden-text-much-perhaps"], 250),
        ),
        // Before the text too.
        (
            format!("<p style=zoom:.01>{WORDS}</p>{}", told()),
            found(&[], 0),
        ),
        (
            format!("<p style=zoom:.01>{many}</p>{}", told()),
            found(&["hidden-text-much-perhaps"], 250),
        ),
        // The time and the place of an invitation.
        (
            format!("<p>Lunch on Friday?</p><div itemscope style=display:none>{WORDS}</div>"),
            found(&[], 0),
        ),
        (
            format!("{}<div itemscope style=display:none>{many}</div>", told()),
            found(&["hidden-text-much"], 500),
        ),
    ] {
        assert_eq!(page(body.clone()).found(), wanted, "{body}");
    }
    let start = page(format!("<p style=display:none>{many}</p>{}", told()));
    assert_eq!(start.found(), found(&["hidden-text-much"], 500));
    // A picture with a few words for the filters, and one with its preheader.
    let words = format!("{}<p style=display:none>{WORDS}</p>", picture(""));
    let leaves = "Content-Type: text/html\nList-Unsubscribe: <https://shop.example/leave>";
    let names = |mail: &Mail| mail.found().0;
    let alone = page(&*words);
    assert_eq!(names(&alone), ["hidden-text", "pictures-remote"]);
    assert_eq!(names(&alone.header(leaves)), ["pictures-remote"]);
    let short = page(format!("<p>Hello</p><p style=display:none>{WORDS}</p>"));
    assert_eq!(short.found(), found(&["hidden-text"], 350));
    let half: String = (0..40).map(|at| format!("word{at} ")).collect();
    let short = page(format!(
        "<p>Hello</p><p>You</p><p style=display:none>{half}</p>"
    ));
    assert_eq!(short.found(), found(&["hidden-text-much"], 500));
}

/// What is free at the start, below the header of a quote and for programs is short,
/// and a letter more costs little.
#[test]
fn what_a_newsletter_may_hide_is_free_once() {
    let hidden = |count: usize| -> String {
        let words: String = (0..count).map(|at| format!("{at:05}")).collect();
        format!("<p style=display:none>{words}</p>")
    };
    let wrote = "<p>On Monday, Shop wrote:</p>";
    for (body, wanted) in [
        (hidden(40) + &told(), found(&[], 0)),
        (hidden(49) + &told(), found(&[], 0)),
        (hidden(50) + &told(), found(&["hidden-text"], 350)),
        (format!("{}{wrote}{}", told(), hidden(49)), found(&[], 0)),
        (
            format!("{}{}{wrote}{}", hidden(25), told(), hidden(24)),
            found(&[], 0),
        ),
        (
            format!("{}{}{wrote}{}", hidden(25), told(), hidden(25)),
            found(&["hidden-text"], 350),
        ),
        (
            format!(
                "{}{wrote}{}",
                told(),
                hidden(150).replace("display:none", "zoom:.01")
            ),
            found(&["hidden-text-much-perhaps"], 250),
        ),
        // Of a message that says nothing, nothing is about it.
        (
            hidden(39).replace("<p ", "<p itemscope "),
            found(&["hidden-text"], 350),
        ),
        // In a quote too much is much.
        (
            format!("{}{wrote}{}", told(), hidden(120)),
            found(&["hidden-text-much"], 500),
        ),
    ] {
        assert_eq!(page(body.clone()).found(), wanted, "{body}");
    }
}

#[test]
fn a_plain_text_that_is_not_that_of_the_page_is_told() {
    let both = "Content-Type: multipart/alternative; boundary=b";
    let mail = |plain: &str| {
        let body = format!(
            "--b\n\n{plain}\n--b\nContent-Type: text/html\n\n{}\n--b--\n",
            told()
        );
        page(body).header(both)
    };
    let many: String = (0..120).map(|at| format!("word{at} ")).collect();
    assert_eq!(mail(&many).found(), found(&["plain-text-apart"], 150));
    // Little, beside a page that says much more.
    let long = format!(
        "--b\n\n{many}\n--b\nContent-Type: text/html\n\n{}\n--b--\n",
        told().repeat(8)
    );
    assert_eq!(page(long).header(both).found(), found(&[], 0));
    assert_eq!(
        mail("Open it in a browser: https://shop.example/a").found(),
        found(&[], 0)
    );
    assert_eq!(
        mail(&"Our shop has new shoes ".repeat(30)).found(),
        found(&[], 0)
    );
}

/// Who passes a newsletter on passes on what it hides and where its links lead.
#[test]
fn a_newsletter_that_is_quoted_weighs_little() {
    let news = format!(
        "<div style=display:none>{WORDS}</div>{}{}",
        told(),
        link("https://click.platform.example/a", "www.partner.example")
    );
    let many: String = (0..120).map(|at| format!("word{at} ")).collect();
    let friend = "<p>Look at this!</p><p>These are for you.</p>";
    let header = "<p>From: Shop &lt;news@partner.example><br>Date: today<br>Subject: Shoes</p>";
    let little = found(&["link-shows-another-in-a-quote"], 50);
    let wrote = "<p>On Monday, Shop wrote:</p>";
    for body in [
        format!("{friend}{wrote}<blockquote>{news}</blockquote>"),
        format!("{friend}{header}{news}"),
    ] {
        assert_eq!(page(body.clone()).found(), little, "{body}");
    }
    // Without a header it is the author's own.
    for body in [
        format!("{friend}{news}"),
        format!("{friend}<blockquote>{news}</blockquote>"),
    ] {
        let own = found(&["link-shows-another", "hidden-text"], 400);
        assert_eq!(page(body.clone()).found(), own, "{body}");
    }
    // More than a newsletter hides.
    let more = format!("{friend}{wrote}<blockquote style=display:none>{many}</blockquote>");
    assert_eq!(page(more).found(), found(&["hidden-text-much"], 500));
    // Nobody quotes the name of an author nothing proves.
    let own = link("https://evil.example/", "www.shop.example");
    let own = page(told() + &format!("{wrote}<blockquote>{own}</blockquote>"));
    let own = own.proof(AuthorProof::NotAligned);
    assert_eq!(own.found(), found(&["link-shows-the-author"], 300));
}

fn picture(size: &str) -> String {
    format!("<img src=https://cdn.shop.example/a.jpg {size}>")
}

fn linked(inside: &str) -> String {
    format!("<a href=https://shop.example/a>{inside}</a>")
}

/// A message with a picture of so many bytes, attached.
fn photo(bytes: usize) -> Mail {
    let body = format!(
        "--b\n\nLook!\n--b\nContent-Type: image/jpeg\nContent-Transfer-Encoding: base64\n\n{}\n--b--\n",
        "A".repeat(bytes)
    );
    page(body).header("Content-Type: multipart/mixed; boundary=b")
}

#[test]
fn a_message_that_says_all_in_its_pictures_has_a_shape() {
    let large = linked(&picture("width=600 height=800"));
    let leaves = "Content-Type: text/html\nList-Unsubscribe: <https://shop.example/leave>";
    let one = &["picture-large", "pictures-remote"];
    for (mail, wanted) in [
        (page(&*large).header(leaves), found(one, 250)),
        (page(&*large), found(one, 250)),
        // A banner below a signature, and marks nobody gave a size.
        (
            page("<p>See you on Monday.".to_owned() + &linked(&picture("width=600 height=150"))),
            found(&["pictures-remote"], 100),
        ),
        (
            page("<p>See you on Monday.".to_owned() + &linked(&picture("")).repeat(4)),
            found(&[], 0),
        ),
        // It is behind the text.
        (
            page(
                "<table background=https://cdn.shop.example/a.jpg width=600 height=800><tr><td>Hi",
            ),
            found(&[], 0),
        ),
        // The text stands beside the picture.
        (page(told() + &large), found(&[], 0)),
        // No link: a person may send as much.
        (page(picture("width=600 height=800")), found(one, 100)),
        // Nobody knows its size.
        (page(linked(&picture(""))), found(&["pictures-remote"], 100)),
        (page(linked(&picture("width=100 height=40"))), found(&[], 0)),
        (
            page(linked(&picture("width=600 height=90")).repeat(4)).header(leaves),
            found(&["picture-large", "pictures-many", "pictures-remote"], 300),
        ),
        (
            photo(400_000),
            found(&["picture-large", "picture-bytes"], 100),
        ),
        (photo(4_000), found(&[], 0)),
    ] {
        assert_eq!(
            mail.found(),
            wanted,
            "{}",
            &mail.body[..mail.body.len().min(200)]
        );
    }
}

#[test]
fn a_link_on_a_part_of_a_picture_counts_as_one_in_it() {
    let map = format!(
        "{}<map name=m><area href=https://shop.example/a coords=0,0,9,9></map>",
        picture("width=600 height=800 usemap=#m")
    );
    let signs = &["picture-large", "pictures-remote"];
    assert_eq!(page(map).found(), found(signs, 250));
}

/// A mail program writes the picture as a part, and shows it where its page says.
#[test]
fn a_picture_that_came_with_the_message_counts_once_by_its_file() {
    let mail = |bytes: usize, count: usize| {
        let shown: String = (0..count)
            .map(|at| linked(&format!("<img src=cid:{at}>")))
            .collect();
        let part = |at: usize| {
            format!(
                "--b\nContent-Type: image/png\nContent-ID: <{at}>\nContent-Transfer-Encoding: base64\n\n{}\n",
                "A".repeat(bytes)
            )
        };
        let parts: String = (0..count).map(part).collect();
        let body = format!("--b\nContent-Type: text/html\n\nHi{shown}\n{parts}--b--\n");
        page(body)
            .header("Content-Type: multipart/related; boundary=b")
            .found()
    };
    assert_eq!(mail(4_000, 4), found(&[], 0));
    assert_eq!(
        mail(40_000, 2),
        found(&["picture-large", "picture-bytes"], 300)
    );
}

/// An honest shop does both, and nothing proves its name.
#[test]
fn a_name_that_is_shown_brings_no_advertisement_to_junk() {
    let bulk = "Content-Type: text/html\nPrecedence: bulk";
    let large = linked(&picture("width=600 height=800"));
    assert_eq!(page(&*large).header(bulk).found().1, 300);
    let shows = large + &link("https://click.platform.example/a", "www.shop.example");
    let shop = page(shows).header(bulk).proof(AuthorProof::NotAligned);
    let signs = &[
        "link-shows-the-author",
        "picture-large",
        "pictures-remote",
        "bulk-without-unsubscribe",
    ];
    assert_eq!(shop.found(), found(signs, 400));
    // One that hides where it leads is another matter.
    let deceives =
        linked(&picture("width=600 height=800")) + &link("http://192.0.2.7/", "www.shop.example");
    let deceives = page(deceives).header(bulk).proof(AuthorProof::NotAligned);
    assert_eq!(deceives.found().1, 800);
}

/// A shop shows its own name and that of its courier over one counter: nothing proves
/// the shop, which is one sign.
#[test]
fn the_names_over_one_counter_are_one_sign() {
    let to = |host: &str, name: &str| link(&format!("https://{host}/a"), name);
    let shop = to("click.platform.example", "www.shop.example");
    for (courier, wanted) in [
        (
            "click.platform.example",
            found(&["link-shows-the-author"], 300),
        ),
        (
            "evil.example",
            found(&["link-shows-another", "link-shows-the-author"], 400),
        ),
    ] {
        let body = told() + &to(courier, "www.courier.example") + &shop;
        let mail = page(body).proof(AuthorProof::NotAligned);
        assert_eq!(mail.found(), wanted, "{courier}");
    }
}

#[test]
fn mail_in_bulk_has_a_way_to_leave() {
    let bulk = "Content-Type: text/html\nPrecedence: bulk";
    let receipt = "Content-Type: text/html\nFeedback-ID: 1:2";
    let generated = "Content-Type: text/html\nPrecedence: bulk\nAuto-Submitted: auto-generated";
    let left =
        "Content-Type: text/html\nPrecedence: bulk\nList-Unsubscribe: <mailto:a@shop.example>";
    for (header, wanted) in [
        (bulk, found(&["bulk-without-unsubscribe"], 150)),
        (receipt, found(&["platform-without-unsubscribe"], 50)),
        (generated, found(&[], 0)),
        (left, found(&[], 0)),
    ] {
        assert_eq!(page(told()).header(header).found(), wanted, "{header}");
    }
    let code = page(picture("width=120 height=40") + "<p>Your code is 123456").header(receipt);
    assert_eq!(code.found(), found(&["platform-without-unsubscribe"], 50));
}

#[test]
fn what_is_not_read_is_told() {
    let long = told() + &"<p>a</p>".repeat(140_000) + &link("http://192.0.2.7/", "See");
    let (names, points) = page(long).found();
    assert_eq!((names, points), found(&["content-not-read"], 100));
}

#[test]
fn who_hides_behind_a_filler_is_told() {
    let filler = "a".repeat(SPAM_TEXT_SOURCE_MAX_BYTES);
    let hidden = found(&["content-not-read", "content-behind-filler"], 450);
    let past = "a".repeat(SPAM_TEXT_PASSED_MAX_BYTES);
    for (before, wanted) in [
        // Nothing of it is in the way.
        (format!("<!--{filler}-->"), found(&[], 0)),
        (format!("<p title={filler}>"), hidden.clone()),
        (format!("<!--{past}-->"), hidden.clone()),
        // A picture that somebody put in the page is no filler, if it shows.
        (
            format!("<img src=data:image/png;base64,{filler}>"),
            found(&["picture-large", "picture-bytes", "content-not-read"], 200),
        ),
        (
            format!("<img src=data:image/png;base64,AAAA><p title={filler}>"),
            hidden.clone(),
        ),
        (
            format!("<img style=display:none src=data:image/png;base64,{filler}>"),
            hidden.clone(),
        ),
        (
            format!(
                "<template><col><script></template>{}",
                " ".repeat(2 * filler.len())
            ),
            hidden.clone(),
        ),
    ] {
        assert_eq!(page(before + &told()).found(), wanted);
    }
}

/// A newsletter may bring its letters along.
#[test]
fn a_font_in_a_sheet_is_no_filler() {
    let font = "A".repeat(SPAM_TEXT_SOURCE_MAX_BYTES);
    let sheet = format!("<style>@font-face{{src:url(data:font/woff2;base64,{font})}}</style>");
    let (names, points) = page(sheet.clone() + &told()).found();
    assert_eq!(names, ["hidden-text-perhaps", "content-not-read"]);
    assert_eq!(points, 275);
    let (names, _) = page(sheet).found();
    assert!(names.contains(&"content-behind-filler"), "{names:?}");
}

/// Past each of these nobody knows which texts there are.
#[test]
fn each_limit_that_leaves_texts_out_is_told() {
    let bytes = b"\r\nHello";
    let mut message = tabellarius_mime::read(bytes);
    let content = Content::of(&message, bytes);
    let said = Said::of(&message, bytes, AuthorProof::Undetermined);
    let mut names = |limit| {
        message.stopped_by = vec![limit];
        let weighed = weigh(&content, &message, &said, &mut || true).expect("weighed");
        weighed.found.names().collect::<Vec<_>>()
    };
    for limit in OF_TEXTS {
        assert_eq!(names(limit), ["content-not-read"], "{limit:?}");
    }
    assert!(OF_TEXTS.contains(&Limit::DecodedBytes));
    assert!(names(Limit::HeaderValues).is_empty());
}

/// What the server could not read is no sign against the message, nor is the
/// text that is then missing.
#[test]
fn a_server_without_memory_gives_no_points() {
    let bytes =
        b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: image/png\r\n\r\n";
    let bytes = [&bytes[..], &[b'a'; 50_000]].concat();
    let message = tabellarius_mime::read(&bytes);
    let mut content = Content::default();
    content.unread.for_want_of_memory = true;
    content.unread.is_nothing_read = true;
    let said = Said::of(&message, &bytes, AuthorProof::Undetermined);
    let weighed = weigh(&content, &message, &said, &mut || true).expect("weighed");
    assert_eq!(
        weighed.found.names().collect::<Vec<_>>(),
        ["content-without-memory"]
    );
    assert_eq!(weighed.facts.tokens(), ["content-without-memory"]);
}

#[test]
fn the_names_asked_are_those_a_reader_goes_to() {
    let hidden = "<p style=display:none><a href=https://hidden.example/>a</a></p>";
    let body = format!(
        "{hidden}{}{}{}{}{}",
        link("https://small.example/", "a"),
        link(
            "https://large.example/?r=https%3A%2F%2Fnamed.example%2F",
            "A longer text"
        ),
        link(
            "https://evil.example/?u=https://bank.example",
            "https://bank.example"
        ),
        link("https://b.large.example/", "Second"),
        picture("width=9 height=9"),
    );
    let mail = page(told() + &body);
    let wanted = [
        "evil.example",
        "large.example",
        "small.example",
        "bank.example",
        "named.example",
        "shop.example",
        "hidden.example",
    ];
    assert_eq!(mail.names(), wanted);
    assert_eq!(mail.found(), found(&["link-shows-another"], 250));
    let facts = mail.weighed().facts;
    let hosts = facts.link_domains();
    let others = ["cdn.shop.example", "hidden.example", "b.large.example"];
    assert_eq!(hosts[..5], wanted[..5]);
    assert_eq!(hosts[5..], others);
    // One that deceives is asked about before those that show more.
    let long = link(
        "https://large.example/",
        "A text that is longer than the name",
    );
    let deceptive = page(told() + &long + &link("https://evil.example/", "bank.com"));
    assert_eq!(deceptive.names(), ["evil.example", "large.example"]);
}

/// What stands before the name somebody registered may be made for one reader.
#[test]
fn a_service_learns_no_more_than_the_domain() {
    let to = |host: &str| link(&format!("https://{host}/"), "See");
    let mail = page(told() + &to("user01-token.news.shop.example") + &to("a.github.io"));
    assert_eq!(mail.names(), ["shop.example", "a.github.io"]);
    let facts = mail.weighed().facts;
    assert_eq!(facts.link_domains()[0], "user01-token.news.shop.example");
}

/// Of two pages most readers see the last.
#[test]
fn what_the_other_page_shows_deceives_nobody() {
    let body = format!(
        "--b\nContent-Type: text/html\n\n{}{}\n--b\nContent-Type: text/html\n\n{}\n--b--\n",
        told(),
        link("https://evil.example/", "www.bank.example"),
        told() + &link("https://shop.example/", "See"),
    );
    let mail = page(body).header("Content-Type: multipart/alternative; boundary=b");
    assert_eq!(mail.found(), found(&[], 0));
    assert_eq!(mail.names(), ["shop.example", "evil.example"]);
}

#[test]
fn a_redirector_is_looked_at_with_all_that_it_names() {
    let google = |given: &str| format!("https://www.google.com/url?{given}");
    let shows = found(&["link-shows-another"], 250);
    let none = found(&[], 0);
    let shop = google("q=https://shop.example/");
    let both = google("q=https://bank.com/&url=https://evil.example/");
    let same = google("q=https://a.bank.com/&url=https://b.bank.com/");
    for (to, shown, wanted) in [
        // Its whole address says where it leads, its name does not.
        (&*shop, &*shop, none.clone()),
        (&shop, "www.google.com", shows.clone()),
        (&shop, "https://www.google.com/", shows.clone()),
        // Which of the two it takes, nobody knows.
        (&both, "bank.com/login", shows.clone()),
        (&both, "www.bank.com", shows.clone()),
        // It needs no scheme for the other.
        (
            &google("url=https://bank.com/&q=//evil.example/"),
            "www.bank.com",
            shows.clone(),
        ),
        (
            &google("url=https://bank.com/&q=evil.example"),
            "www.bank.com",
            shows.clone(),
        ),
        (&google("q=evil.example/a"), "www.google.com", shows.clone()),
        (&same, "www.bank.com", none),
        (
            &google("q=https://a@evil.example/"),
            "See",
            found(&["link-with-a-user"], 300),
        ),
        (
            &google("q=https://%2565vil.example/"),
            "See",
            found(&["link-in-disguise"], 250),
        ),
        (
            &google("a/../q=1&%71=https://evil.example/"),
            "www.bank.com",
            shows,
        ),
    ] {
        assert_eq!(
            page(told() + &link(to, shown)).found(),
            wanted,
            "{to} as {shown}"
        );
    }
    // The record names the host the name is not that of.
    let findings = page(told() + &link(&both, "www.bank.com")).weighed().found;
    let findings = crate::ServerFindings::of_one_layer("content", findings.report());
    let detail = findings.signals()[0].detail.as_deref();
    assert_eq!(detail, Some("www.bank.com -> evil.example"));
    let nested = google(
        "a=https://one.example/&q=https%3A%2F%2Ftwo.example%2F%3Fb%3Dhttps%3A%2F%2Fthree.example",
    );
    let mail = page(told() + &link(&nested, "See"));
    assert_eq!(
        mail.names(),
        ["two.example", "one.example", "three.example"]
    );
}

#[test]
fn many_domains_leave_no_room_for_the_last() {
    let to = |count: usize| -> String {
        let links = (0..count).map(|at| link(&format!("https://n{at}.example/"), "Here"));
        links.collect()
    };
    let most = page(told() + &to(REPUTATION_ASKED_PER_MESSAGE_MAX));
    assert_eq!(most.found(), found(&[], 0));
    let more = page(told() + &to(60) + &link("https://bad.example/", "A link that shows most"));
    assert_eq!(more.found(), found(&["link-domains-left-out"], 100));
    assert_eq!(more.names()[0], "bad.example");
    // One sender has as many names below one domain as they like.
    let below = |count: usize| -> String {
        let links = (0..count).map(|at| link(&format!("https://n{at}.many.example/"), "Here"));
        links.collect()
    };
    let decoys = page(told() + &below(60) + &link("https://bad.example/", "x"));
    assert_eq!(decoys.found(), found(&[], 0));
    assert_eq!(decoys.names()[1], "bad.example");
    // Nor is there room for as many links as they like.
    let links = (0..=SPAM_LINKS_MAX).map(|at| link(&format!("https://a.example/{at}"), "x"));
    let links = page(told() + &links.collect::<String>());
    assert_eq!(links.found(), found(&["link-domains-left-out"], 100));
}

/// Nothing a message says is among its facts but the names of hosts.
#[test]
fn the_facts_have_no_word_of_the_message() {
    let body = format!(
        "{}{}<p style=display:none>marked {}</p>{}",
        link("https://a.example/marked?u=marked", "marked"),
        link("mailto:marked@example.org", "marked"),
        WORDS,
        picture("width=600 height=800 alt=marked"),
    );
    let mail = page(told() + &body).weighed();
    assert_eq!(mail.facts.link_domains(), ["a.example", "cdn.shop.example"]);
    let tokens = mail.facts.tokens();
    assert!(
        tokens.iter().all(|token| !token.contains("marked")),
        "{tokens:?}"
    );
    for wanted in [
        "hidden-text",
        "links-few",
        "pictures-one",
        "text-medium",
        "page-alone",
    ] {
        assert!(
            tokens.iter().any(|token| token == wanted),
            "{wanted}: {tokens:?}"
        );
    }
    assert_eq!(mail.facts.left_out(), 0);
    assert!(!tokens.contains(&"has-unsubscribe".to_owned()));
    let left = page(told()).header("List-Unsubscribe: <mailto:a@shop.example>");
    let left = left.weighed().facts;
    assert!(left.tokens().contains(&"has-unsubscribe".to_owned()));
}

#[test]
fn it_stops_when_it_is_told_to() {
    let content = Content {
        links: vec![Link {
            target: Target::Data,
            place: Place::Page,
            text: String::new(),
            seen: 0,
            times: 1,
            is_quoted: false,
        }],
        ..Content::default()
    };
    let message = tabellarius_mime::read(b"\r\n");
    let said = Said::of(&message, b"\r\n", AuthorProof::Undetermined);
    assert!(weigh(&content, &message, &said, &mut || false).is_none());
}
