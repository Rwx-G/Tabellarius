//! What port 25 answers to the files of a message, with the layers in service.

use std::net::Ipv4Addr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_mime::FileKind;
use tabellarius_spam::{FilePolicy, Files, ServerRound};

use super::*;
use crate::test_nameserver::{Nameserver, Reply};

#[path = "../../../../mime/tests/support/files.rs"]
mod made;

fn with_file(name: &str, content: &str) -> String {
    format!(
        "From: ann@stranger.example\r\nSubject: Hello\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\n\r\nHello\r\n\
         --b\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n{content}\r\n--b--\r\n"
    )
}

/// The sender of a file that is not taken is told which, and nothing of it is
/// stored; one like it is taken.
#[tokio::test]
async fn a_program_is_refused_with_what_it_is_whatever_its_name() {
    let (stage, _) = Stage::that_asks(Ipv4Addr::new(127, 0, 53, 74)).await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let sender = "ann@stranger.example";
    let user = ["user01@example.org"];
    for &kind in FileKind::ALL {
        let words = match kind {
            FileKind::Program => "a program",
            FileKind::Script | FileKind::ProjectScript => "a script",
            FileKind::MacroDocument => "a document with macros",
            _ => continue,
        };
        for end in kind.extensions() {
            let text = with_file(&format!("Payroll of Alice.{end}"), "Some text");
            // One session has so many refusals and no more.
            let mut peer = Peer::greeted(listening.at).await;
            let reply = peer.sends(sender, &user, &text).await;
            let expected = format!(
                "550 5.7.1 An attachment is of a kind not taken here: {words} (.{end}), attached\r\n"
            );
            assert_eq!(reply, expected);
        }
    }
    stage.assert_nothing_was_written().await;
    let text = with_file("Payroll of Alice.pdf", "%PDF-1.7");
    let mut peer = Peer::greeted(listening.at).await;
    let reply = peer.sends(sender, &user, &text).await;
    assert!(reply.starts_with("250 "), "{reply}");
    stage.verdict_in("Inbox").await;
    drop(peer);
    listening.stop().await;
    stage.close().await;
}

/// One message somebody sends: what it is, its text, the type and the disposition
/// of its file, and that file.
type Letter = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Vec<u8>,
);

/// The only one here whose file and text together put it in Junk: whoever has a
/// file nobody can look into and gives the password beside it does what malware
/// does.
const LOCKED_WITH_ITS_PASSWORD: &str = "a locked document, with its password";

fn ordinary_letters() -> Vec<Letter> {
    const LETTER: &str = "Dear Bob,\r\n\r\nPlease find attached what we spoke of on Tuesday. Call \
        me when you have read it.\r\n\r\nKind regards,\r\nAnn";
    const BYTES: &str = "application/octet-stream";
    const ZIP: &str = "application/zip";
    let gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\xff-".to_vec();
    let entries = [
        ("Root Entry", 5),
        ("EncryptionInfo", 2),
        ("EncryptedPackage", 2),
    ];
    let locked = made::compound(&entries, [0; 16]);
    let locked_zip = made::zip(&[made::Zipped {
        flags: 1,
        ..made::zipped("payslip.pdf")
    }]);
    let of_outlook = [("Root Entry", 5), ("__attach_version1.0_#00000000", 1)];
    let of_outlook = made::compound(&of_outlook, [0; 16]);
    let drawing = |inner: &str| format!("<svg xmlns='x'>{inner}</svg>").into_bytes();
    vec![
        (
            "a PDF",
            LETTER,
            "application/pdf",
            "invoice.pdf",
            b"%PDF-1.7".to_vec(),
        ),
        (
            "a document",
            LETTER,
            BYTES,
            "letter.docx",
            made::office(&[]),
        ),
        (
            "a sheet that is a page",
            LETTER,
            "application/vnd.ms-excel",
            "export.xls",
            b"<html><table>".to_vec(),
        ),
        (
            "a signature",
            LETTER,
            "application/pkcs7-signature",
            "smime.p7s",
            b"\x30\x82\x01\0".to_vec(),
        ),
        (
            "an appointment",
            LETTER,
            "text/calendar",
            "invite.ics",
            b"BEGIN:VCALENDAR".to_vec(),
        ),
        (
            "a ticket",
            LETTER,
            "text/html",
            "ticket.html",
            b"<html><body>Your ticket".to_vec(),
        ),
        (
            "a drawing",
            LETTER,
            "image/svg+xml",
            "logo.svg",
            drawing("<style>.a{fill:red}</style><path/>"),
        ),
        (
            "a drawing with a text",
            LETTER,
            "image/svg+xml",
            "logo.svg",
            drawing("<text style='unicode-bidi:embed'>a</text>"),
        ),
        (
            LOCKED_WITH_ITS_PASSWORD,
            "Hello,\r\n\r\nThe password: Winter24\r\n",
            BYTES,
            "contract.docx",
            locked.clone(),
        ),
        ("a locked document", LETTER, BYTES, "contract.docx", locked),
        (
            "a locked archive, whose password comes otherwise",
            "Hello,\r\n\r\nI will give you the password by telephone.\r\n",
            ZIP,
            "payslip.zip",
            locked_zip,
        ),
        (
            "sources",
            LETTER,
            "application/gzip",
            "sources.tar.gz",
            gzip,
        ),
        (
            "a 7z",
            LETTER,
            "application/x-7z-compressed",
            "photos.7z",
            b"7z\xbc\xaf\x27\x1c\0\x04".to_vec(),
        ),
        (
            "a name without quotes",
            LETTER,
            "text/csv",
            "=Export mail.html May.csv",
            b"a;b".to_vec(),
        ),
        (
            "another",
            LETTER,
            "text/csv; name=Notes on vue.js plan.csv",
            "=Notes on vue.js plan.csv",
            b"a;b".to_vec(),
        ),
        (
            "the settings of a site",
            LETTER,
            ZIP,
            "sites.zip",
            made::zip_of(&["sites/example.com"]),
        ),
        (
            "a site",
            LETTER,
            ZIP,
            "site.zip",
            made::zip_of(&["index.html", "a.css"]),
        ),
        (
            "a site with its settings",
            LETTER,
            ZIP,
            "site.zip",
            made::zip_of(&["index.html", "sites/example.com"]),
        ),
        (
            "homework",
            LETTER,
            ZIP,
            "homework.zip",
            made::zip_of(&["hw/main.py", "hw/__pycache__/main.cpython-312.pyc"]),
        ),
        (
            "slides with a sheet that has macros",
            LETTER,
            BYTES,
            "deck.pptx",
            made::office(&["ppt/embeddings/s.xlsm"]),
        ),
        (
            "an old export",
            LETTER,
            BYTES,
            "export.slk",
            b"ID;PWXL".to_vec(),
        ),
        (
            "a message of Outlook",
            LETTER,
            BYTES,
            "mail.msg",
            of_outlook,
        ),
        (
            "a zone",
            LETTER,
            "application/x-msdos-program",
            "export-example.com",
            b"text".to_vec(),
        ),
        (
            "a site without quotes",
            LETTER,
            ZIP,
            "=my site.html.zip",
            made::zip_of(&["index.html"]),
        ),
        (
            "a page",
            LETTER,
            "text/html",
            "read me.html",
            b"<html>".to_vec(),
        ),
        (
            "a site with its script",
            LETTER,
            ZIP,
            "site.zip",
            made::zip_of(&["index.html", "style.css", "script.js"]),
        ),
        (
            "a project",
            LETTER,
            ZIP,
            "app-main.zip",
            made::zip_of(&[
                "app-main/package.json",
                "app-main/README.md",
                "app-main/index.js",
                "app-main/src/view.js",
            ]),
        ),
        (
            "papers, with a script in a folder",
            LETTER,
            ZIP,
            "course.zip",
            made::zip_of(&[
                "1.pdf",
                "2.pdf",
                "3.pdf",
                "4.docx",
                "5.csv",
                "tools/run.bat",
            ]),
        ),
        (
            "accounts, one sheet with macros",
            LETTER,
            ZIP,
            "accounts.zip",
            made::zip_of(&["1.pdf", "2.pdf", "3.xlsx", "4.docx", "5.csv", "2026.xlsm"]),
        ),
    ]
}

/// Those whose file is what malware is: a script or a document with macros that
/// is all an archive is sent for.
fn letters_of_malware() -> Vec<Letter> {
    let letter = |what, name, names: &[&str]| {
        let text = "Please see the invoice.";
        (what, text, "application/zip", name, made::zip_of(names))
    };
    vec![
        letter("a script alone", "a.zip", &["invoice.js"]),
        letter(
            "a script and a decoy",
            "b.zip",
            &["invoice.js", "read me.txt"],
        ),
        letter(
            "scripts alone",
            "c.zip",
            &["a.js", "b.vbs", "c.bat", "d.ps1", "e.js", "f.js"],
        ),
        letter(
            "a script to open among pictures",
            "d.zip",
            &[
                "p/1.jpg",
                "p/2.jpg",
                "p/3.jpg",
                "p/4.jpg",
                "p/5.jpg",
                "p/view.js",
            ],
        ),
        letter("a sheet with macros alone", "e.zip", &["invoice.xlsm"]),
        letter("one with a decoy", "f.zip", &["invoice.xlsm", "terms.pdf"]),
    ]
}

/// The rule that decides a doubt: the files of an ordinary message and the want
/// of a proof of its author do not put it in Junk together. When the domain of
/// the author denies the message, more than a doubt is there; it is taken all
/// the same. A script or macros that an archive is sent for go to Junk whoever
/// sends them.
#[tokio::test]
async fn no_ordinary_message_is_in_junk_for_its_files_alone() {
    let (stage, _) = Stage::that_asks(Ipv4Addr::new(127, 0, 53, 77)).await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let (mut inbox, mut junk) = (1, 1);
    let ordinary = ordinary_letters().into_iter().map(|letter| {
        let is_for_junk = letter.0 == LOCKED_WITH_ITS_PASSWORD;
        (letter, is_for_junk)
    });
    let malware = letters_of_malware()
        .into_iter()
        .map(|letter| (letter, true));
    for ((what, text, media_type, name, file), expected) in ordinary.chain(malware) {
        let name = match name.strip_prefix('=') {
            Some(name) => name.to_owned(),
            None => format!("\"{name}\""),
        };
        let file = STANDARD.encode(file);
        let lines = file.as_bytes().chunks(76).map(String::from_utf8_lossy);
        let file = lines.collect::<Vec<_>>().join("\r\n");
        for (domain, is_denied) in [
            ("friend.example", false),
            ("unknown.example", false),
            ("doubts.example", false),
            ("denies.example", true),
            ("watches.example", true),
        ] {
            let sender = format!("ann@{domain}");
            let mail = format!(
                "From: Ann <{sender}>\r\nTo: user01@example.org\r\n\
                 Date: Fri, 25 Dec 2026 10:00:00 +0100\r\nMessage-ID: <1@{domain}>\r\n\
                 MIME-Version: 1.0\r\nSubject: Papers\r\n\
                 Content-Type: multipart/mixed; boundary=b\r\n\r\n\
                 --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n\
                 --b\r\nContent-Type: {media_type}\r\n\
                 Content-Disposition: attachment; filename={name}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{file}\r\n--b--\r\n"
            );
            let mut peer = Peer::greeted(listening.at).await;
            let reply = peer.sends(&sender, &["user01@example.org"], &mail).await;
            assert!(reply.starts_with("250 "), "{what} of {domain}: {reply}");
            let (verdict, is_junk) = match stage.verdict_of("Inbox", inbox).await {
                Some(verdict) => (verdict, false),
                None => (stage.verdict_of("Junk", junk).await.expect("filed"), true),
            };
            *if is_junk { &mut junk } else { &mut inbox } += 1;
            if !is_denied {
                assert_eq!(
                    is_junk, expected,
                    "{what} of {domain}: {:?}",
                    verdict.signals
                );
            }
        }
    }
    listening.stop().await;
    stage.close().await;
}

/// Of a message whose file is refused and whose page is spam, the record says
/// both, for the address that has what others are refused.
#[tokio::test]
async fn what_a_file_and_a_page_have_against_them_is_in_one_record() {
    let (stage, _) = Stage::that_asks(Ipv4Addr::new(127, 0, 53, 76)).await;
    let domain = user().domain().clone();
    let directory = &stage.directory;
    let set = directory.set_postmaster(&stage.store, system(), 0, domain, user());
    set.await.expect("set");
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let page = content::advertisement();
    let (header, page) = page.split_once("Content-Type:").expect("a page");
    let text = format!(
        "{header}Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type:{page}\r\n\
         --b\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"Alice.exe\"\r\n\r\nSome text\r\n--b--\r\n"
    );
    let mut peer = Peer::greeted(listening.at).await;
    let sender = "offers@friend.example";
    let reply = peer.sends(sender, &["user01@example.org"], &text).await;
    assert!(reply.starts_with("550 5.7.1 "), "{reply}");
    let reply = peer.sends(sender, &["abuse@example.org"], &text).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let verdict = stage.verdict_in("Junk").await;
    assert_eq!(verdict.signals_left_out, 0);
    let names: Vec<_> = verdict.signals.iter().map(|signal| &*signal.name).collect();
    for wanted in ["forbidden-attachment", "hidden-text-much", "picture-large"] {
        assert!(names.contains(&wanted), "{names:?}");
    }
    drop(peer);
    listening.stop().await;
    stage.close().await;
}

/// The digest of a file is all a service learns, and it learns none of a
/// picture.
#[tokio::test]
async fn a_service_is_asked_about_a_file_by_its_digest_alone() {
    const NAMESERVER: &str = "127.0.53.8";
    const LISTED: &str = "%PDF-1.7 listed";
    let in_zone = |file: &str| {
        let digest = tabellarius_crypto::FileDigest::of(file.as_bytes()).expect("a digest");
        let digits = digest.as_bytes().iter().map(|byte| format!("{byte:02x}"));
        let digits: String = digits.collect();
        (
            format!("{}.{}.hash.cymru.com", &digits[..32], &digits[32..]),
            digits,
        )
    };
    let (listed, digits) = in_zone(LISTED);
    let known = listed.clone();
    let nameserver = Nameserver::on(NAMESERVER, move |name| {
        // The entry the service is tested with.
        let is_test = name.starts_with("9b573bc2555d8d35e4a2e927cc14217e.");
        match is_test || name == known {
            true => Reply::Addresses(vec![Ipv4Addr::new(127, 0, 0, 2)]),
            false => Reply::NoName,
        }
    });
    let resolv_conf = std::env::temp_dir();
    let resolv_conf = resolv_conf.join(format!("tabellarius-attached-{}", std::process::id()));
    nameserver.name_in(&resolv_conf);
    let dns = listed::resolver_of(&resolv_conf).await;
    let changes = watch::Sender::new(0);
    let services = Arc::new(services(dns, changes.subscribe()));
    std::fs::remove_file(resolv_conf).expect("removed");
    let running = tokio::spawn(Arc::clone(&services).run());
    services.test(Some("cymru-mhr")).await.expect("known");
    nameserver.asked();

    let round = ServerRound::new().with(Files::new(FilePolicy::default, services));
    let stage = Stage::judged_by(Layers::none().then_server(round)).await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::greeted(listening.at).await;
    let picture = "GIF89a";
    for (name, content) in [("Payroll of Alice.pdf", LISTED), ("Alice.gif", picture)] {
        let text = with_file(name, content);
        let reply = peer
            .sends("ann@example.net", &["user01@example.org"], &text)
            .await;
        assert!(reply.starts_with("250 "), "{reply}");
    }
    let asked = nameserver.asked();
    assert!(asked.contains(&listed), "{asked:?}");
    assert!(!asked.contains(&in_zone(picture).0), "{asked:?}");
    assert!(
        !asked.iter().any(|name| name.contains("alice")),
        "{asked:?}"
    );
    let verdict = stage.verdict_in("Inbox").await;
    let [signal] = &verdict.signals[..] else {
        panic!("{:?}", verdict.signals);
    };
    let detail = format!("cymru-mhr {digits}");
    assert_eq!(signal.detail.as_deref(), Some(detail.as_str()));
    drop(peer);
    listening.stop().await;
    running.abort();
    stage.close().await;
}
