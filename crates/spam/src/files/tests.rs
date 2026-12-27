use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_types::ManualClock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Switch};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ARCHIVE_ENTRIES_MAX, DELIVERIES_READ_AT_ONCE, MESSAGE_SIZE_MAX_DEFAULT_BYTES, MIME_PARTS_MAX,
    REPUTATION_ASKED_PER_MESSAGE_MAX, SMTP_RECIPIENTS_MAX, SPAM_EVALUATION_TIME_MAX,
    SPAM_TEXT_HASHED_MIN_BYTES, SPAM_TEXT_RETENTION, SPAM_TEXTS_MAX, STORE_BLOCKING_THREADS,
};
use tokio::sync::watch;
use tokio::time::sleep;

use super::*;
use crate::compute::{Borrowed, Lender};
use crate::content::MessageContent;
use crate::decision::{Decision, Thresholds};
use crate::filter::{Filter, MessageVerdict, Refusals};
use crate::layer::{Account, Layers, ServerRound};
use crate::record::VerdictRecord;
use crate::refusal::RefusalReason;
use crate::reputation::{
    self, Ask, BlocklistAnswer, Key, Pending, Question, Reputation, TestResult, Wanted,
};
use crate::test_support::{
    AT, Site, by_hand, is_put_off_while_there_is_no_thread, judged_in_time, made,
};

const SURE: &str = "spamhaus-hbl";
const UNSURE: &str = "cymru-mhr";

/// Services that know these digests.
#[derive(Default)]
struct Asker {
    listed: BTreeMap<&'static str, BTreeSet<[u8; 32]>>,
    asked: Mutex<Vec<[u8; 32]>>,
    /// Gives no answer.
    hangs: bool,
    /// Its code fails.
    breaks: bool,
    /// How often it was asked about a domain.
    domains: AtomicUsize,
}

impl Ask for Asker {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    fn test<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(std::future::ready(Some(TestResult::Passed)))
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        self.test(service, key, asked)
    }

    fn ask<'a>(
        &'a self,
        service: &'a Service,
        _: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(async move {
            let digest = match question {
                Question::File(digest) => {
                    self.asked.lock().expect("held").push(*digest.as_bytes());
                    Some(digest)
                }
                Question::Domain(_) => {
                    self.domains.fetch_add(1, Ordering::Relaxed);
                    None
                }
                Question::Address(_) => panic!("no layer here asks about an address"),
            };
            assert!(!self.breaks, "made to panic");
            if self.hangs {
                std::future::pending::<()>().await;
            }
            let Some(digest) = digest else {
                return Some(BlocklistAnswer::NotListed);
            };
            let listed = self.listed.get(service.name());
            let is_listed = listed.is_some_and(|listed| listed.contains(digest.as_bytes()));
            let code = match service.name() {
                SURE => Ipv4Addr::new(127, 0, 3, 10),
                _ => Ipv4Addr::new(127, 0, 0, 2),
            };
            Some(match is_listed {
                true => BlocklistAnswer::Listed(vec![code]),
                false => BlocklistAnswer::NotListed,
            })
        })
    }
}

struct AnyKey;

impl Key for AnyKey {
    fn expose(&self) -> &str {
        "key"
    }
}

struct Silent;

impl AlertSink for Silent {
    fn raise(&self, _: Alert) {}
    fn clear(&self, _: &AlertKey) {}
}

/// Lends all there is, or nothing, and counts what it was asked for.
struct Purse {
    is_empty: bool,
    asked: AtomicUsize,
}

impl Lender for Purse {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        (!self.is_empty).then(|| Borrowed::new(()))
    }
}

struct Stage {
    site: Site,
    filter: Filter,
    asker: Arc<Asker>,
    purse: Arc<Purse>,
}

/// What asks `asker`, as `services` says.
fn reputation(asker: &Arc<Asker>, services: Switch) -> Arc<Reputation> {
    Arc::new(Reputation::new(reputation::Settings {
        catalog: Service::CATALOG,
        asks: Arc::clone(asker) as Arc<dyn Ask>,
        wanted: Box::new(move |_| Wanted {
            install_type: InstallType::Personal,
            switch: services,
            key: Some(Arc::new(AnyKey)),
        }),
        changes: watch::Sender::new(0).subscribe(),
        alerts: Arc::new(Silent),
        clock: Arc::new(ManualClock::new(AT)),
        is_hosted: Box::new(|_| false),
        counted: Box::new(|_, _| {}),
    }))
}

struct Setup {
    policy: FilePolicy,
    services: Switch,
    asker: Asker,
    has_memory: bool,
    /// Whether what the message says is judged after its files, as the server
    /// does.
    reads_content: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            policy: FilePolicy::default(),
            services: Switch::Off,
            asker: Asker::default(),
            has_memory: true,
            reads_content: false,
        }
    }
}

impl Setup {
    /// The services in use, that know the `sure` files and the `unsure` ones.
    fn asking(sure: &[&[u8]], unsure: &[&[u8]]) -> Self {
        let digests = |files: &[&[u8]]| {
            let digests = files.iter().map(|file| digest(file));
            digests.collect::<BTreeSet<_>>()
        };
        Self {
            services: Switch::On,
            asker: Asker {
                listed: BTreeMap::from([(SURE, digests(sure)), (UNSURE, digests(unsure))]),
                ..Asker::default()
            },
            ..Self::default()
        }
    }

    async fn stage(self) -> Stage {
        let asker = Arc::new(self.asker);
        let services = self.services;
        let reputation = reputation(&asker, services);
        if services == Switch::On {
            let running = tokio::spawn(Arc::clone(&reputation).run());
            while !reputation.tells_of_files() {
                sleep(Duration::from_millis(1)).await;
            }
            // Those that know domains too.
            assert!(reputation.test(None).await.is_some());
            // Each service has passed its first test, and the next is far.
            running.abort();
        }
        let layer = Files::new(move || self.policy, Arc::clone(&reputation));
        let mut layers = Layers::none().then_server(ServerRound::new().with(layer));
        if self.reads_content {
            let content = MessageContent::new(reputation);
            layers = layers.then_server(ServerRound::new().with(content));
        }
        let purse = Arc::new(Purse {
            is_empty: !self.has_memory,
            asked: AtomicUsize::new(0),
        });
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        Stage {
            site: Site::open("files").await,
            filter: filter.borrowing_from(Arc::clone(&purse) as Arc<dyn Lender>),
            asker,
            purse,
        }
    }
}

impl Stage {
    async fn new() -> Self {
        Setup::default().stage().await
    }

    async fn judge(&self, bytes: &[u8], refusals: Refusals) -> MessageVerdict {
        let message = Arc::new(tabellarius_mime::read(bytes));
        let mail = Arc::new(Mail::new(bytes.to_vec(), message, Arc::default()));
        let accounts = [AccountId::from_allocated(NonZeroU64::MIN)];
        let pool = self.site.store().blocking();
        let judge = async || {
            let judged = self.filter.judge_message(&pool, &mail, &accounts, refusals);
            judged.await
        };
        let verdict = judged_in_time(judge).await;
        assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
        verdict
    }

    /// Whether the message is refused, and the names of the signals with the
    /// points of each.
    async fn found(&self, bytes: &[u8]) -> (bool, Vec<(String, i32)>) {
        let verdict = self.judge(bytes, Refusals::Made).await;
        let signals = verdict.findings.signals().iter();
        let signals = signals.map(|found| (found.name.clone(), found.score.in_hundredths() / 100));
        (verdict.refusal.is_some(), signals.collect())
    }

    async fn is_refused(&self, bytes: &[u8]) -> bool {
        self.found(bytes).await.0
    }

    async fn points(&self, bytes: &[u8]) -> i32 {
        let (is_refused, signals) = self.found(bytes).await;
        assert!(!is_refused, "{signals:?}");
        signals.iter().map(|(_, points)| points).sum()
    }

    fn asked(&self) -> Vec<[u8; 32]> {
        std::mem::take(&mut *self.asker.asked.lock().expect("held"))
    }
}

fn digest(file: &[u8]) -> [u8; 32] {
    *FileDigest::of(file).expect("a digest").as_bytes()
}

/// A part with `header` and `file` in base64.
fn part(header: &str, file: &[u8]) -> String {
    let encoded = STANDARD.encode(file);
    let lines = encoded.as_bytes().chunks(76);
    let lines = lines.map(|line| std::str::from_utf8(line).expect("ASCII"));
    let lines: Vec<_> = lines.collect();
    format!(
        "{header}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        lines.join("\r\n")
    )
}

fn named(name: &str, file: &[u8]) -> String {
    let header = format!(
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\""
    );
    part(&header, file)
}

/// A message with this text and these parts.
fn mail(text: &str, parts: &[String]) -> Vec<u8> {
    let mut mail = format!(
        "Subject: Hello\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\n{text}\r\n"
    );
    for part in parts {
        mail.push_str("--b\r\n");
        mail.push_str(part);
    }
    mail.push_str("--b--\r\n");
    mail.into_bytes()
}

fn attached(name: &str, file: &[u8]) -> Vec<u8> {
    mail("Hello", &[named(name, file)])
}

const TEXT: &[u8] = b"Some lines of a text.\r\n";

const LETTER: &[u8] = b"Subject: Hello\r\n\r\nHello";

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// What the policy says of each kind: attached, then named in an archive.
/// `None` is a refusal. It is written here a second time, as people read it.
fn policy(kind: FileKind) -> (Option<i32>, Option<i32>) {
    match kind {
        FileKind::Program => (None, None),
        // Its bytes tell, when it is attached.
        FileKind::OldProgram => (Some(0), Some(4)),
        FileKind::Script | FileKind::MacroDocument => (None, Some(6)),
        FileKind::ProjectScript => (None, Some(4)),
        FileKind::Page | FileKind::Shortcut => (Some(4), Some(4)),
        // Its bytes are none of an archive here, and one in another is not read.
        FileKind::Archive => (Some(2), Some(2)),
        FileKind::Message => (Some(2), Some(0)),
        FileKind::Drawing
        | FileKind::RichText
        | FileKind::Document
        | FileKind::Pdf
        | FileKind::OutlookFiles
        | FileKind::Picture
        | FileKind::Media
        | FileKind::Text
        | FileKind::Calendar
        | FileKind::Contact
        | FileKind::Signature => (Some(0), Some(0)),
    }
}

#[tokio::test]
async fn every_end_of_a_name_has_what_the_policy_says_of_it() {
    let stage = Stage::new().await;
    for &kind in FileKind::ALL {
        let (alone, archived) = policy(kind);
        for end in kind.extensions() {
            let name = format!("file.{}", end.to_uppercase());
            let in_zip = attached("files.zip", &made::zip_of(&["read.me", &name]));
            for (mail, expected, whether) in [
                (attached(&name, TEXT), alone, "attached"),
                (in_zip, archived, "in an archive"),
            ] {
                let (is_refused, signals) = stage.found(&mail).await;
                let points: i32 = signals.iter().map(|(_, points)| points).sum();
                assert_eq!(is_refused, expected.is_none(), "{name} {whether}");
                if let Some(expected) = expected {
                    assert_eq!(points, expected, "{name} {whether}: {signals:?}");
                }
            }
        }
    }
}

/// An honest file beside each that is refused.
#[tokio::test]
async fn honest_files_are_taken_and_cost_nothing() {
    let stage = Stage::new().await;
    let document = made::compound(made::OLD_DOCUMENT, [0; 16]);
    let sources = made::zip_of(&["src/main.rs", "src/lib.py", "README.md", "build.sh"]);
    let book = made::zip_of(&["mimetype", "OEBPS/one.xhtml", "OEBPS/code.js", "cover.svg"]);
    let page = b"<html><body>A page";
    let drawing = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><path/></svg>";
    let pdf = b"%PDF-1.7\n1 0 obj";
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
    let signature = "Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
                     Content-Disposition: attachment; filename=smime.p7s";
    let meeting = "Content-Type: text/calendar; method=REQUEST; name=invite.ics";
    let report = "Content-Type: application/tlsrpt+gzip; name=\"a.example!b.example!1.json.gz\"";
    let gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\xff{}";
    let card = "Content-Type: text/vcard; name=me.vcf";
    let status = "Content-Type: message/delivery-status";
    let site = "Content-Type: application/pdf; name=\"www.example.com\"";
    let shown = "Content-Type: text/html; charset=utf-8";
    let two_names = "Content-Type: text/plain\r\nContent-Disposition: attachment; \
                     filename=\"Notes vue.js ete.txt\"; \
                     filename*=utf-8''Notes%20vue.js%20%C3%A9t%C3%A9.txt";
    // What LibreOffice writes in one without a macro.
    let open = [
        "mimetype",
        "content.xml",
        "Basic/script-lc.xml",
        "Basic/Standard/script-lb.xml",
        "META-INF/manifest.xml",
    ];
    let compiled = ["hw/main.py", "hw/__pycache__/main.cpython-312.pyc"];
    let flat = b"<?xml version='1.0'?><office:document><office:scripts><office:script>\
        <ooo:libraries/></office:script></office:scripts></office:document>";
    let twice = "Content-Type: application/pdf; name=a.pdf\r\n\
                 Content-Type: application/pdf; name=a.pdf \r\nContent-ID: <1@a>\r\nContent-ID: <1@a>";
    // What Debian declares of any `.com`.
    let zone = "Content-Type: application/x-msdos-program; name=\"export-example.com\"";
    let words = "<svg><style>a:embed{x:y}</style><text style='unicode-bidi:embed'>only = 3</text>\
        <a href='https://example.org/a?b /online=1'><g aria-label='on' data-on='1' one='2'/></a></svg>";
    let forwarded = "Content-Type: message/rfc822; name=\"Our site example.com.eml\"";
    let wide_card = "Content-Type: text/vcard; name=card";
    let dated = "Content-Type: text/plain; name=\"Notes of 12.2026\"";
    for (what, part) in [
        ("an old document", named("letter.doc", &document)),
        ("a document", named("letter.docx", &made::office(&[]))),
        (
            "a sheet",
            named("accounts.xlsx", &made::office(&["xl/workbook.xml"])),
        ),
        ("a PDF", named("invoice.pdf", pdf)),
        (
            "a PDF without a name",
            part("Content-Type: application/pdf", pdf),
        ),
        ("sources", named("project.zip", &sources)),
        ("a book", named("novel.epub", &book)),
        ("a script of a shell", named("install.sh", b"#!/bin/sh\n")),
        ("a signature", part(signature, b"\x30\x82\x01\0")),
        ("a meeting", part(meeting, b"BEGIN:VCALENDAR")),
        ("a card", part(card, b"BEGIN:VCARD")),
        ("a report", part(report, gzip)),
        ("a drawing", named("plan.svg", drawing)),
        ("a picture", named("photo.png", png)),
        ("a picture with the end of another", named("photo.jpg", png)),
        ("a page that is shown", part(shown, page)),
        ("a page kept as a text", named("notes.txt", page)),
        ("a bounce", part(status, b"Status: 5.1.1")),
        ("a name that ends as an address", part(site, pdf)),
        (
            "addresses in an archive",
            named(
                "sites.zip",
                &made::zip_of(&["sites/www.example.com", "user@example.com"]),
            ),
        ),
        ("a name of this and that", part(two_names, TEXT)),
        (
            "a sheet of the open suite",
            named("accounts.ods", &made::zip_of(&open)),
        ),
        ("homework", named("homework.zip", &made::zip_of(&compiled))),
        ("a flat sheet without a macro", named("accounts.fods", flat)),
        ("headers that are there twice", part(twice, pdf)),
        ("a zone with the type of a program", part(zone, TEXT)),
        ("words of a drawing", named("logo.svg", words.as_bytes())),
        ("a message with a name", part(forwarded, LETTER)),
        (
            "a drawing with a prefix",
            named("logo.svg", b"<s:svg xmlns:s='x'><s:path/></s:svg>"),
        ),
        ("a card in UTF-16", part(wide_card, &wide("BEGIN:VCARD"))),
        ("a text with a date for an end", part(dated, TEXT)),
        ("a name without an end", named("README", TEXT)),
        ("an empty file", named("empty.dat", b"")),
        (
            "a text with the letters of a program",
            named("a.txt", b"MZ is a town"),
        ),
    ] {
        let mail = mail("Hello", &[part]);
        let (is_refused, signals) = stage.found(&mail).await;
        assert!(!is_refused && signals.is_empty(), "{what}: {signals:?}");
    }
}

/// A program is one whatever it is called, wherever it is.
#[tokio::test]
async fn the_bytes_tell_what_a_name_hides() {
    let stage = Stage::new().await;
    let program = made::program();
    let macros = [
        &[("Root Entry", 5), ("Macros", 1), ("VBA", 1)][..],
        made::OLD_DOCUMENT,
    ]
    .concat();
    let in_office = |name: &str| made::office(&[name]);
    for (what, part) in [
        ("a program named as a picture", named("photo.jpg", &program)),
        ("one without an end", named("README", &program)),
        (
            "one with the end of an address",
            named("www.example.com", &program),
        ),
        (
            "one that is no attachment",
            part("Content-Type: image/png", &program),
        ),
        (
            "one in the text",
            part("Content-Type: text/plain", &program),
        ),
        ("an ELF", named("tool", b"\x7fELF\x02\x01\x01")),
        (
            "macros in an old document",
            named("a.doc", &made::compound(&macros, [0; 16])),
        ),
        (
            "macros in a new one",
            named("a.docx", &in_office("word/vbaProject.bin")),
        ),
        (
            "a program in winmail.dat",
            named("winmail.dat", &made::tnef("SETUP.EXE", "setup.exe", b"-")),
        ),
        (
            "macros in a flat one",
            named(
                "a.fods",
                b"<office:document><ooo:module ooo:name='a'>Sub x</ooo:module>",
            ),
        ),
        (
            "macros in a flat one named as a text",
            named(
                "a.xml",
                b"<office:document><script:module>Sub x</script:module>",
            ),
        ),
        (
            "a compressed program",
            named("setup.exe.gz", b"\x1f\x8b\x08\0\0\0\0\0\0\xff-"),
        ),
    ] {
        assert!(stage.is_refused(&mail("Hello", &[part])).await, "{what}");
    }
}

#[tokio::test]
async fn every_name_a_reader_may_take_counts() {
    let stage = Stage::new().await;
    let two = "Content-Type: application/pdf; name=\"a.exe\"\r\n\
               Content-Disposition: attachment; filename=\"a.pdf\"";
    let declared = "Content-Type: application/x-msdownload\r\nContent-Disposition: attachment";
    let turned = "Content-Type: application/pdf; name=\"=?utf-8?q?invoice=E2=80=AEfdp.exe?=\"";
    let of_two_headers = [
        "Content-Disposition: attachment; filename=\"a.exe\"\r\n\
         Content-Disposition: attachment; filename=\"a.pdf\"",
        "Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"a.exe\"",
        "Content-Disposition: attachment; filename=\"a.exe\"\r\n\
         Content-Disposition: attachment",
        "Content-Type: a/b; name=\"a.exe\"\r\nContent-Type: a/b; name=\"a.txt\"",
        "Content-Type: application/x-msdownload\r\nContent-Type: text/plain",
    ];
    let without_an_end = [
        "Content-Type: application/hta; name=invoice",
        "Content-Type: application/x-msdownload; name=\"invoice\"",
    ];
    // They hold others, and are saved by their name all the same.
    let holders = [
        "Content-Type: message/rfc822; name=\"a.exe\"",
        "Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"a.hta\"",
        "Content-Type: multipart/mixed; boundary=c; name=\"a.js\"",
    ];
    let headers = [two, declared, turned].into_iter().chain(of_two_headers);
    for header in headers.chain(without_an_end).chain(holders) {
        assert!(
            stage
                .is_refused(&mail("Hello", &[part(header, TEXT)]))
                .await,
            "{header}"
        );
    }
    for name in ["setup.exe. .", "SETUP.ExE", "invoice.pdf.scr", "a.pdf .js"] {
        assert!(stage.is_refused(&attached(name, TEXT)).await, "{name}");
    }
    // The name is a program's for who cuts it at the space, and the bytes are
    // those of the PDF it says it is.
    let cut = "Content-Type: application/pdf; name=Node.js guide.pdf";
    assert_eq!(
        stage
            .points(&mail("Hello", &[part(cut, b"%PDF-1.7")]))
            .await,
        0
    );
    // Nothing else says it, so it counts, and never refuses.
    let holder = "Content-Type: message/rfc822; name=setup.exe of may.eml";
    for header in [cut, holder] {
        let (is_refused, signals) = stage.found(&mail("Hello", &[part(header, LETTER)])).await;
        assert!(!is_refused, "{header}");
        assert_eq!(signals, [("unclear-file-name".to_owned(), 4)], "{header}");
    }
    // A type alone never refuses beside an end nobody knows, and is not read
    // when there is a known one. Nor do quotes in the middle of a name, which
    // some leave out.
    for header in [
        "Content-Type: text/javascript; name=\"button.jsx\"",
        "Content-Type: application/x-msdownload; name=\"plan.dwg\"",
        "Content-Type: application/x-msdownload; name=\"invoice 12.2026\"",
        "Content-Type: text/html; name=\"App.vue\"",
        "Content-Disposition: attachment; filename=\"a.txt\".exe",
        "Content-Disposition: attachment; filename=\"a.txt\" .exe",
        "Content-Disposition: attachment; filename=\"a.e\"xe",
        "Content-Disposition: attachment; filename=a.\"exe\"",
    ] {
        let mail = mail("Hello", &[part(header, TEXT)]);
        let verdict = stage.judge(&mail, Refusals::Made).await;
        assert_eq!(verdict.refusal, None, "{header}");
        let [signal] = verdict.findings.signals() else {
            panic!("{header}: {:?}", verdict.findings.signals());
        };
        assert_eq!(signal.name, "unclear-file-name", "{header}");
        assert_eq!(signal.score, Score::points(4), "{header}");
    }
    // Two headers are a sign when they differ.
    for header in [
        "Content-Type: text/plain\r\nContent-Type: text/plain; charset=utf-8",
        "Content-Type: a/b; name=a.txt\r\nContent-Type: a/b; name=b.txt",
        "Content-Type: message/rfc822\r\nContent-Type: Message/rfc822",
    ] {
        let (is_refused, signals) = stage.found(&mail("Hello", &[part(header, LETTER)])).await;
        assert!(!is_refused, "{header}");
        assert_eq!(signals, [("odd-file-name".to_owned(), 1)], "{header}");
    }
    // A wrong type is a small sign when there is a name.
    let wrong = "Content-Type: application/x-msdownload; name=a.pdf";
    let (_, signals) = stage
        .found(&mail("Hello", &[part(wrong, b"%PDF-1.7")]))
        .await;
    assert_eq!(signals, [("odd-file-name".to_owned(), 1)]);
    let turned = "Content-Type: application/pdf; name=\"=?utf-8?q?invoice=E2=80=AE_txt.pdf?=\"";
    let (_, signals) = stage
        .found(&mail("Hello", &[part(turned, b"%PDF-1.7")]))
        .await;
    assert_eq!(signals, [("odd-file-name".to_owned(), 1)]);
}

#[tokio::test]
async fn what_scores_does_once_for_each_class() {
    let stage = Stage::new().await;
    let script = b"<svg><script>alert(1)</script></svg>";
    let object = b"{\\rtf1{\\object\\objocx}}";
    let project = made::zip_of(&["app/index.js", "app/run.cmd", "app/index.html"]);
    let sheets = made::zip_of(&["accounts.xlsm"]);
    let nested = made::zip_of(&["more.zip"]);
    let closed = b"7z\xbc\xaf\x27\x1c\0\x04";
    let hidden = format!(
        "<!--{}--><svg><a href='&#106;avascript:x'/></svg>",
        "x".repeat(5_000)
    );
    let secret = [
        ("Root Entry", 5),
        ("EncryptionInfo", 2),
        ("EncryptedPackage", 2),
    ];
    let locked = made::compound(&secret, [0; 16]);
    for (what, parts, expected) in [
        (
            "a page",
            vec![named("a.html", b"<html>")],
            vec![("active-page", 4)],
        ),
        (
            "two pages",
            vec![named("a.html", b"<html>"), named("b.htm", b"<html>")],
            vec![("active-page", 4)],
        ),
        (
            "a drawing that acts",
            vec![named("a.svg", script)],
            vec![("active-page", 4)],
        ),
        (
            "rich text",
            vec![named("a.rtf", object)],
            vec![("risky-file", 4)],
        ),
        (
            "rich text named as a document",
            vec![named("a.doc", object)],
            vec![("risky-file", 4), ("odd-file-name", 0)],
        ),
        (
            "a shortcut",
            vec![named("a.url", TEXT)],
            vec![("risky-file", 4)],
        ),
        (
            "a project",
            vec![named("a.zip", &project)],
            vec![("script", 6), ("active-page", 0)],
        ),
        (
            "a whole web site",
            vec![named(
                "site.zip",
                &made::zip_of(&["index.html", "style.css", "script.js"]),
            )],
            vec![("active-page", 4), ("risky-file", 0)],
        ),
        (
            "a sheet with macros among the others",
            vec![named(
                "2026.zip",
                &made::zip_of(&["1.pdf", "2.pdf", "3.xlsx", "4.docx", "5.csv", "a.xlsm"]),
            )],
            vec![("risky-file", 4)],
        ),
        (
            "a script among documents",
            vec![named(
                "2026.zip",
                &made::zip_of(&["1.pdf", "2.pdf", "3.xlsx", "4.docx", "5.csv", "a.js"]),
            )],
            vec![("script", 6)],
        ),
        (
            "a web site with a folder called by its address",
            vec![named(
                "site.zip",
                &made::zip_of(&["index.html", "sites/example.com"]),
            )],
            vec![("active-page", 4), ("unclear-file-name", 0)],
        ),
        (
            "a page and a shortcut",
            vec![named("a.html", b"<html>"), named("b.url", TEXT)],
            vec![("active-page", 4), ("risky-file", 0)],
        ),
        (
            "an old program that passes for an invoice",
            vec![named("a.zip", &made::zip_of(&["invoice.pdf.com"]))],
            vec![("unclear-file-name", 4)],
        ),
        (
            "compiled Python alone",
            vec![named("a.zip", &made::zip_of(&["main.pyc"]))],
            vec![("risky-file", 4)],
        ),
        (
            "the sources of an application",
            vec![named(
                "a.zip",
                &made::zip_of(&["src/main.c", "org.example.App.desktop"]),
            )],
            vec![("risky-file", 4)],
        ),
        (
            "the work of a machine tool",
            vec![named("O1001.prg", TEXT)],
            vec![("risky-file", 4)],
        ),
        (
            "a drawing with parts of a script in its entities",
            vec![named(
                "a.svg",
                b"<!DOCTYPE svg [<!ENTITY j 'java'><!ENTITY s 'script:x'>]><svg><a href='&j;&s;'/></svg>",
            )],
            vec![("unread-file", 2)],
        ),
        (
            "sheets with macros",
            vec![named("a.zip", &sheets)],
            vec![("macros", 6)],
        ),
        (
            "a presentation with a sheet that has macros",
            vec![named(
                "deck.pptx",
                &made::office(&["ppt/embeddings/sheet.xlsm"]),
            )],
            vec![("risky-file", 4)],
        ),
        (
            "a notebook in winmail.dat",
            vec![named(
                "winmail.dat",
                &made::tnef("A.DAT", "a.dat", NOTEBOOK),
            )],
            vec![("risky-file", 4)],
        ),
        (
            "a drawing that hides what it does",
            vec![named("a.svg", hidden.as_bytes())],
            vec![("active-page", 4)],
        ),
        (
            "a drawing by its type alone",
            vec![part(
                "Content-Type: image/svg+xml; name=a.txt",
                hidden.as_bytes(),
            )],
            vec![("active-page", 4), ("odd-file-name", 0)],
        ),
        (
            "an old program or an address",
            vec![named("sites.zip", &made::zip_of(&["sites/example.com"]))],
            vec![("unclear-file-name", 4)],
        ),
        (
            "a compressed zone",
            vec![named(
                "www.example.com.gz",
                b"\x1f\x8b\x08\0\0\0\0\0\0\xff-",
            )],
            vec![("unread-file", 2)],
        ),
        (
            "a compressed drawing",
            vec![named("a.svgz", b"\x1f\x8b\x08\0\0\0\0\0\0\xff-")],
            vec![("unread-file", 2)],
        ),
        (
            "a document with a password",
            vec![named("a.docx", &locked)],
            vec![("locked-file", 4)],
        ),
        (
            "a part of a message",
            vec![
                "Content-Type: message/partial; id=x; number=1; total=2\r\n\r\nHello\r\n"
                    .to_owned(),
            ],
            vec![("unread-file", 2)],
        ),
        (
            "uuencode without a name",
            vec!["Content-Transfer-Encoding: X-UUencode\r\n\r\nbegin 644 a.exe\r\n".to_owned()],
            vec![("unread-file", 2)],
        ),
        (
            "an archive in one",
            vec![named("a.zip", &nested)],
            vec![("unread-file", 2)],
        ),
        (
            "a 7z",
            vec![named("a.7z", closed)],
            vec![("unread-file", 2)],
        ),
        (
            "no zip",
            vec![named("a.zip", TEXT)],
            vec![("unread-file", 2)],
        ),
        (
            "a message as a file",
            vec![named("a.eml", TEXT)],
            vec![("unread-file", 2)],
        ),
        (
            "a PDF that is a picture",
            vec![named("a.pdf", b"\x89PNG\r\n\x1a\n")],
            vec![("odd-file-name", 1)],
        ),
        (
            "an encoding nobody knows",
            vec![
                "Content-Type: application/pdf; name=a.pdf\r\n\
                 Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin\r\n"
                    .to_owned(),
            ],
            vec![("unread-file", 2)],
        ),
    ] {
        let (is_refused, mut signals) = stage.found(&mail("Hello", &parts)).await;
        assert!(!is_refused, "{what}");
        signals.sort_by_key(|(_, points)| std::cmp::Reverse(*points));
        let expected = expected
            .into_iter()
            .map(|(name, points)| (name.to_owned(), points));
        assert_eq!(signals, expected.collect::<Vec<_>>(), "{what}");
    }
}

/// Some programs name the texts of which their reader sees one.
#[tokio::test]
async fn a_named_body_is_no_file_and_a_named_page_beside_it_is_one() {
    let stage = Stage::new().await;
    let alternative = |last: &str| {
        let page = part(last, b"<p>Hello</p>");
        let text = "--c\r\nContent-Type: text/plain; name=body.txt\r\n\r\nHello\r\n";
        let several = format!(
            "Content-Type: multipart/alternative; boundary=c\r\n\r\n{text}--c\r\n{page}--c--\r\n"
        );
        mail("Hello", &[several])
    };
    let inline = "Content-Type: text/html; name=\"mail.html\"\r\nContent-Disposition: inline";
    assert_eq!(stage.points(&alternative(inline)).await, 0);
    let attached = "Content-Type: text/html; name=\"mail.html\"\r\n\
                    Content-Disposition: attachment";
    assert_eq!(stage.points(&alternative(attached)).await, 4);
    assert_eq!(
        stage.points(&mail("Hello", &[part(inline, b"<p>")])).await,
        4
    );
    let program = "Content-Type: text/html; name=\"mail.exe\"";
    assert!(stage.is_refused(&alternative(program)).await);
}

/// How a notebook of OneNote starts.
const NOTEBOOK: &[u8] = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3";

#[tokio::test]
async fn a_password_beside_a_locked_archive_adds_to_it() {
    let stage = Stage::new().await;
    let locked = made::zip(&[made::Zipped {
        flags: 1,
        ..made::zipped("invoice.pdf")
    }]);
    let mail = |text| mail(text, &[named("a.zip", &locked)]);
    assert_eq!(stage.points(&mail("Here it is.")).await, 4);
    assert_eq!(stage.points(&mail("Password: 1234")).await, 6);
    // Alone it says nothing.
    assert_eq!(stage.points(&self::mail("Password: 1234", &[])).await, 0);
}

#[tokio::test]
async fn the_operator_has_the_files_scored_instead() {
    let programs = FilePolicy {
        programs: FileRule::Score,
        ..FilePolicy::default()
    };
    let macros = FilePolicy {
        macros: FileRule::Score,
        ..FilePolicy::default()
    };
    let kinds = [
        ("a.exe", TEXT.to_vec(), programs),
        ("a.js", TEXT.to_vec(), programs),
        ("a.zip", made::zip_of(&["a.exe"]), programs),
        ("a.xlsm", made::office(&["xl/vbaProject.bin"]), macros),
    ];
    for policy in [programs, macros] {
        let setup = Setup {
            policy,
            ..Setup::default()
        };
        let stage = setup.stage().await;
        for (name, file, scored_by) in &kinds {
            let mail = attached(name, file);
            if policy == *scored_by {
                assert_eq!(stage.points(&mail).await, 8, "{name}");
            } else {
                assert!(stage.is_refused(&mail).await, "{name}");
            }
        }
    }
}

/// The sender looks for a file that ends as the reply says.
#[tokio::test]
async fn a_refusal_names_no_end_the_file_has_not() {
    let stage = Stage::new().await;
    let typed = "Content-Type: application/x-msdownload; name=\"tool\"";
    let program = made::program();
    for (part, words) in [
        (part(typed, TEXT), "a program, attached"),
        (part(typed, &program), "a program, attached"),
        (named("plan.dwg", &program), "a program, attached"),
        (named("photo.jpg", &program), "a program (.jpg), attached"),
    ] {
        let verdict = stage.judge(&mail("Hello", &[part]), Refusals::Made).await;
        let file = verdict.findings.refused_file().expect("the file");
        assert_eq!(file.to_string(), words);
    }
}

/// What is written down names no file, and the reason has what the sender is
/// told.
#[tokio::test]
async fn a_refusal_tells_the_class_and_the_end_of_the_name_alone() {
    let stage = Stage::new().await;
    let mail = attached("Payroll of Alice.scr", TEXT);
    let verdict = stage.judge(&mail, Refusals::Made).await;
    let forbidden = HardSignal::ForbiddenAttachment;
    assert_eq!(verdict.refusal, Some(RefusalReason::Hard(forbidden)));
    let file = verdict.findings.refused_file().expect("the file");
    assert_eq!(file.to_string(), "a program (.scr), attached");
    let [signal] = verdict.findings.signals() else {
        panic!("one signal");
    };
    assert_eq!(signal.detail.as_deref(), Some("a program (.scr), attached"));
    // The postmaster has to be reachable about it.
    let verdict = stage.judge(&mail, Refusals::Withheld).await;
    assert_eq!(verdict.refusal, None);
    let withheld = verdict.findings.withheld().expect("withheld");
    assert_eq!(withheld.reason, forbidden.code());
}

#[tokio::test]
async fn what_was_not_read_is_never_clean() {
    let stage = Stage::new().await;
    let mut parts = vec![part("Content-Type: text/plain", b"-"); MIME_PARTS_MAX];
    parts.push(named("a.exe", TEXT));
    let (is_refused, signals) = stage.found(&mail("Hello", &parts)).await;
    assert!(!is_refused);
    assert_eq!(signals, [("message-not-whole".to_owned(), 4)]);

    // A message attached in base64 is opened in memory that is borrowed.
    let inner = attached("photo.jpg", &made::program());
    let outer = mail("Hello", &[part("Content-Type: message/rfc822", &inner)]);
    assert_eq!(
        stage.purse.asked.load(Ordering::Relaxed),
        0,
        "borrowed before"
    );
    assert!(stage.is_refused(&outer).await);
    assert_eq!(stage.purse.asked.load(Ordering::Relaxed), 1);
    let poor = Setup {
        has_memory: false,
        ..Setup::default()
    };
    let poor = poor.stage().await;
    assert_eq!(poor.points(&outer).await, 2);
    // A name takes no memory.
    let inner = attached("a.exe", TEXT);
    let outer = mail("Hello", &[part("Content-Type: message/rfc822", &inner)]);
    assert!(poor.is_refused(&outer).await);
}

#[tokio::test]
async fn a_listed_file_refuses_or_scores_by_who_lists_it() {
    let (bad, doubtful) = (&b"%PDF-1.7 bad"[..], &b"%PDF-1.7 doubtful"[..]);
    let stage = Setup::asking(&[bad], &[doubtful, bad]).stage().await;
    let verdict = stage.judge(&attached("a.pdf", bad), Refusals::Made).await;
    let reason = RefusalReason::Hard(HardSignal::MaliciousHash);
    assert_eq!(verdict.refusal, Some(reason));
    assert_eq!(verdict.findings.refused_file(), None);
    let detail = verdict.findings.signals()[0]
        .detail
        .clone()
        .expect("a detail");
    let (service, written) = detail.split_once(' ').expect("two words");
    let hex: String = digest(bad)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!((service, written), (SURE, hex.as_str()));

    // Two of them score once.
    let parts = [named("a.pdf", doubtful), named("b.pdf", doubtful)];
    let (is_refused, signals) = stage.found(&mail("Hello", &parts)).await;
    assert!(!is_refused);
    assert_eq!(signals, [("listed-file".to_owned(), 5)]);
    // Of a file nobody knows, nothing is said.
    assert_eq!(stage.points(&attached("a.pdf", b"%PDF-1.7 mine")).await, 0);
}

#[tokio::test]
async fn no_digest_of_a_personal_file_leaves_the_host() {
    let stage = Setup::asking(&[], &[]).stage().await;
    let parts = [
        named("photo.png", b"\x89PNG\r\n\x1a\n-"),
        named("photo.pdf", b"\x89PNG\r\n\x1a\n--"),
        named("song.mp3", b"ID3-"),
        named("film.mp4", b"\0\0\0\x18ftypisom"),
        named("notes.txt", TEXT),
        named("README", b"Some text without an end."),
        named("README", &wide("Some text without an end.")),
        named("README", &[&b"\xfe\xff"[..], b"\x04\x10\x04\x11"].concat()),
        named("README", b"caf\xe9"),
        named("notes.txt", b"caf\xe9"),
        named("notes.txt", &wide("Some text without an end.")),
        part("Content-Type: text/plain; name=README", TEXT),
        part(
            "Content-Type: application/pkcs7-mime; name=smime",
            b"\x30\x82\x01\0",
        ),
        part("Content-Type: application/pkcs7-mime", b"\x30\x82\x01\0"),
        part("Content-Type: application/pgp-encrypted", b"\x01\x02"),
        part("Content-Type: text/vcard; name=card", b"\x01\x02"),
        part(
            "Content-Type: text/calendar; name=\"Meeting 12.2026\"",
            b"\x01\x02",
        ),
        named("invite.ics", b"BEGIN:VCALENDAR"),
        named("me.vcf", b"BEGIN:VCARD"),
        named("smime.p7s", b"\x30\x82\x01\0"),
        named("mail.eml", b"Subject: Hello\r\n\r\n"),
        named("empty.pdf", b""),
        part("Content-Type: text/html", b"<html>shown"),
    ];
    for part in &parts {
        stage
            .found(&mail("Hello", std::slice::from_ref(part)))
            .await;
        assert_eq!(stage.asked(), Vec::<[u8; 32]>::new(), "{part}");
    }
    // Nor any of a message that is refused.
    let refused = mail(
        "Hello",
        &[named("a.exe", TEXT), named("a.pdf", b"%PDF-1.7")],
    );
    assert!(stage.is_refused(&refused).await);
    assert_eq!(stage.asked(), Vec::<[u8; 32]>::new());
    // And each of the others is asked about once.
    let unknown = b"\x01\x02\x03 of no kind";
    let [declared, called] = [b"\x01\x02\x03 declared", b"\x01\x02\x03 called  "];
    let asked = mail(
        "Hello",
        &[
            named("a.pdf", b"%PDF-1.7"),
            named("b.bin", unknown),
            part("Content-Type: text/plain; name=notes", declared),
            named("notes.txt", called),
        ],
    );
    stage.found(&asked).await;
    let asked: BTreeSet<_> = stage.asked().into_iter().collect();
    assert_eq!(
        asked,
        BTreeSet::from([
            digest(b"%PDF-1.7"),
            digest(unknown),
            digest(declared),
            digest(called)
        ])
    );
}

/// Nobody hides a file behind many others: the most dangerous come first, and
/// what was not asked about is said.
#[tokio::test]
async fn the_services_are_asked_about_the_most_dangerous_files() {
    let mut setup = Setup::asking(&[], &[]);
    setup.policy.programs = FileRule::Score;
    let stage = setup.stage().await;
    let documents = (0..REPUTATION_ASKED_PER_MESSAGE_MAX)
        .map(|number| named("a.pdf", format!("%PDF-1.7 {number}").as_bytes()));
    let mut parts: Vec<_> = documents.collect();
    assert_eq!(stage.points(&mail("Hello", &parts)).await, 0);
    stage.asked();
    let program = made::program();
    parts.push(named("last.exe", &program));
    let (_, signals) = stage.found(&mail("Hello", &parts)).await;
    assert!(
        signals.contains(&("unread-file".to_owned(), 0)),
        "{signals:?}"
    );
    assert!(stage.asked().contains(&digest(&program)));
}

/// What is asked about first goes by the bytes, the names that agree with them
/// and the macros.
#[test]
fn the_most_dangerous_files_come_first() {
    let turn_of = |name: &str, file: &[u8]| {
        let bytes = attached(name, file);
        let message = tabellarius_mime::read(&bytes);
        let part = message.parts.last().expect("a part");
        let place = message.parts.len() - 1;
        let mut bodies = Bodies::new(&message, &bytes);
        let mut file = bodies.file(place, &|| true).expect("a file");
        let found = examine(&mut file, &ends(part)).expect("not stopped");
        turn(&message, part, &found, false)
    };
    let old = |more| made::compound(&[made::OLD_DOCUMENT, more].concat(), [0; 16]);
    let pdf = turn_of("a.pdf", b"%PDF-1.7");
    let document = turn_of("a.doc", &old(&[]));
    let macros = turn_of("a.doc", &old(&[("VBA", 1)]));
    let program = turn_of("a.exe", &made::program());
    assert!(program < macros && macros < document && document < pdf);
    // A name that the bytes deny gives no better place.
    assert_eq!(turn_of("a.exe", b"%PDF-1.7"), pdf);
    assert_eq!(turn_of("a.png", b"\x89PNG\r\n\x1a\n"), None);
}

/// Whoever makes the layer late does not get a program in: the message comes
/// again.
#[tokio::test]
async fn a_message_whose_files_are_not_read_in_time_is_to_come_again() {
    let stage = Stage::new().await;
    let bytes = attached("a.pdf", b"%PDF-1.7");
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let mail = Arc::new(Mail::new(bytes, message, Arc::default()));
    let accounts = [AccountId::from_allocated(NonZeroU64::MIN)];
    let pool = stage.site.store().blocking();
    // Every thread has other work until the verdict is there.
    let (frees, freed) = std::sync::mpsc::channel::<()>();
    let freed = Arc::new(Mutex::new(freed));
    let mut others = tokio::task::JoinSet::new();
    let (begins, mut begun) = tokio::sync::mpsc::unbounded_channel();
    for _ in 0..STORE_BLOCKING_THREADS {
        let (pool, freed, begins) = (pool.clone(), Arc::clone(&freed), begins.clone());
        others.spawn(async move {
            let work = move || {
                begins.send(()).expect("the test waits");
                freed.lock().expect("held").recv()
            };
            pool.run(work).await
        });
    }
    for _ in 0..STORE_BLOCKING_THREADS {
        begun.recv().await.expect("a thread");
    }
    // The time goes by as soon as nothing has work but these.
    tokio::time::pause();
    let verdict = stage
        .filter
        .judge_message(&pool, &mail, &accounts, Refusals::Made)
        .await;
    tokio::time::resume();
    drop(frees);
    others.join_all().await;
    let failures: Vec<_> = verdict.failures.iter().map(|failed| failed.cause).collect();
    assert_eq!(failures, [Cause::Late]);
    assert!(verdict.is_deferred && verdict.refusal.is_none());
}

/// A service that never answers costs its own answers.
#[tokio::test]
async fn the_policy_does_not_wait_for_the_services() {
    let mut setup = Setup::asking(&[], &[]);
    setup.asker.hangs = true;
    let stage = setup.stage().await;
    let project = made::zip_of(&["index.js"]);
    assert_eq!(stage.points(&attached("a.zip", &project)).await, 6);
}

/// The message is judged by what the policy finds, and not put off: the operator is told.
#[tokio::test]
async fn a_lookup_that_panics_is_counted_once_and_puts_nothing_off() {
    let mut setup = Setup::asking(&[], &[]);
    setup.asker.breaks = true;
    let stage = setup.stage().await;
    let project = attached("a.zip", &made::zip_of(&["index.js"]));
    let verdict = stage.judge(&project, Refusals::Made).await;
    assert!(!verdict.is_deferred && verdict.unjudged_by.is_empty());
    let health = stage.filter.health().next().expect("the layer");
    assert_eq!((health.layer, health.panics), (Files::NAME, 1));
    assert_eq!(stage.points(&project).await, 6);
}

/// A page with a text nobody sees and a link that shows another domain.
fn page() -> String {
    // Words that differ, so that each counts.
    let hidden: String = (0..120).map(|at| format!("word{at} ")).collect();
    let page = format!(
        "<p>Your parcel waits for you at the desk.</p><p style=display:none>{hidden}</p>\
         <a href=https://one.example/a>https://two.example/a</a>"
    );
    part("Content-Type: text/html", page.as_bytes())
}

/// The record of a message for `postmaster` says what both found, and so does
/// the row of one that is refused.
#[tokio::test]
async fn a_refused_file_and_what_the_page_says_are_in_one_record() {
    let stage = Setup {
        reads_content: true,
        ..Setup::default()
    };
    let stage = stage.stage().await;
    let bytes = mail("Hello", &[page(), named("a.exe", TEXT)]);
    let refused = stage.judge(&bytes, Refusals::Made).await;
    let reason = RefusalReason::Hard(HardSignal::ForbiddenAttachment);
    assert_eq!(refused.refusal, Some(reason));
    let withheld = stage.judge(&bytes, Refusals::Withheld).await;
    assert_eq!(withheld.refusal, None);
    assert_eq!(refused.findings.signals(), withheld.findings.signals());

    let message = Arc::new(tabellarius_mime::read(&bytes));
    let mail = Arc::new(Mail::new(bytes, message, Arc::default()));
    let account = Account {
        id: AccountId::from_allocated(NonZeroU64::MIN),
        tag: None,
    };
    let pool = stage.site.store().blocking();
    let copy = stage
        .filter
        .judge_account(&pool, &mail, &withheld.findings, &account)
        .await;
    assert_eq!(copy.decision, Decision::Junk);
    let read = VerdictRecord::from_bytes(&copy.record.to_bytes().expect("encoded"));
    let read = read.expect("read");
    assert_eq!(read, copy.record);
    let signals: BTreeSet<_> = read
        .signals
        .iter()
        .map(|signal| (&*signal.layer, &*signal.name, signal.is_decisive))
        .collect();
    for wanted in [
        ("files", "forbidden-attachment", true),
        ("content", "hidden-text-much", false),
        ("content", "link-shows-another", false),
    ] {
        assert!(signals.contains(&wanted), "{signals:?}");
    }
    let layers: Vec<_> = read.layers.iter().map(|layer| &*layer.name).collect();
    assert_eq!(layers, ["files", "content"]);
}

/// Two rounds wait for services that are silent, one after the other: neither
/// is late, and both tell what they have.
#[tokio::test]
async fn both_rounds_with_silent_services_end_in_the_time_of_a_message() {
    let mut setup = Setup::asking(&[], &[]);
    setup.asker.hangs = true;
    setup.reads_content = true;
    let stage = setup.stage().await;
    let bytes = mail(
        "Hello",
        &[page(), named("a.zip", &made::zip_of(&["index.js"]))],
    );
    by_hand(async {
        let began = now();
        let time_goes_by = async {
            loop {
                // Nothing but the wait for a service takes time here.
                let is_waited_for = |rounds: usize| {
                    let files = usize::from(!stage.asker.asked.lock().expect("held").is_empty());
                    files + stage.asker.domains.load(Ordering::Relaxed).min(1) >= rounds
                };
                if is_waited_for(1) {
                    tokio::time::advance(Duration::from_millis(50)).await;
                }
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_micros(20));
                    tokio::task::yield_now().await;
                }
            }
        };
        let verdict = tokio::select! {
            verdict = stage.judge(&bytes, Refusals::Made) => verdict,
            () = time_goes_by => unreachable!("it has no end"),
        };
        let took = now() - began;
        assert!(took < SPAM_EVALUATION_TIME_MAX, "{took:?}");
        // Both did wait.
        assert!(took > SPAM_EVALUATION_TIME_MAX / 2, "{took:?}");
        assert!(!verdict.is_deferred && verdict.refusal.is_none());
        let names: Vec<_> = verdict
            .findings
            .signals()
            .iter()
            .map(|found| &*found.name)
            .collect();
        for wanted in ["script", "hidden-text-much", "link-lists-silent"] {
            assert!(names.contains(&wanted), "{names:?}");
        }
    })
    .await;
}

#[test]
fn the_names_of_the_classes_differ_and_fit() {
    let names: BTreeSet<_> = FileClass::ALL.iter().map(|class| class.name()).collect();
    assert_eq!(names.len(), FileClass::ALL.len());
    for rule in FileRule::ALL {
        assert_eq!(FileRule::from_name(rule.name()), Some(rule));
    }
}

/// The work stops with its time.
#[test]
fn nothing_is_read_once_the_time_is_over() {
    let bytes = attached("a.pdf", b"%PDF-1.7");
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let mail = Mail::new(bytes, message, Arc::default());
    let is_over = Budget::that_is(true);
    assert_eq!(look_at_each(&mail, true, &is_over), Err(Stopped));
    assert!(digests(&mail, &[1], &is_over).is_err());
}

/// A file in a message attached in base64 has all of that message decoded first: that
/// asks whether to go on as well.
#[test]
fn a_message_in_another_is_decoded_by_pieces() {
    const LENGTH: usize = 4 << 20;
    let inner = "Content-Type: multipart/mixed; boundary=b\n\n--b\n\n".to_owned()
        + &"a line\n".repeat(LENGTH / 7)
        + "--b\nContent-Type: application/pdf; name=a.pdf\n\n%PDF-1.7\n--b--\n";
    let bytes = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n".to_owned()
        + &STANDARD.encode(inner);
    let bytes = bytes.into_bytes();
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let last = message.parts.len() - 1;
    let mail = Mail::new(bytes, message, Arc::default());
    let budget = Budget::that_is(false);
    // The file itself is a few bytes.
    assert_eq!(digests(&mail, &[last], &budget).expect("in time").len(), 1);
    let asked = budget.asked.load(Ordering::Relaxed);
    assert!(asked >= LENGTH / (16 << 10), "{asked}");
}

const GUIDE: &str = include_str!("../../../../docs/operations/attachments.md");

/// The guide of the Operator has the policy as it is.
#[test]
fn the_guide_says_what_the_policy_does() {
    let outcome = |class: Option<FileClass>, is_in_archive| {
        let Some(class) = class else {
            return "taken".to_owned();
        };
        let file = DangerousFile {
            class,
            extension: None,
            is_in_archive,
        };
        match file.is_refused(FilePolicy::default()) {
            true => "refused".to_owned(),
            false => points(file.score()),
        }
    };
    let mut lines = Vec::new();
    for &kind in FileKind::ALL {
        let ends: Vec<_> = kind
            .extensions()
            .iter()
            .map(|end| format!("`{end}`"))
            .collect();
        let attached = match kind {
            FileKind::OldProgram => "by its bytes".to_owned(),
            // No zip, no RAR and no tar is one that is not read.
            FileKind::Archive => "by what it holds".to_owned(),
            kind => outcome(DangerousFile::attached_class(kind), false),
        };
        let archived = outcome(DangerousFile::archived_class(kind), true);
        lines.push(format!("| {} | {attached} | {archived} |", ends.join(" ")));
    }
    for &class in FileClass::ALL {
        let (name, words) = (class.name(), class.words());
        let [alone, archived] = [false, true].map(|is_in| outcome(Some(class), is_in));
        lines.push(format!("| `{name}` | {words} | {alone} | {archived} |"));
    }
    for (name, score) in [
        ("message-not-whole", NOT_WHOLE),
        ("password-given", PASSWORD_GIVEN),
        ("listed-file", LISTED),
    ] {
        lines.push(format!("- `{name}`, {}: ", points(score)));
    }
    let days = SPAM_TEXT_RETENTION.as_secs() / (24 * 60 * 60);
    lines.extend([
        format!("low confidence gives {}, once", points(LISTED)),
        format!("They get {}: Junk", points(SCORED_INSTEAD)),
        format!("text of {SPAM_TEXT_HASHED_MIN_BYTES} bytes or more"),
        format!(
            "gets {} for `listed-text`",
            points(crate::texts::KNOWN_TEXT)
        ),
        format!("the {SPAM_TEXTS_MAX} latest texts, each for {days} days"),
        format!(
            "{} send a message to Junk",
            points(Thresholds::default().junk)
        ),
    ]);
    let missing: Vec<_> = lines.iter().filter(|line| !GUIDE.contains(*line)).collect();
    assert!(missing.is_empty(), "{missing:#?}");
}

fn points(score: Score) -> String {
    match score.in_hundredths() / 100 {
        1 => "1 point".to_owned(),
        points => format!("{points} points"),
    }
}

/// A message of the largest default size with one file, one with as many files
/// as are looked at, and one whose archive has as many names as are read: each
/// digest of theirs is taken, within the time of the layer, and no memory is
/// borrowed.
#[tokio::test]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
async fn the_files_of_the_largest_messages_are_judged_in_time() {
    let stage = Setup::asking(&[], &[]).stage().await;
    // What base64 and the ends of the lines leave of it.
    let room = MESSAGE_SIZE_MAX_DEFAULT_BYTES / 78 * 57;
    let pdf = |length: usize, number: usize| {
        let mut file = format!("%PDF-1.7 {number} ").into_bytes();
        file.resize(length, b'x');
        file
    };
    let one = mail("Hello", &[named("a.pdf", &pdf(room - 1_000, 0))]);
    let count = MIME_PARTS_MAX - 2;
    let each = room / count - 200;
    let many: Vec<_> = (0..count)
        .map(|number| named("a.pdf", &pdf(each, number)))
        .collect();
    let many = mail("Hello", &many);
    let names: Vec<_> = (0..ARCHIVE_ENTRIES_MAX)
        .map(|number| format!("{number}.txt"))
        .collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let archive = attached("a.zip", &made::zip_of(&names));
    for (what, bytes) in [
        ("one file", one),
        ("many files", many),
        ("an archive", archive),
    ] {
        let size = bytes.len();
        assert!(size <= MESSAGE_SIZE_MAX_DEFAULT_BYTES, "{size}");
        let begun = std::time::Instant::now();
        let verdict = stage.judge(&bytes, Refusals::Made).await;
        let taken = begun.elapsed();
        let asked = stage.asked().len();
        println!("{what}: {size} bytes read and judged in {taken:?}, {asked} questions");
        assert_eq!(verdict.refusal, None);
        assert!(asked > 0, "{what}: no digest was taken");
        assert_eq!(stage.purse.asked.load(Ordering::Relaxed), 0, "{what}");
    }
}

/// As many of the largest messages at once as are delivered at once, each for as
/// many recipients as one may have, while other work has every processor twice
/// over: none is late, so none is told to come again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
async fn the_layer_is_in_time_for_many_recipients_under_load() {
    const ROUNDS: usize = 3;
    let stage = Arc::new(Setup::asking(&[], &[]).stage().await);
    let room = MESSAGE_SIZE_MAX_DEFAULT_BYTES / 78 * 57;
    let pdf = [b"%PDF-1.7 ", &vec![b'x'; room - 1_000][..]].concat();
    let names: Vec<_> = (0..ARCHIVE_ENTRIES_MAX)
        .map(|number| format!("{number}.txt"))
        .collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let mails = [
        attached("a.pdf", &pdf),
        attached("a.zip", &made::zip_of(&names)),
    ];
    let mails = mails.map(|bytes| {
        let message = Arc::new(tabellarius_mime::read(&bytes));
        Arc::new(Mail::new(bytes, message, Arc::default()))
    });
    let accounts: Vec<_> = (1..=SMTP_RECIPIENTS_MAX as u64)
        .filter_map(NonZeroU64::new)
        .map(AccountId::from_allocated)
        .collect();
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let processors = std::thread::available_parallelism()
        .expect("a number")
        .get();
    let load: Vec<_> = (0..2 * processors)
        .map(|_| {
            let is_over = Arc::clone(&is_over);
            std::thread::spawn(move || {
                while !is_over.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            })
        })
        .collect();
    let mut longest = Duration::ZERO;
    for _ in 0..ROUNDS {
        let judged: Vec<_> = (0..DELIVERIES_READ_AT_ONCE)
            .map(|number| {
                let mail = Arc::clone(&mails[number % mails.len()]);
                let (stage, accounts) = (Arc::clone(&stage), accounts.clone());
                tokio::spawn(async move {
                    let pool = stage.site.store().blocking();
                    let begun = std::time::Instant::now();
                    let judged =
                        stage
                            .filter
                            .judge_message(&pool, &mail, &accounts, Refusals::Made);
                    (judged.await, begun.elapsed())
                })
            })
            .collect();
        for judged in judged {
            let (verdict, taken) = judged.await.expect("judged");
            assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
            assert!(!verdict.is_deferred && verdict.refusal.is_none());
            longest = longest.max(taken);
        }
    }
    is_over.store(true, Ordering::Relaxed);
    for thread in load {
        thread.join().expect("ended");
    }
    println!(
        "{DELIVERIES_READ_AT_ONCE} messages at once for {SMTP_RECIPIENTS_MAX} recipients, \
         {} threads of other work on {processors} processors: {longest:?} at most",
        2 * processors
    );
}

/// Whoever sends a program may send others what keeps the threads.
#[tokio::test]
async fn a_program_in_an_archive_is_never_accepted_for_want_of_a_thread() {
    let reputation = reputation(&Arc::default(), Switch::Off);
    let round = || {
        let layer = Files::new(FilePolicy::default, Arc::clone(&reputation));
        ServerRound::new().with(layer)
    };
    // Enough of them to need the long lane while the clock runs.
    let names: Vec<_> = (0..5_000).map(|number| format!("{number}.txt")).collect();
    let mut names: Vec<_> = names.iter().map(String::as_str).collect();
    names.push("setup.exe");
    let bytes = attached("files.zip", &made::zip_of(&names));
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let mail = Arc::new(Mail::new(bytes, message, Arc::default()));
    let bytes = attached("setup.exe", b"MZ");
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let named = Arc::new(Mail::new(bytes, message, Arc::default()));
    is_put_off_while_there_is_no_thread(round, Files::NAME, &mail, Some(&named)).await;
}
