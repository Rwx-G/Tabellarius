//! The layer that looks at pictures, with children that decode them. This
//! program is the server of its tests and, started again with an argument, their
//! children. It has no harness, so that a child has one thread.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_sandbox::{Answer, ImageHash, Program, Role, Sandbox, Seen, run, run_with};
use tabellarius_spam::{
    Borrowed, Envelope, Facts, Filter, Layers, Lender, Mail, MessageVerdict, NotLookedAt,
    PictureWithoutHash, Pictures, Refusals, Score, ServerRound, Thresholds,
};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{KeyringFamily, Registry, SequenceFamily, Store};
use tabellarius_types::SystemClock;
use tabellarius_types::limits::{
    IMAGE_FILE_MAX_BYTES, IMAGE_FILES_MAX_BYTES, IMAGE_HEADER_MAX_BYTES, IMAGE_SIDE_MIN,
    IMAGES_PER_MESSAGE_MAX, IMAGES_TRIED_PER_MESSAGE_MAX, MIME_PARTS_MAX, SANDBOX_CHILD_ANON_BYTES,
    SANDBOX_MESSAGE_TIME_MAX, SANDBOX_OWN_BYTES, SPAM_LAYER_TIME_MAX,
};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// More than any of these takes.
const LONG: Duration = Duration::from_secs(30);

/// As much as the deliveries lend.
const PLENTY: usize = 60 * 1024 * 1024;

const PNG: &[u8] = include_bytes!("../../sandbox/data/check.png");
const JPEG: &[u8] = include_bytes!("../../sandbox/tests/pictures/small/baseline.jpg");
const ANIMATED: &[u8] = include_bytes!("../../sandbox/tests/pictures/small/animated.gif");

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some("child") {
        match arguments.next().as_deref() {
            Some("image") => run(Role::Image),
            _ => run_with(hang),
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    macro_rules! tests {
        ($($name:ident)*) => {
            $(
                runtime.block_on(async { timeout(LONG, $name()).await.expect("in time") });
                println!("test {} ... ok", stringify!($name));
            )*
        };
    }
    tests! {
        the_facts_have_what_each_picture_is
        a_picture_is_found_wherever_it_is_in_a_message
        the_sides_of_a_jpeg_are_found_behind_a_long_header
        files_that_are_no_picture_take_no_place
        a_few_bytes_never_come_before_a_picture
        a_picture_that_is_too_large_starts_no_child
        files_that_are_as_long_as_they_may_be_fit
        many_long_files_are_not_all_looked_at
        a_picture_is_found_whatever_its_part_says
        what_may_hide_a_picture_is_told
        a_gif_is_seen_as_its_readers_show_it
        a_message_of_texts_has_nothing_to_tell
        without_memory_a_picture_is_not_looked_at
        a_picture_that_hangs_its_decoder_costs_its_hash_alone
        a_message_behind_slow_ones_is_judged_without_its_pictures
        a_message_nobody_waits_for_gives_its_memory_back
    }
    ExitCode::SUCCESS
}

/// A decoder that does not end.
fn hang(_: &[u8]) -> Seen {
    loop {
        std::hint::spin_loop();
    }
}

/// Lends what is left of so many bytes.
struct Purse(Arc<Semaphore>);

impl Lender for Purse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        let bytes = u32::try_from(bytes).ok()?;
        let lent = Arc::clone(&self.0).try_acquire_many_owned(bytes).ok()?;
        Some(Borrowed::new(lent))
    }
}

/// A filter that has this layer alone, on the threads of a store.
struct Site {
    root: PathBuf,
    store: Store,
    sandbox: Arc<Sandbox>,
    filter: Filter,
    memory: Arc<Semaphore>,
    told: Arc<Mutex<Vec<Answer>>>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    /// Whose children do `role`, and whose layer may borrow `memory`.
    async fn new(role: &str, memory: usize) -> Self {
        // The store of the site before may be closing still in its own.
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("tabellarius-pictures-{}-{number}", std::process::id());
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .build()
            .expect("registry");
        let keys = test_master_keys(&root.join("credentials")).expect("KEK");
        let (data, clock) = (root.join("data"), Arc::new(SystemClock));
        let store = Store::open(data, keys, Arc::new(registry), clock).await;
        let program = Program::new("/proc/self/exe", ["child", role].map(OsString::from));
        let told: Arc<Mutex<Vec<Answer>>> = Arc::default();
        let tell = Arc::clone(&told);
        let tell = move |answer| tell.lock().expect("told").push(answer);
        let sandbox = Arc::new(Sandbox::new(program, CancellationToken::new(), tell));
        let round = ServerRound::new().with(Pictures::new(Arc::clone(&sandbox)));
        let layers = Layers::none().then_server(round);
        let memory = Arc::new(Semaphore::new(memory));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        Self {
            root,
            store: store.expect("opened"),
            sandbox,
            filter: filter.borrowing_from(Arc::new(Purse(Arc::clone(&memory)))),
            memory,
            told,
        }
    }

    /// What is found in `mail`, which no picture gives a point.
    async fn judge(&self, mail: Vec<u8>) -> MessageVerdict {
        let message = Arc::new(tabellarius_mime::read(&mail));
        let mail = Arc::new(Mail::new(mail, message, Arc::new(Envelope::default())));
        let pool = self.store.blocking();
        let judged = self
            .filter
            .judge_message(&pool, &mail, &[], Refusals::Made)
            .await;
        assert_eq!(judged.findings.score(), Score::ZERO);
        assert!(judged.findings.signals().is_empty() && judged.refusal.is_none());
        assert_eq!(judged.failures, []);
        judged
    }

    /// What the later layers know of `mail`. Each picture is counted.
    async fn facts(&self, mail: Vec<u8>) -> Facts {
        self.told.lock().expect("told").clear();
        let facts = self.judge(mail).await.findings.facts().clone();
        let kinds = facts.kinds_without_hash().iter();
        let without_hash: u32 = kinds.map(|(_, count)| count).sum();
        let told = self.told.lock().expect("told");
        let hashes = |answer: &&Answer| matches!(answer, Answer::Hash(_));
        assert_eq!(
            told.len() - told.iter().filter(hashes).count(),
            without_hash as usize
        );
        assert!(told.iter().filter(hashes).count() >= facts.picture_hashes().len());
        facts
    }

    /// The hash of `picture`, asked for without the layer.
    async fn hash_of(&self, picture: &[u8]) -> ImageHash {
        let hashes = self
            .sandbox
            .hashes(vec![picture.to_vec()], LONG, || Some(()));
        match hashes.await[..] {
            [Answer::Hash(hash)] => hash,
            ref other => panic!("{other:?}"),
        }
    }

    /// What was lent comes back, soon after the answer.
    async fn all_is_back(&self, memory: usize) {
        let back = async {
            while self.memory.available_permits() < memory {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let soon = SANDBOX_MESSAGE_TIME_MAX;
        timeout(soon, back).await.expect("it is back");
    }
}

/// The hashes among `facts`, as a later layer reads them.
fn hashes(facts: &Facts) -> Vec<ImageHash> {
    let kept = facts.picture_hashes().iter();
    kept.map(|kept| ImageHash::from_kept(kept).expect("a hash of this version"))
        .collect()
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for (index, group) in bytes.chunks(3).enumerate() {
        if index > 0 && index % 19 == 0 {
            text.push_str("\r\n");
        }
        let at = |place: usize| u32::from(group.get(place).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for place in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * place) & 63) as usize];
            text.push(if place <= group.len() {
                char::from(digit)
            } else {
                '='
            });
        }
    }
    text
}

/// A part of `kind` that has `file`.
fn part(kind: &str, file: &[u8]) -> String {
    let body = base64(file);
    format!("Content-Type: {kind}\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n")
}

fn mail(parts: &[String]) -> Vec<u8> {
    let mut mail = "Subject: Pictures\r\nMIME-Version: 1.0\r\n\
                    Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        .to_owned();
    for part in parts {
        mail.push_str(&format!("--b\r\n{part}"));
    }
    mail.push_str("--b--\r\n");
    mail.into_bytes()
}

/// The start of a picture of these sides, and no more of it.
fn gif(width: u16, height: u16) -> Vec<u8> {
    let sides = [width.to_le_bytes(), height.to_le_bytes()].concat();
    [b"GIF89a", &sides[..], &[0; 32]].concat()
}

async fn the_facts_have_what_each_picture_is() {
    let site = Site::new("image", PLENTY).await;
    let blank = b"\x89PNG\r\n\x1a\n";
    let facts = site
        .facts(mail(&[
            "Content-Type: text/plain\r\n\r\nGIF89a, a text.\r\n".to_owned(),
            part("image/png", PNG),
            // Its name and its type say something else.
            part("application/octet-stream", JPEG),
            part("application/pdf", b"%PDF-1.7 and no picture"),
            part("image/gif", &gif(1, 1)),
            part("image/gif", &gif(640, 31)),
            part("image/gif", &gif(640, 480)),
            part("image/png", blank),
            part("image/bmp", b"BM and more"),
            part("image/gif", &gif(3_000, 3_000)),
            part("image/gif", &gif(u16::MAX, 40)),
        ]))
        .await;
    let (jpeg, png) = (site.hash_of(JPEG).await, site.hash_of(PNG).await);
    assert_eq!(hashes(&facts), [jpeg, png], "the largest first");
    let mut kinds = facts.kinds_without_hash().to_vec();
    kinds.sort_by_key(|(kind, _)| *kind as u8);
    let expected = [
        (PictureWithoutHash::Small, 2),
        (PictureWithoutHash::Undecodable, 3),
        (PictureWithoutHash::TooLarge, 2),
    ];
    assert_eq!(kinds, expected);
    assert_eq!(facts.left_out(), 0);
    site.all_is_back(PLENTY).await;
}

async fn a_picture_is_found_wherever_it_is_in_a_message() {
    let site = Site::new("image", PLENTY).await;
    let hash = site.hash_of(PNG).await;
    let of_png = part("image/png", PNG);
    let within = String::from_utf8(mail(std::slice::from_ref(&of_png))).expect("a text");
    for mail in [
        // The message is the picture.
        format!("Subject: One\r\n{of_png}").into_bytes(),
        // It is in another one, as it is or encoded.
        mail(&[format!("Content-Type: message/rfc822\r\n\r\n{within}")]),
        mail(&[part("message/rfc822", within.as_bytes())]),
        // Its bytes are not encoded.
        [&b"Content-Type: image/png\r\n\r\n"[..], PNG].concat(),
    ] {
        let facts = site.facts(mail).await;
        assert_eq!(hashes(&facts), [hash]);
        assert_eq!(facts.kinds_without_hash(), []);
        assert_eq!(facts.causes_not_looked_at(), []);
    }
}

/// Those of one that has them further than is read are left to the child.
async fn the_sides_of_a_jpeg_are_found_behind_a_long_header() {
    let site = Site::new("image", PLENTY).await;
    let hash = site.hash_of(JPEG).await;
    let segment = [&b"\xff\xe2\xff\xff"[..], &[0; 0xfffd]].concat();
    for count in [2, IMAGE_HEADER_MAX_BYTES / segment.len() + 1] {
        let file = [&JPEG[..2], &segment.repeat(count), &JPEG[2..]].concat();
        let facts = site.facts(mail(&[part("image/jpeg", &file)])).await;
        assert_eq!(hashes(&facts), [hash], "{count}");
    }
    let small = b"\xff\xc0\x00\x0b\x08\x00\x10\x00\x10\x01\x01\x11\x00";
    let file = [&JPEG[..2], &segment.repeat(2), small].concat();
    let facts = site.facts(mail(&[part("image/jpeg", &file)])).await;
    let expected = [(PictureWithoutHash::Small, 1)];
    assert_eq!(facts.kinds_without_hash(), expected, "no child was asked");
    // Past what is read, its sides are for the child to find.
    let far = IMAGE_HEADER_MAX_BYTES / segment.len() + 1;
    let file = [&JPEG[..2], &segment.repeat(far), small].concat();
    let facts = site.facts(mail(&[part("image/jpeg", &file)])).await;
    let kinds = facts.kinds_without_hash();
    assert!(
        !matches!(kinds, [(PictureWithoutHash::Small, _)]),
        "{kinds:?}"
    );
    assert_eq!(kinds.len(), 1);
}

/// The start of a picture is a few bytes, and as many of them as there are
/// places cost a sender nothing. The probe of the review.
async fn files_that_are_no_picture_take_no_place() {
    let site = Site::new("image", PLENTY).await;
    let hash = site.hash_of(PNG).await;
    let least = u16::try_from(IMAGE_SIDE_MIN).expect("small");
    let undecodable = |count: usize| {
        let count = u32::try_from(count).expect("few");
        [(PictureWithoutHash::Undecodable, count)]
    };
    for decoy in [
        JPEG[..3].to_vec(),
        gif(2_000, 2_000),
        // The smallest there is a child for.
        gif(least, least),
    ] {
        for count in [IMAGES_PER_MESSAGE_MAX, IMAGES_TRIED_PER_MESSAGE_MAX - 1] {
            let mut parts = vec![part("image/gif", &decoy); count];
            parts.push(part("image/png", PNG));
            let facts = site.facts(mail(&parts)).await;
            assert_eq!(hashes(&facts), [hash]);
            assert_eq!(facts.kinds_without_hash(), undecodable(count));
        }
    }
    // Those that are pictures take one, whatever they show.
    let mut parts = vec![part("image/png", PNG); IMAGES_PER_MESSAGE_MAX + 1];
    parts.push(part("image/jpeg", JPEG));
    let facts = site.facts(mail(&parts)).await;
    assert_eq!(
        facts.kinds_without_hash(),
        [(PictureWithoutHash::TooMany, 2)]
    );
}

/// More of them than are tried come after it, whatever sides they say.
async fn a_few_bytes_never_come_before_a_picture() {
    let site = Site::new("image", PLENTY).await;
    let segment = [&b"\xff\xe2\xff\xff"[..], &[0; 0xfffd]].concat();
    let far = IMAGE_HEADER_MAX_BYTES / segment.len() + 1;
    let of_unknown_sides = [&JPEG[..2], &segment.repeat(far), &JPEG[2..]].concat();
    for (decoy, picture) in [
        (gif(2_000, 2_000), PNG),
        (JPEG[..3].to_vec(), PNG),
        (gif(2_000, 2_000), &of_unknown_sides[..]),
    ] {
        let count = IMAGES_TRIED_PER_MESSAGE_MAX + 5;
        let mut parts = vec![part("image/gif", &decoy); count];
        parts.push(part("image/x", picture));
        let facts = site.facts(mail(&parts)).await;
        assert_eq!(hashes(&facts), [site.hash_of(picture).await]);
        let expected = [(PictureWithoutHash::TooMany, 6)];
        assert_eq!(facts.kinds_without_hash()[..1], expected);
    }
}

async fn a_picture_that_is_too_large_starts_no_child() {
    let site = Site::new("hang", PLENTY).await;
    let mut file = PNG.to_vec();
    file.resize(IMAGE_FILE_MAX_BYTES + 1, 0);
    let (too_wide, too_much) = (gif(u16::MAX, 40), gif(3_000, 3_000));
    let facts = site
        .facts(mail(&[
            part("image/png", &file),
            part("image/gif", &too_wide),
            part("image/gif", &too_much),
        ]))
        .await;
    let expected = [(PictureWithoutHash::TooLarge, 3)];
    assert_eq!(facts.kinds_without_hash(), expected);
}

/// Their files together are bounded too, before they are in memory.
async fn many_long_files_are_not_all_looked_at() {
    let site = Site::new("image", PLENTY).await;
    let mut file = PNG.to_vec();
    file.resize(IMAGE_FILES_MAX_BYTES / 5 * 2, 0);
    let long = part("image/png", &file);
    let facts = site
        .facts(mail(&[
            long.clone(),
            long.clone(),
            long,
            part("image/jpeg", JPEG),
        ]))
        .await;
    let expected = [site.hash_of(JPEG).await, site.hash_of(PNG).await];
    assert_eq!(hashes(&facts), expected);
    let expected = [(PictureWithoutHash::TooMany, 1)];
    assert_eq!(facts.kinds_without_hash(), expected);
}

/// The ends of the lines of base64 are no part of them.
async fn files_that_are_as_long_as_they_may_be_fit() {
    let site = Site::new("image", PLENTY).await;
    let longest = IMAGE_FILES_MAX_BYTES / IMAGE_FILE_MAX_BYTES;
    for count in [longest, 2 * longest] {
        let mut file = PNG.to_vec();
        file.resize(IMAGE_FILES_MAX_BYTES / count, 0);
        let facts = site.facts(mail(&vec![part("image/x", &file); count])).await;
        // One child reads all of them, for as long as they may take.
        let kinds = facts.kinds_without_hash();
        let is_too_many = |(kind, _): &(_, _)| *kind == PictureWithoutHash::TooMany;
        assert!(!kinds.iter().any(is_too_many), "{kinds:?}");
    }
    // One that no message has room for is too large, not one too many.
    let mut file = PNG.to_vec();
    file.resize(2 * IMAGE_FILES_MAX_BYTES, 0);
    let facts = site.facts(mail(&[part("image/x", &file)])).await;
    let expected = [(PictureWithoutHash::TooLarge, 1)];
    assert_eq!(facts.kinds_without_hash(), expected);
}

/// A reader goes by the name of a file, or by what it is.
async fn a_picture_is_found_whatever_its_part_says() {
    let site = Site::new("image", PLENTY).await;
    let hash = site.hash_of(PNG).await;
    let file = base64(PNG);
    for kind in [
        "Content-Type: text/plain\r\n",
        "Content-Type: text/html\r\n",
        "Content-Type: image\r\n",
        "Content-Type: image/png\r\nContent-Type: text/plain\r\n",
        "",
    ] {
        let part = format!("{kind}Content-Transfer-Encoding: base64\r\n\r\n{file}\r\n");
        let facts = site.facts(mail(&[part])).await;
        assert_eq!(hashes(&facts), [hash], "{kind}");
        assert_eq!(facts.causes_not_looked_at(), []);
    }
    let formats = [
        &b"BM\x99\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0"[..],
        b"\0\0\0\x1cftypavif\0\0\0\0",
        b"II*\0\x08\0\0\0",
        b"\0\0\0\x18ftypheic\0\0\0\0",
    ];
    let facts = site
        .facts(mail(
            &formats.map(|file| part("application/octet-stream", file)),
        ))
        .await;
    let expected = [(PictureWithoutHash::NotRead, 4)];
    assert_eq!(facts.kinds_without_hash(), expected);
}

/// What is not opened says so, and an ordinary message says nothing.
async fn what_may_hide_a_picture_is_told() {
    let site = Site::new("image", PLENTY).await;
    let text = |text: &str| format!("Content-Type: text/plain\r\n\r\n{text}\r\n");
    let within = mail(&[part("image/png", PNG)]);
    let far = "A line of text.\r\n".repeat(20_000);
    let named = "Content-Type: text/plain; name=\"a.EML\"\r\n\r\nSubject: Hi\r\n\r\nHi\r\n";
    let unknown = "Content-Type: image/png\r\nContent-Transfer-Encoding: x-uue\r\n\r\nM\r\n";
    for (part, expected) in [
        (
            part("application/ms-tnef", b"\x78\x9f\x3e\x22\x01\0"),
            NotLookedAt::Winmail,
        ),
        (text("begin 644 a.png\r\nM..."), NotLookedAt::Encoded),
        (
            text(&format!("{far}begin 644 a.png\r\nM...")),
            NotLookedAt::Encoded,
        ),
        (unknown.to_owned(), NotLookedAt::Encoded),
        (
            part("application/octet-stream", &within),
            NotLookedAt::MessageAsFile,
        ),
        (named.to_owned(), NotLookedAt::MessageAsFile),
    ] {
        let facts = site.facts(mail(&[part])).await;
        assert_eq!(facts.causes_not_looked_at(), [expected]);
        assert_eq!(facts.kinds_without_hash(), []);
    }
    let mut parts = vec![text("x"); MIME_PARTS_MAX];
    parts.push(part("image/png", PNG));
    let facts = site.facts(mail(&parts)).await;
    assert_eq!(facts.causes_not_looked_at(), [NotLookedAt::Limits]);
    assert_eq!(hashes(&facts), []);

    let facts = site
        .facts(mail(&[
            text("Subject: a quoted header\r\nThey begin 644 days ago."),
            "Content-Type: text/html\r\n\r\n<pre>\r\nbegin 644 a.png\r\n</pre>\r\n".to_owned(),
            part("application/pdf", b"%PDF-1.7: and no picture"),
            part("application/octet-stream", b"key: value"),
        ]))
        .await;
    assert_eq!(facts, Facts::new());
}

/// One whose screen is smaller than its first frame is shown whole by readers,
/// and one that moves shows more than is hashed.
async fn a_gif_is_seen_as_its_readers_show_it() {
    let site = Site::new("image", PLENTY).await;
    let mut on_a_point = ANIMATED.to_vec();
    on_a_point[6..10].copy_from_slice(&[1, 0, 1, 0]);
    // The frame is where only the whole file has it.
    let table = 13 + (3 << ((ANIMATED[10] & 7) + 1)) * usize::from(ANIMATED[10] >> 7);
    let comment = [&[0xff][..], &[b' '; 0xff]].concat();
    let comment = comment.repeat(IMAGE_HEADER_MAX_BYTES / comment.len() + 1);
    let (head, blocks) = on_a_point.split_at(table);
    let behind = [head, b"!\xfe", &comment, b"\0", blocks].concat();
    let hash = site.hash_of(ANIMATED).await;
    for file in [ANIMATED, &on_a_point, &behind] {
        let facts = site.facts(mail(&[part("image/gif", file)])).await;
        assert_eq!(hashes(&facts), [hash]);
        assert_eq!(facts.causes_not_looked_at(), [NotLookedAt::LaterFrames]);
    }
}

async fn a_message_of_texts_has_nothing_to_tell() {
    let text = b"Subject: Hello\r\n\r\nGIF89a\r\n";
    let site = Site::new("hang", PLENTY).await;
    assert_eq!(site.facts(text.to_vec()).await, Facts::new());
    drop(site);
    let site = Site::new("hang", 0).await;
    let facts = site.facts(text.to_vec()).await;
    assert_eq!(facts, Facts::new().not_looked_at(NotLookedAt::NoMemory));
}

/// Whichever memory is missing: what it takes to find the pictures, their files
/// or the child. What is lent is given back each time.
async fn without_memory_a_picture_is_not_looked_at() {
    let child = usize::try_from(SANDBOX_CHILD_ANON_BYTES - SANDBOX_OWN_BYTES).expect("small");
    let picture = part("image/png", PNG);
    // As long as what is encoded may be.
    let file = 3 * (base64(PNG).len() + 2).div_ceil(4);
    let expected = &[(PictureWithoutHash::NoMemory, 1)][..];
    let plain = mail(std::slice::from_ref(&picture));
    // A message that is encoded is decoded once to find the pictures in it.
    // Without the memory for it, one that does not say it is a picture is not
    // known.
    let of_two = [part("application/octet-stream", PNG), picture.clone()];
    let within = mail(&of_two);
    let encoded = mail(&[part("message/rfc822", &within)]);
    let opened = IMAGE_HEADER_MAX_BYTES + 3 * (base64(&within).len() + 2).div_ceil(4);
    let of_both = &[(PictureWithoutHash::NoMemory, 2)][..];
    let missing = &[NotLookedAt::NoMemory][..];
    for (memory, mail, expected, causes) in [
        (IMAGE_HEADER_MAX_BYTES - 1, &plain, expected, missing),
        (IMAGE_HEADER_MAX_BYTES + file - 1, &plain, expected, &[]),
        (child + file - 1, &plain, expected, &[]),
        (
            IMAGE_HEADER_MAX_BYTES + within.len() - 1,
            &encoded,
            expected,
            missing,
        ),
        (opened, &encoded, of_both, &[]),
    ] {
        let site = Site::new("hang", memory).await;
        let facts = site.facts(mail.clone()).await;
        assert_eq!(facts.kinds_without_hash(), expected, "{memory}");
        assert_eq!(facts.causes_not_looked_at(), causes, "{memory}");
        site.all_is_back(memory).await;
    }
    let memory = child + file;
    let site = Site::new("image", memory).await;
    let facts = site.facts(plain).await;
    assert_eq!(hashes(&facts).len(), 1);
    site.all_is_back(memory).await;
}

async fn a_picture_that_hangs_its_decoder_costs_its_hash_alone() {
    let site = Site::new("hang", PLENTY).await;
    let judging = site.judge(mail(&[part("image/png", PNG)]));
    let most = 4 * SANDBOX_MESSAGE_TIME_MAX;
    // Its file and its child are both counted while it is looked at.
    let mut least_left = PLENTY;
    let watching = async {
        loop {
            least_left = least_left.min(site.memory.available_permits());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let judged = tokio::select! {
        judged = timeout(most, judging) => judged.expect("in time"),
        () = watching => unreachable!("it goes on"),
    };
    let child = usize::try_from(SANDBOX_CHILD_ANON_BYTES - SANDBOX_OWN_BYTES).expect("small");
    assert!(least_left <= PLENTY - child - PNG.len(), "{least_left}");
    assert!(judged.findings.has_evaluated("pictures"));
    let kinds = judged.findings.facts().kinds_without_hash();
    assert_eq!(kinds, [(PictureWithoutHash::Late, 1)]);
    site.all_is_back(PLENTY).await;
}

/// They have the sandbox until the time of the layer is over, and the layer
/// tells so before it is given up.
async fn a_message_behind_slow_ones_is_judged_without_its_pictures() {
    let site = Arc::new(Site::new("hang", PLENTY).await);
    let turns = SPAM_LAYER_TIME_MAX.as_millis() / SANDBOX_MESSAGE_TIME_MAX.as_millis();
    let judged: Vec<_> = (0..turns + 2)
        .map(|_| {
            let site = Arc::clone(&site);
            tokio::spawn(async move { site.judge(mail(&[part("image/png", PNG)])).await })
        })
        .collect();
    let mut kinds = Vec::new();
    for judged in judged {
        let judged = judged.await.expect("judged");
        let facts = judged.findings.facts();
        kinds.extend(facts.kinds_without_hash().iter().map(|(kind, _)| *kind));
    }
    let late = kinds
        .iter()
        .filter(|kind| **kind == PictureWithoutHash::Late);
    assert!(late.count() > 1, "{kinds:?}");
    assert!(kinds.contains(&PictureWithoutHash::Busy), "{kinds:?}");
    site.all_is_back(PLENTY).await;
}

/// Wherever its peer leaves. The probe of the review.
async fn a_message_nobody_waits_for_gives_its_memory_back() {
    let site = Arc::new(Site::new("hang", PLENTY).await);
    let pictures = vec![part("image/png", PNG); IMAGES_PER_MESSAGE_MAX];
    for millis in [0, 1, 5, 20, 100, 300] {
        for _ in 0..4 {
            let (of_task, mail) = (Arc::clone(&site), mail(&pictures));
            let judging = tokio::spawn(async move { of_task.judge(mail).await });
            tokio::time::sleep(Duration::from_millis(millis)).await;
            judging.abort();
            let _ = judging.await;
        }
        site.all_is_back(PLENTY).await;
    }
}
