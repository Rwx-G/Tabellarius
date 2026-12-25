//! The sandbox with children of its own: this program is the server of its
//! tests and, started again with an argument, their children, most of which
//! misbehave on purpose. It has no harness, so that a child has one thread.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use rustix::net::{AddressFamily, SocketType};
use tabellarius_sandbox::{
    Answer, Patience, Program, REPLY_BYTES, Role, Sandbox, Seen, Unknown, run, run_with,
};
use tabellarius_types::limits::{
    IMAGE_FILE_MAX_BYTES, IMAGES_PER_MESSAGE_MAX, IMAGES_TRIED_PER_MESSAGE_MAX,
    SANDBOX_CHECK_TRIES, SANDBOX_CHILD_ANON_BYTES, SANDBOX_CHILD_CPU_SECONDS_MAX,
    SANDBOX_MESSAGE_TIME_MAX,
};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// More than any of these takes.
const LONG: Duration = Duration::from_secs(30);

/// What an antispam layer has (story 4.1).
const LAYER: Duration = Duration::from_secs(5);

/// What a child that is slow to start takes: more than any test waits for it.
const SLOW: Duration = Duration::from_secs(20);

/// No child.
const NONE: [u32; 0] = [];

/// This program, as a file to open.
const THIS_PROGRAM: &str = "/proc/self/exe";

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some("child") {
        be_a_child(&arguments.next().unwrap_or_default());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    macro_rules! tests {
        ($($name:ident)*) => {
            $(
                runtime.block_on(async { timeout(4 * LONG, $name()).await.expect("in time") });
                println!("test {} ... ok", stringify!($name));
            )*
        };
    }
    tests! {
        pictures_are_hashed_in_their_order
        the_check_at_the_start_needs_a_child_that_works
        a_large_picture_of_each_format_fits_in_a_child
        a_child_has_nothing_of_the_server
        a_child_that_is_not_confined_is_sent_nothing
        whatever_a_child_does_its_picture_is_unknown_and_the_next_is_seen
        a_confined_child_reaches_nothing
        a_child_is_limited_and_the_first_to_end
        a_child_has_the_memory_it_may_take_and_no_more
        nobody_looks_into_a_confined_child
        a_child_ends_when_it_is_told_too_long_a_picture
        a_server_whose_file_was_replaced_starts_its_own_version
        what_is_past_a_limit_starts_no_child
        slow_pictures_end_with_the_time_of_their_message
        a_message_waits_for_a_place_until_its_deadline
        a_flood_of_slow_messages_starves_the_others_from_a_known_count_on
        what_a_message_holds_is_free_once_its_child_is_gone
        a_message_without_memory_for_a_child_starts_none
        a_child_that_is_slow_to_start_ends_like_any_other
        a_child_that_starts_with_nonsense_is_ended
        a_slow_start_is_tried_again_before_it_is_an_error
        the_answers_do_not_wait_for_the_end_of_the_child
        a_stop_ends_the_child_at_work
        a_child_ends_with_the_runtime_it_was_started_in
        children_leave_nothing_behind
        a_child_nobody_ends_runs_out_of_processor
        a_child_ends_with_the_server
        a_child_started_by_hand_ends_with_a_message
    }
    ExitCode::SUCCESS
}

/// What the children of the tests do, by the name in their argument.
fn be_a_child(name: &str) -> ! {
    match name {
        "image" => run(Role::Image),
        "inspected" if has_nothing_of_the_server() => run_with(|_| Seen::Plain),
        "thread" => {
            std::thread::spawn(|| std::thread::sleep(LONG));
            run_with(|_| Seen::Plain)
        }
        "descriptor" => {
            let _open = std::fs::File::open("/dev/null");
            run_with(|_| Seen::Plain)
        }
        "slow start" => {
            std::thread::sleep(SLOW);
            run_with(|_| Seen::Plain)
        }
        "nonsense" => {
            say(&[0xff; size_of::<u32>() + REPLY_BYTES]);
            std::thread::sleep(SLOW);
            std::process::exit(0)
        }
        // As if the binary was read from the disk for the first time.
        "cold" => {
            let mark = std::env::args_os().nth(3).expect("a file");
            if std::fs::File::create_new(mark).is_ok() {
                std::thread::sleep(SLOW);
            }
            run(Role::Image)
        }
        "server" => be_a_server(),
        "leaving server" => be_a_leaving_server(),
        "replaced server" => be_a_replaced_server(),
        // As its picture says.
        "obedient" => run_with(obey),
        // Before it is confined.
        _ => std::process::exit(3),
    }
}

fn has_nothing_of_the_server() -> bool {
    let entries = |path: &str| std::fs::read_dir(path).expect("a directory").count();
    // The fourth is the one the directory is read through.
    entries("/proc/self/fd") == 4
        && entries("/proc/self/task") == 1
        && std::env::vars_os().next().is_none()
        && std::env::current_dir().is_ok_and(|directory| directory.as_os_str() == "/")
}

/// Every way a decoder can go wrong, by the name that is sent as a picture.
const MISDEEDS: [(&str, Unknown); 14] = [
    ("panic", Unknown::Died),
    ("abort", Unknown::Died),
    ("exit", Unknown::Died),
    ("overflow the stack", Unknown::Died),
    ("take memory", Unknown::Died),
    ("open", Unknown::Died),
    ("open a socket", Unknown::Died),
    ("start a process", Unknown::Died),
    ("start a thread", Unknown::Died),
    ("signal", Unknown::Died),
    ("say too much", Unknown::Garbled),
    ("say nonsense", Unknown::Garbled),
    ("give another length", Unknown::Garbled),
    ("say half", Unknown::Died),
];

/// Sends `bytes` to the server.
fn say(bytes: &[u8]) {
    let _ = rustix::io::write(rustix::stdio::stdin(), bytes);
}

/// Takes `bytes` of memory, and uses them.
fn take(bytes: u64) {
    let bytes = usize::try_from(bytes).expect("few");
    std::hint::black_box(vec![1_u8; bytes]);
}

/// What an order opens is left open: were the call allowed, the child would go
/// on and answer, rather than be killed as it closes it.
fn obey(order: &[u8]) -> Seen {
    match std::str::from_utf8(order).unwrap_or_default() {
        "panic" => panic!("on purpose"),
        "abort" => std::process::abort(),
        "exit" => std::process::exit(0),
        "overflow the stack" => {
            std::hint::black_box(deeper(1));
        }
        "take memory" => {
            take(SANDBOX_CHILD_ANON_BYTES);
        }
        "take most of the memory" => take(SANDBOX_CHILD_ANON_BYTES / 8 * 7),
        "open" => std::mem::forget(std::fs::File::open(THIS_PROGRAM)),
        "open a socket" => {
            let (family, kind) = (AddressFamily::INET, SocketType::DGRAM);
            std::mem::forget(rustix::net::socket(family, kind, None));
        }
        "start a process" => std::mem::forget(Command::new("/bin/true").spawn()),
        "start a thread" => std::mem::forget(std::thread::Builder::new().spawn(|| {})),
        "signal" => {
            if let Some(server) = rustix::process::Pid::from_raw(1) {
                let _ = rustix::process::test_kill_process(server);
            }
        }
        "say too much" => say(&u32::MAX.to_le_bytes()),
        "say nonsense" => {
            say(&length(REPLY_BYTES));
            say(&[0xff; REPLY_BYTES]);
        }
        "give another length" => {
            say(&length(REPLY_BYTES + 1));
            // A picture that is plain, in the version of the hash.
            say(&[&[2, 1][..], &[0; REPLY_BYTES - 2]].concat());
        }
        "say half" => {
            say(&length(REPLY_BYTES));
            say(&[1]);
            std::process::exit(0);
        }
        "no picture" => return Seen::Undecodable,
        "loop" => loop {
            std::hint::spin_loop();
        },
        _ => {}
    }
    Seen::Plain
}

/// The start of a frame whose body has `bytes`.
fn length(bytes: usize) -> [u8; size_of::<u32>()] {
    u32::try_from(bytes).expect("short").to_le_bytes()
}

#[expect(unconditional_recursion, reason = "its purpose")]
fn deeper(depth: u64) -> u64 {
    let room = std::hint::black_box([depth; 512]);
    deeper(depth + 1) + room[0]
}

/// This program as a child that does `name`.
fn child(name: &str) -> Program {
    Program::new(THIS_PROGRAM, ["child", name].map(OsString::from))
}

/// The answers a sandbox told, in their order.
type Told = Arc<Mutex<Vec<Answer>>>;

fn told_by(told: &Told) -> Vec<Answer> {
    told.lock().expect("told").clone()
}

fn sandbox(name: &str) -> (Arc<Sandbox>, Told, CancellationToken) {
    sandbox_of(child(name))
}

fn sandbox_of(program: Program) -> (Arc<Sandbox>, Told, CancellationToken) {
    let (told, stop) = (Told::default(), CancellationToken::new());
    let tell = Arc::clone(&told);
    let sandbox = Sandbox::new(program, stop.clone(), move |answer| {
        tell.lock().expect("told").push(answer);
    });
    (Arc::new(sandbox), told, stop)
}

async fn ask(sandbox: &Sandbox, orders: &[&str], within: Duration) -> Vec<Answer> {
    let pictures = orders.iter().map(|order| order.as_bytes().to_vec());
    sandbox.hashes(pictures.collect(), within, nothing).await
}

/// The memory of a child nobody counts.
fn nothing() -> Option<()> {
    Some(())
}

/// How long `work` takes.
async fn timed<T>(work: impl Future<Output = T>) -> (T, Duration) {
    let started = uptime();
    let done = work.await;
    (done, uptime().saturating_sub(started))
}

/// The time since the host started, which nobody sets.
fn uptime() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Duration::try_from(now).expect("a time")
}

fn drawn(width: u32, height: u32) -> DynamicImage {
    DynamicImage::ImageRgb8(RgbImage::from_fn(width, height, |x, y| {
        let level = |part: u32| u8::try_from(part % 256).expect("a level");
        if (x * 8 / width + y * 6 / height).is_multiple_of(3) {
            Rgb([240, 200, 40])
        } else {
            Rgb([level(x * 256 / width), level(y / 3), level(x / 5 + y / 7)])
        }
    }))
}

fn encoded(picture: &DynamicImage, format: ImageFormat) -> Vec<u8> {
    let mut file = Cursor::new(Vec::new());
    picture.write_to(&mut file, format).expect("encoded");
    file.into_inner()
}

fn parent_and_state(process: u32) -> Option<(u32, String)> {
    let line = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    let mut fields = line.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?.to_owned();
    Some((fields.next()?.parse().ok()?, state))
}

/// The processes `parent` started that are there still, ended ones that nobody
/// waited for included.
fn children_of(parent: u32) -> Vec<u32> {
    let processes = std::fs::read_dir("/proc").expect("processes");
    processes
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&process| parent_and_state(process).is_some_and(|(of, _)| of == parent))
        .collect()
}

fn children() -> Vec<u32> {
    children_of(std::process::id())
}

async fn until_a_child_runs() {
    while children().is_empty() {
        sleep(Duration::from_millis(1)).await;
    }
}

async fn pictures_are_hashed_in_their_order() {
    let (sandbox, told, _stop) = sandbox("image");
    let one = drawn(400, 300);
    let two = one.rotate90();
    let pictures = vec![
        encoded(&one, ImageFormat::Png),
        b"no picture".to_vec(),
        encoded(&drawn(9, 9), ImageFormat::Png),
        encoded(&two, ImageFormat::Jpeg),
        encoded(&one, ImageFormat::Jpeg),
    ];
    let answers = sandbox.hashes(pictures, LONG, nothing).await;
    let [
        Answer::Hash(first),
        Answer::Unknown(Unknown::Undecodable),
        Answer::Plain,
        Answer::Hash(turned),
        Answer::Hash(again),
    ] = answers[..]
    else {
        panic!("{answers:?}");
    };
    assert!(first.is_copy_of(again) && !first.is_copy_of(turned));
    assert_eq!(told_by(&told), answers);
    assert_eq!(sandbox.hashes(Vec::new(), LONG, nothing).await, []);
}

async fn the_check_at_the_start_needs_a_child_that_works() {
    let causes = async |name| {
        let (sandbox, told, _stop) = sandbox(name);
        sandbox.check().await;
        sandbox.finish().await;
        told_by(&told)
    };
    assert!(matches!(causes("image").await[..], [Answer::Hash(_)]));
    let unavailable = Answer::Unknown(Unknown::Unavailable);
    assert_eq!(causes("ends").await, [unavailable]);
}

async fn a_large_picture_of_each_format_fits_in_a_child() {
    let (sandbox, ..) = sandbox("image");
    let large = drawn(1920, 1080);
    let transparent = DynamicImage::ImageRgba8(large.to_rgba8());
    let files = [
        ("PNG", encoded(&large, ImageFormat::Png)),
        ("PNG with alpha", encoded(&transparent, ImageFormat::Png)),
        ("GIF", encoded(&transparent, ImageFormat::Gif)),
        ("JPEG", encoded(&large, ImageFormat::Jpeg)),
        ("WebP", encoded(&large, ImageFormat::WebP)),
        ("lossy WebP", include_bytes!("pictures/lossy.webp").to_vec()),
        (
            "progressive JPEG",
            include_bytes!("pictures/progressive.jpg").to_vec(),
        ),
    ];
    for (format, file) in files {
        let bytes = file.len();
        let (answers, taken) = timed(sandbox.hashes(vec![file], LONG, nothing)).await;
        println!("  {format}, {bytes} bytes: {taken:?}");
        assert!(
            matches!(answers[..], [Answer::Hash(_)]),
            "{format}: {answers:?}"
        );
    }
}

async fn a_child_has_nothing_of_the_server() {
    assert!(std::env::vars_os().next().is_some(), "nothing to inherit");
    let _open = std::fs::File::open(THIS_PROGRAM).expect("a file");
    let _listens = std::net::TcpListener::bind("127.0.0.1:0").expect("a socket");
    let (sandbox, ..) = sandbox("inspected");
    assert_eq!(ask(&sandbox, &["x"], LONG).await, [Answer::Plain]);
}

async fn a_child_that_is_not_confined_is_sent_nothing() {
    let nowhere = Program::new("/nowhere", ["x"]);
    for program in [child("thread"), child("descriptor"), child("ends"), nowhere] {
        let (sandbox, told, _stop) = sandbox_of(program.clone());
        let answers = ask(&sandbox, &["x", "y"], LONG).await;
        let unavailable = [Answer::Unknown(Unknown::Unavailable); 2];
        assert_eq!(answers, unavailable, "{program:?}");
        assert_eq!(told_by(&told), unavailable);
    }
}

async fn whatever_a_child_does_its_picture_is_unknown_and_the_next_is_seen() {
    let (sandbox, ..) = sandbox("obedient");
    for (misdeed, cause) in MISDEEDS {
        let answers = ask(&sandbox, &["x", misdeed, "x"], LONG).await;
        let expected = [Answer::Plain, Answer::Unknown(cause), Answer::Plain];
        assert_eq!(answers, expected, "{misdeed}");
    }
}

/// The filter kills the child at the call, not something it did next.
async fn a_confined_child_reaches_nothing() {
    for misdeed in [
        "open",
        "open a socket",
        "start a process",
        "start a thread",
        "signal",
    ] {
        let (mut child, mut socket) = started("obedient");
        send(&mut socket, misdeed.as_bytes());
        let answered = socket.read(&mut [0]).expect("an end");
        assert_eq!(answered, 0, "{misdeed}: it went on");
        let status = child.wait().expect("an end");
        let killed = rustix::process::Signal::SYS.as_raw();
        assert_eq!(status.signal(), Some(killed), "{misdeed}: {status}");
    }
}

/// A child with nobody to look after it, once it is confined.
fn started(name: &str) -> (std::process::Child, UnixStream) {
    let (child, mut ours) = starting(name);
    let mut ready = [0; size_of::<u32>() + REPLY_BYTES];
    ours.read_exact(&mut ready).expect("it is confined");
    (child, ours)
}

/// [`started`], at once.
fn starting(name: &str) -> (std::process::Child, UnixStream) {
    let (ours, theirs) = UnixStream::pair().expect("sockets");
    let mut command = Command::new(THIS_PROGRAM);
    if rustix::process::geteuid().is_root() {
        command.uid(NOBODY);
    }
    let child = command
        .args(["child", name])
        .env_clear()
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("a child");
    (child, ours)
}

/// A user who is not root, by whom the files of a process in `/proc` can be told
/// from those of one that is closed to its own user.
const NOBODY: u32 = 65_534;

/// The number on the line `name` of the file `file` of the process.
fn figure(process: u32, file: &str, name: &str) -> u64 {
    let text = std::fs::read_to_string(format!("/proc/{process}/{file}")).expect("a file");
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    let figure = line.and_then(|line| line.split_whitespace().next());
    figure
        .and_then(|figure| figure.parse().ok())
        .expect("a figure")
}

async fn a_child_is_limited_and_the_first_to_end() {
    let (mut child, _socket) = started("obedient");
    for (limit, taken) in [
        ("Max address space", "VmSize:"),
        ("Max data size", "VmData:"),
    ] {
        let limit = figure(child.id(), "limits", limit);
        let taken = figure(child.id(), "status", taken) * 1024;
        let left = limit.checked_sub(taken).expect("less than the limit");
        // The filter was put together before the limit, or after it.
        let near = SANDBOX_CHILD_ANON_BYTES / 8 * 7..=SANDBOX_CHILD_ANON_BYTES / 8 * 9;
        assert!(near.contains(&left), "{limit} and {taken}");
    }
    let file = format!("/proc/{}/oom_score_adj", child.id());
    let score = std::fs::read_to_string(file).expect("a score");
    assert_eq!(score.trim(), "1000");
    assert_eq!(figure(child.id(), "status", "NoNewPrivs:"), 1);
    child.kill().expect("killed");
    child.wait().expect("an end");
}

async fn a_child_has_the_memory_it_may_take_and_no_more() {
    let (sandbox, ..) = sandbox("obedient");
    let orders = ["take most of the memory", "take memory"];
    let expected = [Answer::Plain, Answer::Unknown(Unknown::Died)];
    assert_eq!(ask(&sandbox, &orders, LONG).await, expected);
}

/// The kernel gives the files of a process that is not dumpable to root: its
/// own user neither traces it nor reads its memory.
async fn nobody_looks_into_a_confined_child() {
    let owner = |process: u32| {
        let file = std::fs::metadata(format!("/proc/{process}/environ"));
        file.expect("a process").uid()
    };
    let (mut open, _socket) = starting("slow start");
    let (mut confined, _other) = started("obedient");
    assert_ne!(owner(open.id()), 0);
    assert_eq!(owner(confined.id()), 0);
    for child in [&mut open, &mut confined] {
        child.kill().expect("killed");
        child.wait().expect("an end");
    }
}

async fn a_child_ends_when_it_is_told_too_long_a_picture() {
    let (mut child, mut socket) = started("obedient");
    let length = u32::try_from(IMAGE_FILE_MAX_BYTES + 1).expect("short");
    socket.write_all(&length.to_le_bytes()).expect("sent");
    // The socket stays open: the length alone ends it.
    let ended = async {
        loop {
            if let Some(status) = child.try_wait().expect("a child") {
                break status;
            }
            sleep(Duration::from_millis(1)).await;
        }
    };
    let status = timeout(SANDBOX_MESSAGE_TIME_MAX, ended)
        .await
        .expect("an end");
    assert_eq!(status.code(), Some(1));
}

fn send(socket: &mut UnixStream, picture: &[u8]) {
    let length = u32::try_from(picture.len()).expect("short");
    socket.write_all(&length.to_le_bytes()).expect("sent");
    socket.write_all(picture).expect("sent");
}

/// A server whose file is replaced, as an upgrade does, before it starts a
/// child.
fn be_a_replaced_server() -> ! {
    let file = std::env::current_exe().expect("a file");
    let next = file.with_extension("next");
    std::fs::write(&next, "another version").expect("written");
    std::fs::rename(&next, &file).expect("replaced");
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let (sandbox, ..) = sandbox("obedient");
    let answers = runtime.block_on(ask(&sandbox, &["x"], LONG));
    std::process::exit(i32::from(answers != [Answer::Plain]))
}

async fn a_server_whose_file_was_replaced_starts_its_own_version() {
    let copy = std::env::temp_dir().join(format!("sandbox-{}", std::process::id()));
    std::fs::copy(THIS_PROGRAM, &copy).expect("a copy");
    let mut server = Command::new(&copy);
    let status = server.args(["child", "replaced server"]).status();
    let left = std::fs::read(&copy).expect("a file");
    std::fs::remove_file(&copy).expect("removed");
    assert_eq!(left, b"another version");
    assert!(status.expect("a server").success());
}

async fn what_is_past_a_limit_starts_no_child() {
    let (sandbox, ..) = sandbox_of(Program::new("/nowhere", ["x"]));
    let huge = vec![0; IMAGE_FILE_MAX_BYTES + 1];
    let answers = sandbox.hashes(vec![huge], LONG, nothing).await;
    assert_eq!(answers, [Answer::Unknown(Unknown::TooLarge)]);

    let (sandbox, ..) = self::sandbox("obedient");
    let answers = ask(&sandbox, &["x"; IMAGES_PER_MESSAGE_MAX + 2], LONG).await;
    let (seen, others) = answers.split_at(IMAGES_PER_MESSAGE_MAX);
    assert_eq!(seen, [Answer::Plain; IMAGES_PER_MESSAGE_MAX]);
    assert_eq!(others, [Answer::Unknown(Unknown::TooMany); 2]);

    // Those that are none take no place, up to so many.
    let none = Answer::Unknown(Unknown::Undecodable);
    let mut orders = vec!["no picture"; IMAGES_TRIED_PER_MESSAGE_MAX - 1];
    orders.extend(["x"; 2]);
    let answers = ask(&sandbox, &orders, LONG).await;
    let (tried, others) = answers.split_at(IMAGES_TRIED_PER_MESSAGE_MAX - 1);
    assert!(tried.iter().all(|answer| *answer == none));
    let expected = [Answer::Plain, Answer::Unknown(Unknown::TooMany)];
    assert_eq!(others, expected);
    // One that costs a child takes one.
    let answers = ask(&sandbox, &["exit"; IMAGES_PER_MESSAGE_MAX + 1], LONG).await;
    let died = answers
        .iter()
        .filter(|answer| **answer == Answer::Unknown(Unknown::Died));
    assert_eq!(died.count(), IMAGES_PER_MESSAGE_MAX);
}

async fn slow_pictures_end_with_the_time_of_their_message() {
    let late = Answer::Unknown(Unknown::Late);
    let (sandbox, ..) = sandbox("obedient");
    let (answers, taken) = timed(ask(&sandbox, &["x", "loop", "x"], LONG)).await;
    assert_eq!(answers, [Answer::Plain, late, late]);
    let expected = SANDBOX_MESSAGE_TIME_MAX..2 * SANDBOX_MESSAGE_TIME_MAX;
    assert!(expected.contains(&taken), "{taken:?}");
    let short = SANDBOX_MESSAGE_TIME_MAX / 5;
    let (answers, taken) = timed(ask(&sandbox, &["loop"], short)).await;
    assert_eq!(answers, [late]);
    assert!(
        (short..SANDBOX_MESSAGE_TIME_MAX).contains(&taken),
        "{taken:?}"
    );
}

async fn a_message_waits_for_a_place_until_its_deadline() {
    let (sandbox, ..) = sandbox("obedient");
    let slow = ask(&sandbox, &["loop"], LONG);
    let hurried = async {
        until_a_child_runs().await;
        ask(&sandbox, &["x"], SANDBOX_MESSAGE_TIME_MAX / 5).await
    };
    let patient = async {
        until_a_child_runs().await;
        ask(&sandbox, &["x"], LONG).await
    };
    let (_, hurried, patient) = tokio::join!(slow, hurried, patient);
    assert_eq!(hurried, [Answer::Unknown(Unknown::Busy)]);
    assert_eq!(patient, [Answer::Plain]);

    // It may have less time to wait than to be looked at.
    let slow = ask(&sandbox, &["loop"], LONG);
    let leaving = async {
        until_a_child_runs().await;
        let patience = Patience {
            for_a_place: SANDBOX_MESSAGE_TIME_MAX / 5,
            within: LONG,
        };
        let order = vec![b"x".to_vec()];
        timed(sandbox.hashes(order, patience, nothing)).await
    };
    let (_, (answers, taken)) = tokio::join!(slow, leaving);
    assert_eq!(answers, [Answer::Unknown(Unknown::Busy)]);
    assert!(taken < SANDBOX_MESSAGE_TIME_MAX, "{taken:?}");
}

/// The figure of the threat model: how many messages of the slowest pictures
/// have to wait before an honest one for its layer to have no answer.
async fn a_flood_of_slow_messages_starves_the_others_from_a_known_count_on() {
    let honest_behind = async |slow: usize| {
        let (sandbox, _, stop) = sandbox("obedient");
        let mut others = tokio::task::JoinSet::new();
        for _ in 0..slow {
            let sandbox = Arc::clone(&sandbox);
            others
                .spawn(async move { ask(&sandbox, &["loop"; IMAGES_PER_MESSAGE_MAX], LONG).await });
        }
        // Those have their places in the line.
        sleep(Duration::from_millis(50)).await;
        let (answers, taken) = timed(ask(&sandbox, &["x"], LAYER)).await;
        println!("  behind {slow}: {answers:?} after {taken:?}");
        stop.cancel();
        sandbox.finish().await;
        answers
    };
    let enough =
        usize::try_from(LAYER.as_millis() / SANDBOX_MESSAGE_TIME_MAX.as_millis()).expect("a few");
    assert_eq!(honest_behind(enough - 1).await, [Answer::Plain]);
    let starved = honest_behind(enough + 1).await;
    assert_eq!(starved, [Answer::Unknown(Unknown::Busy)]);
}

/// Counts those of it that are left.
struct Held(Arc<AtomicUsize>);

/// What a message is lent, one of those `held` counts.
fn holding(held: &Arc<AtomicUsize>) -> impl FnOnce() -> Option<Held> + Send + 'static {
    let held = Held(Arc::clone(held));
    move || Some(held)
}

impl Drop for Held {
    fn drop(&mut self) {
        let children = children();
        // Not counted down with a child left, which the test then waits for in
        // vain: a panic here would be lost in the task.
        if children.is_empty() {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

async fn what_a_message_holds_is_free_once_its_child_is_gone() {
    let held = Arc::new(AtomicUsize::new(2));
    let (sandbox, told, _stop) = sandbox("obedient");
    let order = || vec![b"loop".to_vec()];
    // One that waits for its answer, and one that leaves.
    let within = SANDBOX_MESSAGE_TIME_MAX / 5;
    sandbox.hashes(order(), within, holding(&held)).await;
    let left = sandbox.hashes(order(), LONG, holding(&held));
    assert!(timeout(within, left).await.is_err());
    until_free(&held).await;
    let causes = [Unknown::Late, Unknown::Stopped];
    assert_eq!(told_by(&told), causes.map(Answer::Unknown));
}

/// It is asked for once, with the place, and never while others have it.
async fn a_message_without_memory_for_a_child_starts_none() {
    let (sandbox, told, _stop) = sandbox("obedient");
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = |is_there: bool| {
        let asked = Arc::clone(&asked);
        move || {
            asked.fetch_add(1, Ordering::SeqCst);
            is_there.then_some(())
        }
    };
    let too_long = vec![0; IMAGE_FILE_MAX_BYTES + 1];
    let pictures = vec![b"plain".to_vec(), too_long, b"plain".to_vec()];
    let answers = sandbox.hashes(pictures, LONG, counted(false)).await;
    let causes = [Unknown::NoMemory, Unknown::TooLarge, Unknown::NoMemory];
    assert_eq!(answers, causes.map(Answer::Unknown));
    assert_eq!((asked.load(Ordering::SeqCst), children()), (1, vec![]));

    let slow = ask(&sandbox, &["loop"], LONG);
    let waits = async {
        until_a_child_runs().await;
        let within = SANDBOX_MESSAGE_TIME_MAX / 10;
        let order = vec![b"plain".to_vec()];
        sandbox.hashes(order, within, counted(true)).await
    };
    let (_, waited) = tokio::join!(slow, waits);
    assert_eq!(waited, [Answer::Unknown(Unknown::Busy)]);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "it had no place");
    assert_eq!(ask(&sandbox, &["plain"], LONG).await, [Answer::Plain]);
    sandbox.count(Answer::Faint);
    assert_eq!(told_by(&told).last(), Some(&Answer::Faint));
}

/// Until nothing is held any more, which has to be soon.
async fn until_free(held: &AtomicUsize) {
    let freed = async {
        while held.load(Ordering::SeqCst) > 0 {
            sleep(Duration::from_millis(1)).await;
        }
    };
    let soon = SANDBOX_MESSAGE_TIME_MAX / 2;
    timeout(soon, freed).await.expect("it is free");
}

/// Whatever cuts a start short: the time, a caller who leaves, or the stop.
async fn a_child_that_is_slow_to_start_ends_like_any_other() {
    let short = SANDBOX_MESSAGE_TIME_MAX / 5;
    let slow = Answer::Unknown(Unknown::SlowStart);
    let stopped = Answer::Unknown(Unknown::Stopped);
    let (sandbox, told, stop) = sandbox("slow start");
    let held = Arc::new(AtomicUsize::new(0));
    let hashes = |within| {
        held.fetch_add(1, Ordering::SeqCst);
        sandbox.hashes(vec![vec![0]], within, holding(&held))
    };

    assert_eq!(hashes(short).await, [slow]);
    until_free(&held).await;
    // Its place is free: the next one has it, and is not told to be late for it.
    // It ends with the time of a message, and not with its own.
    assert_eq!(hashes(LONG).await, [slow]);
    until_free(&held).await;

    assert!(timeout(short, hashes(LONG)).await.is_err());
    until_free(&held).await;

    let stopping = async {
        until_a_child_runs().await;
        stop.cancel();
        timeout(short, sandbox.finish()).await.expect("at once");
        assert_eq!(children(), NONE);
    };
    let (answers, ()) = tokio::join!(hashes(LONG), stopping);
    assert_eq!(answers, [stopped]);
    until_free(&held).await;
    assert_eq!(told_by(&told), [slow, slow, stopped, stopped]);
}

async fn a_child_that_starts_with_nonsense_is_ended() {
    let (sandbox, ..) = sandbox("nonsense");
    let held = Arc::new(AtomicUsize::new(1));
    let hashes = sandbox.hashes(vec![vec![0]], LONG, holding(&held));
    assert_eq!(hashes.await, [Answer::Unknown(Unknown::Unavailable)]);
    until_free(&held).await;
}

/// Counts the errors that are logged.
struct Errors(Arc<AtomicUsize>);

impl tracing::Subscriber for Errors {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::ERROR
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

async fn a_slow_start_is_tried_again_before_it_is_an_error() {
    let errors = Arc::new(AtomicUsize::new(0));
    // The check logs where it is called, which is this thread.
    let _logged = tracing::subscriber::set_default(Errors(Arc::clone(&errors)));
    let slow = Answer::Unknown(Unknown::SlowStart);
    // On a busy host the child of the last try may keep its place a while longer.
    let is_tried_again = |answer: &Answer| {
        matches!(
            answer,
            Answer::Unknown(Unknown::SlowStart | Unknown::Late | Unknown::Busy)
        )
    };

    let mark = std::env::temp_dir().join(format!("cold-{}", std::process::id()));
    let arguments = ["child".into(), "cold".into(), mark.clone().into_os_string()];
    let (sandbox, told, _stop) = sandbox_of(Program::new(THIS_PROGRAM, arguments));
    sandbox.check().await;
    std::fs::remove_file(mark).expect("removed");
    let told = told_by(&told);
    assert!(
        matches!(&told[..], [first, again @ .., Answer::Hash(_)]
            if *first == slow && again.iter().all(is_tried_again)),
        "{told:?}"
    );
    assert_eq!(errors.load(Ordering::SeqCst), 0);

    let (sandbox, told, _stop) = self::sandbox("slow start");
    // A message whose own time is over says nothing of the host.
    ask(&sandbox, &["x"], SANDBOX_MESSAGE_TIME_MAX / 5).await;
    assert_eq!(errors.load(Ordering::SeqCst), 0);
    sandbox.check().await;
    let told = told_by(&told);
    assert_eq!(told.len(), 1 + SANDBOX_CHECK_TRIES, "{told:?}");
    assert!(told.iter().all(is_tried_again), "{told:?}");
    assert_eq!(errors.load(Ordering::SeqCst), 1);
    // Once is enough for the slow start, which the check told of unless its last
    // try had another cause.
    ask(&sandbox, &["x"], LONG).await;
    let logged = 1 + usize::from(told.last() != Some(&slow));
    assert_eq!(errors.load(Ordering::SeqCst), logged);
    sandbox.finish().await;
}

/// The end of a child takes a moment, during which the message goes on.
async fn the_answers_do_not_wait_for_the_end_of_the_child() {
    let before_the_end = std::thread::spawn(|| {
        // One thread: the task of the message has no other to go on with.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let (sandbox, ..) = sandbox("obedient");
            let mut before = 0;
            for _ in 0..20 {
                let held = Arc::new(());
                sandbox
                    .hashes(vec![b"x".to_vec()], LONG, {
                        let held = Arc::clone(&held);
                        move || Some(held)
                    })
                    .await;
                before += usize::from(Arc::strong_count(&held) > 1);
            }
            sandbox.finish().await;
            before
        })
    });
    let before = before_the_end.join().expect("done");
    assert!(before > 10, "{before}");
}

/// A server whose runtime ends with a child that is not confined yet: neither
/// the filter nor the signal of the kernel ends that one.
fn be_a_leaving_server() -> ! {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let (sandbox, ..) = sandbox("slow start");
    let within = SANDBOX_MESSAGE_TIME_MAX;
    let asked = Arc::clone(&sandbox);
    runtime.spawn(async move { ask(&asked, &["x"], within).await });
    runtime.block_on(until_a_child_runs());
    let child = children()[0];
    drop(runtime);
    drop(sandbox);
    std::thread::sleep(within / 5);
    let running = parent_and_state(child).is_some_and(|(_, state)| state != "Z");
    std::process::exit(i32::from(running))
}

async fn a_child_ends_with_the_runtime_it_was_started_in() {
    let mut server = Command::new(THIS_PROGRAM);
    let status = server.args(["child", "leaving server"]).status();
    assert!(status.expect("a server").success());
}

async fn a_stop_ends_the_child_at_work() {
    let (sandbox, _, stop) = sandbox("obedient");
    let stopping = async {
        until_a_child_runs().await;
        stop.cancel();
        let soon = SANDBOX_MESSAGE_TIME_MAX / 2;
        timeout(soon, sandbox.finish()).await.expect("at once");
        assert_eq!(children(), NONE);
    };
    let (answers, ()) = tokio::join!(ask(&sandbox, &["loop"], LONG), stopping);
    assert_eq!(answers, [Answer::Unknown(Unknown::Stopped)]);
    let after = ask(&sandbox, &["x"], LONG).await;
    assert_eq!(after, [Answer::Unknown(Unknown::Stopped)]);
    assert_eq!(children(), NONE);
}

async fn children_leave_nothing_behind() {
    const CHILDREN: usize = 1_000;
    let descriptors = || {
        let open = std::fs::read_dir("/proc/self/fd").expect("open ones");
        open.count()
    };
    let (sandbox, ..) = sandbox("obedient");
    ask(&sandbox, &["x"], LONG).await;
    sandbox.finish().await;
    let before = descriptors();
    let ((), taken) = timed(async {
        for number in 0..CHILDREN {
            let (order, _) = MISDEEDS[number % MISDEEDS.len()];
            ask(&sandbox, &[order], LONG).await;
        }
        sandbox.finish().await;
    })
    .await;
    println!("  {CHILDREN} children one after the other: {taken:?}");
    assert_eq!(children(), NONE);
    assert_eq!(descriptors(), before);
    assert_eq!(ask(&sandbox, &["x"], LONG).await, [Answer::Plain]);
    sandbox.finish().await;
}

async fn a_child_nobody_ends_runs_out_of_processor() {
    let (mut child, mut socket) = started("obedient");
    send(&mut socket, b"loop");
    let (status, taken) = timed(async { child.wait().expect("an end") }).await;
    let killed = rustix::process::Signal::KILL.as_raw();
    assert_eq!(status.signal(), Some(killed), "{status}");
    let most = 4 * Duration::from_secs(SANDBOX_CHILD_CPU_SECONDS_MAX);
    assert!(taken < most, "{taken:?}");
}

/// A server with a child at work, to the end of the process.
fn be_a_server() -> ! {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let (sandbox, ..) = sandbox("obedient");
    runtime.block_on(ask(&sandbox, &["loop"], LONG));
    std::process::exit(0)
}

async fn a_child_ends_with_the_server() {
    let mut server = Command::new(THIS_PROGRAM)
        .args(["child", "server"])
        .spawn()
        .expect("a server");
    let child = loop {
        if let [child] = children_of(server.id())[..] {
            break child;
        }
        sleep(Duration::from_millis(1)).await;
    };
    // It is confined by now, and at its endless picture.
    sleep(Duration::from_millis(100)).await;
    let running = parent_and_state(child).map(|(_, state)| state);
    assert_eq!(running.as_deref(), Some("R"));
    server.kill().expect("killed");
    server.wait().expect("an end");
    let ended = async {
        while parent_and_state(child).is_some_and(|(_, state)| state != "Z") {
            sleep(Duration::from_millis(1)).await;
        }
    };
    // Before the limit of its processor ends it.
    let soon = Duration::from_millis(300);
    timeout(soon, ended).await.expect("with the server");
}

async fn a_child_started_by_hand_ends_with_a_message() {
    let output = Command::new(THIS_PROGRAM)
        .args(["child", "image"])
        .stdin(Stdio::null())
        .output()
        .expect("a child");
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("for the server alone"), "{message}");

    // Nor with an output that goes somewhere.
    let (_ours, theirs) = UnixStream::pair().expect("sockets");
    let output = Command::new(THIS_PROGRAM)
        .args(["child", "image"])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
        .output()
        .expect("a child");
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("its output is not"), "{message}");
}
