//! What reading the mail takes of the memory, whatever the size of a message
//! and the number of messages: alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use client::{Client, Site, user};
use tabellarius_imap::wire;
use tabellarius_store::{MessageDetails, MessagePart, MessageText, PartContent, PartSource};
use tabellarius_types::limits::{
    GLIBC_MALLOC_ARENAS, IMAP_ADDRESSES_READ_BYTES, IMAP_APPENDS_PER_ACCOUNT_MAX,
    IMAP_BYTES_READ_BYTES, IMAP_CHANGES_BYTES, IMAP_COMMAND_MAX_BYTES, IMAP_COPY_MESSAGES_MAX,
    IMAP_DESCRIPTION_BYTES, IMAP_PART_HEADER_MAX_BYTES, IMAP_READ_CHUNK_BYTES, IMAP_READS_BYTES,
    IMAP_SEARCH_MAX_BYTES, IMAP_SESSIONS_PER_ACCOUNT_MAX, MESSAGE_KEYWORDS_MAX,
    MESSAGE_SIZE_MAX_DEFAULT_BYTES, REFERENCE_LARGEST_MAILBOX_MESSAGES,
    SEARCH_THREADED_BYTES_PER_MESSAGE, SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

const NAME: &str = "what_is_read_takes_no_more_than_its_line_however_much_is_asked";
const ARENAS_VARIABLE: &str = "MALLOC_ARENA_MAX";

/// The sessions that read, which leaves one of the account to another client.
const READERS: usize = IMAP_SESSIONS_PER_ACCOUNT_MAX - 1;
/// What each session may hold of its own past its Mailbox: the room of its
/// command and of its writes, and what the allocator adds.
const OF_A_SESSION: u64 = 32 << 10;
/// Enough for every reader to have the others wait for their places.
const PIECE: usize = 2_000_000;

/// A size of this process, in bytes, as the kernel names it.
fn memory(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    1_024
        * kib
            .expect("a size")
            .trim()
            .parse::<u64>()
            .expect("a number")
}

/// Sets the peak to what is held now.
fn forget_the_peak() {
    std::fs::write("/proc/self/clear_refs", "5").expect("its own");
}

/// Reads what the server says to its end, and keeps none of it.
async fn pass(client: &mut Client, mut length: usize) {
    let mut part = [0; 1 << 10];
    while length > 0 {
        let most = length.min(part.len());
        let read = client.stream.read(&mut part[..most]).await.expect("read");
        assert!(read > 0, "closed");
        length -= read;
    }
}

/// Has a client ask for more than there is room for, and read a byte of it.
async fn stall(client: &mut Client, command: &str) {
    let sent = format!("t {command}\r\n");
    let stream = &mut client.stream;
    stream.write_all(sent.as_bytes()).await.expect("sent");
    client
        .unread
        .push(stream.read_u8().await.expect("it began"));
}

/// Clients with `mailbox` selected.
async fn readers(site: &Site, mailbox: &str) -> Vec<Client> {
    let mut clients = Vec::new();
    for _ in 0..READERS {
        let mut client = site.client().await;
        client.hear(&format!("SELECT {mailbox}")).await;
        clients.push(client);
    }
    clients
}

/// A client that asks for little is answered.
async fn assert_answers(site: &Site) {
    let mut other = site.client().await;
    other.hear("SELECT INBOX").await;
    let told = other.hear("FETCH 1 (UID BODY.PEEK[]<0.4>)").await;
    assert_eq!(told, ["* 1 FETCH (UID 1 BODY[]<0> {4}\r\nSubj)"]);
    let told = other.hear("STATUS Archive (MESSAGES)").await;
    let messages = REFERENCE_LARGEST_MAILBOX_MESSAGES;
    assert_eq!(told, [format!("* STATUS Archive (MESSAGES {messages})")]);
    other.leave().await;
}

/// The server runs with so few arenas, and a process has as many as it is
/// told when it starts: the test starts itself again.
#[test]
fn what_is_read_takes_no_more_than_its_line_however_much_is_asked() {
    if std::env::var(ARENAS_VARIABLE).is_ok_and(|set| set == GLIBC_MALLOC_ARENAS.to_string()) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        return runtime.expect("a runtime").block_on(measure());
    }
    let arenas = GLIBC_MALLOC_ARENAS.to_string();
    let variables = [(ARENAS_VARIABLE, &*arenas)];
    // A thread that a busy machine starts late takes what an arena takes once and
    // for all while something else is measured. What a session takes too much is
    // there in each process.
    let mut said = try_again(NAME, &variables);
    for _ in 1..TRIES {
        match &said {
            Err(error) if error.contains(TOO_MUCH) => println!("{error}"),
            _ => break,
        }
        said = try_again(NAME, &variables);
    }
    let said = said.unwrap_or_else(|error| panic!("{error}"));
    assert!(said.contains(" at once: "), "nothing was measured");
}

/// How often all of it is measured until nothing is too much.
const TRIES: usize = 4;

/// What a measure says that is more than it may be.
const TOO_MUCH: &str = "more was held than there may be";

#[track_caller]
fn assert_at_most(held: u64, most: u64) {
    assert!(held <= most, "{TOO_MUCH}: {held}, not {most}");
}

/// Runs the test `name` alone in a process with these `variables`, and gives
/// what it says.
fn start_again(name: &str, variables: &[(&str, &str)]) -> String {
    try_again(name, variables).unwrap_or_else(|error| panic!("{error}"))
}

/// The same, or what the process says of its failure.
fn try_again(name: &str, variables: &[(&str, &str)]) -> Result<String, String> {
    let again = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", name, "--nocapture"])
        .envs(variables.iter().copied())
        .output()
        .expect("started");
    let said = String::from_utf8_lossy(&again.stdout);
    print!("{said}");
    if again.status.success() {
        Ok(said.into_owned())
    } else {
        Err(String::from_utf8_lossy(&again.stderr).into_owned())
    }
}

/// What a stranger may write in a header field: how it starts, what is repeated
/// and how it ends, and whether all of it is one address.
type Shape = (&'static str, [&'static [u8]; 3], bool);

const SHAPES: [Shape; 12] = [
    ("addresses", [b"", b"a@b,", b""], false),
    ("groups", [b"", b"a:b;", b""], false),
    ("a name", [b"", b"a", b" <a@b>"], true),
    ("a name in quotes", [b"\"", b"\\\"", b"\" <a@b>"], true),
    (
        "a name of words",
        [b"", b"=?tis-620?q?=A1=A1=A1?= ", b" <a@b>"],
        true,
    ),
    ("a name past ASCII", [b"", b"\xe1", b" <a@b>"], true),
    ("a name of returns", [b"", b"\\\r", b" <a@b>"], true),
    ("a group", [b"", b"\xe1", b":;"], true),
    ("a name alone", [b"", b"\xe1", b""], true),
    ("comments", [b"", b"(a)", b" <a@b>"], true),
    ("parameters", [b"a", b";a=b", b""], false),
    (
        "a parameter in pieces",
        [b"a;a*0*=tis-620''", b"%A1", b""],
        false,
    ),
];

/// The fields of a part, and of a message in a message, with what comes before
/// a value of any shape.
const FIELDS: [(&str, &str); 11] = [
    ("Content-Type", "a/b; a="),
    ("Content-Disposition", "a; a="),
    ("Content-Description", ""),
    ("Content-Language", ""),
    ("Content-Location", ""),
    ("Content-MD5", ""),
    ("Content-ID", ""),
    ("Subject", ""),
    ("From", ""),
    ("To", ""),
    ("In-Reply-To", ""),
];

/// Adds `field` with a value of `shape`, `most` bytes long at most.
fn add_field(mail: &mut Vec<u8>, field: &str, [start, unit, end]: &[&[u8]; 3], most: usize) {
    let room = most - field.len() - start.len() - end.len() - 2;
    mail.extend_from_slice(field.as_bytes());
    mail.extend_from_slice(start);
    for _ in 0..room / unit.len() {
        mail.extend_from_slice(unit);
    }
    mail.extend_from_slice(end);
    mail.extend_from_slice(b"\r\n");
}

/// Whatever a stranger writes in a header, telling it takes no more than the
/// place that is asked for. Each one is told in a process of its own, whose
/// heap grows by what it takes: nothing freed before hides any of it.
#[test]
fn a_header_is_told_in_its_place_whatever_it_holds() {
    const NAME: &str = "a_header_is_told_in_its_place_whatever_it_holds";
    const VARIABLE: &str = "TABELLARIUS_SHAPE";
    if let Ok(case) = std::env::var(VARIABLE) {
        let case = case.parse::<usize>().expect("a number");
        let shape = &SHAPES[case % SHAPES.len()];
        return match (case / SHAPES.len()).checked_sub(1) {
            None => measure_envelope(shape),
            Some(field) => measure_part(shape, FIELDS[field]),
        };
    }
    for case in 0..SHAPES.len() * (1 + FIELDS.len()) {
        let variables = [
            (VARIABLE, &*case.to_string()),
            (ARENAS_VARIABLE, "1"),
            ("MALLOC_TOP_PAD_", "0"),
            // All of it in the heap, which gives back what is free at its end.
            ("MALLOC_MMAP_THRESHOLD_", "33554432"),
            ("MALLOC_TRIM_THRESHOLD_", "4096"),
        ];
        let said = start_again(NAME, &variables);
        assert!(said.contains(" to tell: "), "nothing was measured");
    }
}

/// The lists of addresses of the message itself, read in pieces.
fn measure_envelope((name, shape, is_one_address): &Shape) {
    let piece = IMAP_ADDRESSES_READ_BYTES;
    // Nothing is freed on the way: it would make room for what is measured.
    let mut mail = Vec::with_capacity(4 * piece);
    for field in ["To: ", "Cc: "] {
        add_field(&mut mail, field, shape, piece);
    }
    mail.extend_from_slice(b"\r\nx");
    let peak = measure_telling(name, &mail, Vec::new());
    assert!(!is_one_address || peak >= piece as u64, "{name}: {peak}");
}

/// A message in a message, both with `field`.
fn measure_part((name, shape, _): &Shape, (field, start): (&str, &str)) {
    let longest = IMAP_PART_HEADER_MAX_BYTES;
    let mut mail = Vec::with_capacity(4 * longest);
    let mut parts = Vec::with_capacity(2);
    let start = format!("{field}: {start}");
    for (parent, content, media_type) in [
        (None, PartContent::Message, "message"),
        (Some(0), PartContent::Leaf, "image"),
    ] {
        let from = mail.len() as u64;
        add_field(&mut mail, &start, shape, longest);
        mail.extend_from_slice(b"\r\n");
        let body = mail.len() as u64;
        parts.push(MessagePart {
            parent,
            content,
            media_type: media_type.to_owned(),
            media_subtype: "x".to_owned(),
            charset: None,
            encoding: "7bit".to_owned(),
            disposition: Some("attachment".to_owned()),
            file_name: None,
            content_id: None,
            source: PartSource::Blob,
            header: from..body,
            body: body..body,
        });
    }
    let end = mail.len() as u64;
    for part in &mut parts {
        part.body.end = end;
    }
    measure_telling(&format!("{name} in {field}"), &mail, parts);
}

fn measure_telling(name: &str, mail: &[u8], parts: Vec<MessagePart>) -> u64 {
    // Without a subject, the envelope is told from its header.
    let text = MessageText {
        message_id: None,
        details: MessageDetails {
            parts,
            ..MessageDetails::default()
        },
    };
    let mut told = 0;
    // These are exact, unlike what the kernel says is resident.
    let before = memory("VmSize:");
    assert_eq!(memory("VmPeak:"), before, "{name}: more was held before");
    let write = 8 << 10;
    wire::describe(&text, mail, write, |write| told += write.len()).expect("in memory");
    let peak = memory("VmPeak:") - before;
    println!("{name} to tell: {peak} for {told}");
    // What a job takes but for the chunk of a blob, which is not read here.
    let most = IMAP_DESCRIPTION_BYTES + IMAP_BYTES_READ_BYTES - IMAP_READ_CHUNK_BYTES;
    assert!(peak <= most, "{name}: {peak}");
    peak
}

async fn measure() {
    let site = Site::open().await;
    uploads(&site).await;
    let messages = REFERENCE_LARGEST_MAILBOX_MESSAGES;
    site.mail.fill(user(), "Archive", messages).await;
    let largest = {
        let mut mail = b"Subject: large\r\n\r\n".to_vec();
        let line = [&[b'x'; 76][..], b"\r\n"].concat();
        while mail.len() + line.len() <= MESSAGE_SIZE_MAX_DEFAULT_BYTES {
            mail.extend_from_slice(&line);
        }
        site.mail.deliver(user(), "INBOX", &mail, |_| {}).await;
        mail.len()
    };

    // The whole of it, which takes what is taken once and for all too.
    let mut client = site.client().await;
    client.hear("SELECT INBOX").await;
    client
        .stream
        .write_all(b"t FETCH 1 BODY.PEEK[]\r\n")
        .await
        .expect("sent");
    let answer = format!("* 1 FETCH (BODY[] {{{largest}}}\r\n)\r\nt OK Done\r\n");
    pass(&mut client, answer.len() + largest).await;
    client.hear("SELECT Archive").await;
    let told = client.hear("FETCH 1:* FLAGS").await;
    assert_eq!(told.len() as u64, messages);
    drop(told);
    client.leave().await;
    for mailbox in ["INBOX", "Archive"] {
        for client in readers(&site, mailbox).await {
            client.leave().await;
        }
    }

    // All at once, each as fast as it can.
    let clients = readers(&site, "INBOX").await;
    let before = memory("VmRSS:");
    forget_the_peak();
    let mut reading = JoinSet::new();
    for mut client in clients {
        reading.spawn(async move {
            let command = format!("t FETCH 1 BODY.PEEK[]<0.{PIECE}>\r\n");
            client
                .stream
                .write_all(command.as_bytes())
                .await
                .expect("sent");
            let answer = format!("* 1 FETCH (BODY[]<0> {{{PIECE}}}\r\n)\r\nt OK Done\r\n");
            pass(&mut client, answer.len() + PIECE).await;
            client
        });
    }
    let mut clients = reading.join_all().await;
    let peak = memory("VmHWM:").saturating_sub(before);
    println!("{READERS} at once: {peak}");
    let of_sessions = READERS as u64 * OF_A_SESSION;
    assert_at_most(peak, IMAP_READS_BYTES + of_sessions);

    // Then none reads on.
    let before = memory("RssAnon:");
    for client in &mut clients {
        stall(client, "FETCH 1 BODY.PEEK[]").await;
    }
    assert_answers(&site).await;
    let held = memory("RssAnon:").saturating_sub(before);
    println!("{READERS} that wait in the largest message: {held}");
    assert_at_most(held, of_sessions);
    drop(clients);

    let mut clients = readers(&site, "Archive").await;
    let before = memory("RssAnon:");
    for client in &mut clients {
        stall(client, "FETCH 1:* FLAGS").await;
    }
    assert_answers(&site).await;
    let held = memory("RssAnon:").saturating_sub(before);
    println!("{READERS} that wait in {messages} flags: {held}");
    assert_at_most(held, of_sessions);
    drop(clients);

    // The numbers of all of them are told as they are read too.
    let mut clients = readers(&site, "Archive").await;
    for client in &mut clients {
        client.hear("SEARCH RETURN (SAVE) ALL").await;
        // What such a search takes once and for all in an arena is no
        // session's.
        client.hear("SEARCH RETURN (COUNT) $").await;
    }
    let before = memory("RssAnon:");
    for client in &mut clients {
        stall(client, "SEARCH $").await;
    }
    assert_answers(&site).await;
    let held = memory("RssAnon:").saturating_sub(before);
    println!("{READERS} that wait in {messages} numbers: {held}");
    assert_at_most(held, of_sessions);
    drop(clients);

    // An order is held until it is told, by one who has every place of the
    // account: the others wait, and hold nothing. The allocator may keep what
    // the search took, which has a line of its own.
    let of_search = messages * SEARCH_THREADED_BYTES_PER_MESSAGE;
    let most = of_search + IMAP_SEARCH_MAX_BYTES as u64 + of_sessions;
    for order in ["SORT (SIZE)", "THREAD REFERENCES"] {
        let mut clients = readers(&site, "Archive").await;
        clients[0].hear(&format!("{order} UTF-8 ALL")).await;
        let before = memory("RssAnon:");
        stall(&mut clients[0], &format!("{order} UTF-8 ALL")).await;
        for client in &mut clients[1..] {
            client.send(&format!("{order} UTF-8 ALL")).await;
        }
        assert_answers(&site).await;
        let held = memory("RssAnon:").saturating_sub(before);
        println!("{READERS} that wait in {messages} by {order}: {held}");
        assert_at_most(held, most);
        for client in &mut clients {
            assert_eq!(client.told().await.1, "OK Done");
        }
    }

    changes(&site).await;
}

/// Has every client say `commands` at once, and gives what that took at most.
async fn at_once(clients: Vec<Client>, commands: &[String]) -> (Vec<Client>, u64) {
    let before = memory("VmRSS:");
    forget_the_peak();
    let mut saying = JoinSet::new();
    for (at, mut client) in clients.into_iter().enumerate() {
        let command = commands[at % commands.len()].clone();
        saying.spawn(async move {
            let sent = format!("t {command}\r\n");
            client
                .stream
                .write_all(sent.as_bytes())
                .await
                .expect("sent");
            // What it is told of the others is more than what is measured.
            let mut line = Vec::with_capacity(16 << 10);
            while !line.starts_with(b"t ") {
                line.clear();
                while !line.ends_with(b"\r\n") {
                    line.push(client.stream.read_u8().await.expect("more"));
                }
            }
            assert!(line.starts_with(b"t OK "), "{}", line.escape_ascii());
            client
        });
    }
    let clients = saying.join_all().await;
    (clients, memory("VmHWM:").saturating_sub(before))
}

/// The changes that take the most: the largest copy, and every keyword of as
/// many as may be for others. One client does each first, which takes what is
/// taken once and for all.
async fn changes(site: &Site) {
    let words = |start: &str| {
        let words: Vec<_> = (0..MESSAGE_KEYWORDS_MAX)
            .map(|at| format!("{start}{at}"))
            .collect();
        words.join(" ")
    };
    // Several commits of each session.
    let messages = 200;
    let replace = |start| format!("STORE 1:{messages} FLAGS.SILENT ({})", words(start));
    let copy = |to| format!("COPY 1:{IMAP_COPY_MESSAGES_MAX} {to}");
    let mut clients = readers(site, "Archive").await;
    for (first, then) in [
        (vec![copy("Junk")], [copy("INBOX"), copy("Sent")]),
        (
            vec![replace("some"), replace("other")],
            [replace("some"), replace("other")],
        ),
    ] {
        let mut others = clients.split_off(1);
        for command in first {
            (clients, _) = at_once(clients, &[command]).await;
        }
        clients.append(&mut others);
        // What the connections of the store keep of its pages has a line of
        // its own.
        let read = [format!("FETCH 1:{messages} FLAGS")];
        (clients, _) = at_once(clients, &read).await;
        let peak;
        (clients, peak) = at_once(clients, &then).await;
        let asked = then[0].split('(').next().expect("some");
        println!("{READERS} that say {asked}: {peak}");
        let most = IMAP_CHANGES_BYTES + READERS as u64 * OF_A_SESSION;
        assert_at_most(peak, most);
    }
}

/// The largest messages, as many as an account may send at once.
async fn uploads(site: &Site) {
    let mut clients = Vec::new();
    for _ in 0..IMAP_APPENDS_PER_ACCOUNT_MAX {
        clients.push(site.client().await);
    }
    let length = MESSAGE_SIZE_MAX_DEFAULT_BYTES;
    let line = [&[b'x'; 1_022][..], b"\r\n"].concat();
    let before = memory("VmRSS:");
    let code_before = memory("RssFile:");
    forget_the_peak();
    for client in &mut clients {
        let sent = format!("t APPEND Sent {{{length}}}\r\n");
        client
            .stream
            .write_all(sent.as_bytes())
            .await
            .expect("sent");
        assert_eq!(client.response().await, "+ Go on");
        for _ in 0..length / line.len() - 1 {
            client.stream.write_all(&line).await.expect("sent");
        }
    }
    // The first messages of this process have it read code, which is no message's.
    let of_code = memory("RssFile:").saturating_sub(code_before);
    let held = memory("VmHWM:").saturating_sub(before + of_code);
    println!("{IMAP_APPENDS_PER_ACCOUNT_MAX} that send {length}: {held}, and {of_code} of code");
    // The place of a long command, for the chunk of the file, after what the
    // spool holds of a message at first.
    let of_each = OF_A_SESSION + (IMAP_COMMAND_MAX_BYTES + SPOOL_MEMORY_PER_MESSAGE_BYTES) as u64;
    assert_at_most(held, clients.len() as u64 * of_each);
}
