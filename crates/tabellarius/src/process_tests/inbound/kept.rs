//! The mail of a host set up by `docs/operations/interim-host.md`, sent to it
//! and read back whole, whatever binary it runs.
//!
//! No test: two tools, which `sh tests/e2e/run.sh host` runs in the host of
//! the harness, and the second one an Operator on theirs, for this version
//! has no other way to read mail (`tests/e2e/host/read-mail.sh`).

use super::*;

/// Who the mail is for.
const RECIPIENT: &str = "TABELLARIUS_HOST_RECIPIENT";
/// The data directory of the host.
const DATA: &str = "TABELLARIUS_HOST_DATA";
/// The directory a tool writes the messages in, which it makes.
const MAIL: &str = "TABELLARIUS_HOST_MAIL";

fn given(variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"))
}

fn made_directory() -> PathBuf {
    let directory = PathBuf::from(given(MAIL));
    std::fs::create_dir_all(&directory).expect("created");
    directory
}

/// Messages that a server may alter where it should not: with lines that
/// begin with a dot, with every byte a line may hold, with a long line, and
/// one that is received in a file and sealed in many parts. `sending` makes
/// them others than those sent before.
fn texts(sending: &str) -> [Vec<u8>; 5] {
    let headers =
        format!("Message-ID: <1@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: Mail\r\n\r\n");
    let with = |body: &[u8]| [headers.as_bytes(), body, b"\r\n"].concat();
    let every_byte: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    [
        text_of(1, 1_000).into_bytes(),
        with(b".\r\n..\r\n.end"),
        with(&every_byte),
        with(&[b'x'; 50_000]),
        text_of(2, 2 * LONGEST).into_bytes(),
    ]
    .map(|text| [&b"X-Sending: "[..], sending.as_bytes(), b"\r\n", &text].concat())
}

/// `text` as it follows the reply to `DATA`, its end included.
fn sent_as(text: &[u8]) -> Vec<u8> {
    let mut sent = Vec::new();
    for line in text.split_inclusive(|&byte| byte == b'\n') {
        if line.starts_with(b".") {
            sent.push(b'.');
        }
        sent.extend_from_slice(line);
    }
    sent.extend_from_slice(b".\r\n");
    sent
}

/// Sends the texts to port 25 of this host, and keeps each that was
/// acknowledged, in a file of the directory given.
#[test]
#[ignore = "a tool: sh tests/e2e/run.sh host"]
fn mail_is_sent_to_this_host() {
    let directory = made_directory();
    let mut peer = Peer::connect((Ipv4Addr::LOCALHOST, 25).into()).expect("connected");
    let sending = SystemClock.now_unix_ms().to_string();
    for (number, text) in texts(&sending).into_iter().enumerate() {
        peer.begin(&[&given(RECIPIENT)]).expect("begun");
        let reply = peer.say_bytes(&sent_as(&text)).expect("a reply");
        assert!(reply.starts_with("250 "), "{reply}");
        std::fs::write(directory.join(number.to_string()), text).expect("written");
    }
}

/// Writes every message out as `<account>/<message>` in the directory given,
/// and the names of the account keys as `keys`. It works on a copy, and
/// takes the Master key as the server does.
#[test]
#[ignore = "a tool: tests/e2e/host/read-mail.sh"]
fn the_mail_of_this_host_is_written_out() {
    let keys = MasterKeys::load_from_environment(&CredentialName::default());
    let keys = Arc::new(keys.expect("the Master key of the host"));
    write_out(keys, Path::new(&given(DATA)), &made_directory());
}

/// Writes out in `directory` the mail of the data directory `data`, whose
/// server ended. The copies its records promise are made first, as the next
/// start of the server does: that mail was acknowledged like any other.
fn write_out(keys: Arc<MasterKeys>, data: &Path, directory: &Path) {
    let copy = Site::new();
    copy_files(data, &copy.data());
    current_thread().block_on(async {
        let clock = Arc::new(SystemClock);
        let store = open_store_under(keys, &copy, Registries::assemble(), clock).await;
        let store = Arc::new(store);
        make_the_copies(&store).await;
        let (accounts, account_keys): (Vec<i64>, Vec<String>) = store
            .read(DatabaseName::Global, |reader| {
                let accounts = reader
                    .prepare("SELECT id FROM accounts ORDER BY id")?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                let account_keys = reader
                    .prepare(
                        "SELECT owner || ' ' || kind || ' ' || generation || ' ' || kek_generation
                         FROM keyring_keys ORDER BY 1",
                    )?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok((accounts, account_keys))
            })
            .await
            .expect("read");
        std::fs::write(directory.join("keys"), account_keys.join("\n") + "\n").expect("written");
        for id in accounts {
            let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
            let account = AccountId::from_allocated(id);
            let of_account = directory.join(account.to_string());
            std::fs::create_dir(&of_account).expect("created");
            check_databases(&store, &[account]).await;
            for (number, _, bytes) in messages_of(&store, account).await {
                std::fs::write(of_account.join(number.to_string()), bytes).expect("written");
            }
        }
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
}

#[test]
fn mail_that_waits_for_its_copies_is_written_out_for_every_account() {
    let site = Site::new();
    let accounts = leave_a_record(&site);
    let mail = Site::new();
    let keys = test_master_keys(&site.credentials()).expect("the test KEK");
    write_out(keys, &site.data(), &mail.data());
    for account in accounts {
        let of_account = std::fs::read_dir(mail.data().join(account.to_string()));
        assert_eq!(of_account.expect("read").count(), 1, "{account}");
    }
}
