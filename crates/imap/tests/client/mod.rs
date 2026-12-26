//! A mail client that says one command at a time, and the site it speaks to.

#![allow(dead_code, reason = "each test binary uses what it needs of it")]

use std::sync::Arc;
use std::time::Duration;

use imap_codec::ResponseCodec;
use imap_codec::decode::Decoder;
use tabellarius_imap::Event;
use tabellarius_types::id::AccountId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;

use super::grammar::end_of_response;
use super::mail_store::{MailStore, account};
use super::support::{Over, PASSWORD, Stage, after_arrangement, after_esearch};

pub const USER: u64 = 7;

/// What a search is told that did not end in its time, which a busy machine does
/// to any now and then.
pub const TOO_LONG: &str = "NO [LIMIT] The search takes too long; ask for less";

/// How often one that is told so is asked for: a fault says it each time.
const TRIES: usize = 10;

/// A mail client: what it says is answered whole before it goes on.
pub struct Client {
    pub stream: DuplexStream,
    /// What was read and not taken yet.
    pub unread: Vec<u8>,
    pub session: JoinHandle<()>,
}

impl Client {
    pub async fn connect(stage: &Arc<Stage>, user: u64) -> Self {
        let (stream, peer) = duplex(1 << 10);
        let stage = Arc::clone(stage);
        let session = tokio::spawn(async move {
            stage.serve(Over::Tls, peer).await;
        });
        let mut client = Self {
            stream,
            unread: Vec::new(),
            session,
        };
        let greeting = client.response().await;
        assert!(greeting.starts_with("* OK "), "{greeting}");
        let answer = client.ask(&format!("LOGIN {user} \"{PASSWORD}\"")).await;
        assert!(answer.starts_with("OK "), "{answer}");
        client
    }

    /// The next response, which a client can read.
    pub async fn response(&mut self) -> String {
        let end = loop {
            if let Some(end) = end_of_response(&self.unread) {
                break end;
            }
            let read = self.stream.read_buf(&mut self.unread).await.expect("read");
            assert!(read > 0, "closed: {}", self.unread.escape_ascii());
        };
        let bytes: Vec<u8> = self.unread.drain(..end).collect();
        let response = String::from_utf8(bytes).expect("answers are text");
        let bytes = response.as_bytes();
        if let Some(after) = after_esearch(bytes).or_else(|| after_arrangement(bytes)) {
            assert!(after.is_empty(), "{response}");
            return response.strip_suffix("\r\n").expect("whole").to_owned();
        }
        // The codec knows neither the extended items, nor a piece of BINARY,
        // nor a NUL among the bytes of a message, nor that a `message/global`
        // may be looked into.
        let mut plain = response
            .replace("(\"message\" \"global\" ", "(\"message\" \"rfc822\" ")
            .replace(" (\"CHILDINFO\" (\"SUBSCRIBED\"))", "")
            .replace('\0', " ");
        let old_name = plain.find(" (\"OLDNAME\" (\"");
        if let Some(at) = old_name.filter(|_| plain.ends_with("\"))\r\n")) {
            plain.replace_range(at..plain.len() - 2, "");
        }
        for origin in 0..10 {
            plain = plain.replace(&format!("]<{origin}> ~{{"), "] ~{");
        }
        let read = ResponseCodec::new().decode(plain.as_bytes());
        assert!(matches!(read, Ok(([], _))), "{response}");
        response.strip_suffix("\r\n").expect("whole").to_owned()
    }

    /// What is told before the answer to `command`, and the answer.
    pub async fn say(&mut self, command: &str) -> (Vec<String>, String) {
        let sent = format!("t {command}\r\n");
        self.stream.write_all(sent.as_bytes()).await.expect("sent");
        self.told().await
    }

    /// What is told before the answer to the command sent, and the answer.
    pub async fn told(&mut self) -> (Vec<String>, String) {
        let mut told = Vec::new();
        loop {
            let response = self.response().await;
            match response.strip_prefix("t ") {
                Some(answer) => return (told, answer.to_owned()),
                None => told.push(response),
            }
        }
    }

    /// Sends `command` and does not wait for its answer.
    pub async fn send(&mut self, command: &str) {
        let sent = format!("t {command}\r\n");
        self.stream.write_all(sent.as_bytes()).await.expect("sent");
    }

    /// Whether nothing was said that was not heard.
    pub fn hears_nothing(&mut self) -> bool {
        let mut byte = [0];
        let mut buffer = tokio::io::ReadBuf::new(&mut byte);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let stream = std::pin::Pin::new(&mut self.stream);
        let is_silent = stream.poll_read(&mut context, &mut buffer).is_pending();
        self.unread.extend_from_slice(buffer.filled());
        is_silent && self.unread.is_empty()
    }

    /// The answer to `command`, before which nothing is told.
    pub async fn ask(&mut self, command: &str) -> String {
        let (told, answer) = self.say(command).await;
        assert_eq!(told, [""; 0], "{command}");
        answer
    }

    /// The client is told nothing for a while, not even the start of an answer.
    pub async fn assert_waits(&mut self) {
        self.listen_a_while().await;
        assert!(self.unread.is_empty(), "{}", self.unread.escape_ascii());
    }

    /// Whether the client is told nothing for a while. Else the time of its search
    /// was over.
    pub async fn waits_still(&mut self) -> bool {
        self.listen_a_while().await;
        if self.unread.is_empty() {
            return true;
        }
        assert_eq!(self.response().await, format!("t {TOO_LONG}"));
        false
    }

    async fn listen_a_while(&mut self) {
        let told = self.stream.read_buf(&mut self.unread);
        let _ = tokio::time::timeout(Duration::from_millis(200), told).await;
    }

    /// Sends `command`, and reads the first byte of its answer alone.
    pub async fn stall(&mut self, command: &str) {
        self.send(command).await;
        self.begin(command).await;
    }

    /// Reads the first byte alone of what `command`, which was sent, tells.
    pub async fn begin(&mut self, command: &str) {
        for _ in 0..TRIES {
            let first = self.stream.read_u8().await.expect("it began");
            self.unread.push(first);
            if first == b'*' {
                return;
            }
            let answer = self.response().await;
            assert_eq!(answer, format!("t {TOO_LONG}"), "{command}");
            self.send(command).await;
        }
        panic!("{command}: {TOO_LONG}");
    }

    /// What is told before a command is done.
    pub async fn hear(&mut self, command: &str) -> Vec<String> {
        self.send(command).await;
        let (told, answer) = self.told_in_time(command).await;
        assert!(answer.starts_with("OK "), "{command}: {answer}");
        told
    }

    /// [`Client::told`] for `command`, which was sent, whatever the time of a
    /// search.
    pub async fn told_in_time(&mut self, command: &str) -> (Vec<String>, String) {
        let mut all_told = Vec::new();
        for _ in 0..TRIES {
            let (told, answer) = self.told().await;
            all_told.extend(told);
            if answer != TOO_LONG {
                return (all_told, answer);
            }
            self.send(command).await;
        }
        panic!("{command}: {TOO_LONG}");
    }

    /// Adds `message` with `command`, which ends before its size, once the
    /// server asks for it.
    pub async fn append(&mut self, command: &str, message: &[u8]) -> (Vec<String>, String) {
        let sent = format!("t {command} {{{}}}\r\n", message.len());
        self.stream.write_all(sent.as_bytes()).await.expect("sent");
        assert_eq!(self.response().await, "+ Go on", "{command}");
        self.stream.write_all(message).await.expect("sent");
        self.stream.write_all(b"\r\n").await.expect("sent");
        self.told().await
    }

    pub async fn leave(mut self) {
        let told = self.hear("LOGOUT").await;
        assert_eq!(told, ["* BYE Goodbye"]);
        self.session.await.expect("no panic");
    }
}

pub struct Site {
    pub mail: MailStore,
    pub stage: Arc<Stage>,
}

impl Site {
    pub async fn open() -> Self {
        Self::of(&[USER]).await
    }

    pub async fn client(&self) -> Client {
        Client::connect(&self.stage, USER).await
    }

    /// One whose store has the accounts `users`.
    pub async fn of(users: &[u64]) -> Self {
        Self::over(MailStore::open(users).await)
    }

    pub fn over(mail: MailStore) -> Self {
        let stage = Arc::new(Stage::over(mail.kept()));
        Self { mail, stage }
    }

    /// A client of the account `user` that selected its Mailbox `mailbox`.
    pub async fn client_in(&self, user: u64, mailbox: &str) -> Client {
        let mut client = Client::connect(&self.stage, user).await;
        client.hear(&format!("SELECT {mailbox}")).await;
        client
    }

    /// A client of the account `user` that selected its Inbox.
    pub async fn reader(&self, user: u64) -> Client {
        self.client_in(user, "INBOX").await
    }

    pub fn events(&self) -> Vec<Event> {
        std::mem::take(&mut *self.stage.site.events.lock().unwrap())
    }
}

pub fn user() -> AccountId {
    account(USER)
}
