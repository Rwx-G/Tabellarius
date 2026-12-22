//! One IMAP connection: commands decoded with imap-codec's `Fragmentizer`
//! and `CommandCodec`, responses built as imap-types values and encoded
//! with `ResponseCodec`. Nothing is written to the wire by hand except the
//! bytes the crates cannot express (none so far; see VERDICT.md).
//!
//! A selected session keeps its own view (UIDs in sequence order, with the
//! MODSEQ and flags it last reported). After every command, and whenever
//! the account changes while it IDLEs, it compares that view with the
//! store and reports EXPUNGE, EXISTS, RECENT and FETCH FLAGS. Shared flags
//! need nothing more: a flag set through another mailbox raises the MODSEQ
//! of this mailbox's membership, so the comparison finds it.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Instant;

use imap_codec::decode::Decoder;
use imap_codec::encode::Encoder;
use imap_codec::fragmentizer::{
    DecodeMessageError, FragmentInfo, Fragmentizer, LiteralAnnouncement,
};
use imap_codec::{
    AuthenticateDataCodec, CommandCodec, GreetingCodec, IdleDoneCodec, ResponseCodec,
};
use imap_types::IntoStatic;
use imap_types::auth::{AuthMechanism, AuthenticateData};
use imap_types::command::{Command, CommandBody, FetchModifier, SelectParameter, StoreModifier};
use imap_types::core::{Atom, Charset, IString, LiteralMode, QuotedChar, Tag, Vec1};
use imap_types::datetime::DateTime;
use imap_types::extensions::binary::LiteralOrLiteral8;
use imap_types::extensions::enable::CapabilityEnable;
use imap_types::extensions::namespace::Namespace;
use imap_types::extensions::uidplus::{UidElement, UidSet};
use imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName, Section,
};
use imap_types::flag::{Flag, FlagFetch, FlagNameAttribute, FlagPerm, StoreResponse, StoreType};
use imap_types::mailbox::{ListMailbox, Mailbox};
use imap_types::response::{
    Capability, Code, CommandContinuationRequest, Data, Greeting, Response, Status,
};
use imap_types::search::SearchKey;
use imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_types::status::{StatusDataItem, StatusDataItemName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::log::{Record, compact, redact_line};
use crate::mime;
use crate::server::{Account, Shared};
use crate::store::{self, Fate, MailboxInfo, Member, Role, StoreOp};

/// Largest command (an APPEND literal included) the session accepts.
const MAX_MESSAGE: u32 = 64 * 1024 * 1024;

/// A client that opens TLS and never finishes the handshake holds a
/// socket; on the client-week host that is anyone on the network.
pub const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// RFC 2177 asks clients to re-issue IDLE at least every 29 minutes.
const IDLE_LIMIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const DELIMITER: char = '/';

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Stream {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(stream) => stream.read(buffer).await,
            Stream::Tls(stream) => stream.read(buffer).await,
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(stream) => write_flush(stream, bytes).await,
            Stream::Tls(stream) => write_flush(stream.as_mut(), bytes).await,
        }
    }
}

async fn write_flush<S: AsyncWrite + AsyncRead + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> std::io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

struct Entry {
    uid: u32,
    message_id: i64,
    modseq: u64,
    flags: Vec<String>,
}

struct Selected {
    mailbox_id: i64,
    name: String,
    read_only: bool,
    entries: Vec<Entry>,
    recent: BTreeSet<u32>,
    highest_uid: u32,
    /// Keywords announced in the last untagged FLAGS.
    keywords: Vec<String>,
}

enum Flow {
    Continue,
    Close,
}

/// How the session reports to the log, filled while a command runs.
struct Outcome {
    record: Record,
    result: &'static str,
}

pub struct Session {
    shared: Arc<Shared>,
    stream: Option<Stream>,
    fragmentizer: Fragmentizer,
    out: Vec<u8>,
    tls_active: bool,
    connection: u64,
    peer: String,
    client: Option<String>,
    user: Option<String>,
    account: Option<Arc<Account>>,
    selected: Option<Selected>,
    condstore: bool,
}

fn atom(value: &'static str) -> Atom<'static> {
    Atom::try_from(value).expect("static atoms are valid")
}

fn mailbox_name(mailbox: &Mailbox<'_>) -> String {
    match mailbox {
        Mailbox::Inbox => "INBOX".to_owned(),
        Mailbox::Other(other) => String::from_utf8_lossy(other.as_ref()).into_owned(),
    }
}

fn wire_mailbox(name: &str) -> Mailbox<'static> {
    Mailbox::try_from(name.to_owned()).unwrap_or(Mailbox::Inbox)
}

fn flag_strings(flags: &[Flag<'_>]) -> Vec<String> {
    flags
        .iter()
        .map(|flag| store::canonical_flag(&flag.to_string()))
        .collect()
}

fn to_flag(value: &str) -> Option<Flag<'static>> {
    Flag::try_from(value).ok().map(IntoStatic::into_static)
}

fn nz32(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value.max(1)).expect("max(1) is not zero")
}

fn uid_set(uids: &[u32]) -> Option<UidSet> {
    let elements: Vec<UidElement> = uids
        .iter()
        .map(|&uid| UidElement::Single(nz32(uid)))
        .collect();
    Vec1::try_from(elements).ok().map(UidSet)
}

/// `value` against a sequence set, `*` standing for `largest`.
fn set_contains(set: &SequenceSet, value: u32, largest: u32) -> bool {
    let expand = |item: &SeqOrUid| match item {
        SeqOrUid::Value(value) => value.get(),
        SeqOrUid::Asterisk => largest,
    };
    set.0.as_ref().iter().any(|sequence| match sequence {
        Sequence::Single(single) => expand(single) == value,
        Sequence::Range(a, b) => {
            let (a, b) = (expand(a), expand(b));
            a.min(b) <= value && value <= a.max(b)
        }
    })
}

/// The highest explicit sequence number of a set (for range checks).
fn highest_explicit(set: &SequenceSet) -> u32 {
    let value = |item: &SeqOrUid| match item {
        SeqOrUid::Value(value) => value.get(),
        SeqOrUid::Asterisk => 0,
    };
    set.0
        .as_ref()
        .iter()
        .map(|sequence| match sequence {
            Sequence::Single(single) => value(single),
            Sequence::Range(a, b) => value(a).max(value(b)),
        })
        .max()
        .unwrap_or(0)
}

/// RFC 3501 LIST matching: `*` matches anything, `%` anything but the
/// delimiter. Iterative, no backtracking blow-up.
fn wildcard_match(pattern: &[char], name: &[char]) -> bool {
    let mut states = vec![false; pattern.len() + 1];
    states[0] = true;
    for index in 0..pattern.len() {
        if states[index] && (pattern[index] == '*' || pattern[index] == '%') {
            states[index + 1] = true;
        }
    }
    for &c in name {
        let mut next = vec![false; pattern.len() + 1];
        for index in 0..pattern.len() {
            if !states[index] {
                continue;
            }
            match pattern[index] {
                '*' => {
                    next[index] = true;
                }
                '%' => {
                    if c != DELIMITER {
                        next[index] = true;
                    }
                }
                p if p == c => next[index + 1] = true,
                _ => {}
            }
        }
        for index in 0..pattern.len() {
            if next[index] && (pattern[index] == '*' || pattern[index] == '%') {
                next[index + 1] = true;
            }
        }
        states = next;
    }
    states[pattern.len()]
}

fn name_matches(pattern: &str, name: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    if name == "INBOX" {
        let upper: Vec<char> = pattern.to_ascii_uppercase().chars().collect();
        return wildcard_match(&upper, &name.chars().collect::<Vec<_>>());
    }
    wildcard_match(&pattern_chars, &name.chars().collect::<Vec<_>>())
}

impl Session {
    pub fn new(
        shared: Arc<Shared>,
        stream: Stream,
        tls_active: bool,
        connection: u64,
        peer: String,
    ) -> Session {
        Session {
            shared,
            stream: Some(stream),
            fragmentizer: Fragmentizer::new(MAX_MESSAGE),
            out: Vec::new(),
            tls_active,
            connection,
            peer,
            client: None,
            user: None,
            account: None,
            selected: None,
            condstore: false,
        }
    }

    // --- output ----------------------------------------------------------

    fn push(&mut self, response: &Response<'_>) {
        let encoded = ResponseCodec::default().encode(response).dump();
        self.out.extend_from_slice(&encoded);
    }

    /// Every keyword in a FETCH must have been announced by FLAGS first
    /// (RFC 3501 7.2.6): a keyword set through another session, or through
    /// another Mailbox holding the message, is announced on its way out.
    fn data(&mut self, data: Data<'_>) {
        if let Data::Fetch { items, .. } = &data {
            let unannounced: Vec<String> = items
                .as_ref()
                .iter()
                .filter_map(|item| match item {
                    MessageDataItem::Flags(flags) => Some(flags),
                    _ => None,
                })
                .flatten()
                .filter_map(|flag| match flag {
                    FlagFetch::Flag(flag) => Some(flag.to_string()),
                    FlagFetch::Recent => None,
                })
                .filter(|flag| !flag.starts_with('\\'))
                .filter(|keyword| {
                    self.selected
                        .as_ref()
                        .is_some_and(|selected| !selected.keywords.contains(keyword))
                })
                .collect();
            if !unannounced.is_empty() {
                if let Some(selected) = self.selected.as_mut() {
                    for keyword in unannounced {
                        if !selected.keywords.contains(&keyword) {
                            selected.keywords.push(keyword);
                        }
                    }
                }
                self.announce_flags();
            }
        }
        self.push(&Response::Data(data));
    }

    /// Untagged FLAGS and PERMANENTFLAGS for the selected mailbox.
    fn announce_flags(&mut self) {
        let Some(selected) = &self.selected else {
            return;
        };
        let mut flags: Vec<Flag<'static>> = vec![
            Flag::Answered,
            Flag::Flagged,
            Flag::Deleted,
            Flag::Seen,
            Flag::Draft,
        ];
        flags.extend(
            selected
                .keywords
                .iter()
                .filter_map(|keyword| to_flag(keyword)),
        );
        let permanent: Vec<FlagPerm<'static>> = if selected.read_only {
            Vec::new()
        } else {
            flags
                .iter()
                .cloned()
                .map(FlagPerm::Flag)
                .chain([FlagPerm::Asterisk])
                .collect()
        };
        self.push(&Response::Data(Data::Flags(flags)));
        self.untagged_ok(Some(Code::PermanentFlags(permanent)), "flags");
    }

    fn untagged_ok(&mut self, code: Option<Code<'_>>, message: &str) {
        let status = Status::ok(None, code, message).expect("response text is valid");
        self.push(&Response::Status(status));
    }

    fn tagged(&mut self, kind: &'static str, tag: &Tag<'_>, code: Option<Code<'_>>, message: &str) {
        let tag = Some(tag.clone());
        let status = match kind {
            "OK" => Status::ok(tag, code, message),
            "NO" => Status::no(tag, code, message),
            _ => Status::bad(tag, code, message),
        }
        .expect("response text is valid");
        self.push(&Response::Status(status));
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let bytes = std::mem::take(&mut self.out);
        match self.stream.as_mut() {
            Some(stream) => stream.write_all(&bytes).await,
            None => Ok(()),
        }
    }

    fn capabilities(&self) -> Vec1<Capability<'static>> {
        let mut capabilities = vec![Capability::Imap4Rev1];
        if !self.tls_active {
            capabilities.push(Capability::StartTls);
            capabilities.push(Capability::LoginDisabled);
        } else if self.user.is_none() {
            capabilities.push(Capability::Auth(AuthMechanism::Plain));
        }
        capabilities.extend([
            Capability::SaslIr,
            Capability::LiteralPlus,
            Capability::Id,
            Capability::Enable,
            Capability::Idle,
            Capability::Namespace,
            Capability::Unselect,
            Capability::UidPlus,
            Capability::Move,
            Capability::CondStore,
            // imap-types has no variant for RFC 6154.
            Capability::from(atom("SPECIAL-USE")),
        ]);
        Vec1::try_from(capabilities).expect("IMAP4rev1 is always present")
    }

    // --- input -----------------------------------------------------------

    /// Reads until the fragmentizer holds a complete message, answering
    /// synchronizing literals. `Ok(false)` at end of stream.
    async fn next_message(&mut self, continuation: bool) -> std::io::Result<bool> {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            match self.fragmentizer.progress() {
                Some(FragmentInfo::Line {
                    announcement: Some(LiteralAnnouncement { mode, length }),
                    ..
                }) => {
                    if length > MAX_MESSAGE {
                        if mode == LiteralMode::Sync {
                            let tag = self.fragmentizer.decode_tag().map(IntoStatic::into_static);
                            match tag {
                                Some(tag) => {
                                    self.tagged("NO", &tag, Some(Code::TooBig), "literal too large")
                                }
                                None => self.out.extend_from_slice(b"* BAD literal too large\r\n"),
                            }
                            self.fragmentizer.skip_message();
                            self.flush().await?;
                        } else {
                            self.fragmentizer.poison_message();
                        }
                        continue;
                    }
                    // A credential literal in clear is refused before the
                    // client is invited to send it.
                    if mode == LiteralMode::Sync
                        && !self.tls_active
                        && carries_credentials(self.fragmentizer.message_bytes())
                    {
                        if let Some(tag) =
                            self.fragmentizer.decode_tag().map(IntoStatic::into_static)
                        {
                            self.refuse_plaintext(&tag);
                        }
                        let mut record = self.record("command");
                        record
                            .str("cmd", "LOGIN")
                            .str("result", "NO")
                            .str("detail", "credential literal before STARTTLS");
                        self.shared.log.write(record);
                        self.fragmentizer.skip_message();
                        self.flush().await?;
                        continue;
                    }
                    if mode == LiteralMode::Sync && continuation {
                        let request =
                            CommandContinuationRequest::basic(None, "ready").expect("valid text");
                        self.push(&Response::CommandContinuationRequest(request));
                        self.flush().await?;
                    }
                }
                Some(_) => {
                    if self.fragmentizer.is_message_complete() {
                        return Ok(true);
                    }
                }
                None => {
                    let read = match self.stream.as_mut() {
                        Some(stream) => stream.read(&mut buffer).await?,
                        None => 0,
                    };
                    if read == 0 {
                        return Ok(false);
                    }
                    self.fragmentizer.enqueue_bytes(&buffer[..read]);
                }
            }
        }
    }

    pub async fn run(mut self) {
        let greeting = Greeting::ok(Some(Code::Capability(self.capabilities())), "s5-imap ready")
            .expect("valid greeting");
        let bytes = GreetingCodec::default().encode(&greeting).dump();
        self.out.extend_from_slice(&bytes);
        let mut record = self.record("connect");
        record.bool("tls", self.tls_active);
        self.shared.log.write(record);
        if self.flush().await.is_err() {
            return;
        }
        loop {
            match self.next_message(true).await {
                Ok(true) => {}
                Ok(false) | Err(_) => break,
            }
            let started = Instant::now();
            let decoded = match self.fragmentizer.decode_message(&CommandCodec::default()) {
                Ok(command) => Ok(command.into_static()),
                Err(error) => Err(match error {
                    DecodeMessageError::MessageTooLong { .. } => "message too long",
                    DecodeMessageError::MessagePoisoned { .. } => "literal too large",
                    _ => "unparsed command",
                }),
            };
            let flow = match decoded {
                Ok(Command { tag, body }) => self.command(tag, body, started).await,
                Err(reason) => {
                    let raw = redact_line(self.fragmentizer.message_bytes());
                    let tag = self.fragmentizer.decode_tag().map(IntoStatic::into_static);
                    match &tag {
                        Some(tag) => self.tagged("BAD", tag, None, reason),
                        None => self.out.extend_from_slice(b"* BAD unparsed line\r\n"),
                    }
                    let mut record = self.record("command");
                    record
                        .str("cmd", "UNPARSED")
                        .str("raw", &raw)
                        .str("result", "BAD")
                        .str("detail", reason);
                    self.shared.log.write(record);
                    Ok(Flow::Continue)
                }
            };
            if self.flush().await.is_err() {
                break;
            }
            match flow {
                Ok(Flow::Continue) => {}
                Ok(Flow::Close) | Err(_) => break,
            }
        }
        let record = self.record("disconnect");
        self.shared.log.write(record);
    }

    fn record(&self, kind: &str) -> Record {
        let mut record = Record::new(kind);
        record
            .num("conn", self.connection as i64)
            .str("peer", &self.peer)
            .opt_str("client", self.client.as_deref())
            .opt_str("user", self.user.as_deref());
        if let Some(selected) = &self.selected {
            record.str("mailbox", &selected.name);
        }
        record
    }

    async fn command(
        &mut self,
        tag: Tag<'static>,
        body: CommandBody<'static>,
        started: Instant,
    ) -> std::io::Result<Flow> {
        let name = body.name();
        let uid = matches!(
            &body,
            CommandBody::Fetch { uid: true, .. }
                | CommandBody::Store { uid: true, .. }
                | CommandBody::Search { uid: true, .. }
                | CommandBody::Copy { uid: true, .. }
                | CommandBody::Move { uid: true, .. }
                | CommandBody::ExpungeUid { .. }
        );
        let mut outcome = Outcome {
            record: self.record("command"),
            result: "OK",
        };
        let label = if uid {
            format!("UID {name}")
        } else {
            name.to_owned()
        };
        outcome.record.str("cmd", &label);
        let flow = self.dispatch(&tag, name, body, &mut outcome).await;
        outcome.record.str("result", outcome.result);
        outcome
            .record
            .num("us", started.elapsed().as_micros() as i64);
        self.shared.log.write(outcome.record);
        flow
    }

    fn require_auth(&mut self, tag: &Tag<'_>, outcome: &mut Outcome) -> Option<Arc<Account>> {
        if self.account.is_none() {
            self.tagged("BAD", tag, None, "not authenticated");
            outcome.result = "BAD";
        }
        self.account.clone()
    }

    fn require_selected(&mut self, tag: &Tag<'_>, outcome: &mut Outcome) -> Option<Arc<Account>> {
        if self.selected.is_none() || self.account.is_none() {
            self.tagged("BAD", tag, None, "no mailbox selected");
            outcome.result = "BAD";
            return None;
        }
        self.account.clone()
    }

    async fn dispatch(
        &mut self,
        tag: &Tag<'static>,
        name: &'static str,
        body: CommandBody<'static>,
        outcome: &mut Outcome,
    ) -> std::io::Result<Flow> {
        match body {
            CommandBody::Capability => {
                self.data(Data::Capability(self.capabilities()));
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Noop | CommandBody::Check => {
                if self.account.is_some() {
                    self.sync(true);
                }
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Logout => {
                let status = Status::bye(None, "logging out").expect("valid text");
                self.push(&Response::Status(status));
                self.tagged("OK", tag, None, "done");
                return Ok(Flow::Close);
            }
            CommandBody::StartTLS => {
                if self.tls_active {
                    self.tagged("BAD", tag, None, "TLS already active");
                    outcome.result = "BAD";
                    return Ok(Flow::Continue);
                }
                self.tagged("OK", tag, None, "begin TLS");
                self.flush().await?;
                let Some(Stream::Plain(tcp)) = self.stream.take() else {
                    return Ok(Flow::Close);
                };
                let acceptor = TlsAcceptor::from(Arc::clone(&self.shared.tls));
                let handshake =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
                match handshake
                    .unwrap_or_else(|_| Err(std::io::Error::other("TLS handshake timed out")))
                {
                    Ok(tls) => {
                        self.stream = Some(Stream::Tls(Box::new(tls)));
                        self.tls_active = true;
                        // Bytes pipelined after STARTTLS were sent in clear: drop them.
                        self.fragmentizer = Fragmentizer::new(MAX_MESSAGE);
                    }
                    Err(error) => {
                        outcome.result = "NO";
                        outcome.record.str("detail", &error.to_string());
                        return Ok(Flow::Close);
                    }
                }
            }
            CommandBody::Login { username, password } => {
                let user = String::from_utf8_lossy(username.as_ref()).into_owned();
                let password = String::from_utf8_lossy(password.declassify().as_ref()).into_owned();
                self.login(tag, &user, &password, outcome);
            }
            CommandBody::Authenticate {
                mechanism,
                initial_response,
            } => {
                if !self.tls_active {
                    self.refuse_plaintext(tag);
                    outcome.result = "NO";
                    return Ok(Flow::Continue);
                }
                if mechanism != AuthMechanism::Plain {
                    self.tagged("NO", tag, None, "only PLAIN");
                    outcome.result = "NO";
                    return Ok(Flow::Continue);
                }
                let response = match initial_response {
                    Some(response) => Some(response.declassify().to_vec()),
                    None => {
                        let request =
                            CommandContinuationRequest::basic(None, " ").expect("valid text");
                        self.push(&Response::CommandContinuationRequest(request));
                        self.flush().await?;
                        if !self.next_message(false).await? {
                            return Ok(Flow::Close);
                        }
                        match self
                            .fragmentizer
                            .decode_message(&AuthenticateDataCodec::default())
                        {
                            Ok(AuthenticateData::Continue(data)) => {
                                Some(data.declassify().to_vec())
                            }
                            _ => None,
                        }
                    }
                };
                let Some(response) = response else {
                    self.tagged("BAD", tag, None, "authentication cancelled");
                    outcome.result = "BAD";
                    return Ok(Flow::Continue);
                };
                let mut parts = response.split(|&byte| byte == 0);
                let (_authzid, authcid, password) = (parts.next(), parts.next(), parts.next());
                match (authcid, password) {
                    (Some(user), Some(password)) => {
                        let user = String::from_utf8_lossy(user).into_owned();
                        let password = String::from_utf8_lossy(password).into_owned();
                        self.login(tag, &user, &password, outcome);
                    }
                    _ => {
                        self.tagged("BAD", tag, None, "malformed PLAIN response");
                        outcome.result = "BAD";
                    }
                }
            }
            CommandBody::Id { parameters } => {
                let mut fields = Vec::new();
                let mut name = None;
                let mut version = None;
                for (key, value) in parameters.unwrap_or_default() {
                    let key = String::from_utf8_lossy(key.as_ref()).into_owned();
                    let value = value
                        .into_option()
                        .map(|value| String::from_utf8_lossy(&value).into_owned())
                        .unwrap_or_default();
                    if key.eq_ignore_ascii_case("name") {
                        name = Some(value.clone());
                    } else if key.eq_ignore_ascii_case("version") {
                        version = Some(value.clone());
                    }
                    fields.push(format!("{key}={value}"));
                }
                if let Some(name) = name {
                    self.client = Some(match version {
                        Some(version) => format!("{name}/{version}"),
                        None => name,
                    });
                }
                outcome
                    .record
                    .strs("params", &fields)
                    .opt_str("id", self.client.as_deref());
                self.data(Data::Id {
                    parameters: Some(vec![
                        (
                            IString::try_from("name").expect("valid"),
                            mime::nstring(Some(b"s5-imap")),
                        ),
                        (
                            IString::try_from("version").expect("valid"),
                            mime::nstring(Some(b"0")),
                        ),
                    ]),
                });
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Enable { capabilities } => {
                let Some(_) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let mut enabled = Vec::new();
                for capability in capabilities.into_inner() {
                    if capability == CapabilityEnable::CondStore {
                        self.condstore = true;
                        enabled.push(capability);
                    }
                }
                outcome.record.bool("condstore", self.condstore);
                self.data(Data::Enabled {
                    capabilities: enabled,
                });
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Namespace => {
                let Some(_) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let personal = vec![Namespace::new(
                    IString::try_from("").expect("valid"),
                    Some(QuotedChar::try_from(DELIMITER).expect("valid")),
                )];
                self.data(Data::Namespace {
                    personal,
                    other: Vec::new(),
                    shared: Vec::new(),
                });
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Select {
                mailbox,
                parameters,
            }
            | CommandBody::Examine {
                mailbox,
                parameters,
            } => {
                let read_only = name == "EXAMINE";
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                if parameters.contains(&SelectParameter::CondStore) {
                    self.condstore = true;
                }
                self.select(tag, &account, &mailbox_name(&mailbox), read_only, outcome);
            }
            CommandBody::Unselect | CommandBody::Close => {
                let close = name == "CLOSE";
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                if close
                    && let Some(selected) = &self.selected
                    && !selected.read_only
                {
                    let mailbox_id = selected.mailbox_id;
                    let expunged = account.lock().expunge(mailbox_id, None);
                    if let Ok(expunged) = expunged {
                        log_expunged(&mut outcome.record, &expunged);
                        if !expunged.is_empty() {
                            account.changed();
                        }
                    }
                }
                self.selected = None;
                self.tagged("OK", tag, None, "done");
                return Ok(Flow::Continue);
            }
            CommandBody::Create { mailbox } => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let name = mailbox_name(&mailbox);
                let name = name.trim_end_matches(DELIMITER).to_owned();
                outcome.record.str("target", &name);
                let result = account.lock().create_mailbox(&name);
                match result {
                    Ok(()) => self.tagged("OK", tag, None, "created"),
                    Err(error) => {
                        let code = matches!(error, store::StoreError::AlreadyExists).then(|| {
                            Code::Other(imap_types::response::CodeOther::unvalidated(
                                b"ALREADYEXISTS".as_slice(),
                            ))
                        });
                        self.tagged("NO", tag, code, &error.to_string());
                        outcome.result = "NO";
                    }
                }
            }
            CommandBody::Delete { mailbox } => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let name = mailbox_name(&mailbox);
                outcome.record.str("target", &name);
                let result = account.lock().delete_mailbox(&name);
                match result {
                    Ok(expunged) => {
                        log_expunged(&mut outcome.record, &expunged);
                        account.changed();
                        self.tagged("OK", tag, None, "deleted");
                    }
                    Err(error) => {
                        self.tagged("NO", tag, None, &error.to_string());
                        outcome.result = "NO";
                    }
                }
            }
            CommandBody::Rename { from, to } => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let (from, to) = (mailbox_name(&from), mailbox_name(&to));
                outcome.record.str("from", &from).str("to", &to);
                let result = account.lock().rename_mailbox(&from, &to);
                match result {
                    Ok(()) => {
                        account.changed();
                        self.tagged("OK", tag, None, "renamed");
                    }
                    Err(error) => {
                        self.tagged("NO", tag, None, &error.to_string());
                        outcome.result = "NO";
                    }
                }
            }
            CommandBody::Subscribe { mailbox } | CommandBody::Unsubscribe { mailbox } => {
                let subscribe = name == "SUBSCRIBE";
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let name = mailbox_name(&mailbox);
                outcome.record.str("target", &name);
                let result = account.lock().subscribe(&name, subscribe);
                match result {
                    Ok(()) => self.tagged("OK", tag, None, "done"),
                    Err(error) => {
                        self.tagged("NO", tag, None, &error.to_string());
                        outcome.result = "NO";
                    }
                }
            }
            CommandBody::List {
                reference,
                mailbox_wildcard,
            }
            | CommandBody::Lsub {
                reference,
                mailbox_wildcard,
            } => {
                let lsub = name == "LSUB";
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let reference = match &reference {
                    Mailbox::Inbox => "INBOX".to_owned(),
                    other => mailbox_name(other),
                };
                let pattern = match &mailbox_wildcard {
                    ListMailbox::Token(token) => {
                        String::from_utf8_lossy(token.as_ref()).into_owned()
                    }
                    ListMailbox::String(string) => {
                        String::from_utf8_lossy(string.as_ref()).into_owned()
                    }
                };
                outcome
                    .record
                    .str("ref", &reference)
                    .str("pattern", &pattern);
                self.list(&account, &reference, &pattern, lsub);
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Status {
                mailbox,
                item_names,
            } => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let name = mailbox_name(&mailbox);
                outcome.record.str("target", &name);
                if !self.status(&account, &mailbox, &name, &item_names) {
                    self.tagged("NO", tag, Some(Code::TryCreate), "no such mailbox");
                    outcome.result = "NO";
                    return Ok(Flow::Continue);
                }
                self.tagged("OK", tag, None, "done");
            }
            CommandBody::Append {
                mailbox,
                flags,
                date,
                message,
            } => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                let name = mailbox_name(&mailbox);
                let bytes: Vec<u8> = match &message {
                    LiteralOrLiteral8::Literal(literal) => literal.data().to_vec(),
                    LiteralOrLiteral8::Literal8(literal) => literal.data.to_vec(),
                };
                let flags = flag_strings(&flags);
                let internal = date
                    .as_ref()
                    .and_then(|date| mime::parse_chrono_datetime(&date.as_ref().to_string()))
                    .unwrap_or_else(store::now_ms);
                let root = mime::parse(&bytes);
                let header = mime::fields(&bytes, root.header.clone());
                let message_id = mime::field(&header, "Message-ID")
                    .map(|v| String::from_utf8_lossy(v).into_owned());
                outcome
                    .record
                    .str("target", &name)
                    .strs("flags", &flags)
                    .num("size", bytes.len() as i64)
                    .opt_str("message_id", message_id.as_deref());
                let found = account.lock().mailbox(&name);
                let Ok(Some(target)) = found else {
                    self.tagged("NO", tag, Some(Code::TryCreate), "no such mailbox");
                    outcome.result = "NO";
                    return Ok(Flow::Continue);
                };
                outcome
                    .record
                    .opt_str("role", target.role.map(Role::as_str));
                let appended = account.lock().append(target.id, &bytes, &flags, internal);
                match appended {
                    Ok((uid, _)) => {
                        account.changed();
                        outcome.record.num("uid", i64::from(uid));
                        self.sync(true);
                        self.tagged(
                            "OK",
                            tag,
                            Some(Code::AppendUid {
                                uid_validity: nz32(target.uidvalidity),
                                uid: nz32(uid),
                            }),
                            "appended",
                        );
                    }
                    Err(error) => {
                        self.tagged("NO", tag, None, &error.to_string());
                        outcome.result = "NO";
                    }
                }
                return Ok(Flow::Continue);
            }
            CommandBody::Idle => {
                let Some(account) = self.require_auth(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                return self.idle(tag, &account, outcome).await;
            }
            CommandBody::Expunge | CommandBody::ExpungeUid { .. } => {
                let only = match &body {
                    CommandBody::ExpungeUid { sequence_set } => Some(sequence_set.clone()),
                    _ => None,
                };
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                self.expunge(tag, &account, only.as_ref(), outcome);
            }
            CommandBody::Fetch {
                sequence_set,
                macro_or_item_names,
                uid,
                modifiers,
            } => {
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                self.fetch(
                    tag,
                    &account,
                    &sequence_set,
                    macro_or_item_names,
                    uid,
                    &modifiers,
                    outcome,
                );
                self.sync(uid);
            }
            CommandBody::Store {
                sequence_set,
                kind,
                response,
                flags,
                uid,
                modifiers,
            } => {
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                self.store(
                    tag,
                    &account,
                    &sequence_set,
                    kind,
                    response,
                    &flags,
                    uid,
                    &modifiers,
                    outcome,
                );
            }
            CommandBody::Copy {
                sequence_set,
                mailbox,
                uid,
            }
            | CommandBody::Move {
                sequence_set,
                mailbox,
                uid,
            } => {
                let is_move = name == "MOVE";
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                self.copy_or_move(
                    tag,
                    &account,
                    &sequence_set,
                    &mailbox_name(&mailbox),
                    uid,
                    is_move,
                    outcome,
                );
            }
            CommandBody::Search {
                charset,
                criteria,
                uid,
            } => {
                let Some(account) = self.require_selected(tag, outcome) else {
                    return Ok(Flow::Continue);
                };
                if let Some(charset) = &charset {
                    let name: &str = charset.as_ref();
                    if !["US-ASCII", "UTF-8"]
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(name))
                    {
                        let allowed = vec![
                            Charset::try_from("US-ASCII").expect("valid"),
                            Charset::try_from("UTF-8").expect("valid"),
                        ];
                        self.tagged(
                            "NO",
                            tag,
                            Some(Code::BadCharset { allowed }),
                            "unsupported charset",
                        );
                        outcome.result = "NO";
                        return Ok(Flow::Continue);
                    }
                }
                let key = SearchKey::And(criteria);
                self.search(&account, &key, uid, outcome);
                self.sync(uid);
                self.tagged("OK", tag, None, "done");
                return Ok(Flow::Continue);
            }
            other => {
                outcome
                    .record
                    .str("detail", &format!("{} not implemented", other.name()));
                self.tagged("BAD", tag, None, "command not supported");
                outcome.result = "BAD";
            }
        }
        Ok(Flow::Continue)
    }

    /// LOGINDISABLED is advertised before TLS; a client that tries anyway
    /// gets PRIVACYREQUIRED (RFC 9051).
    fn refuse_plaintext(&mut self, tag: &Tag<'_>) {
        self.tagged(
            "NO",
            tag,
            Some(Code::Other(imap_types::response::CodeOther::unvalidated(
                b"PRIVACYREQUIRED".as_slice(),
            ))),
            "STARTTLS first",
        );
    }

    fn login(&mut self, tag: &Tag<'_>, user: &str, password: &str, outcome: &mut Outcome) {
        outcome.record.str("login", user);
        if !self.tls_active {
            self.refuse_plaintext(tag);
            outcome.result = "NO";
            return;
        }
        if self.account.is_some() {
            self.tagged("BAD", tag, None, "already authenticated");
            outcome.result = "BAD";
            return;
        }
        match self.shared.accounts.authenticate(user, password) {
            Some(account) => {
                self.user = Some(user.to_owned());
                self.account = Some(account);
                let capabilities = self.capabilities();
                self.tagged("OK", tag, Some(Code::Capability(capabilities)), "logged in");
            }
            None => {
                self.tagged(
                    "NO",
                    tag,
                    Some(Code::Other(imap_types::response::CodeOther::unvalidated(
                        b"AUTHENTICATIONFAILED".as_slice(),
                    ))),
                    "invalid credentials",
                );
                outcome.result = "NO";
            }
        }
    }

    // --- selected state --------------------------------------------------

    fn select(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        name: &str,
        read_only: bool,
        outcome: &mut Outcome,
    ) {
        self.selected = None;
        outcome
            .record
            .str("target", name)
            .bool("condstore", self.condstore);
        let mut store = account.lock();
        let Ok(Some(mailbox)) = store.mailbox(name) else {
            drop(store);
            self.tagged("NO", tag, None, "no such mailbox");
            outcome.result = "NO";
            return;
        };
        let members = store.members(mailbox.id).unwrap_or_default();
        let recent: BTreeSet<u32> = if read_only {
            BTreeSet::new()
        } else {
            store.claim_recent(mailbox.id, 0).unwrap_or_default()
        };
        let recent_count = if read_only {
            store.recent_count(mailbox.id).unwrap_or(0)
        } else {
            recent.len() as u32
        };
        drop(store);
        outcome
            .record
            .opt_str("role", mailbox.role.map(Role::as_str))
            .num("exists", members.len() as i64);
        let mut keywords: Vec<String> = Vec::new();
        for member in &members {
            for flag in &member.flags {
                if !flag.starts_with('\\') && !keywords.contains(flag) {
                    keywords.push(flag.clone());
                }
            }
        }
        let highest_uid = members.last().map_or(0, |member| member.uid);
        let exists = members.len() as u32;
        let first_unseen = members
            .iter()
            .position(|member| !member.flags.iter().any(|f| f == store::SEEN));
        self.selected = Some(Selected {
            mailbox_id: mailbox.id,
            name: mailbox.name.clone(),
            read_only,
            entries: members.into_iter().map(entry).collect(),
            recent,
            highest_uid,
            keywords,
        });
        self.announce_flags();
        self.data(Data::Exists(exists));
        self.data(Data::Recent(recent_count));
        if let Some(position) = first_unseen {
            self.untagged_ok(
                Some(Code::Unseen(nz32(position as u32 + 1))),
                "first unseen",
            );
        }
        self.untagged_ok(
            Some(Code::UidValidity(nz32(mailbox.uidvalidity))),
            "UIDs valid",
        );
        self.untagged_ok(
            Some(Code::UidNext(nz32(mailbox.uidnext))),
            "predicted next UID",
        );
        self.untagged_ok(
            Some(Code::HighestModSeq(
                NonZeroU64::new(mailbox.highestmodseq.max(1)).expect("max(1)"),
            )),
            "highest",
        );
        let code = if read_only {
            Code::ReadOnly
        } else {
            Code::ReadWrite
        };
        self.tagged("OK", tag, Some(code), "selected");
    }

    /// Reports what changed in the selected mailbox since the session's
    /// view. EXPUNGE is held back when `allow_expunge` is false (during
    /// FETCH, STORE and SEARCH, RFC 3501 7.4.1).
    fn sync(&mut self, allow_expunge: bool) {
        let (Some(account), Some(selected)) = (self.account.clone(), self.selected.as_mut()) else {
            return;
        };
        let mut store = account.lock();
        let members: Vec<Member> = store.members(selected.mailbox_id).unwrap_or_default();
        let current: HashMap<u32, &Member> =
            members.iter().map(|member| (member.uid, member)).collect();
        let mut responses: Vec<Data<'static>> = Vec::new();
        if allow_expunge {
            for index in (0..selected.entries.len()).rev() {
                if !current.contains_key(&selected.entries[index].uid) {
                    let removed = selected.entries.remove(index);
                    selected.recent.remove(&removed.uid);
                    responses.push(Data::Expunge(nz32(index as u32 + 1)));
                }
            }
        }
        let new: Vec<&Member> = members
            .iter()
            .filter(|member| member.uid > selected.highest_uid)
            .collect();
        if !new.is_empty() {
            if !selected.read_only {
                let claimed = store
                    .claim_recent(selected.mailbox_id, selected.highest_uid)
                    .unwrap_or_default();
                selected.recent.extend(claimed);
            }
            selected.highest_uid = new.last().map_or(selected.highest_uid, |member| member.uid);
            for member in &new {
                selected.entries.push(entry((*member).clone()));
            }
            responses.push(Data::Exists(selected.entries.len() as u32));
            responses.push(Data::Recent(selected.recent.len() as u32));
        }
        drop(store);
        let condstore = self.condstore;
        let mut changed: Vec<Data<'static>> = Vec::new();
        for (index, item) in selected.entries.iter_mut().enumerate() {
            let Some(member) = current.get(&item.uid) else {
                continue;
            };
            if member.modseq != item.modseq || member.flags != item.flags {
                item.modseq = member.modseq;
                item.flags = member.flags.clone();
                let mut items = vec![
                    MessageDataItem::Uid(nz32(item.uid)),
                    MessageDataItem::Flags(fetch_flags(
                        &item.flags,
                        selected.recent.contains(&item.uid),
                    )),
                ];
                if condstore {
                    items.push(MessageDataItem::ModSeq(
                        NonZeroU64::new(item.modseq.max(1)).expect("max(1)"),
                    ));
                }
                changed.push(Data::Fetch {
                    seq: nz32(index as u32 + 1),
                    items: Vec1::try_from(items).expect("not empty"),
                });
            }
        }
        for response in responses.into_iter().chain(changed) {
            self.data(response);
        }
    }

    /// Indexes into the session view for a set; `Err` for a sequence
    /// number past the end.
    fn resolve(&self, set: &SequenceSet, uid: bool) -> Result<Vec<usize>, ()> {
        let Some(selected) = &self.selected else {
            return Ok(Vec::new());
        };
        if uid {
            let largest = selected.entries.last().map_or(0, |entry| entry.uid);
            Ok(selected
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| set_contains(set, entry.uid, largest))
                .map(|(index, _)| index)
                .collect())
        } else {
            let count = selected.entries.len() as u32;
            if highest_explicit(set) > count {
                return Err(());
            }
            Ok((1..=count)
                .filter(|&seq| set_contains(set, seq, count))
                .map(|seq| seq as usize - 1)
                .collect())
        }
    }

    #[allow(clippy::too_many_arguments)] // one argument per FETCH element, as decoded
    fn fetch(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        set: &SequenceSet,
        names: MacroOrMessageDataItemNames<'static>,
        uid: bool,
        modifiers: &[FetchModifier],
        outcome: &mut Outcome,
    ) {
        let Ok(indexes) = self.resolve(set, uid) else {
            self.tagged("BAD", tag, None, "invalid message sequence number");
            outcome.result = "BAD";
            return;
        };
        let mut names: Vec<MessageDataItemName<'static>> = match names {
            MacroOrMessageDataItemNames::Macro(name) => name
                .expand()
                .into_iter()
                .map(IntoStatic::into_static)
                .collect(),
            MacroOrMessageDataItemNames::MessageDataItemNames(names) => names,
        };
        let mut changed_since = None;
        for modifier in modifiers {
            if let FetchModifier::ChangedSince(value) = modifier {
                changed_since = Some(value.get());
                self.condstore = true;
            }
        }
        if uid && !names.contains(&MessageDataItemName::Uid) {
            names.insert(0, MessageDataItemName::Uid);
        }
        if self.condstore
            && changed_since.is_some()
            && !names.contains(&MessageDataItemName::ModSeq)
        {
            names.push(MessageDataItemName::ModSeq);
        }
        if names.contains(&MessageDataItemName::ModSeq) {
            self.condstore = true;
        }
        let summary: Vec<String> = names.iter().map(item_name).collect();
        // What a resync loop looks like in the log: responses for every
        // message of the Mailbox ("whole"), with message content ("content")
        // or flags only. CHANGEDSINCE fetches count by what they returned.
        let content = names.iter().any(|name| {
            matches!(
                name,
                MessageDataItemName::Envelope
                    | MessageDataItemName::Body
                    | MessageDataItemName::BodyStructure
                    | MessageDataItemName::BodyExt { .. }
                    | MessageDataItemName::Rfc822
                    | MessageDataItemName::Rfc822Header
                    | MessageDataItemName::Rfc822Text
            )
        });
        let mailbox_size = self.selected.as_ref().map_or(0, |s| s.entries.len());
        outcome
            .record
            .strs("items", &summary)
            .num("count", indexes.len() as i64)
            .bool("content", content);
        if let Some(value) = changed_since {
            outcome.record.num("changedsince", value as i64);
        }
        let read_only = self
            .selected
            .as_ref()
            .is_some_and(|selected| selected.read_only);
        let mut missing = false;
        let mut responses = Vec::new();
        for index in indexes {
            let (seq, entry_uid, message_id, modseq, mut flags, recent) = {
                let selected = self.selected.as_ref().expect("checked");
                let item = &selected.entries[index];
                (
                    index as u32 + 1,
                    item.uid,
                    item.message_id,
                    item.modseq,
                    item.flags.clone(),
                    selected.recent.contains(&item.uid),
                )
            };
            if changed_since.is_some_and(|since| modseq <= since) {
                continue;
            }
            let needs_body = names.iter().any(|name| {
                matches!(
                    name,
                    MessageDataItemName::Envelope
                        | MessageDataItemName::Body
                        | MessageDataItemName::BodyStructure
                        | MessageDataItemName::BodyExt { .. }
                        | MessageDataItemName::Rfc822
                        | MessageDataItemName::Rfc822Header
                        | MessageDataItemName::Rfc822Text
                )
            });
            let sets_seen = names.iter().any(|name| {
                matches!(
                    name,
                    MessageDataItemName::BodyExt { peek: false, .. }
                        | MessageDataItemName::Rfc822
                        | MessageDataItemName::Rfc822Text
                )
            });
            let meta = account.lock().message_meta(message_id).ok().flatten();
            let Some((internal_date, size, _)) = meta else {
                missing = true;
                continue;
            };
            let body = if needs_body {
                account.lock().body(message_id).ok().flatten()
            } else {
                None
            };
            if needs_body && body.is_none() {
                missing = true;
                continue;
            }
            let mut flags_changed = false;
            if sets_seen && !read_only && !flags.iter().any(|flag| flag == store::SEEN) {
                let mailbox_id = self.selected.as_ref().expect("checked").mailbox_id;
                let mut store = account.lock();
                if store
                    .store(
                        mailbox_id,
                        &[entry_uid],
                        StoreOp::Add,
                        &[store::SEEN.to_owned()],
                        None,
                    )
                    .is_ok()
                    && let Ok(members) = store.members(mailbox_id)
                    && let Some(member) = members.into_iter().find(|member| member.uid == entry_uid)
                {
                    flags = member.flags.clone();
                    let selected = self.selected.as_mut().expect("checked");
                    selected.entries[index].flags = member.flags;
                    selected.entries[index].modseq = member.modseq;
                    flags_changed = true;
                }
                drop(store);
                account.changed();
            }
            let modseq_now = self.selected.as_ref().expect("checked").entries[index].modseq;
            let root = body.as_deref().map(mime::parse);
            let mut items: Vec<MessageDataItem<'static>> = Vec::new();
            for name in &names {
                let item = match name {
                    MessageDataItemName::Uid => MessageDataItem::Uid(nz32(entry_uid)),
                    MessageDataItemName::Flags => {
                        MessageDataItem::Flags(fetch_flags(&flags, recent))
                    }
                    MessageDataItemName::InternalDate => match internal_date_value(internal_date) {
                        Some(date) => MessageDataItem::InternalDate(date),
                        None => continue,
                    },
                    MessageDataItemName::Rfc822Size => MessageDataItem::Rfc822Size(size),
                    MessageDataItemName::ModSeq => {
                        MessageDataItem::ModSeq(NonZeroU64::new(modseq_now.max(1)).expect("max(1)"))
                    }
                    MessageDataItemName::Envelope => {
                        let (raw, root) = (
                            body.as_deref().expect("loaded"),
                            root.as_ref().expect("parsed"),
                        );
                        MessageDataItem::Envelope(mime::envelope(raw, root))
                    }
                    MessageDataItemName::Body | MessageDataItemName::BodyStructure => {
                        let (raw, root) = (
                            body.as_deref().expect("loaded"),
                            root.as_ref().expect("parsed"),
                        );
                        let extended = *name == MessageDataItemName::BodyStructure;
                        let structure = mime::body_structure(raw, root, extended);
                        if extended {
                            MessageDataItem::BodyStructure(structure)
                        } else {
                            MessageDataItem::Body(structure)
                        }
                    }
                    MessageDataItemName::Rfc822 => {
                        MessageDataItem::Rfc822(mime::nstring(body.as_deref()))
                    }
                    MessageDataItemName::Rfc822Header => {
                        let (raw, root) = (
                            body.as_deref().expect("loaded"),
                            root.as_ref().expect("parsed"),
                        );
                        MessageDataItem::Rfc822Header(mime::nstring(Some(
                            &raw[root.header.clone()],
                        )))
                    }
                    MessageDataItemName::Rfc822Text => {
                        let (raw, root) = (
                            body.as_deref().expect("loaded"),
                            root.as_ref().expect("parsed"),
                        );
                        MessageDataItem::Rfc822Text(mime::nstring(Some(&raw[root.body.clone()])))
                    }
                    MessageDataItemName::BodyExt {
                        section, partial, ..
                    } => {
                        let (raw, root) = (
                            body.as_deref().expect("loaded"),
                            root.as_ref().expect("parsed"),
                        );
                        let bytes = section_bytes(raw, root, section.as_ref());
                        let (origin, data) = match partial {
                            Some((offset, length)) => {
                                let available = bytes.as_ref().map_or(0, |b| b.len());
                                let start = (*offset as usize).min(available);
                                let end =
                                    start.saturating_add(length.get() as usize).min(available);
                                (
                                    Some(*offset),
                                    bytes
                                        .as_deref()
                                        .map_or(Vec::new(), |b| b[start..end].to_vec()),
                                )
                            }
                            None => (None, bytes.map_or(Vec::new(), Cow::into_owned)),
                        };
                        MessageDataItem::BodyExt {
                            section: section.clone(),
                            origin,
                            data: mime::nstring(Some(&data)),
                        }
                    }
                    MessageDataItemName::Binary { .. } | MessageDataItemName::BinarySize { .. } => {
                        continue;
                    }
                };
                items.push(item);
            }
            if flags_changed && !names.contains(&MessageDataItemName::Flags) {
                items.push(MessageDataItem::Flags(fetch_flags(&flags, recent)));
            }
            if let Ok(items) = Vec1::try_from(items) {
                responses.push(Data::Fetch {
                    seq: nz32(seq),
                    items,
                });
            }
        }
        outcome
            .record
            .num("returned", responses.len() as i64)
            .bool("whole", mailbox_size > 0 && responses.len() == mailbox_size);
        for response in responses {
            self.data(response);
        }
        if missing {
            self.tagged("NO", tag, None, "some messages were expunged");
            outcome.result = "NO";
        } else {
            self.tagged("OK", tag, None, "done");
        }
    }

    #[allow(clippy::too_many_arguments)] // one argument per STORE element, as decoded
    fn store(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        set: &SequenceSet,
        kind: StoreType,
        response: StoreResponse,
        flags: &[Flag<'static>],
        uid: bool,
        modifiers: &[StoreModifier],
        outcome: &mut Outcome,
    ) {
        let Ok(indexes) = self.resolve(set, uid) else {
            self.tagged("BAD", tag, None, "invalid message sequence number");
            outcome.result = "BAD";
            return;
        };
        let selected = self.selected.as_ref().expect("checked");
        if selected.read_only {
            self.tagged("NO", tag, None, "mailbox is read-only");
            outcome.result = "NO";
            return;
        }
        let op = match kind {
            StoreType::Replace => StoreOp::Replace,
            StoreType::Add => StoreOp::Add,
            StoreType::Remove => StoreOp::Remove,
        };
        let unchanged_since = modifiers
            .iter()
            .map(|StoreModifier::UnchangedSince(value)| *value)
            .next();
        if unchanged_since.is_some() {
            self.condstore = true;
        }
        let mailbox_id = selected.mailbox_id;
        let uids: Vec<u32> = indexes
            .iter()
            .map(|&index| selected.entries[index].uid)
            .collect();
        let flag_names = flag_strings(flags);
        let op_name = match op {
            StoreOp::Replace => "FLAGS",
            StoreOp::Add => "+FLAGS",
            StoreOp::Remove => "-FLAGS",
        };
        outcome
            .record
            .str("op", op_name)
            .strs("flags", &flag_names)
            .str("uids", &compact(&uids))
            .bool("silent", response == StoreResponse::Silent);
        let result = {
            let mut store = account.lock();
            store
                .store(mailbox_id, &uids, op, &flag_names, unchanged_since)
                .and_then(|result| Ok((result, store.members(mailbox_id)?)))
        };
        let Ok((result, members)) = result else {
            self.tagged("NO", tag, None, "store failed");
            outcome.result = "NO";
            return;
        };
        if !result.changed.is_empty() {
            account.changed();
        }
        outcome.record.num("changed", result.changed.len() as i64);
        let current: HashMap<u32, Member> = members
            .into_iter()
            .map(|member| (member.uid, member))
            .collect();
        // A stored keyword joins FLAGS even when no message ends up with it
        // (a -FLAGS of an unknown keyword), as clients expect.
        let selected = self.selected.as_mut().expect("checked");
        let before = selected.keywords.len();
        for name in flag_names.iter().filter(|name| !name.starts_with('\\')) {
            if !selected.keywords.contains(name) {
                selected.keywords.push(name.clone());
            }
        }
        if selected.keywords.len() > before {
            self.announce_flags();
        }
        let condstore = self.condstore;
        let selected = self.selected.as_mut().expect("checked");
        let mut responses = Vec::new();
        for index in indexes {
            let item = &mut selected.entries[index];
            if result.modified.contains(&item.uid) {
                continue;
            }
            match current.get(&item.uid) {
                Some(member) => {
                    item.flags = member.flags.clone();
                    item.modseq = member.modseq;
                }
                // Expunged by another session, not yet reported to this one:
                // RFC 2180 4.2.1 lets the STORE succeed on the session's view,
                // which is what the client tracks until the EXPUNGE arrives.
                None => item.flags = applied(&item.flags, op, &flag_names),
            }
            // RFC 7162 3.2: with UNCHANGEDSINCE, a silent STORE still
            // reports the new MODSEQ.
            if response == StoreResponse::Silent && !(condstore && unchanged_since.is_some()) {
                continue;
            }
            let mut items = Vec::new();
            if uid {
                items.push(MessageDataItem::Uid(nz32(item.uid)));
            }
            if response != StoreResponse::Silent {
                items.push(MessageDataItem::Flags(fetch_flags(
                    &item.flags,
                    selected.recent.contains(&item.uid),
                )));
            }
            if condstore {
                items.push(MessageDataItem::ModSeq(
                    NonZeroU64::new(item.modseq.max(1)).expect("max(1)"),
                ));
            }
            if let Ok(items) = Vec1::try_from(items) {
                responses.push(Data::Fetch {
                    seq: nz32(index as u32 + 1),
                    items,
                });
            }
        }
        for response in responses {
            self.data(response);
        }
        self.sync(uid);
        let code = if result.modified.is_empty() {
            None
        } else {
            let selected = self.selected.as_ref().expect("checked");
            let values: Vec<u32> = if uid {
                result.modified.clone()
            } else {
                selected
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| result.modified.contains(&entry.uid))
                    .map(|(index, _)| index as u32 + 1)
                    .collect()
            };
            SequenceSet::try_from(values.into_iter().map(nz32).collect::<Vec<_>>())
                .ok()
                .map(Code::Modified)
        };
        if code.is_some() {
            outcome.record.str("modified", &compact(&result.modified));
        }
        self.tagged("OK", tag, code, "done");
    }

    #[allow(clippy::too_many_arguments)] // one argument per COPY/MOVE element, as decoded
    fn copy_or_move(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        set: &SequenceSet,
        target: &str,
        uid: bool,
        is_move: bool,
        outcome: &mut Outcome,
    ) {
        let Ok(indexes) = self.resolve(set, uid) else {
            self.tagged("BAD", tag, None, "invalid message sequence number");
            outcome.result = "BAD";
            return;
        };
        let selected = self.selected.as_ref().expect("checked");
        if is_move && selected.read_only {
            self.tagged("NO", tag, None, "mailbox is read-only");
            outcome.result = "NO";
            return;
        }
        let source_id = selected.mailbox_id;
        let uids: Vec<u32> = indexes
            .iter()
            .map(|&index| selected.entries[index].uid)
            .collect();
        outcome
            .record
            .str("target", target)
            .str("uids", &compact(&uids));
        let found = account.lock().mailbox(target);
        let Ok(Some(destination)) = found else {
            self.tagged("NO", tag, Some(Code::TryCreate), "no such mailbox");
            outcome.result = "NO";
            return;
        };
        outcome
            .record
            .opt_str("role", destination.role.map(Role::as_str));
        let result = if is_move {
            account.lock().r#move(source_id, &uids, destination.id)
        } else {
            account.lock().copy(source_id, &uids, destination.id)
        };
        let Ok(result) = result else {
            self.tagged("NO", tag, None, "copy failed");
            outcome.result = "NO";
            return;
        };
        account.changed();
        outcome.record.num("existing", result.existing.len() as i64);
        let sources: Vec<u32> = result.mapping.iter().map(|(source, _)| *source).collect();
        let destinations: Vec<u32> = result
            .mapping
            .iter()
            .map(|(_, destination)| *destination)
            .collect();
        let code = match (uid_set(&sources), uid_set(&destinations)) {
            (Some(source), Some(destination_uids)) => Some(Code::CopyUid {
                uid_validity: nz32(destination.uidvalidity),
                source,
                destination: destination_uids,
            }),
            _ => None,
        };
        if is_move {
            if let Some(code) = code {
                self.untagged_ok(Some(code), "moved");
            }
            let selected = self.selected.as_mut().expect("checked");
            let mut expunges = Vec::new();
            for index in (0..selected.entries.len()).rev() {
                if result.removed.contains(&selected.entries[index].uid) {
                    let removed = selected.entries.remove(index);
                    selected.recent.remove(&removed.uid);
                    expunges.push(Data::Expunge(nz32(index as u32 + 1)));
                }
            }
            for expunge in expunges {
                self.data(expunge);
            }
            self.sync(true);
            self.tagged("OK", tag, None, "done");
        } else {
            self.sync(true);
            self.tagged("OK", tag, code, "done");
        }
    }

    fn expunge(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        only: Option<&SequenceSet>,
        outcome: &mut Outcome,
    ) {
        let selected = self.selected.as_ref().expect("checked");
        if selected.read_only {
            self.tagged("NO", tag, None, "mailbox is read-only");
            outcome.result = "NO";
            return;
        }
        let mailbox_id = selected.mailbox_id;
        let only_uids: Option<Vec<u32>> = only.map(|set| {
            let largest = selected.entries.last().map_or(0, |entry| entry.uid);
            selected
                .entries
                .iter()
                .filter(|entry| set_contains(set, entry.uid, largest))
                .map(|entry| entry.uid)
                .collect()
        });
        let result = account.lock().expunge(mailbox_id, only_uids.as_deref());
        match result {
            Ok(expunged) => {
                log_expunged(&mut outcome.record, &expunged);
                if !expunged.is_empty() {
                    account.changed();
                }
                self.sync(true);
                self.tagged("OK", tag, None, "expunged");
            }
            Err(error) => {
                self.tagged("NO", tag, None, &error.to_string());
                outcome.result = "NO";
            }
        }
    }

    fn search(
        &mut self,
        account: &Arc<Account>,
        key: &SearchKey<'_>,
        uid: bool,
        outcome: &mut Outcome,
    ) {
        let selected = self.selected.as_ref().expect("checked");
        let count = selected.entries.len() as u32;
        let largest_uid = selected.entries.last().map_or(0, |entry| entry.uid);
        let mut hits = Vec::new();
        let mut highest_modseq = 0u64;
        let uses_modseq = mentions_modseq(key);
        for (index, item) in selected.entries.iter().enumerate() {
            let meta = account.lock().message_meta(item.message_id).ok().flatten();
            let Some((internal_date, size, _)) = meta else {
                continue;
            };
            let mut context = SearchContext {
                account,
                seq: index as u32 + 1,
                count,
                largest_uid,
                entry: item,
                recent: selected.recent.contains(&item.uid),
                internal_date,
                size,
                body: None,
            };
            if context.matches(key) {
                hits.push(if uid { item.uid } else { index as u32 + 1 });
                highest_modseq = highest_modseq.max(item.modseq);
            }
        }
        outcome.record.num("hits", hits.len() as i64).str(
            "criteria",
            &format!("{key:?}").chars().take(200).collect::<String>(),
        );
        let modseq = (uses_modseq && !hits.is_empty())
            .then(|| NonZeroU64::new(highest_modseq.max(1)).expect("max(1)"));
        if uses_modseq {
            self.condstore = true;
        }
        self.data(Data::Search(hits.into_iter().map(nz32).collect(), modseq));
    }

    async fn idle(
        &mut self,
        tag: &Tag<'_>,
        account: &Arc<Account>,
        outcome: &mut Outcome,
    ) -> std::io::Result<Flow> {
        let mut changes = account.subscribe();
        let request = CommandContinuationRequest::basic(None, "idling").expect("valid text");
        self.push(&Response::CommandContinuationRequest(request));
        self.sync(true);
        self.flush().await?;
        let mut wakeups = 0i64;
        let mut buffer = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + IDLE_LIMIT;
        loop {
            if let Some(_) = self.fragmentizer.progress()
                && self.fragmentizer.is_message_complete()
            {
                let done = self
                    .fragmentizer
                    .decode_message(&IdleDoneCodec::default())
                    .is_ok();
                outcome.record.num("wakeups", wakeups);
                if done {
                    self.tagged("OK", tag, None, "idle done");
                } else {
                    self.tagged("BAD", tag, None, "expected DONE");
                    outcome.result = "BAD";
                }
                return Ok(Flow::Continue);
            }
            let Some(stream) = self.stream.as_mut() else {
                return Ok(Flow::Close);
            };
            tokio::select! {
                read = stream.read(&mut buffer) => {
                    let read = read?;
                    if read == 0 {
                        return Ok(Flow::Close);
                    }
                    self.fragmentizer.enqueue_bytes(&buffer[..read]);
                }
                () = tokio::time::sleep_until(deadline) => {
                    // RFC 2177: a client must re-issue IDLE within 29
                    // minutes; one that has not is gone.
                    outcome.record.num("wakeups", wakeups).str("detail", "idle limit");
                    self.out.extend_from_slice(b"* BYE idle limit reached\r\n");
                    self.flush().await?;
                    return Ok(Flow::Close);
                }
                changed = changes.changed() => {
                    if changed.is_err() {
                        return Ok(Flow::Close);
                    }
                    wakeups += 1;
                    self.sync(true);
                    self.flush().await?;
                }
            }
        }
    }

    fn list(&mut self, account: &Arc<Account>, reference: &str, pattern: &str, lsub: bool) {
        let delimiter = QuotedChar::try_from(DELIMITER).expect("valid");
        if pattern.is_empty() && !lsub {
            self.data(Data::List {
                items: vec![FlagNameAttribute::Noselect],
                delimiter: Some(delimiter),
                mailbox: Mailbox::try_from("").unwrap_or(Mailbox::Inbox),
            });
            return;
        }
        let full = format!("{reference}{pattern}");
        let store = account.lock();
        let mailboxes: Vec<MailboxInfo> = store.mailboxes().unwrap_or_default();
        let subscriptions = store.subscriptions().unwrap_or_default();
        drop(store);
        let existing: Vec<&str> = mailboxes
            .iter()
            .map(|mailbox| mailbox.name.as_str())
            .collect();
        let listed: Vec<String> = if lsub {
            subscriptions.clone()
        } else {
            existing.iter().map(|name| (*name).to_owned()).collect()
        };
        // Names that only exist as parents of listed ones (\Noselect).
        let mut candidates: Vec<(String, bool)> =
            listed.iter().map(|name| (name.clone(), false)).collect();
        for name in &listed {
            let mut prefix = String::new();
            let parts: Vec<&str> = name.split(DELIMITER).collect();
            for part in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push(DELIMITER);
                }
                prefix.push_str(part);
                if !candidates.iter().any(|(have, _)| have == &prefix) {
                    candidates.push((prefix.clone(), true));
                }
            }
        }
        candidates.sort();
        let mut responses = Vec::new();
        for (name, implied) in candidates {
            if !name_matches(&full, &name) {
                continue;
            }
            // An implied parent appears only where `%` stops at it.
            if implied && full.ends_with('*') {
                continue;
            }
            let info = mailboxes.iter().find(|mailbox| mailbox.name == name);
            let mut items = Vec::new();
            if implied || (!lsub && info.is_none()) {
                items.push(FlagNameAttribute::Noselect);
            }
            if !lsub {
                let prefix = format!("{name}{DELIMITER}");
                let children = existing.iter().any(|other| other.starts_with(&prefix));
                items.push(FlagNameAttribute::from(atom(if children {
                    "HasChildren"
                } else {
                    "HasNoChildren"
                })));
                if let Some(use_attribute) = info
                    .and_then(|mailbox| mailbox.role)
                    .and_then(Role::special_use)
                {
                    items.push(FlagNameAttribute::from(atom(use_attribute)));
                }
            }
            let mailbox = wire_mailbox(&name);
            responses.push(if lsub {
                Data::Lsub {
                    items,
                    delimiter: Some(delimiter),
                    mailbox,
                }
            } else {
                Data::List {
                    items,
                    delimiter: Some(delimiter),
                    mailbox,
                }
            });
        }
        for response in responses {
            self.data(response);
        }
    }

    fn status(
        &mut self,
        account: &Arc<Account>,
        wire: &Mailbox<'static>,
        name: &str,
        names: &[StatusDataItemName],
    ) -> bool {
        let store = account.lock();
        let Ok(Some(mailbox)) = store.mailbox(name) else {
            return false;
        };
        let members = store.members(mailbox.id).unwrap_or_default();
        let recent = store.recent_count(mailbox.id).unwrap_or(0);
        drop(store);
        let mut items = Vec::new();
        for item in names {
            items.push(match item {
                StatusDataItemName::Messages => StatusDataItem::Messages(members.len() as u32),
                StatusDataItemName::Recent => StatusDataItem::Recent(recent),
                StatusDataItemName::UidNext => StatusDataItem::UidNext(nz32(mailbox.uidnext)),
                StatusDataItemName::UidValidity => {
                    StatusDataItem::UidValidity(nz32(mailbox.uidvalidity))
                }
                StatusDataItemName::Unseen => StatusDataItem::Unseen(
                    members
                        .iter()
                        .filter(|member| !member.flags.iter().any(|f| f == store::SEEN))
                        .count() as u32,
                ),
                StatusDataItemName::Deleted => StatusDataItem::Deleted(
                    members
                        .iter()
                        .filter(|member| member.flags.iter().any(|f| f == store::DELETED))
                        .count() as u32,
                ),
                StatusDataItemName::HighestModSeq => {
                    self.condstore = true;
                    StatusDataItem::HighestModSeq(mailbox.highestmodseq)
                }
                StatusDataItemName::DeletedStorage => continue,
            });
        }
        self.data(Data::Status {
            mailbox: wire.clone(),
            items: items.into(),
        });
        true
    }
}

fn entry(member: Member) -> Entry {
    Entry {
        uid: member.uid,
        message_id: member.message_id,
        modseq: member.modseq,
        flags: member.flags,
    }
}

/// `flags` after a STORE of `names` with `op`, as the store computes it.
fn applied(flags: &[String], op: StoreOp, names: &[String]) -> Vec<String> {
    let mut result: Vec<String> = match op {
        StoreOp::Replace => Vec::new(),
        StoreOp::Add | StoreOp::Remove => flags.to_vec(),
    };
    match op {
        StoreOp::Remove => {
            result.retain(|flag| !names.iter().any(|name| name.eq_ignore_ascii_case(flag)))
        }
        StoreOp::Add | StoreOp::Replace => {
            for name in names {
                if !result.iter().any(|flag| flag.eq_ignore_ascii_case(name)) {
                    result.push(name.clone());
                }
            }
        }
    }
    result
}

/// Whether a command line so far is LOGIN or AUTHENTICATE.
fn carries_credentials(line: &[u8]) -> bool {
    let line = String::from_utf8_lossy(line);
    line.split_whitespace()
        .take(2)
        .any(|word| word.eq_ignore_ascii_case("LOGIN") || word.eq_ignore_ascii_case("AUTHENTICATE"))
}

fn fetch_flags(flags: &[String], recent: bool) -> Vec<FlagFetch<'static>> {
    let mut result: Vec<FlagFetch<'static>> = flags
        .iter()
        .filter_map(|flag| to_flag(flag))
        .map(FlagFetch::Flag)
        .collect();
    if recent {
        result.push(FlagFetch::Recent);
    }
    result
}

fn item_name(name: &MessageDataItemName<'_>) -> String {
    match name {
        MessageDataItemName::BodyExt {
            section,
            partial,
            peek,
        } => {
            let mut text = if *peek {
                "BODY.PEEK[".to_owned()
            } else {
                "BODY[".to_owned()
            };
            text.push_str(&match section {
                None => String::new(),
                Some(Section::Header(_)) => "HEADER".to_owned(),
                Some(Section::HeaderFields(_, _)) => "HEADER.FIELDS".to_owned(),
                Some(Section::HeaderFieldsNot(_, _)) => "HEADER.FIELDS.NOT".to_owned(),
                Some(Section::Text(_)) => "TEXT".to_owned(),
                Some(Section::Mime(_)) => "MIME".to_owned(),
                Some(Section::Part(_)) => "PART".to_owned(),
            });
            text.push(']');
            if partial.is_some() {
                text.push_str("<>");
            }
            text
        }
        other => format!("{other:?}").to_ascii_uppercase(),
    }
}

fn internal_date_value(ms: i64) -> Option<DateTime> {
    // imap-types builds a DateTime only from a chrono value and does not
    // re-export chrono; the spike has no chrono dependency, so it lets
    // imap-codec parse the text form instead (crate gap, VERDICT.md).
    let line = format!(
        "* 1 FETCH (INTERNALDATE \"{}\")\r\n",
        mime::internal_date_text(ms)
    );
    let (_, response) = ResponseCodec::default().decode(line.as_bytes()).ok()?;
    match response {
        Response::Data(Data::Fetch { items, .. }) => {
            items.into_iter().find_map(|item| match item {
                MessageDataItem::InternalDate(date) => Some(date),
                _ => None,
            })
        }
        _ => None,
    }
}

fn section_bytes<'a>(
    raw: &'a [u8],
    root: &mime::Part,
    section: Option<&Section<'_>>,
) -> Option<Cow<'a, [u8]>> {
    let path = |part: &imap_types::fetch::Part| -> Vec<u32> {
        part.0.as_ref().iter().map(|n| n.get()).collect()
    };
    let message_of = |part: Option<&imap_types::fetch::Part>| -> Option<mime::Part> {
        match part {
            None => Some(root.clone()),
            Some(part) => mime::resolve(root, &path(part))?
                .message
                .as_deref()
                .cloned(),
        }
    };
    Some(Cow::Borrowed(match section {
        None => raw,
        Some(Section::Part(part)) => &raw[mime::resolve(root, &path(part))?.body.clone()],
        Some(Section::Mime(part)) => &raw[mime::resolve(root, &path(part))?.header.clone()],
        Some(Section::Header(part)) => &raw[message_of(part.as_ref())?.header],
        Some(Section::Text(part)) => &raw[message_of(part.as_ref())?.body],
        Some(Section::HeaderFields(part, names)) | Some(Section::HeaderFieldsNot(part, names)) => {
            let not = matches!(section, Some(Section::HeaderFieldsNot(..)));
            let names: Vec<String> = names
                .as_ref()
                .iter()
                .map(|name| String::from_utf8_lossy(name.as_ref()).into_owned())
                .collect();
            let header = message_of(part.as_ref())?.header;
            return Some(Cow::Owned(mime::header_fields(raw, header, &names, not)));
        }
    }))
}

fn log_expunged(record: &mut Record, expunged: &[store::Expunged]) {
    let count = |wanted: fn(&Fate) -> bool| {
        expunged.iter().filter(|item| wanted(&item.fate)).count() as i64
    };
    record
        .num("expunged", expunged.len() as i64)
        .num("kept", count(|fate| *fate == Fate::Kept))
        .num(
            "to_trash",
            count(|fate| matches!(fate, Fate::MovedToTrash { .. })),
        )
        .num("destroyed", count(|fate| *fate == Fate::Destroyed))
        .num(
            "draft_superseded",
            count(|fate| *fate == Fate::DraftSuperseded),
        );
}

fn mentions_modseq(key: &SearchKey<'_>) -> bool {
    match key {
        SearchKey::ModSequence { .. } => true,
        SearchKey::And(keys) => keys.as_ref().iter().any(mentions_modseq),
        SearchKey::Not(key) => mentions_modseq(key),
        SearchKey::Or(a, b) => mentions_modseq(a) || mentions_modseq(b),
        _ => false,
    }
}

struct SearchContext<'a> {
    account: &'a Arc<Account>,
    seq: u32,
    count: u32,
    largest_uid: u32,
    entry: &'a Entry,
    recent: bool,
    internal_date: i64,
    size: u32,
    body: Option<(Vec<u8>, mime::Part)>,
}

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

impl SearchContext<'_> {
    fn has(&self, flag: &str) -> bool {
        self.entry
            .flags
            .iter()
            .any(|have| have.eq_ignore_ascii_case(flag))
    }

    fn message(&mut self) -> Option<&(Vec<u8>, mime::Part)> {
        if self.body.is_none() {
            let raw = self
                .account
                .lock()
                .body(self.entry.message_id)
                .ok()
                .flatten()?;
            let root = mime::parse(&raw);
            self.body = Some((raw, root));
        }
        self.body.as_ref()
    }

    fn header_contains(&mut self, name: &str, value: &[u8]) -> bool {
        let Some((raw, root)) = self.message() else {
            return false;
        };
        let fields = mime::fields(raw, root.header.clone());
        fields
            .iter()
            .filter(|(have, _)| have.eq_ignore_ascii_case(name))
            .any(|(_, have)| contains_ignore_case(have, value))
    }

    /// FROM, TO, CC and BCC match the raw field or its parsed addresses
    /// (`Name <mailbox@host>`), so comments inside an address do not hide it.
    fn address_contains(&mut self, name: &str, value: &[u8]) -> bool {
        if self.header_contains(name, value) {
            return true;
        }
        let Some((raw, root)) = self.message() else {
            return false;
        };
        let fields = mime::fields(raw, root.header.clone());
        fields
            .iter()
            .filter(|(have, _)| have.eq_ignore_ascii_case(name))
            .flat_map(|(_, have)| mime::addresses(have))
            .any(|address| {
                let spec = format!(
                    "{} <{}@{}>",
                    address.name.unwrap_or_default(),
                    address.mailbox.unwrap_or_default(),
                    address.host.unwrap_or_default()
                );
                contains_ignore_case(spec.as_bytes(), value)
            })
    }

    fn sent_days(&mut self) -> Option<i64> {
        let (raw, root) = self.message()?;
        let fields = mime::fields(raw, root.header.clone());
        mime::header_date_days(mime::field(&fields, "Date")?)
    }

    fn internal_days(&self) -> i64 {
        self.internal_date.div_euclid(86_400_000)
    }

    fn matches(&mut self, key: &SearchKey<'_>) -> bool {
        let days = |date: &imap_types::datetime::NaiveDate| {
            mime::parse_iso_date(&date.as_ref().to_string()).unwrap_or(0)
        };
        match key {
            SearchKey::And(keys) => keys.as_ref().iter().all(|key| self.matches(key)),
            SearchKey::Or(a, b) => self.matches(a) || self.matches(b),
            SearchKey::Not(key) => !self.matches(key),
            SearchKey::All => true,
            SearchKey::SequenceSet(set) => set_contains(set, self.seq, self.count),
            SearchKey::Uid(set) => set_contains(set, self.entry.uid, self.largest_uid),
            SearchKey::Answered => self.has(store::ANSWERED),
            SearchKey::Unanswered => !self.has(store::ANSWERED),
            SearchKey::Deleted => self.has(store::DELETED),
            SearchKey::Undeleted => !self.has(store::DELETED),
            SearchKey::Draft => self.has(store::DRAFT),
            SearchKey::Undraft => !self.has(store::DRAFT),
            SearchKey::Flagged => self.has(store::FLAGGED),
            SearchKey::Unflagged => !self.has(store::FLAGGED),
            SearchKey::Seen => self.has(store::SEEN),
            SearchKey::Unseen => !self.has(store::SEEN),
            SearchKey::Recent => self.recent,
            SearchKey::New => self.recent && !self.has(store::SEEN),
            SearchKey::Old => !self.recent,
            SearchKey::Keyword(keyword) => self.has(keyword.as_ref()),
            SearchKey::Unkeyword(keyword) => !self.has(keyword.as_ref()),
            SearchKey::Larger(size) => self.size > *size,
            SearchKey::Smaller(size) => self.size < *size,
            SearchKey::Before(date) => self.internal_days() < days(date),
            SearchKey::On(date) => self.internal_days() == days(date),
            SearchKey::Since(date) => self.internal_days() >= days(date),
            SearchKey::SentBefore(date) => self.sent_days().is_some_and(|sent| sent < days(date)),
            SearchKey::SentOn(date) => self.sent_days().is_some_and(|sent| sent == days(date)),
            SearchKey::SentSince(date) => self.sent_days().is_some_and(|sent| sent >= days(date)),
            SearchKey::From(value) => self.address_contains("From", value.as_ref()),
            SearchKey::To(value) => self.address_contains("To", value.as_ref()),
            SearchKey::Cc(value) => self.address_contains("Cc", value.as_ref()),
            SearchKey::Bcc(value) => self.address_contains("Bcc", value.as_ref()),
            SearchKey::Subject(value) => self.header_contains("Subject", value.as_ref()),
            SearchKey::Header(name, value) => {
                let name = String::from_utf8_lossy(name.as_ref()).into_owned();
                self.header_contains(&name, value.as_ref())
            }
            SearchKey::Body(value) => self.message().is_some_and(|(raw, root)| {
                contains_ignore_case(&raw[root.body.clone()], value.as_ref())
            }),
            SearchKey::Text(value) => self
                .message()
                .is_some_and(|(raw, _)| contains_ignore_case(raw, value.as_ref())),
            SearchKey::ModSequence { modseq, .. } => self.entry.modseq >= *modseq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_lines_are_recognized_with_any_spacing() {
        assert!(carries_credentials(b"a1 LOGIN {4}"));
        assert!(carries_credentials(b" a1  login user {6}"));
        assert!(carries_credentials(b"a1 AUTHENTICATE PLAIN"));
        assert!(!carries_credentials(b"a1 APPEND INBOX {12}"));
    }

    #[test]
    fn list_wildcards() {
        assert!(name_matches("*", "a/b/c"));
        assert!(name_matches("a/%", "a/b"));
        assert!(!name_matches("a/%", "a/b/c"));
        assert!(name_matches("a/%/%", "a/b/c"));
        assert!(name_matches("a/*test4", "a/test3/test4"));
        assert!(name_matches("a/%t*4", "a/test3/test4"));
        assert!(name_matches("inbox", "INBOX"));
        assert!(!name_matches("inbox", "Inbox2"));
    }

    #[test]
    fn sequence_sets_with_asterisk() {
        let set = SequenceSet::try_from("3:*").unwrap();
        assert!(set_contains(&set, 5, 5));
        assert!(!set_contains(&set, 2, 5));
        // n:* with n past the end still includes the last UID (RFC 3501 6.4.8).
        let set = SequenceSet::try_from("10:*").unwrap();
        assert!(set_contains(&set, 5, 5));
    }

    #[test]
    fn internal_date_goes_through_the_codec() {
        assert!(internal_date_value(0).is_some());
        assert!(internal_date_value(1_766_224_800_000).is_some());
    }
}
