//! The client side of the admin socket: what `tabellarius admin` runs. It
//! talks to the server and never opens a store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tabellarius_admin::{
    ACCOUNTS_PATH, AFTER_PARAMETER, ALERTS_PATH, API_PREFIX, AUDIT_VERIFY_PATH, AccountAddition,
    AccountChange, AccountChangeRequest, AccountChanged, AccountCreated, AccountPage, AccountState,
    AccountSummary, AccountView, AddressView, AlertList, AuditVerification, CERTIFICATES_PATH,
    CHANGES_SEGMENT, CertificateGroup, CertificatePage, CheckOutcome, CheckSubject, DOMAINS_PATH,
    DnsRecordToPublish, DnssecState, DomainAddition, DomainPage, DomainVerification, DomainView,
    HOST_NAMES_SEGMENT, IssuanceState, MTA_STS_MODE_SEGMENT, MtaStsModeChange, MtaStsModeSet,
    NameAddition, NameView, POSTMASTER_SEGMENT, PostmasterChoice, PostmasterChosen, Removal,
    SETTINGS_PATH, STATUS_PATH, SettingChange, SettingChanged, SettingView, Status,
    VERIFICATION_SEGMENT, WriterState,
};
use tabellarius_types::limits::{ADMIN_REPLY_MAX_BYTES, ADMIN_REQUEST_TIMEOUT};
use tabellarius_types::utc::Utc;
use tokio::net::UnixStream;

use crate::dns_status::{DNS_STATUS_PATH, DnsStatus, DnsValidation};

/// What the server knows this client as: the audit log keeps it.
const USER_AGENT: &str = concat!("tabellarius/", env!("CARGO_PKG_VERSION"));

/// How much longer than the server's own limit the command waits.
const GRACE: Duration = Duration::from_secs(5);

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClientError {
    #[error("server not running: nothing answers on {}", .0.display())]
    NotRunning(PathBuf),
    #[error("cannot reach the server on {}: {source}; run this as root or the service user", path.display())]
    Unreachable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "the server closed the connection without an answer: it is stopping, it failed, or this user is neither root nor the service user"
    )]
    Closed(#[source] hyper::Error),
    #[error("there is no setting `{0}`")]
    NoSuchSetting(String),
    #[error("the server answered {status}: {detail}")]
    Refused { status: StatusCode, detail: String },
    #[error("the server did not answer in time")]
    TimedOut,
    #[error("the answer of the server is not one this version knows")]
    Unreadable,
    #[error("cannot start: {0}")]
    Runtime(#[source] io::Error),
}

/// The commands of the server on one admin socket, each on a connection of
/// its own.
pub(crate) struct AdminClient {
    socket: PathBuf,
}

impl AdminClient {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The status of the server.
    pub(crate) fn status(&self) -> Result<Status, ClientError> {
        self.call(Method::GET, STATUS_PATH, String::new())
    }

    /// Every setting of the server.
    pub(crate) fn settings(&self) -> Result<Vec<SettingView>, ClientError> {
        self.call(Method::GET, SETTINGS_PATH, String::new())
    }

    /// The setting `key`.
    pub(crate) fn setting(&self, key: &str) -> Result<SettingView, ClientError> {
        self.settings()?
            .into_iter()
            .find(|setting| setting.key == key)
            .ok_or_else(|| ClientError::NoSuchSetting(key.escape_debug().to_string()))
    }

    /// Changes the setting `key` to `value` for `reason`.
    pub(crate) fn change_setting(
        &self,
        key: &str,
        value: &str,
        reason: Option<&str>,
    ) -> Result<SettingChanged, ClientError> {
        let change = SettingChange {
            value: value.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{SETTINGS_PATH}/{}", path_segment(key));
        self.send(Method::PUT, &path, &change)
    }

    /// Has the server verify its audit log.
    pub(crate) fn verify_audit_log(&self) -> Result<AuditVerification, ClientError> {
        self.call(Method::GET, AUDIT_VERIFY_PATH, String::new())
    }

    /// The alerts of the server.
    pub(crate) fn alerts(&self) -> Result<AlertList, ClientError> {
        self.call(Method::GET, ALERTS_PATH, String::new())
    }

    /// How the server resolves names.
    pub(crate) fn dns_status(&self) -> Result<DnsStatus, ClientError> {
        self.call(Method::GET, DNS_STATUS_PATH, String::new())
    }

    /// The names of the server by certificate, page after page.
    pub(crate) fn certificates(&self) -> Result<Vec<CertificateGroup>, ClientError> {
        let mut groups = Vec::new();
        let mut path = CERTIFICATES_PATH.to_owned();
        loop {
            let page: CertificatePage = self.call(Method::GET, &path, String::new())?;
            groups.extend(page.groups);
            let Some(next) = page.next else {
                return Ok(groups);
            };
            path = format!("{CERTIFICATES_PATH}?{AFTER_PARAMETER}={next}");
        }
    }

    /// The Hosted domains, page after page. [`DomainPage`] says what a
    /// change made meanwhile does to the list.
    pub(crate) fn domains(&self) -> Result<Vec<DomainView>, ClientError> {
        let mut domains = Vec::new();
        let mut path = DOMAINS_PATH.to_owned();
        loop {
            let page: DomainPage = self.call(Method::GET, &path, String::new())?;
            domains.extend(page.domains);
            let Some(next) = page.next else {
                return Ok(domains);
            };
            path = format!("{DOMAINS_PATH}?{AFTER_PARAMETER}={next}");
        }
    }

    /// Adds the Hosted domain `domain` for `reason`, its reserved addresses
    /// leading to the account `postmaster_account`, if one is given.
    pub(crate) fn add_domain(
        &self,
        domain: &str,
        postmaster_account: Option<&str>,
        reason: Option<&str>,
    ) -> Result<NameView, ClientError> {
        let addition = DomainAddition {
            name: domain.to_owned(),
            postmaster_account: postmaster_account.map(str::to_owned),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, DOMAINS_PATH, &addition)
    }

    /// Makes the account at `account` the postmaster account of the Hosted
    /// domain `domain` for `reason`.
    pub(crate) fn set_postmaster(
        &self,
        domain: &str,
        account: &str,
        reason: Option<&str>,
    ) -> Result<PostmasterChosen, ClientError> {
        let choice = PostmasterChoice {
            account: account.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{POSTMASTER_SEGMENT}", domain_path(domain));
        self.send(Method::PUT, &path, &choice)
    }

    /// The accounts, page after page, in the order of their addresses.
    pub(crate) fn accounts(&self) -> Result<Vec<AccountSummary>, ClientError> {
        let mut accounts = Vec::new();
        let mut path = ACCOUNTS_PATH.to_owned();
        loop {
            let page: AccountPage = self.call(Method::GET, &path, String::new())?;
            accounts.extend(page.accounts);
            let Some(next) = page.next else {
                accounts.sort_by(|one, other| one.address.address.cmp(&other.address.address));
                return Ok(accounts);
            };
            path = format!("{ACCOUNTS_PATH}?{AFTER_PARAMETER}={next}");
        }
    }

    /// The account at `address`.
    pub(crate) fn account(&self, address: &str) -> Result<AccountView, ClientError> {
        self.call(Method::GET, &account_path(address), String::new())
    }

    /// Creates an account at `address` for `reason`.
    pub(crate) fn create_account(
        &self,
        address: &str,
        reason: Option<&str>,
    ) -> Result<AccountCreated, ClientError> {
        let addition = AccountAddition {
            address: address.to_owned(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, ACCOUNTS_PATH, &addition)
    }

    /// Makes `change` to the account at `address` for `reason`.
    pub(crate) fn change_account(
        &self,
        address: &str,
        change: AccountChange,
        reason: Option<&str>,
    ) -> Result<AccountChanged, ClientError> {
        let request = AccountChangeRequest {
            change,
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{CHANGES_SEGMENT}", account_path(address));
        self.send(Method::POST, &path, &request)
    }

    /// Removes the Hosted domain `domain` for `reason`.
    pub(crate) fn remove_domain(
        &self,
        domain: &str,
        reason: Option<&str>,
    ) -> Result<NameView, ClientError> {
        self.remove_name(&domain_path(domain), reason)
    }

    /// Has the server verify the DNS records of the Hosted domain `domain`.
    pub(crate) fn verify_domain(&self, domain: &str) -> Result<DomainVerification, ClientError> {
        let path = format!("{}/{VERIFICATION_SEGMENT}", domain_path(domain));
        self.call(Method::GET, &path, String::new())
    }

    /// Adds `host_name` to the client host names of `domain` for `reason`.
    pub(crate) fn add_host_name(
        &self,
        domain: &str,
        host_name: &str,
        reason: Option<&str>,
    ) -> Result<NameView, ClientError> {
        let path = format!("{}/{HOST_NAMES_SEGMENT}", domain_path(domain));
        let addition = NameAddition {
            name: host_name.to_owned(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, &path, &addition)
    }

    /// Removes `host_name` from the client host names of `domain` for
    /// `reason`.
    pub(crate) fn remove_host_name(
        &self,
        domain: &str,
        host_name: &str,
        reason: Option<&str>,
    ) -> Result<NameView, ClientError> {
        let host_name = path_segment(host_name);
        let path = format!("{}/{HOST_NAMES_SEGMENT}/{host_name}", domain_path(domain));
        self.remove_name(&path, reason)
    }

    /// Sets the mode of the MTA-STS policy of `domain` for `reason`.
    pub(crate) fn set_mta_sts_mode(
        &self,
        domain: &str,
        mode: &str,
        reason: Option<&str>,
    ) -> Result<MtaStsModeSet, ClientError> {
        let change = MtaStsModeChange {
            mode: mode.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{MTA_STS_MODE_SEGMENT}", domain_path(domain));
        self.send(Method::PUT, &path, &change)
    }

    fn remove_name(&self, path: &str, reason: Option<&str>) -> Result<NameView, ClientError> {
        let removal = Removal {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::DELETE, path, &removal)
    }

    /// [`AdminClient::call`] with `body` as JSON.
    fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body = serde_json::to_string(body).map_err(|_| ClientError::Unreadable)?;
        self.call(method, path, body)
    }

    /// Sends one request with the JSON `body` and reads the answer.
    fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: String,
    ) -> Result<T, ClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(ClientError::Runtime)?;
        let answer = runtime.block_on(async {
            tokio::time::timeout(
                ADMIN_REQUEST_TIMEOUT + GRACE,
                exchange(&self.socket, method, path, body),
            )
            .await
            .map_err(|_| ClientError::TimedOut)?
        })?;
        serde_json::from_slice(&answer).map_err(|_| ClientError::Unreadable)
    }
}

/// The path of the Hosted domain `domain`.
fn domain_path(domain: &str) -> String {
    format!("{DOMAINS_PATH}/{}", path_segment(domain))
}

/// The path of the account at `address`.
fn account_path(address: &str) -> String {
    format!("{ACCOUNTS_PATH}/{}", path_segment(address))
}

/// `text` as one segment of a URL path: a key somebody mistyped reaches the
/// server as it was typed.
fn path_segment(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

async fn exchange(
    socket: &Path,
    method: Method,
    path: &str,
    body: String,
) -> Result<Vec<u8>, ClientError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|source| match source.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                ClientError::NotRunning(socket.to_path_buf())
            }
            _ => ClientError::Unreachable {
                path: socket.to_path_buf(),
                source,
            },
        })?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the CLI socket client, one of the two HTTP clients outside fetch (AD-14)"
    )]
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(ClientError::Closed)?;
    let request = Request::builder()
        .method(method)
        .uri(format!("{API_PREFIX}{path}"))
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|_| ClientError::Unreadable)?;
    let answered = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(ClientError::Closed)?;
        let status = response.status();
        let body = to_bytes(Body::new(response.into_body()), ADMIN_REPLY_MAX_BYTES)
            .await
            .map_err(|_| ClientError::Unreadable)?;
        if status.is_success() {
            return Ok(body.to_vec());
        }
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        Err(ClientError::Refused {
            status,
            detail: problem["detail"].as_str().unwrap_or("no detail").to_owned(),
        })
    };
    // The connection moves the bytes of the exchange, whose outcome tells
    // of its failure too.
    let (answer, _) = tokio::join!(answered, connection);
    answer
}

/// The alerts as the command prints them: a line of dates, then what each
/// says.
pub(crate) struct AlertReport<'a>(pub(crate) &'a AlertList);

impl fmt::Display for AlertReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.alerts.is_empty() {
            return writeln!(formatter, "no alerts");
        }
        for alert in &self.0.alerts {
            let raised = Utc(alert.raised_at_unix_ms);
            match alert.cleared_at_unix_ms {
                None => writeln!(formatter, "open     raised {raised}")?,
                Some(cleared) => writeln!(
                    formatter,
                    "cleared  raised {raised}  cleared {}",
                    Utc(cleared)
                )?,
            }
            writeln!(formatter, "         {}", OneLine(&alert.text))?;
        }
        if self.0.omitted > 0 {
            writeln!(
                formatter,
                "{} older cleared alerts not shown",
                self.0.omitted
            )?;
        }
        Ok(())
    }
}

/// The state of DNS as the command prints it.
pub(crate) struct DnsReport<'a>(pub(crate) &'a DnsStatus);

impl fmt::Display for DnsReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.validation {
            DnsValidation::Available => writeln!(formatter, "DNSSEC validation  available")?,
            DnsValidation::Unavailable { reason } => {
                writeln!(
                    formatter,
                    "DNSSEC validation  unavailable, DANE is disabled"
                )?;
                writeln!(formatter, "reason             {}", OneLine(reason))?;
            }
        }
        match self.0.checked_at_unix_ms {
            Some(at) => writeln!(formatter, "last check         {}", Utc(at)),
            None => writeln!(formatter, "last check         none yet"),
        }
    }
}

/// A domain or host name as the commands print it: the form the DNS holds,
/// then the Unicode one when it is another.
pub(crate) struct Name<'a>(pub(crate) &'a NameView);

impl fmt::Display for Name<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0.name)?;
        match &self.0.unicode {
            Some(unicode) => write!(formatter, " ({unicode})"),
            None => Ok(()),
        }
    }
}

/// An address as the commands print it: with its domain in the form the DNS
/// holds, then in the Unicode one when it is another.
pub(crate) struct Mailbox<'a>(pub(crate) &'a AddressView);

impl fmt::Display for Mailbox<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0.address)?;
        match &self.0.unicode {
            Some(unicode) => write!(formatter, " ({unicode})"),
            None => Ok(()),
        }
    }
}

fn state_name(state: AccountState) -> &'static str {
    match state {
        AccountState::Active => "active",
        AccountState::Suspended => "suspended",
        AccountState::Closed => "closed",
    }
}

/// What a command says of an account whose store is not there yet.
const NO_STORE_YET: &str = "its store is not created yet, which the server goes on trying";

/// The accounts as the command lists them, a line each.
pub(crate) struct Accounts<'a>(pub(crate) &'a [AccountSummary]);

impl fmt::Display for Accounts<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(formatter, "no accounts");
        }
        for account in self.0 {
            let AccountSummary {
                id,
                address,
                state,
                store_ready,
            } = account;
            let state = state_name(*state);
            write!(formatter, "{id}  {state:<9}  {}", Mailbox(address))?;
            if !store_ready {
                write!(formatter, ": {NO_STORE_YET}")?;
            }
            writeln!(formatter)?;
        }
        Ok(())
    }
}

/// An account as the command shows it.
pub(crate) struct AccountReport<'a>(pub(crate) &'a AccountView);

impl fmt::Display for AccountReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AccountView {
            account,
            closed_at_unix_ms,
            quota_bytes,
            send_as,
        } = self.0;
        writeln!(formatter, "address  {}", Mailbox(&account.address))?;
        writeln!(formatter, "id       {}", account.id)?;
        write!(formatter, "state    {}", state_name(account.state))?;
        match closed_at_unix_ms {
            Some(at) => writeln!(formatter, " since {}", Utc(*at))?,
            None => writeln!(formatter)?,
        }
        if !account.store_ready {
            writeln!(formatter, "store    {NO_STORE_YET}")?;
        }
        match quota_bytes {
            Some(bytes) => writeln!(formatter, "quota    {bytes} bytes")?,
            None => writeln!(formatter, "quota    none")?,
        }
        for address in send_as {
            writeln!(formatter, "send as  {}", Mailbox(address))?;
        }
        Ok(())
    }
}

/// The Hosted domain just added, and what is left to do for it.
pub(crate) struct DomainAdded<'a>(pub(crate) &'a NameView);

impl fmt::Display for DomainAdded<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "Hosted domain {} added", Name(self.0))?;
        writeln!(
            formatter,
            "`tabellarius admin domain verify {}` checks its MX record and the addresses of its host names",
            self.0.name
        )
    }
}

/// What a Hosted domain without an open postmaster account does.
const RESERVED_ADDRESSES_REFUSE: &str = "its postmaster and abuse addresses refuse mail for now";

/// The Hosted domains as the command lists them, each with the mode of its
/// MTA-STS policy, its client host names and its postmaster account.
pub(crate) struct Domains<'a>(pub(crate) &'a [DomainView]);

impl fmt::Display for Domains<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(formatter, "no Hosted domains");
        }
        for view in self.0 {
            let DomainView {
                domain,
                host_names,
                postmaster_account,
                mta_sts_mode,
            } = view;
            writeln!(formatter, "{}", Name(domain))?;
            writeln!(formatter, "    MTA-STS mode {mta_sts_mode}")?;
            for host_name in host_names {
                writeln!(formatter, "    client host name {}", Name(host_name))?;
            }
            match postmaster_account {
                Some(account) => {
                    write!(formatter, "    postmaster account ")?;
                    write!(formatter, "{}", Mailbox(&account.address))?;
                    if account.state == AccountState::Closed {
                        write!(formatter, ", closed: {RESERVED_ADDRESSES_REFUSE}")?;
                    }
                    writeln!(formatter)?;
                }
                None => writeln!(
                    formatter,
                    "    no postmaster account: {RESERVED_ADDRESSES_REFUSE}"
                )?,
            }
        }
        Ok(())
    }
}

/// The certificates as the command prints them, a block for each group.
pub(crate) struct CertificateReport<'a>(pub(crate) &'a [CertificateGroup]);

impl fmt::Display for CertificateReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for group in self.0 {
            writeln!(formatter, "{}", group.group)?;
            writeln!(formatter, "    names         {}", group.names.join(", "))?;
            match &group.state {
                IssuanceState::Issued => writeln!(formatter, "    state         issued")?,
                IssuanceState::Ordering => writeln!(formatter, "    state         ordering")?,
                IssuanceState::Waiting { reason } => {
                    writeln!(formatter, "    state         waiting: {}", OneLine(reason))?;
                }
            }
            match &group.certificate {
                None => writeln!(formatter, "    certificate   none")?,
                Some(certificate) => {
                    let expires = if certificate.expired {
                        "expired"
                    } else {
                        "expires"
                    };
                    writeln!(
                        formatter,
                        "    certificate   {}, issued {}, {expires} {}",
                        certificate.key_type,
                        Utc(certificate.issued_at_unix_ms),
                        Utc(certificate.expires_at_unix_ms)
                    )?;
                    writeln!(formatter, "    issued by     {}", certificate.directory)?;
                    if certificate.names != group.names && !certificate.expired {
                        let names = certificate.names.join(", ");
                        writeln!(formatter, "    in use for    {names}")?;
                    }
                }
            }
            for out in &group.left_out {
                writeln!(
                    formatter,
                    "    left out      {}: {}",
                    out.name,
                    OneLine(&out.reason)
                )?;
                if let Some(until) = out.served_until_unix_ms {
                    let until = Utc(until);
                    writeln!(formatter, "                  still served until {until}")?;
                }
            }
            for DnsRecordToPublish { record, lacking } in &group.dns_records {
                writeln!(formatter, "    to publish    {record}")?;
                if group.dns_records_changed {
                    writeln!(
                        formatter,
                        "                  in the place of the one before, which is of no use any more"
                    )?;
                }
                match lacking.as_deref() {
                    None => writeln!(formatter, "                  not looked for yet")?,
                    Some([]) => writeln!(formatter, "                  every nameserver has it")?,
                    Some(lacking) => {
                        for lacking in lacking {
                            writeln!(formatter, "                  {}", OneLine(lacking))?;
                        }
                    }
                }
            }
            match &group.last_attempt {
                None => writeln!(formatter, "    last attempt  none")?,
                Some(attempt) => {
                    let at = Utc(attempt.at_unix_ms);
                    match &attempt.error {
                        None => writeln!(formatter, "    last attempt  {at}, succeeded")?,
                        Some(error) => writeln!(
                            formatter,
                            "    last attempt  {at}, no certificate: {}",
                            OneLine(error)
                        )?,
                    }
                }
            }
        }
        Ok(())
    }
}

/// The verification of a Hosted domain as the command prints it.
pub(crate) struct VerificationReport<'a>(pub(crate) &'a DomainVerification);

impl fmt::Display for VerificationReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "{}", Name(&self.0.domain))?;
        for check in &self.0.checks {
            let about = match check.subject {
                CheckSubject::MailExchanger => "MX of",
                CheckSubject::MailHost => "addresses of the mail host",
                CheckSubject::Address => "addresses of",
            };
            let (result, details) = match &check.outcome {
                CheckOutcome::Passed { found } => ("passed", vec![("found", found)]),
                CheckOutcome::Failed { found, publish } => {
                    ("failed", vec![("found", found), ("publish", publish)])
                }
                CheckOutcome::NotKnown { reason } => ("not known", vec![("reason", reason)]),
            };
            writeln!(formatter, "{result:<9}  {about} {}", check.name)?;
            for (what, text) in details {
                writeln!(formatter, "           {what:<7}  {}", OneLine(text))?;
            }
            let dnssec = match check.dnssec {
                DnssecState::Secure => "secure",
                DnssecState::Insecure => "insecure",
                DnssecState::NotKnown => "not known",
                DnssecState::Bogus => "bogus",
            };
            writeln!(formatter, "           DNSSEC   {dnssec}")?;
        }
        writeln!(
            formatter,
            "The host names are compared with the addresses of the mail host: confirm that these are the public addresses of this server."
        )?;
        writeln!(
            formatter,
            "not verified by this version, a later one does: {}",
            self.0.not_verified.join(", ")
        )
    }
}

/// Text from outside on one line of a terminal, its control characters
/// escaped.
struct OneLine<'a>(&'a str);

impl fmt::Display for OneLine<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.0.chars() {
            if character.is_control() {
                write!(formatter, "{}", character.escape_default())?;
            } else {
                write!(formatter, "{character}")?;
            }
        }
        Ok(())
    }
}

/// A status as the command prints it.
pub(crate) struct Report<'a>(pub(crate) &'a Status);

impl fmt::Display for Report<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.0;
        writeln!(formatter, "version            {}", status.version)?;
        writeln!(
            formatter,
            "uptime             {}",
            Uptime(status.uptime_seconds)
        )?;
        for database in &status.databases {
            let writer = match database.writer {
                WriterState::Serving => "open",
                WriterState::Stopped => "writer stopped",
            };
            writeln!(formatter, "{:<18} {writer}", database.name)?;
        }
        writeln!(
            formatter,
            "account databases  {} open",
            status.open_account_databases
        )?;
        writeln!(formatter, "open intents       {}", status.open_intents)?;
        writeln!(formatter, "internal failures  {}", status.internal_failures)
    }
}

/// The settings as the command lists them.
pub(crate) struct Settings<'a>(pub(crate) &'a [SettingView]);

impl fmt::Display for Settings<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for setting in self.0 {
            writeln!(formatter, "{} = {}", setting.key, setting.value)?;
            writeln!(formatter, "    {}", setting.reason)?;
            writeln!(
                formatter,
                "    {}, {}, default {}",
                setting.kind, setting.bounds, setting.default
            )?;
            for note in notes(setting) {
                writeln!(formatter, "    {note}")?;
            }
            if setting.needs_restart {
                writeln!(formatter, "    a change applies at the next start")?;
            }
            if setting.weakens_security {
                writeln!(
                    formatter,
                    "    a change can weaken the security of the server"
                )?;
            }
            if setting.public {
                writeln!(formatter, "    shown to visitors who are not signed in")?;
            }
            if setting.personal {
                writeln!(
                    formatter,
                    "    about a person: the audit log says that it changed, not its values"
                )?;
            }
        }
        Ok(())
    }
}

/// What the value of `setting` in use does not tell by itself.
pub(crate) fn notes(setting: &SettingView) -> Vec<String> {
    let refused = setting.refused.iter().map(|refusal| {
        format!(
            "the default is in use, because the value set before the start was refused: {refusal}"
        )
    });
    let pending = setting
        .at_next_start
        .iter()
        .map(|value| format!("the value set, {value}, applies at the next start"));
    refused.chain(pending).collect()
}

/// The answer to a change of the setting `key`.
pub(crate) struct Changed<'a> {
    pub(crate) key: &'a str,
    pub(crate) changed: SettingChanged,
}

impl fmt::Display for Changed<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = self.key;
        let at_next_start = match &self.changed {
            SettingChanged::Unchanged {
                value,
                at_next_start,
            } => {
                writeln!(formatter, "{key} is unchanged: {value}")?;
                at_next_start
            }
            SettingChanged::Changed {
                old,
                new,
                at_next_start,
            } => {
                writeln!(formatter, "{key}: {old} -> {new}")?;
                at_next_start
            }
        };
        if *at_next_start {
            writeln!(formatter, "it applies at the next start of the server")?;
        }
        Ok(())
    }
}

struct Uptime(u64);

impl fmt::Display for Uptime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (days, seconds) = (self.0 / 86_400, self.0 % 86_400);
        if days > 0 {
            write!(formatter, "{days}d ")?;
        }
        write!(
            formatter,
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_admin::{
        Alert, CertificateInUse, DatabaseStatus, DomainCheck, IssuanceAttempt, NameLeftOut,
        SettingSource,
    };

    use super::*;

    #[test]
    fn a_key_is_one_path_segment_whatever_was_typed() {
        for (key, segment) in [
            ("server.drain_deadline", "server.drain_deadline"),
            ("a/../b?c", "a%2F..%2Fb%3Fc"),
            ("\u{e9} %", "%C3%A9%20%25"),
        ] {
            assert_eq!(path_segment(key), segment);
        }
    }

    #[test]
    fn a_list_shows_what_each_setting_entails() {
        let plain = SettingView {
            key: "a.plain".to_owned(),
            reason: "the tests".to_owned(),
            kind: "duration".to_owned(),
            value: "3s".to_owned(),
            default: "1500ms".to_owned(),
            bounds: "from 1s to 30s".to_owned(),
            source: SettingSource::Stored,
            refused: None,
            at_next_start: None,
            needs_restart: false,
            weakens_security: false,
            public: false,
            personal: false,
        };
        let marked = SettingView {
            key: "a.marked".to_owned(),
            source: SettingSource::Default,
            at_next_start: Some("9s".to_owned()),
            needs_restart: true,
            weakens_security: true,
            public: true,
            personal: true,
            ..plain.clone()
        };
        let refused = SettingView {
            key: "a.refused".to_owned(),
            source: SettingSource::DefaultForRefused,
            refused: Some("why".to_owned()),
            ..plain.clone()
        };
        let described = "\x20   the tests\n\x20   duration, from 1s to 30s, default 1500ms\n";
        assert_eq!(
            Settings(&[plain, marked, refused]).to_string(),
            format!(
                "a.plain = 3s\n{described}\
                 a.marked = 3s\n{described}\
                 \x20   the value set, 9s, applies at the next start\n\
                 \x20   a change applies at the next start\n\
                 \x20   a change can weaken the security of the server\n\
                 \x20   shown to visitors who are not signed in\n\
                 \x20   about a person: the audit log says that it changed, not its values\n\
                 a.refused = 3s\n{described}\
                 \x20   the default is in use, because the value set before the start was \
                 refused: why\n"
            )
        );
    }

    #[test]
    fn a_change_tells_when_it_applies() {
        let shown = |changed| {
            Changed {
                key: "a.key",
                changed,
            }
            .to_string()
        };
        let changed = |at_next_start| SettingChanged::Changed {
            old: "1".to_owned(),
            new: "2".to_owned(),
            at_next_start,
        };
        assert_eq!(shown(changed(false)), "a.key: 1 -> 2\n");
        assert_eq!(
            shown(changed(true)),
            "a.key: 1 -> 2\nit applies at the next start of the server\n"
        );
        let unchanged = |at_next_start| SettingChanged::Unchanged {
            value: "2".to_owned(),
            at_next_start,
        };
        assert_eq!(shown(unchanged(false)), "a.key is unchanged: 2\n");
        assert_eq!(
            shown(unchanged(true)),
            "a.key is unchanged: 2\nit applies at the next start of the server\n"
        );
    }

    #[test]
    fn alerts_are_printed_with_their_times() {
        let alert = |text: &str, cleared_at_unix_ms| Alert {
            kind: "op-log-growth".to_owned(),
            subject: "global.db".to_owned(),
            text: text.to_owned(),
            raised_at_unix_ms: 1_796_515_200_000,
            cleared_at_unix_ms,
        };
        let list = AlertList {
            alerts: vec![
                alert("it lasts\nopen", None),
                alert("it ended", Some(1_796_518_861_000)),
            ],
            omitted: 3,
        };
        assert_eq!(
            AlertReport(&list).to_string(),
            "open     raised 2026-12-06 00:00:00 UTC\n\
             \x20        it lasts\\nopen\n\
             cleared  raised 2026-12-06 00:00:00 UTC  cleared 2026-12-06 01:01:01 UTC\n\
             \x20        it ended\n\
             3 older cleared alerts not shown\n"
        );
        let none = AlertList {
            alerts: Vec::new(),
            omitted: 0,
        };
        assert_eq!(AlertReport(&none).to_string(), "no alerts\n");
    }

    #[test]
    fn the_dns_report_says_why_validation_is_unavailable() {
        let unavailable = DnsStatus {
            validation: DnsValidation::Unavailable {
                reason: "no nameserver".to_owned(),
            },
            checked_at_unix_ms: None,
        };
        assert_eq!(
            DnsReport(&unavailable).to_string(),
            "DNSSEC validation  unavailable, DANE is disabled\n\
             reason             no nameserver\n\
             last check         none yet\n"
        );
        let available = DnsStatus {
            validation: DnsValidation::Available,
            checked_at_unix_ms: Some(1_796_515_200_000),
        };
        assert_eq!(
            DnsReport(&available).to_string(),
            "DNSSEC validation  available\n\
             last check         2026-12-06 00:00:00 UTC\n"
        );
    }

    fn name(name: &str, unicode: Option<&str>) -> NameView {
        NameView {
            name: name.to_owned(),
            unicode: unicode.map(str::to_owned),
        }
    }

    fn account(address: &str, unicode: Option<&str>, state: AccountState) -> AccountSummary {
        AccountSummary {
            id: "an-id".to_owned(),
            address: AddressView {
                address: address.to_owned(),
                unicode: unicode.map(str::to_owned),
            },
            state,
            store_ready: true,
        }
    }

    #[test]
    fn accounts_are_listed_and_shown() {
        let unicode = Some("u@b\u{fc}cher.example");
        let closed = account("u@xn--bcher-kva.example", unicode, AccountState::Closed);
        let list = [
            account("a@example.org", None, AccountState::Active),
            account("b@example.org", None, AccountState::Suspended),
            closed.clone(),
        ];
        assert_eq!(
            Accounts(&list).to_string(),
            "an-id  active     a@example.org\n\
             an-id  suspended  b@example.org\n\
             an-id  closed     u@xn--bcher-kva.example (u@b\u{fc}cher.example)\n"
        );
        assert_eq!(Accounts(&[]).to_string(), "no accounts\n");
        let mut view = AccountView {
            account: closed.clone(),
            closed_at_unix_ms: Some(1_796_515_200_000),
            quota_bytes: Some(42),
            send_as: vec![list[0].address.clone(), list[1].address.clone()],
        };
        assert_eq!(
            AccountReport(&view).to_string(),
            "address  u@xn--bcher-kva.example (u@b\u{fc}cher.example)\n\
             id       an-id\n\
             state    closed since 2026-12-06 00:00:00 UTC\n\
             quota    42 bytes\n\
             send as  a@example.org\n\
             send as  b@example.org\n"
        );
        let without_store = AccountSummary {
            store_ready: false,
            ..list[0].clone()
        };
        assert_eq!(
            Accounts(std::slice::from_ref(&without_store)).to_string(),
            format!("an-id  active     a@example.org: {NO_STORE_YET}\n")
        );
        view.account = without_store;
        let shown = AccountReport(&view).to_string();
        assert!(
            shown.contains(&format!("\nstore    {NO_STORE_YET}\n")),
            "{shown}"
        );
        view.account = list[0].clone();
        view.closed_at_unix_ms = None;
        view.quota_bytes = None;
        view.send_as.clear();
        assert_eq!(
            AccountReport(&view).to_string(),
            "address  a@example.org\nid       an-id\nstate    active\nquota    none\n"
        );
    }

    #[test]
    fn domains_are_listed_in_both_their_forms() {
        let domains = [
            DomainView {
                domain: name("example.org", None),
                host_names: vec![name("imap.example.org", None)],
                postmaster_account: Some(account("a@example.org", None, AccountState::Active)),
                mta_sts_mode: "enforce".to_owned(),
            },
            DomainView {
                domain: name("xn--bcher-kva.example", Some("b\u{fc}cher.example")),
                host_names: Vec::new(),
                postmaster_account: None,
                mta_sts_mode: "testing".to_owned(),
            },
            DomainView {
                domain: name("example.net", None),
                host_names: Vec::new(),
                postmaster_account: Some(account("b@example.org", None, AccountState::Closed)),
                mta_sts_mode: "testing".to_owned(),
            },
        ];
        assert_eq!(
            Domains(&domains).to_string(),
            "example.org\n\
             \x20   MTA-STS mode enforce\n\
             \x20   client host name imap.example.org\n\
             \x20   postmaster account a@example.org\n\
             xn--bcher-kva.example (b\u{fc}cher.example)\n\
             \x20   MTA-STS mode testing\n\
             \x20   no postmaster account: its postmaster and abuse addresses refuse mail for now\n\
             example.net\n\
             \x20   MTA-STS mode testing\n\
             \x20   postmaster account b@example.org, closed: its postmaster and abuse addresses \
             refuse mail for now\n"
        );
        assert_eq!(Domains(&[]).to_string(), "no Hosted domains\n");
        assert_eq!(
            DomainAdded(&domains[1].domain).to_string(),
            "Hosted domain xn--bcher-kva.example (b\u{fc}cher.example) added\n\
             `tabellarius admin domain verify xn--bcher-kva.example` checks its MX record and \
             the addresses of its host names\n"
        );
    }

    #[test]
    fn a_verification_shows_each_check_and_what_it_did_not_look_at() {
        let check = |subject, name: &str, dnssec, outcome| DomainCheck {
            subject,
            name: name.to_owned(),
            dnssec,
            outcome,
        };
        let verification = DomainVerification {
            domain: name("example.org", None),
            passed: false,
            checks: vec![
                check(
                    CheckSubject::MailExchanger,
                    "example.org",
                    DnssecState::Secure,
                    CheckOutcome::Passed {
                        found: "MX 10 mail.example.com.".to_owned(),
                    },
                ),
                check(
                    CheckSubject::MailHost,
                    "mail.example.com",
                    DnssecState::Bogus,
                    CheckOutcome::Failed {
                        found: "a\nb".to_owned(),
                        publish: "that".to_owned(),
                    },
                ),
                check(
                    CheckSubject::Address,
                    "mta-sts.example.org",
                    DnssecState::NotKnown,
                    CheckOutcome::NotKnown {
                        reason: "why".to_owned(),
                    },
                ),
                check(
                    CheckSubject::Address,
                    "autoconfig.example.org",
                    DnssecState::Insecure,
                    CheckOutcome::Passed {
                        found: "192.0.2.1".to_owned(),
                    },
                ),
            ],
            not_verified: vec!["ONE".to_owned(), "TWO".to_owned()],
        };
        assert_eq!(
            VerificationReport(&verification).to_string(),
            "example.org\n\
             passed     MX of example.org\n\
             \x20          found    MX 10 mail.example.com.\n\
             \x20          DNSSEC   secure\n\
             failed     addresses of the mail host mail.example.com\n\
             \x20          found    a\\nb\n\
             \x20          publish  that\n\
             \x20          DNSSEC   bogus\n\
             not known  addresses of mta-sts.example.org\n\
             \x20          reason   why\n\
             \x20          DNSSEC   not known\n\
             passed     addresses of autoconfig.example.org\n\
             \x20          found    192.0.2.1\n\
             \x20          DNSSEC   insecure\n\
             The host names are compared with the addresses of the mail host: confirm that these \
             are the public addresses of this server.\n\
             not verified by this version, a later one does: ONE, TWO\n"
        );
    }

    #[test]
    fn the_certificates_are_printed_with_what_they_lack() {
        let missing = CertificateGroup {
            group: "the server".to_owned(),
            names: vec!["mail.example.com".to_owned()],
            certificate: None,
            left_out: Vec::new(),
            dns_records: vec![
                DnsRecordToPublish {
                    record: "_acme-challenge.mail.example.com. 300 IN TXT \"x\"".to_owned(),
                    lacking: Some(vec!["ns1 has\nnone".to_owned(), "ns2 is silent".to_owned()]),
                },
                DnsRecordToPublish {
                    record: "_acme-challenge.b.example.com. 300 IN TXT \"y\"".to_owned(),
                    lacking: Some(Vec::new()),
                },
            ],
            dns_records_changed: false,
            state: IssuanceState::Waiting {
                reason: "it lasts\nstill".to_owned(),
            },
            last_attempt: None,
        };
        let partial = CertificateGroup {
            group: "example.org".to_owned(),
            names: vec!["a.example.org".to_owned(), "b.example.org".to_owned()],
            certificate: Some(CertificateInUse {
                names: vec!["a.example.org".to_owned()],
                key_type: "ecdsa-p256".to_owned(),
                directory: "https://ca.example.com/directory".to_owned(),
                issued_at_unix_ms: 1_796_515_200_000,
                expires_at_unix_ms: 1_796_518_861_000,
                expired: false,
            }),
            left_out: vec![NameLeftOut {
                name: "b.example.org".to_owned(),
                reason: "no address".to_owned(),
                served_until_unix_ms: Some(1_796_515_200_000),
            }],
            dns_records: Vec::new(),
            dns_records_changed: false,
            state: IssuanceState::Ordering,
            last_attempt: Some(IssuanceAttempt {
                at_unix_ms: 1_796_518_861_000,
                error: Some("refused\r".to_owned()),
            }),
        };
        let issued = CertificateGroup {
            names: vec!["a.example.org".to_owned()],
            left_out: Vec::new(),
            state: IssuanceState::Issued,
            last_attempt: Some(IssuanceAttempt {
                at_unix_ms: 1_796_515_200_000,
                error: None,
            }),
            ..partial.clone()
        };
        let mut expired = issued.clone();
        expired.certificate.as_mut().expect("one").expired = true;
        expired.dns_records = vec![DnsRecordToPublish {
            record: "_acme-challenge.a.example.org. 300 IN TXT \"z\"".to_owned(),
            lacking: None,
        }];
        expired.dns_records_changed = true;
        assert_eq!(
            CertificateReport(&[missing, partial, issued, expired]).to_string(),
            "the server\n\
             \x20   names         mail.example.com\n\
             \x20   state         waiting: it lasts\\nstill\n\
             \x20   certificate   none\n\
             \x20   to publish    _acme-challenge.mail.example.com. 300 IN TXT \"x\"\n\
             \x20                 ns1 has\\nnone\n\
             \x20                 ns2 is silent\n\
             \x20   to publish    _acme-challenge.b.example.com. 300 IN TXT \"y\"\n\
             \x20                 every nameserver has it\n\
             \x20   last attempt  none\n\
             example.org\n\
             \x20   names         a.example.org, b.example.org\n\
             \x20   state         ordering\n\
             \x20   certificate   ecdsa-p256, issued 2026-12-06 00:00:00 UTC, expires 2026-12-06 01:01:01 UTC\n\
             \x20   issued by     https://ca.example.com/directory\n\
             \x20   in use for    a.example.org\n\
             \x20   left out      b.example.org: no address\n\
             \x20                 still served until 2026-12-06 00:00:00 UTC\n\
             \x20   last attempt  2026-12-06 01:01:01 UTC, no certificate: refused\\r\n\
             example.org\n\
             \x20   names         a.example.org\n\
             \x20   state         issued\n\
             \x20   certificate   ecdsa-p256, issued 2026-12-06 00:00:00 UTC, expires 2026-12-06 01:01:01 UTC\n\
             \x20   issued by     https://ca.example.com/directory\n\
             \x20   last attempt  2026-12-06 00:00:00 UTC, succeeded\n\
             example.org\n\
             \x20   names         a.example.org\n\
             \x20   state         issued\n\
             \x20   certificate   ecdsa-p256, issued 2026-12-06 00:00:00 UTC, expired 2026-12-06 01:01:01 UTC\n\
             \x20   issued by     https://ca.example.com/directory\n\
             \x20   to publish    _acme-challenge.a.example.org. 300 IN TXT \"z\"\n\
             \x20                 in the place of the one before, which is of no use any more\n\
             \x20                 not looked for yet\n\
             \x20   last attempt  2026-12-06 00:00:00 UTC, succeeded\n"
        );
    }

    #[test]
    fn a_report_shows_every_field() {
        let status = Status {
            version: "1.2.3".to_owned(),
            uptime_seconds: 2 * 86_400 + 3 * 3600 + 4 * 60 + 5,
            databases: vec![
                DatabaseStatus {
                    name: "global.db".to_owned(),
                    writer: WriterState::Serving,
                },
                DatabaseStatus {
                    name: "queue.db".to_owned(),
                    writer: WriterState::Stopped,
                },
            ],
            open_account_databases: 6,
            open_intents: 7,
            internal_failures: 8,
        };
        assert_eq!(
            Report(&status).to_string(),
            "version            1.2.3\n\
             uptime             2d 03:04:05\n\
             global.db          open\n\
             queue.db           writer stopped\n\
             account databases  6 open\n\
             open intents       7\n\
             internal failures  8\n"
        );
    }
}
