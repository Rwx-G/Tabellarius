//! The client side of the admin socket: what `tabellarius admin` runs. It
//! talks to the server and never opens a store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tabellarius_admin::{
    ACCOUNTS_PATH, ACTIVATION_PATH, AFTER_PARAMETER, ALERTS_PATH, ALIASES_PATH, API_PREFIX,
    APP_PASSWORDS_SEGMENT, AUDIT_VERIFY_PATH, AccountAddition, AccountChange, AccountChangeRequest,
    AccountChanged, AccountCreated, AccountPage, AccountState, AccountSummary, AccountView,
    Activated, Activation, AddressView, AlertList, AliasAddition, AliasChanged, AliasPage,
    AliasSummary, AliasTargetAddition, AliasView, AppPasswordAddition, AppPasswordCreated,
    AppPasswordList, AppPasswordRevoked, AppPasswordView, AuditVerification, BOUNCE_KEYS_PATH,
    BOUNCE_KEYS_ROTATE_PATH, BounceKeyList, BounceKeyRotation, CATCH_ALL_SEGMENT,
    CERTIFICATES_PATH, CHANGES_SEGMENT, CLOCK_PATH, CatchAllChoice, CatchAllChosen,
    CertificateGroup, CertificatePage, CheckOutcome, CheckSubject, ClockReset, ClockStatus,
    DELIVERY_RECORDS_PATH, DKIM_CONFIRM_SEGMENT, DKIM_DISCARD_SEGMENT, DKIM_PATH,
    DKIM_ROTATE_SEGMENT, DKIM_SEGMENT, DOMAINS_PATH, DeliveryList, DeliveryRecordView,
    DeliverySearch, DkimConfirmation, DkimKeyChange, DkimKeyList, DkimKeyPage, DkimKeyView,
    DnsRecordToPublish, DnssecState, DomainAddition, DomainPage, DomainVerification, DomainView,
    HOST_NAMES_SEGMENT, IssuanceState, IssuedLink, KeyOutcome, LABELING_LINK_PATH,
    LabelingLinkMade, LabelingLinkRequest, Leading, LearningForgotten, LearningRemoval, Listed,
    MTA_STS_MODE_SEGMENT, MessageName, MetricPage, MetricQuery, MistakeList, MistakeQuery,
    MtaStsModeChange, MtaStsModeSet, NameAddition, NameView, OUTBOUND_DISABLE_PATH,
    OUTBOUND_ENABLE_PATH, OUTBOUND_PATH, OutboundDisabled, OutboundDisabling, OutboundEnabled,
    OutboundEnabling, OutboundStatus, PASSWORD_RESET_SEGMENT, POSTMASTER_SEGMENT, PasswordReset,
    PasswordResetIssued, PostmasterChoice, PostmasterChosen, REPUTATION_KEYS_PATH,
    REPUTATION_SERVICES_PATH, REPUTATION_TESTS_PATH, RejectionList, RejectionSearch, Removal,
    ReputationKeyChange, ReputationKeyChanged, ReputationTest, SENDING_IDENTITIES_PATH,
    SENDING_SECRETS_SEGMENT, SETTINGS_PATH, SHADOW_PATH, SHADOW_REPORT_PATH, SPAM_LEARNING_SEGMENT,
    SPAM_METRIC_PATH, SPAM_MISTAKES_SEGMENT, SPAM_REJECTIONS_PATH, SPAM_TEXTS_PATH,
    SPAM_VERDICTS_SEGMENT, STATUS_PATH, SUPPRESSIONS_SEGMENT, SendingCredentialAddition,
    SendingCredentialCreated, SendingCredentialList, SendingCredentialRevoked,
    SendingCredentialView, SendingIdentityAddition, SendingIdentityChange,
    SendingIdentityChangeRequest, SendingIdentityChanged, SendingIdentityDeleted,
    SendingIdentitySummary, SendingIdentityView, ServiceView, SettingChange, SettingChanged,
    SettingView, ShadowEnd, ShadowEnding, ShadowStatus, SpamTextAddition, SpamTextList,
    SpamTextView, StandingView, Status, SuppressionList, SuppressionRemoval, SuppressionRemoved,
    SuppressionSearch, TARGETS_SEGMENT, UseView, VERIFICATION_SEGMENT, VerdictList, VerdictQuery,
    WriterState,
};
use tabellarius_spam::TextHash;
use tabellarius_types::address::Address;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, ADMIN_REQUEST_TIMEOUT, DELIVERIES_PER_PAGE,
};
use tabellarius_types::sending::SendingIdentityName;
use tabellarius_types::text::is_one_line;
use tabellarius_types::utc::Utc;
use tokio::net::UnixStream;
use zeroize::Zeroizing;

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
        self.call(Method::GET, STATUS_PATH, Bytes::new())
    }

    /// Every setting of the server.
    pub(crate) fn settings(&self) -> Result<Vec<SettingView>, ClientError> {
        self.call(Method::GET, SETTINGS_PATH, Bytes::new())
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
        self.call(Method::GET, AUDIT_VERIFY_PATH, Bytes::new())
    }

    /// The alerts of the server.
    pub(crate) fn alerts(&self) -> Result<AlertList, ClientError> {
        self.call(Method::GET, ALERTS_PATH, Bytes::new())
    }

    /// How the server resolves names.
    pub(crate) fn dns_status(&self) -> Result<DnsStatus, ClientError> {
        self.call(Method::GET, DNS_STATUS_PATH, Bytes::new())
    }

    /// The names of the server by certificate, page after page.
    pub(crate) fn certificates(&self) -> Result<Vec<CertificateGroup>, ClientError> {
        let mut groups = Vec::new();
        let mut path = CERTIFICATES_PATH.to_owned();
        loop {
            let page: CertificatePage = self.call(Method::GET, &path, Bytes::new())?;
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
            let page: DomainPage = self.call(Method::GET, &path, Bytes::new())?;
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

    /// Makes the account at `account` the Catch-all of the Hosted domain
    /// `domain` for `reason`.
    pub(crate) fn set_catch_all(
        &self,
        domain: &str,
        account: &str,
        reason: Option<&str>,
    ) -> Result<CatchAllChosen, ClientError> {
        let choice = CatchAllChoice {
            account: account.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{CATCH_ALL_SEGMENT}", domain_path(domain));
        self.send(Method::PUT, &path, &choice)
    }

    /// Takes the Catch-all of the Hosted domain `domain` away for `reason`.
    pub(crate) fn clear_catch_all(
        &self,
        domain: &str,
        reason: Option<&str>,
    ) -> Result<CatchAllChosen, ClientError> {
        let path = format!("{}/{CATCH_ALL_SEGMENT}", domain_path(domain));
        self.remove(&path, reason)
    }

    /// The Aliases, page after page, in the order of their addresses.
    pub(crate) fn aliases(&self) -> Result<Vec<AliasSummary>, ClientError> {
        let mut aliases = Vec::new();
        let mut path = ALIASES_PATH.to_owned();
        loop {
            let page: AliasPage = self.call(Method::GET, &path, Bytes::new())?;
            aliases.extend(page.aliases);
            let Some(next) = page.next else {
                aliases.sort_by(|one, other| one.address.address.cmp(&other.address.address));
                return Ok(aliases);
            };
            path = format!("{ALIASES_PATH}?{AFTER_PARAMETER}={next}");
        }
    }

    /// The Alias at `address`.
    pub(crate) fn alias(&self, address: &str) -> Result<AliasView, ClientError> {
        self.call(Method::GET, &alias_path(address), Bytes::new())
    }

    /// Creates an Alias at `address` that leads to `targets`, for `reason`.
    pub(crate) fn create_alias(
        &self,
        address: &str,
        targets: &[String],
        reason: Option<&str>,
    ) -> Result<AliasChanged, ClientError> {
        let addition = AliasAddition {
            address: stored_form(address),
            targets: targets.iter().map(|target| stored_form(target)).collect(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, ALIASES_PATH, &addition)
    }

    /// Makes the Alias at `address` lead to the account at `target` too, for
    /// `reason`.
    pub(crate) fn add_alias_target(
        &self,
        address: &str,
        target: &str,
        reason: Option<&str>,
    ) -> Result<AliasChanged, ClientError> {
        let addition = AliasTargetAddition {
            account: target.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{TARGETS_SEGMENT}", alias_path(address));
        self.send(Method::POST, &path, &addition)
    }

    /// Makes the Alias at `address` lead to the account at `target` no
    /// longer, for `reason`.
    pub(crate) fn remove_alias_target(
        &self,
        address: &str,
        target: &str,
        reason: Option<&str>,
    ) -> Result<AliasChanged, ClientError> {
        let target = path_segment(target);
        let path = format!("{}/{TARGETS_SEGMENT}/{target}", alias_path(address));
        self.remove(&path, reason)
    }

    /// Deletes the Alias at `address` for `reason`.
    pub(crate) fn delete_alias(
        &self,
        address: &str,
        reason: Option<&str>,
    ) -> Result<AliasChanged, ClientError> {
        self.remove(&alias_path(address), reason)
    }

    /// The accounts, page after page, in the order of their addresses.
    pub(crate) fn accounts(&self) -> Result<Vec<AccountSummary>, ClientError> {
        let mut accounts = Vec::new();
        let mut path = ACCOUNTS_PATH.to_owned();
        loop {
            let page: AccountPage = self.call(Method::GET, &path, Bytes::new())?;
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
        self.call(Method::GET, &account_path(address), Bytes::new())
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

    /// Has a new Activation link issued for the account at `address`, for
    /// `reason`, and its password revoked if `revoke_password`.
    pub(crate) fn reset_password(
        &self,
        address: &str,
        revoke_password: bool,
        reason: Option<&str>,
    ) -> Result<PasswordResetIssued, ClientError> {
        let request = PasswordReset {
            reason: reason.map(str::to_owned),
            revoke_password,
        };
        let path = format!("{}/{PASSWORD_RESET_SEGMENT}", account_path(address));
        self.send(Method::POST, &path, &request)
    }

    /// Creates an App password of the account at `address` that `label` names
    /// and that opens `scopes`, for `reason`.
    pub(crate) fn create_app_password(
        &self,
        address: &str,
        label: &str,
        scopes: &[String],
        reason: Option<&str>,
    ) -> Result<AppPasswordCreated, ClientError> {
        let addition = AppPasswordAddition {
            label: label.to_owned(),
            scopes: scopes.to_vec(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, &app_passwords_path(address), &addition)
    }

    /// The App passwords of the account at `address`.
    pub(crate) fn app_passwords(&self, address: &str) -> Result<AppPasswordList, ClientError> {
        self.call(Method::GET, &app_passwords_path(address), Bytes::new())
    }

    /// Revokes the App password `id` of the account at `address` for `reason`.
    pub(crate) fn revoke_app_password(
        &self,
        address: &str,
        id: &str,
        reason: Option<&str>,
    ) -> Result<AppPasswordRevoked, ClientError> {
        let path = format!("{}/{}", app_passwords_path(address), path_segment(id));
        self.remove(&path, reason)
    }

    /// Creates the Sending identity `addition` asks for.
    pub(crate) fn create_sending_identity(
        &self,
        addition: &SendingIdentityAddition,
    ) -> Result<SendingIdentityView, ClientError> {
        self.send(Method::POST, SENDING_IDENTITIES_PATH, addition)
    }

    /// The Sending identities.
    pub(crate) fn sending_identities(&self) -> Result<Vec<SendingIdentitySummary>, ClientError> {
        self.call(Method::GET, SENDING_IDENTITIES_PATH, Bytes::new())
    }

    /// The Sending identity `name`.
    pub(crate) fn sending_identity(&self, name: &str) -> Result<SendingIdentityView, ClientError> {
        self.call(Method::GET, &sending_identity_path(name), Bytes::new())
    }

    /// Makes `change` to the Sending identity `name`, for `reason`.
    pub(crate) fn change_sending_identity(
        &self,
        name: &str,
        change: SendingIdentityChange,
        reason: Option<&str>,
    ) -> Result<SendingIdentityChanged, ClientError> {
        let request = SendingIdentityChangeRequest {
            change,
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{CHANGES_SEGMENT}", sending_identity_path(name));
        self.send(Method::POST, &path, &request)
    }

    /// Deletes the Sending identity `name` for `reason`.
    pub(crate) fn delete_sending_identity(
        &self,
        name: &str,
        reason: Option<&str>,
    ) -> Result<SendingIdentityDeleted, ClientError> {
        self.remove(&sending_identity_path(name), reason)
    }

    /// Creates a credential of the Sending identity `name` that `label` names,
    /// for `reason`.
    pub(crate) fn create_sending_credential(
        &self,
        name: &str,
        label: &str,
        reason: Option<&str>,
    ) -> Result<SendingCredentialCreated, ClientError> {
        let addition = SendingCredentialAddition {
            label: label.to_owned(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, &sending_secrets_path(name), &addition)
    }

    /// The credentials of the Sending identity `name`.
    pub(crate) fn sending_credentials(
        &self,
        name: &str,
    ) -> Result<SendingCredentialList, ClientError> {
        self.call(Method::GET, &sending_secrets_path(name), Bytes::new())
    }

    /// Revokes the credential `id` of the Sending identity `name` for `reason`.
    pub(crate) fn revoke_sending_credential(
        &self,
        name: &str,
        id: &str,
        reason: Option<&str>,
    ) -> Result<SendingCredentialRevoked, ClientError> {
        let path = format!("{}/{}", sending_secrets_path(name), path_segment(id));
        self.remove(&path, reason)
    }

    /// What `search` finds on the Suppression list of the Sending identity
    /// `name`: the first page with a recipient, which is the last page when
    /// there is none.
    pub(crate) fn suppressions(
        &self,
        name: &str,
        mut search: SuppressionSearch,
    ) -> Result<SuppressionList, ClientError> {
        let path = suppressions_path(name);
        loop {
            let page: SuppressionList = self.send(Method::POST, &path, &search)?;
            if page.next.is_none() || !page.suppressions.is_empty() {
                return Ok(page);
            }
            search.after = page.next;
        }
    }

    /// Takes `recipient` off the Suppression list of the Sending identity
    /// `name` for `reason`.
    pub(crate) fn remove_suppression(
        &self,
        name: &str,
        recipient: &str,
        reason: Option<&str>,
    ) -> Result<SuppressionRemoved, ClientError> {
        let removal = SuppressionRemoval {
            recipient: recipient.to_owned(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::DELETE, &suppressions_path(name), &removal)
    }

    /// The id of the Sending identity `name`; none when there is no such one.
    pub(crate) fn sending_identity_id(&self, name: &str) -> Result<Option<String>, ClientError> {
        let Ok(name) = SendingIdentityName::parse_typed(name) else {
            return Ok(None);
        };
        let all = self.sending_identities()?.into_iter();
        let mut named = all.filter(|identity| identity.name == name.as_str());
        Ok(named.next().map(|identity| identity.id))
    }

    /// The Delivery records `search` finds: as many as a page has or a few more, or
    /// all that are left.
    pub(crate) fn deliveries(&self, search: DeliverySearch) -> Result<DeliveryList, ClientError> {
        collected(search, |search| {
            self.send(Method::POST, DELIVERY_RECORDS_PATH, search)
        })
    }

    /// The Delivery record `id` with all its steps.
    pub(crate) fn delivery(&self, id: DeliveryId) -> Result<DeliveryRecordView, ClientError> {
        let path = format!("{DELIVERY_RECORDS_PATH}/{id}");
        let mut record: DeliveryRecordView = self.call(Method::GET, &path, Bytes::new())?;
        while let Some(next) = record.next.take() {
            let path = format!("{path}?{AFTER_PARAMETER}={next}");
            let page: DeliveryRecordView = self.call(Method::GET, &path, Bytes::new())?;
            record.steps.extend(page.steps);
            record.next = page.next;
        }
        Ok(record)
    }

    /// Sets `password` for the account that `link` is of.
    pub(crate) fn activate(&self, link: &str, password: &str) -> Result<Activated, ClientError> {
        let request = Activation {
            link: link.to_owned().into(),
            password: password.to_owned().into(),
        };
        self.send(Method::POST, ACTIVATION_PATH, &request)
    }

    /// Sets `key`, the key of `provider`, for `reason`.
    pub(crate) fn set_reputation_key(
        &self,
        provider: &str,
        key: &str,
        reason: Option<&str>,
    ) -> Result<ReputationKeyChanged, ClientError> {
        let change = ReputationKeyChange {
            key: key.to_owned().into(),
            reason: reason.map(str::to_owned),
        };
        let path = format!("{REPUTATION_KEYS_PATH}/{}", path_segment(provider));
        self.send(Method::PUT, &path, &change)
    }

    /// Removes the key of `provider` for `reason`.
    pub(crate) fn remove_reputation_key(
        &self,
        provider: &str,
        reason: Option<&str>,
    ) -> Result<ReputationKeyChanged, ClientError> {
        let path = format!("{REPUTATION_KEYS_PATH}/{}", path_segment(provider));
        self.remove(&path, reason)
    }

    /// The reputation services as they stand.
    pub(crate) fn reputation_services(&self) -> Result<Vec<ServiceView>, ClientError> {
        self.call(Method::GET, REPUTATION_SERVICES_PATH, Bytes::new())
    }

    /// Has the reputation service named `service` tested now, or every one that
    /// is on.
    pub(crate) fn test_reputation(
        &self,
        service: Option<&str>,
    ) -> Result<Vec<ServiceView>, ClientError> {
        let test = ReputationTest {
            service: service.map(str::to_owned),
        };
        self.send(Method::POST, REPUTATION_TESTS_PATH, &test)
    }

    /// Why the messages of the account at `address` that `message` names are
    /// where they are, asked for `reason`.
    pub(crate) fn spam_verdicts(
        &self,
        address: &str,
        message: MessageName,
        reason: Option<&str>,
    ) -> Result<VerdictList, ClientError> {
        let query = VerdictQuery {
            message,
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{SPAM_VERDICTS_SEGMENT}", account_path(address));
        self.send(Method::POST, &path, &query)
    }

    /// Has the account at `address` forget what the spam filter learned there, or only
    /// what it learned from obvious spam, for `reason`.
    pub(crate) fn forget_spam_learning(
        &self,
        address: &str,
        only_obvious: bool,
        reason: Option<&str>,
    ) -> Result<LearningForgotten, ClientError> {
        let removal = LearningRemoval {
            only_obvious,
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{SPAM_LEARNING_SEGMENT}", account_path(address));
        self.send(Method::DELETE, &path, &removal)
    }

    /// How often the spam filter was wrong for every account `query` is about, page
    /// after page.
    pub(crate) fn spam_metric(&self, mut query: MetricQuery) -> Result<MetricPage, ClientError> {
        let mut whole: MetricPage = self.send(Method::POST, SPAM_METRIC_PATH, &query)?;
        while let Some(next) = whole.next.take() {
            query.after = Some(next);
            // The weeks of the first page, should one end meanwhile.
            query.from_unix_ms = Some(whole.weeks.first_unix_ms);
            query.to_unix_ms = Some(whole.weeks.last_unix_ms);
            let page: MetricPage = self.send(Method::POST, SPAM_METRIC_PATH, &query)?;
            whole.accounts.extend(page.accounts);
            whole.next = page.next;
        }
        Ok(whole)
    }

    /// The messages of the account at `address` it was wrong about.
    pub(crate) fn spam_mistakes(
        &self,
        address: &str,
        query: &MistakeQuery,
    ) -> Result<MistakeList, ClientError> {
        let path = format!("{}/{SPAM_MISTAKES_SEGMENT}", account_path(address));
        self.send(Method::POST, &path, query)
    }

    /// The refusals of the spam filter that `search` finds: the first page
    /// with one of them, which is the last page when there is none.
    pub(crate) fn spam_rejections(
        &self,
        mut search: RejectionSearch,
    ) -> Result<RejectionList, ClientError> {
        loop {
            let page: RejectionList = self.send(Method::POST, SPAM_REJECTIONS_PATH, &search)?;
            if page.next.is_none() || !page.rejections.is_empty() {
                return Ok(page);
            }
            search.after = page.next;
        }
    }

    /// The texts the spam filter knows again.
    pub(crate) fn spam_texts(&self) -> Result<SpamTextList, ClientError> {
        self.call(Method::GET, SPAM_TEXTS_PATH, Bytes::new())
    }

    /// Puts the text of `hash` on this list for `reason`.
    pub(crate) fn add_spam_text(
        &self,
        hash: TextHash,
        reason: Option<&str>,
    ) -> Result<SpamTextView, ClientError> {
        let addition = SpamTextAddition {
            hash: hash.to_string(),
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, SPAM_TEXTS_PATH, &addition)
    }

    /// Takes the text of `hash` off this list for `reason`.
    pub(crate) fn remove_spam_text(
        &self,
        hash: TextHash,
        reason: Option<&str>,
    ) -> Result<SpamTextView, ClientError> {
        self.remove(&format!("{SPAM_TEXTS_PATH}/{hash}"), reason)
    }

    /// How the Shadow mode stands.
    pub(crate) fn shadow(&self) -> Result<ShadowStatus, ClientError> {
        self.call(Method::GET, SHADOW_PATH, Bytes::new())
    }

    /// How it stands, with what the labels show.
    pub(crate) fn shadow_report(&self) -> Result<ShadowStatus, ClientError> {
        self.call(Method::POST, SHADOW_REPORT_PATH, Bytes::new())
    }

    /// Makes a link that opens the sample of the Shadow mode in a browser.
    pub(crate) fn labeling_link(&self) -> Result<LabelingLinkMade, ClientError> {
        let request = LabelingLinkRequest {};
        self.send(Method::POST, LABELING_LINK_PATH, &request)
    }

    /// Ends the Shadow mode for `reason`, though its sample cannot be read when
    /// `may_be_lost`.
    pub(crate) fn end_shadow(
        &self,
        may_be_lost: bool,
        reason: Option<&str>,
    ) -> Result<ShadowEnd, ClientError> {
        let ending = ShadowEnding {
            may_be_lost,
            reason: reason.map(str::to_owned),
        };
        self.send(Method::DELETE, SHADOW_PATH, &ending)
    }

    /// How the clock of the host stands to the time the store recorded.
    pub(crate) fn clock(&self) -> Result<ClockStatus, ClientError> {
        self.call(Method::GET, CLOCK_PATH, Bytes::new())
    }

    /// Sets the time of the store back to the clock for `reason`.
    pub(crate) fn reset_clock(&self, reason: Option<&str>) -> Result<ClockStatus, ClientError> {
        let reset = ClockReset {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, CLOCK_PATH, &reset)
    }

    /// Whether mail may leave the server.
    pub(crate) fn outbound(&self) -> Result<OutboundStatus, ClientError> {
        self.call(Method::GET, OUTBOUND_PATH, Bytes::new())
    }

    /// Lets mail leave after the checks `enabling` tells of.
    pub(crate) fn enable_outbound(
        &self,
        enabling: &OutboundEnabling,
    ) -> Result<OutboundEnabled, ClientError> {
        self.send(Method::POST, OUTBOUND_ENABLE_PATH, enabling)
    }

    /// Lets no mail leave any more, for `reason`.
    pub(crate) fn disable_outbound(
        &self,
        reason: Option<&str>,
    ) -> Result<OutboundDisabled, ClientError> {
        let disabling = OutboundDisabling {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, OUTBOUND_DISABLE_PATH, &disabling)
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
        self.remove(&domain_path(domain), reason)
    }

    /// Has the server verify the DNS records of the Hosted domain `domain`.
    pub(crate) fn verify_domain(&self, domain: &str) -> Result<DomainVerification, ClientError> {
        let path = format!("{}/{VERIFICATION_SEGMENT}", domain_path(domain));
        self.call(Method::GET, &path, Bytes::new())
    }

    /// Makes the DKIM keys `domain` lacks, for `reason`.
    pub(crate) fn create_dkim_keys(
        &self,
        domain: &str,
        reason: Option<&str>,
    ) -> Result<DkimKeyList, ClientError> {
        self.change_dkim_keys(&dkim_path(domain), reason)
    }

    /// Makes new DKIM keys for `domain` beside those that sign, for `reason`.
    pub(crate) fn rotate_dkim_keys(
        &self,
        domain: &str,
        reason: Option<&str>,
    ) -> Result<DkimKeyList, ClientError> {
        let path = format!("{}/{DKIM_ROTATE_SEGMENT}", dkim_path(domain));
        self.change_dkim_keys(&path, reason)
    }

    /// Deletes the DKIM keys of `domain` that wait, for `reason`.
    pub(crate) fn discard_dkim_keys(
        &self,
        domain: &str,
        reason: Option<&str>,
    ) -> Result<DkimKeyList, ClientError> {
        let path = format!("{}/{DKIM_DISCARD_SEGMENT}", dkim_path(domain));
        self.change_dkim_keys(&path, reason)
    }

    fn change_dkim_keys(
        &self,
        path: &str,
        reason: Option<&str>,
    ) -> Result<DkimKeyList, ClientError> {
        let change = DkimKeyChange {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, path, &change)
    }

    /// Has the DKIM keys of `domain` that wait sign, for `reason`, without a
    /// look at their records when `unchecked`.
    pub(crate) fn confirm_dkim_keys(
        &self,
        domain: &str,
        unchecked: bool,
        reason: Option<&str>,
    ) -> Result<DkimKeyList, ClientError> {
        let confirmation = DkimConfirmation {
            unchecked,
            reason: reason.map(str::to_owned),
        };
        let path = format!("{}/{DKIM_CONFIRM_SEGMENT}", dkim_path(domain));
        self.send(Method::POST, &path, &confirmation)
    }

    /// The DKIM keys of `domain`.
    pub(crate) fn dkim_keys(&self, domain: &str) -> Result<DkimKeyList, ClientError> {
        self.call(Method::GET, &dkim_path(domain), Bytes::new())
    }

    /// The DKIM keys of every Hosted domain, page after page.
    pub(crate) fn all_dkim_keys(&self) -> Result<Vec<DkimKeyList>, ClientError> {
        let mut domains = Vec::new();
        let mut path = DKIM_PATH.to_owned();
        loop {
            let page: DkimKeyPage = self.call(Method::GET, &path, Bytes::new())?;
            domains.extend(page.domains);
            let Some(next) = page.next else {
                return Ok(domains);
            };
            path = format!("{DKIM_PATH}?{AFTER_PARAMETER}={next}");
        }
    }

    /// The keys of the bounce tokens.
    pub(crate) fn bounce_keys(&self) -> Result<BounceKeyList, ClientError> {
        self.call(Method::GET, BOUNCE_KEYS_PATH, Bytes::new())
    }

    /// Has another key sign the bounce tokens, for `reason`.
    pub(crate) fn rotate_bounce_key(
        &self,
        reason: Option<&str>,
    ) -> Result<BounceKeyList, ClientError> {
        let rotation = BounceKeyRotation {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::POST, BOUNCE_KEYS_ROTATE_PATH, &rotation)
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
        self.remove(&path, reason)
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

    fn remove<T: DeserializeOwned>(
        &self,
        path: &str,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let removal = Removal {
            reason: reason.map(str::to_owned),
        };
        self.send(Method::DELETE, path, &removal)
    }

    /// [`AdminClient::call`] with `body` as JSON, which is wiped once sent: it
    /// may hold a password.
    fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body = json(body).map_err(|_| ClientError::Unreadable)?;
        self.call(method, path, Bytes::from_owner(body))
    }

    /// Sends one request with the JSON `body` and reads the answer.
    fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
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

/// `value` as JSON, in memory that is wiped.
fn json(value: &impl Serialize) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    struct Length(usize);

    impl io::Write for Length {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut length = Length(0);
    serde_json::to_writer(&mut length, value)?;
    // Never grown, so no copy is left behind unzeroized.
    let mut text = Zeroizing::new(Vec::with_capacity(length.0));
    serde_json::to_writer(&mut *text, value)?;
    Ok(text)
}

/// The path of the Hosted domain `domain`.
fn domain_path(domain: &str) -> String {
    format!("{DOMAINS_PATH}/{}", path_segment(domain))
}

/// The path of the DKIM keys of the Hosted domain `domain`.
fn dkim_path(domain: &str) -> String {
    format!("{}/{DKIM_SEGMENT}", domain_path(domain))
}

/// The path of the account at `address`.
fn account_path(address: &str) -> String {
    format!("{ACCOUNTS_PATH}/{}", path_segment(address))
}

/// The path of the App passwords of the account at `address`.
fn app_passwords_path(address: &str) -> String {
    format!("{}/{APP_PASSWORDS_SEGMENT}", account_path(address))
}

/// The path of the Sending identity `name`.
fn sending_identity_path(name: &str) -> String {
    format!("{SENDING_IDENTITIES_PATH}/{}", path_segment(name))
}

/// The path of the credentials of the Sending identity `name`.
fn sending_secrets_path(name: &str) -> String {
    format!("{}/{SENDING_SECRETS_SEGMENT}", sending_identity_path(name))
}

/// The path of the Suppression list of the Sending identity `name`.
fn suppressions_path(name: &str) -> String {
    format!("{}/{SUPPRESSIONS_SEGMENT}", sending_identity_path(name))
}

/// The path of the Alias at `address`.
fn alias_path(address: &str) -> String {
    format!("{ALIASES_PATH}/{}", path_segment(address))
}

/// The address `typed` as the server stores it, which takes the least room in
/// a request. One that is no address goes as it is, for the server to refuse.
fn stored_form(typed: &str) -> String {
    Address::parse_typed(typed).map_or_else(|_| typed.to_owned(), |address| address.to_string())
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
    body: Bytes,
) -> Result<Bytes, ClientError> {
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
            return Ok(body);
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

/// The time of the store beside the clock of the host, as the command prints
/// them.
pub(crate) struct ClockReport(pub(crate) ClockStatus);

impl fmt::Display for ClockReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut times = |clock_unix_ms, recorded_unix_ms| {
            writeln!(formatter, "clock of the host  {}", Utc(clock_unix_ms))?;
            writeln!(formatter, "time of the store  {}", Utc(recorded_unix_ms))
        };
        match self.0 {
            ClockStatus::Followed { clock_unix_ms } => writeln!(
                formatter,
                "the store follows the clock of the host: {}",
                Utc(clock_unix_ms)
            ),
            ClockStatus::Behind {
                recorded_unix_ms,
                clock_unix_ms,
            } => {
                times(clock_unix_ms, recorded_unix_ms)?;
                writeln!(formatter, "the store is ahead of the clock")
            }
            ClockStatus::Ahead {
                recorded_unix_ms,
                clock_unix_ms,
            } => {
                times(clock_unix_ms, recorded_unix_ms)?;
                writeln!(
                    formatter,
                    "the clock is further ahead of the store than time can have passed"
                )
            }
        }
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

/// What became of the key of a provider, and of the services it is for.
pub(crate) struct ReputationKeyReport<'a>(pub(crate) &'a ReputationKeyChanged);

impl fmt::Display for ReputationKeyReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let changed = self.0;
        let provider = OneLine(&changed.provider);
        match changed.outcome {
            KeyOutcome::Set => writeln!(formatter, "the key of {provider} is set")?,
            KeyOutcome::Replaced => writeln!(formatter, "the key of {provider} is replaced")?,
            KeyOutcome::Removed => writeln!(formatter, "the key of {provider} is removed")?,
            KeyOutcome::NoneToRemove => writeln!(formatter, "there was no key of {provider}")?,
        }
        for service in &changed.services {
            let standing = match service.standing {
                StandingView::On => "on",
                StandingView::Off => "off",
                StandingView::WithoutKey => "switched on, but it needs a key",
            };
            let (name, setting) = (OneLine(&service.name), OneLine(&service.setting));
            writeln!(formatter, "  {name}: {standing} ({setting})")?;
        }
        Ok(())
    }
}

/// The reputation services that are on, each with what it learns and its terms,
/// then the others.
pub(crate) struct ReputationReport<'a>(pub(crate) &'a [ServiceView]);

impl fmt::Display for ReputationReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_off = |service: &&ServiceView| service.standing != StandingView::On;
        let (off, on): (Vec<_>, Vec<_>) = self.0.iter().partition(is_off);
        for service in on {
            writeln!(formatter, "{}: on", OneLine(&service.name))?;
            for kind in &service.kinds {
                let asked = OneLine(&kind.asked);
                match &kind.state {
                    UseView::InUse => writeln!(formatter, "  {asked}: in use")?,
                    UseView::NotTested => {
                        writeln!(formatter, "  {asked}: not in use until its first test ends")?;
                    }
                    UseView::TestFailed { reason } => {
                        let reason = OneLine(reason);
                        writeln!(
                            formatter,
                            "  {asked}: NOT IN USE, its test failed: {reason}"
                        )?;
                    }
                }
            }
            if let Some(at) = service.tested_at_unix_ms {
                writeln!(formatter, "  tested    {}", Utc(at))?;
            }
            writeln!(formatter, "  learns    {}", OneLine(&service.discloses))?;
            let (terms, url) = (OneLine(&service.terms), OneLine(&service.terms_url));
            let read_on = OneLine(&service.terms_read_on);
            writeln!(formatter, "  terms     {terms}")?;
            writeln!(formatter, "            {url}, read on {read_on}")?;
            writeln!(formatter, "  setting   {}", OneLine(&service.setting))?;
        }
        for service in off {
            let (name, setting) = (OneLine(&service.name), OneLine(&service.setting));
            let why = match service.standing {
                StandingView::WithoutKey => "not asked, it is switched on but needs a key",
                StandingView::On | StandingView::Off => "off",
            };
            write!(formatter, "{name}: {why}")?;
            if let Some(because) = &service.off_because {
                write!(formatter, ", {}", OneLine(because))?;
            }
            writeln!(formatter, " ({setting})")?;
        }
        Ok(())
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
            activation_link_expires_at_unix_ms,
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
        if let Some(at) = activation_link_expires_at_unix_ms {
            let until = Utc(*at);
            writeln!(formatter, "link     one is pending, until {until}")?;
        }
        Ok(())
    }
}

/// An App password as the command that created it prints it, its secret on a
/// line of its own.
pub(crate) struct NewAppPassword<'a>(pub(crate) &'a AppPasswordCreated);

impl fmt::Display for NewAppPassword<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AppPasswordCreated {
            address,
            id,
            label,
            scopes,
            secret,
        } = self.0;
        let (address, scopes) = (Mailbox(address), scopes.join(", "));
        writeln!(
            formatter,
            "App password {id} of {address} created, for {scopes}: {label}"
        )?;
        writeln!(formatter, "Its secret, shown this once:")?;
        writeln!(formatter, "{}", secret.expose())
    }
}

/// The App passwords of an account as the command shows them: the label comes
/// last, since it may hold anything.
pub(crate) struct AppPasswords<'a>(pub(crate) &'a AppPasswordList);

impl fmt::Display for AppPasswords<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AppPasswordList {
            address,
            app_passwords,
        } = self.0;
        if app_passwords.is_empty() {
            return writeln!(formatter, "{} has no App passwords", Mailbox(address));
        }
        for app_password in app_passwords {
            let AppPasswordView {
                id,
                label,
                scopes,
                created_at_unix_ms,
                last_use,
            } = app_password;
            let (scopes, created) = (scopes.join(", "), Utc(*created_at_unix_ms));
            write!(formatter, "{id}  {scopes}  created {created}, ")?;
            match last_use {
                Some(last) => {
                    let (at, protocol) = (Utc(last.at_unix_ms), &last.protocol);
                    write!(formatter, "last used {at} through {protocol}")?;
                }
                None => write!(formatter, "never used")?,
            }
            writeln!(formatter, "  {label}")?;
        }
        Ok(())
    }
}

/// DKIM keys as the commands show them, each with its record: as a line of a zone
/// file, then as the name and the one value the form of a DNS provider takes.
pub(crate) struct DkimKeyReport<'a>(pub(crate) &'a [DkimKeyView]);

impl fmt::Display for DkimKeyReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for key in self.0 {
            let DkimKeyView {
                selector,
                key_type,
                bits,
                state,
                usable,
                created_at_unix_ms,
                record_until_unix_ms,
                record,
            } = key;
            writeln!(formatter, "\n{selector}")?;
            writeln!(formatter, "  state    {state}")?;
            if let Some(until) = record_until_unix_ms {
                let until = Utc(*until);
                writeln!(formatter, "           its record can go from {until}")?;
            } else if !usable {
                writeln!(
                    formatter,
                    "           it signs nothing: its private key does not open, and the log says why"
                )?;
            }
            writeln!(formatter, "  type     {key_type}, {bits} bits")?;
            writeln!(formatter, "  created  {}", Utc(*created_at_unix_ms))?;
            writeln!(formatter, "  zone     {}", record.line)?;
            writeln!(formatter, "  name     {}", record.name)?;
            writeln!(formatter, "  value    {}", record.value)?;
        }
        Ok(())
    }
}

/// The DKIM keys of Hosted domains as the command shows them.
pub(crate) struct DkimReport<'a>(pub(crate) &'a [DkimKeyList]);

impl fmt::Display for DkimReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(formatter, "the server has no Hosted domain");
        }
        for (at, DkimKeyList { domain, keys }) in self.0.iter().enumerate() {
            if at > 0 {
                writeln!(formatter)?;
            }
            let shown = Name(domain);
            if keys.is_empty() {
                writeln!(
                    formatter,
                    "{shown} has no DKIM key: `tabellarius admin dkim create {}` makes its keys",
                    domain.name
                )?;
            } else {
                write!(formatter, "DKIM keys of {shown}:\n{}", DkimKeyReport(keys))?;
            }
        }
        Ok(())
    }
}

/// What a server without a key for its bounce tokens does about it.
const NO_BOUNCE_KEY_ADVICE: &str =
    "no mail leaves until the server can store one, which its log tells of";

/// The keys of the bounce tokens as the commands show them, a line each.
pub(crate) struct BounceKeyReport<'a>(pub(crate) &'a BounceKeyList);

impl fmt::Display for BounceKeyReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for key in &self.0.keys {
            let (version, created) = (key.version, Utc(key.created_at_unix_ms));
            write!(formatter, "key {version}, created {created}: ")?;
            match key.taken_until_unix_ms {
                None => writeln!(formatter, "signs")?,
                Some(until) => writeln!(formatter, "bounces taken until {}", Utc(until))?,
            }
        }
        if self
            .0
            .keys
            .iter()
            .all(|key| key.taken_until_unix_ms.is_some())
        {
            writeln!(formatter, "no key signs: {NO_BOUNCE_KEY_ADVICE}")?;
        }
        Ok(())
    }
}

fn sending_state(is_suspended: bool) -> &'static str {
    if is_suspended { "suspended" } else { "active" }
}

/// The Sending identities as the command lists them, a line each.
pub(crate) struct SendingIdentities<'a>(pub(crate) &'a [SendingIdentitySummary]);

impl fmt::Display for SendingIdentities<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(formatter, "the server has no Sending identities");
        }
        for identity in self.0 {
            let SendingIdentitySummary {
                id,
                name,
                kind,
                suspended,
                senders,
                sources,
            } = identity;
            let state = sending_state(*suspended);
            write!(formatter, "{id}  {state}  {kind}  {name}, ")?;
            write!(formatter, "senders: {senders}, sources: ")?;
            match sources {
                0 => writeln!(formatter, "any")?,
                sources => writeln!(formatter, "{sources}")?,
            }
        }
        Ok(())
    }
}

/// A Sending identity as the command shows it.
pub(crate) struct SendingIdentityReport<'a>(pub(crate) &'a SendingIdentityView);

impl fmt::Display for SendingIdentityReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SendingIdentityView {
            name,
            kind,
            suspended,
            senders,
            sources,
            limits,
            created_at_unix_ms,
        } = self.0;
        writeln!(formatter, "name     {name}")?;
        writeln!(formatter, "type     {kind}")?;
        writeln!(formatter, "state    {}", sending_state(*suspended))?;
        writeln!(formatter, "created  {}", Utc(*created_at_unix_ms))?;
        for sender in senders {
            writeln!(formatter, "sender   {}", Mailbox(sender))?;
        }
        if sources.is_empty() {
            writeln!(formatter, "source   any address")?;
        }
        for source in sources {
            writeln!(formatter, "source   {source}")?;
        }
        writeln!(formatter, "limits   {limits}")
    }
}

/// A credential as the command that created it prints it, its secret on a line
/// of its own.
pub(crate) struct NewSendingCredential<'a>(pub(crate) &'a SendingCredentialCreated);

impl fmt::Display for NewSendingCredential<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SendingCredentialCreated {
            identity,
            id,
            label,
            secret,
        } = self.0;
        writeln!(
            formatter,
            "credential {id} of Sending identity {identity} created: {label}"
        )?;
        writeln!(
            formatter,
            "The login is {identity}. The secret, shown this once:"
        )?;
        writeln!(formatter, "{}", secret.expose())
    }
}

/// The credentials of a Sending identity as the command shows them: the label
/// comes last, since it may hold anything.
pub(crate) struct SendingCredentials<'a>(pub(crate) &'a SendingCredentialList);

impl fmt::Display for SendingCredentials<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SendingCredentialList {
            identity,
            credentials,
        } = self.0;
        if credentials.is_empty() {
            return writeln!(formatter, "Sending identity {identity} has no credentials");
        }
        for credential in credentials {
            let SendingCredentialView {
                id,
                label,
                created_at_unix_ms,
                last_use_unix_ms,
            } = credential;
            write!(formatter, "{id}  created {}, ", Utc(*created_at_unix_ms))?;
            match last_use_unix_ms {
                Some(at) => write!(formatter, "last used {}", Utc(*at))?,
                // It may have been used before the journal begins.
                None => write!(formatter, "no use on record")?,
            }
            writeln!(formatter, "  {label}")?;
        }
        Ok(())
    }
}

/// What a password reset says of the App passwords it left alone.
pub(crate) struct AppPasswordsLeft(pub(crate) usize);

impl fmt::Display for AppPasswordsLeft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.0;
        let them = match count {
            0 => return Ok(()),
            1 => "1 App password, which works",
            _ => &format!("{count} App passwords, which work"),
        };
        writeln!(
            formatter,
            "it keeps {them} whatever its password is: `admin account app-password list` shows what it has"
        )
    }
}

/// An Activation link as the command that issued it prints it, on a line of
/// its own.
pub(crate) struct LinkReport<'a>(pub(crate) &'a IssuedLink);

impl fmt::Display for LinkReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let until = Utc(self.0.expires_at_unix_ms);
        writeln!(
            formatter,
            "Activation link, shown this once, which works once until {until}:"
        )?;
        writeln!(formatter, "{}", self.0.url.expose())
    }
}

/// What no longer leads to an account that was just closed, or now leads to
/// one that is open again: nothing is printed when there is none.
pub(crate) struct LeadingReport<'a> {
    pub(crate) closed: bool,
    pub(crate) leading: &'a Leading,
}

impl fmt::Display for LeadingReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.leading == &Leading::default() {
            return Ok(());
        }
        let Leading {
            postmaster_of,
            aliases,
            aliases_refusing,
            catch_all_of,
        } = self.leading;
        if self.closed {
            writeln!(formatter, "no longer leading to it while it is closed:")?;
        } else {
            writeln!(formatter, "now leading to it:")?;
        }
        for domain in &postmaster_of.listed {
            let domain = Name(domain);
            writeln!(formatter, "    the {RESERVED_ADDRESSES} of {domain}")?;
        }
        if postmaster_of.more > 0 {
            let more = postmaster_of.more;
            writeln!(formatter, "    those of {more} more domains")?;
        }
        for alias in &aliases.listed {
            write!(formatter, "    the Alias {}", Mailbox(&alias.address))?;
            if alias.mail_refused {
                write!(formatter, ": {ALL_CLOSED}, {REFUSES}")?;
            }
            writeln!(formatter)?;
        }
        if aliases.more > 0 {
            write!(formatter, "    {} more Aliases", aliases.more)?;
            let listed = aliases.listed.iter();
            let refusing = listed.filter(|alias| alias.mail_refused).count();
            let refusing = aliases_refusing.saturating_sub(refusing);
            if refusing > 0 {
                write!(formatter, ", {refusing} of which refuse mail")?;
            }
            writeln!(formatter)?;
        }
        for domain in &catch_all_of.listed {
            writeln!(formatter, "    the Catch-all of {}", Name(domain))?;
        }
        if catch_all_of.more > 0 {
            let more = catch_all_of.more;
            writeln!(formatter, "    that of {more} more domains")?;
        }
        Ok(())
    }
}

/// What mail to an address does while nothing it leads to is open.
const REFUSES: &str = "mail to it is refused";

/// Why, for an Alias.
const ALL_CLOSED: &str = "every target is closed";

/// What a change of the targets of an Alias left behind: nothing is printed
/// while one of them is open.
pub(crate) struct AliasLeft<'a>(pub(crate) &'a AliasChanged);

impl fmt::Display for AliasLeft<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.mail_refused {
            writeln!(formatter, "{ALL_CLOSED}: {REFUSES}")?;
        }
        Ok(())
    }
}

/// What still holds the address of an Alias that was deleted: nothing is
/// printed when nothing does.
pub(crate) struct AddressHeld<'a>(pub(crate) &'a AliasChanged);

impl fmt::Display for AddressHeld<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Listed { listed, more } = &self.0.granted_to;
        if listed.is_empty() {
            return Ok(());
        }
        writeln!(
            formatter,
            "nobody gets its address while an account may send as it, which `tabellarius admin account revoke-send-as` takes back:"
        )?;
        for account in listed {
            writeln!(formatter, "    {}", Mailbox(account))?;
        }
        if *more > 0 {
            writeln!(formatter, "    {more} more accounts")?;
        }
        Ok(())
    }
}

/// The Aliases as the command lists them, a line each.
pub(crate) struct Aliases<'a>(pub(crate) &'a [AliasSummary]);

impl fmt::Display for Aliases<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(formatter, "no Aliases");
        }
        for alias in self.0 {
            let AliasSummary {
                id: _,
                address,
                targets,
                closed_targets,
            } = alias;
            let accounts = if *targets == 1 { "account" } else { "accounts" };
            write!(formatter, "{}  {targets} {accounts}", Mailbox(address))?;
            if closed_targets == targets {
                write!(formatter, ", all closed: {REFUSES}")?;
            } else if *closed_targets > 0 {
                write!(formatter, ", {closed_targets} closed")?;
            }
            writeln!(formatter)?;
        }
        Ok(())
    }
}

/// An Alias as the command shows it.
pub(crate) struct AliasReport<'a>(pub(crate) &'a AliasView);

impl fmt::Display for AliasReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AliasView { address, targets } = self.0;
        writeln!(formatter, "address  {}", Mailbox(address))?;
        for target in targets {
            let state = state_name(target.state);
            let address = Mailbox(&target.address);
            writeln!(formatter, "target   {state:<9}  {address}")?;
        }
        let closed = |target: &AccountSummary| target.state == AccountState::Closed;
        if targets.iter().all(closed) {
            writeln!(formatter, "{ALL_CLOSED}: {REFUSES}")?;
        }
        Ok(())
    }
}

/// What a choice of the Catch-all of a Hosted domain came to.
pub(crate) struct CatchAll<'a>(pub(crate) &'a CatchAllChosen);

impl fmt::Display for CatchAll<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let CatchAllChosen {
            domain,
            account,
            changed,
        } = self.0;
        let domain = Name(domain);
        match (account, changed) {
            (Some(account), changed) => {
                let already = if *changed { "" } else { " already" };
                let account = Mailbox(account);
                writeln!(formatter, "{account} is the Catch-all of {domain}{already}")
            }
            (None, true) => writeln!(formatter, "{domain} has no Catch-all any more"),
            (None, false) => writeln!(formatter, "{domain} had no Catch-all"),
        }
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

/// The addresses every Hosted domain has. A test holds it to
/// [`RESERVED_LOCAL_PARTS`](tabellarius_directory::RESERVED_LOCAL_PARTS).
const RESERVED_ADDRESSES: &str = "postmaster and abuse addresses";

/// What those of a Hosted domain without an open postmaster account do.
const REFUSE_FOR_NOW: &str = "refuse mail for now";

/// What a Hosted domain does while its Catch-all is closed.
const NOTHING_CAUGHT: &str = "addresses that lead nowhere refuse mail";

/// The Hosted domains as the command lists them, each with the mode of its
/// MTA-STS policy, its client host names, its postmaster account and its
/// Catch-all.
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
                catch_all,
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
                        write!(
                            formatter,
                            ", closed: its {RESERVED_ADDRESSES} {REFUSE_FOR_NOW}"
                        )?;
                    }
                    writeln!(formatter)?;
                }
                None => writeln!(
                    formatter,
                    "    no postmaster account: its {RESERVED_ADDRESSES} {REFUSE_FOR_NOW}"
                )?,
            }
            if let Some(account) = catch_all {
                write!(formatter, "    Catch-all {}", Mailbox(&account.address))?;
                if account.state == AccountState::Closed {
                    write!(formatter, ", closed: {NOTHING_CAUGHT}")?;
                }
                writeln!(formatter)?;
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

/// The pages `next_page` gives for `search`, until they have as many records as one
/// can have or nothing follows: what is rare is spread over many.
fn collected<E>(
    mut search: DeliverySearch,
    mut next_page: impl FnMut(&DeliverySearch) -> Result<DeliveryList, E>,
) -> Result<DeliveryList, E> {
    let mut deliveries = Vec::new();
    loop {
        let page = next_page(&search)?;
        deliveries.extend(page.deliveries);
        if page.next.is_none() || deliveries.len() >= DELIVERIES_PER_PAGE {
            return Ok(DeliveryList {
                deliveries,
                next: page.next,
            });
        }
        search.after = page.next;
    }
}

/// Text from outside on one line of a terminal: what controls it, ends a line or
/// turns its direction is escaped.
pub(crate) struct OneLine<'a>(pub(crate) &'a str);

impl fmt::Display for OneLine<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.0.chars() {
            if !is_one_line(character.encode_utf8(&mut [0; 4])) {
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
        Alert, AppPasswordUse, BounceKeyView, CertificateInUse, DatabaseStatus, DkimRecordView,
        DomainCheck, IssuanceAttempt, LeadingAlias, NameLeftOut, SettingSource,
    };

    use tabellarius_types::sending::SendingLimits;

    use tabellarius_admin::DeliveryView;

    use super::*;

    #[test]
    fn a_body_is_written_once_in_memory_of_its_size() {
        let body = Activation {
            link: "a \"link\"".to_owned().into(),
            password: "\u{e9}".repeat(500).into(),
        };
        let written = json(&body).expect("written");
        assert_eq!(written.capacity(), written.len());
        assert_eq!(*written, serde_json::to_vec(&body).expect("written"));
    }

    #[test]
    fn a_rare_record_is_looked_for_until_a_page_is_full_or_nothing_follows() {
        let delivery = DeliveryView {
            id: "12".to_owned(),
            identity: "3".to_owned(),
            identity_name: None,
            recipient: "user01@example.net".to_owned(),
            submitted_at_unix_ms: 0,
            status: "expired".to_owned(),
            status_at_unix_ms: 0,
        };
        let found = |pages: &[usize]| {
            let mut asked = Vec::new();
            let page = collected(DeliverySearch::default(), |search| {
                let number = asked.len();
                asked.push(search.after.clone());
                Ok::<_, std::convert::Infallible>(DeliveryList {
                    deliveries: vec![delivery.clone(); pages[number]],
                    next: (number + 1 < pages.len()).then(|| number.to_string()),
                })
            });
            let Ok(page) = page;
            let expected = (0..asked.len()).map(|it| it.checked_sub(1).map(|it| it.to_string()));
            assert!(asked.iter().cloned().eq(expected), "{asked:?}");
            (page.deliveries.len(), page.next, asked.len())
        };
        assert_eq!(found(&[0]), (0, None, 1));
        assert_eq!(found(&[1, 0, 1, 1]), (3, None, 4));
        let full = DELIVERIES_PER_PAGE;
        assert_eq!(found(&[full, 1]), (full, Some("0".to_owned()), 1));
        assert_eq!(found(&[1, full, 1]), (full + 1, Some("1".to_owned()), 2));
    }

    #[test]
    fn what_controls_a_terminal_or_turns_a_line_is_escaped() {
        let text = "a\u{1b}[2J\n\u{202e}\u{2066}\u{200f}\u{2028}\u{9b}caf\u{e9}";
        let shown = OneLine(text).to_string();
        let escaped = r"a\u{1b}[2J\n\u{202e}\u{2066}\u{200f}\u{2028}\u{9b}";
        assert_eq!(shown, format!("{escaped}caf\u{e9}"));
    }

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
    fn an_address_is_sent_as_stored_or_as_typed_when_it_is_none() {
        for (typed, sent) in [
            ("User01@B\u{fc}cher.example", "user01@xn--bcher-kva.example"),
            ("user01@example.org.", "user01@example.org"),
            ("User01+Tag@Example.org", "User01+Tag@Example.org"),
            ("us\u{e9}r@Example.org", "us\u{e9}r@Example.org"),
            ("User01", "User01"),
        ] {
            assert_eq!(stored_form(typed), sent);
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
            activation_link_expires_at_unix_ms: Some(1_796_515_200_000),
        };
        assert_eq!(
            AccountReport(&view).to_string(),
            "address  u@xn--bcher-kva.example (u@b\u{fc}cher.example)\n\
             id       an-id\n\
             state    closed since 2026-12-06 00:00:00 UTC\n\
             quota    42 bytes\n\
             send as  a@example.org\n\
             send as  b@example.org\n\
             link     one is pending, until 2026-12-06 00:00:00 UTC\n"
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
        view.activation_link_expires_at_unix_ms = None;
        assert_eq!(
            AccountReport(&view).to_string(),
            "address  a@example.org\nid       an-id\nstate    active\nquota    none\n"
        );
    }

    #[test]
    fn app_passwords_are_listed_and_the_secret_is_shown_once() {
        let address = AddressView {
            address: "u@example.org".to_owned(),
            unicode: None,
        };
        let created = AppPasswordCreated {
            address: address.clone(),
            id: "an-id".to_owned(),
            label: "a phone".to_owned(),
            scopes: vec!["imap".to_owned(), "dav".to_owned()],
            secret: "a secret".to_owned().into(),
        };
        assert_eq!(
            NewAppPassword(&created).to_string(),
            "App password an-id of u@example.org created, for imap, dav: a phone\n\
             Its secret, shown this once:\n\
             a secret\n"
        );
        let view = |last_use| AppPasswordView {
            id: "an-id".to_owned(),
            label: "a phone".to_owned(),
            scopes: vec!["imap".to_owned(), "dav".to_owned()],
            created_at_unix_ms: 1_796_515_200_000,
            last_use,
        };
        let used = AppPasswordUse {
            at_unix_ms: 1_796_515_260_000,
            protocol: "dav".to_owned(),
        };
        let mut list = AppPasswordList {
            address,
            app_passwords: vec![view(None), view(Some(used))],
        };
        assert_eq!(
            AppPasswords(&list).to_string(),
            "an-id  imap, dav  created 2026-12-06 00:00:00 UTC, never used  a phone\n\
             an-id  imap, dav  created 2026-12-06 00:00:00 UTC, \
             last used 2026-12-06 00:01:00 UTC through dav  a phone\n"
        );
        list.app_passwords.clear();
        assert_eq!(
            AppPasswords(&list).to_string(),
            "u@example.org has no App passwords\n"
        );
        let left = |count| AppPasswordsLeft(count).to_string();
        assert_eq!(left(0), "");
        assert!(left(1).starts_with("it keeps 1 App password, which works whatever"));
        assert!(left(2).starts_with("it keeps 2 App passwords, which work whatever"));
    }

    #[test]
    fn bounce_keys_are_shown_with_the_one_that_signs() {
        let key = |version, taken_until_unix_ms| BounceKeyView {
            version,
            created_at_unix_ms: 0,
            taken_until_unix_ms,
        };
        let keys = vec![key(1, Some(86_400_000)), key(2, None)];
        assert_eq!(
            BounceKeyReport(&BounceKeyList { keys }).to_string(),
            "key 1, created 1970-01-01 00:00:00 UTC: bounces taken until 1970-01-02 00:00:00 UTC\n\
             key 2, created 1970-01-01 00:00:00 UTC: signs\n"
        );
        let none = BounceKeyReport(&BounceKeyList { keys: Vec::new() }).to_string();
        assert_eq!(none, format!("no key signs: {NO_BOUNCE_KEY_ADVICE}\n"));
    }

    #[test]
    fn dkim_keys_are_shown_with_what_to_publish() {
        let key = |state: &str, usable, until| DkimKeyView {
            selector: "s1".to_owned(),
            key_type: "rsa".to_owned(),
            bits: 2_048,
            state: state.to_owned(),
            usable,
            created_at_unix_ms: 0,
            record_until_unix_ms: until,
            record: DkimRecordView {
                name: "s1._domainkey.example.org".to_owned(),
                strings: vec!["v=DKIM1; ".to_owned(), "p=".to_owned()],
                value: "v=DKIM1; p=".to_owned(),
                line: "the line".to_owned(),
            },
        };
        let list = |keys| DkimKeyList {
            domain: NameView {
                name: "example.org".to_owned(),
                unicode: None,
            },
            keys,
        };
        assert_eq!(
            DkimReport(&[list(vec![key("signing", true, None)]), list(Vec::new())]).to_string(),
            "DKIM keys of example.org:\n\
             \n\
             s1\n  \
               state    signing\n  \
               type     rsa, 2048 bits\n  \
               created  1970-01-01 00:00:00 UTC\n  \
               zone     the line\n  \
               name     s1._domainkey.example.org\n  \
               value    v=DKIM1; p=\n\
             \n\
             example.org has no DKIM key: `tabellarius admin dkim create example.org` makes its keys\n"
        );
        let shown = |key| DkimKeyReport(&[key]).to_string();
        let retired = shown(key("retired", false, Some(86_400_000)));
        assert!(
            retired.contains("can go from 1970-01-02 00:00:00 UTC"),
            "{retired}"
        );
        assert!(!retired.contains("does not open"), "{retired}");
        let unusable = shown(key("signing", false, None));
        assert!(unusable.contains("does not open"), "{unusable}");
        assert_eq!(
            DkimReport(&[]).to_string(),
            "the server has no Hosted domain\n"
        );
    }

    #[test]
    fn sending_identities_are_listed_and_shown() {
        let summary = |suspended, sources| SendingIdentitySummary {
            id: "an-id".to_owned(),
            name: "shop".to_owned(),
            kind: "transactional".to_owned(),
            suspended,
            senders: 2,
            sources,
        };
        assert_eq!(
            SendingIdentities(&[summary(false, 0), summary(true, 3)]).to_string(),
            "an-id  active  transactional  shop, senders: 2, sources: any\n\
             an-id  suspended  transactional  shop, senders: 2, sources: 3\n"
        );
        assert_eq!(
            SendingIdentities(&[]).to_string(),
            "the server has no Sending identities\n"
        );
        let mut view = SendingIdentityView {
            name: "shop".to_owned(),
            kind: "transactional".to_owned(),
            suspended: false,
            senders: vec![AddressView {
                address: "*@xn--bcher-kva.example".to_owned(),
                unicode: Some("*@b\u{fc}cher.example".to_owned()),
            }],
            sources: Vec::new(),
            limits: SendingLimits {
                per_minute: 1,
                per_hour: 2,
                per_day: 3,
                per_message: 4,
                queue_expiry_seconds: 3600,
            },
            created_at_unix_ms: 1_796_515_200_000,
        };
        let shown = |view: &_| SendingIdentityReport(view).to_string();
        assert_eq!(
            shown(&view),
            "name     shop\n\
             type     transactional\n\
             state    active\n\
             created  2026-12-06 00:00:00 UTC\n\
             sender   *@xn--bcher-kva.example (*@b\u{fc}cher.example)\n\
             source   any address\n\
             limits   1/minute, 2/hour, 3/day, 4/message, 3600 s in the queue\n"
        );
        view.sources = vec!["192.0.2.1".to_owned(), "2001:db8::/32".to_owned()];
        assert!(shown(&view).contains("\nsource   192.0.2.1\nsource   2001:db8::/32\n"));
    }

    #[test]
    fn sending_credentials_are_listed_and_the_secret_is_shown_once() {
        let created = SendingCredentialCreated {
            identity: "shop".to_owned(),
            id: "an-id".to_owned(),
            label: "web01".to_owned(),
            secret: "a secret".to_owned().into(),
        };
        assert_eq!(
            NewSendingCredential(&created).to_string(),
            "credential an-id of Sending identity shop created: web01\n\
             The login is shop. The secret, shown this once:\n\
             a secret\n"
        );
        let view = |last_use_unix_ms| SendingCredentialView {
            id: "an-id".to_owned(),
            label: "web01".to_owned(),
            created_at_unix_ms: 1_796_515_200_000,
            last_use_unix_ms,
        };
        let mut list = SendingCredentialList {
            identity: "shop".to_owned(),
            credentials: vec![view(None), view(Some(1_796_515_260_000))],
        };
        assert_eq!(
            SendingCredentials(&list).to_string(),
            "an-id  created 2026-12-06 00:00:00 UTC, no use on record  web01\n\
             an-id  created 2026-12-06 00:00:00 UTC, last used 2026-12-06 00:01:00 UTC  web01\n"
        );
        list.credentials.clear();
        assert_eq!(
            SendingCredentials(&list).to_string(),
            "Sending identity shop has no credentials\n"
        );
    }

    #[test]
    fn aliases_are_listed_and_shown() {
        let alias = |address: &str, targets, closed_targets| AliasSummary {
            id: "an-id".to_owned(),
            address: AddressView {
                address: address.to_owned(),
                unicode: None,
            },
            targets,
            closed_targets,
        };
        let list = [
            alias("one@example.org", 1, 0),
            alias("some@example.org", 3, 2),
            alias("none@example.org", 2, 2),
        ];
        assert_eq!(
            Aliases(&list).to_string(),
            "one@example.org  1 account\n\
             some@example.org  3 accounts, 2 closed\n\
             none@example.org  2 accounts, all closed: mail to it is refused\n"
        );
        assert_eq!(Aliases(&[]).to_string(), "no Aliases\n");

        let closed = account("b@example.org", None, AccountState::Closed);
        let mut view = AliasView {
            address: AddressView {
                address: "team@xn--bcher-kva.example".to_owned(),
                unicode: Some("team@b\u{fc}cher.example".to_owned()),
            },
            targets: vec![
                account("a@example.org", None, AccountState::Suspended),
                closed,
            ],
        };
        assert_eq!(
            AliasReport(&view).to_string(),
            "address  team@xn--bcher-kva.example (team@b\u{fc}cher.example)\n\
             target   suspended  a@example.org\n\
             target   closed     b@example.org\n"
        );
        view.targets.remove(0);
        assert_eq!(
            AliasReport(&view).to_string(),
            "address  team@xn--bcher-kva.example (team@b\u{fc}cher.example)\n\
             target   closed     b@example.org\n\
             every target is closed: mail to it is refused\n"
        );
    }

    #[test]
    fn what_leads_to_an_account_is_told_when_it_closes_and_opens() {
        let alias = |text: &str, mail_refused| LeadingAlias {
            address: account(text, None, AccountState::Active).address,
            mail_refused,
        };
        let one = || Listed {
            listed: vec![name("example.net", None)],
            more: 0,
        };
        let mut leading = Leading {
            postmaster_of: one(),
            aliases: Listed {
                listed: vec![
                    alias("alone@example.org", true),
                    alias("team@example.org", false),
                ],
                more: 0,
            },
            aliases_refusing: 1,
            catch_all_of: one(),
        };
        let shown = |closed, leading: &Leading| LeadingReport { closed, leading }.to_string();
        let list = "\x20   the postmaster and abuse addresses of example.net\n\
                    \x20   the Alias alone@example.org: every target is closed, mail to it is refused\n\
                    \x20   the Alias team@example.org\n\
                    \x20   the Catch-all of example.net\n";
        assert_eq!(
            shown(true, &leading),
            format!("no longer leading to it while it is closed:\n{list}")
        );
        assert_eq!(
            shown(false, &leading),
            format!("now leading to it:\n{list}")
        );
        assert_eq!(shown(true, &Leading::default()), "");

        leading.postmaster_of.more = 2;
        leading.aliases.more = 3;
        leading.catch_all_of.more = 4;
        let long = shown(true, &leading);
        for line in [
            "    those of 2 more domains",
            "    3 more Aliases",
            "    that of 4 more domains",
        ] {
            assert!(long.lines().any(|shown| shown == line), "{line}: {long}");
        }
        leading.aliases_refusing = 2;
        let long = shown(true, &leading);
        assert!(
            long.contains("    3 more Aliases, 1 of which refuse mail\n"),
            "{long}"
        );
    }

    #[test]
    fn the_reserved_addresses_are_named_as_they_are() {
        let named = tabellarius_directory::RESERVED_LOCAL_PARTS.join(" and ");
        assert_eq!(RESERVED_ADDRESSES, format!("{named} addresses"));
    }

    #[test]
    fn what_holds_the_address_of_a_deleted_alias_is_told() {
        let address = |text: &str| account(text, None, AccountState::Active).address;
        let mut deleted = AliasChanged {
            address: address("team@example.org"),
            mail_refused: false,
            granted_to: Listed::default(),
        };
        assert_eq!(AddressHeld(&deleted).to_string(), "");
        deleted.granted_to = Listed {
            listed: vec![address("a@example.org"), address("b@example.org")],
            more: 3,
        };
        assert_eq!(
            AddressHeld(&deleted).to_string(),
            "nobody gets its address while an account may send as it, which \
             `tabellarius admin account revoke-send-as` takes back:\n\
             \x20   a@example.org\n\
             \x20   b@example.org\n\
             \x20   3 more accounts\n"
        );
    }

    #[test]
    fn a_choice_of_a_catch_all_says_what_it_came_to() {
        let account = account("a@example.org", None, AccountState::Active).address;
        for (account, changed, text) in [
            (
                Some(&account),
                true,
                "a@example.org is the Catch-all of example.net\n",
            ),
            (
                Some(&account),
                false,
                "a@example.org is the Catch-all of example.net already\n",
            ),
            (None, true, "example.net has no Catch-all any more\n"),
            (None, false, "example.net had no Catch-all\n"),
        ] {
            let chosen = CatchAllChosen {
                domain: name("example.net", None),
                account: account.cloned(),
                changed,
            };
            assert_eq!(CatchAll(&chosen).to_string(), text);
        }
    }

    #[test]
    fn domains_are_listed_in_both_their_forms() {
        let domains = [
            DomainView {
                domain: name("example.org", None),
                host_names: vec![name("imap.example.org", None)],
                postmaster_account: Some(account("a@example.org", None, AccountState::Active)),
                mta_sts_mode: "enforce".to_owned(),
                catch_all: Some(account("b@example.net", None, AccountState::Suspended)),
            },
            DomainView {
                domain: name("xn--bcher-kva.example", Some("b\u{fc}cher.example")),
                host_names: Vec::new(),
                postmaster_account: None,
                mta_sts_mode: "testing".to_owned(),
                catch_all: None,
            },
            DomainView {
                domain: name("example.net", None),
                host_names: Vec::new(),
                postmaster_account: Some(account("b@example.org", None, AccountState::Closed)),
                mta_sts_mode: "testing".to_owned(),
                catch_all: Some(account("b@example.org", None, AccountState::Closed)),
            },
        ];
        assert_eq!(
            Domains(&domains).to_string(),
            "example.org\n\
             \x20   MTA-STS mode enforce\n\
             \x20   client host name imap.example.org\n\
             \x20   postmaster account a@example.org\n\
             \x20   Catch-all b@example.net\n\
             xn--bcher-kva.example (b\u{fc}cher.example)\n\
             \x20   MTA-STS mode testing\n\
             \x20   no postmaster account: its postmaster and abuse addresses refuse mail for now\n\
             example.net\n\
             \x20   MTA-STS mode testing\n\
             \x20   postmaster account b@example.org, closed: its postmaster and abuse addresses \
             refuse mail for now\n\
             \x20   Catch-all b@example.org, closed: addresses that lead nowhere refuse mail\n"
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
