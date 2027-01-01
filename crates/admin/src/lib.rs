//! The administration API of Tabellarius (layer L4): the handlers of
//! `/api/v1/admin` (AD-31). The binary mounts [`router`] on the admin Unix
//! socket, which the command line calls; the admin listener joins later.
//!
//! Every handler receives the principal it acts for ([`LocalPeer`] on the
//! socket). The binary attaches it per connection with [`for_local_peer`],
//! after it checked the credentials of the peer; a request without one is
//! refused before its handler runs.
//!
//! Replies are JSON, errors problem documents.

#![forbid(unsafe_code)]

mod accounts;
mod activation;
mod alerts;
mod aliases;
mod app_passwords;
mod audit;
mod bounce_keys;
mod certificates;
mod clock;
mod deliveries;
mod dkim;
mod domains;
mod failure;
mod labeling;
mod outbound;
mod page;
mod pages;
mod principal;
mod reputation;
mod sending_identities;
mod settings;
mod shadow;
mod spam;
mod spam_metric;
mod status;
mod suppressions;

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use tabellarius_auth::Auth;
use tabellarius_config::Settings;
use tabellarius_directory::Directory;
use tabellarius_dnscheck::{PublishedDkim, Verifier};
use tabellarius_http::problem;
use tabellarius_identity::{BounceKeys, DkimKeys, Identities};
use tabellarius_spam::learning::{Forget, LearningError};
use tabellarius_spam::reputation::Reputation;
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::actor::Actor;
use tabellarius_types::egress::reputation::{Provider, Service, Standing};
use tabellarius_types::id::AccountId;

pub use accounts::{
    AccountAddition, AccountChange, AccountChangeRequest, AccountChanged, AccountCreated,
    AccountPage, AccountState, AccountSummary, AccountView, AddressView, PostmasterChoice,
    PostmasterChosen,
};
pub use activation::{
    Activated, Activation, BROKEN_RULES_MEMBER, IssuedLink, PasswordReset, PasswordResetIssued,
    SecretText,
};
pub use alerts::{Alert, AlertList};
pub use aliases::{
    AliasAddition, AliasChanged, AliasPage, AliasSummary, AliasTargetAddition, AliasView,
    CatchAllChoice, CatchAllChosen, Leading, LeadingAlias, Listed,
};
pub use app_passwords::{
    AppPasswordAddition, AppPasswordCreated, AppPasswordList, AppPasswordRevoked, AppPasswordUse,
    AppPasswordView,
};
pub use audit::AuditVerification;
pub use bounce_keys::{BounceKeyList, BounceKeyRotation, BounceKeyView};
pub use certificates::{
    CertificateGroup, CertificateInUse, CertificatePage, DnsRecordToPublish, IssuanceAttempt,
    IssuanceState, NameLeftOut,
};
pub use clock::{ClockReset, ClockStatus};
pub use deliveries::{
    AnsweredTo, CauseView, DeliveryAnswerView, DeliveryAttemptView, DeliveryEventView,
    DeliveryList, DeliveryMessageView, DeliveryPolicyView, DeliveryRecordView, DeliveryReportView,
    DeliverySearch, DeliveryStepView, DeliveryView, PlaintextReason, ProtectionView,
    SuppressedByView, TlsFailureView,
};
pub use dkim::{
    DkimConfirmation, DkimKeyChange, DkimKeyList, DkimKeyPage, DkimKeyView, DkimRecordView,
};
pub use domains::{
    CheckOutcome, CheckSubject, DnssecState, DomainAddition, DomainCheck, DomainPage,
    DomainVerification, DomainView, MtaStsModeChange, MtaStsModeSet, NameAddition, NameView,
    Removal,
};
pub use labeling::{
    After, CorrespondentView, DecidedView, DetailsView, DifferenceView, DifferencesView, FileView,
    LABELING_PATH, LabelChange, LabelNow, Labeled, Labeling, LabelingLinkMade, LabelingLinkRequest,
    Labels, MESSAGE_GONE, MODE_ENDED, MessageView, NOT_LABELED, NextView, PROBLEM_CODE,
    ProgressView, Redemption, RowView, SampleId, SessionView, Tunnel, ViewAddress, WeekLeftView,
    WeekView, WeeksView, WhichSampled, WhichWeek, any_user_can_take,
};
pub use outbound::{
    CheckResult, Ipv6View, Outbound, OutboundCheck, OutboundDisabled, OutboundDisabling,
    OutboundEnabled, OutboundEnabling, OutboundSources, OutboundStatus,
};
pub use pages::LABELING_PAGES;
pub use principal::{LocalPeer, for_local_peer};
pub use reputation::{
    KeyOutcome, KindView, ReputationKeyChange, ReputationKeyChanged, ReputationTest,
    ServiceStanding, ServiceView, StandingView, UseView,
};
pub use sending_identities::{
    SendingCredentialAddition, SendingCredentialCreated, SendingCredentialList,
    SendingCredentialRevoked, SendingCredentialView, SendingIdentityAddition,
    SendingIdentityChange, SendingIdentityChangeRequest, SendingIdentityChanged,
    SendingIdentityDeleted, SendingIdentitySummary, SendingIdentityView,
};
pub use settings::{SettingChange, SettingChanged, SettingSource, SettingView};
pub use shadow::{
    ProofNeeds, SampleWeek, ShadowEnd, ShadowEnded, ShadowEnding, ShadowFound, ShadowSample,
    ShadowSource, ShadowStatus, end_shadow,
};
pub use spam::{
    JudgedLayerView, LearningForgotten, LearningRemoval, MessageName, MessagePlace, MethodView,
    RejectionList, RejectionSearch, RejectionView, RejectionWhat, SignalView, SpamTextAddition,
    SpamTextList, SpamTextView, Verdict, VerdictList, VerdictQuery, VerdictView, WithheldRefusal,
};
pub use spam_metric::{
    AccountMetric, MetricFigures, MetricPage, MetricQuery, MetricWeek, MistakeList, MistakeQuery,
    MistakeView, WeekSpan,
};
pub use status::{DatabaseStatus, Status, WriterState};
pub use suppressions::{
    SuppressionList, SuppressionRemoval, SuppressionRemoved, SuppressionRetention,
    SuppressionSearch, SuppressionView,
};

/// Where the API is mounted.
pub const API_PREFIX: &str = "/api/v1/admin";

/// The path of the server's [`Status`], under [`API_PREFIX`].
pub const STATUS_PATH: &str = "/status";

/// The path of the list of [`SettingView`]s, under [`API_PREFIX`]. A
/// setting is one segment below, its key, where a [`SettingChange`] is put.
pub const SETTINGS_PATH: &str = "/settings";

/// The path of the [`AuditVerification`], under [`API_PREFIX`].
pub const AUDIT_VERIFY_PATH: &str = "/audit/verify";

/// The path of the [`AlertList`], under [`API_PREFIX`].
pub const ALERTS_PATH: &str = "/alerts";

/// The path of the list of [`CertificateGroup`]s, one [`CertificatePage`] at
/// a time, under [`API_PREFIX`].
pub const CERTIFICATES_PATH: &str = "/certificates";

/// The path of the Hosted domains, one [`DomainPage`] at a time, under
/// [`API_PREFIX`], where a [`DomainAddition`] is posted. A Hosted domain is one
/// segment below, its name, which a [`Removal`] deletes.
pub const DOMAINS_PATH: &str = "/domains";

/// The query parameter with what a page starts after: the `next` of the page
/// before it.
pub const AFTER_PARAMETER: &str = "after";

/// The segment below a Hosted domain with its [`DomainVerification`].
pub const VERIFICATION_SEGMENT: &str = "verification";

/// The segment below a Hosted domain where a client host name is posted as a
/// [`NameAddition`]. Each is one segment below, its name, which a [`Removal`]
/// deletes.
pub const HOST_NAMES_SEGMENT: &str = "host-names";

/// The segment below a Hosted domain where a [`PostmasterChoice`] is put.
pub const POSTMASTER_SEGMENT: &str = "postmaster-account";

/// The segment below a Hosted domain where a [`CatchAllChoice`] is put, and
/// which a [`Removal`] deletes.
pub const CATCH_ALL_SEGMENT: &str = "catch-all";

/// The segment below a Hosted domain with its [`DkimKeyList`], where a
/// [`DkimKeyChange`] that makes the keys it lacks is posted. Every change of its
/// keys gives a [`DkimKeyList`] with those it was about.
pub const DKIM_SEGMENT: &str = "dkim";

/// The segment below the DKIM keys of a domain where a [`DkimKeyChange`] that
/// makes new ones beside those that sign is posted.
pub const DKIM_ROTATE_SEGMENT: &str = "rotate";

/// The segment below the DKIM keys of a domain where a [`DkimConfirmation`] is
/// posted, which has those that wait sign.
pub const DKIM_CONFIRM_SEGMENT: &str = "confirm";

/// The segment below the DKIM keys of a domain where a [`DkimKeyChange`] that
/// deletes those that wait is posted.
pub const DKIM_DISCARD_SEGMENT: &str = "discard";

/// The path of the DKIM keys of every Hosted domain, one [`DkimKeyPage`] at a
/// time, under [`API_PREFIX`].
pub const DKIM_PATH: &str = "/dkim";

/// The path of the Aliases, one [`AliasPage`] at a time, under
/// [`API_PREFIX`], where an [`AliasAddition`] is posted. An Alias is one
/// segment below, its address, with its [`AliasView`], which a [`Removal`]
/// deletes.
pub const ALIASES_PATH: &str = "/aliases";

/// The segment below an Alias where an [`AliasTargetAddition`] is posted. Each
/// target is one segment below, its address, which a [`Removal`] deletes.
pub const TARGETS_SEGMENT: &str = "targets";

/// The path of the accounts, one [`AccountPage`] at a time, under
/// [`API_PREFIX`], where an [`AccountAddition`] is posted. An account is one
/// segment below, its primary address, with its [`AccountView`].
pub const ACCOUNTS_PATH: &str = "/accounts";

/// The segment below an account where an [`AccountChangeRequest`] is posted, and
/// below a Sending identity for a [`SendingIdentityChangeRequest`].
pub const CHANGES_SEGMENT: &str = "changes";

/// The segment below an account where a [`PasswordReset`] is posted.
pub const PASSWORD_RESET_SEGMENT: &str = "password-reset";

/// The segment below an account with its [`AppPasswordList`], where an
/// [`AppPasswordAddition`] is posted. Each is one segment below, its id, which
/// a [`Removal`] deletes.
pub const APP_PASSWORDS_SEGMENT: &str = "app-passwords";

/// The path of the list of [`SendingIdentitySummary`]s, under [`API_PREFIX`],
/// where a [`SendingIdentityAddition`] is posted. A Sending identity is one
/// segment below, its name, with its [`SendingIdentityView`], which a
/// [`Removal`] deletes.
pub const SENDING_IDENTITIES_PATH: &str = "/sending-identities";

/// The segment below a Sending identity with its [`SendingCredentialList`],
/// where a [`SendingCredentialAddition`] is posted. Each is one segment below,
/// its id, which a [`Removal`] deletes.
pub const SENDING_SECRETS_SEGMENT: &str = "credentials";

/// The segment below a Sending identity where a [`SuppressionSearch`] is
/// posted, which gives a [`SuppressionList`], and which a [`SuppressionRemoval`]
/// deletes one recipient from.
pub const SUPPRESSIONS_SEGMENT: &str = "suppressions";

/// Where a [`DeliverySearch`] is posted, under [`API_PREFIX`], which gives a
/// [`DeliveryList`]. A Delivery record is one segment below, its id, with its
/// [`DeliveryRecordView`], one page of its steps at a time.
pub const DELIVERY_RECORDS_PATH: &str = "/delivery-records";

/// The segment below an account where a [`VerdictQuery`] is posted, which gives
/// a [`VerdictList`]. What it looks for is in the body, not in a path that a
/// log may have.
pub const SPAM_VERDICTS_SEGMENT: &str = "spam-verdicts";

/// The segment below an account with what the spam filter learned there, which a
/// [`LearningRemoval`] deletes.
pub const SPAM_LEARNING_SEGMENT: &str = "spam-learning";

/// The segment below an account where a [`MistakeQuery`] is posted, which gives a
/// [`MistakeList`].
pub const SPAM_MISTAKES_SEGMENT: &str = "spam-mistakes";

/// Where a [`MetricQuery`] is posted, under [`API_PREFIX`], which gives a
/// [`MetricPage`].
pub const SPAM_METRIC_PATH: &str = "/spam/metric";

/// Where a [`RejectionSearch`] is posted, under [`API_PREFIX`], which gives a
/// [`RejectionList`].
pub const SPAM_REJECTIONS_PATH: &str = "/spam/rejections";

/// The path of the [`SpamTextList`], under [`API_PREFIX`], where a
/// [`SpamTextAddition`] is posted. A text is one segment below, its hash, which
/// a [`Removal`] deletes.
pub const SPAM_TEXTS_PATH: &str = "/spam/texts";

/// The path of the [`ShadowStatus`], under [`API_PREFIX`], which a
/// [`ShadowEnding`] deletes.
pub const SHADOW_PATH: &str = "/shadow";
/// `POST` gives how the Shadow mode stands with what the labels show, a
/// [`ShadowStatus`]. The sample keeps that it was shown.
pub const SHADOW_REPORT_PATH: &str = "/shadow/report";

/// Where a [`LabelingLinkRequest`] is posted, under [`API_PREFIX`], which gives a
/// [`LabelingLinkMade`].
pub const LABELING_LINK_PATH: &str = "/shadow/labeling-link";

/// The path of the [`ClockStatus`], under [`API_PREFIX`], where a
/// [`ClockReset`] is posted.
pub const CLOCK_PATH: &str = "/clock";

/// Where an [`Activation`] is posted, under [`API_PREFIX`]: the link says of
/// which account it is.
pub const ACTIVATION_PATH: &str = "/activation";

/// The segment below a Hosted domain where the mode of its MTA-STS policy is
/// put as a [`MtaStsModeChange`].
pub const MTA_STS_MODE_SEGMENT: &str = "mta-sts-mode";

/// The path of the keys of the providers of reputation services, under
/// [`API_PREFIX`]. One is one segment below, the name of its provider, where a
/// [`ReputationKeyChange`] is put and which a [`Removal`] deletes. None is
/// ever read.
pub const REPUTATION_KEYS_PATH: &str = "/reputation/keys";

/// The path of the list of [`ServiceView`]s, the reputation services as they
/// stand, under [`API_PREFIX`].
pub const REPUTATION_SERVICES_PATH: &str = "/reputation/services";

/// Where a [`ReputationTest`] is posted, under [`API_PREFIX`], which gives the
/// [`ServiceView`]s of the services that were tested.
pub const REPUTATION_TESTS_PATH: &str = "/reputation/tests";

/// The path of the [`OutboundStatus`], under [`API_PREFIX`].
pub const OUTBOUND_PATH: &str = "/outbound";

/// Where an [`OutboundEnabling`] is posted, under [`API_PREFIX`], which gives
/// an [`OutboundEnabled`].
pub const OUTBOUND_ENABLE_PATH: &str = "/outbound/enable";

/// Where an [`OutboundDisabling`] is posted, under [`API_PREFIX`], which gives
/// an [`OutboundDisabled`].
pub const OUTBOUND_DISABLE_PATH: &str = "/outbound/disable";

/// The path of the [`BounceKeyList`], under [`API_PREFIX`].
pub const BOUNCE_KEYS_PATH: &str = "/bounce-keys";

/// Where a [`BounceKeyRotation`] is posted, under [`API_PREFIX`], which gives the
/// [`BounceKeyList`] after it.
pub const BOUNCE_KEYS_ROTATE_PATH: &str = "/bounce-keys/rotate";

/// What the handlers act on, injected by the binary.
pub struct Admin {
    /// The open store.
    pub store: Arc<Store>,
    /// The settings `store` holds.
    pub settings: Arc<Settings>,
    /// The Hosted domains and the accounts `store` holds.
    pub directory: Arc<Directory>,
    /// The Sending identities `store` holds.
    pub identities: Arc<Identities>,
    /// The keys of the bounce tokens `store` holds.
    pub bounce_keys: Arc<BounceKeys>,
    /// The DKIM keys of the Hosted domains `store` holds.
    pub dkim: Arc<DkimKeys>,
    /// Finds what each nameserver has where the record of a DKIM key belongs.
    pub published_dkim: PublishedDkim,
    /// The credentials of these accounts and identities.
    pub auth: Arc<Auth>,
    /// Verifies the DNS records of a Hosted domain.
    pub verifier: Verifier,
    /// The process clock.
    pub clock: Arc<dyn Clock>,
    /// The monotonic reading of `clock` when the process started.
    pub started: Duration,
    /// The version of the build.
    pub version: &'static str,
    /// The state of the certificates.
    pub certificates: tabellarius_acme::Status,
    /// Reads the count of internal failures since the start (NFR-14).
    pub internal_failures: Box<dyn Fn() -> u64 + Send + Sync>,
    /// Reads the reputation services a key of a provider is for, each with
    /// whether it is to be asked.
    pub reputation_services: ReputationServices,
    /// The reputation services, with their tests.
    pub reputation: Arc<Reputation>,
    /// Says why a setting cannot have a value now, by its key, when what else
    /// the server holds is against it.
    pub setting_refusal: SettingRefusal,
    /// Whether mail may leave, and from where.
    pub outbound: Outbound,
    /// Reads for how long a recipient stays on a Suppression list.
    pub suppression_retention: SuppressionRetention,
    /// Where the copies of the Shadow mode come from.
    pub shadow: ShadowSource,
    /// Where its sample is labeled.
    pub labeling: Arc<Labeling>,
    /// Has an account forget what the spam filter learned there, on the word of
    /// somebody, and gives the count of the examples.
    pub forget_learning: ForgetLearning,
}

/// Forgets, as [`Admin::forget_learning`] says.
pub type ForgetLearning =
    Box<dyn Fn(AccountId, Forget, Actor) -> BoxFuture<Result<u64, LearningError>> + Send + Sync>;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Judges the value of a setting, as [`Admin::setting_refusal`] says.
pub type SettingRefusal = Box<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// Reads the services of a provider, as [`Admin::reputation_services`] says.
pub type ReputationServices =
    Box<dyn Fn(Provider) -> Vec<(&'static Service, Standing)> + Send + Sync>;

/// The API over `admin`, its routes under [`API_PREFIX`]. It holds the
/// store until it and its clones are dropped.
pub fn router(admin: Admin) -> Router {
    let domain = format!("{DOMAINS_PATH}/{{domain}}");
    let host_names = format!("{domain}/{HOST_NAMES_SEGMENT}");
    let dkim = format!("{domain}/{DKIM_SEGMENT}");
    let account = format!("{ACCOUNTS_PATH}/{{address}}");
    let app_passwords = format!("{account}/{APP_PASSWORDS_SEGMENT}");
    let identity = format!("{SENDING_IDENTITIES_PATH}/{{name}}");
    let credentials = format!("{identity}/{SENDING_SECRETS_SEGMENT}");
    let alias = format!("{ALIASES_PATH}/{{address}}");
    let targets = format!("{alias}/{TARGETS_SEGMENT}");
    let api = Router::new()
        .route(STATUS_PATH, get(status::status))
        .route(SETTINGS_PATH, get(settings::list))
        .route(&format!("{SETTINGS_PATH}/{{key}}"), put(settings::change))
        .route(AUDIT_VERIFY_PATH, get(audit::verify))
        .route(ALERTS_PATH, get(alerts::alerts))
        .route(CERTIFICATES_PATH, get(certificates::certificates))
        .route(DOMAINS_PATH, get(domains::list).post(domains::add))
        .route(&domain, delete(domains::remove))
        .route(
            &format!("{domain}/{VERIFICATION_SEGMENT}"),
            get(domains::verify),
        )
        .route(
            &format!("{domain}/{MTA_STS_MODE_SEGMENT}"),
            put(domains::set_mta_sts_mode),
        )
        .route(&host_names, post(domains::add_host_name))
        .route(
            &format!("{host_names}/{{host_name}}"),
            delete(domains::remove_host_name),
        )
        .route(
            &format!("{domain}/{POSTMASTER_SEGMENT}"),
            put(accounts::set_postmaster),
        )
        .route(
            &format!("{domain}/{CATCH_ALL_SEGMENT}"),
            put(aliases::set_catch_all).delete(aliases::clear_catch_all),
        )
        .route(&dkim, get(dkim::show).post(dkim::create))
        .route(&format!("{dkim}/{DKIM_ROTATE_SEGMENT}"), post(dkim::rotate))
        .route(
            &format!("{dkim}/{DKIM_CONFIRM_SEGMENT}"),
            post(dkim::confirm),
        )
        .route(
            &format!("{dkim}/{DKIM_DISCARD_SEGMENT}"),
            post(dkim::discard),
        )
        .route(DKIM_PATH, get(dkim::list))
        .route(ALIASES_PATH, get(aliases::list).post(aliases::create))
        .route(&alias, get(aliases::show).delete(aliases::delete))
        .route(&targets, post(aliases::add_target))
        .route(
            &format!("{targets}/{{target}}"),
            delete(aliases::remove_target),
        )
        .route(ACCOUNTS_PATH, get(accounts::list).post(accounts::create))
        .route(&account, get(accounts::show))
        .route(
            &format!("{account}/{CHANGES_SEGMENT}"),
            post(accounts::change),
        )
        .route(
            &format!("{account}/{PASSWORD_RESET_SEGMENT}"),
            post(activation::reset_password),
        )
        .route(
            &app_passwords,
            get(app_passwords::list).post(app_passwords::create),
        )
        .route(
            &format!("{app_passwords}/{{id}}"),
            delete(app_passwords::revoke),
        )
        .route(
            SENDING_IDENTITIES_PATH,
            get(sending_identities::list).post(sending_identities::create),
        )
        .route(
            &identity,
            get(sending_identities::show).delete(sending_identities::delete),
        )
        .route(
            &format!("{identity}/{CHANGES_SEGMENT}"),
            post(sending_identities::change),
        )
        .route(
            &credentials,
            get(sending_identities::credentials).post(sending_identities::create_credential),
        )
        .route(
            &format!("{credentials}/{{id}}"),
            delete(sending_identities::revoke_credential),
        )
        .route(
            &format!("{identity}/{SUPPRESSIONS_SEGMENT}"),
            post(suppressions::search).delete(suppressions::remove),
        )
        .route(DELIVERY_RECORDS_PATH, post(deliveries::search))
        .route(
            &format!("{DELIVERY_RECORDS_PATH}/{{id}}"),
            get(deliveries::show),
        )
        .route(
            &format!("{account}/{SPAM_VERDICTS_SEGMENT}"),
            post(spam::verdicts),
        )
        .route(
            &format!("{account}/{SPAM_LEARNING_SEGMENT}"),
            delete(spam::forget),
        )
        .route(
            &format!("{account}/{SPAM_MISTAKES_SEGMENT}"),
            post(spam_metric::list),
        )
        .route(SPAM_METRIC_PATH, post(spam_metric::metric))
        .route(SPAM_REJECTIONS_PATH, post(spam::rejections))
        .route(SPAM_TEXTS_PATH, get(spam::texts).post(spam::add_text))
        .route(
            &format!("{SPAM_TEXTS_PATH}/{{hash}}"),
            delete(spam::remove_text),
        )
        .route(SHADOW_PATH, get(shadow::status).delete(shadow::end))
        .route(SHADOW_REPORT_PATH, post(shadow::report))
        .route(LABELING_LINK_PATH, post(labeling::make_link))
        .route(OUTBOUND_PATH, get(outbound::status))
        .route(OUTBOUND_ENABLE_PATH, post(outbound::enable))
        .route(OUTBOUND_DISABLE_PATH, post(outbound::disable))
        .route(BOUNCE_KEYS_PATH, get(bounce_keys::show))
        .route(BOUNCE_KEYS_ROTATE_PATH, post(bounce_keys::rotate))
        .route(CLOCK_PATH, get(clock::status).post(clock::reset))
        .route(ACTIVATION_PATH, post(activation::activate))
        .route(
            &format!("{REPUTATION_KEYS_PATH}/{{provider}}"),
            put(reputation::set_key).delete(reputation::remove_key),
        )
        .route(REPUTATION_SERVICES_PATH, get(reputation::services))
        .route(REPUTATION_TESTS_PATH, post(reputation::test))
        .with_state(Arc::new(admin));
    Router::new()
        .nest(API_PREFIX, api)
        .fallback(async || problem(StatusCode::NOT_FOUND, None))
        .method_not_allowed_fallback(async || problem(StatusCode::METHOD_NOT_ALLOWED, None))
}
