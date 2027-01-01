//! The replay property (AD-5 Proof) over the registry this binary
//! assembles: random ops of every registered variant, replayed onto an
//! empty store, give identical logical dumps. A variant nobody taught
//! [`Run::submit`] to make fails the test, so a family cannot join the
//! registry without it. The store's own suite runs the same property over
//! its test families.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::env::VarError;
use std::fs;
use std::hash::BuildHasher;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tabellarius_acme::{
    AcmeFamily, AcmeOp, AttemptOutcome, DnsRecord, RemoveAccount, RemoveAttempt, RemoveCertificate,
    RemoveKeptCertificate, RemoveOrder, StoreAccount, StoreAttempt, StoreCertificate, StoreOrder,
};
use tabellarius_alert::{AlertFamily, AlertOp, ClearAlert, PruneAlerts, RaiseAlert, RewordAlert};
use tabellarius_audit::{Action, AuditFamily, OwnedAddress, Target};
use tabellarius_auth::{
    AuthFamily, AuthOp, CreateAppPassword, CreateSendingCredential, IssueActivationLink,
    PrincipalType, Protocol, PruneActivationLinks, RedeemActivationLink, RehashAppPassword,
    RehashSendingCredential, ReplacePasswordHash, RevokeAppPassword, RevokePassword,
    RevokeSendingCredential, RevokeSendingCredentials, Scopes, SecondFactorKind, StoreSecondFactor,
};
use tabellarius_config::{Secret, Settings};
use tabellarius_crypto::{
    CREDENTIAL_NAME, CredentialName, DkimKey, MasterKeys, SigningKey, SigningKeyType,
};
use tabellarius_delivery::{
    AppendTarget, AppendedBytes, Delivery, Destination, FanOut, IncomingMessage, Receipt,
    ReceivedMail, Reception, Recipient, ReturnPath,
};
use tabellarius_directory::{AccountChange, AliasChange, Directory, Snapshot};
use tabellarius_identity::{
    BounceKeys, DkimKeys, Failure, Identities, LimitsAsked, ListRecipients, NewIdentity,
    Replacement, SuppressionCause, SuppressionPeriod, UnsubscribeKeys, prune_known_recipients,
    prune_suppressions,
};
use tabellarius_pim::{AddressKey, PimFamily, PimOp, Recipient as Correspondent};
use tabellarius_queue::{
    Answer, AttemptResult, BounceReport, DropReason, Envelope, Findings, InboundId, InboundMessage,
    Notify, OriginalRecipient, Outbound, OutboundMessage, OutboundRecipient, Outcome, OwnCause,
    Recipient as EnvelopeRecipient, Returned, Route, SuppressedBy, SuppressedRecipient,
    TlsRequirement, UnsubscribeWay, Unsubscribes,
};
use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{
    Example, Label, Said, Source, Tokens, Training, sign_with, train, untrain,
};
use tabellarius_spam::{
    AddSpamText, AuthorProof, Cause, Compute, Facts, Filter, Layers, Mail, PruneSpamTexts,
    Refusals, RemoveSpamText, Score, ServerFindings, ServerLayer, ServerReport, ServerRound,
    SpamFamily, SpamOp, TextHash, Thresholds,
};
use tabellarius_store::test_families::TEST_KEK_HEX;
use tabellarius_store::{
    Batch, DatabaseKind, DatabaseName, DestroyShadowDek, FlagAction, FlagChange, KeyringFamily,
    KeyringOp, Keyword, MailboxFamily, MailboxName, MailboxOp, RetireAccountDek, SequenceFamily,
    SequenceOp, Store,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::dkim::{DkimKeyType, Selector};
use tabellarius_types::egress::reputation::Provider;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{
    AccountId, AliasId, AllocatedId, AppPasswordId, DeliveryId, MailboxId, MessageId,
    SendingCredentialId, SendingIdentityId, SendingRecipientId,
};
use tabellarius_types::limits::{
    BOUNCE_KEY_TAKEN_AFTER, CHANGE_LOG_RETENTION, DELIVERY_HISTORY_RETENTION,
    DKIM_RETIRED_RECORD_KEPT, INBOUND_RECORD_RETENTION, SENDING_RECIPIENT_DATED_EVERY,
    SENDING_RECIPIENT_RETENTION, SPAM_TEXT_HASH_BYTES, SUPPRESSION_LIST_RETENTION,
    UNSUBSCRIBE_KEY_SIGNS, UNSUBSCRIBE_KEY_TAKEN_AFTER, WALL_CLOCK_RECORD_INTERVAL,
};
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SourceNetwork,
};
use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeOutcome, Unsubscriber};
use tabellarius_types::{Clock, ManualClock};

use crate::registry::{assemble, intents, lifecycle};
use crate::settings;

const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

/// The cases of a run: each opens three stores.
const CASES: u64 = 6;
/// The random ops of a case, beside one of each variant.
const RANDOM_OPS: usize = 40;
/// Those of the keys of the links to unsubscribe, which follow.
const RANDOM_KEY_OPS: usize = 2;
/// The variable naming the seed of a run to reproduce, as in the store's
/// suite.
const SEED_VARIABLE: &str = "TABELLARIUS_REPLAY_SEED";

/// A small seeded generator (SplitMix64).
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn seed() -> u64 {
    match std::env::var(SEED_VARIABLE) {
        Ok(seed) => seed
            .parse()
            .unwrap_or_else(|error| panic!("{SEED_VARIABLE}={seed:?} is not a seed: {error}")),
        Err(VarError::NotPresent) => RandomState::new().hash_one(SEED_VARIABLE),
        Err(error) => panic!("{SEED_VARIABLE} is not a seed: {error}"),
    }
}

/// Prints the seed when the case it guards panics.
struct SeedReport(u64);

impl Drop for SeedReport {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "the replay property failed for seed {seed}; rerun with {SEED_VARIABLE}={seed}",
                seed = self.0
            );
        }
    }
}

/// A scratch directory of its own, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The Master key of the test generations 1 to `newest`.
fn master_keys(directory: &Path, newest: usize) -> Arc<MasterKeys> {
    let directory = directory.join(format!("credentials-{newest}"));
    fs::create_dir_all(&directory).expect("created");
    let credential: String = (1..=newest)
        .map(|generation| {
            let mut key = TEST_KEK_HEX.to_owned();
            key.replace_range(..2, &format!("{generation:02x}"));
            format!("{generation} {key}\n")
        })
        .collect();
    fs::write(directory.join(CREDENTIAL_NAME), credential).expect("written");
    Arc::new(MasterKeys::load(Some(&directory), &CredentialName::default()).expect("test KEKs"))
}

async fn open(data: &Path, keys: Arc<MasterKeys>) -> Store {
    open_by(Arc::new(ManualClock::new(AT)), data, keys).await
}

/// [`open`] with `clock`, so that time can pass.
async fn open_by(clock: Arc<ManualClock>, data: &Path, keys: Arc<MasterKeys>) -> Store {
    fs::create_dir_all(data).expect("created");
    let registry = Arc::new(assemble().expect("registry"));
    let intents = Arc::new(intents().expect("handlers"));
    Store::open_with_intents(data, keys, registry, intents, clock)
        .await
        .expect("opened")
}

async fn load_directory(store: &Store) -> Directory {
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    Directory::load(server, Vec::new(), store)
        .await
        .expect("loaded")
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn alias(number: u64) -> AliasId {
    AliasId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

/// The account whose database is replayed too: the first one created.
const HOME: u64 = 1;

/// The first account of those the keyring alone knows, out of the way of the
/// ids the directory gives.
const FIRST_KEYS_ONLY: u64 = 1_000_000;

/// Has the messages of some lengths in Junk and the others in the Inbox, so
/// that both kinds of verdicts are replayed.
struct ByLength;

impl ServerLayer for ByLength {
    const NAME: &'static str = "by-length";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let is_even = mail.bytes().len().is_multiple_of(2);
        let points = Score::points(if is_even { 7 } else { 1 });
        Ok(ServerReport::new().signal("length", points, None))
    }
}

/// The store the ops go to, with what it takes to make valid ones.
struct Run<'a> {
    generator: &'a mut Generator,
    store: Arc<Store>,
    settings: Settings,
    directory: Arc<Directory>,
    identities: Arc<Identities>,
    dkim: DkimKeys,
    bounce_keys: BounceKeys,
    unsubscribe_keys: Arc<UnsubscribeKeys>,
    /// The one of `store`.
    clock: Arc<ManualClock>,
    /// The newest DEK generation of each account from [`FIRST_KEYS_ONLY`]
    /// but those a retirement was recorded of, whose database no longer
    /// opens.
    accounts: &'a mut BTreeMap<u64, u32>,
    next_account: &'a mut u64,
    /// The id of the App password created last.
    last_app_password: &'a mut u64,
    /// The id of the credential of a Sending identity created last.
    last_sending_credential: &'a mut u64,
}

impl Run<'_> {
    fn actor(&mut self) -> Actor {
        let principal = match self.generator.below(3) {
            0 => Principal::System,
            1 => Principal::LocalPeer { uid: 1000 },
            _ => Principal::Account(self.any_account()),
        };
        let mut actor = Actor::new(principal);
        if self.generator.below(2) == 0 {
            actor = actor.with_reason("a reason").expect("short");
        }
        if self.generator.below(2) == 0 {
            actor = actor.with_client("a client");
        }
        actor
    }

    fn any_account(&mut self) -> AccountId {
        account(1 + self.generator.below(5))
    }

    /// An action whose entry names one of a few addresses.
    fn send_as_grant(&mut self) -> Action {
        let address = format!("user{}@example.org", self.generator.below(3));
        Action::AccountSendAsGrant {
            send_as: OwnedAddress {
                account: self.any_account(),
                address: Address::parse_typed(&address).expect("an address"),
            },
        }
    }

    async fn commit(&mut self, name: DatabaseName, fill: impl FnOnce(&mut Self, &mut Batch)) {
        let at = AT + i64::try_from(self.generator.below(1000)).expect("small");
        let mut batch = Batch::new(self.actor(), Origin::Administrator, at);
        fill(self, &mut batch);
        self.store.submit(name, batch).await.expect("committed");
    }

    async fn new_account(&mut self) -> u64 {
        let number = *self.next_account;
        *self.next_account += 1;
        let keys = self.store.new_account_keys(account(number)).expect("keys");
        self.commit(GLOBAL, |_, batch| {
            batch.push::<KeyringFamily>(keys);
        })
        .await;
        self.accounts.insert(number, 1);
        number
    }

    async fn rotate(&mut self, number: u64) {
        let actor = self.actor();
        let generation = self
            .store
            .rotate_account_dek(account(number), actor, Origin::System, AT)
            .await
            .expect("rotated");
        self.accounts.insert(number, generation.get());
    }

    async fn raise(&mut self, name: DatabaseName, kind: DatabaseKind) {
        self.commit(name, |run, batch| {
            let above = run.generator.below(4000);
            let raise = SequenceOp::raise(kind, above).expect("a kind with an op log");
            batch.push::<SequenceFamily>(raise);
        })
        .await;
    }

    /// An op of the variant `name` about one of a few conditions, so some are
    /// open, open twice or cleared when it applies.
    fn alert(&mut self, name: &str) -> AlertOp {
        let kind = "op-log-growth".to_owned();
        let subject = format!("database {}", self.generator.below(3));
        let at_unix_ms = AT + i64::try_from(self.generator.below(1000)).expect("small");
        match name {
            "RaiseAlert" => AlertOp::RaiseAlert(RaiseAlert {
                id: None,
                kind,
                subject,
                text: format!("text {}", self.generator.below(9)),
                at_unix_ms,
            }),
            "RewordAlert" => AlertOp::RewordAlert(RewordAlert {
                kind,
                subject,
                text: format!("another text {}", self.generator.below(9)),
            }),
            "ClearAlert" => AlertOp::ClearAlert(ClearAlert {
                kind,
                subject,
                at_unix_ms,
            }),
            "PruneAlerts" => AlertOp::PruneAlerts(PruneAlerts {
                cleared_before_unix_ms: at_unix_ms,
            }),
            _ => panic!("no generator for {name} of alert: add one here with the variant"),
        }
    }

    /// Ops the last of which is of the variant `name`, about one of a few texts
    /// that are on the list or not.
    fn spam_text(&mut self, name: &str) -> Vec<SpamOp> {
        let hash = |run: &mut Self| {
            let byte = u8::try_from(run.generator.below(5)).expect("small");
            TextHash::try_from(vec![byte; SPAM_TEXT_HASH_BYTES]).expect("a hash")
        };
        let at = |run: &mut Self| AT + i64::try_from(run.generator.below(1000)).expect("small");
        let added = AddSpamText::new(hash(self), at(self));
        let op = match name {
            "AddSpamText" => SpamOp::AddSpamText(AddSpamText::new(hash(self), at(self))),
            "RemoveSpamText" => SpamOp::RemoveSpamText(RemoveSpamText { hash: hash(self) }),
            "PruneSpamTexts" => SpamOp::PruneSpamTexts(PruneSpamTexts {
                added_before_unix_ms: at(self),
            }),
            "ListVotedTexts" => {
                let mut few = || vec![self.generator.below(5); SPAM_TEXT_HASH_BYTES];
                let of = json!({ "listed": [[few(), AT], [few(), AT + 1]], "removed": [few()] });
                SpamOp::ListVotedTexts(serde_json::from_value(of).expect("texts"))
            }
            _ => panic!("no generator for {name} of spam: add one here with the variant"),
        };
        vec![SpamOp::AddSpamText(added), op]
    }

    /// Ops the last of which is of the variant `name`, after those it needs,
    /// about one of a few accounts.
    fn auth(&mut self, name: &str) -> Vec<AuthOp> {
        let account = account(1 + self.generator.below(3));
        let principals = PrincipalType::ALL;
        let principal = principals[usize::from(self.generator.below(2) == 0)];
        let generation = self.store.newest_server_dek_generation();
        let generation = generation.expect("a key").get();
        let mut hash = [0; 32];
        for part in hash.chunks_mut(8) {
            part.copy_from_slice(&self.generator.next().to_le_bytes());
        }
        let lifetime = i64::try_from(self.generator.below(1000)).expect("small");
        let issue = |expires_at_unix_ms| {
            AuthOp::IssueActivationLink(IssueActivationLink {
                account,
                principal,
                generation,
                hash,
                issued_at_unix_ms: AT,
                expires_at_unix_ms,
            })
        };
        let first = format!("a hash {}", self.generator.below(9));
        let redeem = AuthOp::RedeemActivationLink(RedeemActivationLink {
            account,
            principal,
            generation,
            hash,
            password: first.clone(),
        });
        match name {
            "IssueActivationLink" => vec![issue(AT + lifetime)],
            "RedeemActivationLink" => vec![issue(AT + 1000 + lifetime), redeem],
            "ReplacePasswordHash" => {
                let replace = ReplacePasswordHash {
                    account,
                    verified: Some(first),
                    password: format!("another hash {}", self.generator.below(9)),
                };
                let replace = AuthOp::ReplacePasswordHash(replace);
                vec![issue(AT + 1000 + lifetime), redeem, replace]
            }
            "RevokePassword" => {
                let revoke = AuthOp::RevokePassword(RevokePassword { account });
                vec![issue(AT + 1000 + lifetime), redeem, revoke]
            }
            "PruneActivationLinks" => {
                let prune = PruneActivationLinks {
                    expired_by_unix_ms: AT
                        + i64::try_from(self.generator.below(1000)).expect("small"),
                    // Some were issued later than that.
                    issued_by_unix_ms: AT - 1
                        + i64::try_from(self.generator.below(2)).expect("small"),
                };
                vec![issue(AT + lifetime), AuthOp::PruneActivationLinks(prune)]
            }
            "StoreSecondFactor" => {
                let kind = SecondFactorKind::ALL[usize::from(self.generator.below(2) == 0)];
                vec![AuthOp::StoreSecondFactor(StoreSecondFactor {
                    account,
                    kind,
                    slot: u16::try_from(self.generator.below(3)).expect("small"),
                    generation: (self.generator.below(2) == 0).then_some(generation),
                    secret: hash.to_vec(),
                })]
            }
            "CreateAppPassword" | "RevokeAppPassword" | "RehashAppPassword" => {
                *self.last_app_password += 1;
                let id = NonZeroU64::new(*self.last_app_password).expect("not zero");
                let id = AppPasswordId::from_allocated(id);
                let protocol = Protocol::ALL[usize::from(self.generator.below(2) == 0)];
                let create = AuthOp::CreateAppPassword(CreateAppPassword {
                    id,
                    account,
                    scopes: Scopes::of(protocol),
                    generation,
                    hash,
                    label: format!("device {}", self.generator.below(9)),
                    created_at_unix_ms: AT + lifetime,
                });
                let then = match name {
                    "RevokeAppPassword" => {
                        Some(AuthOp::RevokeAppPassword(RevokeAppPassword { id, account }))
                    }
                    "RehashAppPassword" => {
                        hash.reverse();
                        Some(AuthOp::RehashAppPassword(RehashAppPassword {
                            id,
                            account,
                            generation,
                            hash,
                        }))
                    }
                    _ => None,
                };
                std::iter::once(create).chain(then).collect()
            }
            "CreateSendingCredential"
            | "RevokeSendingCredential"
            | "RehashSendingCredential"
            | "RevokeSendingCredentials" => {
                *self.last_sending_credential += 1;
                let id = NonZeroU64::new(*self.last_sending_credential).expect("not zero");
                let id = SendingCredentialId::from_allocated(id);
                let identity = SendingIdentityId::from_allocated(account.allocated());
                let create = AuthOp::CreateSendingCredential(CreateSendingCredential {
                    id,
                    identity,
                    generation,
                    hash,
                    label: format!("host {}", self.generator.below(9)),
                    created_at_unix_ms: AT + lifetime,
                });
                let then = match name {
                    "RevokeSendingCredential" => {
                        let revoke = RevokeSendingCredential { id, identity };
                        Some(AuthOp::RevokeSendingCredential(revoke))
                    }
                    "RehashSendingCredential" => {
                        hash.reverse();
                        Some(AuthOp::RehashSendingCredential(RehashSendingCredential {
                            id,
                            identity,
                            generation,
                            hash,
                        }))
                    }
                    "RevokeSendingCredentials" => {
                        let revoke = RevokeSendingCredentials { identity };
                        Some(AuthOp::RevokeSendingCredentials(revoke))
                    }
                    _ => None,
                };
                std::iter::once(create).chain(then).collect()
            }
            _ => panic!("no generator for {name} of auth: add one here with the variant"),
        }
    }

    /// Stores the key of a provider and returns the name it has.
    async fn store_secret(&mut self) -> &'static str {
        let picked = self.generator.below(Provider::ALL.len() as u64);
        let key = Provider::ALL[usize::try_from(picked).expect("small")].secret();
        let (value, width) = (self.generator.next(), Provider::KEY_MIN_CHARS);
        let secret = Secret::new(format!("{value:0width$x}"));
        let actor = self.actor();
        self.settings
            .set_secret(&self.store, actor, AT, key, secret)
            .await
            .expect("set");
        key
    }

    /// Adds a Hosted domain and returns its name.
    async fn new_domain(&mut self) -> DomainName {
        let domain = format!("d{:x}.example", self.generator.next());
        let domain = DomainName::parse(&domain).expect("a name");
        let actor = self.actor();
        self.directory
            .create_domain(&self.store, actor, AT, domain.clone(), None)
            .await
            .expect("added");
        domain
    }

    /// Creates a Sending identity that sends as a new domain, then does to it
    /// what the variant `name` is of.
    async fn submit_identity(&mut self, name: &str) {
        let domain = self.new_domain().await;
        let sender =
            |text: &str| AllowedSender::parse_typed(&format!("{text}@{domain}")).expect("a sender");
        let source = |text: &str| SourceNetwork::parse_typed(text).expect("a source");
        let identity = format!("shop-{:x}", self.generator.next());
        let identity = SendingIdentityName::parse_typed(&identity).expect("a name");
        let kind = match name {
            "KnowRecipients"
            | "PruneKnownRecipients"
            | "DeleteKnownRecipients"
            | "UnsubscribeRecipient"
            | "RecordUnsubscribe" => SendingIdentityType::List,
            _ => SendingIdentityType::ALL[usize::from(self.generator.below(2) == 0)],
        };
        let limits = LimitsAsked {
            per_day: Some(1 + u32::try_from(self.generator.below(1000)).expect("small")),
            ..LimitsAsked::default()
        };
        let sources = match self.generator.below(2) {
            0 => BTreeSet::new(),
            _ => ["192.0.2.1", "2001:db8::/32"].map(source).into(),
        };
        let new = NewIdentity {
            name: identity.clone(),
            kind,
            senders: ["shop", "news-*"].map(sender).into(),
            sources,
            limits,
        };
        let (actor, then) = (self.actor(), self.actor());
        let (identities, store) = (&self.identities, &self.store);
        let created = identities.create(store, actor, AT, new).await;
        created.expect("created");
        if name == "ResumeSendingIdentity" {
            let by = Actor::new(Principal::System);
            let suspended = identities.suspend(store, by, AT, identity.clone()).await;
            suspended.expect("suspended");
        }
        let done = match name {
            "CreateSendingIdentity" => return,
            "ChangeSendingIdentity" => {
                let to = Replacement {
                    senders: Some([sender("*")].into()),
                    sources: Some([source("192.0.2.0/24")].into()),
                    limits: LimitsAsked::default(),
                };
                let changed = identities.change(store, then, AT, identity, to).await;
                changed.map(drop)
            }
            "SuspendSendingIdentity" => {
                let suspended = identities.suspend(store, then, AT, identity).await;
                suspended.map(drop)
            }
            "ResumeSendingIdentity" => {
                let resumed = identities.resume(store, then, AT, identity).await;
                resumed.map(drop)
            }
            "DeleteSendingIdentity" => identities.delete(store, then, AT, identity).await,
            "SuppressRecipient"
            | "RemoveSuppression"
            | "PruneSuppressions"
            | "DeleteSuppressionList" => {
                self.suppress_and(name, identity, then).await;
                return;
            }
            "KnowRecipients"
            | "PruneKnownRecipients"
            | "DeleteKnownRecipients"
            | "UnsubscribeRecipient"
            | "RecordUnsubscribe" => {
                self.send_list_mail_and(name, identity, then).await;
                return;
            }
            _ => panic!("no generator for {name} of identity: add one here with the variant"),
        };
        done.expect("done");
    }

    /// Makes another key of the bounce tokens, and lets go of it in its time if
    /// the variant `name` does.
    async fn submit_bounce_key(&mut self, name: &str) {
        let actor = self.actor();
        let (keys, store) = (&self.bounce_keys, &self.store);
        let made = keys.rotate(store, actor, AT).await;
        made.expect("made");
        let taken = i64::try_from(BOUNCE_KEY_TAKEN_AFTER.as_millis()).expect("days");
        // One that was never pruned would leave no room in the end.
        keys.keep(store, AT + taken + 1).await.expect("kept");
        assert!(
            matches!(name, "MakeBounceKey" | "PruneBounceKeys"),
            "no generator for {name} of identity: add one here with the variant"
        );
    }

    /// Does to the keys of the links to unsubscribe what the variant `name` is of.
    /// Months pass for the whole store.
    async fn submit_unsubscribe_key(&mut self, name: &str) {
        let (keys, store) = (&self.unsubscribe_keys, &self.store);
        let passes = async |time: Duration| {
            // The store follows a long way only from a time it recorded itself.
            let shortly = WALL_CLOCK_RECORD_INTERVAL + Duration::from_millis(1);
            for passed in [shortly, time + shortly] {
                self.clock.elapse(passed);
                store.maintain(&NoAlerts).await.expect("maintained");
            }
            let kept = keys.keep(store, self.clock.now_unix_ms()).await;
            kept.expect("kept");
        };
        match name {
            "MakeUnsubscribeKey" => passes(UNSUBSCRIBE_KEY_SIGNS).await,
            "PruneUnsubscribeKeys" => {
                passes(UNSUBSCRIBE_KEY_SIGNS).await;
                passes(UNSUBSCRIBE_KEY_TAKEN_AFTER).await;
            }
            "SealUnsubscribeKey" => {
                store.rotate_server_dek().await.expect("rotated");
                passes(Duration::ZERO).await;
            }
            _ => panic!("no generator for {name} of identity: add one here with the variant"),
        }
    }

    /// Queues List mail of `identity`, then does to its recipients what the variant
    /// `name` is of.
    async fn send_list_mail_and(&mut self, name: &str, identity: SendingIdentityName, by: Actor) {
        let (id, _) = self.identities.snapshot().named(&identity).expect("there");
        self.new_submission(id).await;
        let (identities, store) = (&self.identities, &self.store);
        match name {
            "KnowRecipients" => {}
            "PruneKnownRecipients" => {
                let kept = SENDING_RECIPIENT_RETENTION + SENDING_RECIPIENT_DATED_EVERY;
                let kept = i64::try_from(kept.as_millis()).expect("days");
                let pruned = prune_known_recipients(store, AT + kept + 1).await;
                pruned.expect("pruned");
            }
            "DeleteKnownRecipients" => {
                let deleted = identities.delete(store, by, AT, identity).await;
                deleted.expect("deleted");
            }
            _ => {
                let outbound = Arc::new(Outbound::new(Arc::new(ManualClock::new(AT))));
                let claim = outbound.claim(store, AT, &BTreeSet::new()).await;
                let claim = claim.expect("read").expect("one is due");
                let address = AddressKey::of("user0@example.net").expect("an address");
                let keys = Arc::clone(&self.unsubscribe_keys);
                let unsubscribes =
                    Arc::new(Unsubscribes::new(Arc::clone(identities), keys, outbound));
                let source = tabellarius_queue::Source::Identity(id);
                let known = unsubscribes.recipients(store, source, vec![address]).await;
                let ListRecipients::Of(known) = known.expect("read") else {
                    panic!("it sends List mail");
                };
                let of = Unsubscriber {
                    recipient: known[0].expect("noted"),
                    delivery: claim.recipients[0].delivery,
                };
                let way = match self.generator.below(2) {
                    0 => UnsubscribeWay::Link,
                    _ => UnsubscribeWay::Mail,
                };
                let outcome = unsubscribes.unsubscribe(store, of, way, AT, |_| ());
                let outcome = outcome.await;
                assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
            }
        }
    }

    /// Gives a new domain DKIM keys, then does to them what the variant `name` is
    /// of.
    async fn submit_dkim(&mut self, name: &str) {
        let domain = self.new_domain().await;
        let (actor, then) = (self.actor(), self.actor());
        let (dkim, store) = (&self.dkim, &self.store);
        let system = || Actor::new(Principal::System);
        let of = || domain.clone();
        if matches!(name, "ImportDkimKey" | "SealDkimKey") {
            let key = DkimKey::generate(DkimKeyType::Ed25519).expect("a key");
            let selector = Selector::parse("Modoboa").expect("a selector");
            let imported = dkim.import(store, actor, AT, of(), selector, key).await;
            imported.expect("imported");
            if name == "SealDkimKey" {
                store.rotate_server_dek().await.expect("rotated");
                dkim.seal_again(store, AT).await.expect("sealed again");
            }
            return;
        }
        let confirm = async |by: Actor, at: i64| {
            let waiting = dkim.waiting(store, of()).await.expect("they wait");
            let confirmed = dkim.confirm(store, by, at, waiting, false).await;
            confirmed.expect("confirmed");
        };
        let made = dkim.create(store, actor, AT, of()).await;
        made.expect("made");
        match name {
            "CreateDkimKeys" => {}
            "ConfirmDkimKeys" => {
                confirm(system(), AT).await;
                let made = dkim.rotate(store, system(), AT, of()).await;
                made.expect("made");
                confirm(then, AT).await;
            }
            "DiscardDkimKeys" => {
                let discarded = dkim.discard(store, then, AT, of()).await;
                discarded.expect("discarded");
            }
            "PruneDkimKeys" => {
                confirm(system(), AT).await;
                let made = dkim.rotate(store, system(), AT, of()).await;
                made.expect("made");
                confirm(system(), AT).await;
                let kept = i64::try_from(DKIM_RETIRED_RECORD_KEPT.as_millis()).expect("days");
                let made = dkim.rotate(store, then, AT + kept + 1, of()).await;
                made.expect("made");
            }
            "DeleteDkimKeys" => {
                let directory = &self.directory;
                let removed = directory.remove_domain(store, then, AT, of()).await;
                removed.expect("removed");
                dkim.forget_removed(store, AT).await.expect("deleted");
            }
            _ => panic!("no generator for {name} of identity: add one here with the variant"),
        }
    }

    /// Puts some recipients on the Suppression list of `identity`, then does to
    /// it what the variant `name` is of.
    async fn suppress_and(&mut self, name: &str, identity: SendingIdentityName, by: Actor) {
        let (id, _) = self.identities.snapshot().named(&identity).expect("there");
        let period = SuppressionPeriod {
            now_unix_ms: AT,
            lasts: SUPPRESSION_LIST_RETENTION,
        };
        let recipient = |number: u64| format!("User{number}@example.net");
        for number in 0..=self.generator.below(3) {
            let delivery = std::num::NonZeroU64::MIN.saturating_add(self.generator.below(1000));
            let failure = Failure {
                identity: id,
                recipient: &recipient(number),
                cause: SuppressionCause::InvalidAddress,
                delivery: DeliveryId::from_allocated(delivery),
                code: Some(550),
                enhanced: Some("5.1.1".to_owned()),
                answer: Some("No such user"),
            };
            let batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
            let (identities, failures) = (&self.identities, [failure]);
            let submitted = identities.submit_failures(&self.store, batch, &failures, period);
            let submitted = submitted.await;
            submitted.expect("committed");
        }
        let (identities, store) = (&self.identities, &self.store);
        match name {
            "SuppressRecipient" => {}
            "RemoveSuppression" => {
                let address = AddressKey::of(&recipient(0)).expect("an address");
                let removed =
                    identities.remove_suppression(store, by, AT, identity, address, period);
                assert!(removed.await.expect("removed"));
            }
            "PruneSuppressions" => {
                let now_unix_ms = period.expiry_unix_ms(AT);
                let later = SuppressionPeriod {
                    now_unix_ms,
                    ..period
                };
                let pruned = prune_suppressions(store, later).await;
                pruned.expect("pruned");
            }
            _ => {
                let deleted = identities.delete(store, by, AT, identity).await;
                deleted.expect("deleted");
            }
        }
    }

    /// Adds a Hosted domain with a client host name and returns both.
    async fn new_host_name(&mut self) -> (DomainName, DomainName) {
        let domain = self.new_domain().await;
        let host_name = DomainName::parse(&format!("imap.{domain}")).expect("a name");
        let actor = self.actor();
        self.directory
            .add_host_name(&self.store, actor, AT, domain.clone(), host_name.clone())
            .await
            .expect("added");
        (domain, host_name)
    }

    /// An op of the variant `name` about one of a few accounts or groups, so
    /// what some hold is replaced or removed.
    fn acme(&mut self, name: &str) -> AcmeOp {
        let domain = (self.generator.below(2) == 0).then(|| "example.org".to_owned());
        let part = u32::try_from(self.generator.below(2)).expect("small");
        let directory = format!("https://ca{}.example.com/", self.generator.below(2));
        let removed = i64::from(part);
        let issued_at = AT + i64::try_from(self.generator.below(2)).expect("small");
        match name {
            "RemoveCertificate" => {
                let part = removed;
                return AcmeOp::RemoveCertificate(RemoveCertificate { domain, part });
            }
            "RemoveAttempt" => {
                let part = removed;
                return AcmeOp::RemoveAttempt(RemoveAttempt { domain, part });
            }
            "RemoveAccount" => return AcmeOp::RemoveAccount(RemoveAccount { directory }),
            "StoreAttempt" => {
                let outcome = match self.generator.below(4) {
                    0 => AttemptOutcome::Begun,
                    1 => AttemptOutcome::Obtained,
                    2 => AttemptOutcome::ObtainedInPart,
                    _ => AttemptOutcome::Failed("refused".to_owned()),
                };
                return AcmeOp::StoreAttempt(StoreAttempt {
                    domain,
                    part,
                    directory,
                    at_unix_ms: AT,
                    outcome,
                });
            }
            "RemoveKeptCertificate" => {
                return AcmeOp::RemoveKeptCertificate(RemoveKeptCertificate {
                    domain,
                    part: removed,
                    issued_at_unix_ms: issued_at,
                });
            }
            "StoreOrder" => {
                let hosts = (0..=self.generator.below(2)).map(|at| format!("host{at}.example.org"));
                let names: Vec<_> = hosts.collect();
                let records = names.iter().map(|host| DnsRecord {
                    host: host.clone(),
                    value: format!("value{}", self.generator.below(9)),
                });
                return AcmeOp::StoreOrder(StoreOrder {
                    domain,
                    part,
                    url: format!("{directory}order"),
                    directory,
                    records: records.collect(),
                    names,
                    made_at_unix_ms: AT,
                    replaces_records: self.generator.below(2) == 0,
                });
            }
            "RemoveOrder" => {
                let part = removed;
                return AcmeOp::RemoveOrder(RemoveOrder { domain, part });
            }
            _ => {}
        }
        let key_type = SigningKeyType::EcdsaP256;
        let key = SigningKey::generate(key_type).expect("generated");
        let sealed = self.store.seal_signing_key(&key, b"a row").expect("sealed");
        match name {
            "StoreAccount" => AcmeOp::StoreAccount(StoreAccount {
                directory,
                key_generation: sealed.generation.get(),
                sealed_key: sealed.sealed,
            }),
            "StoreCertificate" | "KeepCertificate" => {
                let certificate = StoreCertificate {
                    domain,
                    part,
                    names: vec![format!("host{}.example.org", self.generator.below(9))],
                    key_type: key_type.name().to_owned(),
                    key_generation: sealed.generation.get(),
                    sealed_key: sealed.sealed,
                    chain: format!("chain {}", self.generator.below(9)),
                    directory,
                    issued_at_unix_ms: issued_at,
                };
                if name == "KeepCertificate" {
                    AcmeOp::KeepCertificate(certificate)
                } else {
                    AcmeOp::StoreCertificate(certificate)
                }
            }
            _ => panic!("no generator for {name} of acme: add one here with the variant"),
        }
    }

    /// Creates an account in a Hosted domain of its own and returns its
    /// address.
    async fn new_mailbox_account(&mut self) -> Address {
        let domain = self.new_domain().await;
        let address = Address::new("user01", domain).expect("an address");
        let actor = self.actor();
        let created = self
            .directory
            .create_account(&self.store, actor, AT, address.clone(), |_, _| Ok(()))
            .await
            .expect("created");
        assert!(created.store_ready);
        address
    }

    /// Delivers a message to the first account, of which others may be
    /// answers and which may be there already: straight into it, or from a
    /// record that leads to another account too.
    async fn deliver(&mut self) {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
        let layers = Layers::none().then_server(ServerRound::new().with(ByLength));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let delivery = Delivery::with_filter(Arc::clone(&clock), filter, Arc::new(()));
        let received = format!(
            "Message-ID: <{}@example.org>\r\nIn-Reply-To: <{}@example.org>\r\n\
             Subject: Re: subject {}\r\nTo: user01@example.org\r\n\r\nA text.\r\n",
            self.generator.below(5),
            self.generator.below(5),
            // Of one digit or two, for messages of two lengths.
            [1, 22][usize::from(self.generator.below(2) == 0)]
        );
        if self.generator.below(3) == 0 {
            let directory = Arc::clone(&self.directory);
            let reception = Reception::new(clock, Arc::new(delivery), directory);
            return self.fan_out(&reception, received).await;
        }
        let (size, received) = (received.len(), std::io::Cursor::new(received));
        let message = match self.generator.below(3) {
            0 => {
                let client = self.envelope().client;
                IncomingMessage::mail(&ReturnPath::null(), &[], client, AT, size, received)
            }
            1 => IncomingMessage::notification(AT, size, received),
            _ => IncomingMessage::import(AT, size, received),
        };
        let recipient = Recipient {
            account: account(HOME),
            tag: None,
        };
        delivery
            .deliver(&self.store, &self.directory, message, &[recipient])
            .await
            .expect("delivered");
    }

    /// Appends a message to a Mailbox of the first account, any but
    /// `except`, and gives the Mailbox with the UIDs that are there.
    async fn append(&mut self, except: Option<MailboxId>) -> (MailboxId, Vec<u32>) {
        let mailboxes = self.store.mailboxes(account(HOME)).await.expect("read");
        let mut mailboxes: Vec<MailboxId> = mailboxes.iter().map(|mailbox| mailbox.id).collect();
        mailboxes.retain(|&mailbox| Some(mailbox) != except);
        let picked = self.generator.below(mailboxes.len() as u64);
        let mailbox = mailboxes[usize::try_from(picked).expect("small")];
        self.append_to(mailbox).await;
        let members = self.store.memberships(account(HOME), mailbox, 1..=u32::MAX);
        let members = members.await.expect("read");
        (mailbox, members.iter().map(|member| member.uid).collect())
    }

    async fn append_to(&mut self, mailbox: MailboxId) {
        let keywords = [Keyword::SEEN, Keyword::DRAFT];
        let keywords = keywords
            .into_iter()
            .filter(|_| self.generator.below(2) == 0);
        let target = AppendTarget {
            keywords: keywords.collect(),
            deleted: self.generator.below(2) == 0,
            actor: self.actor(),
            account: account(HOME),
            mailbox,
        };
        let text = format!(
            "Subject: subject {}\r\n\r\nA text.\r\n",
            self.generator.below(9)
        );
        let bytes = AppendedBytes {
            received_at_unix_ms: AT,
            size: text.len(),
            bytes: Box::new(Cursor::new(text)),
        };
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
        Delivery::new(clock)
            .append(&self.store, &self.directory, target, bytes, usize::MAX)
            .await
            .expect("appended");
    }

    /// Creates a Mailbox below another new one in the first account.
    async fn new_mailbox(&mut self) -> MailboxId {
        let name = self.mailbox_name();
        self.change_mail(MailboxOp::create_mailbox(name.clone()))
            .await;
        let mailboxes = self.store.mailboxes(account(HOME)).await.expect("read");
        let created = mailboxes.iter().find(|mailbox| mailbox.name == name);
        created.expect("it was created").id
    }

    fn mailbox_name(&mut self) -> MailboxName {
        let name = format!("a{:x}/b", self.generator.next());
        MailboxName::parse(&name).expect("a name")
    }

    async fn change_mail(&mut self, op: MailboxOp) {
        let changes_index = tabellarius_search::is_carrier(&op);
        self.commit(DatabaseName::Account(account(HOME)), |_, batch| {
            batch.push::<MailboxFamily>(op);
            if changes_index {
                tabellarius_search::carry(batch, AT, Vec::new());
            }
        })
        .await;
    }

    /// An op of the variant `name` on the mail of the first account.
    async fn submit_mailbox(&mut self, name: &str) {
        let op = match name {
            "AppendMessage" => {
                self.append(None).await;
                return;
            }
            "ChangeFlags" => {
                let (mailbox, uids) = self.append(None).await;
                let actions = [FlagAction::Add, FlagAction::Remove, FlagAction::Replace];
                let picked = self.generator.below(actions.len() as u64);
                let change = FlagChange {
                    action: actions[usize::try_from(picked).expect("small")],
                    keywords: BTreeSet::from([Keyword::SEEN]),
                    deleted: self.generator.below(2) == 0,
                };
                MailboxOp::change_flags(mailbox, uids, change)
            }
            "CopyMessages" | "MoveMessages" => {
                let to = self.append(None).await.0;
                // Within one Mailbox sometimes.
                let except = (self.generator.below(4) > 0).then_some(to);
                let (from, uids) = self.append(except).await;
                if name == "CopyMessages" {
                    MailboxOp::copy_messages(from, to, uids)
                } else {
                    MailboxOp::move_messages(from, to, uids)
                }
            }
            "RemoveMessages" => {
                let (mailbox, uids) = self.append(None).await;
                match self.generator.below(2) {
                    0 => MailboxOp::expunge(mailbox, uids),
                    _ => MailboxOp::remove_messages(mailbox, uids),
                }
            }
            "CreateMailbox" => {
                self.new_mailbox().await;
                return;
            }
            "RenameMailbox" => {
                let mailbox = self.new_mailbox().await;
                let name = self.mailbox_name();
                MailboxOp::rename_mailbox(mailbox, name)
            }
            "DeleteMailbox" => {
                let mailbox = self.new_mailbox().await;
                self.append_to(mailbox).await;
                MailboxOp::delete_mailbox(mailbox)
            }
            "SubscribeMailbox" => {
                let (mailbox, _) = self.append(None).await;
                let subscribed = self.generator.below(2) == 0;
                MailboxOp::subscribe_mailbox(mailbox, subscribed)
            }
            "PruneChanges" => {
                let (mailbox, uids) = self.append(None).await;
                self.change_mail(MailboxOp::remove_messages(mailbox, uids))
                    .await;
                let retention = CHANGE_LOG_RETENTION.as_millis();
                let first = AT + i64::try_from(retention).expect("small");
                // Some of the records, then all of them.
                for later in [self.generator.below(1000), 1000] {
                    let now = first + i64::try_from(later).expect("small");
                    let pruned = self.store.prune_changes(account(HOME), now).await;
                    pruned.expect("pruned");
                }
                return;
            }
            _ => panic!("no generator for {name} of mailbox: add one here with the variant"),
        };
        self.change_mail(op).await;
    }

    /// Receives `text` for the first account and another one, and has both
    /// get their copies.
    async fn fan_out(&mut self, reception: &Reception, text: String) {
        let address = self.new_mailbox_account().await;
        let snapshot = self.directory.snapshot();
        let mut accounts = snapshot.accounts().iter();
        let other = accounts.find(|(_, account)| account.address == address);
        let accounts = [account(HOME), *other.expect("it was created").0];
        let mail = ReceivedMail {
            envelope: Envelope {
                size: text.len() as u64,
                ..self.envelope()
            },
            destinations: vec![Destination {
                accounts: accounts.to_vec(),
                tag: None,
            }],
            received_at_unix_ms: AT,
            text: move || Cursor::new(text.clone()),
            session: None,
            refusals: Refusals::Made,
            may_be_stored: Box::new(|| true),
        };
        let receipt = reception.receive(&self.store, mail).await;
        let Ok(Receipt::Recorded(record)) = receipt else {
            panic!("{receipt:?}");
        };
        let is_done = async {
            while !self
                .store
                .owned_flows::<FanOut>(None)
                .await
                .expect("read")
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        };
        let interval = Duration::from_millis(10);
        tokio::select! {
            () = reception.run(&self.store, &NoAlerts, interval) => unreachable!("it never ends"),
            () = is_done => {}
        }
        reception.finish().await;
        let found = tabellarius_queue::record(&self.store, record).await;
        let targets = found.expect("read").expect("it is kept").targets;
        assert_eq!(targets.len(), accounts.len());
        for target in targets {
            assert_eq!(target.outcome, Some(Outcome::Delivered));
        }
    }

    async fn change_account(&mut self, address: &Address, change: AccountChange) {
        let actor = self.actor();
        let at = AT + i64::try_from(self.generator.below(1000)).expect("small");
        self.directory
            .change_account(&self.store, actor, at, address.clone(), change)
            .await
            .expect("changed");
    }

    /// Commits an op of the variant `name` about an account.
    async fn submit_account(&mut self, name: &str) {
        let address = self.new_mailbox_account().await;
        let changes = match name {
            "CreateAccount" => vec![],
            "SuspendAccount" => vec![AccountChange::Suspend],
            "ResumeAccount" => vec![AccountChange::Suspend, AccountChange::Resume],
            "CloseAccount" => vec![AccountChange::Delete],
            "ReopenAccount" => vec![AccountChange::Delete, AccountChange::Undelete],
            "RenameAccount" => {
                // Of a domain without an account, or of its own.
                let domain = if self.generator.below(2) == 0 {
                    self.new_domain().await
                } else {
                    address.domain().clone()
                };
                let to = Address::new("user02", domain).expect("an address");
                vec![AccountChange::Rename(to)]
            }
            "SetAccountQuota" => {
                let bytes = 1 + self.generator.below(1 << 40);
                let mut changes = vec![AccountChange::SetQuota(Some(bytes))];
                changes.extend(
                    bytes
                        .is_multiple_of(2)
                        .then_some(AccountChange::SetQuota(None)),
                );
                changes
            }
            "GrantSendAs" | "RevokeSendAs" => {
                let send_as = Address::new("sales", self.new_domain().await).expect("an address");
                let mut changes = vec![AccountChange::GrantSendAs(send_as.clone())];
                if name == "RevokeSendAs" {
                    changes.push(AccountChange::RevokeSendAs(send_as));
                }
                changes
            }
            name if name.contains("Alias") || name.contains("CatchAll") => {
                self.submit_alias(name, &address).await;
                vec![]
            }
            "SetPostmaster" => {
                let (domain, actor) = (self.new_domain().await, self.actor());
                self.directory
                    .set_postmaster(&self.store, actor, AT, domain, address.clone())
                    .await
                    .expect("chosen");
                vec![]
            }
            _ => panic!("no generator for {name} of directory: add one here with the variant"),
        };
        for change in changes {
            self.change_account(&address, change).await;
        }
    }

    /// Commits a random op of the variant `name` of `directory`, about an
    /// Alias of the account at `address` or a domain it is the Catch-all of.
    async fn submit_alias(&mut self, name: &str, address: &Address) {
        let (domain, actor) = (self.new_domain().await, self.actor());
        if name.contains("CatchAll") {
            self.directory
                .set_catch_all(&self.store, actor, AT, domain.clone(), address.clone())
                .await
                .expect("chosen");
            if name == "ClearCatchAll" {
                let actor = self.actor();
                self.directory
                    .clear_catch_all(&self.store, actor, AT, domain)
                    .await
                    .expect("cleared");
            }
            return;
        }
        let alias = Address::new("team", domain).expect("an address");
        let targets = vec![address.clone()];
        self.directory
            .create_alias(&self.store, actor, AT, alias.clone(), targets)
            .await
            .expect("created");
        let other = self.new_mailbox_account().await;
        let changes = match name {
            "CreateAlias" => vec![],
            "AddAliasTarget" => vec![AliasChange::AddTarget(other)],
            "RemoveAliasTarget" => vec![
                AliasChange::AddTarget(other),
                AliasChange::RemoveTarget(address.clone()),
            ],
            "DeleteAlias" => vec![AliasChange::Delete],
            _ => panic!("no generator for {name} of directory: add one here with the variant"),
        };
        for change in changes {
            let actor = self.actor();
            self.directory
                .change_alias(&self.store, actor, AT, alias.clone(), change)
                .await
                .expect("changed");
        }
    }

    /// What a peer says, with what it may leave out there or not.
    fn envelope(&mut self) -> Envelope {
        let mut some = || self.generator.below(2) == 0;
        let recipient = EnvelopeRecipient {
            address: "team+shop@example.org".to_owned(),
            notify: some().then_some(Notify {
                success: true,
                failure: false,
                delay: true,
            }),
            original: some().then(|| OriginalRecipient {
                kind: "rfc822".to_owned(),
                address: "sales@example.com".to_owned(),
            }),
        };
        let client = OriginalClient {
            address: some().then_some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            helo: some().then(|| "client.example.net".to_owned()),
        };
        Envelope {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hello: "mx.example.net".to_owned(),
            client,
            received_id: "a2b3c4d5e6f7".to_owned(),
            received: vec!["from mx.example.net".to_owned()],
            size: 18,
            sender: some().then(|| "user03@example.net".to_owned()),
            smtputf8: some(),
            returned: some().then_some(Returned::Headers),
            id: some().then(|| "report-1".to_owned()),
            recipients: vec![recipient],
        }
    }

    /// Accepts a message and returns its record with the accounts it leads to,
    /// in any order.
    async fn new_record(&mut self) -> (InboundId, Vec<AccountId>) {
        let mut accounts: Vec<_> = (1..=1 + self.generator.below(3)).map(account).collect();
        let target = |&account| tabellarius_queue::Target {
            account,
            tag: (self.generator.below(2) == 0).then(|| "shop".into()),
        };
        let targets = accounts.iter().map(target).collect();
        let message = InboundMessage {
            envelope: self.envelope(),
            findings: Findings(match self.generator.below(2) {
                0 => Vec::new(),
                _ => vec![1, 2, 3],
            }),
            targets,
            accepted_at_unix_ms: AT,
            body: || Cursor::new(b"Subject: hello\r\n\r\n"),
        };
        let actor = self.actor();
        let store = &self.store;
        let (record, _) = tabellarius_queue::accept(store, actor, message, |_, batch| {
            store.submit(DatabaseName::Queue, batch)
        })
        .await
        .expect("accepted");
        for last in (1..accounts.len()).rev() {
            let other = self.generator.below(last as u64 + 1);
            accounts.swap(last, usize::try_from(other).expect("small"));
        }
        (record, accounts)
    }

    /// Sets the outcomes of the accounts `accounts` of `record`.
    async fn set_outcomes(&mut self, record: InboundId, accounts: &[AccountId], at: i64) -> bool {
        let mut outcome = || match self.generator.below(3) {
            0 => Outcome::Delivered,
            1 => Outcome::Dropped(DropReason::AccountClosed),
            _ => Outcome::Dropped(DropReason::NoSuchAccount),
        };
        let outcomes: Vec<_> = accounts.iter().map(|&id| (id, outcome())).collect();
        let actor = self.actor();
        tabellarius_queue::set_outcomes(&self.store, actor, at, record, outcomes)
            .await
            .expect("set")
    }

    /// Queues a message that expires a second after it came, for one or two
    /// other servers, and for some accounts too now and then. It is List mail of
    /// `identity`.
    async fn new_submission(&mut self, identity: SendingIdentityId) {
        let mut recipients = Vec::new();
        for number in 0..=self.generator.below(2) {
            let recipient = EnvelopeRecipient {
                address: format!("user{number}@example.net"),
                ..self.envelope().recipients.remove(0)
            };
            let route = Route::External;
            recipients.push(OutboundRecipient { recipient, route });
        }
        if self.generator.below(2) == 0 {
            let targets =
                (1..=1 + self.generator.below(2)).map(|number| tabellarius_queue::Target {
                    account: account(number),
                    tag: None,
                });
            recipients.push(OutboundRecipient {
                recipient: self.envelope().recipients.remove(0),
                route: Route::Local(targets.collect()),
            });
        }
        let message = OutboundMessage {
            source: tabellarius_queue::Source::Identity(identity),
            kind: SendingIdentityType::List,
            envelope: self.envelope(),
            recipients,
            findings: Findings(vec![1, 2, 3]),
            tls: TlsRequirement::Opportunistic,
            submitted_at_unix_ms: AT,
            expires_at_unix_ms: AT + 1_000,
            body: || Cursor::new(b"Subject: hello\r\n\r\n"),
        };
        let (actor, store) = (self.actor(), &self.store);
        let queued = tabellarius_queue::submit(store, actor, message, |_, batch| {
            store.submit(DatabaseName::Queue, batch)
        });
        queued.await.expect("queued");
    }

    /// Records that `identity` was refused a recipient without a message.
    async fn record_suppressed(&mut self, identity: SendingIdentityId, at: i64) {
        let refused = SuppressedRecipient {
            address: format!("gone-{:x}@example.net", self.generator.next()),
            by: SuppressedBy {
                cause: SuppressionCause::InvalidAddress,
                failure: DeliveryId::from_allocated(NonZeroU64::MIN),
                expires_at_unix_ms: Some(AT),
            },
        };
        let source = tabellarius_queue::Source::Identity(identity);
        let recorded =
            tabellarius_queue::record_suppressed(&self.store, source, at, vec![refused]).await;
        recorded.expect("recorded");
    }

    /// Commits a random op of the variant `name` of `queue`, one of the
    /// messages that leave.
    async fn submit_outbound(&mut self, name: &str) {
        let first = SendingIdentityId::from_allocated(NonZeroU64::MIN);
        self.new_submission(first).await;
        let outbound = Outbound::new(Arc::new(ManualClock::new(AT)));
        match name {
            "SubmitOutbound" => {}
            "FinishAttempt" => {
                let claim = outbound.claim(&self.store, AT, &BTreeSet::new()).await;
                let claim = claim.expect("read").expect("one is due");
                let results = claim.recipients.iter().map(|recipient| {
                    let answer = Answer::Own(OwnCause::NotReached);
                    let result = match self.generator.below(3) {
                        0 => AttemptResult::Delivered(answer),
                        1 => AttemptResult::Deferred(answer),
                        _ => AttemptResult::Refused(answer),
                    };
                    (recipient.delivery, result)
                });
                let results = results.collect();
                let finished = outbound.finish(&self.store, &claim, AT, results).await;
                finished.expect("committed");
            }
            "RecordBounce" => {
                let claim = outbound.claim(&self.store, AT, &BTreeSet::new()).await;
                let claim = claim.expect("read").expect("one is due");
                let answer = Answer::Own(OwnCause::NotReached);
                let delivered = AttemptResult::Delivered(answer);
                let results = claim.recipients.iter();
                let results = results.map(|one| (one.delivery, delivered.clone()));
                let results = results.collect();
                let finished = outbound.finish(&self.store, &claim, AT, results).await;
                finished.expect("committed");
                for recipient in &claim.recipients {
                    let report = BounceReport {
                        code: Some(550),
                        text: self
                            .generator
                            .below(2)
                            .checked_sub(1)
                            .map(|_| "gone".into()),
                        ..BounceReport::default()
                    };
                    let bounced =
                        outbound.record_bounce(&self.store, recipient.delivery, AT, report);
                    bounced.await.expect("recorded");
                }
            }
            "ExpireOutbound" => {
                let ended = outbound.expire(&self.store, AT + 1_000).await;
                assert!(ended.expect("committed") > 0);
            }
            "PruneOutbound" => {
                // Every message without a local recipient that waits closes.
                while let Some(claim) = outbound
                    .claim(&self.store, AT, &BTreeSet::new())
                    .await
                    .expect("read")
                {
                    let answer = Answer::Own(OwnCause::NoMx);
                    let results = claim.recipients.iter().map(|recipient| {
                        (recipient.delivery, AttemptResult::Refused(answer.clone()))
                    });
                    let results = results.collect();
                    let finished = outbound.finish(&self.store, &claim, AT - 1, results).await;
                    finished.expect("committed");
                }
                let retention = DELIVERY_HISTORY_RETENTION;
                let now = AT + i64::try_from(retention.as_millis()).expect("small");
                let pruned = tabellarius_queue::prune_history(&self.store, now, retention).await;
                pruned.expect("pruned");
            }
            "RecordSuppressed" => self.record_suppressed(first, AT).await,
            "EndSuppressed" => {
                self.submit_identity("SuppressRecipient").await;
                let snapshot = self.identities.snapshot();
                let (shop, _) = snapshot.iter().max_by_key(|(id, _)| *id).expect("one");
                self.new_submission(shop).await;
                let outbound = outbound.with_suppressions(
                    Arc::clone(&self.identities),
                    Box::new(|| SUPPRESSION_LIST_RETENTION),
                );
                let mut ended = Vec::new();
                while ended.is_empty() {
                    let claim = outbound.claim(&self.store, AT, &BTreeSet::new()).await;
                    let claim = claim.expect("read").expect("its recipient waits");
                    let looked = outbound.look_up(&self.store, &claim, |_| true, false);
                    ended = looked.await.expect("committed").ended;
                }
            }
            "PruneSuppressed" => {
                self.record_suppressed(first, AT - 1).await;
                let retention = DELIVERY_HISTORY_RETENTION;
                let now = AT + i64::try_from(retention.as_millis()).expect("small");
                let pruned = tabellarius_queue::prune_history(&self.store, now, retention).await;
                pruned.expect("pruned");
            }
            _ => panic!("no generator for {name} of queue: add one here with the variant"),
        }
    }

    /// Commits a random op of the variant `name` of `queue`: records stay
    /// open, whole or in part, or close, and some are pruned.
    async fn submit_queue(&mut self, name: &str) {
        if !["AcceptInbound", "SetInboundOutcome", "PruneInbound"].contains(&name) {
            return self.submit_outbound(name).await;
        }
        let (record, accounts) = self.new_record().await;
        match name {
            "AcceptInbound" => {}
            "SetInboundOutcome" => {
                let count = 1 + self.generator.below(accounts.len() as u64);
                let set = &accounts[..usize::try_from(count).expect("small")];
                self.set_outcomes(record, set, AT).await;
            }
            "PruneInbound" => {
                // One pruned at once, and one that is only closed.
                assert!(self.set_outcomes(record, &accounts, AT - 1).await);
                let (kept, accounts) = self.new_record().await;
                assert!(self.set_outcomes(kept, &accounts, AT).await);
                let retention = INBOUND_RECORD_RETENTION.as_millis();
                let now = AT + i64::try_from(retention).expect("small");
                tabellarius_queue::prune(&self.store, now)
                    .await
                    .expect("pruned");
                let found = async |id| tabellarius_queue::record(&self.store, id).await;
                assert_eq!(found(record).await.expect("read"), None);
                assert!(found(kept).await.expect("read").is_some());
            }
            _ => panic!("no generator for {name} of queue: add one here with the variant"),
        }
    }

    /// Has the first account write to some of six people, then moves mail of
    /// one of them to Junk when the variant is `DemoteAddress`: from the
    /// position of that op, or of an earlier one. Then out of it again for
    /// `RestoreAddress`.
    async fn submit_pim(&mut self, name: &str) {
        let home = DatabaseName::Account(account(HOME));
        let person = |run: &mut Self| format!("user{:02}@example.net", run.generator.below(6));
        let mut positions = Vec::new();
        for _ in 0..2 {
            let mut batch = Batch::new(self.actor(), Origin::User, AT);
            let written_to = (0..=self.generator.below(3)).filter_map(|_| {
                let name = (self.generator.below(3) == 0).then_some("User One");
                Correspondent::new(&person(self), name)
            });
            for op in PimOp::record(written_to.collect::<Vec<_>>()) {
                batch.push::<PimFamily>(op);
            }
            tabellarius_pim::carry(&mut batch);
            let committed = self.store.submit(home, batch).await.expect("committed");
            positions.push(committed.seq(0).expect("an op"));
        }
        match name {
            "RecordRecipients" => {}
            "DemoteAddress" | "RestoreAddress" => {
                let address = AddressKey::of(&person(self)).expect("a key");
                let moved = positions[usize::from(self.generator.below(2) == 0)];
                self.commit(home, |_, batch| {
                    batch.push::<PimFamily>(PimOp::demote(address.clone(), moved));
                    if name == "RestoreAddress" {
                        batch.push::<PimFamily>(PimOp::restore(address, moved));
                    }
                })
                .await;
            }
            _ => panic!("no generator for {name} of pim: add one here with the variant"),
        }
    }

    /// Has the first account learn from some of nine messages, then makes an op
    /// of the variant `name`: a label for one it did not learn from, the other one
    /// for one it did, or none any more.
    async fn submit_example(&mut self, name: &str) {
        let (home, store) = (account(HOME), Arc::clone(&self.store));
        let picked = MessageId::from_allocated(self.picked());
        let example = |run: &mut Self, label| {
            let words = (0..run.generator.below(9)).map(|_| run.generator.below(20));
            let words: String = words.map(|word| format!("word{word:b} ")).collect();
            let mail = format!("From: user@example.net\r\n\r\n{words}\r\n");
            let (message, facts) = (tabellarius_mime::read(mail.as_bytes()), Facts::new());
            let said = Said {
                message: &message,
                bytes: mail.as_bytes(),
                content: &Content::of(&message, mail.as_bytes()),
                facts: &facts,
                proof: AuthorProof::Undetermined,
            };
            let tokens = Tokens::of(&said, &sign_with(&run.store), &mut || true);
            let at = AT - i64::try_from(run.generator.below(1000)).expect("small");
            let tokens = tokens.expect("nothing stopped it");
            Example::new(picked, label, Source::User, at, &tokens)
        };
        let labels = match self.generator.below(2) {
            0 => [Label::Spam, Label::Wanted],
            _ => [Label::Wanted, Label::Spam],
        };
        // Each step is made for the state the one before it leaves.
        let unknown = untrain(&store, home, vec![picked]).await.expect("planned");
        self.write_training(unknown).await;
        let given = example(self, labels[0]);
        let first = train(&store, home, vec![given], AT).await.expect("planned");
        self.write_training(first).await;
        match name {
            "RecordExample" => {}
            "RelabelExamples" => {
                let given = example(self, labels[1]);
                let other = train(&store, home, vec![given], AT).await.expect("planned");
                assert!(!other.is_empty());
                self.write_training(other).await;
            }
            "ForgetExamples" => {
                let undone = untrain(&store, home, vec![picked]).await.expect("planned");
                assert!(!undone.is_empty());
                self.write_training(undone).await;
            }
            _ => panic!("no generator for {name} of spam: add one here with the variant"),
        }
    }

    /// Has one of two accounts say something of a sender, then makes an op of the
    /// variant `name`.
    async fn submit_votes(&mut self, name: &str) {
        let voter = account(HOME + self.generator.below(2));
        let votes: Vec<_> = (0..=self.generator.below(4))
            .map(|_| {
                let sender = self.generator.below(3);
                let label = [Label::Spam, Label::Wanted][usize::from(self.generator.below(2) == 0)];
                let address = [sender; 16];
                let hash = vec![sender; SPAM_TEXT_HASH_BYTES];
                let domain = (sender > 0).then_some([7_u8; 16]);
                json!({
                    "message": MessageId::from_allocated(self.picked()),
                    "label": label,
                    "at_unix_ms": AT - i64::try_from(self.generator.below(9)).expect("small"),
                    "sender": (sender < 2).then(|| json!({ "address": address, "domain": domain })),
                    "text": (sender > 0).then(|| json!({ "hash": hash, "author": address })),
                    // What was only kept is wanted.
                    "by_move": label == Label::Spam || self.generator.below(3) > 0,
                    "seq": self.generator.below(9),
                })
            })
            .collect();
        let taken_back = [self.picked(), self.picked()].map(MessageId::from_allocated);
        let is_silent = self.generator.below(2) == 0;
        let said = json!({ "account": voter, "votes": votes, "taken_back": taken_back });
        let before = AT - i64::try_from(self.generator.below(9)).expect("small");
        self.commit(GLOBAL, |_, batch| {
            let said = serde_json::from_value(said).expect("votes");
            batch.push::<SpamFamily>(SpamOp::RecordVotes(said));
            let after = match name {
                "RecordVotes" => return,
                "ForgetVotes" => {
                    let of = serde_json::from_value(json!({ "account": voter }));
                    SpamOp::ForgetVotes(of.expect("an account"))
                }
                "SilenceVotes" => {
                    let silence = json!({ "account": voter, "is_silent": is_silent });
                    let silence = serde_json::from_value(silence);
                    SpamOp::SilenceVotes(silence.expect("an account"))
                }
                "PruneVotes" => {
                    let old = serde_json::from_value(json!({ "before": before }));
                    SpamOp::PruneVotes(old.expect("a moment"))
                }
                _ => panic!("no generator for {name} of spam: add one here with the variant"),
            };
            batch.push::<SpamFamily>(after);
        })
        .await;
    }

    /// One of nine messages.
    fn picked(&mut self) -> NonZeroU64 {
        NonZeroU64::new(1 + self.generator.below(9)).expect("not zero")
    }

    /// Has the first account count mail and mistakes, then makes an op of the variant
    /// `name`.
    async fn submit_metric(&mut self, name: &str) {
        use tabellarius_types::clock::WEEK_MS;
        let mut at = || AT - i64::try_from(self.generator.below(4)).expect("small") * WEEK_MS;
        let (week, since, received, before) = (at(), at(), at(), at());
        let last_word = (self.generator.below(3) > 0).then_some(since);
        let mistake = ["MissedSpam", "FalsePositive", "KnownFalsePositive"];
        let mistake = mistake[usize::try_from(self.generator.below(3)).expect("small")];
        let messages = json!({ "messages": [
            [MessageId::from_allocated(self.picked()), {
                "mistake": mistake, "received_at_unix_ms": received, "said_at_unix_ms": AT,
            }],
            [MessageId::from_allocated(self.picked()), null],
        ] });
        // Each message is judged once.
        let mut unused = || NonZeroU64::new(10 + self.generator.below(1 << 48));
        let judged = [unused(), unused()].map(|id| id.expect("not zero"));
        let judged = judged.map(MessageId::from_allocated);
        let filed = json!({ "inbox": self.generator.below(9), "junk": self.generator.below(9) });
        let weeks = json!({
            "weeks": [[week, filed]],
            "judged": judged.map(|message| {
                json!([message, { "if_wrong": mistake, "received_at_unix_ms": received }])
            }),
            "gone": [],
            "since_unix_ms": since, "last_word_at_unix_ms": last_word,
        });
        let destroyed = json!({
            "weeks": [], "judged": [], "gone": [judged[0]], "since_unix_ms": since,
            "last_word_at_unix_ms": null,
        });
        self.commit(DatabaseName::Account(account(HOME)), |_, batch| {
            let destroyed = serde_json::from_value(destroyed).expect("a message");
            let destroyed = SpamOp::CountWeeks(destroyed);
            let mistakes = serde_json::from_value(messages).expect("mistakes");
            let weeks = serde_json::from_value(weeks).expect("weeks");
            let (mistakes, weeks) = (SpamOp::SetMistakes(mistakes), SpamOp::CountWeeks(weeks));
            let ops = match name {
                "SetMistakes" => vec![weeks, mistakes],
                "CountWeeks" => vec![mistakes, weeks, destroyed],
                _ => {
                    let old = serde_json::from_value(json!({ "before": before }));
                    vec![mistakes, weeks, SpamOp::PruneMetric(old.expect("a moment"))]
                }
            };
            for op in ops {
                batch.push::<SpamFamily>(op);
            }
        })
        .await;
    }

    /// Has the learner note in the first account how far it went.
    async fn submit_progress(&mut self, name: &str) {
        let day = self.generator.below(30_000);
        let at = AT - i64::try_from(day).expect("small");
        self.commit(DatabaseName::Account(account(HOME)), |_, batch| {
            batch.push::<SpamFamily>(match name {
                "RecordPass" => {
                    let pass = serde_json::from_value(json!({ "day": day }));
                    SpamOp::RecordPass(pass.expect("a day"))
                }
                _ => {
                    let over = serde_json::from_value(json!({ "at_unix_ms": at, "seq": null }));
                    SpamOp::StartOver(over.expect("a moment"))
                }
            });
        })
        .await;
    }

    async fn write_training(&mut self, training: Training) {
        if !training.is_empty() {
            let home = DatabaseName::Account(account(HOME));
            self.commit(home, |_, batch| training.add_to(batch)).await;
        }
    }

    /// Commits a random op of the variant `name` of `family`.
    async fn submit(&mut self, family: &str, name: &str) {
        match (family, name) {
            ("keyring", "CreateAccountKeys") => {
                self.new_account().await;
            }
            ("keyring", "AddAccountDek") => {
                let number = self.new_account().await;
                self.rotate(number).await;
            }
            ("keyring", "AddShadowDek") => {
                let actor = self.actor();
                self.store
                    .add_shadow_dek(actor, Origin::System, AT)
                    .await
                    .expect("added");
            }
            ("keyring", "DestroyShadowDek") => {
                let actor = self.actor();
                let added = self.store.add_shadow_dek(actor, Origin::System, AT);
                added.await.expect("added");
                self.commit(GLOBAL, |_, batch| {
                    let destroyed = KeyringOp::DestroyShadowDek(DestroyShadowDek {});
                    batch.push::<KeyringFamily>(destroyed);
                })
                .await;
            }
            ("keyring", "RewrapKeys") => {
                let actor = self.actor();
                self.store
                    .rewrap_keys(actor, Origin::System, AT)
                    .await
                    .expect("rewrapped");
            }
            ("keyring", "RetireAccountDek") => {
                let number = self.new_account().await;
                self.rotate(number).await;
                let newest = self.accounts.remove(&number).expect("an account");
                self.commit(GLOBAL, |_, batch| {
                    batch.push::<KeyringFamily>(KeyringOp::RetireAccountDek(RetireAccountDek {
                        account: account(number),
                        generation: newest - 1,
                    }));
                })
                .await;
            }
            ("sequence", "RaiseGlobalSequence") => self.raise(GLOBAL, DatabaseKind::Global).await,
            ("sequence", "RaiseQueueSequence") => {
                self.raise(DatabaseName::Queue, DatabaseKind::Queue).await;
            }
            ("sequence", "RaiseAccountSequence") => {
                let home = DatabaseName::Account(account(HOME));
                self.raise(home, DatabaseKind::Account).await;
            }
            ("audit", "RecordEntry") => {
                self.commit(GLOBAL, |run, batch| {
                    for _ in 0..=run.generator.below(3) {
                        let action = if run.generator.below(2) == 0 {
                            Action::SettingChange {
                                old: (run.generator.below(3) > 0)
                                    .then(|| format!("old {}", run.generator.below(9))),
                                new: (run.generator.below(4) > 0)
                                    .then(|| format!("new {}", run.generator.below(9))),
                                weakens_security: run.generator.below(2) == 0,
                            }
                        } else {
                            run.send_as_grant()
                        };
                        let target = match run.generator.below(3) {
                            0 => Target::Account(run.any_account()),
                            1 => Target::Alias(alias(1 + run.generator.below(3))),
                            _ => Target::Setting("a.setting".to_owned()),
                        };
                        batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
                    }
                })
                .await;
            }
            ("audit", "DeletePseudonym") => {
                self.commit(GLOBAL, |run, batch| {
                    let action = run.send_as_grant();
                    let Action::AccountSendAsGrant { send_as } = &action else {
                        unreachable!("made so")
                    };
                    let account = send_as.account;
                    let target = Target::Account(account);
                    batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
                    batch.push::<AuditFamily>(tabellarius_audit::delete_pseudonym(account));
                })
                .await;
            }
            ("audit", "DeleteAliasPseudonym") => {
                self.commit(GLOBAL, |run, batch| {
                    let id = alias(1 + run.generator.below(3));
                    let account = run.any_account();
                    let action = Action::AliasTargetAdd { account };
                    let target = Target::Alias(id);
                    batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
                    batch.push::<AuditFamily>(tabellarius_audit::delete_alias_pseudonym(id));
                })
                .await;
            }
            ("spam", "KeepShadowReport") => {
                let actor = self.actor();
                let begun = self.store.begin_shadow(actor, Origin::System, AT);
                begun.await.expect("begun");
                // No two reports are of the same moment.
                let reports = tabellarius_spam::shadow::reports(&self.store).await;
                let at = AT + i64::try_from(reports.expect("read").len()).expect("few");
                let batch = Batch::new(self.actor(), Origin::System, AT);
                let ended = tabellarius_spam::shadow::end(&self.store, batch, at, false);
                ended.await.expect("ended");
            }
            ("settings", "StoreSetting") => {
                let actor = self.actor();
                let value = format!("{}ms", 1000 + self.generator.below(29_000));
                self.settings
                    .set(&self.store, actor, AT, "server.drain_deadline", &value)
                    .await
                    .expect("set");
            }
            ("settings", "StoreSecret") => {
                self.store_secret().await;
            }
            ("settings", "RemoveSecret") => {
                let key = self.store_secret().await;
                let actor = self.actor();
                let removed = self.settings.remove_secret(&self.store, actor, AT, key);
                assert!(removed.await.expect("removed"));
            }
            ("directory", "CreateDomain") => {
                self.new_domain().await;
            }
            ("directory", "RemoveDomain") => {
                let (domain, _) = self.new_host_name().await;
                let actor = self.actor();
                self.directory
                    .remove_domain(&self.store, actor, AT, domain)
                    .await
                    .expect("removed");
            }
            ("directory", "AddHostName") => {
                self.new_host_name().await;
            }
            ("directory", "RemoveHostName") => {
                let (domain, host_name) = self.new_host_name().await;
                let actor = self.actor();
                self.directory
                    .remove_host_name(&self.store, actor, AT, domain, host_name)
                    .await
                    .expect("removed");
            }
            ("directory", "SetMtaStsMode") => {
                let (domain, _) = self.new_host_name().await;
                let modes = MtaStsMode::ALL;
                let picked = self.generator.below(modes.len() as u64);
                let mode = modes[usize::try_from(picked).expect("small")];
                let actor = self.actor();
                self.directory
                    .set_mta_sts_mode(&self.store, actor, AT, domain, mode)
                    .await
                    .expect("set");
            }
            ("directory", name) => self.submit_account(name).await,
            ("mailbox", "CreateRoleMailboxes") => {
                self.new_mailbox_account().await;
            }
            ("mailbox", "DeliverMessage") => self.deliver().await,
            ("mailbox", name) => self.submit_mailbox(name).await,
            ("queue", name @ "RecordUnsubscribe") => self.submit_identity(name).await,
            ("queue", name) => self.submit_queue(name).await,
            ("pim", name) => self.submit_pim(name).await,
            ("spam", name @ ("RecordExample" | "RelabelExamples" | "ForgetExamples")) => {
                self.submit_example(name).await;
            }
            ("spam", "RecordVotes" | "ForgetVotes" | "PruneVotes" | "SilenceVotes") => {
                self.submit_votes(name).await;
            }
            ("spam", "RecordPass" | "StartOver") => self.submit_progress(name).await,
            ("spam", "SetMistakes" | "CountWeeks" | "PruneMetric") => {
                self.submit_metric(name).await;
            }
            ("alert", name) => {
                self.commit(GLOBAL, |run, batch| {
                    let op = run.alert(name);
                    batch.push::<AlertFamily>(op);
                })
                .await;
            }
            ("spam", name) => {
                self.commit(GLOBAL, |run, batch| {
                    for op in run.spam_text(name) {
                        batch.push::<SpamFamily>(op);
                    }
                })
                .await;
            }
            ("acme", name) => {
                self.commit(GLOBAL, |run, batch| {
                    let op = run.acme(name);
                    batch.push::<AcmeFamily>(op);
                })
                .await;
            }
            ("auth", name) => {
                self.commit(GLOBAL, |run, batch| {
                    for op in run.auth(name) {
                        batch.push::<AuthFamily>(op);
                    }
                })
                .await;
            }
            ("identity", name) if name.contains("Dkim") => self.submit_dkim(name).await,
            ("identity", name) if name.contains("BounceKey") => {
                self.submit_bounce_key(name).await;
            }
            ("identity", name) if name.contains("UnsubscribeKey") => {
                self.submit_unsubscribe_key(name).await;
            }
            ("identity", name) => self.submit_identity(name).await,
            _ => panic!("no generator for {name} of {family}: add one here with the variant"),
        }
    }
}

/// The family and name of every variant of this build.
fn variants() -> Vec<(String, String)> {
    let list = assemble().expect("registry").id_list();
    list.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            (fields[1].to_owned(), fields[3].to_owned())
        })
        .collect()
}

/// The recorded op log of `original` replayed onto `replayed`, which then
/// dumps the same.
async fn assert_replays(original: &Store, replayed: &Store, name: DatabaseName) {
    let registry = assemble().expect("registry");
    let lifecycle = lifecycle(&registry).expect("lifecycle");
    let recorded = original.recorded_oplog(name).await.expect("read");
    replayed
        .replay(name, recorded.clone())
        .await
        .expect("replayed");
    assert_eq!(
        replayed.logical_dump(name, &lifecycle).await.expect("dump"),
        original.logical_dump(name, &lifecycle).await.expect("dump"),
        "{name}"
    );
    assert_eq!(
        replayed.recorded_oplog(name).await.expect("read"),
        recorded,
        "{name}"
    );
}

/// Whether two directories say the same.
fn assert_same(one: &Snapshot, other: &Snapshot) {
    assert_eq!(one.domains(), other.domains());
    assert_eq!(one.accounts(), other.accounts());
    assert_eq!(one.aliases(), other.aliases());
    for domain in one.domains().keys() {
        assert_eq!(one.postmaster(domain), other.postmaster(domain), "{domain}");
        assert_eq!(one.catch_all(domain), other.catch_all(domain), "{domain}");
        assert_eq!(one.mta_sts_mode(domain), other.mta_sts_mode(domain));
    }
}

async fn run_case(generator: &mut Generator, scratch: &Path) {
    let variants = variants();
    let data = scratch.join("original");
    let (mut accounts, mut next_account) = (BTreeMap::new(), FIRST_KEYS_ONLY);
    let (mut last_app_password, mut last_sending_credential) = (0, 0);
    let store = Arc::new(open(&data, master_keys(scratch, 1)).await);
    let directory = load_directory(&store).await;
    let domain = DomainName::parse("example.org").expect("a name");
    let system = || Actor::new(Principal::System);
    directory
        .create_domain(&store, system(), AT, domain.clone(), None)
        .await
        .expect("added");
    let address = Address::new("user01", domain).expect("an address");
    let home = directory
        .create_account(&store, system(), AT, address, |_, _| Ok(()))
        .await
        .expect("created");
    assert_eq!((home.id, home.store_ready), (account(HOME), true));
    directory.finish().await;
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");

    // Under a newer Master key, so a re-wrap has something to do.
    let clock = Arc::new(ManualClock::new(AT));
    let keys = master_keys(scratch, 2);
    let store = Arc::new(open_by(Arc::clone(&clock), &data, keys).await);
    let sections = settings::assemble().expect("settings");
    let (loaded, _) = Settings::load(sections.registry, &store)
        .await
        .expect("loaded");
    let directory = Arc::new(load_directory(&store).await);
    let identities = Identities::load(&store).await.expect("loaded");
    let bounce_keys = BounceKeys::load(&store, AT).await;
    let unsubscribe_keys = UnsubscribeKeys::load(&store, AT).await;
    let mut run = Run {
        generator,
        store: Arc::clone(&store),
        settings: loaded,
        directory,
        identities: Arc::new(identities),
        dkim: DkimKeys::default(),
        bounce_keys: bounce_keys.expect("loaded"),
        unsubscribe_keys: Arc::new(unsubscribe_keys.expect("loaded")),
        clock,
        accounts: &mut accounts,
        next_account: &mut next_account,
        last_app_password: &mut last_app_password,
        last_sending_credential: &mut last_sending_credential,
    };
    // What lets months pass comes after everything that counts on the time.
    let (lasting, others): (Vec<_>, Vec<_>) = variants
        .into_iter()
        .partition(|(_, name)| name.contains("UnsubscribeKey"));
    for (variants, random) in [(others, RANDOM_OPS), (lasting, RANDOM_KEY_OPS)] {
        for (family, name) in &variants {
            run.submit(family, name).await;
        }
        for _ in 0..random {
            let picked = run.generator.below(variants.len() as u64);
            let (family, name) = &variants[usize::try_from(picked).expect("small")];
            run.submit(family, name).await;
        }
    }
    run.settings.finish().await;
    run.directory.finish().await;
    run.identities.finish().await;
    run.dkim.finish().await;
    run.bounce_keys.finish().await;
    let bounce_keys = run.bounce_keys.shown();
    run.unsubscribe_keys.finish().await;
    let somebody = Unsubscriber {
        recipient: SendingRecipientId::from_allocated(NonZeroU64::MIN),
        delivery: DeliveryId::from_allocated(NonZeroU64::MIN),
    };
    let address = AddressKey::of("user0@example.net").expect("an address");
    let holder = IdHolder {
        identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
        address: &address,
    };
    let token = run.unsubscribe_keys.token(somebody, holder);
    let token = token.expect("a key signs");
    assert!(token.key_version() > 2, "no time passed");
    let snapshot = run.directory.snapshot();
    let identities = run.identities.snapshot();
    drop(run);

    let replayed = open(&scratch.join("replayed"), master_keys(scratch, 2)).await;
    // The keys of the account first: its database opens with them.
    for name in [
        GLOBAL,
        DatabaseName::Queue,
        DatabaseName::Account(account(HOME)),
    ] {
        assert_replays(&store, &replayed, name).await;
    }
    // A row an op leaves behind can be in both dumps and still stop a start.
    let directory = load_directory(&replayed).await;
    assert_same(&directory.snapshot(), &snapshot);
    let again = Identities::load(&replayed).await.expect("loaded");
    assert_eq!(again.snapshot(), identities);
    let again = BounceKeys::load(&replayed, AT).await.expect("loaded");
    assert_eq!(again.shown(), bounce_keys);
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
    replayed.close().await.expect("closed");
}

#[test]
fn random_ops_of_every_registered_variant_replay_to_the_same_dumps() {
    let base = seed();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    for case in 0..CASES {
        let seed = base.wrapping_add(case);
        let _report = SeedReport(seed);
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "tabellarius-binary-replay-{}-{case}",
            std::process::id()
        )));
        fs::create_dir_all(&scratch.0).expect("scratch directory");
        runtime.block_on(run_case(&mut Generator(seed), &scratch.0));
    }
}
